//! The headless process around the engine (`HeadlessMain`, `HeadlessRuntime`, `RuntimeStatus`, `SupervisorLink`,
//! `HeadlessApi::Bind`): the API listener with its retries and 503 `starting`, the boot resume through the
//! [`ResumeGuard`], readiness and the live sd_notify STATUS, the progress watchdog, exits 70/71 and stay-up mode,
//! signals (a second stop signal kills the core, a terminal hang-up stops), and the "EXIT n: reason" line.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::Result;
use serde_json::{Value, json};
use throne_api::{Request, Response, ServerConfig};
use throne_engine::{ConnectionState, CoreState, Engine, Notice, StartOutcome};
use throne_ipc::CoreLaunch;
use tokio::sync::watch;

use super::resume_guard::{ResumeGuard, SURVIVE};
use super::runtime::{
    self, ExitState, ExitStep, UnusableClock, Watchdog, WatchdogAction, exit_code, step,
};
use super::{ApiKey, ApiOptions, Router};
use crate::run::DbBuilder;

/// `MW_show_log` in a headless process: the log buffer and the log.
pub(crate) fn show_log(line: &str) {
    crate::logbuf::push(line);
    tracing::info!("{line}");
}

/// `HeadlessDialogCount`: dialogs a headless process logged instead of showing (`LogHeadlessDialog`); no
/// throne-rs code path shows a dialog headless, so it stays 0.
pub static HEADLESS_DIALOGS: AtomicI64 = AtomicI64::new(0);

/// What the Throne API's listener is doing (`ApplyResult` plus `HeadlessApiState`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ApiPhase {
    Off,
    Listening(SocketAddr),
    KeyInvalid(String),
    /// The bind failed: the listen text and the error.
    Failed(String),
    /// An explicit address that is not available yet.
    Retrying,
}

/// The process facts the API's status reads beyond the engine: headless or the window, the resume suppression
/// and the listener's state.
pub(crate) struct HostState {
    pub headless: bool,
    /// `setResumeSuppressed`.
    pub resume_suppressed: AtomicBool,
    pub api: Mutex<ApiState>,
}

#[derive(Debug, Clone)]
pub(crate) struct ApiState {
    /// `EffectiveConfig().config.enabled`.
    pub enabled: bool,
    pub source: &'static str,
    pub key_file: Option<PathBuf>,
    /// The configured address.
    pub listen: Option<SocketAddr>,
    pub phase: ApiPhase,
}

impl HostState {
    pub fn window() -> Arc<Self> {
        Arc::new(Self {
            headless: false,
            resume_suppressed: AtomicBool::new(false),
            api: Mutex::new(ApiState {
                enabled: false,
                source: "settings",
                key_file: None,
                listen: None,
                phase: ApiPhase::Off,
            }),
        })
    }

    /// `api_unavailable`: enabled, but not listening.
    pub fn api_unavailable(&self) -> bool {
        let a = self.api.lock().expect("api state");
        a.enabled && !matches!(a.phase, ApiPhase::Listening(_))
    }

    fn set_phase(&self, phase: ApiPhase) {
        self.api.lock().expect("api state").phase = phase;
    }

    /// `HeadlessApi::StatusBlock`: HEALTH's `api`.
    pub fn api_block(&self) -> Value {
        let a = self.api.lock().expect("api state").clone();
        let mut block = serde_json::Map::new();
        block.insert("source".into(), json!(a.source));
        let state = match &a.phase {
            ApiPhase::Off => "off",
            ApiPhase::Listening(_) => "listening",
            ApiPhase::KeyInvalid(_) => "key_invalid",
            ApiPhase::Failed(_) => "failed",
            ApiPhase::Retrying => "retrying",
        };
        block.insert("state".into(), json!(state));
        match (&a.phase, a.listen) {
            (ApiPhase::Listening(addr), _) => {
                block.insert("listen".into(), json!(listen_text(*addr)));
            }
            (_, Some(addr)) if a.enabled => {
                block.insert("listen".into(), json!(listen_text(addr)));
            }
            _ => {}
        }
        if let Some(f) = &a.key_file {
            block.insert("key_file".into(), json!(f.to_string_lossy()));
        }
        match &a.phase {
            ApiPhase::KeyInvalid(e) | ApiPhase::Failed(e) => {
                block.insert("error".into(), json!(e));
            }
            _ => {}
        }
        Value::Object(block)
    }

    /// `headlessApiDescribe`.
    fn describe(&self) -> String {
        let a = self.api.lock().expect("api state");
        let key = a
            .key_file
            .as_ref()
            .map_or_else(|| "the settings".to_owned(), |f| f.display().to_string());
        format!("source {}, key from {key}", a.source)
    }
}

/// `headlessApiListenText`: "*:P" for every address, "[V6]:P", "V4:P".
pub(crate) fn listen_text(l: SocketAddr) -> String {
    if l.ip().is_unspecified() {
        format!("*:{}", l.port())
    } else {
        l.to_string()
    }
}

/// The API's handler until the engine is up: 503 `starting` (`m_apiReady`), then the router.
pub(super) struct Gate {
    pub(super) router: OnceLock<Arc<Router>>,
}

impl throne_api::Handler for Gate {
    fn handle(
        &self,
        request: Request,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Response> + Send + '_>> {
        Box::pin(async move {
            match self.router.get() {
                Some(router) => router.dispatch(request).await,
                None => Response::error(503, "starting", "Throne is starting"),
            }
        })
    }
}

/// `headlessApiThroneAnswers`: a Throne API speaks first, exactly its server hello.
async fn throne_answers(addr: SocketAddr) -> bool {
    use tokio::io::AsyncReadExt;
    let target = if addr.ip().is_unspecified() {
        SocketAddr::from(([127, 0, 0, 1], addr.port()))
    } else {
        addr
    };
    let probe = async {
        let mut s = tokio::net::TcpStream::connect(target).await.ok()?;
        let mut hello = [0u8; throne_api::protocol::RANDOM_SIZE];
        s.read_exact(&mut hello).await.ok()
    };
    tokio::time::timeout(Duration::from_secs(1), probe)
        .await
        .ok()
        .flatten()
        .is_some()
}

/// `headlessApiPortFree`.
fn port_free(addr: SocketAddr) -> bool {
    std::net::TcpListener::bind(addr).is_ok()
}

/// `kHeadlessApiRetryAttempts`, `kHeadlessApiRetryIntervalMs`, `kHeadlessApiQuietRetryMs`.
const BIND_RETRY_ATTEMPTS: u32 = 30;
const BIND_RETRY_EVERY: Duration = Duration::from_secs(1);
const QUIET_RETRY_EVERY: Duration = Duration::from_secs(30);

/// What `HeadlessApi::Bind` left.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Bind {
    /// Listening, off, or a failure not retried (ApiStep marked).
    Done,
    /// The default or settings listener failed to bind: retried quietly.
    Quiet,
    /// An explicit address not available yet: retried every second.
    Retry,
}

/// The process.
pub(crate) struct Runtime {
    engine: Engine,
    host: Arc<HostState>,
    router: OnceLock<Arc<Router>>,
    guard: Mutex<ResumeGuard>,
    exit: Mutex<ExitState>,
    /// Bumped by every recorded exit or override, for the main loop.
    exit_seq: watch::Sender<u64>,
    steps: AtomicU8,
    ready: watch::Sender<bool>,
    booted: Instant,
    boot: Mutex<BootTrack>,
    /// `m_runGeneration`: bumped by every connection state change and unexpected core exit.
    generation: AtomicU64,
    /// Bumped by every core state change, for the stable timer.
    core_epoch: AtomicU64,
    core_restarts: AtomicU64,
    transition: Mutex<Option<(ConnectionState, Instant)>>,
    unusable: Mutex<UnusableClock>,
    watchdog: Mutex<Watchdog>,
    shutting_down: AtomicBool,
    retry_timer: AtomicBool,
    #[cfg_attr(not(unix), allow(dead_code))]
    hangup: Hangup,
    /// `SupervisorLink::m_lastStatus`: the STATUS systemd last got.
    last_status: Mutex<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BootPhase {
    Waiting,
    Armed,
    Done,
}

struct BootTrack {
    profile: i64,
    phase: BootPhase,
    /// `m_retryResumeId`: the boot profile a give-up ended before it was dispatched.
    retry_resume: i64,
    /// `m_geoRetriedProfile`.
    geo_retried: i64,
}

/// How SIGHUP is judged (`setHadTty`, `setParentRelaysHangup`); no SIGHUP elsewhere.
#[derive(Debug, Clone, Copy, Default)]
#[cfg_attr(not(unix), allow(dead_code))]
struct Hangup {
    had_tty: bool,
    parent_relays: bool,
}

/// `kSignalFromParent`, `kSignalFromSession`.
#[cfg(unix)]
const FROM_PARENT: u8 = 1;
#[cfg(unix)]
const FROM_SESSION: u8 = 2;

impl Runtime {
    fn router(&self) -> Option<&Arc<Router>> {
        self.router.get()
    }

    fn profile_name(&self, id: i64) -> String {
        let name = self
            .router()
            .and_then(|r| r.db().ok())
            .and_then(|db| db.profile(id).ok().flatten())
            .map(|p| {
                let n = throne_model::subscription::display_name(&p.outbound);
                let n = n.split_whitespace().collect::<Vec<_>>().join(" ");
                if n.is_empty() {
                    format!("profile {}", p.id)
                } else {
                    n
                }
            });
        name.unwrap_or_else(|| {
            if id >= 0 {
                format!("profile {id}")
            } else {
                "a profile".into()
            }
        })
    }

    fn stay_up(&self) -> bool {
        self.guard.lock().expect("guard").stay_up()
    }

    fn exiting(&self) -> bool {
        self.exit.lock().expect("exit").exiting()
    }

    /// `terminate`.
    pub(crate) fn terminate(&self, code: i32, reason: &str) {
        let step = self.exit.lock().expect("exit").terminate(code, reason);
        self.apply_exit_step(step);
    }

    fn apply_exit_step(&self, step: ExitStep) {
        match step {
            ExitStep::Recorded => {
                self.exit_seq.send_modify(|n| *n += 1);
            }
            ExitStep::StopOverride { logged } => {
                if logged {
                    let reason = self.exit.lock().expect("exit").reason().to_owned();
                    self.guard.lock().expect("guard").note_exit(0, &reason);
                    tracing::info!("EXIT 0: {reason} (instead of the restart in progress)");
                }
                self.exit_seq.send_modify(|n| *n += 1);
            }
            ExitStep::Ignored(line) => tracing::info!("{line}"),
            ExitStep::KillCore(line) => {
                tracing::warn!("{line}");
                self.engine.supervisor().kill_for_exit();
            }
        }
    }

    /// `stopSignal`.
    fn stop_signal(&self, name: &str) {
        let step = self.exit.lock().expect("exit").stop_signal(name);
        self.apply_exit_step(step);
    }

    /// `onSignal(SIGHUP)`: a hang-up of the boot's terminal stops; anyone else's SIGHUP restarts.
    #[cfg(unix)]
    fn on_hangup(&self, from: u8) {
        let judged = self.exit.lock().expect("exit").hangup_judged();
        let from_parent = from & FROM_PARENT != 0;
        let from_session = from & FROM_SESSION != 0;
        let hangup = judged
            && self.hangup.had_tty
            && ((from_parent && self.hangup.parent_relays)
                || ((from_session || from_parent) && tty_gone()));
        if hangup {
            self.terminate(exit_code::OK, "SIGHUP (the terminal hung up)");
        } else if self.exiting() {
            tracing::info!("SIGHUP ignored: already exiting.");
        } else {
            self.terminate(exit_code::RESTART, "SIGHUP");
        }
    }

    /// `RuntimeStatus::mark`.
    fn mark(&self, s: u8) {
        let before = self.steps.fetch_or(s, Ordering::SeqCst);
        if before & step::ALL != step::ALL && (before | s) & step::ALL == step::ALL {
            let summary = self.summary_blocking();
            tracing::info!(
                "Ready {} ms after launch: {summary}",
                self.booted.elapsed().as_millis()
            );
            crate::sd_notify::ready(&summary);
            *self.last_status.lock().expect("status") = summary;
            let _ = self.ready.send(true);
        }
    }

    fn is_ready(&self) -> bool {
        self.steps.load(Ordering::SeqCst) & step::ALL == step::ALL
    }

    /// `coreUsable`.
    fn core_usable(&self) -> bool {
        self.engine.core_state() == CoreState::Connected
    }

    /// `RuntimeStatus::summary`, without awaiting the engine's lock (names come from the last target).
    fn summary_blocking(&self) -> String {
        let state = self.engine.state();
        let target = self
            .router()
            .map_or(-1, |r| r.last_target.load(Ordering::Relaxed));
        let degraded = self.router().and_then(|r| r.degraded_now());
        runtime::summary(&runtime::SummaryInput {
            shutting_down: self.shutting_down.load(Ordering::SeqCst),
            ready: self.is_ready(),
            gave_up: self.engine.core_state() == CoreState::GaveUp,
            core_usable: self.core_usable(),
            failures: self.engine.supervisor().consecutive_failures(),
            state: Some(state),
            name: if state == ConnectionState::Idle {
                String::new()
            } else {
                self.profile_name(target)
            },
            tun: self.engine.tun(),
            degraded: degraded.map(str::to_owned),
        })
    }

    /// `RuntimeStatus::stuckSeconds`.
    fn stuck_s(&self) -> u64 {
        let Some((state, since)) = *self.transition.lock().expect("transition") else {
            return 0;
        };
        let limit = if state == ConnectionState::Connecting {
            Duration::from_secs(90)
        } else {
            Duration::from_secs(45)
        };
        since
            .elapsed()
            .saturating_sub(limit)
            .as_millis()
            .div_ceil(1000) as u64
    }

    fn transition_ms(&self, which: ConnectionState) -> Duration {
        match *self.transition.lock().expect("transition") {
            Some((state, since)) if state == which => since.elapsed().max(Duration::from_millis(1)),
            _ => Duration::ZERO,
        }
    }

    /// `HeadlessRuntime::health`: the status with the health fields, `previous_exit`, the API block and `tun_running`.
    pub(crate) async fn health(&self) -> Value {
        let Some(router) = self.router() else {
            return json!({
                "ok": false, "mode": "headless", "ready": false, "state": "starting",
                "pid": std::process::id(), "uptime_s": self.booted.elapsed().as_secs(),
                "version": "1.4.5", "headless_dialogs": HEADLESS_DIALOGS.load(Ordering::Relaxed),
            });
        };
        let mut reply = router.status_json().await;
        let stuck = self.stuck_s();
        let running = self.engine.running_profile().await.is_some();
        let ok = !self.shutting_down.load(Ordering::SeqCst)
            && self.is_ready()
            && self.core_usable()
            && stuck == 0
            && crate::kill_switch::healthy(&self.engine.kill_switch().status())
            && self.engine.core_state() != CoreState::GaveUp;
        let previous_exit = self.guard.lock().expect("guard").previous_exit().clone();
        if let Value::Object(o) = &mut reply {
            for (k, v) in [
                ("ok", json!(ok)),
                ("mode", json!("headless")),
                ("ready", json!(self.is_ready())),
                ("pid", json!(std::process::id())),
                ("uptime_s", json!(self.booted.elapsed().as_secs())),
                ("stuck_s", json!(stuck)),
                (
                    "core_restarts",
                    json!(self.core_restarts.load(Ordering::SeqCst)),
                ),
                (
                    "previous_crash",
                    json!(crate::logfile::previous_session_crashed()),
                ),
                (
                    "headless_dialogs",
                    json!(HEADLESS_DIALOGS.load(Ordering::Relaxed)),
                ),
                (
                    "previous_exit",
                    if previous_exit.is_empty() {
                        Value::Null
                    } else {
                        Value::Object(previous_exit)
                    },
                ),
                ("api", self.host.api_block()),
                ("tun_running", json!(running && self.engine.tun())),
            ] {
                o.insert(k.into(), v);
            }
        }
        reply
    }

    /// `noteSurvived`.
    fn note_survived(&self, profile: i64) {
        let mut g = self.guard.lock().expect("guard");
        let was = g.suppressed();
        g.survived(profile);
        g.lift_suppression(profile);
        if was && !g.suppressed() {
            self.host.resume_suppressed.store(false, Ordering::SeqCst);
        }
    }

    /// `noteProfileStarted`.
    fn note_profile_started(&self, profile: i64) {
        let mut g = self.guard.lock().expect("guard");
        if !g.suppressed() {
            return;
        }
        g.lift_suppression(profile);
        if !g.suppressed() {
            self.host.resume_suppressed.store(false, Ordering::SeqCst);
        }
    }

    /// `onCoreGaveUp`: exit 70, or in stay-up mode stay up for the API and retry the core every 5 minutes.
    fn on_core_gave_up(self: &Arc<Self>, reason: &str) {
        if !self.stay_up() {
            self.terminate(
                exit_code::CORE_GAVE_UP,
                &format!("the core gave up: {reason}"),
            );
            return;
        }
        if self.exiting() {
            return;
        }
        let unstable = self.guard.lock().expect("guard").unstable_boots();
        tracing::error!(
            "[Core] {reason}; staying up so the API stays reachable (the last {unstable} boots never got a working core); retrying the core every {} min",
            runtime::STAY_UP_RETRY.as_secs() / 60
        );
        // Readiness does not wait for a core that may never come.
        self.mark(step::CORE | step::RESUME);
        self.start_retry_timer();
    }

    fn start_retry_timer(self: &Arc<Self>) {
        if self.retry_timer.swap(true, Ordering::SeqCst) {
            return;
        }
        let rt = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(runtime::STAY_UP_RETRY).await;
                if !rt.retry_timer.load(Ordering::SeqCst) || rt.exiting() {
                    return;
                }
                if rt.engine.core_state() != CoreState::GaveUp {
                    continue;
                }
                tracing::info!(
                    "[Core] Starting the core again (retried every {} min while it gives up).",
                    runtime::STAY_UP_RETRY.as_secs() / 60
                );
                let resume = {
                    let mut b = rt.boot.lock().expect("boot");
                    if b.retry_resume >= 0 {
                        b.phase = BootPhase::Waiting;
                        Some(b.retry_resume)
                    } else {
                        None
                    }
                };
                rt.engine.restart_core(resume).await;
            }
        });
    }

    /// `evaluateWatchdog`.
    async fn evaluate_watchdog(&self) {
        if self.exiting() {
            return;
        }
        let connecting = self.transition_ms(ConnectionState::Connecting);
        let stopping = self.transition_ms(ConnectionState::Stopping);
        let core = self.engine.core_state();
        let settled = matches!(core, CoreState::GaveUp | CoreState::ShuttingDown);
        let unusable = self
            .unusable
            .lock()
            .expect("unusable")
            .sample(settled || self.core_usable(), Instant::now());
        let action = self.watchdog.lock().expect("watchdog").tick(
            connecting,
            stopping,
            unusable,
            self.stay_up(),
        );
        let (stuck, reset) = match action {
            WatchdogAction::Nothing => return,
            WatchdogAction::Exit(s) => (s, false),
            WatchdogAction::ResetCore(s) => (s, true),
        };
        let target = self
            .router()
            .map_or(-1, |r| r.last_target.load(Ordering::Relaxed));
        let name = match stuck {
            runtime::Stuck::Stopping(_) => {
                let running = self.engine.running_profile().await;
                self.profile_name(running.unwrap_or(target))
            }
            _ => self.profile_name(target),
        };
        let reason = stuck.reason(&name);
        if !reset {
            self.terminate(stuck.code(), &reason);
            return;
        }
        tracing::error!("[Watchdog] {reason}; staying up (stay-up mode), resetting the core");
        self.mark(step::CORE | step::RESUME);
        let running = self.engine.running_profile().await;
        self.engine.restart_core(running).await;
    }

    /// The boot resume's bookkeeping from the engine's notices (`attach`'s connections).
    fn on_notice(self: &Arc<Self>, n: &Notice) {
        match n {
            Notice::CoreStarted(resume) => {
                // The fallback arm: the boot start is dispatched once the core is up.
                let mut b = self.boot.lock().expect("boot");
                if b.phase == BootPhase::Waiting && *resume == Some(b.profile) {
                    b.phase = BootPhase::Armed;
                    self.guard.lock().expect("guard").arm(b.profile);
                }
                drop(b);
                self.mark(step::CORE | step::RESUME);
            }
            Notice::CoreExited(running) => {
                self.generation.fetch_add(1, Ordering::SeqCst);
                let b = self.boot.lock().expect("boot");
                let mut g = self.guard.lock().expect("guard");
                if b.phase == BootPhase::Armed || (b.profile >= 0 && *running == Some(b.profile)) {
                    g.strike();
                } else {
                    g.disarm();
                }
            }
            Notice::ResumeDeclined => {
                self.boot.lock().expect("boot").retry_resume = -1;
            }
            Notice::State(state) => {
                self.generation.fetch_add(1, Ordering::SeqCst);
                *self.transition.lock().expect("transition") = matches!(
                    state,
                    ConnectionState::Connecting | ConnectionState::Stopping
                )
                .then(|| (*state, Instant::now()));
                if *state == ConnectionState::Running {
                    let rt = self.clone();
                    let generation = self.generation.load(Ordering::SeqCst);
                    tokio::spawn(async move {
                        let Some(profile) = rt.engine.running_profile().await else {
                            return;
                        };
                        tokio::time::sleep(SURVIVE).await;
                        if rt.generation.load(Ordering::SeqCst) == generation {
                            rt.note_survived(profile);
                        }
                    });
                }
            }
            Notice::StartFinished(id, outcome) => self.on_start_finished(*id, outcome),
            Notice::CoreGaveUp(reason) => self.on_core_gave_up(reason),
            _ => {}
        }
    }

    fn on_start_finished(self: &Arc<Self>, id: i64, outcome: &StartOutcome) {
        if *outcome == StartOutcome::Started {
            self.note_profile_started(id);
            let mut b = self.boot.lock().expect("boot");
            b.retry_resume = -1;
            b.geo_retried = -1;
        }
        // The exit's note settles the arm; an outcome the teardown delivers must not disarm what a 70/71 kept.
        if self.exiting() {
            return;
        }
        let mut b = self.boot.lock().expect("boot");
        if b.profile != id || !matches!(b.phase, BootPhase::Waiting | BootPhase::Armed) {
            return;
        }
        // A give-up ended the boot start before it was dispatched, so the profile cannot be the cause.
        if matches!(outcome, StartOutcome::CoreUnavailable(_)) && b.phase == BootPhase::Waiting {
            b.retry_resume = id;
        }
        let was = std::mem::replace(&mut b.phase, BootPhase::Done);
        drop(b);
        if was != BootPhase::Armed {
            return;
        }
        if *outcome != StartOutcome::Started {
            // The core died under the Start RPC; its exit report usually lands after this.
            let core_died =
                matches!(outcome, StartOutcome::CoreUnavailable(_)) && !self.core_usable();
            let mut g = self.guard.lock().expect("guard");
            if core_died {
                g.strike();
            } else {
                g.disarm();
            }
            return;
        }
        let rt = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(SURVIVE).await;
            if !rt.guard.lock().expect("guard").armed() {
                return;
            }
            let running = rt.engine.running_profile().await;
            if running == Some(id) && rt.engine.state() == ConnectionState::Running {
                rt.note_survived(id);
            } else {
                rt.guard.lock().expect("guard").disarm();
            }
        });
    }

    /// The core state changes: the stable timer (`markStable` after 60 s connected), the restart count and the
    /// unusable clock.
    fn watch_core(self: &Arc<Self>) {
        let mut core = self.engine.supervisor().state_watch();
        let rt = self.clone();
        tokio::spawn(async move {
            let mut started_once = *core.borrow_and_update() != CoreState::NotStarted;
            while core.changed().await.is_ok() {
                let state = *core.borrow_and_update();
                let epoch = rt.core_epoch.fetch_add(1, Ordering::SeqCst) + 1;
                rt.unusable.lock().expect("unusable").state_changed();
                // `restartCount`: every core started after the first, whether or not it connected.
                if state == CoreState::Starting {
                    if started_once {
                        rt.core_restarts.fetch_add(1, Ordering::SeqCst);
                    }
                    started_once = true;
                }
                if state != CoreState::Connected {
                    continue;
                }
                let rt = rt.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(SURVIVE).await;
                    if rt.core_epoch.load(Ordering::SeqCst) != epoch
                        || rt.engine.core_state() != CoreState::Connected
                    {
                        return;
                    }
                    let was_staying_up = rt.stay_up();
                    rt.guard.lock().expect("guard").mark_stable();
                    if was_staying_up {
                        rt.retry_timer.store(false, Ordering::SeqCst);
                        tracing::info!(
                            "[Core] The core stayed connected for {} s; a core give-up exits {} again.",
                            SURVIVE.as_secs(),
                            exit_code::CORE_GAVE_UP
                        );
                    }
                });
            }
        });
    }
}

/// `headlessRuntimeTtyGone`: the controlling terminal of a hung-up session can no longer be opened.
#[cfg(unix)]
fn tty_gone() -> bool {
    use std::os::unix::fs::OpenOptionsExt;
    match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open("/dev/tty")
    {
        Ok(_) => false,
        Err(e) => matches!(e.raw_os_error(), Some(libc::ENXIO) | Some(libc::EIO)),
    }
}

/// SIGHUP with its sender (`Bootstrap::InstallTerminationHandlers` with `hangup`): a SA_SIGINFO handler writes
/// the sender's kind to a pipe, read on a thread.
#[cfg(unix)]
#[allow(unsafe_code)] // A SA_SIGINFO handler and its self-pipe: plain libc calls on owned descriptors and locals.
mod hup {
    use std::sync::atomic::{AtomicI32, Ordering};

    static PIPE_W: AtomicI32 = AtomicI32::new(-1);
    static BOOT_PARENT: AtomicI32 = AtomicI32::new(0);
    static BOOT_SESSION: AtomicI32 = AtomicI32::new(0);

    extern "C" fn on_hup(_: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
        let fd = PIPE_W.load(Ordering::Relaxed);
        if fd < 0 || info.is_null() {
            return;
        }
        // SAFETY: the kernel hands a valid siginfo_t to a SA_SIGINFO handler.
        let (sender, code) = unsafe { ((*info).si_pid(), (*info).si_code) };
        let mut flags = 0u8;
        if sender > 0 && sender == BOOT_PARENT.load(Ordering::Relaxed) {
            flags |= super::FROM_PARENT;
        }
        // The kernel's hang-up carries si_pid 0; a shell of our session relays it to its jobs.
        let session = BOOT_SESSION.load(Ordering::Relaxed);
        // SAFETY: getsid is async-signal-safe.
        let from_session = sender == 0
            || (sender > 0 && (sender == session || unsafe { libc::getsid(sender) } == session));
        #[cfg(target_os = "linux")]
        let from_session = from_session || code == libc::SI_KERNEL;
        #[cfg(not(target_os = "linux"))]
        let _ = code;
        if from_session {
            flags |= super::FROM_SESSION;
        }
        // SAFETY: write is async-signal-safe; errno is saved around it.
        unsafe {
            #[cfg(target_os = "linux")]
            let errno = libc::__errno_location();
            #[cfg(not(target_os = "linux"))]
            let errno = libc::__error();
            let saved = *errno;
            libc::write(fd, (&raw const flags).cast(), 1);
            *errno = saved;
        }
    }

    /// Installs the handler; the receiver gets each SIGHUP's sender flags.
    pub fn install() -> Option<tokio::sync::mpsc::UnboundedReceiver<u8>> {
        let mut fds = [0i32; 2];
        // SAFETY: plain syscalls on owned descriptors.
        unsafe {
            if libc::pipe(fds.as_mut_ptr()) != 0 {
                return None;
            }
            for fd in fds {
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
            BOOT_PARENT.store(libc::getppid(), Ordering::Relaxed);
            BOOT_SESSION.store(libc::getsid(0), Ordering::Relaxed);
            PIPE_W.store(fds[1], Ordering::Relaxed);
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = on_hup as *const () as usize;
            action.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
            libc::sigemptyset(&mut action.sa_mask);
            if libc::sigaction(libc::SIGHUP, &action, std::ptr::null_mut()) != 0 {
                return None;
            }
        }
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let read_fd = fds[0];
        std::thread::spawn(move || {
            let mut byte = 0u8;
            loop {
                // SAFETY: reads one byte into a local.
                let n = unsafe { libc::read(read_fd, (&raw mut byte).cast(), 1) };
                if n == 1 {
                    if tx.send(byte).is_err() {
                        return;
                    }
                } else if n == 0
                    || std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted
                {
                    return;
                }
            }
        });
        Some(rx)
    }

    /// `Bootstrap::ProcessName(bootParentPid)` is one that gives us a pty of its own and relays the terminal's
    /// hang-up (sudo, su, doas, run0, script).
    pub fn parent_relays_hangup() -> bool {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: getppid has no preconditions.
            let parent = unsafe { libc::getppid() };
            std::fs::read_to_string(format!("/proc/{parent}/comm"))
                .is_ok_and(|n| ["sudo", "su", "doas", "run0", "script"].contains(&n.trim()))
        }
        #[cfg(not(target_os = "linux"))]
        false
    }

    /// `headlessMainHasTty`.
    pub fn has_tty() -> bool {
        !super::tty_gone()
            && std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/tty")
                .is_ok()
    }
}

/// The boot start (`HeadlessRuntime::bootStart`): the guard settles the previous boot, then the remembered
/// profile resumes unless it is suppressed.
fn boot_start(
    db: &throne_db::Database,
    resume: bool,
    guard: &mut ResumeGuard,
) -> (Option<i64>, bool) {
    guard.settle_previous();
    if guard.stay_up() {
        tracing::warn!(
            "[Core] The last {} boots never had a core connected for {} s, so this one does not exit {} when the core gives up: it stays up (degraded core_gave_up) for the API and retries the core every {} min.",
            guard.unstable_boots(),
            SURVIVE.as_secs(),
            exit_code::CORE_GAVE_UP,
            runtime::STAY_UP_RETRY.as_secs() / 60
        );
    }
    let remembered = db.settings().map_or(-1, |s| s.remember_id);
    if !resume {
        tracing::info!(
            "[Resume] Off (--no-resume or THRONE_RESUME); the core starts with no profile."
        );
        return (None, false);
    }
    if remembered < 0 {
        tracing::info!("[Resume] No profile to resume.");
        return (None, false);
    }
    let Some(profile) = db.profile(remembered).ok().flatten() else {
        tracing::info!(
            "[Resume] Profile {remembered} no longer exists; the core starts with no profile."
        );
        return (None, false);
    };
    let id = guard.decide(remembered);
    let suppressed = guard.suppressed();
    if id < 0 {
        return (None, suppressed);
    }
    let name = throne_model::subscription::display_name(&profile.outbound);
    tracing::info!(
        "[Resume] Resuming profile {id}{} once the core is up.",
        if name.is_empty() {
            String::new()
        } else {
            format!(" ({name})")
        }
    );
    (Some(id), suppressed)
}

/// Runs headless until an exit; the exit code (75: restart).
pub async fn run(
    core: CoreLaunch,
    data_dir: PathBuf,
    api: ApiOptions,
    resume: bool,
    no_kill_switch: bool,
) -> Result<i32> {
    let ApiOptions {
        listen,
        admin_lan,
        key: api_key,
        key_error,
        allow,
        source,
        explicit,
    } = api;
    let booted = Instant::now();
    let db_path = data_dir.join("throne.db");
    // `GetBasePath()`: where the core's Xray reads geoip.dat and geosite.dat (`XRAY_LOCATION_ASSET`).
    let assets_dir = core.asset_dir.clone();
    let (key, key_path) = match api_key {
        ApiKey::File(key, path) => (key, Some(path)),
        ApiKey::Settings(key) => (key, None),
        // Only made when the API listens.
        ApiKey::DefaultFile if listen.is_none() => ([0; 32], None),
        ApiKey::DefaultFile => (
            super::load_or_create_key(&data_dir)?,
            Some(data_dir.join("api.key")),
        ),
    };
    let host = Arc::new(HostState {
        headless: true,
        resume_suppressed: AtomicBool::new(false),
        api: Mutex::new(ApiState {
            enabled: listen.is_some() || key_error.is_some(),
            source,
            key_file: key_path.clone(),
            listen,
            phase: match &key_error {
                Some(e) => ApiPhase::KeyInvalid(e.clone()),
                None => ApiPhase::Off,
            },
        }),
    });
    #[cfg(unix)]
    let hangup = Hangup {
        had_tty: hup::has_tty(),
        parent_relays: hup::parent_relays_hangup(),
    };
    #[cfg(not(unix))]
    let hangup = Hangup::default();
    #[cfg(unix)]
    let mut hup_rx = hup::install();

    // `HeadlessApi::Bind`: bound before the engine, answering 503 starting until it is up.
    let gate = Arc::new(Gate {
        router: OnceLock::new(),
    });
    let (server_stop, server_stop_rx) = watch::channel(false);
    let config = ServerConfig {
        key,
        admin_lan,
        allow,
        log: Some(Arc::new(show_log)),
    };
    let mut first_listener = None;
    let bind = match listen {
        None => {
            if key_error.is_none() {
                tracing::info!("[API] Off (source {source})");
            }
            Bind::Done
        }
        Some(addr) => match tokio::net::TcpListener::bind(addr).await {
            Ok(l) => {
                first_listener = Some(l);
                Bind::Done
            }
            Err(e) => {
                let text = listen_text(addr);
                let describe = host.describe();
                host.set_phase(ApiPhase::Failed(e.to_string()));
                if !explicit {
                    if e.kind() == std::io::ErrorKind::AddrInUse && throne_answers(addr).await {
                        tracing::warn!(
                            "[API] Not listening on {text} ({describe}): another Throne instance's API holds it; give this one --api-listen PORT (or THRONE_API_LISTEN)"
                        );
                        Bind::Done
                    } else {
                        tracing::warn!(
                            "[API] Not listening on {text} ({describe}): {e}; retrying quietly every {} s. --api-listen PORT (or THRONE_API_LISTEN) picks another port",
                            QUIET_RETRY_EVERY.as_secs()
                        );
                        Bind::Quiet
                    }
                } else if e.kind() == std::io::ErrorKind::AddrNotAvailable {
                    host.set_phase(ApiPhase::Retrying);
                    tracing::warn!(
                        "[API] {text} is not available yet; retrying for {BIND_RETRY_ATTEMPTS} s"
                    );
                    Bind::Retry
                } else {
                    tracing::error!("[API] Cannot listen on {text} ({describe}): {e}");
                    tracing::error!(
                        "EXIT {}: the Throne API listener could not start",
                        exit_code::CONFIG
                    );
                    return Ok(exit_code::CONFIG);
                }
            }
        },
    };
    let mut server: Option<tokio::task::JoinHandle<()>> = None;
    let serve = {
        let (gate, config, stop, host) = (
            gate.clone(),
            config.clone(),
            server_stop_rx.clone(),
            host.clone(),
        );
        move |listener: tokio::net::TcpListener, addr: SocketAddr| {
            host.set_phase(ApiPhase::Listening(addr));
            throne_engine::killswitch::set_api_port(super::guard_api_port(addr));
            tokio::spawn(throne_api::serve(
                listener,
                config.clone(),
                gate.clone(),
                stop.clone(),
            ))
        }
    };
    if let Some(l) = first_listener {
        let addr = l.local_addr().unwrap_or_else(|_| listen.expect("listen"));
        tracing::info!("[API] Listening on {addr}");
        crate::logbuf::push(&format!("[API] Listening on {addr}"));
        server = Some(serve(l, addr));
    }

    crate::stats_guard::startup(&data_dir);
    let db = throne_db::Database::open(&db_path)?;
    let config_dir = data_dir.clone();
    let mut guard = ResumeGuard::load(&config_dir);
    let (boot_profile, suppressed) = boot_start(&db, resume, &mut guard);
    host.resume_suppressed.store(suppressed, Ordering::SeqCst);
    let remembered_tun = db
        .setting("tun_mode_enabled")
        .ok()
        .flatten()
        .is_some_and(|v| v == "true" || v == "1");
    drop(db);
    // `SetUnattendedFetch(true)`: starts and tests that hit missing geo files download them.
    crate::geo_assets::UNATTENDED_FETCH.store(true, Ordering::SeqCst);
    let _ = crate::geo_assets::PATHS.set((db_path.clone(), assets_dir.clone()));
    let builder = Arc::new(DbBuilder::new(db_path.clone()).headless());
    let engine = Engine::new(core, builder, boot_profile);
    engine.set_tun_required(true);
    engine.set_unattended(true);
    {
        let (vpn, events) = crate::vpn_auth::install(&engine, db_path.clone());
        crate::vpn_auth::run_headless_policy(vpn, events);
    }
    engine.restore_modes(remembered_tun, false);
    crate::net::register(&engine);
    let mut log = engine.subscribe();
    let mut notices = engine.subscribe();
    // `EngineHost::construct`: the override, the API port, then the first apply.
    {
        let ks = engine.kill_switch();
        ks.set_override(no_kill_switch);
        let setting = throne_db::Database::open(&db_path)
            .ok()
            .and_then(|db| db.settings().ok())
            .is_some_and(|s| s.kill_switch);
        if no_kill_switch && setting {
            tracing::warn!(
                "[Kill switch] kill_switch is on, but --no-kill-switch (THRONE_KILL_SWITCH) keeps it off for this run; profiles stay refused until kill_switch is turned off"
            );
        }
        if server.is_none() {
            throne_engine::killswitch::set_api_port(0);
        }
        ks.apply();
    }
    let last_target = crate::session::persist_starts(&engine, db_path.clone());
    let (router, shutdown_rx) = super::new_router(
        engine.clone(),
        db_path.clone(),
        data_dir.clone(),
        assets_dir.clone(),
        listen.map(|a| a.port()),
        resume,
        last_target,
        host.clone(),
    );
    let (exit_seq, mut exit_rx) = watch::channel(0u64);
    let (ready_tx, ready_rx) = watch::channel(false);
    let rt = Arc::new(Runtime {
        engine: engine.clone(),
        host: host.clone(),
        router: OnceLock::new(),
        guard: Mutex::new(guard),
        exit: Mutex::new(ExitState::default()),
        exit_seq,
        steps: AtomicU8::new(0),
        ready: ready_tx,
        booted,
        boot: Mutex::new(BootTrack {
            profile: boot_profile.unwrap_or(-1),
            phase: if boot_profile.is_some() {
                BootPhase::Waiting
            } else {
                BootPhase::Done
            },
            retry_resume: -1,
            geo_retried: -1,
        }),
        generation: AtomicU64::new(0),
        core_epoch: AtomicU64::new(0),
        core_restarts: AtomicU64::new(0),
        transition: Mutex::default(),
        unusable: Mutex::default(),
        watchdog: Mutex::default(),
        shutting_down: AtomicBool::new(false),
        retry_timer: AtomicBool::new(false),
        hangup,
        last_status: Mutex::default(),
    });
    let _ = rt.router.set(router.clone());
    // `m_apiReady`.
    let _ = gate.router.set(router.clone());
    if bind == Bind::Done {
        rt.mark(step::API);
    }
    rt.watch_core();
    {
        let rt = rt.clone();
        tokio::spawn(async move {
            while let Ok(n) = notices.recv().await {
                rt.on_notice(&n);
            }
        });
    }
    // `RuntimeStatus::KillSwitchStep`.
    {
        let (rt, engine) = (rt.clone(), engine.clone());
        tokio::spawn(async move {
            engine.kill_switch().when_settled().await;
            rt.mark(step::KILL_SWITCH);
        });
    }
    match bind {
        // `StartBindRetry`.
        Bind::Retry => {
            let (rt, host, serve) = (rt.clone(), host.clone(), serve.clone());
            let addr = listen.expect("listen");
            let handle = Arc::new(Mutex::new(None));
            let slot = handle.clone();
            tokio::spawn(async move {
                for attempt in 1..=BIND_RETRY_ATTEMPTS {
                    tokio::time::sleep(BIND_RETRY_EVERY).await;
                    if rt.exiting() {
                        return;
                    }
                    match tokio::net::TcpListener::bind(addr).await {
                        Ok(l) => {
                            tracing::info!(
                                "[API] Listening on {} after {attempt} s ({})",
                                listen_text(addr),
                                host.describe()
                            );
                            *slot.lock().expect("server") = Some(serve(l, addr));
                            rt.mark(step::API);
                            return;
                        }
                        Err(e)
                            if e.kind() == std::io::ErrorKind::AddrNotAvailable
                                && attempt < BIND_RETRY_ATTEMPTS => {}
                        Err(e) => {
                            host.set_phase(ApiPhase::Failed(e.to_string()));
                            tracing::error!("[API] Cannot listen on {}: {e}", listen_text(addr));
                            let not_available = e.kind() == std::io::ErrorKind::AddrNotAvailable;
                            rt.terminate(
                                if not_available {
                                    exit_code::FATAL
                                } else {
                                    exit_code::CONFIG
                                },
                                if not_available {
                                    "the Throne API listen address never became available"
                                } else {
                                    "the Throne API listener could not start"
                                },
                            );
                            return;
                        }
                    }
                }
            });
            server = Some(tokio::spawn(async move {
                loop {
                    let h = handle.lock().expect("server").take();
                    if let Some(h) = h {
                        let _ = h.await;
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    if *server_stop_rx.borrow() {
                        return;
                    }
                }
            }));
        }
        // `StartQuietRetry`.
        Bind::Quiet => {
            let (rt, host, serve) = (rt.clone(), host.clone(), serve.clone());
            let addr = listen.expect("listen");
            let handle = Arc::new(Mutex::new(None));
            let slot = handle.clone();
            tokio::spawn(async move {
                let mut free_ticks = 0;
                loop {
                    tokio::time::sleep(QUIET_RETRY_EVERY).await;
                    if rt.exiting() {
                        return;
                    }
                    let text = listen_text(addr);
                    if throne_answers(addr).await {
                        tracing::warn!(
                            "[API] Another Throne instance's API holds {text}; give this one --api-listen PORT (or THRONE_API_LISTEN)"
                        );
                        return;
                    }
                    if !port_free(addr) {
                        free_ticks = 0;
                        continue;
                    }
                    // A port free on one tick only may be another instance's restart gap.
                    free_ticks += 1;
                    if free_ticks < 2 {
                        continue;
                    }
                    match tokio::net::TcpListener::bind(addr).await {
                        Ok(l) => {
                            tracing::info!(
                                "[API] Listening on {text} now that the port is free ({})",
                                host.describe()
                            );
                            *slot.lock().expect("server") = Some(serve(l, addr));
                            return;
                        }
                        Err(_) => free_ticks = 0,
                    }
                }
            });
            server = Some(tokio::spawn(async move {
                loop {
                    let h = handle.lock().expect("server").take();
                    if let Some(h) = h {
                        let _ = h.await;
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    if *server_stop_rx.borrow() {
                        return;
                    }
                }
            }));
        }
        Bind::Done => {}
    }
    super::spawn_periodic(router.clone());
    super::spawn_status_poll(router.clone());
    // The log: core lines, the engine's own lines, kill switch problems.
    {
        let pending = router.restart_pending.clone();
        let host = host.clone();
        let engine = engine.clone();
        let (db_path, assets_dir, rt) = (db_path.clone(), assets_dir.clone(), rt.clone());
        tokio::spawn(async move {
            let mut ks_failed = false;
            while let Ok(n) = log.recv().await {
                match n {
                    Notice::CoreLog(line) => {
                        crate::logbuf::push(&line);
                        tracing::info!("core: {line}");
                    }
                    Notice::CoreGaveUp(reason) => {
                        crate::logbuf::push(&format!("[ERROR] {reason}"));
                        tracing::info!("engine: core gave up: {reason}");
                    }
                    Notice::Log(line) => show_log(&line),
                    // `onKillSwitchStateChanged` → `HeadlessPolicy::killSwitchProblem` on entering Failed.
                    Notice::KillSwitch(status) => {
                        let failed = status.state == throne_engine::killswitch::State::Failed;
                        let entered = failed && !ks_failed;
                        ks_failed = failed;
                        if entered && let Some(line) = crate::kill_switch::headless_problem(&status)
                        {
                            crate::logbuf::push(&line);
                            tracing::warn!("{line}");
                        }
                    }
                    Notice::StartFinished(id, outcome) => {
                        match &outcome {
                            StartOutcome::Started => {
                                // `startCoordinatorWarnTunApiReach`: headless Linux, as a start brings the Tun up.
                                if cfg!(target_os = "linux") && engine.tun() {
                                    warn_tun_api_reach(&host, &db_path);
                                }
                            }
                            // `HandleXrayGeoError` without a prompt; unattended, and the start retried once.
                            StartOutcome::GeoAssetsMissing(error) => {
                                let (rt2, handle) = (rt.clone(), tokio::runtime::Handle::current());
                                let retry: Box<dyn FnOnce() + Send> = Box::new(move || {
                                    handle.spawn(async move {
                                        rt2.retry_after_geo_fetch(id).await;
                                    });
                                });
                                let context = rt.profile_type_and_name(id);
                                crate::geo_assets::handle_unprompted(
                                    error,
                                    &context,
                                    true,
                                    &db_path,
                                    &assets_dir,
                                    Some(retry),
                                    Arc::new(show_log),
                                );
                            }
                            _ => {}
                        }
                        tracing::info!("engine: StartFinished({id}, {outcome:?})");
                    }
                    other => {
                        // A start or stop applies whatever was pending.
                        if matches!(other, Notice::Running(_)) {
                            pending.store(false, Ordering::SeqCst);
                        }
                        tracing::info!("engine: {other:?}");
                    }
                }
            }
        });
    }
    // `HeadlessInstance::Install`: HEALTH, HELLO and refused links on the instance socket.
    let instance_socket = {
        let wd = data_dir
            .parent()
            .map_or_else(|| data_dir.clone(), Path::to_path_buf);
        crate::host_presence::publish(&crate::paths::clean_path(&wd));
        let rt = rt.clone();
        crate::headless_instance::serve(&tokio::runtime::Handle::current(), &wd, move || {
            let rt = rt.clone();
            async move { rt.health().await }
        })
    };
    // `beforeExec`: SupervisorLink, the 20 s readiness warning, the watchdog and the live STATUS.
    crate::sd_notify::start(ready_rx);
    {
        let rt = rt.clone();
        tokio::spawn(async move {
            tokio::time::sleep(runtime::READY_WARN).await;
            if rt.is_ready() || rt.exiting() {
                return;
            }
            tracing::warn!(
                "Not ready after {} s; waiting for: {}",
                runtime::READY_WARN.as_secs(),
                runtime::pending_steps(rt.steps.load(Ordering::SeqCst)).join(", ")
            );
        });
    }
    {
        let rt = rt.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(runtime::WATCHDOG_TICK).await;
                rt.evaluate_watchdog().await;
            }
        });
    }
    {
        // `onSummary`: STATUS= on every change, until the teardown sends STOPPING.
        let rt = rt.clone();
        tokio::spawn(async move {
            let mut last = rt.summary_blocking();
            loop {
                tokio::time::sleep(Duration::from_millis(500)).await;
                if rt.shutting_down.load(Ordering::SeqCst) {
                    return;
                }
                let now = rt.summary_blocking();
                if now == last {
                    continue;
                }
                last = now.clone();
                let mut sent = rt.last_status.lock().expect("status");
                if *sent != now {
                    crate::sd_notify::status(&now);
                    *sent = now;
                }
            }
        });
    }
    // Signals: SIGTERM and SIGINT stop (a second one kills the core), SIGHUP restarts or, from a hung-up
    // terminal, stops.
    {
        let rt = rt.clone();
        tokio::spawn(async move {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{SignalKind, signal};
                let (Ok(mut term), Ok(mut int)) = (
                    signal(SignalKind::terminate()),
                    signal(SignalKind::interrupt()),
                ) else {
                    return;
                };
                loop {
                    tokio::select! {
                        _ = term.recv() => rt.stop_signal("SIGTERM"),
                        _ = int.recv() => rt.stop_signal("SIGINT"),
                        from = async {
                            match hup_rx.as_mut() {
                                Some(r) => r.recv().await,
                                None => std::future::pending().await,
                            }
                        } => if let Some(from) = from {
                            rt.on_hangup(from);
                        },
                    }
                }
            }
            #[cfg(not(unix))]
            loop {
                if tokio::signal::ctrl_c().await.is_err() {
                    return;
                }
                rt.stop_signal(
                    "stop request (Ctrl+C, closing the console, signing out or taskkill)",
                );
            }
        });
    }
    // `POST /v1/shutdown`, `/v1/restart` and a restore's restart (`HeadlessPolicy::exitProgram`).
    {
        let (rt, router) = (rt.clone(), router.clone());
        let mut stop = shutdown_rx.clone();
        tokio::spawn(async move {
            // The teardown's own shutdown is no request.
            if stop.wait_for(|s| *s).await.is_err() || rt.exiting() {
                return;
            }
            if router.restart.load(Ordering::SeqCst) {
                rt.terminate(exit_code::RESTART, "restart requested");
            } else {
                rt.terminate(exit_code::OK, "shutdown requested");
            }
        });
    }
    // `runTerminate`.
    let _ = exit_rx.wait_for(|_| rt.exiting()).await;
    let (code, reason) = rt
        .exit
        .lock()
        .expect("exit")
        .begin_teardown()
        .unwrap_or((exit_code::OK, String::new()));
    rt.retry_timer.store(false, Ordering::SeqCst);
    rt.guard.lock().expect("guard").note_exit(code, &reason);
    let (warn, line) = runtime::exit_line(code, &reason);
    if warn {
        tracing::warn!("{line}");
    } else {
        tracing::info!("{line}");
    }
    let message = if code == exit_code::RESTART {
        "Exiting to be restarted."
    } else {
        "Exiting."
    };
    crate::logbuf::push(message);
    rt.shutting_down.store(true, Ordering::SeqCst);
    crate::headless_instance::remove(instance_socket);
    // `SupervisorLink::onStopping`: an exec restart keeps the unit up (RELOADING); any other exit stops it, a restart
    // through the unit's Restart= included.
    if code == exit_code::RESTART && crate::restart::in_place() {
        crate::sd_notify::reloading("Restarting", rt.is_ready());
    } else {
        crate::sd_notify::stopping("Stopping");
    }
    let _ = router.shutdown.send(true);
    engine.shutdown().await;
    // `Server::shutdown`: the listener stops, replies already queued are written (1 s at most).
    let _ = server_stop.send(true);
    if let Some(s) = server {
        let _ = s.await;
    }
    // A stop that overrode the restart during the teardown.
    Ok(rt.exit.lock().expect("exit").exit_code(code))
}

impl Runtime {
    fn profile_type_and_name(&self, id: i64) -> String {
        self.router()
            .and_then(|r| r.db().ok())
            .and_then(|db| db.profile(id).ok().flatten())
            .map_or_else(
                || "a tested profile".to_owned(),
                |p| throne_model::endpoint::display_type_and_name(&p),
            )
    }

    /// `retryAfterGeoFetch`: once per profile, while nothing else started meanwhile.
    async fn retry_after_geo_fetch(&self, id: i64) {
        {
            let mut b = self.boot.lock().expect("boot");
            if std::mem::replace(&mut b.geo_retried, id) == id {
                return;
            }
        }
        let target = self
            .router()
            .map_or(-1, |r| r.last_target.load(Ordering::Relaxed));
        if self.exiting() || self.engine.state() != ConnectionState::Idle || target != id {
            return;
        }
        show_log(&format!(
            "Geo assets installed; starting profile {id} again."
        ));
        let _ = self.engine.start(id).await;
    }
}

/// `startCoordinatorWarnTunApiReach`: once per boot each, the Tun settings that cut API clients off.
fn warn_tun_api_reach(host: &HostState, db_path: &Path) {
    static WARNED_REDIRECT: AtomicBool = AtomicBool::new(false);
    static WARNED_IPV6: AtomicBool = AtomicBool::new(false);
    let addr = match host.api.lock().expect("api state").phase {
        ApiPhase::Listening(a) => a,
        _ => return,
    };
    if addr.ip().is_loopback() {
        return;
    }
    let Ok(db) = throne_db::Database::open(db_path) else {
        return;
    };
    let s = crate::assemble::settings(&db);
    if !s.vpn_auto_redirect && !WARNED_REDIRECT.swap(true, Ordering::SeqCst) {
        tracing::warn!(
            "[Tun] replies to API clients outside the bypassed address ranges go into the tunnel; remote API clients may lose the connection. From this host: thronectl tun off (after eval \"$(Throne --headless --print-connection)\"), or restart with --no-resume"
        );
    }
    // A wildcard listener accepts IPv6 only when bound to [::] (a dual-stack listener).
    let accepts_ipv6 = addr.is_ipv6();
    if s.vpn_strict_route
        && !s.vpn_ipv6
        && accepts_ipv6
        && !WARNED_IPV6.swap(true, Ordering::SeqCst)
    {
        tracing::warn!(
            "[Tun] strict route without Tun IPv6 drops IPv6 API clients while Tun runs; set tun_ipv6 or listen on IPv4"
        );
    }
}
