//! The runtime: ThroneCore supervision ([`supervisor`]) and the connection lifecycle of Throne 1.4.5's
//! `Engine::StartCoordinator` / `ConnectionManager` (`src/engine/connection`): one profile runs at a time,
//! a start replaces the running one, and a profile running when the core died starts again on the next core.
//!
//! The engine does not build configs itself: the app hands it a [`Builder`], so the engine stays free of the
//! database and the generator.

pub mod connections;
pub mod killswitch;
pub mod selector;
pub mod supervisor;
pub mod traffic;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use throne_ipc::{CoreClient, CoreLaunch, LogLine};
use throne_proto as pb;
use tokio::sync::{Mutex, broadcast, watch};

pub use connections::{AppDelta, Connection};
pub use killswitch::{GuardInputs, KillSwitch};
pub use selector::{Prepare, SelectorInfo, SelectorView};
pub use supervisor::{Capabilities, CoreState, Supervisor};
pub use traffic::{Deltas, LiveRates, TrafficGroup};

/// `Engine::ConnectionState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    Idle,
    Connecting,
    Running,
    Stopping,
}

/// `Engine::StartOutcome`, with the core's or the builder's message where 1.4.5 shows one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartOutcome {
    Started,
    NotFound,
    GroupUnavailable,
    CoreUnavailable(String),
    BuildFailed(String),
    /// Another start or stop is in flight: "Another profile is starting..." / "...stopping...".
    Busy(String),
    /// A newer start or a user stop replaced this one before it ran.
    Superseded,
    TunFailed(String),
    StrictRouteUnavailable(String),
    StartFailed(String),
    Exiting,
    /// The kill switch is on but not working (`KillSwitchInactive`): its `failureText`.
    KillSwitchInactive(String),
    /// The kill switch could not allow the profile's extra core (`ExtraCoreBlocked`).
    ExtraCoreBlocked,
    /// The Xray config needs geoip.dat / geosite.dat files that are missing or lack a category
    /// (`GeoAssetsMissing`): the core's error.
    GeoAssetsMissing(String),
}

impl StartOutcome {
    /// The API's error code (`startFailure` in `src/api/remote/Router.cpp`).
    pub fn code(&self) -> &'static str {
        match self {
            Self::Started => "",
            Self::NotFound => "not_found",
            Self::GroupUnavailable => "group_archived",
            Self::CoreUnavailable(_) => "core_unavailable",
            Self::BuildFailed(_) => "build_failed",
            Self::Busy(_) => "busy",
            Self::Superseded => "superseded",
            Self::TunFailed(_) => "tun_failed",
            Self::StrictRouteUnavailable(_) => "strict_route_unavailable",
            Self::StartFailed(_) => "start_failed",
            Self::Exiting => "exiting",
            Self::KillSwitchInactive(_) => "kill_switch_inactive",
            Self::ExtraCoreBlocked => "kill_switch_blocked",
            Self::GeoAssetsMissing(_) => "geo_assets_missing",
        }
    }

    /// The title 1.4.5's `failStart` / `startFailed` gives an interactive start's failure.
    pub fn title(&self) -> &'static str {
        match self {
            Self::BuildFailed(_) => "BuildConfig return error",
            Self::StartFailed(_) => "LoadConfig return error",
            _ => "Throne",
        }
    }
}

/// `kLogWindowMs`.
const LOG_WINDOW: Duration = Duration::from_secs(1);
/// Must match the core's line when the extra core dies (`core/internal/process/process.go`).
const EXTRA_CORE_EXITED: &str = "Extra process exited unexpectedly";
/// `slowOperation(SlowOperationKind::Stop, 5000)`.
const SLOW_STOP: Duration = Duration::from_secs(5);

/// The core log's flood cap (`attachProcess`): a stdout line is dropped once more than `max_log_line` lines
/// arrived within the window, which opens at the first line after the last one expired.
#[derive(Default)]
struct LogWindow {
    start: Option<Instant>,
    lines: usize,
    limit: usize,
}

impl LogWindow {
    fn admit(&mut self, now: Instant, limit: impl FnOnce() -> usize) -> bool {
        if self
            .start
            .is_none_or(|s| now.duration_since(s) >= LOG_WINDOW)
        {
            self.start = Some(now);
            self.lines = 0;
            self.limit = limit();
        }
        let before = self.lines;
        self.lines += 1;
        before <= self.limit
    }
}

/// Why a profile cannot be built, or its `Start` request.
pub enum Built {
    /// The request, and what the statistics need to know about it.
    Request(Box<pb::LoadConfigReq>, Box<StartInfo>),
    Refused(StartOutcome),
}

/// What a start tells the statistics: whose traffic each counted tag is, and each outbound's display
/// name (`outboundNames`).
#[derive(Debug, Clone, Default)]
pub struct StartInfo {
    pub traffic: Vec<TrafficGroup>,
    pub outbound_names: std::collections::HashMap<String, String>,
    /// The auto selector the config runs, watched while it runs.
    pub auto_selector: Option<SelectorInfo>,
    /// What the route lookup reads about the running config.
    pub route_rules: RouteRules,
    /// `vpnEndpointProfiles`: the profile behind each OpenVPN/OpenConnect tag of the config.
    pub vpn_endpoints: std::collections::BTreeMap<String, i64>,
}

/// `SetRunningRouteRules`: each `route.rules` entry's origin, the outbounds' display names, and the
/// routing profile the config was built with.
#[derive(Debug, Clone, Default)]
pub struct RouteRules {
    pub origins: Vec<throne_model::route::RuleOrigin>,
    pub outbound_names: std::collections::HashMap<String, String>,
    pub route_id: i64,
}

/// Where the system proxy points: the mixed inbound (`InboundConnectHost`, `inbound_socks_port`) and the
/// Windows Proxy Format (`proxy_scheme`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyTarget {
    pub host: String,
    pub port: u16,
    pub windows_format: String,
}

/// Builds the `Start` request of a profile (`Configs::BuildSingBoxConfig` plus the request fields).
pub trait Builder: Send + Sync + 'static {
    /// `tun`: build for Tun mode (`spmode_vpn`).
    fn build(&self, profile_id: i64, tun: bool) -> Built;

    /// The system proxy's target; `None` when the mixed inbound is disabled.
    fn proxy_target(&self) -> Option<ProxyTarget> {
        None
    }

    /// Traffic moved since the last call, per credited profile (`PersistTraffic`, the stats repo).
    fn persist_traffic(&self, _deltas: Deltas) {}

    /// Traffic per process since the last call (`AddAppDelta`).
    fn persist_app_traffic(&self, _deltas: Vec<AppDelta>) {}

    /// `enable_stats`: whether the connection lister polls.
    fn stats_enabled(&self) -> bool {
        true
    }

    /// Runs before a start builds (`rankBeforeStart`), or before the rebuild of an exhausted auto selector
    /// pool (`onPoolExhausted`). For [`Prepare::Exhausted`], `false` keeps the running config.
    fn prepare<'a>(
        &'a self,
        _engine: &'a Engine,
        _profile_id: i64,
        _why: Prepare,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        Box::pin(async { true })
    }

    /// The core accepted the config of `profile_id` (`noteBuilt`).
    fn started(&self, _profile_id: i64, _info: &StartInfo) {}

    /// A stop was asked for the running `profile_id` (`noteRunStopped` of a manual stop): before the build of the
    /// start that replaces it when `switching`.
    fn stopping(&self, _profile_id: i64, _switching: bool) {}

    /// What the core measured of an auto selector's members: (profile id, latency) (`PersistHealth`).
    fn selector_health(&self, _latencies: Vec<(i64, i64)>) {}

    /// The settings the kill switch reads (`kill_switch` and the Tun's); off by default.
    fn guard_inputs(&self) -> GuardInputs {
        GuardInputs::default()
    }

    /// `AddExtraCorePath` + `Save` (the Windows kill switch's permit); false when it was listed already.
    fn add_extra_core_path(&self, _path: &str) -> bool {
        false
    }

    /// `requestStart`'s first refusals, before the kill switch: the profile is missing or its group archived.
    fn available(&self, _profile_id: i64) -> Result<(), StartOutcome> {
        Ok(())
    }

    /// `DisplayTypeAndName` of a profile, for the log.
    fn profile_name(&self, profile_id: i64) -> String {
        profile_id.to_string()
    }

    /// `disable_privilege_req`: Tun is switched on without asking for (or checking) the core's privileges.
    fn privilege_req_disabled(&self) -> bool {
        false
    }

    /// `max_log_line`: how many core lines a second reach the log.
    fn max_log_line(&self) -> usize {
        500
    }

    /// `AssetUpdates::ClassifyGeoError(...).isGeo`: the core's start error names a geo asset file.
    fn geo_error(&self, _error: &str) -> bool {
        false
    }

    /// `tunBlockedReason`: why Tun cannot be switched on here (another Tun owner on the host); `None` when free.
    /// `profile_running`: a profile of ours runs, so the DNS port probe is skipped.
    fn tun_conflict(&self, _profile_running: bool) -> Option<String> {
        None
    }
}

/// The builder as the kill switch sees it.
struct GuardHostOf(Arc<dyn Builder>);

impl killswitch::GuardHost for GuardHostOf {
    fn inputs(&self) -> GuardInputs {
        self.0.guard_inputs()
    }

    fn add_extra_core_path(&self, path: &str) -> bool {
        self.0.add_extra_core_path(path)
    }
}

/// The kill switch as the core's launch sees it.
struct CoreGuardOf {
    builder: Arc<dyn Builder>,
    kill_switch: KillSwitch,
}

impl supervisor::CoreGuard for CoreGuardOf {
    fn wants_identity(&self) -> bool {
        self.builder.guard_inputs().kill_switch && !self.kill_switch.identity_unsupported()
    }

    fn identity_unsupported(&self) -> bool {
        self.kill_switch.identity_unsupported()
    }

    fn note_identity_unsupported(&self, detail: String) {
        self.kill_switch.note_identity_unsupported(detail);
    }
}

/// `kGuardRestartWindowMs`: how long a core restart for the guard counts as pending.
const GUARD_RESTART_WINDOW: Duration = Duration::from_secs(15);

/// What the engine reports as it runs.
#[derive(Debug, Clone)]
pub enum Notice {
    State(ConnectionState),
    /// A profile is running (`profile_id`), or nothing is (`None`).
    Running(Option<i64>),
    CoreGaveUp(String),
    /// A line the core wrote.
    CoreLog(String),
    /// "Core exits too frequently, stop automatic restart this profile."
    ResumeDeclined,
    /// The current rates, every second while a profile runs.
    Traffic(LiveRates),
    /// A line of Throne's own for the log view (`MW_show_log`).
    Log(String),
    /// The kill switch changed (`KillSwitch::stateChanged`).
    KillSwitch(killswitch::Status),
    /// A start was asked for this existing profile (`lastTarget`), whether or not it starts.
    Target(i64),
    /// A start of this profile ended (`startFinished`), the boot resume and refused starts included.
    StartFinished(i64, StartOutcome),
    /// The core connected (`coreStarted`): `Some(profile)` when it resumes one.
    CoreStarted(Option<i64>),
    /// The core exited unexpectedly (`coreExited`): the profile that ran in it, if any.
    CoreExited(Option<i64>),
}

struct Shared {
    client: Option<CoreClient>,
    running: Option<i64>,
}

/// The engine: one core, at most one running profile.
#[derive(Clone)]
pub struct Engine {
    supervisor: Supervisor,
    shared: Arc<Mutex<Shared>>,
    builder: Arc<dyn Builder>,
    state: Arc<watch::Sender<ConnectionState>>,
    /// Starts and stops run one at a time.
    ops: Arc<Mutex<()>>,
    notices: broadcast::Sender<Notice>,
    core_up: watch::Receiver<bool>,
    core_up_tx: Arc<watch::Sender<bool>>,
    kill_switch: KillSwitch,
    /// `KnownCapabilities`: the last privilege report of a core; `None` until one answered.
    capabilities: Arc<std::sync::Mutex<Option<Capabilities>>>,
    /// `RuntimeOptions::tunRequired` (headless): a remembered Tun the boot cannot restore holds the boot start.
    tun_required: Arc<AtomicBool>,
    /// `m_tunRestoreHeld`: why the remembered Tun could not be restored (degraded `tun_unavailable`).
    tun_restore_held: Arc<std::sync::Mutex<Option<String>>>,
    /// Whether the first core (the boot start) has connected yet.
    booted: Arc<AtomicBool>,
    /// `m_pending.guardWindow`: when the core was last restarted for the guard.
    guard_restart: Arc<std::sync::Mutex<Option<std::time::Instant>>>,
    /// `spmode_system_proxy`.
    system_proxy: Arc<AtomicBool>,
    /// `spmode_vpn`.
    tun: Arc<AtomicBool>,
    /// What the connected core's privilege probe answered.
    privileged: Arc<AtomicBool>,
    traffic: Arc<std::sync::Mutex<traffic::State>>,
    connections: Arc<std::sync::Mutex<connections::State>>,
    /// True while a looper should run; replaced for every started profile.
    traffic_alive: Arc<std::sync::Mutex<Option<watch::Sender<bool>>>>,
    /// The running auto selector, as last polled.
    selector: Arc<std::sync::Mutex<Option<SelectorView>>>,
    route_rules: Arc<std::sync::Mutex<RouteRules>>,
    /// `m_startInFlight`: a start claimed the engine (from before its build to its end).
    start_in_flight: Arc<AtomicBool>,
    /// `m_stopInFlight`.
    stop_in_flight: Arc<AtomicBool>,
    /// `m_heldStop->user`: a user stop waits for the start in flight, which it supersedes when the build ends.
    held_stop: Arc<AtomicBool>,
    /// `m_intentToken`: every start and user stop moves it on; a start that ranked under an older one is superseded.
    intent: Arc<AtomicU64>,
    /// `TestRunner::isTestingCurrent`: a speed test of the running connection, stopped before the profile is.
    testing_current: Arc<AtomicBool>,
    /// No window answers the engine's prompts (`HeadlessPolicy`): a slow stop is logged.
    unattended: Arc<AtomicBool>,
}

struct TrafficSink {
    builder: Arc<dyn Builder>,
    notices: broadcast::Sender<Notice>,
}

impl traffic::Sink for TrafficSink {
    fn rates(&self, rates: LiveRates) {
        let _ = self.notices.send(Notice::Traffic(rates));
    }

    fn persist(&self, deltas: Deltas) {
        self.builder.persist_traffic(deltas);
    }
}

/// Why Tun mode could not be switched on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunError {
    /// The core lacks the privileges Tun needs; grant them (`throne_sys::privileges`) and restart the core.
    NeedsPrivileges,
    /// Another Tun owner holds this host's Tun (`tunBlockedReason`).
    Conflict(String),
    /// The core's capability report says Tun cannot work whatever is granted (`connectionModesTunCapsBlocker`).
    Unusable(String),
}

/// `connectionModesTunCapsBlocker`: from the core's capability report, why Tun fails whatever is granted: a
/// privileged core that still lacks the device or CAP_NET_ADMIN, or (`can_elevate` false) any core lacking them.
pub fn tun_caps_blocker(caps: Option<&Capabilities>, can_elevate: bool) -> Option<String> {
    let caps = caps?;
    if caps.tun_device != Some(false) && caps.net_admin != Some(false) {
        return None;
    }
    if can_elevate && !caps.privileged {
        return None;
    }
    if !caps.detail.is_empty() {
        return Some(caps.detail.clone());
    }
    Some(if caps.tun_device == Some(false) {
        "the core cannot open /dev/net/tun".to_owned()
    } else {
        "the core lacks CAP_NET_ADMIN".to_owned()
    })
}

impl Engine {
    /// Starts the core; `resume` starts once it connects (the profile running at the last exit).
    pub fn new(launch: CoreLaunch, builder: Arc<dyn Builder>, resume: Option<i64>) -> Self {
        let (notices, _) = broadcast::channel(1024);
        let kill_switch = {
            let notices: broadcast::Sender<Notice> = notices.clone();
            KillSwitch::new(
                launch.core_path.clone(),
                Arc::new(GuardHostOf(builder.clone())),
                Arc::new(move |line| {
                    let _ = notices.send(Notice::Log(line));
                }),
            )
        };
        let guard: Arc<dyn supervisor::CoreGuard> = Arc::new(CoreGuardOf {
            builder: builder.clone(),
            kill_switch: kill_switch.clone(),
        });
        let (supervisor, mut events) = Supervisor::spawn(launch, resume, Some(guard));
        let shared = Arc::new(Mutex::new(Shared {
            client: None,
            running: None,
        }));
        let (state, _) = watch::channel(ConnectionState::Idle);
        let (core_up_tx, core_up) = watch::channel(false);
        let core_up_tx = Arc::new(core_up_tx);
        let engine = Self {
            supervisor,
            shared,
            builder,
            state: Arc::new(state),
            ops: Arc::new(Mutex::new(())),
            notices,
            core_up,
            core_up_tx: core_up_tx.clone(),
            kill_switch,
            capabilities: Arc::default(),
            tun_required: Arc::default(),
            tun_restore_held: Arc::default(),
            booted: Arc::default(),
            guard_restart: Arc::default(),
            system_proxy: Arc::new(AtomicBool::new(false)),
            tun: Arc::new(AtomicBool::new(false)),
            privileged: Arc::new(AtomicBool::new(false)),
            traffic: Arc::default(),
            connections: Arc::default(),
            traffic_alive: Arc::default(),
            selector: Arc::default(),
            route_rules: Arc::default(),
            start_in_flight: Arc::default(),
            stop_in_flight: Arc::default(),
            held_stop: Arc::default(),
            intent: Arc::default(),
            testing_current: Arc::default(),
            unattended: Arc::default(),
        };
        let e = engine.clone();
        tokio::spawn(async move {
            let mut log_window = LogWindow::default();
            while let Some(event) = events.recv().await {
                match event {
                    supervisor::Event::Started {
                        client,
                        resume,
                        capabilities,
                    } => {
                        // On a probe failure the old answer stays (`IsAdmin(true)` keeps it).
                        let privileged = capabilities
                            .as_ref()
                            .map_or(e.privileged.load(Ordering::SeqCst), |c| c.privileged);
                        e.privileged.store(privileged, Ordering::SeqCst);
                        if let Some(caps) = capabilities {
                            *e.capabilities.lock().expect("capabilities") = Some(caps);
                        }
                        // `noteCoreUp`.
                        e.guard_restart.lock().expect("guard restart").take();
                        // The core may just have been given root, which the guard needs too.
                        if e.kill_switch.applied() && e.kill_switch.status().failed_for_privileges()
                        {
                            e.kill_switch.apply();
                        }
                        let boot = !e.booted.swap(true, Ordering::SeqCst);
                        let held = e.restore_tun(privileged);
                        e.shared.lock().await.client = Some(client);
                        let _ = core_up_tx.send(true);
                        let _ = e.notices.send(Notice::CoreStarted(resume));
                        if let Some(id) = resume {
                            let e = e.clone();
                            tokio::spawn(async move {
                                // `takeCoreStart`: the boot start never runs proxy-only in place of a held Tun.
                                if boot && let Some(why) = held {
                                    let name = e.builder.profile_name(id);
                                    let _ = e.notices.send(Notice::Log(format!(
                                        "[Tun] Not starting {name} without Tun; turn Tun off to run it proxy-only."
                                    )));
                                    let _ = e.notices.send(Notice::StartFinished(
                                        id,
                                        StartOutcome::TunFailed(format!(
                                            "Tun could not be restored ({why}); the profile was not started without it."
                                        )),
                                    ));
                                    return;
                                }
                                let outcome = e.start(id).await;
                                if outcome != StartOutcome::Started {
                                    tracing::warn!("resuming profile {id} failed: {outcome:?}");
                                }
                            });
                        }
                    }
                    supervisor::Event::Exited { .. } => {
                        let _ = core_up_tx.send(false);
                        let mut s = e.shared.lock().await;
                        s.client = None;
                        // The profile that ran starts again on the next core.
                        let resume = s.running.take();
                        drop(s);
                        // The crash stop (`StopRunningProfile(true, ...)`): no Stop RPC to a dead core.
                        if let Some(id) = resume {
                            e.log(format!(
                                ">>>>>>>> Stopping profile {}",
                                e.builder.profile_name(id)
                            ));
                        }
                        e.stop_traffic();
                        e.supervisor.set_resume(resume);
                        let _ = e.notices.send(Notice::CoreExited(resume));
                        e.set_state(ConnectionState::Idle);
                        let _ = e.notices.send(Notice::Running(None));
                    }
                    supervisor::Event::GaveUp(reason) => {
                        let _ = e.notices.send(Notice::CoreGaveUp(reason));
                    }
                    supervisor::Event::ResumeDeclined => {
                        let _ = e.notices.send(Notice::ResumeDeclined);
                    }
                    supervisor::Event::Capabilities(caps) => {
                        e.privileged.store(caps.privileged, Ordering::SeqCst);
                        *e.capabilities.lock().expect("capabilities") = Some(caps);
                    }
                    supervisor::Event::Log(LogLine { text, stream }) => {
                        if stream == throne_ipc::Stream::Stdout {
                            if text.contains(EXTRA_CORE_EXITED) {
                                e.log("Extra Core exited, stopping profile...");
                                let e = e.clone();
                                tokio::spawn(async move { e.stop_for_extra_core().await });
                            }
                            if !log_window.admit(Instant::now(), || e.builder.max_log_line()) {
                                continue;
                            }
                        }
                        let _ = e.notices.send(Notice::CoreLog(text));
                    }
                    supervisor::Event::Message(text) => {
                        let _ = e.notices.send(Notice::Log(text));
                    }
                }
            }
        });
        // `onKillSwitchStateChanged`: the notice, and the core restart an armed guard needs.
        let e = engine.clone();
        tokio::spawn(async move {
            let mut status = e.kill_switch.watch();
            let mut was_armed = false;
            while status.changed().await.is_ok() {
                let now = status.borrow_and_update().clone();
                let armed = now.state == killswitch::State::Armed;
                let entered_armed = armed && !was_armed;
                was_armed = armed;
                let _ = e.notices.send(Notice::KillSwitch(now));
                if entered_armed {
                    e.on_guard_armed().await;
                }
            }
        });
        engine
    }

    /// The kill switch (`Sys::KillSwitch::instance()`).
    pub fn kill_switch(&self) -> &KillSwitch {
        &self.kill_switch
    }

    /// `kill_switch_privilege` of the connected core's privilege probe: `None` before any core answered,
    /// `Some(None)` when it did not say.
    pub fn core_kill_switch_privilege(&self) -> Option<Option<bool>> {
        self.capabilities
            .lock()
            .expect("capabilities")
            .as_ref()
            .map(|c| c.kill_switch)
    }

    /// `KnownCapabilities`: the last core's privilege report, `None` until one answered.
    pub fn capabilities(&self) -> Option<Capabilities> {
        self.capabilities.lock().expect("capabilities").clone()
    }

    /// `RefreshStaleTunDevice`: a report that the core could not open /dev/net/tun is asked again (the device
    /// can appear later; a running core never gains CAP_NET_ADMIN).
    pub async fn refresh_stale_tun_device(&self, timeout: Duration) {
        if cfg!(windows) {
            return;
        }
        if self
            .capabilities()
            .is_none_or(|c| c.tun_device != Some(false))
        {
            return;
        }
        let Some(client) = self.shared.lock().await.client.clone() else {
            return;
        };
        if let Ok(Ok(r)) =
            tokio::time::timeout(timeout, client.is_privileged(&pb::EmptyReq {})).await
        {
            let caps = Capabilities::from_reply(&r);
            self.privileged.store(caps.privileged, Ordering::SeqCst);
            *self.capabilities.lock().expect("capabilities") = Some(caps);
        }
    }

    /// `RuntimeOptions::tunRequired`: headless holds the boot start when the remembered Tun cannot be restored.
    pub fn set_tun_required(&self, required: bool) {
        self.tun_required.store(required, Ordering::SeqCst);
    }

    /// `tunRestoreHeld`: why the remembered Tun could not be restored at boot, while it holds.
    pub fn tun_restore_held(&self) -> Option<String> {
        self.tun_restore_held.lock().expect("tun hold").clone()
    }

    /// `tunBlockedReason`: why switching Tun on here would collide with another Tun owner; `None` while ours is
    /// on, starting or stopping.
    pub async fn tun_blocked_reason(&self) -> Option<String> {
        if self.tun() {
            return None;
        }
        if matches!(
            self.state(),
            ConnectionState::Connecting | ConnectionState::Stopping
        ) {
            return None;
        }
        let running = self.shared.lock().await.running.is_some();
        self.builder.tun_conflict(running)
    }

    /// `onCoreStarted`'s Tun restore: the remembered Tun drops back off when another owner holds it or the core
    /// cannot use it. Returns why when it held (headless, `tunRequired`).
    fn restore_tun(&self, privileged: bool) -> Option<String> {
        if !self.tun() {
            return None;
        }
        let required = self.tun_required.load(Ordering::SeqCst);
        let caps = self.capabilities();
        let why = if let Some(conflict) = self.builder.tun_conflict(false) {
            let _ = self
                .notices
                .send(Notice::Log(format!("[Tun] Not enabling Tun: {conflict}")));
            Some(conflict)
        } else if let Some(blocker) = tun_caps_blocker(caps.as_ref(), false) {
            let _ = self.notices.send(Notice::Log(format!(
                "[Tun] The core cannot use Tun: {blocker}"
            )));
            Some(blocker)
        } else if !privileged {
            Some("the core lacks the privileges Tun needs".to_owned())
        } else {
            None
        };
        let why = why?;
        self.tun.store(false, Ordering::SeqCst);
        if !required {
            if !privileged {
                let _ = self.notices.send(Notice::CoreLog(
                    "[Tun] The remembered Tun mode could not be restored: the core runs without the privileges Tun needs."
                        .into(),
                ));
            }
            return None;
        }
        *self.tun_restore_held.lock().expect("tun hold") = Some(why.clone());
        let _ = self.notices.send(Notice::Log(format!(
            "[Tun] The remembered Tun mode could not be restored: {why} (degraded: tun_unavailable)."
        )));
        Some(why)
    }

    fn guard_restart_pending(&self) -> bool {
        self.guard_restart
            .lock()
            .expect("guard restart")
            .is_some_and(|t| t.elapsed() < GUARD_RESTART_WINDOW)
    }

    /// `onGuardArmed`: a core started without the guard identity would have its own traffic blocked.
    async fn on_guard_armed(&self) {
        if self.guard_restart_pending() || !self.supervisor.running_without_guard_identity() {
            return;
        }
        let resume = self.shared.lock().await.running;
        self.restart_core_for_guard(resume).await;
    }

    /// `restartForGuard`: the running profile goes down with the core and `resume` starts on the next one.
    async fn restart_core_for_guard(&self, resume: Option<i64>) {
        *self.guard_restart.lock().expect("guard restart") = Some(std::time::Instant::now());
        let _ = self.notices.send(Notice::Log(
            "[Kill switch] Restarting the core so that its own traffic passes the kill switch..."
                .into(),
        ));
        self.restart_core(resume).await;
    }

    /// Restarts the core (`killForPrivilegeChange`): the running profile goes down with it, `resume` starts on the
    /// next one, and nothing waits on the old core meanwhile.
    pub async fn restart_core(&self, resume: Option<i64>) {
        let was_running = {
            let mut s = self.shared.lock().await;
            s.client = None;
            s.running.take()
        };
        let _ = self.core_up_tx.send(false);
        if was_running.is_some() {
            self.stop_traffic();
            self.set_state(ConnectionState::Idle);
            let _ = self.notices.send(Notice::Running(None));
        }
        self.supervisor.restart(resume);
    }

    /// `StartCoordinator::requestStart`'s kill switch part: waits while it arms, refuses while it is not working,
    /// and restarts a core that lacks the guard identity first.
    async fn kill_switch_gate(&self, profile_id: i64) -> Option<StartOutcome> {
        for _ in 0..2 {
            self.kill_switch.when_settled().await;
            let status = self.kill_switch.status();
            if !status.allows_start() {
                let name = self.builder.profile_name(profile_id);
                let _ = self.notices.send(Notice::Log(if status.failed_for_identity() {
                    format!(
                        "[Kill switch] Not starting {name}: profiles are refused while the core cannot adopt the kill-switch group (the kill switch keeps blocking)."
                    )
                } else {
                    format!("[Kill switch] Not starting {name}: the kill switch is not active.")
                }));
                return Some(StartOutcome::KillSwitchInactive(status.failure_text()));
            }
            let needs_restart = status.state == killswitch::State::Armed
                && self.supervisor.running_without_guard_identity();
            if !needs_restart && !self.guard_restart_pending() {
                return None;
            }
            if needs_restart && !self.guard_restart_pending() {
                self.restart_core_for_guard(None).await;
            }
            // Waits for the restarted core; the identity it may lack shows in the kill switch next round.
            self.client(supervisor::CONNECT_TIMEOUT).await?;
        }
        None
    }

    fn set_state(&self, s: ConnectionState) {
        self.state.send_replace(s);
        let _ = self.notices.send(Notice::State(s));
    }

    /// `SetChainGroups` and the looper for the started profile.
    fn start_traffic(&self, client: CoreClient, info: StartInfo, profile_id: i64) {
        let selector_info = info.auto_selector.clone();
        *self.route_rules.lock().expect("route rules") = info.route_rules.clone();
        self.traffic
            .lock()
            .expect("traffic")
            .set_groups(info.traffic);
        self.connections
            .lock()
            .expect("connections")
            .reset(info.outbound_names);
        let (alive_tx, alive_rx) = watch::channel(true);
        if let Some(previous) = self
            .traffic_alive
            .lock()
            .expect("traffic")
            .replace(alive_tx)
        {
            let _ = previous.send(false);
        }
        let sink: Arc<dyn traffic::Sink> = Arc::new(TrafficSink {
            builder: self.builder.clone(),
            notices: self.notices.clone(),
        });
        tokio::spawn(traffic::run(
            client.clone(),
            self.traffic.clone(),
            sink,
            alive_rx.clone(),
        ));
        let (enabled, apps) = (self.builder.clone(), self.builder.clone());
        tokio::spawn(connections::run(
            client.clone(),
            self.connections.clone(),
            Arc::new(move || enabled.stats_enabled()),
            Arc::new(move |deltas| apps.persist_app_traffic(deltas)),
            alive_rx.clone(),
        ));
        // `SetBuild`: an ordinary profile puts the monitor back to sleep.
        *self.selector.lock().expect("selector") = selector_info.map(|info| SelectorView {
            info,
            ..SelectorView::default()
        });
        if self.selector.lock().expect("selector").is_some() {
            tokio::spawn(selector::run(
                self.clone(),
                client,
                profile_id,
                self.selector.clone(),
                alive_rx,
            ));
        }
    }

    /// The running auto selector as last polled (`AutoSelectorMonitor::Snapshot`).
    pub fn selector_view(&self) -> Option<SelectorView> {
        self.selector.lock().expect("selector").clone()
    }

    /// `onPoolExhausted`: every member of the running selector failed; rebuild from the next candidates.
    pub async fn restart_exhausted(&self, profile_id: i64) {
        if self.running_profile().await != Some(profile_id) {
            return;
        }
        if !self
            .builder
            .prepare(self, profile_id, Prepare::Exhausted)
            .await
        {
            return;
        }
        if self.running_profile().await == Some(profile_id) {
            let outcome = self.start(profile_id).await;
            if outcome != StartOutcome::Started {
                tracing::warn!("rebuilding the auto selector failed: {outcome:?}");
            }
        }
    }

    /// Ends the looper; what it counted so far is persisted.
    fn stop_traffic(&self) {
        // `noteStopped`: what the selector's members measured is kept (`Clear` → `PersistHealth`).
        selector::persist(self, &self.selector);
        self.selector.lock().expect("selector").take();
        if let Some(alive) = self.traffic_alive.lock().expect("traffic").take() {
            let _ = alive.send(false);
        }
        let pending = {
            let mut t = self.traffic.lock().expect("traffic");
            let pending = t.take_pending();
            t.clear();
            pending
        };
        if !pending.is_empty() {
            self.builder.persist_traffic(pending);
        }
        let _ = self.notices.send(Notice::Traffic(LiveRates::default()));
    }

    /// `connectionSnapshot` (and `watchConnections`): when it was taken and the rows, open ones first.
    pub fn connections(&self) -> (i64, Vec<Connection>) {
        let mut c = self.connections.lock().expect("connections");
        c.watch();
        c.snapshot()
    }

    /// `closeConnections`: how many closed, or why the core could not.
    pub async fn close_connections(&self, ids: Vec<String>) -> Result<i32, String> {
        let Some(client) = self.client(Duration::from_secs(5)).await else {
            return Err("the core is not running".into());
        };
        match client
            .close_connections(&pb::CloseConnectionsRequest { ids })
            .await
        {
            Ok(r) if r.error().is_empty() => Ok(r.closed()),
            Ok(r) => Err(r.error().to_owned()),
            Err(e) => Err(format!("rpc:{e}")),
        }
    }

    /// `freshLiveRates`: the last second's rates, zero when none are fresh.
    pub fn live_rates(&self) -> LiveRates {
        self.traffic
            .lock()
            .expect("traffic")
            .live()
            .unwrap_or_default()
    }

    /// `TrafficStatsManager::Flush`: hands over what was counted since the last save.
    pub fn flush_traffic(&self) {
        let pending = self.traffic.lock().expect("traffic").take_pending();
        if !pending.is_empty() {
            self.builder.persist_traffic(pending);
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Notice> {
        self.notices.subscribe()
    }

    pub fn state(&self) -> ConnectionState {
        *self.state.borrow()
    }

    pub fn core_state(&self) -> CoreState {
        self.supervisor.state()
    }

    pub fn supervisor(&self) -> &Supervisor {
        &self.supervisor
    }

    pub async fn running_profile(&self) -> Option<i64> {
        self.shared.lock().await.running
    }

    /// `GetRunningRouteRules`: `None` while nothing runs.
    pub async fn running_rules(&self) -> Option<RouteRules> {
        self.shared.lock().await.running?;
        Some(self.route_rules.lock().expect("route rules").clone())
    }

    /// The connected core, waiting up to `wait` for one that is starting.
    pub async fn client(&self, wait: Duration) -> Option<CoreClient> {
        let mut up = self.core_up.clone();
        let mut core = self.supervisor.state_watch();
        // A core that gave up is not coming back until a restart: fail at once.
        let _ = tokio::time::timeout(wait, async {
            tokio::select! {
                _ = up.wait_for(|u| *u) => {}
                _ = core.wait_for(|s| *s == CoreState::GaveUp) => {}
            }
        })
        .await;
        self.shared.lock().await.client.clone()
    }

    /// `applySystemProxy`: off clears only what this process set.
    fn apply_system_proxy(&self, enable: bool) {
        let result = if enable {
            match self.builder.proxy_target() {
                Some(t) => throne_sys::system_proxy::apply(&t.host, t.port, &t.windows_format),
                None => Err("the mixed inbound is disabled".into()),
            }
        } else {
            throne_sys::system_proxy::clear()
        };
        if let Err(e) = result {
            tracing::warn!("System proxy: {e}");
            let _ = self
                .notices
                .send(Notice::CoreLog(format!("System proxy: {e}")));
        }
    }

    pub fn system_proxy(&self) -> bool {
        self.system_proxy.load(Ordering::SeqCst)
    }

    /// `setSystemProxy`: the mode; applied at once while a profile runs. False when it cannot be on.
    pub async fn set_system_proxy(&self, enable: bool) -> bool {
        if enable && self.builder.proxy_target().is_none() {
            return false;
        }
        self.system_proxy.store(enable, Ordering::SeqCst);
        if self.shared.lock().await.running.is_some() {
            self.apply_system_proxy(enable);
        }
        true
    }

    /// The modes remembered from the last session, set before the core connects (`onCoreStarted`):
    /// Tun drops back off when the core turns out to lack privileges.
    pub fn restore_modes(&self, tun: bool, system_proxy: bool) {
        self.tun.store(tun, Ordering::SeqCst);
        self.system_proxy.store(
            system_proxy && self.builder.proxy_target().is_some(),
            Ordering::SeqCst,
        );
    }

    pub fn tun(&self) -> bool {
        self.tun.load(Ordering::SeqCst)
    }

    /// Whether the connected core runs with the privileges Tun needs.
    pub fn core_privileged(&self) -> bool {
        self.privileged.load(Ordering::SeqCst)
    }

    /// `setTun`: switches Tun mode, restarting the running profile with it. Ok(true) when a profile restarted.
    /// Turning it off also releases a restore the boot held.
    pub async fn set_tun(&self, enable: bool) -> Result<bool, TunError> {
        if !enable {
            self.tun_restore_held.lock().expect("tun hold").take();
        }
        if enable == self.tun() {
            return Ok(false);
        }
        if enable {
            // Before any privilege check: nothing granted here clears another owner's Tun.
            if let Some(reason) = self.tun_blocked_reason().await {
                let _ = self
                    .notices
                    .send(Notice::Log(format!("[Tun] Not enabling Tun: {reason}")));
                return Err(TunError::Conflict(reason));
            }
            self.refresh_stale_tun_device(Duration::from_secs(1)).await;
            if let Some(blocker) = tun_caps_blocker(self.capabilities().as_ref(), true) {
                let _ = self.notices.send(Notice::Log(format!(
                    "[Tun] The core cannot use Tun: {blocker}"
                )));
                return Err(TunError::Unusable(blocker));
            }
            // `ensureTunPrivileges`.
            if self.builder.privilege_req_disabled() {
                let _ = self.notices.send(Notice::Log(
                    "User opted for no privilege req, some features may not work".into(),
                ));
            } else if !self.core_privileged() {
                return Err(TunError::NeedsPrivileges);
            }
        }
        self.tun_restore_held.lock().expect("tun hold").take();
        self.tun.store(enable, Ordering::SeqCst);
        let running = self.shared.lock().await.running;
        match running {
            Some(id) => Ok(self.start(id).await == StartOutcome::Started),
            None => Ok(false),
        }
    }

    /// `requestStart` of an unattended start (the API, a resume, a restart): its failure goes to the log.
    pub async fn start(&self, profile_id: i64) -> StartOutcome {
        self.start_as(profile_id, false).await
    }

    /// `requestStart` of an interactive start (the window's): its failure is the caller's to show.
    pub async fn start_interactive(&self, profile_id: i64) -> StartOutcome {
        self.start_as(profile_id, true).await
    }

    async fn start_as(&self, profile_id: i64, interactive: bool) -> StartOutcome {
        let outcome = self.start_inner(profile_id, interactive).await;
        let _ = self
            .notices
            .send(Notice::StartFinished(profile_id, outcome.clone()));
        outcome
    }

    /// `MW_show_log`.
    fn log(&self, line: impl Into<String>) {
        let _ = self.notices.send(Notice::Log(line.into()));
    }

    /// `failStart` / `finish` of an unattended start: the failure goes to the log.
    fn report_failure(&self, outcome: &StartOutcome, interactive: bool) {
        if interactive {
            return;
        }
        let line = match outcome {
            StartOutcome::Busy(why) => format!("Throne: {why}"),
            StartOutcome::BuildFailed(e) => format!("BuildConfig return error: {e}"),
            StartOutcome::CoreUnavailable(e) if !e.is_empty() => format!("Throne: {e}"),
            StartOutcome::StartFailed(e)
            | StartOutcome::TunFailed(e)
            | StartOutcome::StrictRouteUnavailable(e)
            | StartOutcome::GeoAssetsMissing(e)
                if !e.is_empty() =>
            {
                e.clone()
            }
            _ => return,
        };
        self.log(line);
    }

    /// `startInFlight` / `m_stopInFlight`: why a start is refused now.
    fn busy(&self) -> Option<StartOutcome> {
        if self.start_in_flight.load(Ordering::SeqCst) {
            Some(StartOutcome::Busy("Another profile is starting...".into()))
        } else if self.stop_in_flight.load(Ordering::SeqCst) {
            Some(StartOutcome::Busy("Another profile is stopping...".into()))
        } else {
            None
        }
    }

    async fn start_inner(&self, profile_id: i64, interactive: bool) -> StartOutcome {
        let intent = self.intent.fetch_add(1, Ordering::SeqCst) + 1;
        if let Err(refused) = self.builder.available(profile_id) {
            return refused;
        }
        let _ = self.notices.send(Notice::Target(profile_id));
        if let Some(refused) = self.kill_switch_gate(profile_id).await {
            return refused;
        }
        // Before the rank and the build, so a refused start does neither.
        if let Some(busy) = self.busy() {
            self.report_failure(&busy, interactive);
            return busy;
        }
        // Ranking an auto selector's pool runs URL tests, so it comes before the start claims the engine.
        self.builder.prepare(self, profile_id, Prepare::Start).await;
        // A newer start or a user stop came in during the rank.
        if self.intent.load(Ordering::SeqCst) != intent {
            return StartOutcome::Superseded;
        }
        if self.start_in_flight.swap(true, Ordering::SeqCst) {
            let busy = StartOutcome::Busy("Another profile is starting...".into());
            self.report_failure(&busy, interactive);
            return busy;
        }
        if self.stop_in_flight.load(Ordering::SeqCst) {
            self.start_in_flight.store(false, Ordering::SeqCst);
            let busy = StartOutcome::Busy("Another profile is stopping...".into());
            self.report_failure(&busy, interactive);
            return busy;
        }
        let op = self.ops.lock().await;
        // Claimed through the build as through the body: another start is refused and a user stop is held.
        self.set_state(ConnectionState::Connecting);
        let outcome = self.start_claimed(profile_id, interactive).await;
        self.held_stop.store(false, Ordering::SeqCst);
        self.start_in_flight.store(false, Ordering::SeqCst);
        if outcome != StartOutcome::Started {
            let running = self.shared.lock().await.running.is_some();
            self.set_state(if running {
                ConnectionState::Running
            } else {
                ConnectionState::Idle
            });
        }
        drop(op);
        outcome
    }

    /// `requestStart` from the claim on: the build, the stop of the running profile, and the Start RPC.
    async fn start_claimed(&self, profile_id: i64, interactive: bool) -> StartOutcome {
        if let Some(running) = self.shared.lock().await.running {
            self.builder.stopping(running, true);
        }
        let (req, info) = match self.builder.build(profile_id, self.tun()) {
            Built::Request(req, info) => (req, *info),
            Built::Refused(outcome) => {
                self.report_failure(&outcome, interactive);
                return outcome;
            }
        };
        // `startBuilt`: a user stop held during the build supersedes the start.
        if self.held_stop.load(Ordering::SeqCst) {
            return StartOutcome::Superseded;
        }
        let Some(client) = self.client(supervisor::CONNECT_TIMEOUT).await else {
            let outcome = StartOutcome::CoreUnavailable(self.supervisor.last_core_error());
            self.report_failure(&outcome, interactive);
            return outcome;
        };
        let previous = self.shared.lock().await.running;
        if let Some(previous) = previous {
            // Switching: the running profile stops first (`acceptStop` of the start).
            self.stop_traffic();
            self.stop_in_flight.store(true, Ordering::SeqCst);
            self.stop_body(&client, previous, interactive).await;
            self.stop_in_flight.store(false, Ordering::SeqCst);
            self.shared.lock().await.running = None;
        }
        let name = self.builder.profile_name(profile_id);
        self.log(format!(">>>>>>>> Starting profile {name}"));
        let outcome = self.start_body(&client, &req, interactive).await;
        if outcome == StartOutcome::Started {
            self.shared.lock().await.running = Some(profile_id);
            self.builder.started(profile_id, &info);
            self.start_traffic(client.clone(), info, profile_id);
            if self.system_proxy() {
                self.apply_system_proxy(true);
            }
            self.set_state(ConnectionState::Running);
            let _ = self.notices.send(Notice::Running(Some(profile_id)));
        } else {
            self.log(format!("<<<<<<<< Failed to start profile {name}"));
        }
        outcome
    }

    /// `profile_start_stage2`: the extra core's permit and the Start RPC.
    async fn start_body(
        &self,
        client: &CoreClient,
        req: &pb::LoadConfigReq,
        interactive: bool,
    ) -> StartOutcome {
        if req.need_extra_process() && !req.extra_process_path().is_empty() {
            let path = req.extra_process_path().to_owned();
            if !self.kill_switch.permit_extra_core(&path).await {
                self.log(format!(
                    "[Kill switch] The extra core {path} could not be allowed through the kill switch."
                ));
                return StartOutcome::ExtraCoreBlocked;
            }
        }
        let outcome = match client.start(req).await {
            // The client logged why ("IPC call Start failed ...").
            Err(_) => StartOutcome::CoreUnavailable(String::new()),
            Ok(resp) if !resp.error().is_empty() => {
                let error = resp.error().to_owned();
                if self.builder.geo_error(&error) {
                    StartOutcome::GeoAssetsMissing(error)
                } else if error.to_ascii_lowercase().contains("fwpm") {
                    StartOutcome::StrictRouteUnavailable(error)
                } else if error.contains("configure tun interface") {
                    StartOutcome::TunFailed(error)
                } else {
                    StartOutcome::StartFailed(error)
                }
            }
            Ok(_) => StartOutcome::Started,
        };
        self.report_failure(&outcome, interactive);
        outcome
    }

    /// `requestStop` of an unattended stop (the API, a deleted profile): a refused Stop goes to the log.
    pub async fn stop(&self) {
        self.stop_inner(false, true).await;
    }

    /// [`Engine::stop`] of the window, answering the error the core's Stop returned (`stopFailed`'s "Stop return
    /// error") for its dialog.
    pub async fn stop_checked(&self) -> Option<String> {
        self.stop_inner(true, true).await
    }

    /// `decideStop`'s hold of a user stop: queued starts are cancelled (the intent moves on), and a start that has
    /// claimed the engine is superseded once its build ends, or stopped once it finishes. True when a start was
    /// in flight.
    pub fn hold_stop(&self) -> bool {
        self.intent.fetch_add(1, Ordering::SeqCst);
        if !self.start_in_flight.load(Ordering::SeqCst) {
            return false;
        }
        if !self.held_stop.swap(true, Ordering::SeqCst) {
            self.log("Stop requested; the profile stops once its start finishes.");
        }
        true
    }

    /// `isTestingCurrent`: a speed test of the running connection runs; a stop ends it first (`StopTests`).
    pub fn set_testing_current(&self, on: bool) {
        self.testing_current.store(on, Ordering::SeqCst);
    }

    /// `HeadlessPolicy`: no window answers, so a slow interactive stop is logged.
    pub fn set_unattended(&self, on: bool) {
        self.unattended.store(on, Ordering::SeqCst);
    }

    /// `EngineEvents::extraCoreExited`: the profile stops (`StopRunningProfile(false, false, false, true)`), an
    /// interactive stop that is not the user's.
    async fn stop_for_extra_core(&self) {
        let slow = self.unattended.load(Ordering::SeqCst).then(|| {
            let e = self.clone();
            tokio::spawn(async move {
                tokio::time::sleep(SLOW_STOP).await;
                e.log(format!(
                    "The profile stop has not finished after {} ms.",
                    SLOW_STOP.as_millis()
                ));
            })
        });
        // `stopFailed`: the window's dialog, `HeadlessPolicy`'s line; both are this line here.
        if let Some(e) = self.stop_inner(true, false).await {
            self.log(format!("Stop return error: {e}"));
        }
        if let Some(slow) = slow {
            slow.abort();
        }
    }

    async fn stop_inner(&self, interactive: bool, user: bool) -> Option<String> {
        if user {
            self.hold_stop();
        }
        let _op = self.ops.lock().await;
        let mut s = self.shared.lock().await;
        let client = s.client.clone();
        let stopped = s.running.take()?;
        drop(s);
        self.builder.stopping(stopped, false);
        self.supervisor.set_resume(None);
        self.stop_traffic();
        self.stop_in_flight.store(true, Ordering::SeqCst);
        self.set_state(ConnectionState::Stopping);
        if self.system_proxy() {
            self.apply_system_proxy(false);
        }
        let refused = match client {
            Some(client) => self.stop_body(&client, stopped, interactive).await,
            None => None,
        };
        self.stop_in_flight.store(false, Ordering::SeqCst);
        self.set_state(ConnectionState::Idle);
        let _ = self.notices.send(Notice::Running(None));
        refused
    }

    /// `profile_stop_stage2` with its banners: the running connection's test, then the Stop RPC. Answers the
    /// error the core's Stop returned.
    async fn stop_body(&self, client: &CoreClient, id: i64, interactive: bool) -> Option<String> {
        self.log(format!(
            ">>>>>>>> Stopping profile {}",
            self.builder.profile_name(id)
        ));
        if self.testing_current.load(Ordering::SeqCst)
            && client.stop_test(&pb::EmptyReq {}).await.is_err()
        {
            self.log("Failed to stop profile tests!");
        }
        let (stopped, refused) = match client.stop(&pb::EmptyReq {}).await {
            // The client logged why ("IPC call Stop failed ...").
            Err(_) => (false, None),
            Ok(resp) if !resp.error().is_empty() => {
                let error = resp.error().to_owned();
                if !interactive {
                    self.log(format!("Stop return error: {error}"));
                }
                (false, Some(error))
            }
            Ok(_) => (true, None),
        };
        if !stopped {
            self.log("<<<<<<<< Failed to stop, please restart the program.");
        }
        refused
    }

    /// Stops the running profile, then the core.
    /// The running core's process id (`supervisor()->corePid()`).
    pub fn core_pid(&self) -> Option<u32> {
        self.supervisor.core_pid()
    }

    /// `ExitController::shutdown`'s order: the profile, the core, then the kill switch, which keeps blocking
    /// whatever would leak around the dying tunnel until the core is gone.
    pub async fn shutdown(&self) {
        self.kill_switch.note_exiting();
        self.stop().await;
        self.supervisor.shutdown().await;
        self.kill_switch.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_window_caps_a_flood() {
        let mut w = LogWindow::default();
        let t0 = Instant::now();
        // The window admits `limit + 1` lines (the pre-add count is compared), then drops the rest.
        let shown = (0..10).filter(|_| w.admit(t0, || 3)).count();
        assert_eq!(shown, 4);
        // The first line after the window expired opens a new one.
        assert!(w.admit(t0 + LOG_WINDOW, || 3));
        assert!(w.admit(t0 + LOG_WINDOW + Duration::from_millis(500), || 3));
    }

    #[test]
    fn start_failure_titles() {
        assert_eq!(
            StartOutcome::BuildFailed(String::new()).title(),
            "BuildConfig return error"
        );
        assert_eq!(
            StartOutcome::StartFailed(String::new()).title(),
            "LoadConfig return error"
        );
        assert_eq!(StartOutcome::Busy(String::new()).title(), "Throne");
        assert_eq!(StartOutcome::Superseded.code(), "superseded");
    }
}
