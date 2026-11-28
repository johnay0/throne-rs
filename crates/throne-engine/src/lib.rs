//! The runtime: ThroneCore supervision ([`supervisor`]) and the connection lifecycle of Throne 1.4.5's
//! `Engine::StartCoordinator` / `ConnectionManager` (`src/engine/connection`): one profile runs at a time,
//! a start replaces the running one, and a profile running when the core died starts again on the next core.
//!
//! The engine does not build configs itself: the app hands it a [`Builder`], so the engine stays free of the
//! database and the generator.

pub mod supervisor;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use throne_ipc::{CoreClient, CoreLaunch, LogLine};
use throne_proto as pb;
use tokio::sync::{Mutex, broadcast, watch};

pub use supervisor::{CoreState, Supervisor};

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
    Busy,
    TunFailed(String),
    StrictRouteUnavailable(String),
    StartFailed(String),
    Exiting,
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
            Self::Busy => "busy",
            Self::TunFailed(_) => "tun_failed",
            Self::StrictRouteUnavailable(_) => "strict_route_unavailable",
            Self::StartFailed(_) => "start_failed",
            Self::Exiting => "exiting",
        }
    }
}

/// Why a profile cannot be built, or its `Start` request.
pub enum Built {
    Request(Box<pb::LoadConfigReq>),
    Refused(StartOutcome),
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
}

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
    /// `spmode_system_proxy`.
    system_proxy: Arc<AtomicBool>,
    /// `spmode_vpn`.
    tun: Arc<AtomicBool>,
    /// What the connected core's privilege probe answered.
    privileged: Arc<AtomicBool>,
}

/// Why Tun mode could not be switched on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunError {
    /// The core lacks the privileges Tun needs; grant them (`throne_sys::privileges`) and restart the core.
    NeedsPrivileges,
}

impl Engine {
    /// Starts the core; `resume` starts once it connects (the profile running at the last exit).
    pub fn new(launch: CoreLaunch, builder: Arc<dyn Builder>, resume: Option<i64>) -> Self {
        let (supervisor, mut events) = Supervisor::spawn(launch, resume);
        let shared = Arc::new(Mutex::new(Shared {
            client: None,
            running: None,
        }));
        let (state, _) = watch::channel(ConnectionState::Idle);
        let (notices, _) = broadcast::channel(1024);
        let (core_up_tx, core_up) = watch::channel(false);
        let engine = Self {
            supervisor,
            shared,
            builder,
            state: Arc::new(state),
            ops: Arc::new(Mutex::new(())),
            notices,
            core_up,
            system_proxy: Arc::new(AtomicBool::new(false)),
            tun: Arc::new(AtomicBool::new(false)),
            privileged: Arc::new(AtomicBool::new(false)),
        };
        let e = engine.clone();
        tokio::spawn(async move {
            while let Some(event) = events.recv().await {
                match event {
                    supervisor::Event::Started {
                        client,
                        resume,
                        privileged,
                    } => {
                        e.privileged.store(privileged, Ordering::SeqCst);
                        if !privileged && e.tun.swap(false, Ordering::SeqCst) {
                            let _ = e.notices.send(Notice::CoreLog(
                                "[Tun] The remembered Tun mode could not be restored: the core runs without the privileges Tun needs."
                                    .into(),
                            ));
                        }
                        e.shared.lock().await.client = Some(client);
                        let _ = core_up_tx.send(true);
                        if let Some(id) = resume {
                            let e = e.clone();
                            tokio::spawn(async move {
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
                        e.supervisor.set_resume(resume);
                        e.set_state(ConnectionState::Idle);
                        let _ = e.notices.send(Notice::Running(None));
                    }
                    supervisor::Event::GaveUp(reason) => {
                        let _ = e.notices.send(Notice::CoreGaveUp(reason));
                    }
                    supervisor::Event::ResumeDeclined => {
                        let _ = e.notices.send(Notice::ResumeDeclined);
                    }
                    supervisor::Event::Log(LogLine { text, .. }) => {
                        let _ = e.notices.send(Notice::CoreLog(text));
                    }
                }
            }
        });
        engine
    }

    fn set_state(&self, s: ConnectionState) {
        self.state.send_replace(s);
        let _ = self.notices.send(Notice::State(s));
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
    pub async fn set_tun(&self, enable: bool) -> Result<bool, TunError> {
        if enable == self.tun() {
            return Ok(false);
        }
        if enable && !self.core_privileged() {
            return Err(TunError::NeedsPrivileges);
        }
        self.tun.store(enable, Ordering::SeqCst);
        let running = self.shared.lock().await.running;
        match running {
            Some(id) => Ok(self.start(id).await == StartOutcome::Started),
            None => Ok(false),
        }
    }

    /// `requestStart`: builds the profile and starts it, replacing the running one.
    pub async fn start(&self, profile_id: i64) -> StartOutcome {
        let _op = self.ops.lock().await;
        let req = match self.builder.build(profile_id, self.tun()) {
            Built::Request(req) => req,
            Built::Refused(outcome) => return outcome,
        };
        let Some(client) = self.client(supervisor::CONNECT_TIMEOUT).await else {
            let reason = self.supervisor.last_core_error();
            return StartOutcome::CoreUnavailable(reason);
        };
        if self.shared.lock().await.running.is_some() {
            // Switching: the running profile stops first.
            self.set_state(ConnectionState::Stopping);
            if let Err(e) = client.stop(&pb::EmptyReq {}).await {
                tracing::warn!("stopping the running profile failed: {e}");
            }
            self.shared.lock().await.running = None;
        }
        self.set_state(ConnectionState::Connecting);
        let outcome = match client.start(&req).await {
            Err(e) => StartOutcome::CoreUnavailable(e.to_string()),
            Ok(resp) if !resp.error().is_empty() => {
                let error = resp.error().to_owned();
                if error.to_ascii_lowercase().contains("fwpm") {
                    StartOutcome::StrictRouteUnavailable(error)
                } else if error.contains("configure tun interface") {
                    StartOutcome::TunFailed(error)
                } else {
                    StartOutcome::StartFailed(error)
                }
            }
            Ok(_) => StartOutcome::Started,
        };
        if outcome == StartOutcome::Started {
            self.shared.lock().await.running = Some(profile_id);
            if self.system_proxy() {
                self.apply_system_proxy(true);
            }
            self.set_state(ConnectionState::Running);
            let _ = self.notices.send(Notice::Running(Some(profile_id)));
        } else {
            self.set_state(ConnectionState::Idle);
        }
        outcome
    }

    /// `requestStop`: stops the running profile; nothing to do when none runs.
    pub async fn stop(&self) {
        let _op = self.ops.lock().await;
        let mut s = self.shared.lock().await;
        if s.running.is_none() {
            return;
        }
        let client = s.client.clone();
        s.running = None;
        drop(s);
        self.supervisor.set_resume(None);
        self.set_state(ConnectionState::Stopping);
        if self.system_proxy() {
            self.apply_system_proxy(false);
        }
        if let Some(client) = client
            && let Err(e) = client.stop(&pb::EmptyReq {}).await
        {
            tracing::warn!("Stop failed: {e}");
        }
        self.set_state(ConnectionState::Idle);
        let _ = self.notices.send(Notice::Running(None));
    }

    /// Stops the running profile, then the core.
    pub async fn shutdown(&self) {
        self.stop().await;
        self.supervisor.shutdown().await;
    }
}
