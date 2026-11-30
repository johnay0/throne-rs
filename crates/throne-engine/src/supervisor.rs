//! `Engine::CoreSupervisor` (`src/engine/supervisor/CoreSupervisor.cpp`): runs ThroneCore, accepts its
//! IPC connection, restarts it with backoff when it exits, and gives up when it keeps exiting.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use throne_ipc::{CoreClient, CoreLaunch, CoreProcess, IpcListener, LogLine, Stream};
use throne_proto as pb;
use tokio::sync::{mpsc, watch};

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
pub const STABLE: Duration = Duration::from_secs(60);
pub const BACKOFF_FIRST_MS: u64 = 500;
pub const BACKOFF_CAP_MS: u64 = 30_000;
pub const GIVE_UP_AFTER: u32 = 5;
pub const PROFILE_CRASH_WINDOW: Duration = Duration::from_secs(10);
pub const INTENT_RESTART_DELAY: Duration = Duration::from_millis(200);
/// `kPrivilegeProbeTimeoutMs`, `kPrivilegeProbeRetries`, `kPrivilegeProbeRetryMs`.
pub const PRIVILEGE_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
pub const PRIVILEGE_PROBE_RETRIES: u32 = 2;
pub const PRIVILEGE_PROBE_RETRY: Duration = Duration::from_secs(10);
const ERROR_MAX_CHARS: usize = 300;

/// `Engine::CoreState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreState {
    NotStarted,
    Starting,
    Connected,
    Backoff,
    GaveUp,
    ShuttingDown,
}

/// The kill switch as the core's launch sees it (`CoreProcess::Start`, `CoreSupervisor::onCoreExited`).
pub trait CoreGuard: Send + Sync + 'static {
    /// `guard_identity`: start the next core with `THRONE_GUARD=1` (kill_switch on, the identity not known to fail).
    fn wants_identity(&self) -> bool;
    /// `identityUnsupported`.
    fn identity_unsupported(&self) -> bool;
    /// `noteIdentityUnsupported`: a core exited with `kCoreIdentityExitCode` before it connected.
    fn note_identity_unsupported(&self, detail: String);
}

/// `API::PrivilegeInfo`: the core's privilege report. The options are unset where the core cannot tell.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Capabilities {
    /// euid 0 or the Tun capabilities (Linux), an elevated token (Windows).
    pub privileged: bool,
    /// Linux: /dev/net/tun opened read-write.
    pub tun_device: Option<bool>,
    /// Linux: CAP_NET_ADMIN in the effective set.
    pub net_admin: Option<bool>,
    /// `kill_switch_privilege`: Linux euid 0 with CAP_NET_ADMIN, macOS euid 0; unset on Windows.
    pub kill_switch: Option<bool>,
    /// The first failing reason, plain English; empty when nothing failed.
    pub detail: String,
}

impl Capabilities {
    pub fn from_reply(r: &pb::IsPrivilegedResponse) -> Self {
        Self {
            privileged: r.has_privilege(),
            tun_device: r.tun_device,
            net_admin: r.net_admin,
            kill_switch: r.kill_switch_privilege,
            detail: r.detail().to_owned(),
        }
    }
}

/// What the supervisor tells the engine.
pub enum Event {
    /// A verified core connected and answered the privilege probe (`None` when it did not answer). `resume`:
    /// the profile to start again.
    Started {
        client: CoreClient,
        capabilities: Option<Capabilities>,
        resume: Option<i64>,
    },
    /// The core exited unexpectedly.
    Exited {
        was_connected: bool,
    },
    /// The core kept exiting and is no longer restarted until `restart()`.
    GaveUp(String),
    /// "Core exits too frequently": the profile is not resumed again.
    ResumeDeclined,
    /// A retried privilege probe answered (`onPrivilegeProbed` with `attempt > 0`).
    Capabilities(Capabilities),
    Log(LogLine),
    /// A line of Throne's own for the log view.
    Message(String),
}

enum Command {
    Restart {
        resume: Option<i64>,
    },
    SetResume(Option<i64>),
    Shutdown(tokio::sync::oneshot::Sender<()>),
    /// `killForExit`: kill the core now; nothing restarts it.
    Kill,
}

/// Talks to the supervisor task.
#[derive(Clone)]
pub struct Supervisor {
    commands: mpsc::UnboundedSender<Command>,
    state: watch::Receiver<CoreState>,
    last_error: Arc<Mutex<String>>,
    /// The running core's process id, 0 while none runs.
    core_pid: Arc<std::sync::atomic::AtomicU32>,
    /// The running core was started with `THRONE_GUARD=1`.
    guard_identity: Arc<std::sync::atomic::AtomicBool>,
    guard: Option<Arc<dyn CoreGuard>>,
    /// `consecutiveFailures`.
    failures: Arc<std::sync::atomic::AtomicU32>,
}

impl Supervisor {
    /// Starts the supervisor task; the first core starts at once. `resume` starts once it connects.
    pub fn spawn(
        launch: CoreLaunch,
        resume: Option<i64>,
        guard: Option<Arc<dyn CoreGuard>>,
    ) -> (Self, mpsc::UnboundedReceiver<Event>) {
        let (commands, rx) = mpsc::unbounded_channel();
        let (events, events_rx) = mpsc::unbounded_channel();
        let (state_tx, state) = watch::channel(CoreState::NotStarted);
        let last_error = Arc::new(Mutex::new(String::new()));
        let core_pid = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let guard_identity = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let failures = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let task = Task {
            shared_failures: failures.clone(),
            core_pid: core_pid.clone(),
            guard_identity: guard_identity.clone(),
            guard: guard.clone(),
            launch,
            commands: rx,
            events,
            state: state_tx,
            last_error: last_error.clone(),
            resume,
            failures: 0,
            start_failures: 0,
            last_profile_crash: None,
        };
        tokio::spawn(task.run());
        (
            Self {
                commands,
                state,
                last_error,
                core_pid,
                guard_identity,
                guard,
                failures,
            },
            events_rx,
        )
    }

    pub fn state(&self) -> CoreState {
        *self.state.borrow()
    }

    pub fn state_watch(&self) -> watch::Receiver<CoreState> {
        self.state.clone()
    }

    /// `corePid`: the running core's process id, if one runs.
    pub fn core_pid(&self) -> Option<u32> {
        Some(self.core_pid.load(std::sync::atomic::Ordering::Relaxed)).filter(|p| *p != 0)
    }

    /// `runningWithoutGuardIdentity`: a connected core started without `THRONE_GUARD`, whose own traffic an armed
    /// guard would block. Always false on Windows, where the guard knows the core by its executable.
    pub fn running_without_guard_identity(&self) -> bool {
        if cfg!(windows) {
            return false;
        }
        // A restart for the guard could never give it the identity here.
        if self.guard.as_ref().is_none_or(|g| g.identity_unsupported()) {
            return false;
        }
        self.state() == CoreState::Connected
            && !self
                .guard_identity
                .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// `lastCoreError`: what the last core that exited said about it, one line.
    pub fn last_core_error(&self) -> String {
        self.last_error
            .lock()
            .map(|e| e.clone())
            .unwrap_or_default()
    }

    /// "Restart core": kills a running core (no failure counted) and starts a new one, which resumes `resume`.
    pub fn restart(&self, resume: Option<i64>) {
        let _ = self.commands.send(Command::Restart { resume });
    }

    /// The profile to start again when a restarted core connects (the running one, or none).
    pub fn set_resume(&self, resume: Option<i64>) {
        let _ = self.commands.send(Command::SetResume(resume));
    }

    /// `consecutiveFailures`: core exits since the last stable run (or a restart asked for).
    pub fn consecutive_failures(&self) -> u32 {
        self.failures.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// `killForExit`: the second stop signal kills the core at once, whatever the teardown waits on.
    pub fn kill_for_exit(&self) {
        let _ = self.commands.send(Command::Kill);
    }

    /// Stops restarting and kills the core; resolves once it is gone.
    pub async fn shutdown(&self) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        if self.commands.send(Command::Shutdown(tx)).is_ok() {
            let _ = rx.await;
        }
    }
}

type ProbeReply = (u32, Result<pb::IsPrivilegedResponse, throne_ipc::IpcError>);

async fn probe_privileges(
    client: &CoreClient,
) -> Result<pb::IsPrivilegedResponse, throne_ipc::IpcError> {
    client
        .call("IsPrivileged", &pb::EmptyReq {}, PRIVILEGE_PROBE_TIMEOUT)
        .await
}

/// The retry `attempt` of a privilege probe that did not answer, 10 s later.
fn retry_probe(client: &CoreClient, attempt: u32, done: &mpsc::UnboundedSender<ProbeReply>) {
    let (client, done) = (client.clone(), done.clone());
    tokio::spawn(async move {
        tokio::time::sleep(PRIVILEGE_PROBE_RETRY).await;
        if done.is_closed() || client.is_closed() {
            return;
        }
        let reply = probe_privileges(&client).await;
        let _ = done.send((attempt, reply));
    });
}

/// `coreSupervisorIsPanicLine`.
fn is_panic_line(line: &str) -> bool {
    line.starts_with("Core panicked:")
        || line.starts_with("panic:")
        || line.starts_with("fatal error:")
}

/// `coreSupervisorOneLine`: control characters as spaces, whitespace simplified, at most 300 chars.
fn one_line(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let simplified = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if simplified.chars().count() > ERROR_MAX_CHARS {
        let cut: String = simplified.chars().take(ERROR_MAX_CHARS - 3).collect();
        format!("{cut}...")
    } else {
        simplified
    }
}

/// One core generation's stderr: the first panic line, else the last unindented line that is no goroutine
/// header or register dump (`coreSupervisorNoteStderrLine`).
#[derive(Default)]
struct StderrTail {
    panic: String,
    last: String,
}

impl StderrTail {
    fn note(&mut self, line: &str) {
        if !self.panic.is_empty() {
            return;
        }
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() || line.starts_with(' ') || line.starts_with('\t') {
            return;
        }
        if is_panic_line(line) {
            self.panic = one_line(line);
            return;
        }
        if line.starts_with("goroutine ") || is_register_dump(line) {
            return;
        }
        self.last = one_line(strip_go_log_stamp(line));
    }

    fn cause(&self) -> String {
        if self.panic.is_empty() {
            self.last.clone()
        } else {
            self.panic.clone()
        }
    }
}

/// `^[a-z][a-z0-9]{0,7}\s+0x[0-9a-f]+$`.
fn is_register_dump(line: &str) -> bool {
    let mut parts = line.split_whitespace();
    let (Some(reg), Some(val), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let reg_ok = reg.len() <= 8
        && reg.starts_with(|c: char| c.is_ascii_lowercase())
        && reg
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    reg_ok
        && val.strip_prefix("0x").is_some_and(|h| {
            !h.is_empty()
                && h.chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        })
}

/// Go's `log` prefix `2006/01/02 15:04:05[.000] `.
fn strip_go_log_stamp(line: &str) -> &str {
    let b = line.as_bytes();
    let stamp = b.len() > 20
        && b[4] == b'/'
        && b[7] == b'/'
        && b[10] == b' '
        && b[13] == b':'
        && b[16] == b':'
        && [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
            .iter()
            .all(|&i| b[i].is_ascii_digit());
    if !stamp {
        return line;
    }
    let mut end = 19;
    if b.get(19) == Some(&b'.') {
        end = 20;
        while b.get(end).is_some_and(u8::is_ascii_digit) {
            end += 1;
        }
    }
    if b.get(end) == Some(&b' ') {
        &line[end + 1..]
    } else {
        line
    }
}

struct Task {
    shared_failures: Arc<std::sync::atomic::AtomicU32>,
    launch: CoreLaunch,
    commands: mpsc::UnboundedReceiver<Command>,
    events: mpsc::UnboundedSender<Event>,
    state: watch::Sender<CoreState>,
    last_error: Arc<Mutex<String>>,
    core_pid: Arc<std::sync::atomic::AtomicU32>,
    guard_identity: Arc<std::sync::atomic::AtomicBool>,
    guard: Option<Arc<dyn CoreGuard>>,
    /// `m_startWhenUp`.
    resume: Option<i64>,
    failures: u32,
    start_failures: u32,
    last_profile_crash: Option<Instant>,
}

/// How one core generation ended.
enum Ended {
    /// It exited by itself (or did not connect in time).
    Exit {
        was_connected: bool,
        connected_at: Option<Instant>,
    },
    Restart {
        resume: Option<i64>,
    },
    /// It exited with `kCoreIdentityExitCode`: not a failure; the next core starts without `THRONE_GUARD`.
    Identity,
    Shutdown(tokio::sync::oneshot::Sender<()>),
    /// Killed for the exit: waits for the shutdown.
    Killed,
}

impl Task {
    fn set_state(&self, s: CoreState) {
        let _ = self.state.send(s);
    }

    fn set_failures(&mut self, n: u32) {
        self.failures = n;
        self.shared_failures
            .store(n, std::sync::atomic::Ordering::SeqCst);
    }

    /// After `killForExit`: nothing restarts; only the shutdown is answered.
    async fn wait_for_shutdown(&mut self) {
        self.set_state(CoreState::ShuttingDown);
        loop {
            match self.commands.recv().await {
                None => return,
                Some(Command::Shutdown(done)) => {
                    let _ = done.send(());
                    return;
                }
                Some(_) => {}
            }
        }
    }

    async fn run(mut self) {
        let mut delay = Duration::ZERO;
        loop {
            if !delay.is_zero() {
                self.set_state(CoreState::Backoff);
                let sleep = tokio::time::sleep(delay);
                tokio::pin!(sleep);
                loop {
                    tokio::select! {
                        () = &mut sleep => break,
                        cmd = self.commands.recv() => match cmd {
                            None => return,
                            Some(Command::Shutdown(done)) => {
                                self.set_state(CoreState::ShuttingDown);
                                let _ = done.send(());
                                return;
                            }
                            Some(Command::Restart { resume }) => {
                                self.resume = resume;
                                self.set_failures(0);
                                self.start_failures = 0;
                                break;
                            }
                            Some(Command::SetResume(r)) => self.resume = r,
                            Some(Command::Kill) => {
                                self.wait_for_shutdown().await;
                                return;
                            }
                        },
                    }
                }
            }
            self.set_state(CoreState::Starting);
            let ended = self.generation().await;
            self.core_pid.store(0, std::sync::atomic::Ordering::Relaxed);
            match ended {
                Ended::Shutdown(done) => {
                    self.set_state(CoreState::ShuttingDown);
                    let _ = done.send(());
                    return;
                }
                Ended::Killed => {
                    self.wait_for_shutdown().await;
                    return;
                }
                Ended::Identity => {
                    let _ = self
                        .events
                        .send(Event::Message("[Warn] Restarting the core ...".into()));
                    delay = INTENT_RESTART_DELAY;
                }
                Ended::Restart { resume } => {
                    // Not a core failure: it leaves the counters and any give-up.
                    self.resume = resume;
                    self.set_failures(0);
                    self.start_failures = 0;
                    if let Ok(mut e) = self.last_error.lock() {
                        e.clear();
                    }
                    delay = INTENT_RESTART_DELAY;
                }
                Ended::Exit {
                    was_connected,
                    connected_at,
                } => {
                    if was_connected && connected_at.is_some_and(|t| t.elapsed() >= STABLE) {
                        self.set_failures(0);
                    }
                    self.set_failures(self.failures + 1);
                    if !was_connected {
                        self.start_failures += 1;
                    }
                    if was_connected {
                        let too_frequent = self
                            .last_profile_crash
                            .is_some_and(|t| t.elapsed() < PROFILE_CRASH_WINDOW);
                        self.last_profile_crash = if too_frequent {
                            None
                        } else {
                            Some(Instant::now())
                        };
                        if too_frequent && self.resume.is_some() {
                            self.resume = None;
                            let _ = self.events.send(Event::ResumeDeclined);
                        }
                    }
                    let _ = self.events.send(Event::Exited { was_connected });
                    if (self.failures >= GIVE_UP_AFTER && self.resume.is_none())
                        || (!was_connected && self.start_failures >= GIVE_UP_AFTER)
                    {
                        self.resume = None;
                        let mut reason = if !was_connected && self.start_failures >= GIVE_UP_AFTER {
                            format!(
                                "the core exited {} times without connecting",
                                self.start_failures
                            )
                        } else {
                            "the core kept exiting".to_owned()
                        };
                        let last = self
                            .last_error
                            .lock()
                            .map(|e| e.clone())
                            .unwrap_or_default();
                        if !last.is_empty() {
                            reason += &format!("; last error: {last}");
                        }
                        self.set_state(CoreState::GaveUp);
                        let _ = self.events.send(Event::GaveUp(reason));
                        // Wait for a restart request (or shutdown); a resume change does not wake it.
                        loop {
                            match self.commands.recv().await {
                                None => return,
                                Some(Command::Shutdown(done)) => {
                                    self.set_state(CoreState::ShuttingDown);
                                    let _ = done.send(());
                                    return;
                                }
                                Some(Command::Restart { resume }) => {
                                    self.resume = resume;
                                    self.set_failures(0);
                                    self.start_failures = 0;
                                    break;
                                }
                                Some(Command::SetResume(r)) => self.resume = r,
                                Some(Command::Kill) => {}
                            }
                        }
                        delay = Duration::ZERO;
                        continue;
                    }
                    let exp = (self.failures - 1).min(6);
                    delay = Duration::from_millis((BACKOFF_FIRST_MS << exp).min(BACKOFF_CAP_MS));
                }
            }
        }
    }

    /// One core process, from spawn to exit.
    async fn generation(&mut self) -> Ended {
        let listener = match IpcListener::bind() {
            Ok(l) => l,
            Err(e) => {
                self.note_error(format!("cannot listen for the core: {e}"));
                return Ended::Exit {
                    was_connected: false,
                    connected_at: None,
                };
            }
        };
        // `guard_identity`: never inherited, decided for each core.
        let mut launch = self.launch.clone();
        launch.kill_switch = self.guard.as_ref().is_some_and(|g| g.wants_identity());
        self.guard_identity
            .store(launch.kill_switch, std::sync::atomic::Ordering::SeqCst);
        let (mut process, mut logs) = match CoreProcess::spawn(&launch, &listener.full_name()) {
            Ok(p) => p,
            Err(e) => {
                self.note_error(one_line(&format!("failed to start the core: {e}")));
                return Ended::Exit {
                    was_connected: false,
                    connected_at: None,
                };
            }
        };
        let pid = process.pid();
        self.core_pid
            .store(pid, std::sync::atomic::Ordering::Relaxed);
        let mut tail = StderrTail::default();
        let mut timed_out = false;

        // Waiting for the core to dial back, from its own PID.
        let accept = tokio::time::timeout(CONNECT_TIMEOUT, listener.accept_from(pid));
        tokio::pin!(accept);
        let stream = loop {
            tokio::select! {
                r = &mut accept => match r {
                    Ok(Ok(stream)) => break Some(stream),
                    Ok(Err(e)) => {
                        tracing::warn!("core connection refused: {e}");
                        break None;
                    }
                    Err(_) => {
                        timed_out = true;
                        tracing::warn!("The core did not connect within {} s, restarting it.", CONNECT_TIMEOUT.as_secs());
                        break None;
                    }
                },
                line = logs.recv() => if let Some(line) = line {
                    self.forward(&line, &mut tail);
                },
                status = process.wait() => {
                    self.drain(&mut logs, &mut tail).await;
                    self.note_exit();
                    let code = status.ok().and_then(|s| s.code());
                    if let Some(end) = self.identity_exit(code, &tail) {
                        return end;
                    }
                    self.note_error(tail.cause());
                    return Ended::Exit { was_connected: false, connected_at: None };
                }
                cmd = self.commands.recv() => match self.on_command(cmd) {
                    Some(end) => {
                        let _ = process.kill().await;
                        return end;
                    }
                    None => continue,
                },
            }
        };
        let Some(stream) = stream else {
            let _ = process.kill().await;
            self.drain(&mut logs, &mut tail).await;
            let cause = tail.cause();
            self.note_error(if timed_out && !is_panic_line(&cause) {
                format!("did not connect within {} s", CONNECT_TIMEOUT.as_secs())
            } else {
                cause
            });
            return Ended::Exit {
                was_connected: false,
                connected_at: None,
            };
        };

        let client = CoreClient::new(stream);
        {
            let events = self.events.clone();
            client.set_failure_log(Arc::new(move |line| {
                let _ = events.send(Event::Message(line));
            }));
        }
        // `startPrivilegeProbe`: 5 s, then up to two retries 10 s apart, which only update the answer.
        let (probes_tx, mut probes) = mpsc::unbounded_channel();
        let reply = probe_privileges(&client).await;
        // A dropped channel means the core is exiting: it is not announced, and its exit counts as one that never
        // connected.
        let announced = reply.is_ok() || !client.is_closed();
        let connected_at = Instant::now();
        if announced {
            let capabilities = self.probed(0, reply);
            if capabilities.is_none() {
                retry_probe(&client, 1, &probes_tx);
            }
            self.start_failures = 0;
            self.set_state(CoreState::Connected);
            let _ = self.events.send(Event::Started {
                client: client.clone(),
                capabilities,
                resume: self.resume.take(),
            });
        }
        loop {
            tokio::select! {
                line = logs.recv() => if let Some(line) = line {
                    self.forward(&line, &mut tail);
                },
                _ = process.wait() => {
                    self.drain(&mut logs, &mut tail).await;
                    self.note_exit();
                    self.note_error(tail.cause());
                    return Ended::Exit {
                        was_connected: announced,
                        connected_at: announced.then_some(connected_at),
                    };
                }
                Some((attempt, reply)) = probes.recv() => {
                    if reply.is_err() && client.is_closed() {
                        continue;
                    }
                    if let Some(caps) = self.probed(attempt, reply) {
                        let _ = self.events.send(Event::Capabilities(caps));
                    } else if attempt < PRIVILEGE_PROBE_RETRIES && !client.is_closed() {
                        retry_probe(&client, attempt + 1, &probes_tx);
                    }
                }
                cmd = self.commands.recv() => {
                    if let Some(end) = self.on_command(cmd) {
                        let _ = process.kill().await;
                        let _ = process.wait().await;
                        return end;
                    }
                }
            }
        }
    }

    /// `onCoreExited`'s identity case: a core that never connected and could not adopt the guard group. Not a
    /// start failure: the kill switch fails closed instead, and the next core starts without `THRONE_GUARD`.
    fn identity_exit(&self, code: Option<i32>, tail: &StderrTail) -> Option<Ended> {
        let guard = self.guard.as_ref()?;
        if code != Some(crate::killswitch::CORE_IDENTITY_EXIT_CODE) || guard.identity_unsupported()
        {
            return None;
        }
        let cause = tail.cause();
        let detail = if cause.is_empty() {
            "kill switch: cannot adopt the guard group".to_owned()
        } else {
            cause
        };
        tracing::warn!(
            "[Core] The core cannot adopt the kill-switch group ({detail}); restarting it without the guard identity"
        );
        guard.note_identity_unsupported(detail);
        Some(Ended::Identity)
    }

    fn on_command(&mut self, cmd: Option<Command>) -> Option<Ended> {
        match cmd {
            None => {
                let (tx, _) = tokio::sync::oneshot::channel();
                Some(Ended::Shutdown(tx))
            }
            Some(Command::Shutdown(done)) => Some(Ended::Shutdown(done)),
            Some(Command::Restart { resume }) => Some(Ended::Restart { resume }),
            Some(Command::Kill) => Some(Ended::Killed),
            Some(Command::SetResume(r)) => {
                self.resume = r;
                None
            }
        }
    }

    /// "[Fatal] Core exited, cleaning up..." for a core that exited by itself.
    fn note_exit(&self) {
        let _ = self.events.send(Event::Message(
            "[Fatal] Core exited, cleaning up...".to_owned(),
        ));
    }

    /// `onPrivilegeProbed`'s "elevated:" line; the capabilities when the probe answered.
    fn probed(
        &self,
        attempt: u32,
        reply: Result<pb::IsPrivilegedResponse, throne_ipc::IpcError>,
    ) -> Option<Capabilities> {
        let caps = reply.ok().map(|r| Capabilities::from_reply(&r));
        let mut line = format!(
            "elevated: {}",
            if caps.as_ref().is_some_and(|c| c.privileged) {
                "yes"
            } else {
                "no"
            }
        );
        if let Some(c) = caps.as_ref().filter(|c| !c.detail.is_empty()) {
            line += &format!(" ({})", c.detail);
        }
        if attempt > 0 {
            line += &format!(" (retry {attempt})");
        }
        tracing::info!("{line}");
        caps
    }

    fn forward(&self, line: &LogLine, tail: &mut StderrTail) {
        if line.stream == Stream::Stderr {
            tail.note(&line.text);
        }
        let _ = self.events.send(Event::Log(line.clone()));
    }

    /// The last lines a dying core wrote, which carry its fatal error.
    async fn drain(&self, logs: &mut mpsc::UnboundedReceiver<LogLine>, tail: &mut StderrTail) {
        let deadline = tokio::time::sleep(Duration::from_millis(200));
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                line = logs.recv() => match line {
                    Some(line) => self.forward(&line, tail),
                    None => return,
                },
                () = &mut deadline => return,
            }
        }
    }

    fn note_error(&self, line: String) {
        if line.is_empty() {
            return;
        }
        if let Ok(mut e) = self.last_error.lock() {
            *e = line;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stderr_cause() {
        let mut t = StderrTail::default();
        for l in [
            "2026/11/28 10:00:00.123 starting",
            "goroutine 1 [running]:",
            "rax    0x1",
            "2026/11/28 10:00:01 listen tcp 127.0.0.1:2080: bind: address already in use",
        ] {
            t.note(l);
        }
        assert_eq!(
            t.cause(),
            "listen tcp 127.0.0.1:2080: bind: address already in use"
        );
        t.note("panic: runtime error: index out of range");
        t.note("later line");
        assert_eq!(t.cause(), "panic: runtime error: index out of range");
        assert_eq!(one_line(&"x".repeat(400)).chars().count(), 300);
    }
}
