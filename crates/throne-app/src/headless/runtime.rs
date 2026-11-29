//! The state machines of `HeadlessRuntime` (`src/engine/headless/HeadlessRuntime.cpp`) and `RuntimeStatus`
//! (`RuntimeStatus.cpp`), kept free of the engine so they can be tested: the exit decision (first exit wins, a
//! stop during a restart turns it into a stop, a second stop signal kills the core), the progress watchdog
//! (exit 71 for a hung start or stop, 70 for a core that stays unusable, or a core reset in stay-up mode), the
//! core-unusable clock, readiness steps and the one-line summary systemd shows as STATUS.

use std::time::{Duration, Instant};

use throne_engine::ConnectionState;

/// `ExitCode` (`include/engine/app/ExitCodes.h`).
pub mod exit_code {
    pub const OK: i32 = 0;
    pub const FATAL: i32 = 1;
    pub const CORE_GAVE_UP: i32 = 70;
    pub const STUCK: i32 = 71;
    pub const RESTART: i32 = 75;
    pub const CONFIG: i32 = 78;
}

/// `kWatchdogTickMs`.
pub const WATCHDOG_TICK: Duration = Duration::from_secs(5);
/// `kConnectingLimitMs`, `kStoppingLimitMs`, `kCoreUnusableLimitMs`.
pub const CONNECTING_LIMIT: Duration = Duration::from_secs(180);
pub const STOPPING_LIMIT: Duration = Duration::from_secs(90);
pub const CORE_UNUSABLE_LIMIT: Duration = Duration::from_secs(60);
/// `kStayUpRetryMs`.
pub const STAY_UP_RETRY: Duration = Duration::from_secs(5 * 60);
/// `kHeadlessRuntimeReadyWarnMs`.
pub const READY_WARN: Duration = Duration::from_secs(20);

/// What a stop or exit request does (`terminate`, `stopSignal`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitStep {
    /// Recorded: the teardown starts with this code.
    Recorded,
    /// A stop during a restart: the process now exits 0. `logged` when the teardown already wrote the restart's
    /// `last_exit`, so this one is written and logged now.
    StopOverride { logged: bool },
    /// Dropped, with the line to log.
    Ignored(String),
    /// The second stop signal: kill the core now (logged as a warning).
    KillCore(String),
}

/// `HeadlessRuntime`'s exit bookkeeping.
#[derive(Debug, Default)]
pub struct ExitState {
    code: Option<i32>,
    reason: String,
    stop_override: bool,
    /// The teardown runs (`m_terminating`).
    terminating: bool,
    fast_path_used: bool,
}

impl ExitState {
    /// `terminate`: the first wins; a stop (0) during a 75 turns the result into 0.
    pub fn terminate(&mut self, code: i32, reason: &str) -> ExitStep {
        if let Some(recorded) = self.code {
            if code == exit_code::OK && recorded == exit_code::RESTART && !self.stop_override {
                self.stop_override = true;
                self.reason = reason.to_owned();
                return ExitStep::StopOverride {
                    logged: self.terminating,
                };
            }
            return ExitStep::Ignored(format!(
                "Exit {code} ({reason}) ignored: already exiting with {}.",
                self.exit_code(-1)
            ));
        }
        self.code = Some(code);
        self.reason = reason.to_owned();
        ExitStep::Recorded
    }

    /// `stopSignal`: SIGTERM / SIGINT. The first stops; one during a restart turns it into a stop; the next one
    /// kills the core, once.
    pub fn stop_signal(&mut self, name: &str) -> ExitStep {
        match self.code {
            None => self.terminate(exit_code::OK, name),
            Some(exit_code::RESTART) if !self.stop_override => self.terminate(exit_code::OK, name),
            Some(_) => {
                if std::mem::replace(&mut self.fast_path_used, true) {
                    ExitStep::Ignored(format!("{name} ignored: the core is already being killed."))
                } else {
                    ExitStep::KillCore(format!("{name}: second signal: killing the core"))
                }
            }
        }
    }

    /// `onSignal(SIGHUP)`: whether a hang-up is judged at all (while exiting only one that can turn a restart
    /// into a stop counts).
    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn hangup_judged(&self) -> bool {
        !self.exiting() || (self.code == Some(exit_code::RESTART) && !self.stop_override)
    }

    /// `runTerminate`: the code and reason the teardown logs and writes; `None` when nothing was recorded or
    /// the teardown already runs.
    pub fn begin_teardown(&mut self) -> Option<(i32, String)> {
        if self.terminating || self.code.is_none() {
            return None;
        }
        self.terminating = true;
        Some((self.exit_code(-1), self.reason.clone()))
    }

    /// The recorded code (with the stop override), else `fallback`.
    pub fn exit_code(&self, fallback: i32) -> i32 {
        match self.code {
            None => fallback,
            Some(_) if self.stop_override => exit_code::OK,
            Some(c) => c,
        }
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// `terminating()`: an exit is recorded.
    pub fn exiting(&self) -> bool {
        self.code.is_some()
    }
}

/// The "EXIT n: reason" line: info for 0 and 75, a warning otherwise.
pub fn exit_line(code: i32, reason: &str) -> (bool, String) {
    (
        code != exit_code::OK && code != exit_code::RESTART,
        format!("EXIT {code}: {reason}"),
    )
}

/// What the watchdog found past its limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stuck {
    /// Connecting for so many seconds.
    Connecting(u64),
    /// Stopping for so many seconds.
    Stopping(u64),
    /// The core has not been usable for so many seconds.
    CoreUnusable(u64),
}

impl Stuck {
    pub fn code(self) -> i32 {
        match self {
            Self::Connecting(_) | Self::Stopping(_) => exit_code::STUCK,
            Self::CoreUnusable(_) => exit_code::CORE_GAVE_UP,
        }
    }

    /// The reason, with the profile name for a start or stop.
    pub fn reason(self, name: &str) -> String {
        match self {
            Self::Connecting(s) => format!("connecting to {name} for {s} s"),
            Self::Stopping(s) => format!("stopping {name} for {s} s"),
            Self::CoreUnusable(s) => format!("the core has not been usable for {s} s"),
        }
    }
}

/// What a watchdog tick asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchdogAction {
    Nothing,
    /// `terminate(code, reason)`.
    Exit(Stuck),
    /// Stay-up mode: one error line and a core reset for this episode.
    ResetCore(Stuck),
}

/// `evaluateWatchdog` / `stuck`.
#[derive(Debug, Default)]
pub struct Watchdog {
    /// A stay-up episode already acted; cleared once no limit is passed.
    episode: bool,
}

impl Watchdog {
    pub fn tick(
        &mut self,
        connecting: Duration,
        stopping: Duration,
        core_unusable: Duration,
        stay_up: bool,
    ) -> WatchdogAction {
        let stuck = if connecting > CONNECTING_LIMIT {
            Stuck::Connecting(connecting.as_secs())
        } else if stopping > STOPPING_LIMIT {
            Stuck::Stopping(stopping.as_secs())
        } else if core_unusable > CORE_UNUSABLE_LIMIT {
            Stuck::CoreUnusable(core_unusable.as_secs())
        } else {
            self.episode = false;
            return WatchdogAction::Nothing;
        };
        if !stay_up {
            return WatchdogAction::Exit(stuck);
        }
        if std::mem::replace(&mut self.episode, true) {
            return WatchdogAction::Nothing;
        }
        WatchdogAction::ResetCore(stuck)
    }
}

/// `coreUnusableMs`: how long the core has been unusable, measured from the later of the moment it became
/// unusable and its last supervisor state change, so each bounded state (connect timeout, backoff) counts on
/// its own; 0 while usable or settled (gave up, shutting down).
#[derive(Debug, Default)]
pub struct UnusableClock {
    since: Option<Instant>,
}

impl UnusableClock {
    /// A supervisor state change restarts the clock.
    pub fn state_changed(&mut self) {
        self.since = None;
    }

    /// Sampled on every tick: the first unusable sample starts the clock.
    pub fn sample(&mut self, usable_or_settled: bool, now: Instant) -> Duration {
        if usable_or_settled {
            self.since = None;
            return Duration::ZERO;
        }
        now.duration_since(*self.since.get_or_insert(now))
    }
}

/// `RuntimeStatus::Step`.
pub mod step {
    pub const API: u8 = 1;
    pub const CORE: u8 = 2;
    pub const KILL_SWITCH: u8 = 4;
    pub const RESUME: u8 = 8;
    pub const ALL: u8 = API | CORE | KILL_SWITCH | RESUME;
}

/// `pendingSteps`.
pub fn pending_steps(steps: u8) -> Vec<&'static str> {
    [
        (step::API, "api"),
        (step::CORE, "core"),
        (step::KILL_SWITCH, "kill_switch"),
        (step::RESUME, "resume"),
    ]
    .into_iter()
    .filter(|(s, _)| steps & s == 0)
    .map(|(_, name)| name)
    .collect()
}

/// What `RuntimeStatus::summary` reads.
#[derive(Debug, Clone, Default)]
pub struct SummaryInput {
    pub shutting_down: bool,
    pub ready: bool,
    pub gave_up: bool,
    pub core_usable: bool,
    /// `consecutiveFailures`.
    pub failures: u32,
    pub state: Option<ConnectionState>,
    /// The target's name while connecting, the running one's otherwise.
    pub name: String,
    pub tun: bool,
    pub degraded: Option<String>,
}

/// `runtimeStatusOneLine`: sd_notify STATUS and the log are line-oriented.
fn one_line(text: String) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() || c == '\u{2028}' || c == '\u{2029}' {
                ' '
            } else {
                c
            }
        })
        .collect()
}

/// `RuntimeStatus::summary`: "Starting" | "Idle" | "Connecting X" | "Connected X (Tun)" | "Stopping X" |
/// "Starting core" | "Core restarting n/5" | "Degraded: <code>" | "Stopping".
pub fn summary(i: &SummaryInput) -> String {
    if i.shutting_down {
        return "Stopping".into();
    }
    if !i.ready {
        return "Starting".into();
    }
    if i.gave_up {
        return "Degraded: core_gave_up".into();
    }
    if !i.core_usable {
        if i.failures > 0 {
            return format!(
                "Core restarting {}/{}",
                i.failures,
                throne_engine::supervisor::GIVE_UP_AFTER
            );
        }
        return "Starting core".into();
    }
    match i.state {
        Some(ConnectionState::Connecting) => return one_line(format!("Connecting {}", i.name)),
        Some(ConnectionState::Stopping) => return one_line(format!("Stopping {}", i.name)),
        Some(ConnectionState::Running) => {
            let mut line = format!("Connected {}", i.name);
            if i.tun {
                line += " (Tun)";
            }
            return one_line(line);
        }
        _ => {}
    }
    match &i.degraded {
        Some(reason) => format!("Degraded: {reason}"),
        None => "Idle".into(),
    }
}

/// `degradedReason` (`EngineHost::degradedReason`), from what it reads.
#[derive(Debug, Clone, Default)]
pub struct DegradedInput {
    pub headless: bool,
    pub core_gave_up: bool,
    /// `core_running`: the core's RPC is connected.
    pub core_running: bool,
    pub kill_switch_failed: bool,
    /// The API is enabled but not listening.
    pub api_unavailable: bool,
    pub tun_restore_held: bool,
    pub resume_suppressed: bool,
    /// `vpn_auth_failed` / `vpn_challenge_pending`.
    pub vpn: Option<&'static str>,
}

pub fn degraded_reason(i: &DegradedInput) -> Option<&'static str> {
    if !i.headless {
        if !i.core_running {
            return Some("core_unavailable");
        }
        return i.kill_switch_failed.then_some("kill_switch_failed");
    }
    if i.core_gave_up {
        Some("core_gave_up")
    } else if !i.core_running {
        Some("core_unavailable")
    } else if i.kill_switch_failed {
        Some("kill_switch_failed")
    } else if i.api_unavailable {
        Some("api_unavailable")
    } else if i.tun_restore_held {
        Some("tun_unavailable")
    } else if i.resume_suppressed {
        Some("resume_suppressed")
    } else {
        i.vpn
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exits() {
        let mut e = ExitState::default();
        assert_eq!(e.exit_code(5), 5);
        assert_eq!(e.terminate(75, "SIGHUP"), ExitStep::Recorded);
        assert!(e.hangup_judged());
        // A stop during the restart wins, once.
        assert_eq!(
            e.stop_signal("SIGTERM"),
            ExitStep::StopOverride { logged: false }
        );
        assert_eq!(e.exit_code(-1), 0);
        assert_eq!(e.reason(), "SIGTERM");
        assert!(!e.hangup_judged());
        assert_eq!(
            e.stop_signal("SIGTERM"),
            ExitStep::KillCore("SIGTERM: second signal: killing the core".into())
        );
        assert_eq!(
            e.stop_signal("SIGINT"),
            ExitStep::Ignored("SIGINT ignored: the core is already being killed.".into())
        );
        assert_eq!(
            e.terminate(70, "the core gave up: x"),
            ExitStep::Ignored(
                "Exit 70 (the core gave up: x) ignored: already exiting with 0.".into()
            )
        );
        assert_eq!(e.begin_teardown(), Some((0, "SIGTERM".into())));
        assert_eq!(e.begin_teardown(), None);

        // A stop while the restart's teardown runs is written then.
        let mut e = ExitState::default();
        e.terminate(75, "restart requested");
        assert_eq!(e.begin_teardown(), Some((75, "restart requested".into())));
        assert_eq!(
            e.terminate(0, "SIGHUP (the terminal hung up)"),
            ExitStep::StopOverride { logged: true }
        );

        // The first exit wins over a later give-up.
        let mut e = ExitState::default();
        e.terminate(71, "connecting to a for 181 s");
        assert!(matches!(e.terminate(0, "SIGTERM"), ExitStep::Ignored(_)));
        assert_eq!(e.exit_code(-1), 71);
        assert_eq!(exit_line(71, "x"), (true, "EXIT 71: x".to_owned()));
        assert!(!exit_line(75, "SIGHUP").0);
    }

    #[test]
    fn watchdog() {
        let s = Duration::from_secs;
        let mut w = Watchdog::default();
        assert_eq!(w.tick(s(180), s(0), s(60), false), WatchdogAction::Nothing);
        assert_eq!(
            w.tick(s(181), s(0), s(0), false),
            WatchdogAction::Exit(Stuck::Connecting(181))
        );
        assert_eq!(
            w.tick(s(0), s(91), s(0), false),
            WatchdogAction::Exit(Stuck::Stopping(91))
        );
        assert_eq!(
            w.tick(s(0), s(0), s(61), false),
            WatchdogAction::Exit(Stuck::CoreUnusable(61))
        );
        assert_eq!(Stuck::CoreUnusable(61).code(), 70);
        assert_eq!(Stuck::Stopping(91).code(), 71);
        assert_eq!(
            Stuck::Connecting(181).reason("a"),
            "connecting to a for 181 s"
        );
        // Stay-up: one reset per episode, a new episode after a clean tick.
        assert_eq!(
            w.tick(s(0), s(0), s(61), true),
            WatchdogAction::ResetCore(Stuck::CoreUnusable(61))
        );
        assert_eq!(w.tick(s(0), s(0), s(70), true), WatchdogAction::Nothing);
        assert_eq!(w.tick(s(0), s(0), s(0), true), WatchdogAction::Nothing);
        assert_eq!(
            w.tick(s(200), s(0), s(0), true),
            WatchdogAction::ResetCore(Stuck::Connecting(200))
        );
    }

    #[test]
    fn unusable_clock() {
        let t0 = Instant::now();
        let mut c = UnusableClock::default();
        assert_eq!(c.sample(false, t0), Duration::ZERO);
        assert_eq!(
            c.sample(false, t0 + Duration::from_secs(30)),
            Duration::from_secs(30)
        );
        // Each supervisor state counts on its own.
        c.state_changed();
        assert_eq!(
            c.sample(false, t0 + Duration::from_secs(40)),
            Duration::ZERO
        );
        assert_eq!(
            c.sample(false, t0 + Duration::from_secs(50)),
            Duration::from_secs(10)
        );
        assert_eq!(c.sample(true, t0 + Duration::from_secs(60)), Duration::ZERO);
        assert_eq!(
            c.sample(false, t0 + Duration::from_secs(70)),
            Duration::ZERO
        );
    }

    #[test]
    fn summaries() {
        let mut i = SummaryInput::default();
        assert_eq!(summary(&i), "Starting");
        i.ready = true;
        assert_eq!(summary(&i), "Starting core");
        i.failures = 2;
        assert_eq!(summary(&i), "Core restarting 2/5");
        i.gave_up = true;
        assert_eq!(summary(&i), "Degraded: core_gave_up");
        i.gave_up = false;
        i.core_usable = true;
        assert_eq!(summary(&i), "Idle");
        i.degraded = Some("resume_suppressed".into());
        assert_eq!(summary(&i), "Degraded: resume_suppressed");
        i.state = Some(ConnectionState::Running);
        i.name = "a\nb".into();
        i.tun = true;
        assert_eq!(summary(&i), "Connected a b (Tun)");
        i.state = Some(ConnectionState::Connecting);
        assert_eq!(summary(&i), "Connecting a b");
        i.shutting_down = true;
        assert_eq!(summary(&i), "Stopping");
        assert_eq!(
            pending_steps(step::API | step::RESUME),
            ["core", "kill_switch"]
        );
    }

    #[test]
    fn degraded_order() {
        let mut i = DegradedInput {
            core_running: true,
            ..Default::default()
        };
        assert_eq!(degraded_reason(&i), None);
        i.resume_suppressed = true;
        i.kill_switch_failed = true;
        // The window reports only the core and the kill switch.
        assert_eq!(degraded_reason(&i), Some("kill_switch_failed"));
        i.kill_switch_failed = false;
        assert_eq!(degraded_reason(&i), None);
        i.headless = true;
        assert_eq!(degraded_reason(&i), Some("resume_suppressed"));
        i.tun_restore_held = true;
        assert_eq!(degraded_reason(&i), Some("tun_unavailable"));
        i.api_unavailable = true;
        assert_eq!(degraded_reason(&i), Some("api_unavailable"));
        i.core_running = false;
        assert_eq!(degraded_reason(&i), Some("core_unavailable"));
        i.core_gave_up = true;
        assert_eq!(degraded_reason(&i), Some("core_gave_up"));
    }
}
