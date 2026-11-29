//! `ResumeGuard` (`src/engine/headless/ResumeGuard.cpp`): `<config>/headless-state.json`, the boot-resume
//! crash-loop guard and the last exit.
//!
//! `{"version":1,"resume":{"profile":X,"strikes":n,"armed":b,"armed_at":t},"boot":{"open":b,"unstable":n},
//!  "last_exit":{"code":c,"reason":"..","at":t}}`

use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

/// `kStrikesToSuppress`.
pub const STRIKES_TO_SUPPRESS: i64 = 3;
/// `kSurviveMs` (`CoreSupervisor::kStableMs`).
pub const SURVIVE: std::time::Duration = std::time::Duration::from_secs(60);
/// `kUnstableBootsToStayUp`: from this many boots in a row that never had a core connected for `SURVIVE`, a
/// boot stays up instead of exiting 70/71, so a cause only the API can fix stays fixable.
pub const UNSTABLE_BOOTS_TO_STAY_UP: i64 = 3;

const VERSION: i64 = 1;
const MAX_BYTES: u64 = 64 * 1024;
const MAX_UNSTABLE_BOOTS: i64 = 1_000_000;

/// `ExitCode::CoreGaveUp`, `ExitCode::Stuck`: the exits a profile can cause.
pub const EXIT_CORE_GAVE_UP: i32 = 70;
pub const EXIT_STUCK: i32 = 71;

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// The guard's record; every change is saved at once (`QSaveFile`).
#[derive(Debug)]
pub struct ResumeGuard {
    path: PathBuf,
    profile: i64,
    strikes: i64,
    armed: bool,
    armed_at: i64,
    suppressed: bool,
    boot_open: bool,
    unstable_boots: i64,
    previous_exit: Map<String, Value>,
    last_exit: Map<String, Value>,
}

impl ResumeGuard {
    /// Loads the file; a missing or corrupt one is a fresh record (a corrupt one is logged once).
    pub fn load(config_dir: &Path) -> Self {
        let mut g = Self {
            path: config_dir.join("headless-state.json"),
            profile: -1,
            strikes: 0,
            armed: false,
            armed_at: 0,
            suppressed: false,
            boot_open: false,
            unstable_boots: 0,
            previous_exit: Map::new(),
            last_exit: Map::new(),
        };
        if !g.path.exists() {
            return g;
        }
        let fresh = |why: &str| {
            tracing::warn!(
                "[Resume] {} {why}; starting with a fresh record.",
                g.path.display()
            );
        };
        let bytes = match std::fs::metadata(&g.path).and_then(|m| {
            if m.len() > MAX_BYTES {
                Ok(None)
            } else {
                std::fs::read(&g.path).map(Some)
            }
        }) {
            Ok(Some(b)) => b,
            Ok(None) => {
                fresh("is too large");
                return g;
            }
            Err(e) => {
                fresh(&format!("cannot be read ({e})"));
                return g;
            }
        };
        let Ok(Value::Object(root)) = serde_json::from_slice::<Value>(&bytes) else {
            fresh("is not valid JSON");
            return g;
        };
        if root.get("version").and_then(Value::as_i64) != Some(VERSION) {
            fresh("has an unknown version");
            return g;
        }
        let int = |v: Option<&Value>, default: i64| {
            v.and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))
                .unwrap_or(default)
        };
        let resume = root.get("resume").and_then(Value::as_object);
        g.profile = int(resume.and_then(|r| r.get("profile")), -1).max(-1);
        g.strikes = int(resume.and_then(|r| r.get("strikes")), 0).clamp(0, STRIKES_TO_SUPPRESS);
        g.armed = g.profile >= 0
            && resume
                .and_then(|r| r.get("armed"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
        g.armed_at = if g.armed {
            int(resume.and_then(|r| r.get("armed_at")), 0)
        } else {
            0
        };
        let boot = root.get("boot").and_then(Value::as_object);
        g.boot_open = boot
            .and_then(|b| b.get("open"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        g.unstable_boots =
            int(boot.and_then(|b| b.get("unstable")), 0).clamp(0, MAX_UNSTABLE_BOOTS);
        g.previous_exit = root
            .get("last_exit")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        // Consumed: a crash of this run must not report the previous run's exit again.
        if !g.previous_exit.is_empty() {
            g.save();
        }
        g
    }

    /// First thing every boot, resume or not: a previous boot that ended armed strikes its profile (logged).
    /// Also settles the boot streak: a previous boot still open adds one unstable boot; this boot opens.
    pub fn settle_previous(&mut self) {
        if self.boot_open {
            self.unstable_boots = (self.unstable_boots + 1).min(MAX_UNSTABLE_BOOTS);
        }
        self.boot_open = true;
        if !self.armed {
            self.save();
            return;
        }
        self.strikes = (self.strikes + 1).min(STRIKES_TO_SUPPRESS);
        self.armed = false;
        self.armed_at = 0;
        self.save();
        tracing::warn!(
            "[Resume] The previous run ended within {} s of resuming profile {} ({} of {} in a row).",
            SURVIVE.as_secs(),
            self.profile,
            self.strikes,
            STRIKES_TO_SUPPRESS
        );
    }

    /// The earlier boots in a row that never became stable.
    pub fn unstable_boots(&self) -> i64 {
        self.unstable_boots
    }

    pub fn stay_up(&self) -> bool {
        self.unstable_boots >= UNSTABLE_BOOTS_TO_STAY_UP
    }

    /// A core stayed connected for `SURVIVE` in this boot: the streak resets and this boot closes. Idempotent.
    pub fn mark_stable(&mut self) {
        if !self.boot_open && self.unstable_boots == 0 {
            return;
        }
        self.boot_open = false;
        self.unstable_boots = 0;
        self.save();
    }

    /// Another profile resets the record. -1 when `candidate` < 0 (record untouched) or when it is suppressed
    /// (logged).
    pub fn decide(&mut self, candidate: i64) -> i64 {
        self.suppressed = false;
        if candidate < 0 {
            return -1;
        }
        if candidate != self.profile {
            let had_record = self.profile >= 0;
            self.profile = candidate;
            self.strikes = 0;
            self.armed = false;
            self.armed_at = 0;
            if had_record {
                self.save();
            }
            return candidate;
        }
        if self.strikes >= STRIKES_TO_SUPPRESS {
            self.suppressed = true;
            tracing::warn!(
                "[Resume] not resuming profile {}: {} boots in a row ended within {} s of starting it; start it once (thronectl) to clear",
                self.profile,
                self.strikes,
                SURVIVE.as_secs()
            );
            return -1;
        }
        candidate
    }

    pub fn suppressed(&self) -> bool {
        self.suppressed
    }

    /// Another profile started, so the next boot will not suppress: lifted in memory, the record stays on disk.
    pub fn lift_suppression(&mut self, started: i64) {
        if started >= 0 && started != self.profile {
            self.suppressed = false;
        }
    }

    /// The `last_exit` the previous boot wrote; empty when none.
    pub fn previous_exit(&self) -> &Map<String, Value> {
        &self.previous_exit
    }

    /// The boot start was dispatched.
    pub fn arm(&mut self, profile: i64) {
        if profile < 0 {
            return;
        }
        if profile != self.profile {
            self.profile = profile;
            self.strikes = 0;
        }
        self.armed = true;
        self.armed_at = now_secs();
        self.save();
    }

    /// No strike.
    pub fn disarm(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        self.armed_at = 0;
        self.save();
    }

    /// An unexpected core exit while armed; disarms.
    pub fn strike(&mut self) {
        if !self.armed {
            return;
        }
        self.strikes = (self.strikes + 1).min(STRIKES_TO_SUPPRESS);
        self.armed = false;
        self.armed_at = 0;
        self.save();
        tracing::warn!(
            "[Resume] The core exited within {} s of resuming profile {} ({} of {} in a row).",
            SURVIVE.as_secs(),
            self.profile,
            self.strikes,
            STRIKES_TO_SUPPRESS
        );
    }

    /// Running for `SURVIVE`: strikes 0, disarmed, suppression lifted.
    pub fn survived(&mut self, profile: i64) {
        if profile < 0 || profile != self.profile {
            return;
        }
        if self.strikes == 0 && !self.armed && !self.suppressed {
            return;
        }
        let was_counting = self.strikes > 0 || self.suppressed;
        self.strikes = 0;
        self.armed = false;
        self.armed_at = 0;
        self.suppressed = false;
        self.save();
        if was_counting {
            tracing::info!(
                "[Resume] Profile {profile} ran for {} s; its crash count is cleared.",
                SURVIVE.as_secs()
            );
        }
    }

    /// Writes `last_exit`. Only 70 and 71, the exits a profile can cause, stay armed (the next boot strikes).
    pub fn note_exit(&mut self, code: i32, reason: &str) {
        self.last_exit = json!({"code": code, "reason": reason, "at": now_secs()})
            .as_object()
            .cloned()
            .unwrap_or_default();
        if code != EXIT_CORE_GAVE_UP && code != EXIT_STUCK {
            self.armed = false;
            self.armed_at = 0;
        }
        self.save();
    }

    pub fn armed(&self) -> bool {
        self.armed
    }

    fn save(&self) {
        let mut root = json!({
            "version": VERSION,
            "resume": {
                "profile": self.profile,
                "strikes": self.strikes,
                "armed": self.armed,
                "armed_at": self.armed_at,
            },
            "boot": {"open": self.boot_open, "unstable": self.unstable_boots},
        });
        if !self.last_exit.is_empty() {
            root["last_exit"] = Value::Object(self.last_exit.clone());
        }
        let mut text = root.to_string();
        text.push('\n');
        let tmp = self.path.with_extension("json.tmp");
        let written = std::fs::write(&tmp, text).and_then(|()| std::fs::rename(&tmp, &self.path));
        if let Err(e) = written {
            let _ = std::fs::remove_file(&tmp);
            tracing::warn!("[Resume] Cannot write {}: {e}", self.path.display());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("throne-resume-guard-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn file(d: &Path) -> Value {
        serde_json::from_str(&std::fs::read_to_string(d.join("headless-state.json")).unwrap())
            .unwrap()
    }

    /// One boot: settle, decide, arm when resuming, then the run ends as `end` says.
    fn boot(d: &Path, candidate: i64, end: impl FnOnce(&mut ResumeGuard)) -> (i64, bool) {
        let mut g = ResumeGuard::load(d);
        g.settle_previous();
        let id = g.decide(candidate);
        if id >= 0 {
            g.arm(id);
        }
        let suppressed = g.suppressed();
        end(&mut g);
        (id, suppressed)
    }

    #[test]
    fn three_crashing_boots_suppress_the_resume() {
        let d = dir("strikes");
        // Each boot dies (kill -9) while armed: the next boot strikes.
        for _ in 0..3 {
            assert_eq!(boot(&d, 7, |_| {}), (7, false));
        }
        let (id, suppressed) = boot(&d, 7, |_| {});
        assert_eq!((id, suppressed), (-1, true));
        assert_eq!(file(&d)["resume"]["strikes"], 3);
        // Another profile resets the record.
        assert_eq!(boot(&d, 8, |_| {}), (8, false));
        assert_eq!(file(&d)["resume"]["strikes"], 0);
    }

    #[test]
    fn a_survived_run_clears_the_count() {
        let d = dir("survive");
        boot(&d, 5, |_| {});
        boot(&d, 5, |g| g.survived(5));
        let f = file(&d);
        assert_eq!(f["resume"]["strikes"], 0);
        assert_eq!(f["resume"]["armed"], false);
        // A suppressed profile started once by hand lifts the suppression (in memory) and clears it.
        for _ in 0..3 {
            boot(&d, 5, |_| {});
        }
        let mut g = ResumeGuard::load(&d);
        g.settle_previous();
        assert_eq!(g.decide(5), -1);
        assert!(g.suppressed());
        g.lift_suppression(5);
        assert!(g.suppressed(), "its own profile does not lift it");
        g.lift_suppression(6);
        assert!(!g.suppressed());
    }

    #[test]
    fn exits_and_the_core_strike() {
        let d = dir("exits");
        // A clean exit disarms: no strike next boot.
        boot(&d, 3, |g| g.note_exit(0, "SIGTERM"));
        let mut g = ResumeGuard::load(&d);
        assert_eq!(g.previous_exit()["code"], 0);
        assert_eq!(g.previous_exit()["reason"], "SIGTERM");
        // Consumed on load.
        assert!(file(&d).get("last_exit").is_none());
        g.settle_previous();
        assert_eq!(file(&d)["resume"]["strikes"], 0);
        // 70 keeps the arm: the next boot strikes.
        assert_eq!(g.decide(3), 3);
        g.arm(3);
        g.note_exit(70, "the core gave up: x");
        assert_eq!(file(&d)["resume"]["armed"], true);
        let mut g = ResumeGuard::load(&d);
        g.settle_previous();
        assert_eq!(file(&d)["resume"]["strikes"], 1);
        // A core exit while armed strikes once and disarms.
        g.arm(3);
        g.strike();
        g.strike();
        assert_eq!(file(&d)["resume"]["strikes"], 2);
        assert!(!g.armed());
    }

    #[test]
    fn unstable_boots_turn_on_stay_up() {
        let d = dir("stayup");
        for n in 0..3 {
            let mut g = ResumeGuard::load(&d);
            g.settle_previous();
            assert_eq!(g.unstable_boots(), n);
            assert!(!g.stay_up());
        }
        let mut g = ResumeGuard::load(&d);
        g.settle_previous();
        assert!(g.stay_up());
        g.mark_stable();
        assert_eq!(file(&d)["boot"], json!({"open": false, "unstable": 0}));
        let mut g = ResumeGuard::load(&d);
        g.settle_previous();
        assert!(!g.stay_up());
    }

    #[test]
    fn corrupt_files_start_fresh() {
        let d = dir("corrupt");
        for text in ["not json", r#"{"version": 2}"#, "[]"] {
            std::fs::write(d.join("headless-state.json"), text).unwrap();
            let mut g = ResumeGuard::load(&d);
            assert_eq!(g.unstable_boots(), 0);
            assert!(g.previous_exit().is_empty());
            assert_eq!(g.decide(4), 4);
        }
        std::fs::write(
            d.join("headless-state.json"),
            r#"{"version":1,"resume":{"profile":2,"strikes":99,"armed":true,"armed_at":5},"boot":{"open":true,"unstable":-4}}"#,
        )
        .unwrap();
        let g = ResumeGuard::load(&d);
        assert_eq!((g.strikes, g.armed, g.unstable_boots), (3, true, 0));
    }
}
