//! `Sys::KillSwitch` (`src/sys/KillSwitch.cpp`): runs ThroneCore's guard (`ThroneCore --guard`), the privileged
//! process that blocks every packet not sent by Throne or routed into its Tun for as long as its stdin stays open.
//!
//! The guard reads one JSON line of settings ([`build_config`]) on stdin and answers on stdout with `READY`,
//! `ERROR <code> <message>`, `WARN <message>` or `FAIL <code> <message>` (`core/internal/guard/guard.go`). Closing
//! its stdin makes it remove its rules and exit. A settings change starts a new guard beside the running one,
//! which is closed only once the new one is ready.
//!
//! [`Machine`] is 1.4.5's state machine without I/O: what it decides comes out as [`Action`]s. [`KillSwitch`]
//! runs it on a task that owns the guard processes.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot, watch};

/// `kReadyTimeoutMs`.
pub const READY_TIMEOUT: Duration = Duration::from_secs(15);
/// `kCloseGraceMs`: a closed guard still running after this is stopped.
pub const CLOSE_GRACE: Duration = Duration::from_secs(5);
/// `kRespawnIntervalMs`.
pub const RESPAWN_INTERVAL: Duration = Duration::from_secs(30);
/// `kShutdownWaitMs`.
pub const SHUTDOWN_WAIT: Duration = Duration::from_secs(3);
/// `kPermitTimeoutMs` (Windows).
#[cfg(windows)]
pub const PERMIT_TIMEOUT: Duration = Duration::from_secs(15);

/// `kCoreIdentityExitCode`: ThroneCore's exit code when `THRONE_GUARD` is set but it cannot adopt the guard group
/// (`guard.IdentityExitCode`).
pub const CORE_IDENTITY_EXIT_CODE: i32 = 86;
/// `guard.GID`: the group that marks Throne's own sockets on Linux and macOS.
pub const GUARD_GID: u32 = 0x7448_524F;

/// The failure codes: the guard's own (`guard.Code*`) and the GUI's.
pub mod code {
    pub const PRIVILEGE: &str = "privilege";
    pub const UNSUPPORTED: &str = "unsupported";
    pub const CONFIG: &str = "config";
    pub const TAMPERED: &str = "tampered";
    pub const INTERNAL: &str = "internal";
    pub const CRASH: &str = "crash";
    pub const TIMEOUT: &str = "timeout";
    pub const OVERRIDDEN: &str = "overridden";
}

/// The settings whose change re-applies the kill switch (`SettingsSchema::KillSwitch`).
pub const SETTING_KEYS: &[&str] = &[
    "kill_switch",
    "enable_tun_routing",
    "vpn_strict_route",
    "vpn_auto_redirect",
    "vpn_l3_bridge",
    "vpn_mtu",
    "disable_private_range_bypass",
    "vpn_private_ranges",
    "vpn_ipv6",
    "vpn_tun_ipv4_cidr",
    "vpn_tun_ipv6_cidr",
];

/// `KillSwitch::State`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum State {
    #[default]
    Disabled,
    Arming,
    Armed,
    Failed,
}

impl State {
    /// `stateName`, and the API's `kill_switch` while the setting is on.
    pub fn name(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Arming => "arming",
            Self::Armed => "armed",
            Self::Failed => "failed",
        }
    }

    fn to_u8(self) -> u8 {
        self as u8
    }

    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Arming,
            2 => Self::Armed,
            3 => Self::Failed,
            _ => Self::Disabled,
        }
    }
}

/// What the kill switch reads from the settings each time it applies them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuardInputs {
    pub kill_switch: bool,
    pub disable_private_range_bypass: bool,
    pub vpn_tun_ipv4_cidr: String,
    pub vpn_tun_ipv6_cidr: String,
    pub vpn_l3_bridge: bool,
    /// `extra_core_paths` (Windows: the guard passes their traffic).
    pub extra_core_paths: Vec<String>,
}

/// Where the kill switch reads the settings, and adds an extra core's path to them (Windows).
pub trait GuardHost: Send + Sync + 'static {
    fn inputs(&self) -> GuardInputs;

    /// `AddExtraCorePath` + `Save`: false when the path was listed already.
    fn add_extra_core_path(&self, _path: &str) -> bool {
        false
    }
}

/// `GuardConfig`: the line the guard reads, and the extra cores it lists.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuardConfig {
    pub json: String,
    pub extra_paths: Vec<String>,
}

/// `tunName`: must match the generator's Tun interface name.
fn tun_name() -> &'static str {
    if cfg!(target_os = "macos") {
        ""
    } else {
        "throne-tun"
    }
}

/// `bridgeName`: the L3 bridge's Tun prefix (Linux).
fn bridge_name(inputs: &GuardInputs) -> &'static str {
    if cfg!(target_os = "linux") && inputs.vpn_l3_bridge {
        "throne-br"
    } else {
        ""
    }
}

/// `nativePath`: the guard drops relative entries, so they resolve against the working directory the core inherits.
#[cfg(windows)]
pub fn native_path(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    std::path::absolute(trimmed)
        .map(|p| p.to_string_lossy().replace('/', "\\"))
        .unwrap_or_else(|_| trimmed.replace('/', "\\"))
}

#[cfg(not(windows))]
pub fn native_path(path: &str) -> String {
    path.trim().to_owned()
}

/// `listsPath`: case-insensitive, as Windows compares paths.
fn lists_path(paths: &[String], path: &str) -> bool {
    let native = native_path(path);
    paths.iter().any(|p| p.eq_ignore_ascii_case(&native))
}

/// Compact JSON with the keys sorted, as `QJsonDocument::toJson(Compact)` writes a `QJsonObject`.
fn compact(object: &std::collections::BTreeMap<&str, serde_json::Value>) -> String {
    let fields: Vec<String> = object
        .iter()
        .map(|(k, v)| {
            format!(
                "{}:{}",
                serde_json::Value::from(*k),
                serde_json::to_string(v).unwrap_or_default()
            )
        })
        .collect();
    format!("{{{}}}", fields.join(","))
}

fn config_object(
    inputs: &GuardInputs,
    api_port: u16,
    extra: &[String],
) -> std::collections::BTreeMap<&'static str, serde_json::Value> {
    use serde_json::json;
    std::collections::BTreeMap::from([
        ("allow_lan", json!(!inputs.disable_private_range_bypass)),
        ("tun_name", json!(tun_name())),
        (
            "tun_cidrs",
            json!([inputs.vpn_tun_ipv4_cidr, inputs.vpn_tun_ipv6_cidr]),
        ),
        ("extra_paths", json!(extra)),
        ("bridge_name", json!(bridge_name(inputs))),
        ("api_port", json!(api_port)),
    ])
}

/// `buildConfig`.
pub fn build_config(inputs: &GuardInputs, api_port: u16) -> GuardConfig {
    let mut extra_paths: Vec<String> = Vec::new();
    if cfg!(windows) {
        for path in &inputs.extra_core_paths {
            let native = native_path(path);
            if !native.is_empty() && !lists_path(&extra_paths, &native) {
                extra_paths.push(native);
            }
        }
    }
    GuardConfig {
        json: compact(&config_object(inputs, api_port, &extra_paths)),
        extra_paths,
    }
}

/// The launch line of a guard replacing a READY one: `keep_states` keeps macOS's pf states that formed inside
/// the block.
fn with_keep_states(json: &str) -> String {
    match serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(json) {
        Ok(mut map) => {
            map.insert("keep_states".into(), serde_json::Value::Bool(true));
            let object: std::collections::BTreeMap<&str, serde_json::Value> =
                map.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
            compact(&object)
        }
        Err(_) => json.to_owned(),
    }
}

/// `killSwitchIdentityMessage`.
pub fn identity_message(detail: &str) -> String {
    let mut message = format!(
        "the core cannot adopt the kill-switch group {GUARD_GID} here (it needs CAP_SETGID and that GID mapped in this user namespace); the kill switch keeps blocking traffic, and profiles stay refused until kill_switch is turned off"
    );
    if !detail.is_empty() {
        message += &format!("; the core reported: {detail}");
    }
    message
}

/// The override's message (`--no-kill-switch`).
pub const OVERRIDE_MESSAGE: &str = "turned off for this run by --no-kill-switch (THRONE_KILL_SWITCH); profiles stay refused until kill_switch is turned off";

fn recoverable(code: &str) -> bool {
    code != code::PRIVILEGE && code != code::UNSUPPORTED && code != code::CONFIG
}

/// What the kill switch says about itself, readable from any thread.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    pub state: State,
    pub failure_code: String,
    pub failure_message: String,
    /// `identityUnsupported`: the core cannot adopt the guard group, so it runs without `THRONE_GUARD`.
    pub identity_unsupported: bool,
    /// A guard runs or is starting (`active_ || pending_`).
    pub guard_running: bool,
}

impl Status {
    /// `allowsStart`.
    pub fn allows_start(&self) -> bool {
        matches!(self.state, State::Disabled | State::Armed)
    }

    /// `failedForPrivileges`.
    pub fn failed_for_privileges(&self) -> bool {
        self.state == State::Failed && self.failure_code == code::PRIVILEGE
    }

    /// `failedPersistently`: failed with a code a respawn cannot fix while nothing changes.
    pub fn failed_persistently(&self) -> bool {
        self.state == State::Failed
            && matches!(
                self.failure_code.as_str(),
                code::PRIVILEGE | code::UNSUPPORTED | code::CONFIG | code::OVERRIDDEN
            )
    }

    /// `failedForIdentity`: failed (unsupported) only because the core cannot adopt the guard group while a guard
    /// still runs and blocks.
    pub fn failed_for_identity(&self) -> bool {
        self.state == State::Failed
            && self.failure_code == code::UNSUPPORTED
            && self.identity_unsupported
            && self.guard_running
    }

    /// `failureText`.
    pub fn failure_text(&self) -> String {
        let message = &self.failure_message;
        let mut text = match self.failure_code.as_str() {
            code::OVERRIDDEN => return message.clone(),
            code::PRIVILEGE if cfg!(windows) => {
                "The kill switch needs the core to run as administrator.".to_owned()
            }
            code::PRIVILEGE => "The kill switch needs the core to have root privileges.".to_owned(),
            code::UNSUPPORTED => {
                return if message.is_empty() {
                    "The kill switch is not supported on this system.".to_owned()
                } else {
                    message.clone()
                };
            }
            code::TAMPERED => {
                "Another program removed the kill switch rules or disabled the system firewall."
                    .to_owned()
            }
            code::CONFIG => "The kill switch rejected its settings.".to_owned(),
            _ => "The kill switch process stopped unexpectedly.".to_owned(),
        };
        if !message.is_empty() {
            text += &format!("\n\nDetails: {message}");
        }
        text
    }
}

/// What [`Machine`] asks of the process side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Start `ThroneCore --guard`, write `launch` and a newline, keep stdin open; [`READY_TIMEOUT`] then
    /// [`Machine::on_ready_timeout`].
    Spawn { id: u64, launch: String },
    /// Close the guard's stdin; still running after [`CLOSE_GRACE`]: stop it.
    Close { id: u64 },
    /// `stopHard`: SIGKILL (SIGTERM on macOS, where pf keeps rules the guard does not remove).
    Kill { id: u64 },
    /// A line for the log view (`MW_show_log`).
    Log(String),
    /// [`RESPAWN_INTERVAL`] then [`Machine::on_respawn_timer`].
    ScheduleRespawn,
}

/// The result a waiter gets once the machine settles.
enum WaiterKind {
    /// `whenSettled`: armed or not.
    Settled(oneshot::Sender<bool>),
    /// `permitExtraCore`'s `whenIdle`: whether the armed guard lists the path.
    Permit(String, oneshot::Sender<bool>),
}

struct GuardMeta {
    config: String,
    extra_paths: Vec<String>,
    ready: bool,
    /// Once set, the guard's exit is expected and never read as a failure.
    closing: bool,
}

/// `KillSwitch`'s state machine.
pub struct Machine {
    host: Arc<dyn GuardHost>,
    program: String,
    state: State,
    failure_code: String,
    failure_message: String,
    identity_unsupported: bool,
    identity_detail: String,
    overridden: bool,
    /// `prepare_exit`.
    exiting: bool,
    api_port: u16,
    guards: HashMap<u64, GuardMeta>,
    active: Option<u64>,
    pending: Option<u64>,
    last_respawn: Option<Instant>,
    waiters: Vec<WaiterKind>,
    shutdown: bool,
    next_id: u64,
    actions: Vec<Action>,
}

impl Machine {
    pub fn new(host: Arc<dyn GuardHost>, program: impl Into<String>) -> Self {
        Self {
            host,
            program: program.into(),
            state: State::Disabled,
            failure_code: String::new(),
            failure_message: String::new(),
            identity_unsupported: false,
            identity_detail: String::new(),
            overridden: false,
            exiting: false,
            api_port: 0,
            guards: HashMap::new(),
            active: None,
            pending: None,
            last_respawn: None,
            waiters: Vec::new(),
            shutdown: false,
            next_id: 1,
            actions: Vec::new(),
        }
    }

    /// The actions decided since the last call.
    pub fn take_actions(&mut self) -> Vec<Action> {
        std::mem::take(&mut self.actions)
    }

    pub fn status(&self) -> Status {
        Status {
            state: self.state,
            failure_code: self.failure_code.clone(),
            failure_message: self.failure_message.clone(),
            identity_unsupported: self.identity_unsupported,
            guard_running: self.active.is_some() || self.pending.is_some(),
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    fn log(&mut self, line: impl Into<String>) {
        self.actions.push(Action::Log(line.into()));
    }

    /// `setOverride`: headless `--no-kill-switch`, before the first apply.
    pub fn set_override(&mut self, overridden: bool) {
        self.overridden = overridden;
    }

    /// `prepare_exit` is set: no re-arming from now on.
    pub fn note_exiting(&mut self) {
        self.exiting = true;
    }

    /// `noteIdentityUnsupported`: sticky until kill_switch is turned off.
    pub fn note_identity_unsupported(&mut self, detail: &str) {
        self.identity_detail = detail.to_owned();
        self.identity_unsupported = true;
        self.apply();
    }

    pub fn identity_unsupported(&self) -> bool {
        self.identity_unsupported
    }

    /// `SetApiPort`'s queued part: a change re-applies an armed or arming guard.
    pub fn set_api_port(&mut self, port: u16) {
        if self.api_port == port {
            return;
        }
        self.api_port = port;
        // A guard kept under the identity failure reports Failed but still needs the new port.
        if !matches!(self.state, State::Arming | State::Armed)
            && self.active.is_none()
            && self.pending.is_none()
        {
            return;
        }
        // A teardown stops the listener first; re-arming then would only respawn a guard that shutdown closes next.
        if self.exiting {
            return;
        }
        self.apply();
    }

    /// `apply`.
    pub fn apply(&mut self) {
        if self.shutdown {
            return;
        }
        let inputs = self.host.inputs();
        if !inputs.kill_switch {
            self.identity_unsupported = false;
            self.identity_detail.clear();
            let was_on = self.state != State::Disabled;
            let (pending, active) = (self.pending.take(), self.active.take());
            self.close_guard(pending);
            self.close_guard(active);
            if was_on {
                self.log("[Kill switch] Off.");
            }
            self.set_state(State::Disabled);
            self.settle();
            return;
        }
        if self.overridden {
            let (pending, active) = (self.pending.take(), self.active.take());
            self.close_guard(pending);
            self.close_guard(active);
            if self.state == State::Failed
                && self.failure_code == code::OVERRIDDEN
                && self.failure_message == OVERRIDE_MESSAGE
            {
                self.settle();
                return;
            }
            self.fail(code::OVERRIDDEN, OVERRIDE_MESSAGE);
            return;
        }
        if self.identity_unsupported && self.state == State::Armed {
            self.fail_identity();
        }
        let config = build_config(&inputs, self.api_port);
        if self.pending.is_some_and(|id| {
            self.guards
                .get(&id)
                .is_some_and(|g| g.config == config.json)
        }) {
            return;
        }
        if self.active.is_some_and(|id| {
            self.guards
                .get(&id)
                .is_some_and(|g| g.config == config.json)
        }) {
            if self.pending.is_some() {
                let pending = self.pending.take();
                self.close_guard(pending);
                self.settle();
            }
            return;
        }
        self.spawn(config);
    }

    /// `whenSettled`: at once unless arming.
    pub fn when_settled(&mut self, tx: oneshot::Sender<bool>) {
        if self.state != State::Arming {
            let _ = tx.send(self.state == State::Armed);
            return;
        }
        self.waiters.push(WaiterKind::Settled(tx));
    }

    /// `permitExtraCore`'s UI-thread part: lists the path in the settings, re-applies, and answers once no guard
    /// is pending.
    pub fn permit_extra_core(&mut self, path: &str, tx: oneshot::Sender<bool>) {
        if self.state == State::Disabled || self.active_lists(path) {
            let _ = tx.send(true);
            return;
        }
        // The host saves the setting when the path is new.
        self.host.add_extra_core_path(path);
        self.log(format!(
            "[Kill switch] Allowing the extra core {}.",
            native_path(path)
        ));
        self.apply();
        if self.pending.is_none() {
            let ok = self.state == State::Armed && self.active_lists(path);
            let _ = tx.send(ok);
            return;
        }
        self.waiters.push(WaiterKind::Permit(path.to_owned(), tx));
    }

    fn active_lists(&self, path: &str) -> bool {
        self.active
            .and_then(|id| self.guards.get(&id))
            .is_some_and(|g| lists_path(&g.extra_paths, path))
    }

    /// `shutdown`: every guard still alive, now closing; the caller closes their stdin and waits.
    pub fn shutdown(&mut self) -> Vec<u64> {
        if self.shutdown {
            return Vec::new();
        }
        self.shutdown = true;
        self.waiters.clear();
        self.active = None;
        self.pending = None;
        let mut ids: Vec<u64> = self.guards.keys().copied().collect();
        ids.sort_unstable();
        for id in &ids {
            if let Some(g) = self.guards.get_mut(id) {
                g.closing = true;
            }
        }
        ids
    }

    fn spawn(&mut self, config: GuardConfig) {
        let pending = self.pending.take();
        self.close_guard(pending);
        let id = self.next_id;
        self.next_id += 1;
        // The READY guard's anchor stays loaded until this one is ready (macOS flush).
        let launch = if self.active.is_some() {
            with_keep_states(&config.json)
        } else {
            config.json.clone()
        };
        self.guards.insert(
            id,
            GuardMeta {
                config: config.json,
                extra_paths: config.extra_paths,
                ready: false,
                closing: false,
            },
        );
        self.pending = Some(id);
        tracing::info!("kill switch: starting a guard with {launch}");
        // Under an identity failure the state stays Failed (unsupported) whatever the guard does.
        if self.active.is_none() && !self.identity_unsupported {
            self.set_state(State::Arming);
        }
        self.actions.push(Action::Spawn { id, launch });
    }

    fn close_guard(&mut self, id: Option<u64>) {
        let Some(id) = id else { return };
        let Some(g) = self.guards.get_mut(&id) else {
            return;
        };
        if g.closing {
            return;
        }
        g.closing = true;
        self.actions.push(Action::Close { id });
    }

    /// A line the guard wrote on stderr.
    pub fn on_stderr(&mut self, line: &str) {
        let line = line.trim();
        if !line.is_empty() {
            self.log(format!("[Kill switch] {line}"));
        }
    }

    /// `handleLine`: a line the guard wrote on stdout.
    pub fn on_line(&mut self, id: u64, line: &str) {
        let line = line.trim();
        if line.is_empty() {
            return;
        }
        let (verb, rest) = line.split_once(' ').unwrap_or((line, ""));
        match verb {
            "WARN" => {
                tracing::warn!("kill switch: {rest}");
                self.log(format!("[Kill switch] Warning: {rest}"));
                return;
            }
            "READY" => {
                self.on_ready(id);
                return;
            }
            "ERROR" | "FAIL" => {}
            _ => {
                self.log(format!("[Kill switch] {line}"));
                return;
            }
        }
        if self.guards.get(&id).is_none_or(|g| g.closing) {
            return;
        }
        let (code, message) = rest.split_once(' ').unwrap_or((rest, ""));
        let was_active = self.active == Some(id);
        let was_pending = self.pending == Some(id);
        if was_active {
            self.active = None;
        }
        if was_pending {
            self.pending = None;
        }
        self.close_guard(Some(id));
        if was_active {
            self.protection_lost(code, message);
        } else if was_pending {
            self.arm_failed(code, message);
        }
    }

    fn on_ready(&mut self, id: u64) {
        if self.pending != Some(id) {
            return;
        }
        let Some(g) = self.guards.get_mut(&id) else {
            return;
        };
        if g.ready {
            return;
        }
        g.ready = true;
        let config = g.config.clone();
        let previous = self.active.replace(id);
        self.pending = None;
        self.close_guard(previous);
        tracing::info!("kill switch: armed with {config}");
        self.log(if previous.is_none() {
            "[Kill switch] On: only traffic through Throne can leave this device."
        } else {
            "[Kill switch] New settings applied."
        });
        if self.identity_unsupported {
            self.fail_identity();
            return;
        }
        self.set_state(State::Armed);
        self.settle();
    }

    /// `onReadyTimeout`.
    pub fn on_ready_timeout(&mut self, id: u64) {
        if self.pending != Some(id) || self.guards.get(&id).is_none_or(|g| g.ready) {
            return;
        }
        self.pending = None;
        self.close_guard(Some(id));
        self.actions.push(Action::Kill { id });
        self.arm_failed(
            code::TIMEOUT,
            &format!(
                "the kill switch did not respond within {} seconds",
                READY_TIMEOUT.as_secs()
            ),
        );
    }

    /// `onStartFailed`.
    pub fn on_start_failed(&mut self, id: u64, error: &str) {
        let message = format!("could not start {}: {error}", self.program);
        tracing::error!("kill switch: {message}");
        let was_pending =
            self.guards.get(&id).is_some_and(|g| !g.closing) && self.pending == Some(id);
        if was_pending {
            self.pending = None;
        }
        self.guards.remove(&id);
        if was_pending {
            self.arm_failed(code::INTERNAL, &message);
        }
    }

    /// `onFinished`: after every line the guard wrote was handed over.
    pub fn on_finished(&mut self, id: u64, exit_code: i32, crashed: bool) {
        let closing = self.guards.get(&id).is_none_or(|g| g.closing);
        let what = if crashed { "crashed" } else { "exited" };
        if closing {
            tracing::info!("kill switch: guard {what} (code {exit_code})");
        } else {
            tracing::error!("kill switch: guard {what} (code {exit_code})");
        }
        let was_active = !closing && self.active == Some(id);
        let was_pending = !closing && self.pending == Some(id);
        if was_active {
            self.active = None;
        }
        if was_pending {
            self.pending = None;
        }
        self.guards.remove(&id);
        if was_active {
            let message = if crashed {
                "the kill switch process crashed".to_owned()
            } else {
                format!("the kill switch process exited with code {exit_code}")
            };
            self.protection_lost(code::CRASH, &message);
        } else if was_pending {
            let message = if crashed {
                "the kill switch process crashed before it was ready".to_owned()
            } else {
                format!("the kill switch process exited with code {exit_code} before it was ready")
            };
            self.arm_failed(code::CRASH, &message);
        }
    }

    /// The respawn interval after a failed replacement passed.
    pub fn on_respawn_timer(&mut self) {
        if self.shutdown || self.pending.is_some() || self.active.is_none() || self.exiting {
            return;
        }
        // A no-op once the kept guard's config matches again (e.g. the API port moved back).
        self.apply();
    }

    fn arm_failed(&mut self, code: &str, message: &str) {
        tracing::error!("kill switch: arming failed ({code}): {message}");
        if self.active.is_some() {
            self.log(format!(
                "[Kill switch] The new settings could not be applied, the previous ones stay in force: {message}"
            ));
            if recoverable(code) {
                self.actions.push(Action::ScheduleRespawn);
            }
            self.settle();
            return;
        }
        self.fail(code, message);
    }

    fn protection_lost(&mut self, code: &str, message: &str) {
        tracing::error!("kill switch: protection lost ({code}): {message}");
        self.log(format!("[Kill switch] Protection lost: {message}"));
        if self.shutdown {
            return;
        }
        if !self.host.inputs().kill_switch {
            self.apply();
            return;
        }
        if self.pending.is_some() {
            if !self.identity_unsupported {
                self.set_state(State::Arming);
            }
            self.settle();
            return;
        }
        let due = self
            .last_respawn
            .is_none_or(|t| t.elapsed() >= RESPAWN_INTERVAL);
        if recoverable(code) && due {
            self.last_respawn = Some(Instant::now());
            self.log("[Kill switch] Starting it again...");
            let config = build_config(&self.host.inputs(), self.api_port);
            self.spawn(config);
            return;
        }
        self.fail(code, message);
    }

    fn fail(&mut self, code: &str, message: &str) {
        self.failure_code = code.to_owned();
        self.failure_message = message.to_owned();
        self.log(format!(
            "[Kill switch] Not active: {}",
            if message.is_empty() { code } else { message }
        ));
        self.set_state(State::Failed);
        self.settle();
    }

    /// `failIdentity`: Failed (unsupported) while a guard keeps running and blocking.
    fn fail_identity(&mut self) {
        let message = identity_message(&self.identity_detail);
        if self.state != State::Failed
            || self.failure_code != code::UNSUPPORTED
            || self.failure_message != message
        {
            self.failure_code = code::UNSUPPORTED.to_owned();
            self.failure_message = message.clone();
            // Not fail(): its "Not active" would be wrong while a guard still blocks.
            self.log(format!(
                "[Kill switch] Profiles refused ({}): {message}",
                code::UNSUPPORTED
            ));
            self.set_state(State::Failed);
        }
        self.settle();
    }

    fn set_state(&mut self, state: State) {
        if state != State::Failed {
            self.failure_code.clear();
            self.failure_message.clear();
        }
        if self.state == state {
            return;
        }
        self.state = state;
        tracing::info!("kill switch: {}", state.name());
    }

    fn settle(&mut self) {
        let waiting = std::mem::take(&mut self.waiters);
        for waiter in waiting {
            match waiter {
                WaiterKind::Settled(tx) => {
                    if self.state == State::Arming {
                        self.waiters.push(WaiterKind::Settled(tx));
                    } else {
                        let _ = tx.send(self.state == State::Armed);
                    }
                }
                WaiterKind::Permit(path, tx) => {
                    if self.pending.is_some() {
                        self.waiters.push(WaiterKind::Permit(path, tx));
                    } else {
                        let ok = self.state == State::Armed && self.active_lists(&path);
                        let _ = tx.send(ok);
                    }
                }
            }
        }
    }
}

// ---- process-wide state (`g_killSwitchApiPort`, `g_killSwitchInstance`)

static API_PORT: AtomicU16 = AtomicU16::new(0);
/// The applied kill switch's state, for [`blocks_app_traffic`]; `u8::MAX` while none was applied.
static GLOBAL_STATE: AtomicU8 = AtomicU8::new(u8::MAX);
static GLOBAL: OnceLock<mpsc::UnboundedSender<Msg>> = OnceLock::new();

/// `BlocksAppTraffic`: a guard is armed or arming, so the app's own direct requests are dropped.
pub fn blocks_app_traffic() -> bool {
    let v = GLOBAL_STATE.load(Ordering::SeqCst);
    v != u8::MAX && matches!(State::from_u8(v), State::Armed | State::Arming)
}

/// `SetApiPort`: the Throne API's TCP listen port, 0 when it does not listen (or listens on loopback only).
/// The guard lets the replies of inbound connections to it out, so the kill switch never cuts the API off.
pub fn set_api_port(port: u16) {
    if API_PORT.swap(port, Ordering::SeqCst) == port {
        return;
    }
    // Not applied yet: its first apply reads the new port.
    if let Some(tx) = GLOBAL.get() {
        let _ = tx.send(Msg::ApiPort);
    }
}

// ---- the process side

enum Msg {
    Apply,
    Override(bool),
    Exiting,
    Identity(String),
    ApiPort,
    WhenSettled(oneshot::Sender<bool>),
    #[cfg_attr(not(windows), allow(dead_code))]
    Permit(String, oneshot::Sender<bool>),
    Line(u64, String),
    Stderr(String),
    Finished(u64, i32, bool),
    StartFailed(u64, String),
    ReadyTimeout(u64),
    CloseGrace(u64),
    Respawn,
    Shutdown(oneshot::Sender<()>),
}

enum Control {
    Close,
    Kill,
}

struct Proc {
    control: mpsc::UnboundedSender<Control>,
    done: watch::Receiver<bool>,
}

/// The kill switch: a handle to the task that runs the guards.
#[derive(Clone)]
pub struct KillSwitch {
    tx: mpsc::UnboundedSender<Msg>,
    status: watch::Receiver<Status>,
    /// Set at once by [`Self::note_identity_unsupported`], so a core restarted right after it omits `THRONE_GUARD`.
    identity_unsupported: Arc<AtomicBool>,
    applied: Arc<AtomicBool>,
    program: Arc<PathBuf>,
}

impl KillSwitch {
    /// The guard runs as `program --guard` (ThroneCore). Needs a Tokio runtime.
    pub fn new(program: PathBuf, host: Arc<dyn GuardHost>, log: LogSink) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let (status_tx, status) = watch::channel(Status::default());
        let identity_unsupported = Arc::new(AtomicBool::new(false));
        let mut machine = Machine::new(host, program.to_string_lossy().into_owned());
        machine.api_port = API_PORT.load(Ordering::SeqCst);
        let driver = Driver {
            machine,
            program: program.clone(),
            tx: tx.clone(),
            procs: HashMap::new(),
            status: status_tx,
            identity_unsupported: identity_unsupported.clone(),
            global: false,
            log,
        };
        tokio::spawn(driver.run(rx));
        Self {
            tx,
            status,
            identity_unsupported,
            applied: Arc::default(),
            program: Arc::new(program),
        }
    }

    /// The core that runs the guard (`FindCoreRealPath`), which needs root for it.
    pub fn program(&self) -> &std::path::Path {
        &self.program
    }

    pub fn status(&self) -> Status {
        self.status.borrow().clone()
    }

    pub fn state(&self) -> State {
        self.status.borrow().state
    }

    /// Changes of [`Self::status`].
    pub fn watch(&self) -> watch::Receiver<Status> {
        self.status.clone()
    }

    /// `apply`: arms, re-arms or disarms as the settings say. The first apply makes this the process's kill switch
    /// ([`blocks_app_traffic`], [`set_api_port`]).
    pub fn apply(&self) {
        self.applied.store(true, Ordering::SeqCst);
        let _ = self.tx.send(Msg::Apply);
    }

    /// Whether this kill switch was ever applied (the window and headless mode do; one-shot commands do not).
    pub fn applied(&self) -> bool {
        self.applied.load(Ordering::SeqCst)
    }

    /// `setOverride`: headless `--no-kill-switch`; before the first apply.
    pub fn set_override(&self, overridden: bool) {
        let _ = self.tx.send(Msg::Override(overridden));
    }

    /// `prepare_exit`: no re-arming from now on.
    pub fn note_exiting(&self) {
        let _ = self.tx.send(Msg::Exiting);
    }

    /// `noteIdentityUnsupported`: a core exited with [`CORE_IDENTITY_EXIT_CODE`].
    pub fn note_identity_unsupported(&self, detail: String) {
        self.identity_unsupported.store(true, Ordering::SeqCst);
        let _ = self.tx.send(Msg::Identity(detail));
    }

    /// `identityUnsupported`: the core is started without `THRONE_GUARD`.
    pub fn identity_unsupported(&self) -> bool {
        self.identity_unsupported.load(Ordering::SeqCst)
    }

    /// `whenSettled`: once no longer arming, whether armed. Everything asked of the kill switch before is
    /// handled first.
    pub async fn when_settled(&self) -> bool {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(Msg::WhenSettled(tx)).is_err() {
            return false;
        }
        rx.await.unwrap_or(false)
    }

    /// `permitExtraCore`: Windows blocks an extra core's traffic until the guard lists its executable; this adds it
    /// and waits for the guard (at most 15 s). Always true elsewhere.
    pub async fn permit_extra_core(&self, path: &str) -> bool {
        #[cfg(not(windows))]
        {
            let _ = path;
            true
        }
        #[cfg(windows)]
        {
            if self.state() == State::Disabled {
                return true;
            }
            let (tx, rx) = oneshot::channel();
            if self.tx.send(Msg::Permit(path.to_owned(), tx)).is_err() {
                return false;
            }
            matches!(tokio::time::timeout(PERMIT_TIMEOUT, rx).await, Ok(Ok(true)))
        }
    }

    /// `shutdown`: closes every guard, waits for them (3 s), then stops what is left. After the core is gone.
    pub async fn shutdown(&self) {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(Msg::Shutdown(tx)).is_ok() {
            let _ = rx.await;
        }
    }
}

struct Driver {
    machine: Machine,
    program: PathBuf,
    tx: mpsc::UnboundedSender<Msg>,
    procs: HashMap<u64, Proc>,
    status: watch::Sender<Status>,
    identity_unsupported: Arc<AtomicBool>,
    /// This is the process's kill switch.
    global: bool,
    /// Lines for the log view (`MW_show_log`).
    log: LogSink,
}

/// Where the kill switch's lines for the log view go.
pub type LogSink = Arc<dyn Fn(String) + Send + Sync>;

impl Driver {
    async fn run(mut self, mut rx: mpsc::UnboundedReceiver<Msg>) {
        while let Some(msg) = rx.recv().await {
            if let Msg::Shutdown(done) = msg {
                self.shutdown().await;
                self.publish();
                let _ = done.send(());
                // Late messages still answer; nothing arms again.
                continue;
            }
            self.handle(msg);
            self.execute();
            self.publish();
        }
    }

    fn handle(&mut self, msg: Msg) {
        match msg {
            Msg::Apply => {
                if !self.global && GLOBAL.set(self.tx.clone()).is_ok() {
                    self.global = true;
                }
                self.machine.api_port = API_PORT.load(Ordering::SeqCst);
                self.machine.apply();
            }
            Msg::Override(o) => self.machine.set_override(o),
            Msg::Exiting => self.machine.note_exiting(),
            Msg::Identity(detail) => self.machine.note_identity_unsupported(&detail),
            Msg::ApiPort => self.machine.set_api_port(API_PORT.load(Ordering::SeqCst)),
            Msg::WhenSettled(tx) => self.machine.when_settled(tx),
            Msg::Permit(path, tx) => self.machine.permit_extra_core(&path, tx),
            Msg::Line(id, line) => self.machine.on_line(id, &line),
            Msg::Stderr(line) => self.machine.on_stderr(&line),
            Msg::Finished(id, code, crashed) => {
                self.procs.remove(&id);
                self.machine.on_finished(id, code, crashed);
            }
            Msg::StartFailed(id, error) => {
                self.procs.remove(&id);
                self.machine.on_start_failed(id, &error);
            }
            Msg::ReadyTimeout(id) => self.machine.on_ready_timeout(id),
            Msg::CloseGrace(id) => {
                if let Some(p) = self.procs.get(&id)
                    && !*p.done.borrow()
                {
                    tracing::warn!("kill switch: a closed guard is still running, stopping it");
                    let _ = p.control.send(Control::Kill);
                }
            }
            Msg::Respawn => self.machine.on_respawn_timer(),
            Msg::Shutdown(_) => {}
        }
    }

    fn execute(&mut self) {
        for action in self.machine.take_actions() {
            match action {
                Action::Spawn { id, launch } => self.spawn(id, launch),
                Action::Close { id } => {
                    if let Some(p) = self.procs.get(&id) {
                        let _ = p.control.send(Control::Close);
                        let tx = self.tx.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(CLOSE_GRACE).await;
                            let _ = tx.send(Msg::CloseGrace(id));
                        });
                    }
                }
                Action::Kill { id } => {
                    if let Some(p) = self.procs.get(&id) {
                        let _ = p.control.send(Control::Kill);
                    }
                }
                Action::Log(line) => (self.log)(line),
                Action::ScheduleRespawn => {
                    let tx = self.tx.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(RESPAWN_INTERVAL).await;
                        let _ = tx.send(Msg::Respawn);
                    });
                }
            }
        }
    }

    fn publish(&self) {
        let status = self.machine.status();
        self.identity_unsupported
            .store(status.identity_unsupported, Ordering::SeqCst);
        if self.global {
            GLOBAL_STATE.store(status.state.to_u8(), Ordering::SeqCst);
        }
        self.status.send_if_modified(|s| {
            if *s == status {
                false
            } else {
                *s = status;
                true
            }
        });
    }

    fn spawn(&mut self, id: u64, launch: String) {
        let (control, control_rx) = mpsc::unbounded_channel();
        let (done_tx, done) = watch::channel(false);
        self.procs.insert(id, Proc { control, done });
        let tx = self.tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(READY_TIMEOUT).await;
            let _ = tx.send(Msg::ReadyTimeout(id));
        });
        tokio::spawn(run_guard(
            id,
            self.program.clone(),
            launch,
            control_rx,
            self.tx.clone(),
            done_tx,
        ));
    }

    async fn shutdown(&mut self) {
        let ids = self.machine.shutdown();
        let _ = self.machine.take_actions();
        for id in &ids {
            if let Some(p) = self.procs.get(id) {
                let _ = p.control.send(Control::Close);
            }
        }
        let wait_all = |procs: &HashMap<u64, Proc>, limit: Duration| {
            let mut waits: Vec<watch::Receiver<bool>> =
                procs.values().map(|p| p.done.clone()).collect();
            async move {
                let _ = tokio::time::timeout(limit, async {
                    for w in &mut waits {
                        let _ = w.wait_for(|d| *d).await;
                    }
                })
                .await;
            }
        };
        wait_all(&self.procs, SHUTDOWN_WAIT).await;
        let mut stopped = false;
        for p in self.procs.values() {
            if !*p.done.borrow() {
                tracing::warn!(
                    "kill switch: a guard did not exit after its input closed, stopping it"
                );
                let _ = p.control.send(Control::Kill);
                stopped = true;
            }
        }
        if stopped {
            wait_all(&self.procs, Duration::from_secs(1)).await;
        }
        self.procs.clear();
    }
}

/// `stopHard`: never SIGKILL on macOS, where pf keeps the rules until the guard removes them itself.
fn stop_hard(child: &mut tokio::process::Child) {
    #[cfg(target_os = "macos")]
    {
        if let Some(pid) = child
            .id()
            .and_then(|p| rustix::process::Pid::from_raw(p as i32))
        {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
            return;
        }
    }
    let _ = child.start_kill();
}

/// One guard process: writes its launch line, keeps stdin open until closed, forwards its output and its exit.
async fn run_guard(
    id: u64,
    program: PathBuf,
    launch: String,
    mut control: mpsc::UnboundedReceiver<Control>,
    tx: mpsc::UnboundedSender<Msg>,
    done: watch::Sender<bool>,
) {
    let mut cmd = tokio::process::Command::new(&program);
    // `ServiceManager::ChildEnvironment`.
    for name in throne_ipc::child_env::removals() {
        cmd.env_remove(name);
    }
    cmd.arg("--guard")
        .env_remove("THRONE_GUARD")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // `IsolateChild`: terminal signals aimed at the app stay away from the guard.
    #[cfg(unix)]
    cmd.process_group(0);
    #[cfg(windows)]
    {
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = done.send(true);
            let _ = tx.send(Msg::StartFailed(id, e.to_string()));
            return;
        }
    };
    let mut stdin = child.stdin.take();
    // A close that came before the start: the guard reads no settings and exits.
    let mut closed = false;
    while let Ok(c) = control.try_recv() {
        match c {
            Control::Close => closed = true,
            Control::Kill => stop_hard(&mut child),
        }
    }
    if closed {
        stdin = None;
    } else if let Some(input) = stdin.as_mut() {
        // The write channel stays open for the guard's whole life: EOF is its signal to remove the rules.
        let line = format!("{launch}\n");
        if let Err(e) = input.write_all(line.as_bytes()).await {
            tracing::warn!("kill switch: writing the guard's settings failed: {e}");
        }
        let _ = input.flush().await;
    }
    let readers: Vec<_> = [
        child
            .stdout
            .take()
            .map(|s| forward(id, s, tx.clone(), true)),
        child
            .stderr
            .take()
            .map(|s| forward(id, s, tx.clone(), false)),
    ]
    .into_iter()
    .flatten()
    .collect();
    let mut control_open = true;
    let status = loop {
        tokio::select! {
            s = child.wait() => break s,
            c = control.recv(), if control_open => match c {
                Some(Control::Close) => stdin = None,
                Some(Control::Kill) => stop_hard(&mut child),
                // Nothing will close it any more: close it now.
                None => {
                    control_open = false;
                    stdin = None;
                }
            },
        }
    };
    drop(stdin);
    // Every line before the exit; a descendant holding the pipes does not hold the exit up for long.
    for r in readers {
        let _ = tokio::time::timeout(Duration::from_secs(1), r).await;
    }
    let (code, crashed) = match status {
        Ok(s) => s.code().map_or((-1, true), |c| (c, false)),
        Err(_) => (-1, true),
    };
    let _ = done.send(true);
    let _ = tx.send(Msg::Finished(id, code, crashed));
}

fn forward<R: tokio::io::AsyncRead + Unpin + Send + 'static>(
    id: u64,
    r: R,
    tx: mpsc::UnboundedSender<Msg>,
    stdout: bool,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut lines = BufReader::new(r).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let msg = if stdout {
                Msg::Line(id, line)
            } else {
                Msg::Stderr(line)
            };
            if tx.send(msg).is_err() {
                break;
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Mutex;

    struct Host(Mutex<GuardInputs>, Mutex<Vec<String>>);

    impl GuardHost for Host {
        fn inputs(&self) -> GuardInputs {
            self.0.lock().unwrap().clone()
        }
        fn add_extra_core_path(&self, path: &str) -> bool {
            let mut i = self.0.lock().unwrap();
            if i.extra_core_paths.iter().any(|p| p == path) {
                return false;
            }
            i.extra_core_paths.push(path.to_owned());
            self.1.lock().unwrap().push(path.to_owned());
            true
        }
    }

    fn on() -> GuardInputs {
        GuardInputs {
            kill_switch: true,
            vpn_tun_ipv4_cidr: "172.19.0.1/24".into(),
            vpn_tun_ipv6_cidr: "fdfe:dcba:9876::1/96".into(),
            ..GuardInputs::default()
        }
    }

    fn machine(inputs: GuardInputs) -> (Machine, Arc<Host>) {
        let host = Arc::new(Host(Mutex::new(inputs), Mutex::default()));
        (Machine::new(host.clone(), "ThroneCore"), host)
    }

    fn spawned(actions: &[Action]) -> Vec<(u64, String)> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::Spawn { id, launch } => Some((*id, launch.clone())),
                _ => None,
            })
            .collect()
    }

    fn logs(actions: &[Action]) -> Vec<String> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::Log(l) => Some(l.clone()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn config_line() {
        let c = build_config(&on(), 0);
        if cfg!(target_os = "macos") {
            return;
        }
        assert_eq!(
            c.json,
            r#"{"allow_lan":true,"api_port":0,"bridge_name":"","extra_paths":[],"tun_cidrs":["172.19.0.1/24","fdfe:dcba:9876::1/96"],"tun_name":"throne-tun"}"#
        );
        let mut i = on();
        i.disable_private_range_bypass = true;
        i.vpn_l3_bridge = true;
        let c = build_config(&i, 9095);
        assert!(c.json.contains(r#""allow_lan":false"#));
        assert!(c.json.contains(r#""api_port":9095"#));
        if cfg!(target_os = "linux") {
            assert!(c.json.contains(r#""bridge_name":"throne-br""#));
        }
        assert_eq!(
            with_keep_states(&c.json).find("\"keep_states\":true"),
            c.json.find("\"tun_cidrs\"")
        );
    }

    #[test]
    fn arms_and_disarms() {
        let (mut m, host) = machine(on());
        let (tx, mut rx) = oneshot::channel();
        m.when_settled(tx);
        assert_eq!(rx.try_recv(), Ok(false));
        m.apply();
        assert_eq!(m.state(), State::Arming);
        let a = m.take_actions();
        let s = spawned(&a);
        assert_eq!(s.len(), 1);
        assert!(!s[0].1.contains("keep_states"));
        let (tx, mut rx) = oneshot::channel();
        m.when_settled(tx);
        assert!(rx.try_recv().is_err());
        // Applying the same settings again starts nothing.
        m.apply();
        assert!(spawned(&m.take_actions()).is_empty());
        m.on_line(s[0].0, "READY");
        assert_eq!(m.state(), State::Armed);
        assert_eq!(rx.try_recv(), Ok(true));
        assert_eq!(
            logs(&m.take_actions()),
            ["[Kill switch] On: only traffic through Throne can leave this device."]
        );
        assert!(m.status().allows_start());
        host.0.lock().unwrap().kill_switch = false;
        m.apply();
        assert_eq!(m.state(), State::Disabled);
        let a = m.take_actions();
        assert!(a.contains(&Action::Close { id: s[0].0 }));
        assert_eq!(logs(&a), ["[Kill switch] Off."]);
        // Its expected exit is no failure.
        m.on_finished(s[0].0, 0, false);
        assert_eq!(m.state(), State::Disabled);
        assert!(m.take_actions().is_empty());
    }

    #[test]
    fn failure_codes() {
        let (mut m, _) = machine(on());
        m.apply();
        let id = spawned(&m.take_actions())[0].0;
        m.on_line(
            id,
            "ERROR privilege the kill switch needs the core to have root privileges",
        );
        assert_eq!(m.state(), State::Failed);
        let st = m.status();
        assert_eq!(st.failure_code, "privilege");
        assert!(st.failed_for_privileges() && st.failed_persistently());
        assert!(!st.allows_start() && !st.failed_for_identity());
        if !cfg!(windows) {
            assert_eq!(
                st.failure_text(),
                "The kill switch needs the core to have root privileges.\n\nDetails: the kill switch needs the core to have root privileges"
            );
        }
        let a = m.take_actions();
        assert!(a.contains(&Action::Close { id }));
        assert_eq!(
            logs(&a),
            ["[Kill switch] Not active: the kill switch needs the core to have root privileges"]
        );
        // The guard's exit after its ERROR is expected.
        m.on_finished(id, 1, false);
        assert_eq!(m.status().failure_code, "privilege");
        // Retry.
        m.apply();
        assert_eq!(m.state(), State::Arming);
        assert!(m.status().failure_code.is_empty());
        let id = spawned(&m.take_actions())[0].0;
        m.on_finished(id, 2, false);
        let st = m.status();
        assert_eq!(st.failure_code, "crash");
        assert_eq!(
            st.failure_message,
            "the kill switch process exited with code 2 before it was ready"
        );
        assert!(!st.failed_persistently());
        assert_eq!(
            st.failure_text(),
            "The kill switch process stopped unexpectedly.\n\nDetails: the kill switch process exited with code 2 before it was ready"
        );
        m.apply();
        let id = spawned(&m.take_actions())[0].0;
        m.on_ready_timeout(id);
        assert_eq!(m.status().failure_code, "timeout");
        assert!(m.take_actions().contains(&Action::Kill { id }));
        m.apply();
        let id = spawned(&m.take_actions())[0].0;
        m.on_start_failed(id, "No such file or directory");
        let st = m.status();
        assert_eq!(st.failure_code, "internal");
        assert_eq!(
            st.failure_message,
            "could not start ThroneCore: No such file or directory"
        );
        m.apply();
        let id = spawned(&m.take_actions())[0].0;
        m.on_line(
            id,
            "ERROR unsupported nftables is not available in this kernel",
        );
        let st = m.status();
        assert_eq!(
            st.failure_text(),
            "nftables is not available in this kernel"
        );
        assert!(st.failed_persistently());
    }

    #[test]
    fn replacement_and_respawn() {
        let (mut m, host) = machine(on());
        m.apply();
        let first = spawned(&m.take_actions())[0].0;
        m.on_line(first, "READY");
        m.take_actions();
        // A settings change starts a second guard with keep_states, the first stays until it is ready.
        host.0.lock().unwrap().disable_private_range_bypass = true;
        m.apply();
        assert_eq!(m.state(), State::Armed);
        let s = spawned(&m.take_actions());
        assert!(s[0].1.contains(r#""keep_states":true"#));
        let second = s[0].0;
        m.on_line(second, "READY");
        let a = m.take_actions();
        assert!(a.contains(&Action::Close { id: first }));
        assert_eq!(logs(&a), ["[Kill switch] New settings applied."]);
        // A failed replacement keeps the previous guard and tries again later.
        host.0.lock().unwrap().disable_private_range_bypass = false;
        m.apply();
        let third = spawned(&m.take_actions())[0].0;
        m.on_line(third, "ERROR internal boom");
        assert_eq!(m.state(), State::Armed);
        let a = m.take_actions();
        assert!(a.contains(&Action::ScheduleRespawn));
        assert_eq!(
            logs(&a),
            [
                "[Kill switch] The new settings could not be applied, the previous ones stay in force: boom"
            ]
        );
        // The settings moved back: the kept guard matches again, nothing starts.
        host.0.lock().unwrap().disable_private_range_bypass = true;
        m.on_respawn_timer();
        assert!(spawned(&m.take_actions()).is_empty());
        // The armed guard is lost: respawned once, then failed within the interval.
        m.on_line(
            second,
            "FAIL tampered the kill switch nftables table was removed",
        );
        assert_eq!(m.state(), State::Arming);
        let a = m.take_actions();
        assert!(logs(&a).contains(&"[Kill switch] Starting it again...".to_owned()));
        let fourth = spawned(&a)[0].0;
        assert!(!spawned(&a)[0].1.contains("keep_states"));
        m.on_line(fourth, "READY");
        assert_eq!(m.state(), State::Armed);
        m.on_finished(fourth, 0, true);
        let st = m.status();
        assert_eq!(st.state, State::Failed);
        assert_eq!(st.failure_code, "crash");
        assert_eq!(st.failure_message, "the kill switch process crashed");
        // Past the interval it respawns again.
        m.apply();
        let fifth = spawned(&m.take_actions())[0].0;
        m.on_line(fifth, "READY");
        m.last_respawn = Some(Instant::now() - RESPAWN_INTERVAL);
        m.on_finished(fifth, 3, false);
        assert_eq!(m.state(), State::Arming);
        // A config error is never respawned.
        let sixth = spawned(&m.take_actions())[0].0;
        m.on_line(sixth, "READY");
        m.on_line(sixth, "FAIL config invalid tun name");
        assert_eq!(m.status().failure_code, "config");
    }

    #[test]
    fn identity_and_override() {
        let (mut m, host) = machine(on());
        m.apply();
        let id = spawned(&m.take_actions())[0].0;
        m.on_line(id, "READY");
        m.take_actions();
        m.note_identity_unsupported(
            "kill switch: cannot adopt the guard group: operation not permitted",
        );
        let st = m.status();
        assert_eq!(st.state, State::Failed);
        assert_eq!(st.failure_code, "unsupported");
        assert!(st.failed_for_identity() && st.failed_persistently());
        assert!(
            st.failure_message
                .starts_with("the core cannot adopt the kill-switch group 1950896719 here")
        );
        assert!(st.failure_message.ends_with(
            "; the core reported: kill switch: cannot adopt the guard group: operation not permitted"
        ));
        let a = m.take_actions();
        assert!(logs(&a)[0].starts_with("[Kill switch] Profiles refused (unsupported): "));
        // The guard keeps blocking: an API port change re-arms it, and the state stays failed.
        m.set_api_port(9095);
        let a = m.take_actions();
        let s = spawned(&a);
        assert!(s[0].1.contains(r#""api_port":9095"#));
        m.on_line(s[0].0, "READY");
        assert_eq!(m.state(), State::Failed);
        assert!(m.status().failed_for_identity());
        // Turning the kill switch off clears it.
        host.0.lock().unwrap().kill_switch = false;
        m.apply();
        assert_eq!(m.status(), Status::default());

        // --no-kill-switch: fails closed with "overridden" and runs no guard.
        let (mut m, _) = machine(on());
        m.set_override(true);
        m.apply();
        let a = m.take_actions();
        assert!(spawned(&a).is_empty());
        let st = m.status();
        assert_eq!(st.failure_code, "overridden");
        assert_eq!(st.failure_text(), OVERRIDE_MESSAGE);
        assert!(st.failed_persistently());
        m.apply();
        assert!(m.take_actions().is_empty());
    }

    #[test]
    fn shutdown_closes_everything() {
        let (mut m, _) = machine(on());
        m.apply();
        let id = spawned(&m.take_actions())[0].0;
        let (tx, mut rx) = oneshot::channel();
        m.when_settled(tx);
        assert_eq!(m.shutdown(), vec![id]);
        // A dropped waiter reads as not armed.
        assert!(rx.try_recv().is_err());
        m.on_finished(id, 0, false);
        m.apply();
        assert!(m.take_actions().is_empty());
    }

    #[test]
    fn permit_extra_core() {
        let (mut m, host) = machine(on());
        let (tx, mut rx) = oneshot::channel();
        m.permit_extra_core("C:\\x\\xray.exe", tx);
        assert_eq!(rx.try_recv(), Ok(true));
        m.apply();
        let id = spawned(&m.take_actions())[0].0;
        m.on_line(id, "READY");
        m.take_actions();
        let (tx, mut rx) = oneshot::channel();
        m.permit_extra_core("/opt/xray", tx);
        assert_eq!(host.1.lock().unwrap().as_slice(), ["/opt/xray"]);
        if cfg!(windows) {
            let s = spawned(&m.take_actions());
            assert!(rx.try_recv().is_err());
            m.on_line(s[0].0, "READY");
            assert_eq!(rx.try_recv(), Ok(true));
        } else {
            // Only Windows lists extra cores: elsewhere the same config needs no new guard, and the path is not listed.
            assert_eq!(rx.try_recv(), Ok(false));
        }
    }
}

#[cfg(all(test, unix))]
mod process_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Mutex;

    struct Host(Mutex<GuardInputs>);

    impl GuardHost for Host {
        fn inputs(&self) -> GuardInputs {
            self.0.lock().unwrap().clone()
        }
    }

    /// A stand-in for `ThroneCore --guard`: `body` runs after the settings line was read into `$line`.
    fn script(dir: &std::path::Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\n[ \"$1\" = --guard ] || exit 9\nread line\necho \"$line\" >> {}/launches\n{body}\n",
                dir.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("throne-ks-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn kill_switch(program: PathBuf, on: bool) -> (KillSwitch, Arc<Host>, Arc<Mutex<Vec<String>>>) {
        let host = Arc::new(Host(Mutex::new(GuardInputs {
            kill_switch: on,
            vpn_tun_ipv4_cidr: "172.19.0.1/24".into(),
            ..GuardInputs::default()
        })));
        let logs = Arc::new(Mutex::new(Vec::new()));
        let sink = logs.clone();
        let ks = KillSwitch::new(
            program,
            host.clone(),
            Arc::new(move |l| sink.lock().unwrap().push(l)),
        );
        (ks, host, logs)
    }

    #[tokio::test]
    async fn arms_holds_stdin_and_disarms() {
        let dir = temp_dir("arm");
        let marker = dir.join("disarmed");
        let program = script(
            &dir,
            "guard",
            &format!(
                "echo READY\ncat > /dev/null\necho 'guard: stdin closed, disarming' >&2\ntouch {}",
                marker.display()
            ),
        );
        let (ks, host, logs) = kill_switch(program, true);
        ks.apply();
        assert!(ks.when_settled().await);
        assert_eq!(ks.state(), State::Armed);
        let launch = std::fs::read_to_string(dir.join("launches")).unwrap();
        assert!(launch.starts_with(r#"{"allow_lan":true,"api_port":0,"#));
        // Stdin stays open while armed.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!marker.exists());
        host.0.lock().unwrap().kill_switch = false;
        ks.apply();
        assert!(!ks.when_settled().await);
        assert_eq!(ks.state(), State::Disabled);
        for _ in 0..50 {
            if marker.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(marker.exists());
        tokio::time::sleep(Duration::from_millis(200)).await;
        let logs = logs.lock().unwrap().clone();
        assert!(logs.contains(
            &"[Kill switch] On: only traffic through Throne can leave this device.".to_owned()
        ));
        assert!(logs.contains(&"[Kill switch] guard: stdin closed, disarming".to_owned()));
        assert!(logs.contains(&"[Kill switch] Off.".to_owned()));
        ks.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn refusal_and_shutdown() {
        let dir = temp_dir("refuse");
        let program = script(
            &dir,
            "guard",
            "echo 'ERROR privilege the kill switch needs the core to have root privileges'\nexit 1",
        );
        let (ks, _, _) = kill_switch(program, true);
        ks.apply();
        assert!(!ks.when_settled().await);
        let st = ks.status();
        assert_eq!(st.state, State::Failed);
        assert_eq!(st.failure_code, "privilege");
        assert!(st.failed_for_privileges());

        // A guard that ignores its closed stdin is stopped at shutdown.
        let stubborn = script(&dir, "stubborn", "echo READY\nwhile :; do sleep 1; done");
        let (ks, _, _) = kill_switch(stubborn, true);
        ks.apply();
        assert!(ks.when_settled().await);
        let started = Instant::now();
        ks.shutdown().await;
        assert!(started.elapsed() < SHUTDOWN_WAIT + Duration::from_secs(2));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn missing_program() {
        let (ks, _, _) = kill_switch("/nonexistent/ThroneCore".into(), true);
        ks.apply();
        assert!(!ks.when_settled().await);
        let st = ks.status();
        assert_eq!(st.failure_code, "internal");
        assert!(
            st.failure_message
                .starts_with("could not start /nonexistent/ThroneCore: ")
        );
    }
}
