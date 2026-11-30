//! Headless mode (`--headless`, `src/engine/headless`) with the Throne API (`src/api/remote/Router*.cpp`):
//! the engine runs without a window and thronectl (or ThroneForAndroid) drives it.
//!
//! Served so far: status, groups, profiles, connection, latency tests, import, subscription groups, group and
//! profile deletion, profile configs and links, modes, routing profiles, test cancel and clearing, shutdown. Every other 1.4.5 endpoint answers 501 `not_ported`.

use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use anyhow::{Context, Result};
use serde_json::{Map, Value, json};
use throne_api::{Request, Response, ServerConfig};
use throne_engine::{ConnectionState, Engine, StartOutcome};
use tokio::sync::{Mutex, watch};

use crate::edit_locks::Target as EditTarget;

pub(crate) mod resume_guard;
mod routes_api;
pub(crate) mod runtime;
pub(crate) mod supervise;
pub(crate) use routes_api::Env as RouteEnv;
pub use supervise::run;

/// `--api-listen` default.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:9095";

/// `<config>/api.key`: created owner-only on first start, as `LoadKeyFile(createIfMissing)` does.
pub fn load_or_create_key(data_dir: &Path) -> Result<[u8; 32]> {
    let path = data_dir.join("api.key");
    if let Ok(text) = std::fs::read_to_string(&path) {
        if let Some(key) = throne_api::protocol::key_from_text(&text) {
            check_key_file_mode(&path, true);
            return Ok(key);
        }
        if !text
            .trim_matches(|c: char| c.is_whitespace() || c == '\0')
            .is_empty()
        {
            anyhow::bail!("{} does not hold a Throne API key", path.display());
        }
    }
    let key = throne_api::protocol::generate_key();
    let text = format!("{}\n", throne_api::protocol::key_to_text(&key));
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let tmp = path.with_extension("key.new");
        let create = || {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)
        };
        // A crash can leave the temp behind; the data dir lock rules out a live owner.
        let mut f = match create() {
            Err(e)
                if e.kind() == std::io::ErrorKind::AlreadyExists
                    && std::fs::remove_file(&tmp).is_ok() =>
            {
                create()?
            }
            other => other?,
        };
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, &path)?;
    }
    #[cfg(not(unix))]
    std::fs::write(&path, text)?;
    tracing::info!("[API] Created the key file {} (owner only)", path.display());
    Ok(key)
}

/// `configCheckKeyFileMode`: a key file other users can read. Only our own default file, reached without a link
/// and owned by this user, is narrowed to 0600; an operator's file is never changed, only warned about.
pub fn check_key_file_mode(path: &Path, may_narrow: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        let open = |follow: bool| {
            let mut flags = libc::O_NONBLOCK;
            if !follow {
                flags |= libc::O_NOFOLLOW;
            }
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(flags)
                .open(path)
        };
        let (file, linked) = match open(false) {
            Ok(f) => (f, false),
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => match open(true) {
                Ok(f) => (f, true),
                Err(_) => return,
            },
            Err(_) => return,
        };
        let Ok(st) = file.metadata() else {
            return;
        };
        if !st.is_file() || st.mode() & 0o077 == 0 {
            return;
        }
        let mode = format!("{:04o}", st.mode() & 0o777);
        let shown = path.display();
        if !may_narrow || linked || st.uid() != crate::preflight::euid() {
            tracing::warn!(
                "[API] The key file {shown} is open to other users (mode {mode}); make it owner-only (chmod 600)."
            );
        } else {
            match file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
                Ok(()) => tracing::warn!(
                    "[API] The key file {shown} was open to other users (mode {mode}); it is owner-only (0600) now."
                ),
                Err(e) => tracing::warn!(
                    "[API] The key file {shown} is open to other users (mode {mode}) and could not be made owner-only: {}",
                    crate::preflight::strerror(&e)
                ),
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (path, may_narrow);
}

const WARP_TERMS_URL: &str = "https://www.cloudflare.com/application/terms/";
static WARP_REGISTERING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn warp_check_mode(mode: &str) -> Result<(), Response> {
    if matches!(mode, "wireguard" | "amnezia" | "masque") {
        Ok(())
    } else {
        Err(Response::bad_request(format!(
            "Unknown WARP mode \"{mode}\"; use wireguard, amnezia or masque"
        )))
    }
}

/// `warpJson`.
/// `warpServiceEditing`.
fn warp_editing() -> Response {
    Response::error(
        409,
        "editing",
        "Routing Settings is open in Throne's window; close it and try again",
    )
}

fn warp_json(db: &throne_db::Database) -> Value {
    let s = crate::assemble::settings(db);
    let masque = s.warp_mode == "masque";
    let terms = db
        .setting("warp_tos_accepted")
        .ok()
        .flatten()
        .is_some_and(|v| v == "true" || v == "1");
    json!({
        "enabled": s.exit_through == "warp",
        "mode": s.warp_mode,
        "configured": throne_config::warp_configured(&s),
        "endpoint": if masque { &s.warp_masque_ep } else { &s.warp_ep },
        "addresses": if masque { &s.warp_masque_ifc_addrs } else { &s.warp_ifc_addrs },
        "terms_accepted": terms,
        "terms_url": WARP_TERMS_URL,
        "registering": WARP_REGISTERING.load(std::sync::atomic::Ordering::SeqCst),
    })
}

/// `LiveRates` holds whole bytes per second (`static_cast<qint64>`).
fn rate_json(v: f64) -> Value {
    json!(if v.is_finite() { v as i64 } else { 0 })
}

/// `QRegularExpression::errorString()` (PCRE2's wording) for the common mistakes fancy-regex reports.
fn pcre_message(e: &fancy_regex::Error) -> String {
    let text = e.to_string();
    let detail = text.split_once(": ").map_or(text.as_str(), |(_, d)| d);
    match detail {
        "Opening parenthesis without closing parenthesis" => "missing closing parenthesis",
        "General parsing error: end of string not reached" => "unmatched closing parenthesis",
        "Invalid character class" => "missing terminating ] for character class",
        "Target of repeat operator is invalid" => "quantifier does not follow a repeatable item",
        "Backslash without following character" => "\\ at end of pattern",
        "Could not parse group name" => "syntax error in subpattern name (missing terminator?)",
        "Invalid back reference" => "reference to non-existent subpattern",
        other => other,
    }
    .to_owned()
}

/// `bitsPerSecond(bitrateToBps(speed))`: Gbps/Mbps/Kbps text, -1 for N/A, 0 otherwise.
fn bits_per_second(speed: &str) -> i64 {
    let lower = speed.to_ascii_lowercase();
    for (unit, scale) in [("gbps", 1e9), ("mbps", 1e6), ("kbps", 1e3)] {
        if lower.ends_with(unit) {
            let number = speed[..speed.len() - 4]
                .trim()
                .parse::<f64>()
                .unwrap_or(0.0);
            return (number * scale).round() as i64;
        }
    }
    if speed == "N/A" { -1 } else { 0 }
}

/// One test job (`Router::Job`).
#[derive(Clone)]
struct Job {
    id: i64,
    kind: String,
    state: String,
    profile_ids: Vec<i64>,
    started_at: i64,
    finished_at: i64,
    /// `cancelRequested`: DELETE /v1/tests/{id} stops it; it ends "cancelled".
    cancel: crate::testrunner::Control,
}

struct Router {
    engine: Engine,
    db_path: PathBuf,
    data_dir: PathBuf,
    shutdown: watch::Sender<bool>,
    jobs: Arc<Mutex<Vec<Job>>>,
    /// Database writes from different requests run one at a time.
    db_lock: Mutex<()>,
    /// POST /v1/restart asked for the exit.
    restart: std::sync::atomic::AtomicBool,
    /// Resume is on (no --no-resume).
    resume: bool,
    /// The Throne API's own port, for the settings port check.
    api_port: Option<u16>,
    /// A settings change waits for the running profile to restart (`restartPending`).
    restart_pending: Arc<std::sync::atomic::AtomicBool>,
    /// Where the core reads its geo files (`Configs::GetBasePath`: the directory holding `config/`).
    assets_dir: PathBuf,
    /// Backups being built or read, restores being uploaded (`backups_`, `restores_`).
    transfers: Mutex<crate::backup_api::Transfers>,
    /// `changeSeq_` and `topicSeqs_` of GET /v1/events.
    feeds: Arc<std::sync::Mutex<Feeds>>,
    /// `lastTarget`, for `resolveLastProfile`.
    last_target: crate::session::LastTarget,
    /// Headless or the window, the resume suppression and the listener's state.
    host: Arc<supervise::HostState>,
    /// `IsBeingEdited`: what the window has open in an editor (the window's API only).
    edits: crate::edit_locks::Probe,
}

/// Topics of GET /v1/events, in `kTopics` order.
const TOPICS: [&str; 5] = ["status", "groups", "profiles", "tests", "settings"];
const T_STATUS: u8 = 1;
const T_GROUPS: u8 = 2;
const T_PROFILES: u8 = 4;
const T_TESTS: u8 = 8;
const T_SETTINGS: u8 = 16;

#[derive(Default)]
struct Feeds {
    change_seq: u64,
    topic_seqs: [u64; 5],
}

/// `noteChanged`.
fn note_changed(feeds: &std::sync::Mutex<Feeds>, topics: u8) {
    if topics == 0 {
        return;
    }
    let mut f = feeds.lock().expect("feeds");
    f.change_seq += 1;
    let seq = f.change_seq;
    for (i, slot) in f.topic_seqs.iter_mut().enumerate() {
        if topics & (1 << i) != 0 {
            *slot = seq;
        }
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn state_name(s: ConnectionState) -> &'static str {
    match s {
        ConnectionState::Idle => "idle",
        ConnectionState::Connecting => "connecting",
        ConnectionState::Running => "running",
        ConnectionState::Stopping => "stopping",
    }
}

/// `present`: the key is there and not null.
fn present(body: &Map<String, Value>, key: &str) -> bool {
    body.get(key).is_some_and(|v| !v.is_null())
}

fn read_id(body: &Map<String, Value>, key: &str) -> Result<Option<i64>, Response> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_f64()
            .filter(|f| f.fract() == 0.0 && f.abs() <= f64::from(i32::MAX))
            .map(|f| Some(f as i64))
            .ok_or_else(|| Response::bad_request(format!("\"{key}\" must be a whole number"))),
    }
}

fn read_str<'a>(body: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>, Response> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(Response::bad_request(format!("\"{key}\" must be a string"))),
    }
}

fn read_bool(body: &Map<String, Value>, key: &str) -> Result<Option<bool>, Response> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(Response::bad_request(format!(
            "\"{key}\" must be true or false"
        ))),
    }
}

fn body_object(r: &Request, required: bool) -> Result<Map<String, Value>, Response> {
    match &r.body {
        Value::Object(o) => Ok(o.clone()),
        Value::Null if !required => Ok(Map::new()),
        _ => Err(Response::bad_request(if required {
            "The request needs a JSON object body"
        } else {
            "The body must be a JSON object"
        })),
    }
}

/// `matchPath`: `{id}` segments match integers.
fn match_path(pattern: &str, path: &str) -> Option<i64> {
    let (want, got): (Vec<&str>, Vec<&str>) =
        (pattern.split('/').collect(), path.split('/').collect());
    if want.len() != got.len() {
        return None;
    }
    let mut id = -1;
    for (w, g) in want.iter().zip(&got) {
        if *w == "{id}" {
            id = g.parse().ok()?;
        } else if w != g {
            return None;
        }
    }
    Some(id)
}

impl Router {
    /// `resolveLastProfile`: the running profile, else the last target, else the remembered one, each
    /// while it exists; -1 when none.
    async fn resolve_last_profile(&self) -> i64 {
        if let Some(id) = self.engine.running_profile().await {
            return id;
        }
        let last = self.last_target.load(std::sync::atomic::Ordering::Relaxed);
        let Ok(db) = self.db() else { return -1 };
        let remembered = db.settings().map_or(-1, |s| s.remember_id);
        [last, remembered]
            .into_iter()
            .find(|id| *id >= 0 && db.profile(*id).ok().flatten().is_some())
            .unwrap_or(-1)
    }

    fn db(&self) -> Result<throne_db::Database, Response> {
        throne_db::Database::open(&self.db_path)
            .map_err(|e| Response::error(500, "internal", e.to_string()))
    }

    /// `DisplayEffectiveAddress` of each profile: the host an endpoint source makes it dial in place of its
    /// own; an auto selector shows the groups it tracks.
    fn display_addresses(&self, profiles: &[throne_model::Profile]) -> Vec<String> {
        let Ok(db) = self.db() else {
            return profiles
                .iter()
                .map(|p| throne_model::group_order::display_effective_address(p, &|_| None))
                .collect();
        };
        let names = std::cell::OnceCell::new();
        let group_name = |gid: i64| {
            names
                .get_or_init(|| {
                    db.groups()
                        .unwrap_or_default()
                        .into_iter()
                        .map(|g| (g.id, g.name))
                        .collect::<std::collections::HashMap<_, _>>()
                })
                .get(&gid)
                .cloned()
        };
        db.with_endpoints(|endpoints| {
            profiles
                .iter()
                .map(|p| endpoints.display_effective_address(p, &group_name))
                .collect()
        })
    }

    async fn profile_json(&self, p: &throne_model::Profile) -> Value {
        let address = self.display_addresses(std::slice::from_ref(p)).remove(0);
        self.profile_json_at(p, address).await
    }

    async fn profile_json_at(&self, p: &throne_model::Profile, address: String) -> Value {
        let running = self.engine.running_profile().await;
        let latency = if p.latency < 0 && p.latency != -2 {
            -1
        } else {
            p.latency
        };
        json!({
            "id": p.id,
            "group": p.gid,
            "name": p.name(),
            "type": p.profile_type,
            "address": address,
            "latency_ms": latency,
            "latency_at": p.latency_at,
            "download_bps": bits_per_second(&p.dl_speed),
            "upload_bps": bits_per_second(&p.ul_speed),
            "country": p.test_country,
            "ip_out": p.ip_out,
            // `QJsonDocument::fromJson(service_checks).object()`: {} unless it is an object.
            "service_checks": match serde_json::from_str::<Value>(&p.service_checks) {
                Ok(v @ Value::Object(_)) => v,
                _ => json!({}),
            },
            "traffic_up": p.traffic_up,
            "traffic_down": p.traffic_dl,
            "running": running == Some(p.id),
        })
    }

    fn group_json(g: &throne_model::Group) -> Value {
        let subscription = !g.url.is_empty();
        let unique: std::collections::HashSet<i64> = g.profile_order.iter().copied().collect();
        json!({
            "id": g.id,
            "name": g.name,
            "subscription": subscription,
            "archived": g.archive,
            "profile_count": unique.len(),
            "updated_at": if subscription { g.sub_last_update } else { 0 },
            "route_id": g.route_id,
            "import_route": subscription && g.import_sub_route,
        })
    }

    async fn status_json(&self) -> Value {
        let db = self.db().ok();
        let settings = db
            .as_ref()
            .map(crate::assemble::settings)
            .unwrap_or_default();
        let running = match (self.engine.running_profile().await, &db) {
            (Some(id), Some(db)) => db.profile(id).ok().flatten(),
            _ => None,
        };
        let profile = match &running {
            Some(p) => self.profile_json(p).await,
            None => Value::Null,
        };
        // `resolveLastProfile`: the running profile, else the last target, else the remembered one,
        // each while it exists.
        let last_target = self.last_target.load(std::sync::atomic::Ordering::Relaxed);
        let last_profile_id = match (&running, &db) {
            (Some(p), _) => p.id,
            (None, Some(db)) => [last_target, settings.remember_id]
                .into_iter()
                .find(|id| *id >= 0 && db.profile(*id).ok().flatten().is_some())
                .unwrap_or(-1),
            _ => -1,
        };
        let route = match &db {
            Some(db) => {
                let in_use = Self::route_in_use(
                    db,
                    running.as_ref().map(|p| p.id),
                    settings.current_route_id,
                );
                db.route_summaries()
                    .unwrap_or_default()
                    .into_iter()
                    .find(|r| r.id == in_use)
                    .map_or(Value::Null, |r| {
                        Self::route_json(&r, settings.current_route_id, in_use)
                    })
            }
            None => Value::Null,
        };
        let kill_switch = self.engine.kill_switch().status();
        let degraded = self.degraded(&settings, &kill_switch);
        // Empty while this instance's Tun is on.
        let tun_conflict = self.engine.tun_blocked_reason().await;
        json!({
            "state": state_name(self.engine.state()),
            "profile": profile,
            "last_profile_id": last_profile_id,
            "tun": self.engine.tun(),
            "tun_conflict": tun_conflict,
            "system_proxy": self.engine.system_proxy(),
            "route": route,
            "kill_switch": crate::kill_switch::state_name(settings.kill_switch, &kill_switch),
            "kill_switch_error": crate::kill_switch::error_code(settings.kill_switch, &kill_switch),
            "core": self.engine.core_state() == throne_engine::CoreState::Connected,
            "inbound": {
                "enabled": !settings.disable_mixed_inbound,
                "address": settings.inbound_address,
                "port": settings.inbound_socks_port,
            },
            "capabilities": {"tun": self.tun_capability(), "kill_switch": crate::kill_switch::capability(&self.engine), "headless": self.host.headless},
            "restart_needed": self.restart_pending.load(std::sync::atomic::Ordering::SeqCst),
            "degraded": degraded,
            "version": "1.4.5",
        })
    }

    /// `EngineHost::degradedReason`.
    fn degraded(
        &self,
        settings: &throne_model::settings::Settings,
        kill_switch: &throne_engine::killswitch::Status,
    ) -> Option<&'static str> {
        let core = self.engine.core_state();
        runtime::degraded_reason(&runtime::DegradedInput {
            headless: self.host.headless,
            core_gave_up: core == throne_engine::CoreState::GaveUp,
            core_running: core == throne_engine::CoreState::Connected,
            kill_switch_failed: crate::kill_switch::degraded(settings.kill_switch, kill_switch)
                .is_some(),
            api_unavailable: self.host.api_unavailable(),
            tun_restore_held: self.engine.tun_restore_held().is_some(),
            resume_suppressed: self
                .host
                .resume_suppressed
                .load(std::sync::atomic::Ordering::SeqCst),
            vpn: crate::vpn_auth::degraded_reason(),
        })
    }

    /// The degraded reason now, for the runtime's summary.
    fn degraded_now(&self) -> Option<&'static str> {
        let settings = self
            .db()
            .ok()
            .map(|db| crate::assemble::settings(&db))
            .unwrap_or_default();
        self.degraded(&settings, &self.engine.kill_switch().status())
    }

    fn flag(&self, key: &str) -> bool {
        self.db()
            .ok()
            .and_then(|db| db.setting(key).ok().flatten())
            .is_some_and(|v| v == "true")
    }

    /// `tunCapability`: unknown (null) until a core reported its capabilities.
    fn tun_capability(&self) -> Value {
        if self.flag("disable_privilege_req") {
            return json!(true);
        }
        let Some(caps) = self.engine.capabilities() else {
            return Value::Null;
        };
        if cfg!(windows) {
            return json!(caps.privileged);
        }
        json!(caps.privileged && caps.tun_device.unwrap_or(true) && caps.net_admin.unwrap_or(true))
    }

    /// `tunPrivilegeMessage`.
    fn tun_privilege_message(&self) -> String {
        let caps = self.engine.capabilities();
        match caps {
            Some(c)
                if (c.tun_device == Some(false) || c.net_admin == Some(false))
                    && !c.detail.is_empty() =>
            {
                // A privileged core that still lacks the device or CAP_NET_ADMIN gains nothing from more privileges.
                if c.privileged {
                    format!("Tun cannot work with Throne's core: {}", c.detail)
                } else {
                    format!(
                        "Tun needs privileges that Throne does not have ({}); grant them in Throne once",
                        c.detail
                    )
                }
            }
            _ => "Tun needs privileges that Throne does not have; grant them in Throne once".into(),
        }
    }

    /// `MW_show_log`: the log view, and in a headless process the log.
    fn show_log(&self, line: &str) {
        if self.host.headless {
            supervise::show_log(line);
        } else {
            crate::logbuf::push(line);
        }
    }

    /// `Router::editing`: 409 while the window has it open in an editor.
    fn editing(what: &str) -> Response {
        let mut subject = what.to_owned();
        if let Some(first) = subject.get(..1) {
            subject = first.to_uppercase() + &subject[1..];
        }
        Response::error(
            409,
            "editing",
            format!("{subject} is open in an editor in Throne's window; close it and try again"),
        )
    }

    async fn dispatch(&self, r: Request) -> Response {
        const ENDPOINTS: &[(&str, &str, bool)] = &[
            ("GET", "/v1/status", false),
            ("GET", "/v1/groups", false),
            ("GET", "/v1/profiles", false),
            ("GET", "/v1/profiles/{id}", false),
            ("PUT", "/v1/connection", false),
            ("DELETE", "/v1/connection", false),
            ("PUT", "/v1/modes", false),
            ("GET", "/v1/routes", false),
            ("PUT", "/v1/routes/active", false),
            ("POST", "/v1/tests", false),
            ("GET", "/v1/tests", false),
            ("GET", "/v1/tests/{id}", false),
            ("DELETE", "/v1/tests/{id}", false),
            ("DELETE", "/v1/results", false),
            ("GET", "/v1/stats/live", false),
            ("GET", "/v1/stats/traffic", false),
            ("POST", "/v1/import", true),
            ("POST", "/v1/groups", true),
            ("POST", "/v1/groups/update", false),
            ("POST", "/v1/groups/{id}/update", false),
            ("DELETE", "/v1/groups/{id}", true),
            ("DELETE", "/v1/profiles", true),
            ("GET", "/v1/settings", false),
            ("PUT", "/v1/settings", true),
            ("POST", "/v1/backups", true),
            ("GET", "/v1/backups/{id}", true),
            ("DELETE", "/v1/backups/{id}", true),
            ("POST", "/v1/restores", true),
            ("PUT", "/v1/restores/{id}", true),
            ("GET", "/v1/restores/{id}", true),
            ("DELETE", "/v1/restores/{id}", true),
            ("POST", "/v1/restores/{id}/apply", true),
            ("POST", "/v1/rule-sets/update", false),
            ("GET", "/v1/geo-assets", false),
            ("POST", "/v1/geo-assets/update", false),
            ("POST", "/v1/restart", true),
            ("POST", "/v1/shutdown", true),
            ("GET", "/v1/logs", true),
            ("GET", "/v1/events", false),
            ("GET", "/v1/profiles/{id}/config", true),
            ("PUT", "/v1/profiles/{id}/config", true),
            ("GET", "/v1/routes/schema", false),
            ("GET", "/v1/routes/{id}", false),
            ("POST", "/v1/routes", true),
            ("PUT", "/v1/routes/{id}", true),
            ("DELETE", "/v1/routes/{id}", true),
            ("GET", "/v1/connections", true),
            ("DELETE", "/v1/connections", true),
            ("GET", "/v1/warp", false),
            ("PUT", "/v1/warp", true),
            ("POST", "/v1/warp/register", true),
        ];
        let mut known = false;
        for (method, pattern, admin) in ENDPOINTS {
            let Some(id) = match_path(pattern, &r.path) else {
                continue;
            };
            known = true;
            if r.method != *method {
                continue;
            }
            if *admin && !r.admin {
                return Response::error(
                    403,
                    "forbidden",
                    "Management requests are accepted only from this device. Start Throne with --api-admin-lan (or THRONE_API_ADMIN_LAN=1) to accept them from the local network.",
                );
            }
            if r.method != "GET" {
                tracing::info!("[API] {} {} from {}", r.method, r.path, r.peer);
            }
            return self.route(method, pattern, id, &r).await;
        }
        if known {
            Response::error(
                405,
                "method_not_allowed",
                format!("{} is not allowed on {}", r.method, r.path),
            )
        } else {
            Response::not_found(format!("Unknown path {}", r.path))
        }
    }

    async fn route(&self, method: &str, pattern: &str, id: i64, r: &Request) -> Response {
        let result = match (method, pattern) {
            ("GET", "/v1/status") => Ok(Response::ok(self.status_json().await)),
            ("GET", "/v1/groups") => self.get_groups(),
            ("GET", "/v1/profiles") => self.get_profiles(r).await,
            ("GET", "/v1/profiles/{id}") => self.get_profile(id).await,
            ("PUT", "/v1/connection") => self.put_connection(r).await,
            ("DELETE", "/v1/connection") => self.delete_connection(r).await,
            ("POST", "/v1/tests") => self.post_test(r).await,
            ("GET", "/v1/tests") => self.get_tests().await,
            ("GET", "/v1/tests/{id}") => self.get_test(id).await,
            ("DELETE", "/v1/tests/{id}") => self.delete_test(id).await,
            ("DELETE", "/v1/results") => self.delete_results(r).await,
            ("GET", "/v1/logs") => self.get_logs(r).await,
            ("GET", "/v1/events") => self.get_events(r).await,
            ("GET", "/v1/stats/live") => Ok(self.get_live_stats()),
            ("GET", "/v1/connections") => self.get_connections().await,
            ("POST", "/v1/rule-sets/update") => self.post_rule_sets_update(r).await,
            ("GET", "/v1/geo-assets") => Ok(self.get_geo_assets()),
            ("POST", "/v1/geo-assets/update") => self.post_geo_assets_update(r).await,
            ("GET", "/v1/warp") => self.db().map(|db| Response::ok(warp_json(&db))),
            ("PUT", "/v1/warp") => self.put_warp(r).await,
            ("POST", "/v1/warp/register") => self.post_warp_register(r).await,
            ("POST", "/v1/backups") => self.post_backup(r).await,
            ("GET", "/v1/backups/{id}") => {
                crate::backup_api::get_backup(&self.transfers, &r.query, id).await
            }
            ("DELETE", "/v1/backups/{id}") => {
                crate::backup_api::delete_backup(&self.transfers, id).await
            }
            ("POST", "/v1/restores") => self.post_restore(r).await,
            ("PUT", "/v1/restores/{id}") => self.put_restore(r, id).await,
            ("GET", "/v1/restores/{id}") => {
                crate::backup_api::get_restore(&self.transfers, id).await
            }
            ("DELETE", "/v1/restores/{id}") => {
                crate::backup_api::delete_restore(&self.transfers, id).await
            }
            ("POST", "/v1/restores/{id}/apply") => self.post_restore_apply(r, id).await,
            ("DELETE", "/v1/connections") => self.delete_connections(r).await,
            ("GET", "/v1/stats/traffic") => self.get_traffic_stats(r).await,
            ("GET", "/v1/settings") => self
                .db()
                .map(|db| Response::ok(json!({"settings": crate::settings_api::values(&db)}))),
            ("PUT", "/v1/settings") => self.put_settings(r).await,
            ("PUT", "/v1/modes") => self.put_modes(r).await,
            ("GET", "/v1/routes") => self.get_routes().await,
            ("PUT", "/v1/routes/active") => self.put_active_route(r).await,
            ("POST", "/v1/import") => self.post_import(r).await,
            ("POST", "/v1/groups") => self.post_group(r).await,
            ("POST", "/v1/groups/update") => self.post_groups_update(r).await,
            ("POST", "/v1/groups/{id}/update") => self.post_group_update(id).await,
            ("DELETE", "/v1/groups/{id}") => self.delete_group(id).await,
            ("DELETE", "/v1/profiles") => self.delete_profiles(r).await,
            ("GET", "/v1/profiles/{id}/config") => self.get_profile_config(id),
            ("PUT", "/v1/profiles/{id}/config") => self.put_profile_config(id, r).await,
            ("POST", "/v1/shutdown") => self.post_exit(r, false).await,
            ("POST", "/v1/restart") => self.post_exit(r, true).await,
            ("GET", "/v1/routes/schema") => self.get_route_schema(),
            ("GET", "/v1/routes/{id}") => self.get_route(id).await,
            ("POST", "/v1/routes") => self.post_route(r).await,
            ("PUT", "/v1/routes/{id}") => self.put_route(id, r).await,
            ("DELETE", "/v1/routes/{id}") => self.delete_route(id, r).await,
            _ => Ok(Response::not_ported(&format!("{method} {pattern}"))),
        };
        result.unwrap_or_else(|e| e)
    }

    fn get_groups(&self) -> Result<Response, Response> {
        let db = self.db()?;
        let groups: Vec<Value> = db
            .groups()
            .unwrap_or_default()
            .iter()
            .map(Self::group_json)
            .collect();
        Ok(Response::ok(json!({"groups": groups})))
    }

    async fn get_profiles(&self, r: &Request) -> Result<Response, Response> {
        let db = self.db()?;
        let name = r.query.get("name").map(String::as_str).unwrap_or_default();
        let filter = fancy_regex::RegexBuilder::new(name)
            .case_insensitive(true)
            .build()
            .map_err(|e| {
                Response::bad_request(format!(
                    "\"name\" is not a valid regular expression: {}",
                    pcre_message(&e)
                ))
            })?;
        let gid = match r.query.get("group") {
            Some(g) => {
                let gid: i64 = g
                    .parse()
                    .map_err(|_| Response::bad_request("\"group\" must be a group id"))?;
                if db.group(gid).ok().flatten().is_none() {
                    return Err(Response::not_found(format!("Unknown group {gid}")));
                }
                Some(gid)
            }
            None => None,
        };
        // Comma-separated, each id once, in the order asked.
        let wanted = match r.query.get("ids") {
            Some(ids) => {
                let mut wanted: Vec<i64> = Vec::new();
                for part in ids.split(',').filter(|s| !s.trim().is_empty()) {
                    let id = part.trim().parse().map_err(|_| {
                        Response::bad_request("\"ids\" must be comma-separated profile ids")
                    })?;
                    if !wanted.contains(&id) {
                        wanted.push(id);
                    }
                }
                Some(wanted)
            }
            None => None,
        };
        let named = |p: &throne_model::Profile| filter.is_match(p.name()).unwrap_or(false);
        // `getProfiles`: a group's profiles as displayed; ids alone in their order; else every group's
        // displayed profiles in tab order, each once. Unlisted rows are not profiles of any group.
        let profiles: Vec<throne_model::Profile> = match (gid, &wanted) {
            (Some(gid), _) => db
                .displayed_profiles(gid)
                .unwrap_or_default()
                .into_iter()
                .filter(|p| named(p) && wanted.as_ref().is_none_or(|w| w.contains(&p.id)))
                .collect(),
            (None, Some(wanted)) => {
                let mut by_id = db.profiles_by_ids(wanted).unwrap_or_default();
                wanted
                    .iter()
                    .filter_map(|id| by_id.remove(id))
                    .filter(|p| named(p))
                    .collect()
            }
            (None, None) => {
                let mut seen = std::collections::HashSet::new();
                let mut all = Vec::new();
                for g in db.groups().unwrap_or_default() {
                    for p in db.displayed_profiles(g.id).unwrap_or_default() {
                        if named(&p) && seen.insert(p.id) {
                            all.push(p);
                        }
                    }
                }
                all
            }
        };
        let addresses = self.display_addresses(&profiles);
        let mut out = Vec::new();
        for (p, address) in profiles.iter().zip(addresses) {
            out.push(self.profile_json_at(p, address).await);
        }
        Ok(Response::ok(json!({"profiles": out})))
    }

    async fn get_profile(&self, id: i64) -> Result<Response, Response> {
        let db = self.db()?;
        match db.profile(id).ok().flatten() {
            Some(p) => Ok(Response::ok(self.profile_json(&p).await)),
            None => Err(Response::not_found(format!("Unknown profile {id}"))),
        }
    }

    async fn put_connection(&self, r: &Request) -> Result<Response, Response> {
        let body = body_object(r, true)?;
        let profile = read_id(&body, "profile")?;
        let select = read_str(&body, "select")?;
        let restart = read_bool(&body, "restart")?.unwrap_or(false);
        if profile.is_some() == select.is_some() {
            return Err(Response::bad_request(
                "Name the profile with either \"profile\" or \"select\"",
            ));
        }
        let id = match (profile, select) {
            (Some(id), _) => {
                if self.db()?.profile(id).ok().flatten().is_none() {
                    return Err(Response::not_found(format!("Unknown profile {id}")));
                }
                id
            }
            (None, Some("last")) => Some(self.resolve_last_profile().await)
                .filter(|id| *id >= 0)
                .ok_or_else(|| Response::not_found("Throne has no profile to resume"))?,
            (None, Some("lowest_latency")) => self.lowest_latency(&body).await?,
            (None, Some(other)) => {
                return Err(Response::bad_request(format!(
                    "Unknown \"select\": {other}"
                )));
            }
            (None, None) => unreachable!(),
        };
        if !matches!(
            self.engine.state(),
            ConnectionState::Idle | ConnectionState::Running
        ) {
            return Err(Response::error(
                409,
                "busy",
                "A profile is starting or stopping",
            ));
        }
        if !restart && self.engine.running_profile().await == Some(id) {
            return Ok(Response::ok(self.status_json().await));
        }
        match self.engine.start(id).await {
            StartOutcome::Started => {
                // The start applied whatever was pending; the notice that says so arrives later.
                self.restart_pending
                    .store(false, std::sync::atomic::Ordering::SeqCst);
                Ok(Response::ok(self.status_json().await))
            }
            failure => {
                let (status, message) = match &failure {
                    StartOutcome::NotFound => (404, "The profile does not exist".to_owned()),
                    StartOutcome::GroupUnavailable => {
                        (409, "The profile's group is archived".to_owned())
                    }
                    StartOutcome::Busy(e) => (409, e.clone()),
                    StartOutcome::Superseded => (
                        409,
                        "A newer start replaced this one before it ran".to_owned(),
                    ),
                    StartOutcome::Exiting => (503, "Throne is shutting down".to_owned()),
                    StartOutcome::CoreUnavailable(e) => (
                        503,
                        if e.is_empty() {
                            "Throne's core process is not reachable".to_owned()
                        } else {
                            e.clone()
                        },
                    ),
                    StartOutcome::BuildFailed(e)
                    | StartOutcome::TunFailed(e)
                    | StartOutcome::StrictRouteUnavailable(e)
                    | StartOutcome::StartFailed(e) => (422, e.clone()),
                    StartOutcome::KillSwitchInactive(e) => (
                        409,
                        if e.is_empty() {
                            "The kill switch is on but not working, so Throne does not start profiles".to_owned()
                        } else {
                            e.clone()
                        },
                    ),
                    StartOutcome::ExtraCoreBlocked => (
                        409,
                        "The kill switch could not allow the profile's extra core".to_owned(),
                    ),
                    StartOutcome::GeoAssetsMissing(e) => (
                        422,
                        if e.is_empty() {
                            "The profile needs geoip or geosite files that are missing".to_owned()
                        } else {
                            e.clone()
                        },
                    ),
                    StartOutcome::Started => unreachable!(),
                };
                Err(Response::error(status, failure.code(), message))
            }
        }
    }

    /// `startLowestLatency` and `startBestCandidate`: tests the group's profiles without a result young enough,
    /// then names the fastest.
    async fn lowest_latency(&self, body: &Map<String, Value>) -> Result<i64, Response> {
        const DEFAULT_MAX_AGE_SECS: i64 = 3600;
        let gid = read_id(body, "group")?;
        let pattern = read_str(body, "name")?.unwrap_or_default().to_owned();
        let filter = fancy_regex::RegexBuilder::new(&pattern)
            .case_insensitive(true)
            .build()
            .map_err(|e| {
                Response::bad_request(format!(
                    "\"name\" is not a valid regular expression: {}",
                    pcre_message(&e)
                ))
            })?;
        let max_age = crate::backup_api::read_integer(body, "max_age")?;
        if max_age.unwrap_or(0) < 0 {
            return Err(Response::bad_request("\"max_age\" must not be negative"));
        }
        let age = max_age.unwrap_or(DEFAULT_MAX_AGE_SECS);
        let requested_at = now();
        // A result this request's own test produced counts even under max_age 0.
        let counts = |p: &throne_model::Profile| {
            p.latency_at > 0 && (p.latency_at >= requested_at || requested_at - p.latency_at < age)
        };
        let (candidates, untested) = {
            let db = self.db()?;
            let gid = match gid {
                Some(g) => g,
                None => db
                    .setting("current_group")
                    .ok()
                    .flatten()
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0),
            };
            let group = db
                .group(gid)
                .ok()
                .flatten()
                .ok_or_else(|| Response::not_found(format!("Unknown group {gid}")))?;
            if group.archive {
                return Err(Response::error(
                    409,
                    "group_archived",
                    "The group is archived",
                ));
            }
            let mut candidates = Vec::new();
            let mut untested = Vec::new();
            for p in db.displayed_profiles(group.id).unwrap_or_default() {
                let id = p.id;
                if p.profile_type == "autoselector"
                    || candidates.contains(&id)
                    || !filter.is_match(p.name()).unwrap_or(false)
                {
                    continue;
                }
                candidates.push(id);
                if !counts(&p) {
                    untested.push(id);
                }
            }
            (candidates, untested)
        };
        if candidates.is_empty() {
            return Err(Response::error(
                400,
                "no_profiles",
                "The selection matched no profile",
            ));
        }
        if matches!(
            self.engine.state(),
            ConnectionState::Connecting | ConnectionState::Stopping
        ) {
            return Err(Response::error(
                409,
                "busy",
                "A profile is starting or stopping",
            ));
        }
        if !untested.is_empty() {
            crate::logbuf::push(&format!(
                "[API] Testing {} profile(s) to find the lowest latency",
                untested.len()
            ));
            let stop = crate::testrunner::Control::default();
            if let Err(e) = crate::testrunner::url_test_cancellable(
                &self.engine,
                &self.db_path,
                &untested,
                &stop,
            )
            .await
            {
                crate::logbuf::push(&e.to_string());
            }
        }
        let db = self.db()?;
        let mut best: Option<throne_model::Profile> = None;
        for p in candidates
            .iter()
            .filter_map(|id| db.profile(*id).ok().flatten())
        {
            if p.latency <= 0 || !counts(&p) {
                continue;
            }
            if best.as_ref().is_none_or(|b| p.latency < b.latency) {
                best = Some(p);
            }
        }
        let best = best.ok_or_else(|| {
            Response::error(
                409,
                "no_working_profile",
                "No candidate passed the latency test",
            )
        })?;
        crate::logbuf::push(&format!(
            "[API] Lowest latency: {} ({} ms)",
            best.name(),
            best.latency
        ));
        Ok(best.id)
    }

    async fn delete_connection(&self, r: &Request) -> Result<Response, Response> {
        body_object(r, false)?;
        match self.engine.state() {
            ConnectionState::Connecting | ConnectionState::Stopping => Err(Response::error(
                409,
                "busy",
                "A profile is starting or stopping",
            )),
            _ => {
                // Still a stop: it cancels the resume of a crashed profile that waits for the core.
                self.engine.stop().await;
                let db_path = self.db_path.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    crate::session::forget_resume_target(&db_path)
                })
                .await;
                self.restart_pending
                    .store(false, std::sync::atomic::Ordering::SeqCst);
                Ok(Response::ok(self.status_json().await))
            }
        }
    }

    /// `readSelection`: `profiles` (ids) or `group` (+ `name`).
    fn read_selection(&self, body: &Map<String, Value>) -> Result<Vec<i64>, Response> {
        let by_list = present(body, "profiles");
        if by_list == present(body, "group") {
            return Err(Response::bad_request(
                "Select the profiles with either \"profiles\" or \"group\"",
            ));
        }
        let db = self.db()?;
        if by_list {
            let Some(list) = body.get("profiles").and_then(Value::as_array) else {
                return Err(Response::bad_request(
                    "\"profiles\" must be an array of profile ids",
                ));
            };
            let mut ids = Vec::new();
            for v in list {
                let id = v
                    .as_f64()
                    .filter(|f| f.fract() == 0.0 && *f >= 0.0)
                    .ok_or_else(|| {
                        Response::bad_request("\"profiles\" must be an array of profile ids")
                    })? as i64;
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
            for id in &ids {
                if db.profile(*id).ok().flatten().is_none() {
                    return Err(Response::not_found(format!("Unknown profile {id}")));
                }
            }
            return Ok(ids);
        }
        let gid = read_id(body, "group")?.unwrap_or(-1);
        if db.group(gid).ok().flatten().is_none() {
            return Err(Response::not_found(format!("Unknown group {gid}")));
        }
        let name = read_str(body, "name")?.unwrap_or_default();
        let filter = fancy_regex::RegexBuilder::new(name)
            .case_insensitive(true)
            .build()
            .map_err(|e| {
                Response::bad_request(format!(
                    "\"name\" is not a valid regular expression: {}",
                    pcre_message(&e)
                ))
            })?;
        // `groupProfiles`: in displayed order.
        Ok(db
            .displayed_profiles(gid)
            .unwrap_or_default()
            .iter()
            .filter(|p| filter.is_match(p.name()).unwrap_or(false))
            .map(|p| p.id)
            .collect())
    }

    async fn job_json(&self, job: &Job, with_results: bool) -> Value {
        let mut v = json!({
            "id": job.id,
            "kind": job.kind,
            "state": job.state,
            "profile_ids": job.profile_ids,
            "started_at": job.started_at,
            "finished_at": job.finished_at,
        });
        if with_results && job.state != "running" {
            let mut results = Vec::new();
            if let Ok(db) = self.db() {
                let profiles: Vec<throne_model::Profile> = job
                    .profile_ids
                    .iter()
                    .filter_map(|id| db.profile(*id).ok().flatten())
                    .collect();
                let addresses = self.display_addresses(&profiles);
                for (p, address) in profiles.iter().zip(addresses) {
                    results.push(self.profile_json_at(p, address).await);
                }
            }
            v["results"] = Value::Array(results);
        }
        v
    }

    async fn post_test(&self, r: &Request) -> Result<Response, Response> {
        let body = body_object(r, true)?;
        let kind = read_str(&body, "kind")?.unwrap_or_default().to_owned();
        if !matches!(kind.as_str(), "latency" | "ip" | "speed" | "services") {
            return Err(Response::bad_request(
                "\"kind\" must be latency, ip, speed or services",
            ));
        }
        if !matches!(kind.as_str(), "latency" | "ip" | "speed" | "services") {
            return Ok(Response::not_ported(&format!("the {kind} test")));
        }
        let ids = self.read_selection(&body)?;
        let wait = read_bool(&body, "wait")?.unwrap_or(false);
        let db = self.db()?;
        let ids: Vec<i64> = ids
            .into_iter()
            .filter(|id| {
                db.profile(*id)
                    .ok()
                    .flatten()
                    .is_some_and(|p| p.profile_type != "autoselector")
            })
            .collect();
        if ids.is_empty() {
            return Err(Response::error(
                400,
                "no_profiles",
                "The selection matched no profile",
            ));
        }
        let mut jobs = self.jobs.lock().await;
        if jobs.iter().any(|j| j.state == "running") {
            return Err(Response::error(409, "busy", "A test is already running"));
        }
        let test_kind = kind.clone();
        // `runServiceSession` refuses more than 100 profiles, which the API reports as busy.
        if kind == "services" && ids.len() > crate::services::MAX_PROFILES {
            return Err(Response::error(409, "busy", "A test is already running"));
        }
        let job = Job {
            id: jobs.first().map_or(1, |j| j.id + 1),
            kind,
            state: "running".into(),
            profile_ids: ids.clone(),
            started_at: now(),
            finished_at: 0,
            cancel: crate::testrunner::Control::default(),
        };
        jobs.insert(0, job.clone());
        self.note_changed(T_TESTS);
        jobs.truncate(32);
        drop(jobs);
        let task = {
            let (engine, db_path, jobs, id, cancel, feeds) = (
                self.engine.clone(),
                self.db_path.clone(),
                self.jobs.clone(),
                job.id,
                job.cancel.clone(),
                self.feeds.clone(),
            );
            async move {
                if test_kind == "ip" {
                    let _ =
                        crate::testrunner::ip_test_cancellable(&engine, &db_path, &ids, &cancel)
                            .await;
                } else if test_kind == "services" {
                    if let Err(e) =
                        crate::services::service_test_cancellable(&engine, &db_path, &ids, &cancel)
                            .await
                    {
                        crate::logbuf::push(&e.to_string());
                    }
                } else if test_kind == "speed" {
                    let _ =
                        crate::testrunner::speed_test_cancellable(&engine, &db_path, &ids, &cancel)
                            .await;
                } else {
                    let _ =
                        crate::testrunner::url_test_cancellable(&engine, &db_path, &ids, &cancel)
                            .await;
                }
                let mut jobs = jobs.lock().await;
                if let Some(j) = jobs.iter_mut().find(|j| j.id == id) {
                    j.state = if cancel.stopped() {
                        "cancelled".into()
                    } else {
                        "done".into()
                    };
                    j.finished_at = now();
                }
                note_changed(&feeds, T_TESTS | T_PROFILES);
            }
        };
        if wait {
            task.await;
            let finished = self
                .jobs
                .lock()
                .await
                .iter()
                .find(|j| j.id == job.id)
                .cloned()
                .unwrap_or(job);
            return Ok(Response::ok(self.job_json(&finished, true).await));
        }
        // The job runs on; its result is read from GET /v1/tests/{id}.
        tokio::spawn(task);
        Ok(Response::ok_with(202, self.job_json(&job, false).await))
    }

    async fn get_tests(&self) -> Result<Response, Response> {
        let jobs = self.jobs.lock().await.clone();
        let mut out = Vec::new();
        for j in &jobs {
            out.push(self.job_json(j, false).await);
        }
        Ok(Response::ok(json!({"jobs": out})))
    }

    /// `deleteTest`: asks the core to stop and waits up to 10 s for the job to end.
    async fn delete_test(&self, id: i64) -> Result<Response, Response> {
        let job = self.jobs.lock().await.iter().find(|j| j.id == id).cloned();
        let Some(job) = job else {
            return Err(Response::not_found(format!("Unknown test {id}")));
        };
        if job.state != "running" {
            return Ok(Response::ok(self.job_json(&job, true).await));
        }
        job.cancel.request_stop();
        if let Some(client) = self.engine.client(std::time::Duration::from_secs(1)).await
            && let Err(e) = client.stop_test(&throne_proto::EmptyReq {}).await
        {
            tracing::warn!("Failed to stop tests: {e}");
        }
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let current = self.jobs.lock().await.iter().find(|j| j.id == id).cloned();
            match current {
                Some(j) if j.state == "running" && tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
                Some(j) => return Ok(Response::ok(self.job_json(&j, true).await)),
                None => return Err(Response::not_found(format!("Unknown test {id}"))),
            }
        }
    }

    /// `getLogs`: the user log after a cursor, held up to `timeout` s for a new line (`RouterFeeds`).
    async fn get_logs(&self, r: &Request) -> Result<Response, Response> {
        let int = |key: &str, fallback: i64, min: i64, max: i64| -> Option<i64> {
            match r.query.get(key) {
                None => Some(fallback),
                Some(v) => v
                    .trim()
                    .parse::<i64>()
                    .ok()
                    .filter(|n| (min..=max).contains(n)),
            }
        };
        let after = int("after", 0, 0, i64::MAX)
            .ok_or_else(|| Response::bad_request("\"after\" must be an integer, 0 or more"))?
            as u64;
        let timeout = int("timeout", 0, 0, 300).ok_or_else(|| {
            Response::bad_request("\"timeout\" must be an integer from 0 to 300 seconds")
        })?;
        let limit = int("limit", 200, 1, 1000)
            .ok_or_else(|| Response::bad_request("\"limit\" must be an integer from 1 to 1000"))?
            as usize;
        let same =
            r.query.get("instance").map(String::as_str) == Some(crate::logbuf::instance_id());
        if same && timeout > 0 && crate::logbuf::newest_seq() <= after {
            let deadline =
                tokio::time::Instant::now() + std::time::Duration::from_secs(timeout as u64);
            while crate::logbuf::newest_seq() <= after && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        }
        let slice = if same {
            crate::logbuf::after(after, limit)
        } else {
            crate::logbuf::tail(limit)
        };
        let mut cursor = if same { after } else { slice.newest_seq };
        if let Some(last) = slice.lines.last() {
            cursor = last.seq;
        }
        let mut dropped = 0;
        if same {
            let first_held = if slice.oldest_seq > 0 {
                slice.oldest_seq
            } else {
                slice.newest_seq + 1
            };
            if first_held > after + 1 {
                dropped = first_held - after - 1;
            }
        }
        let lines: Vec<Value> = slice
            .lines
            .iter()
            .map(|l| json!({"seq": l.seq, "time": l.time, "text": l.text}))
            .collect();
        Ok(Response::ok(json!({
            "instance": crate::logbuf::instance_id(),
            "cursor": cursor,
            "more": slice.more,
            "dropped": dropped,
            "lines": lines,
        })))
    }

    /// `postShutdown` / `postRestart`: 202 at once; the exit is queued behind the reply.
    async fn post_exit(&self, r: &Request, restart: bool) -> Result<Response, Response> {
        body_object(r, false)?;
        if !matches!(
            self.engine.state(),
            ConnectionState::Idle | ConnectionState::Running
        ) {
            return Err(Response::error(
                409,
                "busy",
                "A profile is starting or stopping",
            ));
        }
        if *self.shutdown.borrow() {
            return Err(Response::error(503, "exiting", "Throne is shutting down"));
        }
        if restart {
            // Resumes when a profile runs: the next process starts remember_id.
            let resume = self.resume && self.engine.running_profile().await.is_some();
            self.restart
                .store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = self.shutdown.send(true);
            Ok(Response::ok_with(
                202,
                json!({"restarting": true, "resume": resume}),
            ))
        } else {
            let _ = self.shutdown.send(true);
            Ok(Response::ok_with(202, json!({"stopping": true})))
        }
    }

    /// `putSettings`: the registry's keys; `restart_needed` when a running profile must restart to apply them.
    async fn put_settings(&self, r: &Request) -> Result<Response, Response> {
        let body = body_object(r, true)?;
        let Some(patch) = body.get("settings").and_then(Value::as_object).cloned() else {
            return Err(Response::bad_request(
                "\"settings\" must be an object of setting values",
            ));
        };
        if self.edits.is_being_edited(EditTarget::Settings, -1) {
            return Err(Response::error(
                409,
                "editing",
                "Throne's settings window is open; close it and try again",
            ));
        }
        if !matches!(
            self.engine.state(),
            ConnectionState::Idle | ConnectionState::Running
        ) {
            return Err(Response::error(
                409,
                "busy",
                "A profile is starting or stopping",
            ));
        }
        if self.jobs.lock().await.iter().any(|j| j.state == "running") {
            return Err(Response::error(409, "busy", "A test is running"));
        }
        let changed = {
            let _guard = self.db_lock.lock().await;
            let db = self.db()?;
            crate::settings_api::put(&db, &patch, self.api_port)
                .map_err(|(status, code, message)| Response::error(status, code, message))?
        };
        // Keys whose effect is not NoEffect, Periodic or a UI mirror need the running profile restarted.
        const NO_RESTART: &[&str] = &[
            "remember_enable",
            "test_url",
            "test_concurrency",
            "test_timeout_ms",
            "sub_auto_update",
            "sub_respect_server_interval",
            "route_auto_update",
        ];
        // `SettingsSchema::KillSwitch`.
        if changed
            .iter()
            .any(|k| crate::settings_api::kill_switch_effect(k))
        {
            self.engine.kill_switch().apply();
        }
        // `applySettingsEffects` of an unattended change: a `RestartTun` key (the kill switch's) while Tun is on.
        if self.engine.tun()
            && changed
                .iter()
                .any(|k| crate::settings_api::kill_switch_effect(k))
        {
            self.show_log(&format!(
                "{}: {}",
                crate::i18n::tr("Tun Settings changed"),
                crate::i18n::tr("Restart Tun to take effect.")
            ));
        }
        let restart = self.engine.running_profile().await.is_some()
            && changed.iter().any(|k| !NO_RESTART.contains(&k.as_str()));
        if restart {
            self.restart_pending
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        let restart_needed = self
            .restart_pending
            .load(std::sync::atomic::Ordering::SeqCst);
        Ok(Response::ok(json!({
            "settings": crate::settings_api::values(&self.db()?),
            "changed": changed,
            "restart_needed": restart_needed,
        })))
    }

    fn note_changed(&self, topics: u8) {
        note_changed(&self.feeds, topics);
    }

    fn changed_after(&self, after: u64) -> bool {
        self.feeds
            .lock()
            .expect("feeds")
            .topic_seqs
            .iter()
            .any(|s| *s > after)
    }

    /// Status (traffic counters left out), groups, profiles, routes and settings, hashed.
    async fn fingerprints(&self) -> [u64; 5] {
        use std::hash::{Hash, Hasher};
        let hash = |v: &Value| {
            let mut h = std::collections::hash_map::DefaultHasher::new();
            v.to_string().hash(&mut h);
            h.finish()
        };
        let mut status = self.status_json().await;
        if let Some(p) = status.get_mut("profile").and_then(Value::as_object_mut) {
            p.remove("traffic_up");
            p.remove("traffic_down");
        }
        let Ok(db) = self.db() else {
            return [hash(&status), 0, 0, 0, 0];
        };
        [
            hash(&status),
            db.table_fingerprint("groups").unwrap_or(0),
            db.table_fingerprint("profiles").unwrap_or(0),
            db.table_fingerprint("route_profiles").unwrap_or(0),
            hash(&crate::settings_api::values(&db)),
        ]
    }

    /// `eventsResponse`.
    fn events_json(&self, after: u64, everything: bool) -> Value {
        let f = self.feeds.lock().expect("feeds");
        let changes: Vec<&str> = TOPICS
            .iter()
            .zip(f.topic_seqs)
            .filter(|(_, seq)| everything || *seq > after)
            .map(|(name, _)| *name)
            .collect();
        json!({
            "instance": crate::logbuf::instance_id(),
            "cursor": f.change_seq,
            "changes": changes,
        })
    }

    /// `getEvents`: the topics changed after a cursor, held up to `timeout` s for a change.
    async fn get_events(&self, r: &Request) -> Result<Response, Response> {
        let int = |key: &str, max: i64| -> Option<i64> {
            match r.query.get(key) {
                None => Some(0),
                Some(v) => v
                    .trim()
                    .parse::<i64>()
                    .ok()
                    .filter(|n| (0..=max).contains(n)),
            }
        };
        let after = int("after", i64::MAX)
            .ok_or_else(|| Response::bad_request("\"after\" must be an integer, 0 or more"))?
            as u64;
        let timeout = int("timeout", 300).ok_or_else(|| {
            Response::bad_request("\"timeout\" must be an integer from 0 to 300 seconds")
        })?;
        if r.query.get("instance").map(String::as_str) != Some(crate::logbuf::instance_id()) {
            return Ok(Response::ok(self.events_json(after, true)));
        }
        if timeout > 0 && !self.changed_after(after) {
            let deadline =
                tokio::time::Instant::now() + std::time::Duration::from_secs(timeout as u64);
            while !self.changed_after(after) && tokio::time::Instant::now() < deadline {
                if *self.shutdown.borrow() {
                    return Err(Response::error(503, "exiting", "Throne is shutting down"));
                }
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
            // `kSettleMs`: changes arriving together answer once.
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        Ok(Response::ok(self.events_json(after, false)))
    }

    async fn post_backup(&self, r: &Request) -> Result<Response, Response> {
        let body = body_object(r, false)?;
        crate::backup_api::post_backup(&self.transfers, &self.data_dir, &body).await
    }

    async fn post_restore(&self, r: &Request) -> Result<Response, Response> {
        let body = body_object(r, true)?;
        crate::backup_api::post_restore(&self.transfers, &self.data_dir, &body).await
    }

    async fn put_restore(&self, r: &Request, id: i64) -> Result<Response, Response> {
        let body = body_object(r, true)?;
        crate::backup_api::put_restore(&self.transfers, &body, id).await
    }

    /// `postRestoreApply`: checks the archive, stops the running profile, restores and restarts Throne.
    async fn post_restore_apply(&self, r: &Request, id: i64) -> Result<Response, Response> {
        let body = body_object(r, false)?;
        crate::backup_api::read_wait(&body, true, 60)?;
        let (archive, parts) = crate::backup_api::prepare_apply(&self.transfers, &body, id).await?;
        let busy = |m: &str| Response::error(409, "busy", m.to_owned());
        if !matches!(
            self.engine.state(),
            ConnectionState::Idle | ConnectionState::Running
        ) {
            return Err(busy("A profile is starting or stopping"));
        }
        if self.jobs.lock().await.iter().any(|j| j.state == "running") {
            return Err(busy("A test is running"));
        }
        if !self.edits.snapshot().is_empty() {
            return Err(Response::error(
                409,
                "editing",
                "A settings or editor window is open in Throne",
            ));
        }
        let to_response = |e: crate::backup::ApplyError| match e {
            crate::backup::ApplyError::Refused(m) => Response::error(422, "invalid_archive", m),
            crate::backup::ApplyError::Failed(m) => Response::error(500, "internal", m),
        };
        // The content check comes before the stop, so a refused archive leaves the running profile alone.
        {
            let (dir, archive) = (self.data_dir.clone(), archive.clone());
            tokio::task::spawn_blocking(move || {
                crate::backup::check_untrusted(&dir, &archive, parts)
            })
            .await
            .map_err(|e| Response::error(500, "internal", e.to_string()))?
            .map_err(to_response)?;
        }
        if *self.shutdown.borrow() {
            return Err(Response::error(503, "exiting", "Throne is shutting down"));
        }
        self.engine.stop().await;
        let result = {
            let _guard = self.db_lock.lock().await;
            let (dir, archive) = (self.data_dir.clone(), archive.clone());
            tokio::task::spawn_blocking(move || {
                crate::backup::apply_untrusted(
                    &dir,
                    &archive,
                    parts,
                    throne_model::setting_scopes::HOST_KEYS,
                )
            })
            .await
            .map_err(|e| Response::error(500, "internal", e.to_string()))?
        };
        let (restored, skipped) = result.map_err(to_response)?;
        crate::backup_api::finish_apply(&self.transfers, id).await;
        // The restored database must not keep running: Throne restarts.
        self.restart
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = self.shutdown.send(true);
        Ok(Response::ok(json!({
            "restored": restored.names(),
            "skipped_rules": skipped,
            "restarting": true,
        })))
    }

    /// `postRuleSetsUpdate`: the running config's remote rule-sets, refreshed by the core.
    async fn post_rule_sets_update(&self, r: &Request) -> Result<Response, Response> {
        let body = body_object(r, false)?;
        crate::backup_api::read_wait(&body, true, 90)?;
        let not_running = || {
            Response::error(
                409,
                "not_running",
                "No profile runs, so no rule-set is loaded",
            )
        };
        if self.engine.running_profile().await.is_none() {
            return Err(not_running());
        }
        let failures = match crate::assets::update_rule_sets(&self.engine).await {
            crate::assets::RuleSets::Busy => {
                return Err(Response::error(
                    409,
                    "busy",
                    "A rule-set update is already running",
                ));
            }
            crate::assets::RuleSets::Unreachable(e) => {
                return Err(Response::error(503, "core_unavailable", e));
            }
            crate::assets::RuleSets::NotRunning => return Err(not_running()),
            crate::assets::RuleSets::Done { updated, failures } => (updated, failures),
        };
        let (updated, failures) = failures;
        let failures: Vec<Value> = failures
            .iter()
            .map(|l| match l.split_once(": ") {
                Some((tag, e)) => json!({"tag": tag, "error": e}),
                None => json!({"tag": "", "error": l}),
            })
            .collect();
        Ok(Response::ok(
            json!({"updated": updated, "failures": failures}),
        ))
    }

    /// The geo files and their configured URLs (`xray_geoip_url`, `xray_geosite_url`).
    fn geo_files(&self) -> Vec<(&'static str, String, PathBuf)> {
        let db = self.db().ok();
        let url = |k: &str, d: &str| {
            db.as_ref()
                .and_then(|db| db.setting(k).ok().flatten())
                .unwrap_or_else(|| d.to_owned())
        };
        vec![
            (
                "geoip.dat",
                url(
                    "xray_geoip_url",
                    "https://github.com/Loyalsoldier/v2ray-rules-dat/raw/release/geoip.dat",
                ),
                self.assets_dir.join("geoip.dat"),
            ),
            (
                "geosite.dat",
                url(
                    "xray_geosite_url",
                    "https://github.com/Loyalsoldier/v2ray-rules-dat/raw/release/geosite.dat",
                ),
                self.assets_dir.join("geosite.dat"),
            ),
        ]
    }

    /// `getGeoAssets`.
    fn get_geo_assets(&self) -> Response {
        let files: Vec<Value> = self
            .geo_files()
            .into_iter()
            .map(|(name, url, path)| {
                let meta = std::fs::metadata(&path)
                    .ok()
                    .filter(std::fs::Metadata::is_file);
                json!({
                    "name": name,
                    "url": url,
                    "present": meta.is_some(),
                    "size": meta.as_ref().map_or(0, std::fs::Metadata::len),
                    "updated_at": meta
                        .and_then(|m| m.modified().ok())
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map_or(0, |d| d.as_secs()),
                })
            })
            .collect();
        Response::ok(json!({"files": files}))
    }

    /// `postGeoAssetsUpdate`: downloads geoip.dat and geosite.dat (or the named ones) into the data directory (`GetBasePath`), where the core reads them.
    async fn post_geo_assets_update(&self, r: &Request) -> Result<Response, Response> {
        let body = body_object(r, false)?;
        let only_missing = read_bool(&body, "only_missing")?.unwrap_or(false);
        crate::backup_api::read_wait(&body, true, 300)?;
        let mut wanted = vec!["geoip.dat", "geosite.dat"];
        if let Some(list) = body.get("files").filter(|v| !v.is_null()) {
            let unknown = || {
                Response::bad_request("\"files\" must be a non-empty array of geoip and geosite")
            };
            let items = list
                .as_array()
                .filter(|a| !a.is_empty())
                .ok_or_else(unknown)?;
            wanted.clear();
            for item in items {
                let name = match item.as_str() {
                    Some("geoip") => "geoip.dat",
                    Some("geosite") => "geosite.dat",
                    _ => return Err(unknown()),
                };
                if !wanted.contains(&name) {
                    wanted.push(name);
                }
            }
        }
        let files: Vec<_> = self
            .geo_files()
            .into_iter()
            .filter(|(n, ..)| wanted.contains(n))
            .collect();
        {
            if files.iter().any(|(n, ..)| !crate::assets::claim_geo(n)) {
                for (n, ..) in &files {
                    crate::assets::release_geo(n);
                }
                return Err(Response::error(
                    409,
                    "busy",
                    "One of the files is already downloading",
                ));
            }
        }
        let names: Vec<&'static str> = files.iter().map(|(n, ..)| *n).collect();
        let settings = self
            .db()
            .map(|db| crate::assemble::settings(&db))
            .unwrap_or_default();
        let results = tokio::task::spawn_blocking(move || {
            files
                .into_iter()
                .map(|(name, url, path)| {
                    if only_missing && path.is_file() {
                        return json!({"name": name, "ok": true, "skipped": true});
                    }
                    let outcome = crate::assets::download_geo(name, &url, &path, &settings);
                    match outcome {
                        Ok(()) => json!({"name": name, "ok": true}),
                        Err(e) => json!({"name": name, "ok": false, "error": e}),
                    }
                })
                .collect::<Vec<Value>>()
        })
        .await
        .map_err(|e| Response::error(500, "internal", e.to_string()));
        for n in &names {
            crate::assets::release_geo(n);
        }
        Ok(Response::ok(json!({"files": results?})))
    }

    /// `putWarp`: turns the WARP exit on or off, or switches its mode.
    async fn put_warp(&self, r: &Request) -> Result<Response, Response> {
        let body = body_object(r, true)?;
        let enabled = read_bool(&body, "enabled")?;
        let mode = read_str(&body, "mode")?.map(str::to_owned);
        if enabled.is_none() && mode.is_none() {
            return Err(Response::bad_request("Set \"enabled\", \"mode\" or both"));
        }
        if let Some(m) = &mode {
            warp_check_mode(m)?;
        }
        let changed = {
            let _guard = self.db_lock.lock().await;
            let db = self.db()?;
            let settings = crate::assemble::settings(&db);
            let was_enabled = settings.exit_through == "warp";
            let enabled = enabled.unwrap_or(was_enabled);
            let mode = mode.unwrap_or_else(|| settings.warp_mode.clone());
            if enabled == was_enabled && mode == settings.warp_mode {
                None
            } else if self.edits.is_being_edited(EditTarget::Routes, -1) {
                // The dialog writes every warp_* field back on OK.
                return Err(warp_editing());
            } else {
                let mut next = settings.clone();
                next.warp_mode = mode.clone();
                if enabled && !throne_config::warp_configured(&next) {
                    return Err(Response::error(
                        409,
                        "warp_not_configured",
                        format!("WARP has no device for the {mode} mode yet; register one first"),
                    ));
                }
                if !matches!(
                    self.engine.state(),
                    ConnectionState::Idle | ConnectionState::Running
                ) {
                    return Err(Response::error(
                        409,
                        "busy",
                        "A profile is starting or stopping",
                    ));
                }
                let internal =
                    |e: throne_db::DbError| Response::error(500, "internal", e.to_string());
                db.set_setting("exit_through", if enabled { "warp" } else { "server" })
                    .map_err(internal)?;
                db.set_setting("warp_mode", &mode).map_err(internal)?;
                Some(was_enabled || enabled)
            }
        };
        if changed == Some(true) && self.engine.running_profile().await.is_some() {
            self.restart_pending
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        let mut out = warp_json(&self.db()?);
        out["restart_needed"] = self
            .restart_pending
            .load(std::sync::atomic::Ordering::SeqCst)
            .into();
        Ok(Response::ok(out))
    }

    /// `postWarpRegister`: registers a WARP device through the core and stores its identity.
    async fn post_warp_register(&self, r: &Request) -> Result<Response, Response> {
        let body = body_object(r, false)?;
        let mode = read_str(&body, "mode")?.map(str::to_owned);
        let accept_terms = read_bool(&body, "accept_terms")?.unwrap_or(false);
        let running = self.engine.running_profile().await.is_some();
        let (mode, proxy, hosts, fragment, record_fragment, fallback) = {
            let db = self.db()?;
            let settings = crate::assemble::settings(&db);
            let mode = mode.unwrap_or_else(|| settings.warp_mode.clone());
            warp_check_mode(&mode)?;
            if self.edits.is_being_edited(EditTarget::Routes, -1) {
                return Err(warp_editing());
            }
            if WARP_REGISTERING.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(Response::error(
                    409,
                    "busy",
                    "Another WARP registration is running",
                ));
            }
            let flag = |k: &str| {
                db.setting(k)
                    .ok()
                    .flatten()
                    .is_some_and(|v| v == "true" || v == "1")
            };
            if !flag("warp_tos_accepted") {
                if !accept_terms {
                    return Err(Response::error(
                        409,
                        "terms_required",
                        format!(
                            "Registering a WARP device needs acceptance of Cloudflare's WARP terms: {WARP_TERMS_URL}"
                        ),
                    ));
                }
                let _ = db.set_setting("warp_tos_accepted", "true");
            }
            // `warpProxy`: through the running profile when requests use the proxy.
            let proxy = if settings.net_use_proxy || self.engine.system_proxy() {
                if !running {
                    return Err(Response::error(
                        502,
                        "warp_failed",
                        "Request with proxy but no profile started.",
                    ));
                }
                if settings.disable_mixed_inbound {
                    String::new()
                } else {
                    let host = match settings.inbound_address.trim() {
                        "" | "0.0.0.0" | "::" => "127.0.0.1".to_owned(),
                        h if h.contains(':') => format!("[{h}]"),
                        h => h.to_owned(),
                    };
                    let creds = if settings.inbound_auth {
                        format!(
                            "{}:{}@",
                            throne_model::export::to_percent_encoding(&settings.inbound_user),
                            throne_model::export::to_percent_encoding(&settings.inbound_pass)
                        )
                    } else {
                        String::new()
                    };
                    format!("http://{creds}{host}:{}", settings.inbound_socks_port)
                }
            } else {
                String::new()
            };
            let hosts: Vec<String> = db
                .setting("warp_api_hosts")
                .ok()
                .flatten()
                .and_then(|v| serde_json::from_str(&v).ok())
                .unwrap_or_default();
            let fragment = flag("warp_api_tls_fragment");
            let fallback = if fragment {
                db.setting("warp_api_tls_fragment_fallback_delay")
                    .ok()
                    .flatten()
                    .unwrap_or_default()
                    .trim()
                    .to_owned()
            } else {
                String::new()
            };
            (
                mode,
                proxy,
                hosts,
                fragment,
                flag("warp_api_tls_record_fragment"),
                fallback,
            )
        };
        let client = self
            .engine
            .client(std::time::Duration::from_secs(10))
            .await
            .ok_or_else(|| Response::error(502, "warp_failed", "Failed to reach the core."))?;
        WARP_REGISTERING.store(true, std::sync::atomic::Ordering::SeqCst);
        let outcome = async {
            let reply = client
                .call::<_, throne_proto::WarpRegisterResponse>(
                    "WarpRegister",
                    &throne_proto::WarpRegisterRequest {
                        tunnel_type: Some(
                            if mode == "masque" {
                                "masque"
                            } else {
                                "wireguard"
                            }
                            .into(),
                        ),
                        proxy: Some(proxy),
                        api_hosts: hosts,
                        tls_fragment: Some(fragment),
                        tls_record_fragment: Some(record_fragment),
                        tls_fragment_fallback_delay: Some(fallback),
                    },
                    std::time::Duration::from_secs(90),
                )
                .await
                .map_err(|_| "Failed to reach the core.".to_owned())?;
            if !reply.error().is_empty() {
                return Err(reply.error().to_owned());
            }
            let mut packets = Vec::new();
            if mode == "amnezia" {
                let sig = client
                    .gen_quic_signature(&throne_proto::GenQuicSignatureRequest {
                        domain: Some("www.cloudflare.com".into()),
                    })
                    .await
                    .map_err(|_| "Failed to reach the core.".to_owned())?;
                let mut error = sig.error().to_owned();
                if error.is_empty()
                    && (sig.packets.is_empty()
                        || sig.packets.len() > 5
                        || sig.packets.iter().any(String::is_empty))
                {
                    error = "The core returned an invalid QUIC signature.".into();
                }
                if !error.is_empty() {
                    return Err(format!("Failed to generate WARP QUIC signature: {error}"));
                }
                packets = sig.packets;
            }
            Ok((reply, packets))
        }
        .await;
        WARP_REGISTERING.store(false, std::sync::atomic::Ordering::SeqCst);
        let (reply, packets) = outcome.map_err(|e| {
            Response::error(
                502,
                "warp_failed",
                if e.is_empty() {
                    "The WARP registration failed".to_owned()
                } else {
                    e
                },
            )
        })?;
        if !matches!(
            self.engine.state(),
            ConnectionState::Idle | ConnectionState::Running
        ) {
            return Err(Response::error(
                409,
                "busy",
                "A profile is starting or stopping",
            ));
        }
        let enabled = {
            let _guard = self.db_lock.lock().await;
            let db = self.db()?;
            let mut addresses = Vec::new();
            if !reply.ipv4().is_empty() {
                addresses.push(format!("{}/32", reply.ipv4().trim()));
            }
            if !reply.ipv6().is_empty() {
                addresses.push(format!("{}/128", reply.ipv6().trim()));
            }
            let list = |v: &[String]| serde_json::to_string(v).unwrap_or_default();
            let set = |k: &str, v: &str| {
                let _ = db.set_setting(k, v);
            };
            if mode == "masque" {
                set("warp_masque_private_key", reply.private_key().trim());
                set(
                    "warp_masque_peer_public_key",
                    reply.peer_public_key().trim(),
                );
                set("warp_masque_ep", reply.endpoint().trim());
                set("warp_masque_ifc_addrs", &list(&addresses));
            } else {
                set("warp_private_key", reply.private_key().trim());
                set("warp_public_key", reply.peer_public_key().trim());
                set("warp_ep", reply.endpoint().trim());
                set("warp_ifc_addrs", &list(&addresses));
                let reserved: Vec<String> = reply.reserved.iter().map(i32::to_string).collect();
                set("warp_reserved", &list(&reserved));
                if mode == "amnezia" {
                    set("warp_amnezia_packets", &list(&packets));
                }
            }
            set("warp_mode", &mode);
            crate::assemble::settings(&db).exit_through == "warp"
        };
        if enabled && self.engine.running_profile().await.is_some() {
            self.restart_pending
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        let mut out = warp_json(&self.db()?);
        out["restart_needed"] = self
            .restart_pending
            .load(std::sync::atomic::Ordering::SeqCst)
            .into();
        Ok(Response::ok(out))
    }

    /// `getConnections`: the running profile's connections, open ones first, then the recently closed.
    async fn get_connections(&self) -> Result<Response, Response> {
        let (updated_at, rows) = self.engine.connections();
        if self.engine.running_profile().await.is_none() {
            return Ok(Response::ok(
                json!({"running": false, "updated_at": 0, "connections": []}),
            ));
        }
        if !crate::assemble::settings(&self.db()?).enable_stats {
            return Err(Response::error(
                409,
                "stats_disabled",
                "Statistics are turned off in Throne",
            ));
        }
        let connections: Vec<Value> = rows
            .iter()
            .map(|c| {
                json!({
                    "id": c.id,
                    "created_at": c.created_at_ms,
                    "closed_at": c.closed_at_ms,
                    "network": c.network,
                    "protocol": c.protocol,
                    "source": c.source,
                    "source_name": if c.source_local { "Local".to_owned() } else { c.source_host.clone() },
                    "destination": c.destination,
                    "domain": c.domain,
                    "process": c.process,
                    "process_path": c.process_path,
                    "outbound": c.outbound_name,
                    "outbound_tag": c.outbound_tag,
                    "rule": c.rule,
                    "rule_item": c.rule_item,
                    "upload": c.upload,
                    "download": c.download,
                    "upload_speed": c.upload_speed,
                    "download_speed": c.download_speed,
                })
            })
            .collect();
        Ok(Response::ok(json!({
            "running": true,
            "updated_at": updated_at,
            "connections": connections,
        })))
    }

    /// `deleteConnections`: by `ids`, or every open one with `all: true`.
    async fn delete_connections(&self, r: &Request) -> Result<Response, Response> {
        let body = body_object(r, true)?;
        let all = read_bool(&body, "all")?;
        let by_ids = body.contains_key("ids");
        if by_ids == all.is_some() || all == Some(false) {
            return Err(Response::bad_request(
                "Name the connections with either \"ids\" or \"all\": true",
            ));
        }
        let mut ids: Vec<String> = Vec::new();
        if by_ids {
            let mistyped =
                || Response::bad_request("\"ids\" must be a non-empty array of connection ids");
            let list = body["ids"]
                .as_array()
                .filter(|a| !a.is_empty())
                .ok_or_else(mistyped)?;
            for item in list {
                let id = item
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(mistyped)?;
                if !ids.iter().any(|x| x == id) {
                    ids.push(id.to_owned());
                }
            }
        }
        let not_running = || {
            Response::error(
                409,
                "not_running",
                "No profile runs, so there is no connection to close",
            )
        };
        if self.engine.running_profile().await.is_none() {
            return Err(not_running());
        }
        if !by_ids {
            ids = self
                .engine
                .connections()
                .1
                .into_iter()
                .filter(|c| c.closed_at_ms == 0)
                .map(|c| c.id)
                .collect();
        }
        match self.engine.close_connections(ids).await {
            Ok(closed) => Ok(Response::ok(json!({"closed": closed}))),
            Err(e) if e.trim() == "no instance is running" => Err(not_running()),
            Err(e) if e.starts_with("rpc:") => Err(Response::error(
                503,
                "core_unavailable",
                format!("Throne's core process is not reachable: {}", &e[4..]),
            )),
            Err(e) => Err(Response::error(503, "core_unavailable", e)),
        }
    }

    /// `getLiveStats`: bytes per second over the last probes; zero when none are fresh.
    fn get_live_stats(&self) -> Response {
        let r = self.engine.live_rates();
        Response::ok(json!({
            "proxy": {"up": rate_json(r.proxy_up), "down": rate_json(r.proxy_down)},
            "direct": {"up": rate_json(r.direct_up), "down": rate_json(r.direct_down)},
        }))
    }

    /// `getTrafficStats`: traffic per profile (or app) over [from, to), the last 24 h by default.
    async fn get_traffic_stats(&self, r: &Request) -> Result<Response, Response> {
        let by = r.query.get("by").map_or("profile", String::as_str);
        if by != "profile" && by != "app" {
            return Err(Response::bad_request("\"by\" must be profile or app"));
        }
        let parse = |k: &str| r.query.get(k).map(|v| v.trim().parse::<i64>());
        let to = match parse("to") {
            None => now(),
            Some(Ok(v)) => v,
            Some(Err(_)) => i64::MIN,
        };
        let from = match parse("from") {
            None => to - 24 * 3600,
            Some(Ok(v)) => v,
            Some(Err(_)) => i64::MAX,
        };
        if to == i64::MIN || from == i64::MAX || from > to {
            return Err(Response::bad_request(
                "\"from\" and \"to\" must be Unix seconds, \"from\" not after \"to\"",
            ));
        }
        let db = self.db()?;
        if db
            .setting("disable_traffic_aggregation")
            .ok()
            .flatten()
            .is_some_and(|v| v == "true" || v == "1")
        {
            return Err(Response::error(
                409,
                "stats_disabled",
                "Traffic statistics are turned off in Throne",
            ));
        }
        // The current minute stays in memory until flushed.
        self.engine.flush_traffic();
        let stats =
            throne_db::stats::StatsDb::open(&self.db_path.with_file_name("throne_stats.db"))
                .map_err(|e| Response::error(500, "internal", e.to_string()))?;
        let internal = |e: throne_db::DbError| Response::error(500, "internal", e.to_string());
        let items: Vec<Value> = if by == "app" {
            let mut usage = stats.app_usage(from, to).map_err(internal)?;
            usage.sort_by_key(|(_, up, down)| std::cmp::Reverse(up + down));
            usage
                .into_iter()
                .map(|(name, up, down)| json!({"name": name, "up": up, "down": down}))
                .collect()
        } else {
            let mut usage = stats.config_usage(from, to).map_err(internal)?;
            usage.sort_by_key(|u| std::cmp::Reverse(u.up + u.down));
            let names = stats.config_names().map_err(internal)?;
            usage
                .into_iter()
                .map(|u| {
                    // `trafficProfileName`.
                    let name = if u.profile_id == throne_engine::traffic::DIRECT_STAT_PROFILE_ID {
                        "Direct".to_owned()
                    } else if let Some(n) = names.get(&u.profile_id).filter(|n| !n.is_empty()) {
                        n.clone()
                    } else if let Some(p) = db.profile(u.profile_id).ok().flatten() {
                        throne_model::subscription::display_name(&p.outbound)
                    } else {
                        String::new()
                    };
                    json!({"id": u.profile_id, "name": name, "up": u.up, "down": u.down})
                })
                .collect()
        };
        Ok(Response::ok(
            json!({"by": by, "from": from, "to": to, "items": items}),
        ))
    }

    /// `deleteResults`: clears every test result of the selected profiles.
    async fn delete_results(&self, r: &Request) -> Result<Response, Response> {
        let body = body_object(r, true)?;
        let ids = self.read_selection(&body)?;
        if ids.is_empty() {
            return Err(Response::error(
                400,
                "no_profiles",
                "The selection matched no profile",
            ));
        }
        let _guard = self.db_lock.lock().await;
        let db = self.db()?;
        let mut cleared = 0;
        for id in ids {
            if db.profile(id).ok().flatten().is_some() && db.clear_test_results(id).is_ok() {
                cleared += 1;
            }
        }
        Ok(Response::ok(json!({"cleared": cleared})))
    }

    /// `putModes`: Tun (saved as the remembered mode); headless never sets the system proxy.
    async fn put_modes(&self, r: &Request) -> Result<Response, Response> {
        let body = body_object(r, false)?;
        let tun = read_bool(&body, "tun")?;
        let system_proxy = read_bool(&body, "system_proxy")?;
        if system_proxy == Some(true) && self.host.headless {
            return Err(Response::error(
                409,
                "system_proxy_unsupported",
                "Headless Throne does not set the system proxy; point applications at its inbound",
            ));
        }
        let proxy_changes = system_proxy.is_some_and(|p| p != self.engine.system_proxy());
        let tun_changes = tun.is_some_and(|t| t != self.engine.tun());
        // A Tun restore the boot held leaves Tun off, so tun:false would otherwise be a no-op that keeps the hold.
        let clear_held =
            tun == Some(false) && !tun_changes && self.engine.tun_restore_held().is_some();
        if !proxy_changes && !tun_changes {
            if clear_held {
                let _ = self.engine.set_tun(false).await;
                self.save_tun(false).await;
            }
            return Ok(Response::ok(self.status_json().await));
        }
        if proxy_changes && system_proxy == Some(true) {
            let disabled = self
                .db()
                .map(|db| crate::assemble::settings(&db).disable_mixed_inbound)
                .unwrap_or(false);
            if disabled {
                return Err(Response::error(
                    409,
                    "mixed_inbound_disabled",
                    "The system proxy needs Throne's mixed inbound, which is turned off",
                ));
            }
        }
        if tun == Some(true) && tun_changes {
            self.engine
                .refresh_stale_tun_device(std::time::Duration::from_secs(1))
                .await;
            if !self.flag("disable_privilege_req")
                && (!self.engine.core_privileged() || self.tun_capability() == json!(false))
            {
                return Err(Response::error(
                    412,
                    "needs_privileges",
                    self.tun_privilege_message(),
                ));
            }
            if let Some(conflict) = self.engine.tun_blocked_reason().await {
                return Err(Response::error(409, "tun_conflict", conflict));
            }
        }
        if !matches!(
            self.engine.state(),
            ConnectionState::Idle | ConnectionState::Running
        ) {
            return Err(Response::error(
                409,
                "busy",
                "A profile is starting or stopping",
            ));
        }
        // System proxy first so that a Tun restart picks it up.
        if proxy_changes && let Some(enable) = system_proxy {
            self.engine.set_system_proxy(enable).await;
            let _guard = self.db_lock.lock().await;
            let _ = self.db()?.set_setting(
                "system_proxy_enabled",
                if enable { "true" } else { "false" },
            );
        }
        if let Some(tun) = tun.filter(|_| tun_changes) {
            match self.engine.set_tun(tun).await {
                Ok(_) => self.save_tun(tun).await,
                Err(throne_engine::TunError::Conflict(conflict)) => {
                    return Err(Response::error(409, "tun_conflict", conflict));
                }
                Err(_) => {
                    return Err(Response::error(
                        412,
                        "needs_privileges",
                        self.tun_privilege_message(),
                    ));
                }
            }
        }
        Ok(Response::ok(self.status_json().await))
    }

    /// `remember_tun`.
    async fn save_tun(&self, tun: bool) {
        let _guard = self.db_lock.lock().await;
        if let Ok(db) = self.db() {
            let _ = db.set_setting("tun_mode_enabled", if tun { "true" } else { "false" });
        }
    }

    /// `ActiveRouteId`: the running profile's route (its group's override), else the global choice.
    fn route_in_use(db: &throne_db::Database, running: Option<i64>, current: i64) -> i64 {
        if let Some(id) = running
            && let Some(p) = db.profile(id).ok().flatten()
            && let Some(g) = db.group(p.gid).ok().flatten()
            && g.route_id >= 0
            && db.route_profile(g.route_id).ok().flatten().is_some()
        {
            return g.route_id;
        }
        current
    }

    /// `routeJson`.
    fn route_json(r: &throne_db::RouteSummary, current: i64, in_use: i64) -> Value {
        json!({
            "id": r.id,
            "name": r.name,
            "active": r.id == current,
            "in_use": r.id == in_use,
            "source_group_id": r.source_gid,
            "kind": if r.is_raw { "raw" } else if r.is_remote { "remote" } else { "rules" },
        })
    }

    async fn get_routes(&self) -> Result<Response, Response> {
        let running = self.engine.running_profile().await;
        let db = self.db()?;
        let current = crate::assemble::settings(&db).current_route_id;
        let in_use = Self::route_in_use(&db, running, current);
        let routes: Vec<Value> = db
            .route_summaries()
            .map_err(|e| Response::error(500, "internal", e.to_string()))?
            .into_iter()
            .map(|r| Self::route_json(&r, current, in_use))
            .collect();
        Ok(Response::ok(json!({"routes": routes})))
    }

    /// `putActiveRoute`: the global routing profile; the running profile restarts with it.
    async fn put_active_route(&self, r: &Request) -> Result<Response, Response> {
        let body = body_object(r, true)?;
        let Some(id) = read_id(&body, "id")? else {
            return Err(Response::bad_request("\"id\" is required"));
        };
        let unchanged = {
            let db = self.db()?;
            if db.route_profile(id).ok().flatten().is_none() {
                return Err(Response::not_found(format!("Unknown routing profile {id}")));
            }
            crate::assemble::settings(&db).current_route_id == id
        };
        if unchanged {
            return Ok(Response::ok(self.status_json().await));
        }
        // The editor writes current_route_id back on OK.
        if self.edits.is_being_edited(EditTarget::Routes, -1) {
            return Err(Self::editing("the routing profile list"));
        }
        if !matches!(
            self.engine.state(),
            ConnectionState::Idle | ConnectionState::Running
        ) {
            return Err(Response::error(
                409,
                "busy",
                "A profile is starting or stopping",
            ));
        }
        {
            let _guard = self.db_lock.lock().await;
            self.db()?
                .set_setting("current_route_id", &id.to_string())
                .map_err(|e| Response::error(500, "internal", e.to_string()))?;
        }
        if let Some(running) = self.engine.running_profile().await {
            match group_keeps_route(&self.engine, &self.db_path).await {
                Some(line) => self.show_log(&line),
                None => {
                    let _ = self.engine.start(running).await;
                }
            }
        }
        Ok(Response::ok(self.status_json().await))
    }

    async fn get_test(&self, id: i64) -> Result<Response, Response> {
        let job = self.jobs.lock().await.iter().find(|j| j.id == id).cloned();
        match job {
            Some(j) => Ok(Response::ok(self.job_json(&j, true).await)),
            None => Err(Response::not_found(format!("Unknown test {id}"))),
        }
    }

    async fn post_import(&self, r: &Request) -> Result<Response, Response> {
        let body = body_object(r, true)?;
        let as_ = read_str(&body, "as")?;
        let text = read_str(&body, "text")?;
        let url = read_str(&body, "url")?;
        let group = read_id(&body, "group")?;
        let (text, url) = match as_ {
            Some("profiles") => {
                if text.unwrap_or_default().trim().is_empty() {
                    return Err(Response::bad_request(
                        "\"text\" is required and must not be empty",
                    ));
                }
                (text, None)
            }
            Some("url") => {
                let target = url.unwrap_or_default().trim();
                // Only http and https: a file:// URL would make Throne read local files for a remote client.
                let ok = target.split_once("://").is_some_and(|(scheme, rest)| {
                    matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https")
                        && !rest
                            .split(['/', '?', '#'])
                            .next()
                            .unwrap_or_default()
                            .is_empty()
                        && !target.chars().any(char::is_whitespace)
                });
                if !ok {
                    return Err(Response::bad_request(
                        "\"url\" must be an http or https URL",
                    ));
                }
                (None, Some(target))
            }
            _ => {
                return Err(Response::bad_request("\"as\" must be profiles or url"));
            }
        };
        let _guard = self.db_lock.lock().await;
        let mut db = self.db()?;
        if let Some(g) = group
            && db.group(g).ok().flatten().is_none()
        {
            return Err(Response::not_found(format!("Unknown group {g}")));
        }
        let text = match (text, url) {
            (Some(t), _) => {
                if t.trim().is_empty() {
                    return Err(Response::bad_request(
                        "\"text\" is required and must not be empty",
                    ));
                }
                t.to_owned()
            }
            (None, Some(u)) => {
                let settings = crate::assemble::settings(&db);
                let identity = throne_model::subscription::resolve_identity(
                    &settings,
                    throne_sub::DEFAULT_USER_AGENT,
                    throne_sub::device_details(&self.data_dir),
                    None,
                );
                let options = throne_sub::FetchOptions {
                    insecure: settings.net_insecure,
                    proxy: None,
                };
                let url = u.to_owned();
                let fetched = tokio::task::spawn_blocking(move || {
                    throne_sub::fetch(&url, &identity, &options)
                })
                .await
                .map_err(|e| Response::error(500, "internal", e.to_string()))?
                .map_err(|e| {
                    Response::error(502, "fetch_failed", format!("Failed to download: {e}"))
                })?;
                String::from_utf8_lossy(&fetched.body).into_owned()
            }
            _ => unreachable!(),
        };
        let report = crate::import::import_text(&mut db, &text, group)
            .map_err(|e| Response::error(500, "internal", e.to_string()))?;
        if let Some(e) = report.get("error") {
            return Err(Response::error(
                422,
                e.as_str().unwrap_or("nothing_imported"),
                report["message"]
                    .as_str()
                    .unwrap_or("Imported 0 profile(s)."),
            ));
        }
        Ok(Response::ok(report))
    }

    /// `GroupUpdater::refresh` on a blocking thread: the download uses a blocking HTTP client. The tests
    /// that follow it run on afterwards, as 1.4.5 queues them.
    async fn refresh(&self, gid: i64) -> throne_sub::UpdateOutcome {
        let (db_path, data_dir) = (self.db_path.clone(), self.data_dir.clone());
        let running = self.engine.running_profile().await;
        let engine = self.engine.clone();
        let result = tokio::task::spawn_blocking(move || {
            let mut db = match throne_db::Database::open(&db_path) {
                Ok(db) => db,
                Err(e) => {
                    return (
                        throne_sub::UpdateOutcome {
                            gid,
                            failure: Some(throne_sub::Failure::Database),
                            error: e.to_string(),
                            ..Default::default()
                        },
                        None,
                        false,
                    );
                }
            };
            let settings = crate::assemble::settings(&db);
            let validator = crate::subpost::validator(engine, db_path.clone());
            let ctx = throne_sub::Context {
                settings: &settings,
                config_dir: &data_dir,
                request: crate::net::request_state(),
                running_profile: running,
                allow_stopping_active_profile: db
                    .setting("allow_stopping_active_profile")
                    .ok()
                    .flatten()
                    .is_some_and(|v| v == "true"),
                now: now(),
                validator: Some(&validator),
                country_tester: true,
            };
            let before = crate::autoselector::snapshot_group(&db, gid);
            let mut outcome = throne_sub::refresh(&mut db, &ctx, gid);
            let routing = crate::routes_remote::import_subscription_route(
                &db,
                &db_path,
                &mut outcome,
                running,
                false,
            );
            let restart = if outcome.ok() {
                crate::autoselector::after_refresh(&db, gid, &before, running)
            } else {
                None
            };
            (outcome, restart, routing)
        })
        .await
        .unwrap_or_default();
        let (mut outcome, restart, routing) = result;
        if routing {
            self.restart_pending
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        if let Some(id) = restart {
            let engine = self.engine.clone();
            tokio::spawn(async move { engine.start(id).await });
        }
        for line in &outcome.log {
            crate::logbuf::push(line);
        }
        self.reconnect_after_refresh(&outcome).await;
        if !outcome.ok() {
            crate::logbuf::push(&format!("[ERROR] {}", outcome.error));
        }
        if outcome.ok() && !outcome.post.is_empty() {
            let feeds = self.feeds.clone();
            tokio::spawn(crate::subpost::run(
                self.engine.clone(),
                self.db_path.clone(),
                gid,
                std::mem::take(&mut outcome.post),
                move |lines| {
                    for line in &lines {
                        crate::logbuf::push(line);
                    }
                    note_changed(&feeds, T_GROUPS | T_PROFILES);
                },
            ));
        }
        outcome
    }

    /// `allow_stopping_active_profile`: the refresh deleted or replaced the running profile, which stops; its
    /// successor starts from idle (`subscriptionReplacedRunning`).
    async fn reconnect_after_refresh(&self, outcome: &throne_sub::UpdateOutcome) {
        if !outcome.stopped_running {
            return;
        }
        self.engine.stop().await;
        if let Some(id) = outcome.successor {
            let engine = self.engine.clone();
            tokio::spawn(async move {
                // Whatever was started since the refresh stopped the old profile wins.
                if engine.state() == ConnectionState::Idle {
                    let _ = engine.start(id).await;
                }
            });
        }
    }

    fn update_json(o: &throne_sub::UpdateOutcome) -> Value {
        if o.ok() {
            json!({"ok": true, "added": o.added, "updated": o.updated, "removed": o.removed, "kept": o.kept})
        } else {
            json!({"ok": false, "error": o.error})
        }
    }

    async fn post_group(&self, r: &Request) -> Result<Response, Response> {
        let body = body_object(r, true)?;
        let name = read_str(&body, "name")?
            .unwrap_or_default()
            .trim()
            .to_owned();
        if name.is_empty() {
            return Err(Response::bad_request(
                "\"name\" is required and must not be empty",
            ));
        }
        let url = read_str(&body, "url")?.map(|u| u.trim().to_owned());
        let auto_update = read_bool(&body, "auto_update")?.unwrap_or(true);
        let update = read_bool(&body, "update")?.unwrap_or(true);
        let _guard = self.db_lock.lock().await;
        let db = self.db()?;
        let gid = match &url {
            Some(u) => {
                if !(u.starts_with("http://") || u.starts_with("https://")) {
                    return Err(Response::bad_request(
                        "\"url\" must be an http or https URL",
                    ));
                }
                db.add_subscription_group(&name, u, auto_update, -1, false)
            }
            None => db.add_group(&name, ""),
        }
        .map_err(|e| Response::error(500, "internal", e.to_string()))?;
        let update_result = if url.is_some() && update {
            Self::update_json(&self.refresh(gid).await)
        } else {
            Value::Null
        };
        let group = db
            .group(gid)
            .ok()
            .flatten()
            .map_or(Value::Null, |g| Self::group_json(&g));
        Ok(Response::ok(
            json!({"group": group, "update": update_result}),
        ))
    }

    /// `GroupService::Update`'s checks, then the refresh.
    async fn group_update_outcome(&self, gid: i64) -> Result<throne_sub::UpdateOutcome, Response> {
        let _guard = self.db_lock.lock().await;
        let db = self.db()?;
        let group = db
            .group(gid)
            .ok()
            .flatten()
            .ok_or_else(|| Response::not_found(format!("Unknown group {gid}")))?;
        if group.url.is_empty() {
            return Err(Response::error(
                409,
                "not_subscription",
                "The group has no subscription",
            ));
        }
        if group.archive {
            return Err(Response::error(
                409,
                "group_archived",
                "The group is archived",
            ));
        }
        drop(db);
        Ok(self.refresh(gid).await)
    }

    async fn post_group_update(&self, gid: i64) -> Result<Response, Response> {
        let outcome = self.group_update_outcome(gid).await?;
        if !outcome.ok() {
            return Err(Self::update_failure(&outcome));
        }
        let group = self
            .db()?
            .group(gid)
            .ok()
            .flatten()
            .map_or(Value::Null, |g| Self::group_json(&g));
        Ok(Response::ok(
            json!({"group": group, "update": Self::update_json(&outcome)}),
        ))
    }

    /// `RouterManageImpl::updateFailure` with `failureText`.
    fn update_failure(o: &throne_sub::UpdateOutcome) -> Response {
        use throne_sub::Failure;
        let message = if o.error.is_empty() {
            match o.failure {
                Some(Failure::NoGroup) => "The group no longer exists or is archived",
                Some(Failure::Fetch) => "The download failed",
                Some(Failure::Empty) => "No usable profile was found",
                Some(Failure::Database) => "Throne could not save the result",
                _ => "The update failed",
            }
            .to_owned()
        } else {
            o.error.clone()
        };
        match o.failure {
            Some(Failure::Fetch) => Response::error(502, "fetch_failed", message),
            Some(Failure::Empty) => Response::error(422, "nothing_imported", message),
            Some(Failure::NoGroup) => Response::error(404, "not_found", message),
            Some(Failure::NotPorted) => Response::not_ported(&message),
            _ => Response::error(500, "internal", message),
        }
    }

    async fn post_groups_update(&self, r: &Request) -> Result<Response, Response> {
        let body = body_object(r, false)?;
        let ids: Vec<i64> = match body.get("groups").and_then(Value::as_array) {
            Some(list) => list.iter().filter_map(Value::as_i64).collect(),
            None => self
                .db()?
                .groups()
                .unwrap_or_default()
                .into_iter()
                .filter(|g| !g.url.is_empty() && !g.archive)
                .map(|g| g.id)
                .collect(),
        };
        let mut results = Vec::new();
        for gid in ids {
            match self.group_update_outcome(gid).await {
                Ok(outcome) => {
                    let mut row = json!({"id": gid});
                    if let (Value::Object(r), Value::Object(u)) =
                        (&mut row, Self::update_json(&outcome))
                    {
                        r.extend(u);
                    }
                    results.push(row);
                }
                Err(e) => results.push(json!({"id": gid, "ok": false, "error": e.error_message})),
            }
        }
        Ok(Response::ok(json!({"results": results})))
    }

    async fn delete_group(&self, gid: i64) -> Result<Response, Response> {
        let _guard = self.db_lock.lock().await;
        let mut db = self.db()?;
        if db.group(gid).ok().flatten().is_none() {
            return Err(Response::not_found(format!("Unknown group {gid}")));
        }
        if db.groups().map(|g| g.len()).unwrap_or(0) == 1 {
            return Err(Response::error(
                409,
                "last_group",
                "Throne needs at least one group",
            ));
        }
        // `GroupService::CheckDelete`: the group, one of its profiles, or a routing profile it brought along.
        let open = self.edits.snapshot();
        let mut editing = crate::edit_locks::is_being_edited(&open, EditTarget::Group, gid);
        if !editing && crate::edit_locks::is_being_edited(&open, EditTarget::Profile, -1) {
            editing = db
                .profiles_in_group(gid)
                .unwrap_or_default()
                .iter()
                .any(|p| crate::edit_locks::is_being_edited(&open, EditTarget::Profile, p.id));
        }
        if editing {
            return Err(Response::error(
                409,
                "editing",
                "The group or one of its profiles is open in an editor in Throne's window",
            ));
        }
        if db.route_summaries().unwrap_or_default().iter().any(|r| {
            r.source_gid == gid
                && crate::edit_locks::is_being_edited(&open, EditTarget::Routes, r.id)
        }) {
            return Err(Response::error(
                409,
                "routes_editing",
                "The group's routing profile is open for editing in Throne's window; close it and try again",
            ));
        }
        let running = self.engine.running_profile().await;
        if let Some(r) = running
            && db.profile(r).ok().flatten().is_some_and(|p| p.gid == gid)
        {
            self.engine.stop().await;
        }
        db.delete_group(gid)
            .map_err(|e| Response::error(500, "internal", e.to_string()))?;
        for line in db.take_hop_log() {
            crate::logbuf::push(&line);
        }
        Ok(Response::ok(json!({"deleted": gid})))
    }

    async fn delete_profiles(&self, r: &Request) -> Result<Response, Response> {
        let body = body_object(r, true)?;
        let ids = self.read_selection(&body)?;
        if ids.is_empty() {
            return Err(Response::error(
                400,
                "no_profiles",
                "The selection matched no profile",
            ));
        }
        if let Some(id) = ids
            .iter()
            .find(|id| self.edits.is_being_edited(EditTarget::Profile, **id))
        {
            return Err(Response::error(
                409,
                "editing",
                format!("Profile {id} is open in an editor in Throne's window"),
            ));
        }
        let _guard = self.db_lock.lock().await;
        let mut db = self.db()?;
        if let Some(run) = self.engine.running_profile().await
            && ids.contains(&run)
        {
            self.engine.stop().await;
        }
        let deleted = db
            .delete_profiles(&ids)
            .map_err(|e| Response::error(500, "internal", e.to_string()))?;
        for line in db.take_hop_log() {
            crate::logbuf::push(&line);
        }
        Ok(Response::ok(json!({"deleted": deleted.len()})))
    }

    fn get_profile_config(&self, id: i64) -> Result<Response, Response> {
        let db = self.db()?;
        let p = db
            .profile(id)
            .ok()
            .flatten()
            .ok_or_else(|| Response::not_found(format!("Unknown profile {id}")))?;
        // `profileServiceForeignReason`: why only Throne's window may edit it.
        let reason = throne_model::diag::config::foreign_reason(&p).map_err(refusal_response)?;
        // `ExportToJson`: an empty name is left out (Tailscale writes its tag always); an auto selector writes
        // every setting, normalized.
        let mut outbound = match throne_model::autoselector::settings_of(&p) {
            Some(selector) => selector.export(),
            None => throne_model::diag::config::exported_outbound(&p),
        };
        if p.outbound.kind() != "tailscale"
            && outbound.get("tag").and_then(Value::as_str) == Some("")
        {
            outbound.remove("tag");
        }
        let outbound = Value::Object(outbound);
        Ok(Response::ok(json!({
            "id": id,
            "type": p.profile_type,
            "name": p.name(),
            "outbound": outbound,
            "link": throne_model::export_link(&p.outbound).unwrap_or_default(),
            "editable": reason.is_empty(),
            "reason": reason,
        })))
    }

    /// `putProfileConfig`: `ProfileService::CheckConfigEdit`, then `ApplyConfig` (parse into a fresh outbound,
    /// validate, save) and `{profile, warnings, restart_needed}`.
    async fn put_profile_config(&self, id: i64, r: &Request) -> Result<Response, Response> {
        use throne_model::diag::config::{self as cfg, ConfigInput};
        let body = body_object(r, true)?;
        let link = read_str(&body, "link")?.map(str::to_owned);
        let outbound_given = present(&body, "outbound");
        if outbound_given == link.is_some() {
            return Err(Response::bad_request(
                "Send exactly one of \"outbound\" and \"link\"",
            ));
        }
        let input = match link {
            Some(l) => ConfigInput::Link(l),
            None => match body.get("outbound") {
                Some(Value::Object(o)) => ConfigInput::Outbound(o.clone()),
                _ => return Err(Response::bad_request("\"outbound\" must be an object")),
            },
        };
        let check = |db: &throne_db::Database| -> Result<throne_model::Profile, Response> {
            let p = db
                .profile(id)
                .ok()
                .flatten()
                .ok_or_else(|| Response::not_found(format!("Unknown profile {id}")))?;
            cfg::check_edit(&p).map_err(refusal_response)?;
            if self.edits.is_being_edited(EditTarget::Profile, id) {
                return Err(Response::error(
                    409,
                    "editing",
                    format!(
                        "Profile {id} is open in an editor in Throne's window; close it and try again"
                    ),
                ));
            }
            Ok(p)
        };
        check(&self.db()?)?;
        // The start and test workers read profiles off the main thread.
        if !matches!(
            self.engine.state(),
            ConnectionState::Idle | ConnectionState::Running
        ) {
            return Err(Response::error(
                409,
                "busy",
                "A profile is starting or stopping",
            ));
        }
        if self.jobs.lock().await.iter().any(|j| j.state == "running") {
            return Err(Response::error(409, "busy", "A test is running"));
        }
        let running = self.engine.running_profile().await;
        let (saved, warnings, used_by_running) = {
            let _guard = self.db_lock.lock().await;
            let db = self.db()?;
            let mut profile = check(&db)?;
            let env =
                throne_model::diag::validate::Env::from_settings(&crate::assemble::settings(&db));
            let hop = |hop_id: i64| {
                db.profile(hop_id)
                    .ok()
                    .flatten()
                    .map(|p| p.profile_type.clone())
            };
            let (outbound, warnings) =
                throne_model::diag::validate::with_env(env, || cfg::apply(&profile, &input, &hop))
                    .map_err(refusal_response)?;
            profile.outbound = outbound;
            db.save_profile(&profile)
                .map_err(|e| Response::error(500, "internal", e.to_string()))?;
            // `ProfileService::Save`: a group sorted by what the profile's settings show places it again.
            if let Err(e) =
                db.reposition_profiles(&[id], throne_model::group_order::SortInput::Config)
            {
                crate::logbuf::push(&e.to_string());
            }
            // `RunningUsesProfile`: the started profile itself or a hop of the started chain.
            let used = running.is_some_and(|run| {
                run == id
                    || db.profile(run).ok().flatten().is_some_and(|p| {
                        p.profile_type == "chain"
                            && p.outbound
                                .json()
                                .get("list")
                                .and_then(Value::as_array)
                                .is_some_and(|l| l.iter().any(|h| h.as_i64() == Some(id)))
                    })
            });
            let saved = db.profile(id).ok().flatten().ok_or_else(|| {
                Response::not_found(format!("Profile {id} was deleted meanwhile"))
            })?;
            (saved, warnings, used)
        };
        if used_by_running {
            self.restart_pending
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        self.note_changed(T_PROFILES);
        Ok(Response::ok(json!({
            "profile": self.profile_json(&saved).await,
            "warnings": warnings,
            "restart_needed": self.restart_pending.load(std::sync::atomic::Ordering::SeqCst),
        })))
    }
}

/// A profile-config refusal as the API answers it.
fn refusal_response(r: throne_model::diag::config::Refusal) -> Response {
    match r {
        throne_model::diag::config::Refusal::Status(status, code, message) => {
            Response::error(status, code, message)
        }
        throne_model::diag::config::Refusal::NotPorted(what) => Response::not_ported(&what),
    }
}

struct Api(Arc<Router>);

impl throne_api::Handler for Api {
    fn handle(&self, request: Request) -> Pin<Box<dyn Future<Output = Response> + Send + '_>> {
        Box::pin(self.0.dispatch(request))
    }
}

/// `ParseListen`: `PORT`, `IPv4:PORT`, `[IPv6]:PORT`, `*:PORT` / `:PORT` (every address), `off`.
pub fn parse_listen(text: &str) -> Result<Option<SocketAddr>> {
    let t = text.trim();
    if t.eq_ignore_ascii_case("off") || t.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    if let Ok(port) = t.parse::<u16>() {
        return Ok(Some(SocketAddr::from(([127, 0, 0, 1], port))));
    }
    if let Some(port) = t.strip_prefix("*:").or_else(|| t.strip_prefix(':')) {
        return Ok(Some(SocketAddr::from((
            [0, 0, 0, 0],
            port.parse::<u16>().context("listen port")?,
        ))));
    }
    t.parse::<SocketAddr>()
        .map(Some)
        .with_context(|| format!("not a listen address: {t}"))
}

/// The API's request handler over an engine (`RemoteApi::Router`): headless mode's, or the window's.
#[allow(clippy::too_many_arguments)]
fn new_router(
    engine: Engine,
    db_path: PathBuf,
    data_dir: PathBuf,
    assets_dir: PathBuf,
    api_port: Option<u16>,
    resume: bool,
    last_target: crate::session::LastTarget,
    host: Arc<supervise::HostState>,
) -> (Arc<Router>, watch::Receiver<bool>) {
    let (shutdown, shutdown_rx) = watch::channel(false);
    let edits = if host.headless {
        crate::edit_locks::Probe::default()
    } else {
        crate::edit_locks::window_probe()
    };
    let router = Arc::new(Router {
        engine: engine.clone(),
        db_path,
        data_dir: data_dir.clone(),
        shutdown,
        jobs: Arc::default(),
        db_lock: Mutex::new(()),
        restart: std::sync::atomic::AtomicBool::new(false),
        resume,
        api_port,
        restart_pending: Arc::default(),
        feeds: Arc::default(),
        transfers: Mutex::default(),
        assets_dir,
        last_target,
        host,
        edits,
    });
    (router, shutdown_rx)
}

/// `registerPeriodicJobs`: subscriptions, remote routing profiles and IP lists update by themselves, checked
/// every minute (first after 10 s).
fn spawn_periodic(router: Arc<Router>) {
    let ip_lists = crate::scanner::IpListUpdater::new(
        router.db_path.clone(),
        Arc::new(crate::scanner::HttpFetcher {
            db_path: router.db_path.clone(),
        }),
        Arc::new(|_| {}),
    );
    tokio::spawn(async move {
        let mut auto = throne_sub::AutoUpdates::default();
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        loop {
            let due = match router.db() {
                Ok(db) => {
                    let settings = crate::assemble::settings(&db);
                    auto.take_due(&db.groups().unwrap_or_default(), &settings, now())
                }
                Err(_) => Vec::new(),
            };
            for gid in due {
                let _guard = router.db_lock.lock().await;
                router.refresh(gid).await;
            }
            // "routing profiles": the remote ones set to auto update.
            if router
                .db()
                .is_ok_and(|db| crate::routes_remote::auto_update_due(&db, now()))
            {
                crate::logbuf::push("Auto-update: running routing profiles");
                let running = router.engine.running_profile().await;
                let (db_path, pending) = (router.db_path.clone(), router.restart_pending.clone());
                tokio::spawn(async move {
                    let batch = tokio::task::spawn_blocking(move || {
                        crate::routes_remote::update_all(&db_path, true, running, &|| false)
                    })
                    .await
                    .unwrap_or_default();
                    for line in &batch.log {
                        crate::logbuf::push(line);
                    }
                    if batch.restart {
                        pending.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                });
            }
            // `IpListUpdater::CheckAutoUpdate`: IP lists with a URL source.
            let lists = ip_lists.clone();
            let _ = tokio::task::spawn_blocking(move || lists.check_auto_update()).await;
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        }
    });
}

/// `chooseRoute`: the running profile's group has its own routing profile, which the running config uses, so a
/// new global choice does not restart it; the line to log then.
pub(crate) async fn group_keeps_route(engine: &Engine, db_path: &Path) -> Option<String> {
    let running = engine.running_profile().await?;
    let route_id = engine.running_rules().await?.route_id;
    let db = throne_db::Database::open(db_path).ok()?;
    let profile = db.profile(running).ok().flatten()?;
    let group = db.group(profile.gid).ok().flatten();
    let own = group
        .as_ref()
        .map(|g| g.route_id)
        .filter(|r| *r >= 0 && db.route_profile(*r).ok().flatten().is_some())?;
    (route_id >= 0 && own == route_id).then(|| {
        format!(
            "The group \"{}\" uses its own routing profile, so the running profile keeps it.",
            group.map_or_else(|| profile.gid.to_string(), |g| g.name)
        )
    })
}

/// `pollStatus` / `pollRepos`: what changed in the status and the stored data becomes an event.
fn spawn_status_poll(router: Arc<Router>) {
    tokio::spawn(async move {
        let mut last: Option<[u64; 5]> = None;
        loop {
            let now = router.fingerprints().await;
            if let Some(prev) = last {
                let mut topics = 0;
                if now[0] != prev[0] {
                    topics |= T_STATUS;
                }
                if now[1] != prev[1] {
                    topics |= T_GROUPS | T_PROFILES;
                }
                if now[2] != prev[2] {
                    topics |= T_PROFILES;
                }
                if now[3] != prev[3] {
                    topics |= T_STATUS;
                }
                if now[4] != prev[4] {
                    topics |= T_SETTINGS | T_STATUS;
                }
                router.note_changed(topics);
            }
            last = Some(now);
            tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
        }
    });
}

/// `SetApiPort`'s port: loopback replies already pass the guard, and its port-only exemption would also cover other
/// programs on this port.
fn guard_api_port(addr: SocketAddr) -> u16 {
    if addr.ip().is_loopback() {
        0
    } else {
        addr.port()
    }
}

/// Binds the listener and serves the Throne API until `shutdown`.
async fn spawn_server(
    router: Arc<Router>,
    addr: SocketAddr,
    config: ServerConfig,
    shutdown: watch::Receiver<bool>,
) -> Result<tokio::task::JoinHandle<()>> {
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("listen on {addr}"))?;
    throne_engine::killswitch::set_api_port(guard_api_port(addr));
    tracing::info!("[API] Listening on {addr}");
    crate::logbuf::push(&format!("[API] Listening on {addr}"));
    Ok(tokio::spawn(throne_api::serve(
        listener,
        config,
        Arc::new(Api(router)),
        shutdown,
    )))
}

/// The Throne API's options from the flags and the environment (`RemoteApi::Overlay`).
pub struct ApiOptions {
    /// `None`: off.
    pub listen: Option<SocketAddr>,
    pub admin_lan: bool,
    /// Where the key comes from.
    pub key: ApiKey,
    /// Why the API does not listen though enabled (`KeyInvalid`).
    pub key_error: Option<String>,
    pub allow: Vec<(std::net::IpAddr, u8)>,
    /// "flags", "env", "settings" or "default".
    pub source: &'static str,
    /// `--api-listen` or `THRONE_API_LISTEN` named the address (`explicitListen`): a failed bind exits.
    pub explicit: bool,
}

/// The Throne API's key (`EffectiveConfig`'s key and key file).
pub enum ApiKey {
    /// `<config>/api.key`, created on the first start.
    DefaultFile,
    /// `--api-key-file` or `THRONE_API_KEY_FILE`, already read.
    File([u8; 32], PathBuf),
    /// The settings' `remote_api_key`, when they enable the API.
    Settings([u8; 32]),
}

/// `RemoteApi::ParseAllowList`: addresses or subnets split by commas or spaces; bare IPv4 needs all four parts.
pub(crate) fn parse_allow_list(text: &str) -> Vec<(std::net::IpAddr, u8)> {
    let mut allow = Vec::new();
    for entry in text
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|e| !e.is_empty())
    {
        let (host, bits) = entry
            .split_once('/')
            .map_or((entry, None), |(h, b)| (h, Some(b)));
        if !host.contains(':') && host.matches('.').count() != 3 {
            continue;
        }
        let Ok(ip) = host.parse::<std::net::IpAddr>() else {
            continue;
        };
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let bits = match bits {
            None => max,
            Some(b) => match b.parse::<u8>() {
                Ok(b) if b <= max => b,
                _ => continue,
            },
        };
        allow.push((ip, bits));
    }
    allow
}

/// The Throne API served from the window (`RemoteApi::Config` from the settings: `remote_api_*`).
pub struct GuiApi {
    router: Arc<Router>,
    server: tokio::task::JoinHandle<()>,
    shutdown_rx: watch::Receiver<bool>,
    server_stop: watch::Sender<bool>,
}

impl GuiApi {
    /// Starts it when `remote_api_enable` is on; `Err` explains why it could not.
    pub async fn start(
        engine: Engine,
        data_dir: PathBuf,
        assets_dir: PathBuf,
        last_target: crate::session::LastTarget,
    ) -> std::result::Result<Option<Self>, String> {
        let db_path = data_dir.join("throne.db");
        let (enabled, lan, admin_lan, port, key, allow) = {
            let db = throne_db::Database::open(&db_path).map_err(|e| e.to_string())?;
            let get = |k: &str| db.setting(k).ok().flatten().unwrap_or_default();
            (
                get("remote_api_enable") == "true",
                get("remote_api_lan") == "true",
                get("remote_api_admin_lan") == "true",
                get("remote_api_port")
                    .trim()
                    .parse::<u16>()
                    .ok()
                    .filter(|p| *p >= 1)
                    .unwrap_or(9095),
                get("remote_api_key"),
                get("remote_api_allow"),
            )
        };
        if !enabled {
            return Ok(None);
        }
        let Some(key) = throne_api::protocol::key_from_text(&key) else {
            return Err("The Throne API is on, but remote_api_key is missing or invalid; set a key in Integration Settings.".into());
        };
        let addr = if lan {
            SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port))
        } else {
            SocketAddr::from(([127, 0, 0, 1], port))
        };
        let (router, shutdown_rx) = new_router(
            engine,
            db_path,
            data_dir,
            assets_dir,
            Some(port),
            true,
            last_target,
            supervise::HostState::window(),
        );
        spawn_status_poll(router.clone());
        let config = ServerConfig {
            key,
            admin_lan,
            allow: parse_allow_list(&allow),
            log: Some(Arc::new(|l: &str| crate::logbuf::push(l))),
        };
        let (server_stop, server_stop_rx) = watch::channel(false);
        let server = spawn_server(router.clone(), addr, config, server_stop_rx)
            .await
            .map_err(|e| format!("[API] {e:#}"))?;
        Ok(Some(Self {
            router,
            server,
            shutdown_rx,
            server_stop,
        }))
    }

    /// `POST /v1/shutdown` or `/v1/restart` asked the program to exit: whether to restart.
    pub fn exit_requested(&self) -> Option<bool> {
        (*self.shutdown_rx.borrow()).then(|| {
            self.router
                .restart
                .load(std::sync::atomic::Ordering::SeqCst)
        })
    }

    /// Stops serving (settings changed, or the window exits).
    pub async fn stop(self) {
        let _ = self.router.shutdown.send(true);
        let _ = self.server_stop.send(true);
        let _ = self.server.await;
        throne_engine::killswitch::set_api_port(0);
    }
}

#[cfg(test)]
mod gui_api_tests {
    #[test]
    fn allow_list() {
        let a = super::parse_allow_list("192.168.1.0/24, 10.1.2.3 10 fd00::/8,bad");
        assert_eq!(
            a,
            vec![
                ("192.168.1.0".parse().unwrap(), 24),
                ("10.1.2.3".parse().unwrap(), 32),
                ("fd00::".parse().unwrap(), 8)
            ]
        );
    }
}
