//! The settings the Throne API reads and writes (`Engine::SettingsRegistry`,
//! `src/engine/services/SettingsRegistry.cpp`): API names over stored keys, each with 1.4.5's checks.

use serde_json::{Map, Value, json};
use throne_db::Database;
use throne_model::Settings;
use throne_model::validation::{cidr_ok, host_problem, is_ipv4, is_ipv6};

const MIN_AUTO_UPDATE: i64 = 30;
const MAX_AUTO_UPDATE: i64 = 525_600;

/// A refusal: status, code, message.
pub type Refusal = (u16, &'static str, String);

fn bad(message: String) -> Refusal {
    (400, "bad_request", message)
}

#[derive(Clone, Copy)]
enum Kind {
    Bool {
        inverted: bool,
    },
    Int {
        min: i64,
        max: i64,
    },
    Str(fn(&str) -> bool, &'static str),
    /// API minutes: 0 off, else 30..525600; stored negative when off.
    AutoUpdate {
        fallback: i64,
    },
    /// API 0 off; stored negative when off.
    PortOrOff,
}

struct Key {
    api: &'static str,
    db: &'static str,
    kind: Kind,
}

fn one_of(text: &str, allowed: &[&str]) -> bool {
    allowed.contains(&text)
}

fn log_level(t: &str) -> bool {
    one_of(
        t,
        &["trace", "debug", "info", "warn", "error", "fatal", "panic"],
    )
}

fn xray_log_level(t: &str) -> bool {
    one_of(t, &["debug", "info", "warning", "error", "none"])
}

fn ip(t: &str) -> bool {
    is_ipv4(t) || (is_ipv6(t) && !t.contains('%'))
}

fn http_url(t: &str) -> bool {
    let Some((scheme, rest)) = t.split_once("://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https")
        && !host.is_empty()
        && !t.chars().any(char::is_whitespace)
}

fn cidr_v4(t: &str) -> bool {
    cidr_ok(t) && t.split_once('/').is_some_and(|(a, _)| is_ipv4(a))
}

fn cidr_v6(t: &str) -> bool {
    cidr_ok(t) && t.split_once('/').is_some_and(|(a, _)| !is_ipv4(a))
}

fn host_or_empty(t: &str) -> bool {
    t.is_empty() || host_problem(t).is_none()
}

fn dns_list(t: &str) -> bool {
    let addresses = throne_config::split_dns_addresses(t);
    !addresses.is_empty()
        && addresses
            .iter()
            .all(|a| throne_config::parse_dns_address(a).is_ok())
}

fn duration_required(t: &str) -> bool {
    !t.is_empty() && throne_model::settings::is_valid_duration(t)
}

const DNS_RULE: &str = "must be one or more comma-separated DNS addresses, each local, dhcp://auto, dhcp://<interface>, udp|tcp|tls|quic://host[:port], https|h3://host[:port][/path] or host[:port]; several are queried together and the first answer wins";

fn keys() -> Vec<Key> {
    use Kind::*;
    let k = |api, db, kind| Key { api, db, kind };
    let mut list = vec![
        k(
            "remember_enable",
            "remember_enable",
            Bool { inverted: false },
        ),
        k(
            "log_level",
            "log_level",
            Str(
                log_level,
                "must be one of: trace, debug, info, warn, error, fatal, panic",
            ),
        ),
        k(
            "xray_log_level",
            "xray_log_level",
            Str(
                xray_log_level,
                "must be one of: debug, info, warning, error, none",
            ),
        ),
        k(
            "inbound_enabled",
            "disable_mixed_inbound",
            Bool { inverted: true },
        ),
        k(
            "inbound_address",
            "inbound_address",
            Str(
                ip,
                "must be an IPv4 or IPv6 address, such as 127.0.0.1 or ::",
            ),
        ),
        k(
            "inbound_port",
            "inbound_socks_port",
            Int { min: 1, max: 65535 },
        ),
        k(
            "test_url",
            "test_url",
            Str(http_url, "must be an http:// or https:// URL with a host"),
        ),
        k(
            "test_concurrency",
            "test_concurrent",
            Int { min: 0, max: 499 },
        ),
        k(
            "test_timeout_ms",
            "url_test_timeout_ms",
            Int { min: 0, max: 60000 },
        ),
        k(
            "sub_auto_update",
            "sub_auto_update",
            AutoUpdate { fallback: 30 },
        ),
        k(
            "sub_respect_server_interval",
            "sub_respect_server_interval",
            Bool { inverted: false },
        ),
        k(
            "route_auto_update",
            "route_auto_update",
            AutoUpdate { fallback: 1440 },
        ),
        k("kill_switch", "kill_switch", Bool { inverted: false }),
        k(
            "tun_strict_route",
            "vpn_strict_route",
            Bool { inverted: false },
        ),
    ];
    if cfg!(target_os = "linux") {
        list.push(k(
            "tun_auto_redirect",
            "vpn_auto_redirect",
            Bool { inverted: false },
        ));
    }
    list.extend([
        k(
            "tun_mtu",
            "vpn_mtu",
            Int {
                min: 1000,
                max: 10000,
            },
        ),
        k("tun_ipv6", "vpn_ipv6", Bool { inverted: false }),
        k(
            "tun_ipv4_cidr",
            "vpn_tun_ipv4_cidr",
            Str(
                cidr_v4,
                "must be an IPv4 address with a prefix length, such as 172.19.0.1/24",
            ),
        ),
        k(
            "tun_ipv6_cidr",
            "vpn_tun_ipv6_cidr",
            Str(
                cidr_v6,
                "must be an IPv6 address with a prefix length, such as fdfe:dcba:9876::1/96",
            ),
        ),
        k(
            "dns_in_port",
            "core_dns_in_port",
            Int { min: 1, max: 65535 },
        ),
        k("dns_in_lan", "core_dns_in_lan", Bool { inverted: false }),
        k("clash_api_port", "core_box_clash_api", PortOrOff),
        k(
            "clash_listen_addr",
            "core_box_clash_listen_addr",
            Str(
                host_or_empty,
                "must be empty (127.0.0.1) or a host name or IP address, without a scheme, port or spaces",
            ),
        ),
        k("singbox_api_port", "core_box_api_port", PortOrOff),
        k("remote_dns", "remote_dns", Str(dns_list, DNS_RULE)),
        k("direct_dns", "direct_dns", Str(dns_list, DNS_RULE)),
        k("ntp_enabled", "enable_ntp", Bool { inverted: false }),
        k(
            "ntp_server",
            "ntp_server_address",
            Str(
                host_or_empty,
                "must be empty or a host name or IP address, without a scheme, port or spaces",
            ),
        ),
        k(
            "ntp_interval",
            "ntp_interval",
            Str(
                duration_required,
                "must be a duration such as 30m or 1h (units ns, us, ms, s, m, h, d)",
            ),
        ),
    ]);
    list
}

/// The stored values, by database key, as 1.4.5 holds them.
struct Stored {
    rows: std::collections::HashMap<String, String>,
    settings: Settings,
}

impl Stored {
    fn load(db: &Database) -> Self {
        Self {
            rows: db.setting_rows().unwrap_or_default(),
            settings: crate::assemble::settings(db),
        }
    }

    fn raw_bool(&self, key: &str, default: bool) -> bool {
        self.rows
            .get(key)
            .map_or(default, |v| v == "true" || v == "1")
    }

    fn raw_int(&self, key: &str, default: i64) -> i64 {
        self.rows
            .get(key)
            .map_or(default, |v| v.trim().parse::<i32>().map_or(0, i64::from))
    }

    fn bool(&self, db: &str) -> bool {
        let s = &self.settings;
        match db {
            "remember_enable" => self.raw_bool(db, false),
            "disable_mixed_inbound" => s.disable_mixed_inbound,
            "sub_respect_server_interval" => s.sub_respect_server_interval,
            "kill_switch" => s.kill_switch,
            "vpn_strict_route" => s.vpn_strict_route,
            "vpn_auto_redirect" => s.vpn_auto_redirect,
            "vpn_ipv6" => s.vpn_ipv6,
            "core_dns_in_lan" => s.core_dns_in_lan,
            "enable_ntp" => s.enable_ntp,
            "random_inbound_port" => s.random_inbound_port,
            other => self.raw_bool(other, false),
        }
    }

    fn int(&self, db: &str) -> i64 {
        let s = &self.settings;
        match db {
            "inbound_socks_port" => s.inbound_socks_port,
            "test_concurrent" => s.test_concurrent,
            "url_test_timeout_ms" => s.url_test_timeout_ms,
            "sub_auto_update" => s.sub_auto_update,
            "route_auto_update" => self.raw_int(db, -1440),
            "vpn_mtu" => s.vpn_mtu,
            "core_dns_in_port" => s.core_dns_in_port,
            "core_box_clash_api" => s.core_box_clash_api,
            "core_box_api_port" => s.core_box_api_port,
            other => self.raw_int(other, 0),
        }
    }

    fn string(&self, db: &str) -> String {
        let s = &self.settings;
        match db {
            "log_level" => s.log_level.clone(),
            "xray_log_level" => s.xray_log_level.clone(),
            "inbound_address" => s.inbound_address.clone(),
            "test_url" => s.test_latency_url.clone(),
            "vpn_tun_ipv4_cidr" => s.vpn_tun_ipv4_cidr.clone(),
            "vpn_tun_ipv6_cidr" => s.vpn_tun_ipv6_cidr.clone(),
            "core_box_clash_listen_addr" => s.core_box_clash_listen_addr.clone(),
            "remote_dns" => s.remote_dns.clone(),
            "direct_dns" => s.direct_dns.clone(),
            "ntp_server_address" => s.ntp_server_address.clone(),
            "ntp_interval" => s.ntp_interval.clone(),
            other => self.rows.get(other).cloned().unwrap_or_default(),
        }
    }

    fn get(&self, key: &Key) -> Value {
        match key.kind {
            Kind::Bool { inverted } => Value::Bool(self.bool(key.db) != inverted),
            Kind::Int { .. } => json!(self.int(key.db)),
            Kind::Str(..) => Value::String(self.string(key.db)),
            Kind::AutoUpdate { .. } => {
                let v = self.int(key.db);
                json!(if v >= MIN_AUTO_UPDATE { v } else { 0 })
            }
            Kind::PortOrOff => {
                let v = self.int(key.db);
                json!(if v > 0 { v } else { 0 })
            }
        }
    }
}

/// `SettingsRegistry::Values`.
pub fn values(db: &Database) -> Value {
    let stored = Stored::load(db);
    let mut out = Map::new();
    for key in keys() {
        out.insert(key.api.into(), stored.get(&key));
    }
    Value::Object(out)
}

/// A JSON number without a fraction that a double holds exactly.
fn whole_number(v: &Value) -> Option<i64> {
    let n = v.as_f64()?;
    (n.trunc() == n && n.abs() <= 9_007_199_254_740_992.0).then_some(n as i64)
}

/// The pending writes of one PUT: database key → stored text, with the API key that made each.
#[derive(Default)]
struct Patch {
    writes: Vec<(&'static str, &'static str, String)>,
}

impl Patch {
    fn set(&mut self, api: &'static str, db: &'static str, value: String) {
        self.writes.retain(|(_, d, _)| *d != db);
        self.writes.push((api, db, value));
    }

    fn get(&self, db: &str) -> Option<&str> {
        self.writes
            .iter()
            .find(|(_, d, _)| *d == db)
            .map(|(_, _, v)| v.as_str())
    }

    fn touches(&self, api: &str) -> bool {
        self.writes.iter().any(|(a, _, _)| *a == api)
    }
}

fn check(key: &Key, value: &Value) -> Option<String> {
    let name = key.api;
    match key.kind {
        Kind::Bool { .. } => {
            (!value.is_boolean()).then(|| format!("\"{name}\" must be true or false"))
        }
        Kind::Int { min, max } => match whole_number(value) {
            None => Some(format!("\"{name}\" must be an integer")),
            Some(n) if n < min || n > max => {
                Some(format!("\"{name}\" must be from {min} to {max}"))
            }
            Some(_) => None,
        },
        Kind::Str(valid, rule) => match value.as_str() {
            None => Some(format!("\"{name}\" must be a string")),
            Some(t) if !valid(t.trim()) => Some(format!("\"{name}\" {rule}")),
            Some(_) => None,
        },
        Kind::AutoUpdate { .. } => match whole_number(value) {
            None => Some(format!("\"{name}\" must be an integer")),
            Some(m) if m != 0 && !(MIN_AUTO_UPDATE..=MAX_AUTO_UPDATE).contains(&m) => {
                Some(format!(
                    "\"{name}\" must be 0 (off) or from {MIN_AUTO_UPDATE} to {MAX_AUTO_UPDATE} minutes"
                ))
            }
            Some(_) => None,
        },
        Kind::PortOrOff => match whole_number(value) {
            None => Some(format!("\"{name}\" must be an integer")),
            Some(p) if !(0..=65535).contains(&p) => {
                Some(format!("\"{name}\" must be 0 (off) or from 1 to 65535"))
            }
            Some(_) => None,
        },
    }
}

fn set(key: &Key, value: &Value, stored: &Stored, patch: &mut Patch) {
    let current_int = |db: &str| {
        patch
            .get(db)
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or_else(|| stored.int(db))
    };
    match key.kind {
        Kind::Bool { inverted } => {
            let v = value.as_bool().unwrap_or(false) != inverted;
            patch.set(key.api, key.db, v.to_string());
        }
        Kind::Int { .. } => {
            patch.set(
                key.api,
                key.db,
                whole_number(value).unwrap_or(0).to_string(),
            );
            // A random port is re-picked at every launch, which would discard the one set here.
            if key.db == "inbound_socks_port" {
                patch.set(key.api, "random_inbound_port", "false".into());
            }
        }
        Kind::Str(..) => patch.set(
            key.api,
            key.db,
            value.as_str().unwrap_or_default().trim().to_owned(),
        ),
        Kind::AutoUpdate { fallback } => {
            let minutes = whole_number(value).unwrap_or(0);
            let v = if minutes != 0 {
                minutes
            } else {
                // Off keeps the minutes, negated, for when it is turned back on.
                let stored_v = current_int(key.db);
                if stored_v >= MIN_AUTO_UPDATE {
                    -stored_v
                } else if stored_v <= -MIN_AUTO_UPDATE {
                    stored_v
                } else {
                    -fallback
                }
            };
            patch.set(key.api, key.db, v.to_string());
        }
        Kind::PortOrOff => {
            let port = whole_number(value).unwrap_or(0);
            let stored_v = current_int(key.db);
            let v = if port != 0 {
                port
            } else if stored_v > 0 {
                -stored_v
            } else {
                stored_v
            };
            patch.set(key.api, key.db, v.to_string());
        }
    }
}

/// API key (empty for the Throne API), name, port before, port after, port kept while off.
type PortUser = (&'static str, &'static str, Option<i64>, Option<i64>, bool);

/// The listeners that take a port, before and after the patch (`portConflict`).
fn port_conflict(stored: &Stored, patch: &Patch, api_port: Option<u16>) -> Option<Refusal> {
    let bool_after = |db: &str| {
        patch
            .get(db)
            .map_or_else(|| stored.bool(db), |v| v == "true")
    };
    let int_after = |db: &str| {
        patch
            .get(db)
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or_else(|| stored.int(db))
    };
    let listener = |p: i64| (p > 0).then_some(p);
    let mixed = |disabled: bool, random: bool, port: i64| {
        (!disabled && !random && port > 0).then_some(port)
    };
    let users: [PortUser; 5] = [
        (
            "inbound_port",
            "the mixed inbound",
            mixed(
                stored.bool("disable_mixed_inbound"),
                stored.bool("random_inbound_port"),
                stored.int("inbound_socks_port"),
            ),
            mixed(
                bool_after("disable_mixed_inbound"),
                bool_after("random_inbound_port"),
                int_after("inbound_socks_port"),
            ),
            stored.int("inbound_socks_port") == int_after("inbound_socks_port"),
        ),
        (
            "dns_in_port",
            "the core's DNS server",
            listener(stored.int("core_dns_in_port")),
            listener(int_after("core_dns_in_port")),
            true,
        ),
        (
            "clash_api_port",
            "the Clash API",
            listener(stored.int("core_box_clash_api")),
            listener(int_after("core_box_clash_api")),
            true,
        ),
        (
            "singbox_api_port",
            "the sing-box API",
            listener(stored.int("core_box_api_port")),
            listener(int_after("core_box_api_port")),
            true,
        ),
        (
            "",
            "the Throne API",
            api_port.map(i64::from),
            api_port.map(i64::from),
            true,
        ),
    ];
    for (i, (key, _, before, after, kept)) in users.iter().enumerate() {
        let Some(port) = after.filter(|a| Some(*a) != *before) else {
            continue;
        };
        let Some((hkey, hname, ..)) = users
            .iter()
            .enumerate()
            .find(|(j, u)| *j != i && u.3 == Some(port))
            .map(|(_, u)| *u)
        else {
            continue;
        };
        let holder = if hkey.is_empty() {
            hname.to_owned()
        } else {
            format!("{hname} ({hkey})")
        };
        let reenabled = before.is_none() && *kept;
        let message = if reenabled && *key == "inbound_port" {
            format!(
                "\"inbound_enabled\" would turn the mixed inbound on at port {port}, which {holder} already uses; choose a different inbound_port"
            )
        } else {
            format!("\"{key}\" {port} is already used by {holder}; choose a different port")
        };
        return Some(bad(message));
    }
    None
}

/// `clashExposure`: the API never opens the Clash API to other hosts without a secret.
fn clash_exposure(stored: &Stored, patch: &Patch) -> Option<Refusal> {
    if !patch.touches("clash_api_port") && !patch.touches("clash_listen_addr") {
        return None;
    }
    let port = patch
        .get("core_box_clash_api")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or_else(|| stored.int("core_box_clash_api"));
    if port <= 0 || !stored.settings.core_box_clash_api_secret.is_empty() {
        return None;
    }
    let host_after = patch.get("core_box_clash_listen_addr").map_or_else(
        || stored.string("core_box_clash_listen_addr"),
        str::to_owned,
    );
    if stored.int("core_box_clash_api") > 0
        && host_after == stored.string("core_box_clash_listen_addr")
    {
        return None;
    }
    let host = host_after
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(&host_after);
    let loopback = host
        .parse::<std::net::IpAddr>()
        .is_ok_and(|a| a.is_loopback());
    if host.is_empty() || host.eq_ignore_ascii_case("localhost") || loopback {
        return None;
    }
    Some(bad(format!(
        "\"clash_listen_addr\" {host_after} would open the Clash API to other hosts without a secret; keep it on 127.0.0.1, or set the Clash API secret in Throne's settings first"
    )))
}

/// `SettingsRegistry::Put`: the API keys that changed, sorted.
/// `SettingsSchema::KillSwitch`: changing this API setting re-applies the kill switch.
pub fn kill_switch_effect(api: &str) -> bool {
    keys()
        .iter()
        .any(|k| k.api == api && throne_engine::killswitch::SETTING_KEYS.contains(&k.db))
}

pub fn put(
    db: &Database,
    patch_json: &Map<String, Value>,
    api_port: Option<u16>,
) -> Result<Vec<String>, Refusal> {
    let stored = Stored::load(db);
    let keys = keys();
    let mut patch = Patch::default();
    for (name, value) in patch_json {
        let Some(key) = keys.iter().find(|k| k.api == name) else {
            return Err(bad(format!("Unknown setting \"{name}\"")));
        };
        // GET returns stored values even when they are invalid, so one sent back unchanged writes nothing.
        if value.is_null() || *value == stored.get(key) {
            continue;
        }
        if let Some(problem) = check(key, value) {
            return Err(bad(problem));
        }
        set(key, value, &stored, &mut patch);
    }
    if let Some(conflict) = port_conflict(&stored, &patch, api_port) {
        return Err(conflict);
    }
    if let Some(problem) = clash_exposure(&stored, &patch) {
        return Err(problem);
    }
    // The core refuses an empty NTP interval, which would fail every start.
    let ntp_on = patch
        .get("enable_ntp")
        .map_or(stored.settings.enable_ntp, |v| v == "true");
    let interval_empty = patch
        .get("ntp_interval")
        .map_or(stored.settings.ntp_interval.is_empty(), str::is_empty);
    if (patch.touches("ntp_enabled") || patch.touches("ntp_interval")) && ntp_on && interval_empty {
        patch.set("ntp_interval", "ntp_interval", "30m".into());
    }
    let mut changed = Vec::new();
    for (api, db_key, value) in &patch.writes {
        let before = stored.rows.get(*db_key);
        if before.map(String::as_str) == Some(value.as_str()) {
            continue;
        }
        db.set_setting(db_key, value)
            .map_err(|e| (500, "internal", e.to_string()))?;
        if !changed.contains(&(*api).to_owned()) {
            changed.push((*api).to_owned());
        }
    }
    changed.sort();
    Ok(changed)
}
