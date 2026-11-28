//! Subscription groups, the parts that need no network or database: the metadata a server sends
//! (`Group.cpp` `SubUserInfo`, `GroupUpdater.cpp` `fetch`), the group's subscription options and filters
//! (`SubscriptionOptions`, `SubscriptionFilter.cpp`) and the refresh diff (`SubscriptionReconcile.cpp`).

use std::collections::{HashMap, HashSet};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{Outbound, Profile, to_ace_host};

// ---- Subscription metadata ----------------------------------------------------------------------------

/// `Configs::SubUserInfo`: traffic quota, expiry and the panel's profile metadata.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SubUserInfo {
    pub valid: bool,
    pub has_quota: bool,
    pub upload: i64,
    pub download: i64,
    pub total: i64,
    pub expire: i64,
    pub title: String,
    pub web_url: String,
    pub support_url: String,
    pub announce: String,
    /// Hours; 0 = none sent.
    pub server_interval: i64,
}

impl SubUserInfo {
    /// `SubUserInfo::toJson`, stored in `groups.sub_metadata_json`.
    pub fn to_json(&self) -> Value {
        let mut o = Map::new();
        if !self.valid {
            return Value::Object(o);
        }
        o.insert("valid".into(), true.into());
        o.insert("has_quota".into(), self.has_quota.into());
        for (k, v) in [
            ("upload", self.upload),
            ("download", self.download),
            ("total", self.total),
            ("expire", self.expire),
        ] {
            if v > 0 {
                o.insert(k.into(), v.into());
            }
        }
        for (k, v) in [
            ("title", &self.title),
            ("web_url", &self.web_url),
            ("support_url", &self.support_url),
            ("announce", &self.announce),
        ] {
            if !v.is_empty() {
                o.insert(k.into(), v.clone().into());
            }
        }
        if self.server_interval > 0 {
            o.insert("server_interval".into(), self.server_interval.into());
        }
        Value::Object(o)
    }

    /// `SubUserInfo::fromJson`.
    pub fn from_json(v: &Value) -> Self {
        let Some(o) = v.as_object().filter(|o| !o.is_empty()) else {
            return Self::default();
        };
        let int = |k: &str| match o.get(k) {
            Some(Value::Number(n)) => n
                .as_i64()
                .or_else(|| n.as_f64().map(|f| f as i64))
                .unwrap_or(0),
            Some(Value::String(s)) => s.trim().parse().unwrap_or(0),
            _ => 0,
        };
        let text = |k: &str| {
            o.get(k)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        Self {
            valid: o.get("valid").and_then(Value::as_bool).unwrap_or(false),
            has_quota: o.get("has_quota").and_then(Value::as_bool).unwrap_or(false),
            upload: int("upload"),
            download: int("download"),
            total: int("total"),
            expire: int("expire"),
            title: text("title"),
            web_url: text("web_url"),
            support_url: text("support_url"),
            announce: text("announce"),
            server_interval: o
                .get("server_interval")
                .and_then(Value::as_i64)
                .filter(|v| i32::try_from(*v).is_ok())
                .unwrap_or(0),
        }
    }
}

/// `ParseSubUserInfo`: `upload=…; download=…; total=…; expire=…`, any order, case-insensitive.
pub fn parse_sub_user_info(info: &str) -> SubUserInfo {
    let mut out = SubUserInfo::default();
    let lower = info.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    // \b(upload|download|total|expire)\s*=\s*(\d+), scanned left to right.
    let mut i = 0;
    while i < bytes.len() {
        let boundary = i == 0 || !is_word(bytes[i - 1]);
        let key = ["upload", "download", "total", "expire"]
            .into_iter()
            .find(|k| boundary && lower[i..].starts_with(k));
        let Some(key) = key else {
            i += 1;
            continue;
        };
        let mut j = i + key.len();
        while j < bytes.len() && (bytes[j] as char).is_whitespace() {
            j += 1;
        }
        if j >= bytes.len() || bytes[j] != b'=' {
            i += 1;
            continue;
        }
        j += 1;
        while j < bytes.len() && (bytes[j] as char).is_whitespace() {
            j += 1;
        }
        let start = j;
        while j < bytes.len() && bytes[j].is_ascii_digit() {
            j += 1;
        }
        if j == start {
            i += 1;
            continue;
        }
        let value = lower[start..j].parse::<i64>().unwrap_or(0);
        match key {
            "upload" => {
                out.upload = value;
                out.has_quota = true;
            }
            "download" => {
                out.download = value;
                out.has_quota = true;
            }
            "total" => {
                out.total = value;
                out.has_quota = true;
            }
            _ => {
                out.expire = if value > 1_000_000_000_000 {
                    value / 1000
                } else {
                    value
                }
            }
        }
        out.valid = true;
        i = j;
    }
    out
}

fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// `decodeHeaderValue`: `base64:…` (URL-safe, then lenient standard) or the trimmed text.
pub fn decode_header_value(raw: &str) -> String {
    let s = raw.trim();
    if !s
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("base64:"))
    {
        return s.to_owned();
    }
    let payload = s[7..].trim();
    if payload.is_empty() {
        return String::new();
    }
    let decoded = URL_SAFE
        .decode(pad(payload))
        .ok()
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| lenient_base64(payload));
    if decoded.is_empty() {
        String::new()
    } else {
        String::from_utf8_lossy(&decoded).trim().to_owned()
    }
}

fn pad(s: &str) -> String {
    match s.len() % 4 {
        2 => format!("{s}=="),
        3 => format!("{s}="),
        _ => s.to_owned(),
    }
}

/// `QByteArray::fromBase64` without options: skips foreign characters, stops at `=`.
fn lenient_base64(s: &str) -> Vec<u8> {
    let cleaned: String = s
        .chars()
        .take_while(|&c| c != '=')
        .filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '/')
        .collect();
    let usable = cleaned.len() - cleaned.len() % 4;
    let mut out = STANDARD.decode(&cleaned[..usable]).unwrap_or_default();
    let rest = &cleaned[usable..];
    if rest.len() >= 2
        && let Ok(tail) = STANDARD.decode(pad(rest))
    {
        out.extend(tail);
    }
    out
}

/// `parseUpdateInterval`: hours, with `h`/`d`/`s` suffixes tolerated; 0 when not usable.
pub fn parse_update_interval(raw: &str) -> i64 {
    let mut s: String = raw
        .trim()
        .chars()
        .filter(|&c| c != '"' && c != '\'')
        .collect::<String>()
        .to_lowercase();
    let mut unit: i64 = 3600;
    if s.ends_with('h') {
        s.pop();
    } else if s.ends_with('d') {
        s.pop();
        unit = 86400;
    } else if s.ends_with('s') {
        s.pop();
        unit = 1;
    }
    let Ok(value) = s.trim().parse::<i64>() else {
        return 0;
    };
    if value <= 0 {
        return 0;
    }
    const MAX_HOURS: i64 = 24 * 366;
    (value.min(MAX_HOURS * 3600) * unit / 3600).clamp(1, MAX_HOURS)
}

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C)
}

/// `metadataHead`: the body's first 16 KiB for the `#key: value` scan, decoded when it is one base64 blob.
fn metadata_head(body: &[u8]) -> Vec<u8> {
    let start = body
        .iter()
        .position(|&c| !is_space(c))
        .unwrap_or(body.len());
    let end = body
        .iter()
        .rposition(|&c| !is_space(c))
        .map_or(start, |e| e + 1);
    let head = &body[start..end.max(start)];
    let head = &head[..head.len().min(16384)];
    let compact: Vec<u8> = head.iter().copied().filter(|&c| !is_space(c)).collect();
    let b64 = !compact.is_empty()
        && compact
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/' || c == b'=');
    if !b64 {
        return head.to_vec();
    }
    let usable = compact.len() & !3;
    lenient_base64(std::str::from_utf8(&compact[..usable]).unwrap_or_default())
}

/// What a fetch learned about the subscription: headers first, then `#key: value` lines heading the body.
pub fn sub_info_from_response(headers: &[(String, String)], body: &[u8]) -> SubUserInfo {
    let header = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let mut info = SubUserInfo::default();
    let user_info = header("Subscription-UserInfo");
    if !user_info.is_empty() {
        info = parse_sub_user_info(&user_info);
    }
    let mut user_info_seen = info.valid;
    let mut interval = header("profile-update-interval");
    if interval.is_empty() {
        interval = header("x-profile-update-interval");
    }
    let hours = parse_update_interval(&interval);
    if hours > 0 {
        info.server_interval = hours;
        info.valid = true;
    }
    let title = decode_header_value(&header("Profile-Title"));
    if !title.is_empty() {
        info.title = title;
        info.valid = true;
    }
    for (name, field) in [
        ("Profile-Web-Page-Url", &mut info.web_url),
        ("Support-Url", &mut info.support_url),
    ] {
        let v = header(name);
        if !v.is_empty() {
            *field = v;
            info.valid = true;
        }
    }
    let announce = decode_header_value(&header("Announce"));
    if !announce.is_empty() {
        info.announce = announce;
        info.valid = true;
    }

    let head = metadata_head(body);
    for raw in head.split(|&c| c == b'\n') {
        let line = String::from_utf8_lossy(raw);
        let line = line
            .trim_matches(|c: char| c.is_ascii_whitespace() || c == '\u{A0}' || c == '\u{FEFF}');
        if line.is_empty() {
            continue;
        }
        let comment = if let Some(c) = line.strip_prefix("//") {
            c
        } else if let Some(c) = line.strip_prefix('#') {
            c
        } else {
            break;
        };
        let comment = comment.trim();
        let Some((key, val)) = comment.split_once(':') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let val = val.trim();
        if !user_info_seen && key.starts_with("subscription-userinfo") {
            let parsed = parse_sub_user_info(val);
            if parsed.valid {
                info.upload = parsed.upload;
                info.download = parsed.download;
                info.total = parsed.total;
                info.expire = parsed.expire;
                info.has_quota = parsed.has_quota;
                info.valid = true;
                user_info_seen = true;
            }
        } else if info.server_interval == 0 && key.starts_with("profile-update-interval") {
            let hours = parse_update_interval(val);
            if hours > 0 {
                info.server_interval = hours;
                info.valid = true;
            }
        } else if info.title.is_empty() && key.starts_with("profile-title") {
            info.title = decode_header_value(val);
            info.valid |= !info.title.is_empty();
        } else if info.web_url.is_empty() && key.starts_with("profile-web-page-url") {
            info.web_url = val.to_owned();
            info.valid |= !info.web_url.is_empty();
        } else if info.support_url.is_empty() && key.starts_with("support-url") {
            info.support_url = val.to_owned();
            info.valid |= !info.support_url.is_empty();
        } else if info.announce.is_empty()
            && (key.starts_with("announce") || key.starts_with("notice"))
        {
            info.announce = decode_header_value(val);
            info.valid |= !info.announce.is_empty();
        }
    }
    info
}

// ---- Request identity ----------------------------------------------------------------------------------

/// `DeviceDetails`: what the HWID headers describe.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DeviceDetails {
    pub hwid: String,
    pub os: String,
    pub os_version: String,
    pub model: String,
}

/// `usableHeaderValue`.
pub fn usable_header_value(v: &str) -> bool {
    !v.is_empty() && v.chars().count() < 1000 && !v.contains('\n') && !v.contains('\r')
}

/// `applyCustomHwidParams`: `hwid=…,os=…,osversion=…,model=…` overrides.
pub fn apply_custom_hwid_params(device: &mut DeviceDetails, params: &str) {
    for pair in params.split(',') {
        let trimmed = pair.trim();
        let Some(eq) = trimmed.find('=').filter(|&e| e > 0) else {
            continue;
        };
        let key = trimmed[..eq].trim().to_lowercase();
        let value = trimmed[eq + 1..].trim();
        if !usable_header_value(value) {
            continue;
        }
        match key.as_str() {
            "hwid" => device.hwid = value.into(),
            "os" => device.os = value.into(),
            "osversion" => device.os_version = value.into(),
            "model" => device.model = value.into(),
            _ => {}
        }
    }
}

/// `RequestIdentity`: what a subscription download sends.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RequestIdentity {
    pub user_agent: String,
    pub send_hwid: bool,
    pub device: DeviceDetails,
    /// 0 automatic, 1 TLS 1.2, 2 TLS 1.3.
    pub tls_version: i64,
    /// 0 automatic, 1 HTTP/1.1 only.
    pub http_version: i64,
}

impl RequestIdentity {
    /// `identityHeaders`.
    pub fn headers(&self) -> Vec<(&'static str, String)> {
        if !self.send_hwid {
            return Vec::new();
        }
        [
            ("x-hwid", &self.device.hwid),
            ("x-device-os", &self.device.os),
            ("x-ver-os", &self.device.os_version),
            ("x-device-model", &self.device.model),
        ]
        .into_iter()
        .filter(|(_, v)| usable_header_value(v))
        .map(|(k, v)| (k, v.clone()))
        .collect()
    }
}

/// `ResolveIdentity`: the global subscription settings under the group's overrides.
pub fn resolve_identity(
    settings: &crate::Settings,
    default_user_agent: &str,
    device: DeviceDetails,
    options: Option<&SubscriptionOptions>,
) -> RequestIdentity {
    let mut id = RequestIdentity {
        user_agent: if settings.user_agent.is_empty() {
            default_user_agent.to_owned()
        } else {
            settings.user_agent.clone()
        },
        send_hwid: settings.sub_send_hwid,
        device,
        tls_version: settings.sub_tls_version.clamp(0, 2),
        http_version: settings.sub_http_version.clamp(0, 1),
    };
    apply_custom_hwid_params(&mut id.device, &settings.sub_custom_hwid_params);
    let Some(o) = options else {
        return id;
    };
    if usable_header_value(&o.user_agent) {
        id.user_agent = o.user_agent.clone();
    }
    if let Some(v) = o.tls_version {
        id.tls_version = v;
    }
    if let Some(v) = o.http_version {
        id.http_version = v;
    }
    match o.send_hwid {
        SEND_HWID_ON => id.send_hwid = true,
        SEND_HWID_OFF => id.send_hwid = false,
        _ => {}
    }
    for (field, value) in [
        (&mut id.device.hwid, &o.hwid),
        (&mut id.device.os, &o.hwid_os),
        (&mut id.device.os_version, &o.hwid_os_version),
        (&mut id.device.model, &o.hwid_model),
    ] {
        if usable_header_value(value) {
            *field = value.clone();
        }
    }
    id
}

// ---- Options -------------------------------------------------------------------------------------------

/// `sendHwid` values.
pub const SEND_HWID_ON: i64 = 1;
pub const SEND_HWID_OFF: i64 = 2;

/// `Configs::SubscriptionOptions`, stored in `groups.sub_options_json`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SubscriptionOptions {
    pub user_agent: String,
    pub tls_version: Option<i64>,
    pub http_version: Option<i64>,
    /// 0 keep default, 1 on, 2 off.
    pub send_hwid: i64,
    pub hwid: String,
    pub hwid_os: String,
    pub hwid_os_version: String,
    pub hwid_model: String,
    /// Minutes.
    pub update_interval: i64,
    pub respect_server_interval: Option<bool>,
    pub keep_working: bool,
    pub remove_duplicates: bool,
    pub remove_insecure: bool,
    pub remove_invalid: bool,
    pub url_test: bool,
    pub remove_unavailable: bool,
    pub sort_by_latency: bool,
    pub name_filter: String,
    pub name_exclude: String,
    pub type_exclude: Vec<String>,
    pub country_filter: String,
}

impl SubscriptionOptions {
    /// `SubscriptionOptions::FromJson`.
    pub fn from_json(v: &Value) -> Self {
        let empty = Map::new();
        let o = v.as_object().unwrap_or(&empty);
        let text = |k: &str| {
            o.get(k)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        let int = |k: &str, d: i64| {
            o.get(k)
                .and_then(Value::as_f64)
                .filter(|f| f.fract() == 0.0)
                .map_or(d, |f| f as i64)
        };
        let flag = |k: &str| o.get(k).and_then(Value::as_bool).unwrap_or(false);
        let mut out = Self {
            user_agent: text("user_agent"),
            tls_version: Some(int("tls_version", -1)).filter(|v| (0..=2).contains(v)),
            http_version: Some(int("http_version", -1)).filter(|v| (0..=1).contains(v)),
            send_hwid: match int("send_hwid", 0) {
                v @ (SEND_HWID_ON | SEND_HWID_OFF) => v,
                _ => 0,
            },
            hwid: text("hwid"),
            hwid_os: text("hwid_os"),
            hwid_os_version: text("hwid_os_version"),
            hwid_model: text("hwid_model"),
            update_interval: int("update_interval", 0).max(0),
            respect_server_interval: o.get("respect_server_interval").and_then(Value::as_bool),
            keep_working: flag("keep_working"),
            remove_duplicates: flag("remove_duplicates"),
            remove_insecure: flag("remove_insecure"),
            remove_invalid: flag("remove_invalid"),
            url_test: flag("url_test"),
            remove_unavailable: flag("remove_unavailable"),
            sort_by_latency: flag("sort_by_latency"),
            name_filter: text("name_filter"),
            name_exclude: text("name_exclude"),
            type_exclude: Vec::new(),
            country_filter: text("country_filter"),
        };
        for t in o
            .get("type_exclude")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let id = t.as_str().unwrap_or_default().trim().to_owned();
            // A retired protocol: excluding it means nothing.
            if id.is_empty() || id == "juicity" || out.type_exclude.contains(&id) {
                continue;
            }
            out.type_exclude.push(id);
        }
        out
    }

    /// `SubscriptionOptions::ToJson`.
    pub fn to_json(&self) -> Value {
        let mut o = Map::new();
        let mut text = |k: &str, v: &str| {
            if !v.is_empty() {
                o.insert(k.into(), v.into());
            }
        };
        text("user_agent", &self.user_agent);
        text("hwid", &self.hwid);
        text("hwid_os", &self.hwid_os);
        text("hwid_os_version", &self.hwid_os_version);
        text("hwid_model", &self.hwid_model);
        text("name_filter", &self.name_filter);
        text("name_exclude", &self.name_exclude);
        text("country_filter", &self.country_filter);
        if let Some(v) = self.tls_version {
            o.insert("tls_version".into(), v.into());
        }
        if let Some(v) = self.http_version {
            o.insert("http_version".into(), v.into());
        }
        if self.send_hwid != 0 {
            o.insert("send_hwid".into(), self.send_hwid.into());
        }
        if self.update_interval > 0 {
            o.insert("update_interval".into(), self.update_interval.into());
        }
        if let Some(v) = self.respect_server_interval {
            o.insert("respect_server_interval".into(), v.into());
        }
        for (k, v) in [
            ("keep_working", self.keep_working),
            ("remove_duplicates", self.remove_duplicates),
            ("remove_insecure", self.remove_insecure),
            ("remove_invalid", self.remove_invalid),
            ("url_test", self.url_test),
            ("remove_unavailable", self.remove_unavailable),
            ("sort_by_latency", self.sort_by_latency),
        ] {
            if v {
                o.insert(k.into(), true.into());
            }
        }
        if !self.type_exclude.is_empty() {
            o.insert("type_exclude".into(), json!(self.type_exclude));
        }
        Value::Object(o)
    }
}

// ---- Filters -------------------------------------------------------------------------------------------

/// `FilterProtocols()`: the protocol ids a group may exclude, and the profile types each covers.
pub fn filter_protocol_types(id: &str) -> Option<Vec<&'static str>> {
    const IDS: &[&str] = &[
        "shadowsocks",
        "vmess",
        "vless",
        "trojan",
        "hysteria",
        "tuic",
        "anytls",
        "shadowtls",
        "wireguard",
        "socks",
        "http",
        "ssh",
        "snell",
        "mieru",
        "naive",
        "trusttunnel",
        "masque",
        "dnstt",
        "masterdns",
        "openvpn",
        "openconnect",
        "custom",
    ];
    let found = IDS.iter().copied().find(|&i| i == id)?;
    Some(if found == "vless" {
        vec!["vless", "xrayvless"]
    } else {
        vec![found]
    })
}

/// `CountryRules`.
#[derive(Debug, Clone, Default)]
pub struct CountryRules {
    pub keep: HashSet<String>,
    pub drop: HashSet<String>,
}

impl CountryRules {
    pub fn active(&self) -> bool {
        !self.keep.is_empty() || !self.drop.is_empty()
    }

    /// An empty country (never tested, or failed) is accepted.
    pub fn accepts(&self, country: &str) -> bool {
        if country.is_empty() {
            return true;
        }
        let code = country.trim().to_uppercase();
        !self.drop.contains(&code) && (self.keep.is_empty() || self.keep.contains(&code))
    }
}

/// `ParseCountryRules`: `HK,JP` keeps only those, `!RU` drops one, `UK` reads as GB.
pub fn parse_country_rules(text: &str, problems: &mut Vec<String>) -> CountryRules {
    let mut rules = CountryRules::default();
    for raw in text.split(',') {
        let item = raw.trim();
        if item.is_empty() {
            continue;
        }
        let (drop, code) = match item.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, item),
        };
        let code = code.trim().to_uppercase();
        if code.chars().count() != 2 || !code.chars().all(|c| c.is_ascii_uppercase()) {
            problems.push(item.to_owned());
            continue;
        }
        let code = if code == "UK" { "GB".to_owned() } else { code };
        if drop {
            rules.drop.insert(code);
        } else {
            rules.keep.insert(code);
        }
    }
    rules
}

/// Why `ImportFilter::judge` refused a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Keep,
    Name,
    Type,
    Country,
}

/// `ImportFilter`: name and type rules while a fetch is parsed, country rules by an earlier IP test.
pub struct ImportFilter {
    name_filter: Option<fancy_regex::Regex>,
    name_exclude: Option<fancy_regex::Regex>,
    excluded_types: HashSet<String>,
    rules: CountryRules,
    pub warnings: Vec<String>,
}

impl ImportFilter {
    pub fn new(options: &SubscriptionOptions) -> Self {
        let mut warnings = Vec::new();
        let mut compile = |pattern: &str, field: &str| {
            let trimmed = pattern.trim();
            if trimmed.is_empty() {
                return None;
            }
            match fancy_regex::RegexBuilder::new(trimmed)
                .case_insensitive(true)
                .build()
            {
                Ok(r) => Some(r),
                Err(e) => {
                    warnings.push(format!(
                        "{field} is not a valid regular expression, so it was ignored: {e}"
                    ));
                    None
                }
            }
        };
        let name_filter = compile(&options.name_filter, "Keep only matching");
        let name_exclude = compile(&options.name_exclude, "Remove matching");
        let mut excluded_types = HashSet::new();
        for id in &options.type_exclude {
            match filter_protocol_types(id) {
                Some(types) => excluded_types.extend(types.into_iter().map(str::to_owned)),
                None => warnings.push(format!("Unknown protocol in Remove types, ignored: {id}")),
            }
        }
        let mut bad = Vec::new();
        let rules = parse_country_rules(&options.country_filter, &mut bad);
        if !bad.is_empty() {
            warnings.push(format!(
                "Not a two-letter country code, ignored: {}",
                bad.join(", ")
            ));
        }
        Self {
            name_filter,
            name_exclude,
            excluded_types,
            rules,
            warnings,
        }
    }

    pub fn active(&self) -> bool {
        self.name_filter.is_some()
            || self.name_exclude.is_some()
            || !self.excluded_types.is_empty()
            || self.rules.active()
    }

    pub fn countries(&self) -> &CountryRules {
        &self.rules
    }

    /// `ImportFilter::judge`; `country` is the exit country from an earlier test, empty when unknown.
    pub fn judge(&self, profile_type: &str, outbound: &Outbound, country: &str) -> Verdict {
        if self.excluded_types.contains(profile_type) {
            return Verdict::Type;
        }
        if self.name_filter.is_some() || self.name_exclude.is_some() {
            let name = display_name(outbound);
            let hit = |r: &fancy_regex::Regex| r.is_match(&name).unwrap_or(false);
            if self.name_exclude.as_ref().is_some_and(hit) {
                return Verdict::Name;
            }
            if self.name_filter.as_ref().is_some_and(|r| !hit(r)) {
                return Verdict::Name;
            }
        }
        if !self.rules.accepts(country) {
            return Verdict::Country;
        }
        Verdict::Keep
    }
}

/// `outbound::DisplayName`: the name, else the address.
pub fn display_name(outbound: &Outbound) -> String {
    if !outbound.name().is_empty() {
        return outbound.name().to_owned();
    }
    let host = outbound.server();
    let port = outbound.server_port();
    if host.is_empty() {
        return String::new();
    }
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port > 0 {
        format!("{host}:{port}")
    } else {
        host
    }
}

// ---- Refresh diff ---------------------------------------------------------------------------------------

/// `contentKeyOf`: a digest of the stored bean.
pub fn content_key(outbound: &Outbound) -> Vec<u8> {
    Sha256::digest(
        serde_json::to_vec(&canonical(&Value::Object(outbound.json().clone()))).unwrap_or_default(),
    )
    .to_vec()
}

/// `identityKeyOf`: a digest of what makes the profile the same server (`ExportIdentity`).
pub fn identity_key(profile_type: &str, outbound: &Outbound) -> Vec<u8> {
    let mut data = format!("{profile_type}|").into_bytes();
    data.extend(serde_json::to_vec(&canonical(&export_identity(outbound))).unwrap_or_default());
    Sha256::digest(data).to_vec()
}

/// Keys sorted at every level, as `QJsonDocument` writes them.
fn canonical(v: &Value) -> Value {
    match v {
        Value::Object(o) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort();
            Value::Object(
                keys.into_iter()
                    .map(|k| (k.clone(), canonical(&o[k])))
                    .collect(),
            )
        }
        Value::Array(a) => Value::Array(a.iter().map(canonical).collect()),
        other => other.clone(),
    }
}

fn tls_identity(tls: &Map<String, Value>) -> Map<String, Value> {
    let mut o = Map::new();
    if !tls.get("enabled").and_then(Value::as_bool).unwrap_or(false) {
        return o;
    }
    let s = |m: &Map<String, Value>, k: &str| {
        m.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let b = |m: &Map<String, Value>, k: &str| m.get(k).and_then(Value::as_bool).unwrap_or(false);
    o.insert("enabled".into(), true.into());
    if b(tls, "disable_sni") {
        o.insert("disable_sni".into(), true.into());
    }
    let sni = s(tls, "server_name");
    if !sni.is_empty() {
        o.insert("server_name".into(), to_ace_host(&sni).into());
    }
    let empty = Map::new();
    let sub = |k: &str| tls.get(k).and_then(Value::as_object).unwrap_or(&empty);
    let utls = sub("utls");
    if b(utls, "enabled") && !s(utls, "fingerprint").is_empty() {
        o.insert(
            "utls".into(),
            json!({"fingerprint": s(utls, "fingerprint")}),
        );
    }
    let ech = sub("ech");
    if b(ech, "enabled") {
        let mut e = Map::new();
        e.insert("enabled".into(), true.into());
        if !s(ech, "query_server_name").is_empty() {
            e.insert(
                "query_server_name".into(),
                to_ace_host(&s(ech, "query_server_name")).into(),
            );
        }
        if !s(ech, "resolver").is_empty() {
            e.insert("resolver".into(), s(ech, "resolver").into());
        }
        o.insert("ech".into(), e.into());
    }
    if b(sub("reality"), "enabled") {
        o.insert("reality".into(), json!({"enabled": true}));
    }
    o
}

/// `ExportIdentity` over the stored bean.
pub fn export_identity(outbound: &Outbound) -> Value {
    let bean = outbound.json();
    let kind = outbound.kind();
    if crate::xray::is_xray_bean(bean) {
        return crate::xray::export_identity(bean);
    }
    if kind == "wireguard" {
        let peer = bean
            .get("peers")
            .and_then(Value::as_array)
            .and_then(|p| p.first())
            .and_then(Value::as_object);
        let address = peer
            .and_then(|p| p.get("address"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        if address.is_empty() {
            return Value::Object(bean.clone());
        }
        let port = peer
            .and_then(|p| p.get("port"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        return json!({"server": to_ace_host(address), "server_port": port});
    }
    if matches!(kind, "dnstt" | "masterdns") {
        return crate::dnstunnel::export_identity(bean);
    }
    // No common TLS or transport block: the server and port alone.
    if matches!(kind, "openvpn" | "openconnect") && !outbound.server().is_empty() {
        return json!({"server": outbound.server(), "server_port": i64::from(outbound.server_port())});
    }
    if outbound.server().is_empty() {
        return Value::Object(bean.clone());
    }
    let mut o = Map::new();
    o.insert("server".into(), outbound.server().into());
    o.insert(
        "server_port".into(),
        i64::from(outbound.server_port()).into(),
    );
    if let Some(tls) = bean.get("tls").and_then(Value::as_object) {
        let t = tls_identity(tls);
        if !t.is_empty() {
            o.insert("tls".into(), t.into());
        }
    }
    if let Some(t) = bean
        .get("transport")
        .and_then(Value::as_object)
        .and_then(|t| t.get("type"))
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty() && *t != "tcp")
    {
        o.insert("transport".into(), json!({"type": t}));
    }
    match kind {
        "hysteria" | "hysteria2" => {
            o.insert(
                "protocol_version".into(),
                (if kind == "hysteria" { "1" } else { "2" }).into(),
            );
            if let Some(ports) = bean
                .get("server_ports")
                .and_then(Value::as_array)
                .filter(|p| !p.is_empty())
            {
                let joined: Vec<&str> = ports.iter().filter_map(Value::as_str).collect();
                o.insert("server_ports".into(), joined.join(",").into());
            }
            let obfs = match bean.get("obfs") {
                Some(Value::String(s)) => !s.is_empty(),
                Some(Value::Object(m)) => {
                    m.get("password")
                        .and_then(Value::as_str)
                        .is_some_and(|p| !p.is_empty())
                        && m.get("type")
                            .and_then(Value::as_str)
                            .is_some_and(|t| !t.is_empty())
                }
                _ => false,
            };
            if obfs {
                o.insert("obfs".into(), true.into());
            }
        }
        "shadowtls" => {
            o.insert(
                "version".into(),
                bean.get("version").cloned().unwrap_or(1.into()),
            );
        }
        _ => {}
    }
    Value::Object(o)
}

/// A profile already in the group.
#[derive(Debug, Clone)]
pub struct OldEntry {
    pub id: i64,
    pub content: Vec<u8>,
    pub identity: Vec<u8>,
    pub display: String,
    pub name: String,
}

/// A profile the refresh produced.
#[derive(Debug, Clone, Default)]
pub struct NewEntry {
    /// -1 until stored.
    pub id: i64,
    /// Identical to an old profile, which it takes the place of.
    pub reused: bool,
    pub content_known: bool,
    pub content: Vec<u8>,
    pub identity: Vec<u8>,
    pub display: String,
    pub name: String,
}

/// `ContentIndex`: each old profile is claimed at most once, in group order, by identical arrivals.
pub struct ContentIndex {
    unclaimed: HashMap<Vec<u8>, std::collections::VecDeque<i64>>,
    known: HashSet<Vec<u8>>,
    arrivals: HashSet<Vec<u8>>,
    claimed: HashSet<i64>,
}

impl ContentIndex {
    pub fn new(old: &[OldEntry]) -> Self {
        let mut unclaimed: HashMap<Vec<u8>, std::collections::VecDeque<i64>> = HashMap::new();
        let mut known = HashSet::new();
        for e in old {
            unclaimed
                .entry(e.content.clone())
                .or_default()
                .push_back(e.id);
            known.insert(e.content.clone());
        }
        Self {
            unclaimed,
            known,
            arrivals: HashSet::new(),
            claimed: HashSet::new(),
        }
    }

    pub fn knows(&self, content: &[u8]) -> bool {
        self.known.contains(content)
    }

    pub fn claim(&mut self, content: &[u8]) -> Option<i64> {
        let id = self.unclaimed.get_mut(content)?.pop_front()?;
        self.claimed.insert(id);
        Some(id)
    }

    pub fn note_arrival(&mut self, content: &[u8]) {
        self.arrivals.insert(content.to_vec());
    }

    fn arrived(&self, content: &[u8]) -> bool {
        self.arrivals.contains(content)
    }

    fn is_claimed(&self, id: i64) -> bool {
        self.claimed.contains(&id)
    }
}

/// `ProfileUpdate`: the old id that takes a new arrival's settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileUpdate {
    pub old_id: i64,
    pub new_id: i64,
    /// Paired by name alone, so possibly another server or protocol.
    pub by_name: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ReconcilePlan {
    pub order: Vec<i64>,
    pub updates: Vec<ProfileUpdate>,
    /// Old profiles to delete, and the fresh rows that only carried an update.
    pub stale: Vec<i64>,
    pub added: Vec<String>,
    pub updated: Vec<String>,
    pub deleted: Vec<String>,
}

/// `Reconcile`.
pub fn reconcile(old: &[OldEntry], incoming: &[NewEntry], index: &ContentIndex) -> ReconcilePlan {
    let mut plan = ReconcilePlan::default();
    let mut by_identity: HashMap<&[u8], std::collections::VecDeque<i64>> = HashMap::new();
    for e in old {
        if index.is_claimed(e.id) || index.arrived(&e.content) {
            continue;
        }
        by_identity.entry(&e.identity).or_default().push_back(e.id);
    }
    let mut superseded: HashMap<i64, ProfileUpdate> = HashMap::new();
    let mut matched: HashSet<i64> = HashSet::new();
    for e in incoming {
        if e.id < 0 || e.reused || e.content_known {
            continue;
        }
        if let Some(old_id) = by_identity
            .get_mut(e.identity.as_slice())
            .and_then(|q| q.pop_front())
        {
            superseded.insert(
                e.id,
                ProfileUpdate {
                    old_id,
                    new_id: e.id,
                    by_name: false,
                },
            );
            matched.insert(old_id);
        }
    }
    let mut by_name: HashMap<&str, std::collections::VecDeque<i64>> = HashMap::new();
    for e in old {
        if e.name.is_empty() || index.is_claimed(e.id) || matched.contains(&e.id) {
            continue;
        }
        by_name.entry(&e.name).or_default().push_back(e.id);
    }
    for e in incoming {
        if e.id < 0 || e.reused || e.name.is_empty() || superseded.contains_key(&e.id) {
            continue;
        }
        if let Some(old_id) = by_name.get_mut(e.name.as_str()).and_then(|q| q.pop_front()) {
            superseded.insert(
                e.id,
                ProfileUpdate {
                    old_id,
                    new_id: e.id,
                    by_name: true,
                },
            );
            matched.insert(old_id);
        }
    }
    for e in old {
        if index.is_claimed(e.id) || matched.contains(&e.id) {
            continue;
        }
        plan.stale.push(e.id);
        plan.deleted.push(e.display.clone());
    }
    for e in incoming {
        if e.id < 0 {
            continue;
        }
        if e.reused {
            plan.order.push(e.id);
            continue;
        }
        if let Some(u) = superseded.get(&e.id) {
            plan.updates.push(*u);
            plan.updated.push(e.display.clone());
            plan.order.push(u.old_id);
            plan.stale.push(e.id);
            continue;
        }
        plan.order.push(e.id);
        plan.added.push(e.display.clone());
    }
    plan
}

/// `[Type] name` for change lists (`DisplayTypeAndName`, with the bean type for the type).
pub fn display_type_and_name(profile: &Profile) -> String {
    format!(
        "[{}] {}",
        profile.outbound.kind(),
        display_name(&profile.outbound)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_info_and_headers() {
        let i = parse_sub_user_info("upload=10; download=20;total=1000; expire=1700000000000");
        assert_eq!(
            (i.upload, i.download, i.total, i.expire, i.has_quota),
            (10, 20, 1000, 1_700_000_000, true)
        );
        assert_eq!(
            decode_header_value("base64:SGVsbG8gd29ybGQ="),
            "Hello world"
        );
        assert_eq!(decode_header_value(" plain "), "plain");
        assert_eq!(parse_update_interval("12"), 12);
        assert_eq!(parse_update_interval("2d"), 48);
        assert_eq!(parse_update_interval("90s"), 1);
        assert_eq!(parse_update_interval("x"), 0);
        let body = b"#profile-title: base64:VGl0bGU=\n#subscription-userinfo: upload=1; total=5\ntrojan://p@h:1#a\n";
        let info = sub_info_from_response(&[], body);
        assert_eq!(
            (info.title.as_str(), info.total, info.valid),
            ("Title", 5, true)
        );
    }

    #[test]
    fn reconcile_keeps_ids() {
        let e = |id, c: &[u8], n: &str| OldEntry {
            id,
            content: c.to_vec(),
            identity: n.as_bytes().to_vec(),
            display: n.into(),
            name: n.into(),
        };
        let old = vec![e(1, b"a", "A"), e(2, b"b", "B"), e(3, b"c", "C")];
        let mut index = ContentIndex::new(&old);
        let mut incoming = Vec::new();
        // "a" unchanged, "B" changed content but same identity, "D" new; C gone.
        for (content, name, id) in [
            (&b"a"[..], "A", 10),
            (&b"b2"[..], "B", 11),
            (&b"d"[..], "D", 12),
        ] {
            index.note_arrival(content);
            let mut n = NewEntry {
                content: content.to_vec(),
                content_known: index.knows(content),
                ..Default::default()
            };
            if let Some(old_id) = index.claim(content) {
                n.id = old_id;
                n.reused = true;
            } else {
                n.id = id;
                n.identity = name.as_bytes().to_vec();
                n.name = name.into();
                n.display = name.into();
            }
            incoming.push(n);
        }
        let plan = reconcile(&old, &incoming, &index);
        assert_eq!(plan.order, [1, 2, 12]);
        assert_eq!(
            plan.updates,
            [ProfileUpdate {
                old_id: 2,
                new_id: 11,
                by_name: false
            }]
        );
        assert_eq!(plan.stale, [3, 11]);
    }
}
