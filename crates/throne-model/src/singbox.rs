//! sing-box outbound JSON read the way Throne 1.4.5 imports it: each bean's `ParseFromJson` with the
//! import diagnostics scope active (values sing-box would refuse are dropped), then `ExportToJson`, then
//! `Validate` (an Error refuses the profile). Ported from `src/configs/outbounds/*.cpp` and
//! `src/configs/common/{Outbound,DialFields,TLS,transport,multiplex,QUICFields}.cpp`.
//!
//! The import diagnostics themselves (warnings) are not ported yet; only their effect on stored values is.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Map, Value, json};

use crate::Outbound;
use crate::links::shadowsocks_2022_key_problem;
use crate::settings::is_valid_duration;

pub(crate) type Obj = Map<String, Value>;

/// What one sing-box outbound (or endpoint) became.
pub(crate) enum Entry {
    Profile(Outbound),
    /// Not imported; the reason is what 1.4.5 reports.
    Refused(String),
    /// A type 1.4.5 imports that throne-rs cannot yet: (registry id, what).
    Unported(String, String),
    /// Infrastructure entries (direct, block, dns, selector, urltest) skipped without a report.
    Skip,
}

/// `isSingBoxInfraType`.
fn is_infra(kind: &str) -> bool {
    matches!(kind, "direct" | "block" | "dns" | "selector" | "urltest")
}

/// `Protocols::ForSingBox` for the types throne-rs does not import yet: their registry ids.
fn unported_registry_id(kind: &str) -> Option<&'static str> {
    // Every sing-box type 1.4.5 imports is ported.
    let _ = kind;
    None
}

/// `Parser::singBox`'s handling of one entry.
pub(crate) fn entry(value: &Value) -> Entry {
    let Some(o) = value.as_object() else {
        return Entry::Skip;
    };
    if o.is_empty() {
        return crate::clash::refused_warning("Empty object.".into());
    }
    let kind = s(o, "type");
    crate::diag::parse::json(kind, o);
    let parsed = match kind {
        "socks" => socks(o),
        "http" => http(o),
        "shadowsocks" => shadowsocks(o),
        "trojan" => trojan(o),
        "vless" => vless(o),
        "vmess" => vmess(o),
        "tuic" => tuic(o),
        "anytls" => anytls(o),
        "shadowtls" => shadowtls(o),
        "ssh" => ssh(o),
        "hysteria2" => hysteria2(o),
        "hysteria" => hysteria1(o),
        "wireguard" => wireguard(o),
        "naive" => naive(o),
        "snell" => snell(o),
        "mieru" => mieru(o),
        "trusttunnel" => trusttunnel(o),
        "masque" => masque(o),
        "dnstt" | "masterdns" => dns_tunnel(o),
        _ if is_infra(kind) => return Entry::Skip,
        "" => return crate::clash::refused_warning("Missing \"type\".".into()),
        _ => match unported_registry_id(kind) {
            Some(id) => return Entry::Unported(id.into(), format!("sing-box {kind} outbounds")),
            None => {
                return crate::clash::refused_warning(format!(
                    "Unsupported sing-box type \"{kind}\"."
                ));
            }
        },
    };
    match parsed {
        Ok(out) => match validate(&out) {
            Ok(()) => Entry::Profile(Outbound::from_json(out)),
            Err(Problem::Refused(reason)) => Entry::Refused(reason),
            Err(Problem::Unported(what)) => Entry::Unported(crate::registry_id(kind).into(), what),
        },
        Err(Problem::Refused(reason)) => Entry::Refused(reason),
        Err(Problem::Unported(what)) => Entry::Unported(crate::registry_id(kind).into(), what),
    }
}

/// A single sing-box outbound object imports as a Custom profile holding the text as written.
pub(crate) fn custom_outbound(text: &str, o: &Obj) -> Entry {
    if s(o, "type").trim().is_empty() {
        return Entry::Refused("Add the outbound type, for example \"type\": \"socks\".".into());
    }
    if s(o, "type") == "tor" {
        // Custom::StripForeignState rewrites Tor launch options; not ported.
        return Entry::Unported("custom".into(), "Tor custom outbounds".into());
    }
    let mut out = Obj::new();
    out.insert("name".into(), "".into());
    out.insert("type".into(), "custom".into());
    out.insert("subtype".into(), "outbound".into());
    out.insert("config".into(), text.into());
    Entry::Profile(Outbound::from_json(out))
}

pub(crate) enum Problem {
    Refused(String),
    Unported(String),
}

type Parsed = Result<Obj, Problem>;

pub(crate) fn refuse(message: &str) -> Problem {
    Problem::Refused(message.to_owned())
}

// ---- QJsonValue semantics -------------------------------------------------------------------------

/// `toString()`: the string, or empty for any other kind.
fn s<'a>(o: &'a Obj, key: &str) -> &'a str {
    o.get(key).and_then(Value::as_str).unwrap_or_default()
}

/// `toBool()`: false unless a JSON true.
fn b(o: &Obj, key: &str) -> bool {
    o.get(key).and_then(Value::as_bool).unwrap_or(false)
}

/// `QJsonValue::toInt()`: a number that is a whole int, else 0.
fn qint(v: Option<&Value>) -> i64 {
    let Some(n) = v.and_then(Value::as_f64) else {
        return 0;
    };
    if n.fract() == 0.0 && n >= f64::from(i32::MIN) && n <= f64::from(i32::MAX) {
        n as i64
    } else {
        0
    }
}

fn i(o: &Obj, key: &str) -> i64 {
    qint(o.get(key))
}

/// `toObject()`: the object, or an empty one.
fn obj<'a>(o: &'a Obj, key: &str) -> std::borrow::Cow<'a, Obj> {
    match o.get(key).and_then(Value::as_object) {
        Some(m) => std::borrow::Cow::Borrowed(m),
        None => std::borrow::Cow::Owned(Obj::new()),
    }
}

/// `toVariant().toString()`.
fn variant_string(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(t)) => t.clone(),
        Some(Value::Bool(t)) => t.to_string(),
        Some(Value::Number(n)) => match n.as_f64() {
            Some(f) if f.fract() == 0.0 && f.abs() < 1e15 => format!("{}", f as i64),
            _ => n.to_string(),
        },
        _ => String::new(),
    }
}

/// `toVariant().toInt()`.
fn variant_int(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::String(t)) => t.trim().parse::<i32>().map_or(0, i64::from),
        Some(Value::Bool(t)) => i64::from(*t),
        Some(Value::Number(n)) => n.as_f64().map_or(0, |f| f as i64),
        _ => 0,
    }
}

/// `JsonStringList`: a string is one item; non-string array items are skipped.
fn string_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::String(t)) => vec![t.clone()],
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_owned))
            .collect(),
        _ => Vec::new(),
    }
}

/// `QJsonArray2QListString`: every item's `toString()`.
fn array_strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|x| x.as_str().unwrap_or_default().to_owned())
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn str_array(items: &[String]) -> Value {
    Value::Array(items.iter().map(|x| Value::String(x.clone())).collect())
}

/// Inserts a string unless empty.
pub(crate) fn put_str(out: &mut Obj, key: &str, value: &str) {
    if !value.is_empty() {
        out.insert(key.into(), value.into());
    }
}

pub(crate) fn put_list(out: &mut Obj, key: &str, items: &[String]) {
    if !items.is_empty() {
        out.insert(key.into(), str_array(items));
    }
}

pub(crate) fn put_true(out: &mut Obj, key: &str, value: bool) {
    if value {
        out.insert(key.into(), true.into());
    }
}

pub(crate) fn put_positive(out: &mut Obj, key: &str, value: i64) {
    if value > 0 {
        out.insert(key.into(), value.into());
    }
}

// ---- Validation ------------------------------------------------------------------------------------

/// `Validation::OneOf` with empty allowed.
pub(crate) fn one_of(value: &str, allowed: &[&str]) -> bool {
    let t = value.trim();
    t.is_empty() || allowed.contains(&t)
}

/// A link's duration value: trimmed, or empty when `Validation::Duration` refuses it.
pub(crate) fn import_duration_text(v: &str) -> String {
    let v = v.trim();
    if is_valid_duration(v) {
        v.to_owned()
    } else {
        String::new()
    }
}

/// A duration kept on import: trimmed, and dropped when `Validation::Duration` refuses it.
fn import_duration(o: &Obj, key: &str) -> Option<String> {
    o.contains_key(key).then(|| {
        let value = s(o, key).trim().to_owned();
        if is_valid_duration(&value) {
            value
        } else {
            String::new()
        }
    })
}

pub(crate) fn is_ipv4(t: &str) -> bool {
    t.parse::<std::net::Ipv4Addr>().is_ok()
}

pub(crate) fn is_ipv6(t: &str) -> bool {
    let addr = match t.split_once('%') {
        Some((a, zone)) if !zone.is_empty() => a,
        Some(_) => return false,
        None => t,
    };
    addr.parse::<std::net::Ipv6Addr>().is_ok()
}

/// `Validation::Host` (empty is handled by the caller).
pub(crate) fn host_problem(t: &str) -> Option<&'static str> {
    const BAD: &str = "Not a valid host name.";
    if t.contains("://") {
        return Some("Enter only the host name, without a scheme.");
    }
    if t.chars().any(char::is_whitespace) {
        return Some("Must not contain spaces.");
    }
    if t.chars().any(|c| matches!(c, '/' | '?' | '#' | '@')) {
        return Some("Enter only the host name, without a path or user name.");
    }
    if let Some(inner) = t.strip_prefix('[') {
        return match inner.split_once(']') {
            Some((addr, "")) if is_ipv6(addr) => None,
            _ => Some(BAD),
        };
    }
    if is_ipv4(t) || is_ipv6(t) {
        return None;
    }
    if t.contains(':') {
        return Some(BAD);
    }
    if t.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return Some("Not a valid IPv4 address (four numbers from 0 to 255 separated by dots).");
    }
    let ace = to_ace_host(t);
    let name = ace.strip_suffix('.').unwrap_or(&ace);
    let ok = !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        });
    (!ok).then_some(BAD)
}

/// `QUrl::toAce` for names with non-ASCII characters; ASCII (and comma lists of it) unchanged.
pub fn to_ace_host(host: &str) -> String {
    if host.contains(',') {
        return host
            .split(',')
            .map(|p| to_ace_host(p.trim()))
            .collect::<Vec<_>>()
            .join(",");
    }
    if host.is_ascii() {
        return host.to_owned();
    }
    match idna::domain_to_ascii(host) {
        Ok(ace) if !ace.is_empty() => ace,
        _ => host.to_owned(),
    }
}

/// gofrs `uuid.FromString`: canonical, braced, `urn:uuid:` or 32 bare hex digits.
fn is_uuid(t: &str) -> bool {
    let t = t.strip_prefix("urn:uuid:").unwrap_or(t);
    let t = t
        .strip_prefix('{')
        .and_then(|x| x.strip_suffix('}'))
        .unwrap_or(t);
    let hex = |s: &str| s.bytes().all(|c| c.is_ascii_hexdigit());
    match t.len() {
        32 => hex(t),
        36 => {
            let parts: Vec<&str> = t.split('-').collect();
            parts.iter().map(|p| p.len()).eq([8, 4, 4, 4, 12]) && parts.iter().all(|p| hex(p))
        }
        _ => false,
    }
}

fn port_ok(t: &str) -> bool {
    t.trim()
        .parse::<u32>()
        .is_ok_and(|p| (1..=65535).contains(&p))
}

/// `outbound::Validate`'s server checks.
fn validate_server(out: &Obj, port_optional: bool) -> Result<(), Problem> {
    let address = s(out, "server").trim();
    if address.is_empty() {
        return Err(refuse("The server address is missing."));
    }
    if let Some(problem) = host_problem(address) {
        return Err(refuse(problem));
    }
    match out.get("server_port").and_then(Value::as_i64).unwrap_or(0) {
        0 if port_optional => Ok(()),
        0 => Err(refuse("The server port is missing.")),
        p if (1..=65535).contains(&p) => Ok(()),
        _ => Err(refuse("Must be a port from 1 to 65535.")),
    }
}

// ---- Shared blocks ---------------------------------------------------------------------------------

/// `outbound::ParseFromJson` + `ExportToJson` (tag, server, port) and the dial fields.
fn base(o: &Obj, kind: &str) -> Obj {
    let mut out = Obj::new();
    out.insert("type".into(), kind.into());
    put_str(&mut out, "tag", s(o, "tag"));
    put_str(&mut out, "server", &to_ace_host(s(o, "server")));
    put_positive(&mut out, "server_port", i(o, "server_port"));
    dial(o, &mut out);
    out
}

/// `DialFields::ParseFromJson` (importing) + `ExportToJson`.
pub(crate) fn dial(o: &Obj, out: &mut Obj) {
    for key in [
        "reuse_addr",
        "tcp_fast_open",
        "tcp_multi_path",
        "udp_fragment",
        "quic_opener",
    ] {
        put_true(out, key, b(o, key));
    }
    put_str(out, "bind_interface", s(o, "bind_interface"));
    for key in [
        "connect_timeout",
        "inet4_bind_address",
        "inet6_bind_address",
    ] {
        if !o.contains_key(key) {
            continue;
        }
        let value = s(o, key).trim();
        let ok = value.is_empty()
            || match key {
                "connect_timeout" => is_valid_duration(value),
                "inet4_bind_address" => is_ipv4(value),
                _ => is_ipv6(value),
            };
        if ok {
            put_str(out, key, value);
        }
    }
}

const TLS_SECURE_CIPHER_SUITES: &[&str] = &[
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
];

const SING_BOX_FINGERPRINTS: &[&str] = &[
    "",
    "chrome",
    "chrome_psk",
    "chrome_psk_shuffle",
    "chrome_padding_psk_shuffle",
    "chrome_pq",
    "chrome_pq_psk",
    "firefox",
    "edge",
    "safari",
    "360",
    "qq",
    "ios",
    "android",
    "random",
    "randomized",
    "custom",
    "unsafe",
];

/// `ImportTlsFingerprint`.
pub(crate) fn import_fingerprint(raw: &str) -> String {
    let t = raw.trim();
    if SING_BOX_FINGERPRINTS.contains(&t) {
        return t.to_owned();
    }
    let lower = t.to_lowercase();
    if SING_BOX_FINGERPRINTS.contains(&lower.as_str()) {
        return lower;
    }
    String::new()
}

/// `ImportRealityPublicKey`: trailing `=` padding removed when the rest is a valid key.
pub(crate) fn import_reality_key(raw: &str) -> String {
    let key = raw.trim();
    if !key.ends_with('=') {
        return key.to_owned();
    }
    let unpadded = key.trim_end_matches('=');
    let valid = URL_SAFE_NO_PAD
        .decode(unpadded)
        .is_ok_and(|k| k.len() == 32);
    if unpadded.is_empty() || !valid {
        key.to_owned()
    } else {
        unpadded.to_owned()
    }
}

/// `tlsPemLines`: one line per item whether written as one string or a list.
fn pem_lines(v: Option<&Value>) -> Vec<String> {
    string_list(v)
        .iter()
        .flat_map(|item| {
            item.split('\n')
                .filter(|l| !l.is_empty())
                .map(str::to_owned)
        })
        .collect()
}

/// `CertificatePinsFromHex`: hex SHA-256 pins (colons allowed) in the base64 form sing-box takes.
fn pins_from_hex(pins: &[String]) -> Vec<String> {
    let from_pcs = |pcs: &str| -> Vec<String> {
        pcs.split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .filter_map(|v| {
                let hex: String = v.chars().filter(|&c| c != ':').collect();
                (hex.len() == 64 && hex.bytes().all(|c| c.is_ascii_hexdigit())).then(|| {
                    let bytes: Vec<u8> = (0..32)
                        .map(|k| u8::from_str_radix(&hex[2 * k..2 * k + 2], 16).unwrap_or(0))
                        .collect();
                    STANDARD.encode(bytes)
                })
            })
            .collect()
    };
    pins.iter()
        .filter(|p| !p.trim().is_empty())
        .map(|pin| {
            let converted = from_pcs(pin);
            if converted.len() == 1 && !pin.contains(',') {
                converted[0].clone()
            } else {
                pin.trim().to_owned()
            }
        })
        .collect()
}

/// The TLS block: whether it is on, and its `ExportToJson`.
struct Tls {
    enabled: bool,
    json: Obj,
}

/// `TLS::ParseFromJson` (importing) + `ExportToJson`; `utls_supported` is false for QUIC types.
fn tls(o: &Obj, utls_supported: bool) -> Tls {
    let t = obj(o, "tls");
    let mut out = Obj::new();
    if t.is_empty() || !b(&t, "enabled") {
        return Tls {
            enabled: false,
            json: out,
        };
    }
    out.insert("enabled".into(), true.into());
    put_true(&mut out, "disable_sni", b(&t, "disable_sni"));
    put_str(&mut out, "server_name", &to_ace_host(s(&t, "server_name")));
    put_true(&mut out, "insecure", b(&t, "insecure"));
    if t.contains_key("alpn") {
        let alpn: Vec<String> = string_list(t.get("alpn"))
            .join(",")
            .split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(str::to_owned)
            .collect();
        put_list(&mut out, "alpn", &alpn);
    }
    for key in ["min_version", "max_version"] {
        if t.contains_key(key) {
            let v = s(&t, key).trim();
            if one_of(v, &["1.0", "1.1", "1.2", "1.3"]) {
                put_str(&mut out, key, v);
            }
        }
    }
    let suites: Vec<String> = string_list(t.get("cipher_suites"))
        .into_iter()
        .filter(|n| TLS_SECURE_CIPHER_SUITES.contains(&n.as_str()))
        .collect();
    put_list(&mut out, "cipher_suites", &suites);
    let curves: Vec<String> = string_list(t.get("curve_preferences"))
        .iter()
        .map(|c| c.trim())
        .filter(|c| {
            !c.is_empty()
                && ["P256", "P384", "P521", "X25519", "X25519MLKEM768"]
                    .iter()
                    .any(|k| k.eq_ignore_ascii_case(c))
        })
        .map(str::to_owned)
        .collect();
    put_list(&mut out, "curve_preferences", &curves);
    put_list(&mut out, "certificate", &pem_lines(t.get("certificate")));
    put_str(&mut out, "certificate_path", s(&t, "certificate_path"));
    for key in ["certificate_sha256", "certificate_public_key_sha256"] {
        put_list(&mut out, key, &pins_from_hex(&string_list(t.get(key))));
    }
    put_list(
        &mut out,
        "client_certificate",
        &pem_lines(t.get("client_certificate")),
    );
    put_str(
        &mut out,
        "client_certificate_path",
        s(&t, "client_certificate_path"),
    );
    put_list(&mut out, "client_key", &pem_lines(t.get("client_key")));
    put_str(&mut out, "client_key_path", s(&t, "client_key_path"));
    if t.contains_key("fragment") {
        out.insert("fragment".into(), b(&t, "fragment").into());
    }
    if let Some(delay) = import_duration(&t, "fragment_fallback_delay") {
        put_str(&mut out, "fragment_fallback_delay", &delay);
    }
    put_true(&mut out, "record_fragment", b(&t, "record_fragment"));
    if t.contains_key("spoof_enabled") {
        out.insert("spoof_enabled".into(), b(&t, "spoof_enabled").into());
    }
    let spoof = s(&t, "spoof");
    if !spoof.is_empty() {
        out.insert("spoof".into(), spoof.into());
        let method = s(&t, "spoof_method").trim();
        if one_of(
            method,
            &[
                "wrong-sequence",
                "wrong-checksum",
                "wrong-ack",
                "wrong-md5",
                "wrong-timestamp",
            ],
        ) {
            put_str(&mut out, "spoof_method", method);
        }
    }
    if t.contains_key("tls_tricks") {
        let mixed = b(&obj(&t, "tls_tricks"), "mixedcase_sni");
        out.insert("tls_tricks".into(), json!({"mixedcase_sni": mixed}));
    }
    let ech = obj(&t, "ech");
    if b(&ech, "enabled") {
        let mut e = Obj::new();
        e.insert("enabled".into(), true.into());
        let lines = pem_lines(ech.get("config"));
        let config = if lines.iter().any(|l| l.contains("-----BEGIN")) {
            lines
        } else {
            let joined = lines.concat().trim().to_owned();
            if joined.is_empty() {
                Vec::new()
            } else {
                vec![
                    "-----BEGIN ECH CONFIGS-----".into(),
                    joined,
                    "-----END ECH CONFIGS-----".into(),
                ]
            }
        };
        put_list(&mut e, "config", &config);
        put_str(&mut e, "config_path", s(&ech, "config_path"));
        put_str(
            &mut e,
            "query_server_name",
            &to_ace_host(s(&ech, "query_server_name")),
        );
        put_str(&mut e, "resolver", s(&ech, "resolver"));
        out.insert("ech".into(), e.into());
    }
    let utls = obj(&t, "utls");
    if b(&utls, "enabled") {
        let mut u = Obj::new();
        u.insert("enabled".into(), true.into());
        if utls.contains_key("fingerprint") {
            let raw = s(&utls, "fingerprint");
            let fp = if utls_supported {
                import_fingerprint(raw)
            } else {
                raw.to_owned()
            };
            put_str(&mut u, "fingerprint", &fp);
        }
        out.insert("utls".into(), u.into());
    }
    let reality = obj(&t, "reality");
    if b(&reality, "enabled") {
        let mut r = Obj::new();
        r.insert("enabled".into(), true.into());
        put_str(
            &mut r,
            "public_key",
            &import_reality_key(s(&reality, "public_key")),
        );
        put_str(&mut r, "short_id", s(&reality, "short_id").trim());
        out.insert("reality".into(), r.into());
    }
    Tls {
        enabled: true,
        json: out,
    }
}

/// `validationHttpTokenChar` over the whole value.
pub(crate) fn is_http_token(t: &str) -> bool {
    t.bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
}

/// The `Transport` bean's fields, filled by the sing-box and Clash readers.
#[derive(Default)]
pub(crate) struct TransportBean {
    pub kind: String,
    pub host: String,
    pub path: String,
    pub method: String,
    /// Name/value pairs, as the bean keeps them.
    pub headers: Vec<(String, String)>,
    pub max_early_data: i64,
    pub early_data_header_name: String,
    pub idle_timeout: String,
    pub ping_timeout: String,
    pub service_name: String,
}

impl TransportBean {
    /// `Transport::ExportToJson`.
    pub fn export(&self) -> Obj {
        let mut out = Obj::new();
        if self.kind.is_empty() || self.kind == "tcp" {
            return out;
        }
        out.insert("type".into(), self.kind.clone().into());
        if let Some((p, ed)) = self.path.split_once("?ed=") {
            // QString::split keeps every piece; [1] is the text up to a second "?ed=", if any.
            let ed = ed.split("?ed=").next().unwrap_or_default();
            out.insert("path".into(), p.into());
            out.insert(
                "max_early_data".into(),
                ed.trim().parse::<i32>().unwrap_or(0).into(),
            );
            out.insert(
                "early_data_header_name".into(),
                "Sec-WebSocket-Protocol".into(),
            );
        } else {
            put_str(&mut out, "path", &self.path);
            put_positive(&mut out, "max_early_data", self.max_early_data);
            put_str(
                &mut out,
                "early_data_header_name",
                &self.early_data_header_name,
            );
        }
        put_str(&mut out, "method", &self.method);
        let mut headers = Obj::new();
        for (k, v) in &self.headers {
            headers.insert(k.clone(), v.clone().into());
        }
        if !self.host.is_empty() {
            match self.kind.as_str() {
                "http" | "httpupgrade" => {
                    out.insert("host".into(), to_ace_host(&self.host).into());
                }
                "ws" => {
                    headers.insert("Host".into(), to_ace_host(&self.host).into());
                }
                _ => {}
            }
        }
        if !headers.is_empty() {
            out.insert("headers".into(), headers.into());
        }
        put_str(&mut out, "idle_timeout", &self.idle_timeout);
        put_str(&mut out, "ping_timeout", &self.ping_timeout);
        put_str(&mut out, "service_name", &self.service_name);
        out
    }
}

/// The transport block: its type (for the VLESS flow rule) and its `ExportToJson`.
fn transport(o: &Obj) -> (String, Obj) {
    let t = obj(o, "transport");
    if t.is_empty() {
        return (String::new(), Obj::new());
    }
    let mut bean = TransportBean {
        kind: match s(&t, "type").trim().to_lowercase() {
            k if k == "websocket" => "ws".to_owned(),
            k => k,
        },
        host: match t.get("host") {
            Some(Value::Array(_)) => array_strings(t.get("host")).join(","),
            _ => s(&t, "host").to_owned(),
        },
        path: s(&t, "path").to_owned(),
        max_early_data: i(&t, "max_early_data"),
        early_data_header_name: s(&t, "early_data_header_name").to_owned(),
        service_name: s(&t, "service_name").to_owned(),
        ..Default::default()
    };
    let method = s(&t, "method").trim();
    if method.is_empty() || is_http_token(method) {
        bean.method = method.to_owned();
    }
    if let Some(Value::Object(h)) = t.get("headers") {
        let mut h = h.clone();
        if bean.kind == "ws"
            && let Some(v) = h.remove("Host")
        {
            match v {
                Value::String(x) => bean.host = x,
                Value::Array(a) => {
                    if let Some(x) = a.iter().find_map(Value::as_str) {
                        bean.host = x.to_owned();
                    }
                }
                _ => {}
            }
        }
        bean.headers = h
            .into_iter()
            .map(|(k, v)| (k, v.as_str().unwrap_or_default().to_owned()))
            .collect();
    }
    if let Some(v) = import_duration(&t, "idle_timeout") {
        bean.idle_timeout = v;
    }
    if let Some(v) = import_duration(&t, "ping_timeout") {
        bean.ping_timeout = v;
    }
    (bean.kind.clone(), bean.export())
}

/// `Multiplex::ParseFromJson` (importing) + `ExportToJson`.
fn multiplex(o: &Obj) -> Obj {
    let m = obj(o, "multiplex");
    let mut out = Obj::new();
    if m.is_empty() || !m.contains_key("enabled") {
        return out;
    }
    let enabled = b(&m, "enabled");
    out.insert("enabled".into(), enabled.into());
    if !enabled {
        return out;
    }
    let protocol = s(&m, "protocol");
    if one_of(protocol, &["smux", "yamux", "h2mux"]) {
        put_str(&mut out, "protocol", protocol);
    }
    for key in ["max_connections", "min_streams", "max_streams"] {
        put_positive(&mut out, key, i(&m, key));
    }
    put_true(&mut out, "padding", b(&m, "padding"));
    let brutal = obj(&m, "brutal");
    if b(&brutal, "enabled") {
        let rate = |k| match i(&brutal, k) {
            v if v <= 0 => 1,
            v => v,
        };
        out.insert(
            "brutal".into(),
            json!({"enabled": true, "up_mbps": rate("up_mbps"), "down_mbps": rate("down_mbps")}),
        );
    }
    out
}

/// sing `byteformats` units `Validation::MemoryBytes` accepts.
pub(crate) fn memory_bytes_ok(t: &str) -> bool {
    let t = t.trim();
    if t.is_empty() {
        return true;
    }
    let digits = t.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 || t[..digits].parse::<u64>().is_err() {
        return false;
    }
    if digits == t.len() {
        return true;
    }
    let unit: u64 = match t[digits..].trim().to_lowercase().as_str() {
        "b" => 1,
        "k" | "kb" => 1 << 10,
        "m" | "mb" => 1 << 20,
        "g" | "gb" => 1 << 30,
        "t" | "tb" => 1 << 40,
        "p" | "pb" => 1 << 50,
        "e" | "eb" => 1 << 60,
        _ => return false,
    };
    t[..digits]
        .parse::<u64>()
        .is_ok_and(|v| v <= u64::MAX / unit)
}

/// `QUICFields::ParseFromJson` (importing, over the whole outbound) + `ExportToJson`, merged into `out`.
fn quic(o: &Obj, out: &mut Obj) {
    for key in ["idle_timeout", "keep_alive_period"] {
        if let Some(v) = import_duration(o, key) {
            put_str(out, key, &v);
        }
    }
    for key in ["stream_receive_window", "connection_receive_window"] {
        if !o.contains_key(key) {
            continue;
        }
        let text = match o.get(key) {
            Some(Value::Number(n)) => match n.as_f64() {
                Some(f) if f >= 0.0 && f.fract() == 0.0 => format!("{}", f as i64),
                _ => String::new(),
            },
            _ => s(o, key).to_owned(),
        };
        if memory_bytes_ok(&text) {
            put_str(out, key, &text);
        }
    }
    put_positive(
        out,
        "max_concurrent_streams",
        i(o, "max_concurrent_streams"),
    );
    if o.contains_key("initial_packet_size") {
        let v = i(o, "initial_packet_size");
        if v == 0 || (1200..=1452).contains(&v) {
            put_positive(out, "initial_packet_size", v);
        }
    }
    if o.contains_key("disable_path_mtu_discovery") {
        out.insert(
            "disable_path_mtu_discovery".into(),
            b(o, "disable_path_mtu_discovery").into(),
        );
    }
}

pub(crate) fn put_obj(out: &mut Obj, key: &str, value: Obj) {
    if !value.is_empty() {
        out.insert(key.into(), value.into());
    }
}

/// `udp_over_tcp` as a bool or `{enabled}`.
fn udp_over_tcp(o: &Obj) -> Option<bool> {
    match o.get("udp_over_tcp") {
        Some(Value::Bool(v)) => Some(*v),
        Some(Value::Object(m)) => Some(b(m, "enabled")),
        _ => None,
    }
}

// ---- Types -------------------------------------------------------------------------------------------

fn socks(o: &Obj) -> Parsed {
    let mut out = base(o, "socks");
    put_str(&mut out, "username", s(o, "username"));
    put_str(&mut out, "password", s(o, "password"));
    if o.contains_key("version") {
        match variant_string(o.get("version"))
            .trim()
            .to_lowercase()
            .as_str()
        {
            "4a" => {
                out.insert("version".into(), "4a".into());
            }
            "4" => {
                out.insert("version".into(), "4".into());
            }
            _ => {}
        }
    }
    let mut uot = b(o, "uot");
    if let Some(v) = udp_over_tcp(o) {
        uot = v;
    }
    put_true(&mut out, "uot", uot);
    Ok(out)
}

fn http(o: &Obj) -> Parsed {
    let mut out = base(o, "http");
    put_str(&mut out, "username", s(o, "username"));
    put_str(&mut out, "password", s(o, "password"));
    put_str(&mut out, "path", s(o, "path"));
    if let Some(Value::Object(h)) = o.get("headers") {
        let headers: Obj = h
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().into()))
            .collect();
        put_obj(&mut out, "headers", headers);
    }
    put_obj(&mut out, "tls", tls(o, true).json);
    Ok(out)
}

pub(crate) const SHADOWSOCKS_METHODS: &[&str] = &[
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "none",
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "rc4-md5",
    "chacha20-ietf",
    "xchacha20",
];

fn shadowsocks(o: &Obj) -> Parsed {
    let mut out = base(o, "shadowsocks");
    let method = s(o, "method").trim().to_lowercase();
    let password = s(o, "password");
    let plugin = match s(o, "plugin").trim() {
        "simple-obfs" | "obfs" => "obfs-local",
        p => p,
    };
    put_str(&mut out, "method", &method);
    put_str(&mut out, "password", password);
    put_str(&mut out, "plugin", plugin);
    put_str(&mut out, "plugin_opts", s(o, "plugin_opts"));
    put_true(&mut out, "udp_over_tcp", udp_over_tcp(o).unwrap_or(false));
    put_obj(&mut out, "multiplex", multiplex(o));
    Ok(out)
}

fn trojan(o: &Obj) -> Parsed {
    let mut out = base(o, "trojan");
    put_str(&mut out, "password", s(o, "password"));
    put_obj(&mut out, "tls", tls(o, true).json);
    put_obj(&mut out, "transport", transport(o).1);
    put_obj(&mut out, "multiplex", multiplex(o));
    Ok(out)
}

/// `vPacketEncoding` on import: `none` and unknown values become the empty encoding.
fn import_packet_encoding(o: &Obj) -> String {
    let raw = if o.contains_key("packet_encoding") {
        s(o, "packet_encoding").trim()
    } else {
        "xudp"
    };
    match raw {
        "packetaddr" | "xudp" => raw.to_owned(),
        _ => String::new(),
    }
}

fn vless(o: &Obj) -> Parsed {
    let mut out = base(o, "vless");
    let uuid = s(o, "uuid");
    put_str(&mut out, "uuid", uuid);
    let tls = tls(o, true);
    let (transport_type, transport) = transport(o);
    let mut flow = s(o, "flow").trim().to_lowercase();
    if flow == "none" {
        flow.clear();
    }
    // dropUnusableVlessFlow: an unknown flow, or Vision off TLS-over-TCP, is dropped.
    if flow != "xtls-rprx-vision-udp443"
        && vless_flow_problem(&flow, tls.enabled, &transport_type).is_some()
    {
        flow.clear();
    }
    put_str(&mut out, "flow", &flow);
    out.insert("packet_encoding".into(), import_packet_encoding(o).into());
    put_obj(&mut out, "tls", tls.json.clone());
    put_obj(&mut out, "transport", transport);
    put_obj(&mut out, "multiplex", multiplex(o));
    Ok(out)
}

fn vmess(o: &Obj) -> Parsed {
    let mut out = base(o, "vmess");
    let uuid = s(o, "uuid");
    put_str(&mut out, "uuid", uuid);
    let security = match s(o, "security").trim().to_lowercase().as_str() {
        v @ ("none" | "zero" | "aes-128-gcm" | "chacha20-poly1305" | "aes-128-cfb") => v.to_owned(),
        _ => "auto".to_owned(),
    };
    if security != "auto" {
        out.insert("security".into(), security.into());
    }
    let mut alter_id = i(o, "alter_id");
    if o.contains_key("alter-id") {
        alter_id = i(o, "alter-id");
    }
    put_positive(&mut out, "alter_id", alter_id);
    let mut padding = b(o, "global_padding");
    if o.contains_key("global-padding") {
        padding = b(o, "global-padding");
    }
    put_true(&mut out, "global_padding", padding);
    put_true(
        &mut out,
        "authenticated_length",
        b(o, "authenticated_length"),
    );
    out.insert("packet_encoding".into(), import_packet_encoding(o).into());
    put_obj(&mut out, "tls", tls(o, true).json);
    put_obj(&mut out, "transport", transport(o).1);
    put_obj(&mut out, "multiplex", multiplex(o));
    Ok(out)
}

/// `LegacyComboValue`: older builds saved translated combo labels.
pub(crate) fn legacy_combo_value(value: &str, ids: &[&str]) -> String {
    let folded = value.trim().to_lowercase();
    let translated = match folded.as_str() {
        "нативный" => "native",
        "bbr v2" => "bbr2",
        "вариант bbr" | "bbr变体" => "bbr_variant",
        "标准bbr" => "bbr_standard",
        other => other,
    };
    for candidate in [
        translated.to_owned(),
        folded.replace(' ', "_"),
        folded.replace(' ', ""),
    ] {
        if ids.contains(&candidate.as_str()) {
            return candidate;
        }
    }
    value.trim().to_owned()
}

fn tuic(o: &Obj) -> Parsed {
    const CC: &[&str] = &["cubic", "new_reno", "bbr"];
    let mut out = base(o, "tuic");
    let uuid = s(o, "uuid");
    put_str(&mut out, "uuid", uuid);
    put_str(&mut out, "password", s(o, "password"));
    if o.contains_key("congestion_control") {
        let cc = legacy_combo_value(s(o, "congestion_control"), CC);
        if one_of(&cc, CC) {
            put_str(&mut out, "congestion_control", &cc);
        }
    }
    let udp_over_stream = b(o, "udp_over_stream");
    let relay = legacy_combo_value(s(o, "udp_relay_mode"), &["native", "quic"]);
    if !udp_over_stream && (relay == "native" || relay == "quic") {
        out.insert("udp_relay_mode".into(), relay.into());
    }
    put_true(&mut out, "udp_over_stream", udp_over_stream);
    put_true(&mut out, "zero_rtt_handshake", b(o, "zero_rtt_handshake"));
    if let Some(hb) = import_duration(o, "heartbeat") {
        put_str(&mut out, "heartbeat", &hb);
    }
    let tls = tls(o, false);
    if tls.enabled {
        out.insert("tls".into(), tls.json.into());
    }
    quic(o, &mut out);
    Ok(out)
}

fn anytls(o: &Obj) -> Parsed {
    let mut out = base(o, "anytls");
    // anyTlsDropFastOpen: the core refuses TCP Fast Open for AnyTLS.
    out.remove("tcp_fast_open");
    let password = s(o, "password");
    put_str(&mut out, "password", password);
    for key in ["idle_session_check_interval", "idle_session_timeout"] {
        // A malformed value is dropped, keeping the bean's default.
        let value = match s(o, key).trim() {
            v if o.contains_key(key) && is_valid_duration(v) => v,
            _ => "30s",
        };
        put_str(&mut out, key, value);
    }
    let min_idle = if o.contains_key("min_idle_session") {
        i(o, "min_idle_session")
    } else {
        5
    };
    if min_idle >= 0 {
        out.insert("min_idle_session".into(), min_idle.into());
    }
    out.insert("tls".into(), tls(o, true).json.into());
    Ok(out)
}

/// `naiveCongestionControls`.
pub(crate) const NAIVE_CONGESTION_CONTROLS: &[&str] = &["bbr", "bbr2", "cubic", "reno"];

/// `naiveTLS`: the only TLS fields the core's naive outbound reads, always enabled.
pub(crate) fn naive_tls(tls: &Obj, keep_fragment: bool) -> Obj {
    let mut kept = Obj::new();
    kept.insert("enabled".into(), true.into());
    for key in ["server_name", "certificate", "certificate_path", "ech"] {
        if let Some(v) = tls.get(key) {
            kept.insert(key.into(), v.clone());
        }
    }
    if keep_fragment && let Some(v) = tls.get("fragment") {
        kept.insert("fragment".into(), v.clone());
    }
    kept
}

/// `qStringListToJsonObject`: name/value pairs as an object (QJsonObject: sorted, the last duplicate wins).
pub(crate) fn header_pairs_object(pairs: &[(String, String)]) -> Obj {
    let sorted: std::collections::BTreeMap<&str, &str> = pairs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    sorted
        .into_iter()
        .map(|(k, v)| (k.to_owned(), Value::String(v.to_owned())))
        .collect()
}

/// `naive::ParseFromJson` + `ExportToJson`.
fn naive(o: &Obj) -> Parsed {
    let mut out = base(o, "naive");
    put_str(&mut out, "username", s(o, "username"));
    put_str(&mut out, "password", s(o, "password"));
    put_positive(
        &mut out,
        "insecure_concurrency",
        i(o, "insecure_concurrency"),
    );
    if let Some(headers) = o.get("extra_headers").and_then(Value::as_object) {
        let pairs: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| {
                let v = match v {
                    Value::Array(a) => a.first().cloned().unwrap_or(Value::Null),
                    other => other.clone(),
                };
                (k.clone(), v.as_str().unwrap_or_default().to_owned())
            })
            .collect();
        if !pairs.is_empty() {
            out.insert("extra_headers".into(), header_pairs_object(&pairs).into());
        }
    }
    let uot = match o.get("udp_over_tcp") {
        Some(Value::Bool(v)) => *v,
        Some(Value::Object(u)) => b(u, "enabled"),
        _ => false,
    };
    put_true(&mut out, "udp_over_tcp", uot);
    let quic = b(o, "quic");
    if quic {
        out.insert("quic".into(), true.into());
        if o.contains_key("quic_congestion_control") {
            let cc = legacy_combo_value(s(o, "quic_congestion_control"), NAIVE_CONGESTION_CONTROLS);
            if one_of(&cc, NAIVE_CONGESTION_CONTROLS) {
                put_str(&mut out, "quic_congestion_control", &cc);
            }
        }
    }
    let mut wrapped = Obj::new();
    wrapped.insert("tls".into(), naive_tls(&obj(o, "tls"), true).into());
    let tls = tls(&wrapped, false);
    out.insert("tls".into(), naive_tls(&tls.json, true).into());
    Ok(out)
}

/// `snellObfsModes` without the empty entry.
pub(crate) const SNELL_OBFS_MODES: &[&str] = &["none", "http", "tls"];

/// `supportedVersion`: the core has Snell v4 and v6 clients only.
pub(crate) fn snell_version_problem(version: i64) -> Option<Problem> {
    (version != 4 && version != 6).then(|| refuse("Only Snell versions 4 and 6 are supported."))
}

/// `snellImportNetwork`: tcp, udp, or empty for both (and for anything unknown).
pub(crate) fn snell_import_network(raw: &str) -> String {
    let lower = raw.to_lowercase();
    let items: Vec<&str> = lower
        .split(',')
        .map(str::trim)
        .filter(|i| !i.is_empty())
        .collect();
    if items.iter().all(|i| *i == "tcp" || *i == "udp") {
        if items.contains(&"tcp") && items.contains(&"udp") {
            String::new()
        } else {
            items.first().map(|i| (*i).to_owned()).unwrap_or_default()
        }
    } else {
        String::new()
    }
}

/// The fields `snell::ExportToJson` writes after the base: the chosen version's options only.
#[allow(clippy::too_many_arguments)]
pub(crate) fn snell_fields(
    out: &mut Obj,
    version: i64,
    psk: &str,
    userkey: &str,
    reuse: bool,
    network: &str,
    obfs_mode: &str,
    obfs_host: &str,
    mode: &str,
) {
    out.insert("version".into(), version.into());
    put_str(out, "psk", psk);
    put_str(out, "userkey", userkey);
    put_true(out, "reuse", reuse);
    put_str(out, "network", network);
    if version == 6 {
        put_str(out, "mode", mode);
    } else {
        put_str(out, "obfs_mode", obfs_mode);
        put_str(out, "obfs_host", obfs_host);
    }
}

/// `snell::ParseFromJson` (importing) + `ExportToJson`.
fn snell(o: &Obj) -> Parsed {
    let mut out = base(o, "snell");
    let version = if o.contains_key("version") {
        i(o, "version")
    } else {
        4
    };
    if let Some(p) = snell_version_problem(version) {
        return Err(p);
    }
    let network = match o.get("network") {
        Some(Value::Array(a)) => {
            let items: Vec<String> = a
                .iter()
                .map(|v| v.as_str().unwrap_or_default().to_owned())
                .collect();
            snell_import_network(&items.join(","))
        }
        _ => snell_import_network(s(o, "network")),
    };
    snell_fields(
        &mut out,
        version,
        s(o, "psk"),
        s(o, "userkey"),
        b(o, "reuse"),
        &network,
        &s(o, "obfs_mode").trim().to_lowercase(),
        s(o, "obfs_host"),
        s(o, "mode").trim(),
    );
    Ok(out)
}

/// `mieruMultiplexingLevels()` without the empty entry.
pub(crate) const MIERU_MULTIPLEXING: &[&str] = &[
    "MULTIPLEXING_OFF",
    "MULTIPLEXING_LOW",
    "MULTIPLEXING_MIDDLE",
    "MULTIPLEXING_HIGH",
    "MULTIPLEXING_DEFAULT",
];

/// `Validation::Base64` (standard alphabet, empty allowed).
fn qt_base64_ok(text: &str) -> bool {
    let t = text.trim();
    if t.is_empty() {
        return true;
    }
    let equals = t.len() - t.trim_end_matches('=').len();
    let data = t.len() - equals;
    data > 0
        && equals <= 2
        && if equals > 0 {
            t.len().is_multiple_of(4)
        } else {
            t.len() % 4 != 1
        }
        && t[..data]
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
}

/// `Checks::MieruTrafficPattern`: padded standard base64.
pub(crate) fn mieru_traffic_pattern_ok(pattern: &str) -> bool {
    qt_base64_ok(pattern) && pattern.trim().len().is_multiple_of(4)
}

/// `mieruImportTuning`: unknown multiplexing levels and patterns are dropped; unpadded base64 is padded.
pub(crate) fn mieru_import_tuning(multiplexing: &str, pattern: &str) -> (String, String) {
    let multiplexing = multiplexing.trim();
    let multiplexing = if one_of(multiplexing, MIERU_MULTIPLEXING) {
        multiplexing.to_owned()
    } else {
        String::new()
    };
    let mut pattern = pattern.trim().to_owned();
    if !pattern.is_empty() && qt_base64_ok(&pattern) {
        while !pattern.len().is_multiple_of(4) {
            pattern.push('=');
        }
    }
    if !mieru_traffic_pattern_ok(&pattern) {
        pattern.clear();
    }
    (multiplexing, pattern)
}

/// `validationParseUint16`: digits only (leading zeros allowed), at most 65535.
fn parse_u16_digits(s: &str) -> Option<u16> {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let digits = s.trim_start_matches('0');
    if digits.len() > 5 {
        return None;
    }
    let v: u32 = if digits.is_empty() {
        0
    } else {
        digits.parse().ok()?
    };
    u16::try_from(v).ok()
}

/// `mieruPortRange`: `begin-end`, both 1-65535, begin <= end.
pub(crate) fn mieru_port_range_ok(item: &str) -> bool {
    let t = item.trim();
    if t.is_empty() {
        return true;
    }
    let Some((left, right)) = t.split_once('-') else {
        return false;
    };
    match (parse_u16_digits(left), parse_u16_digits(right)) {
        (Some(a), Some(z)) => a != 0 && z != 0 && a <= z,
        _ => false,
    }
}

/// `mieru::ExportToJson` after the base.
pub(crate) fn mieru_fields(
    out: &mut Obj,
    transport: &str,
    username: &str,
    password: &str,
    multiplexing: &str,
    pattern: &str,
    server_ports: &str,
) {
    let transport = if transport.is_empty() {
        "TCP"
    } else {
        transport
    };
    out.insert("transport".into(), transport.into());
    put_str(out, "username", username);
    put_str(out, "password", password);
    put_str(out, "multiplexing", multiplexing);
    put_str(out, "traffic_pattern", pattern);
    let ports: Vec<String> = server_ports
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect();
    put_list(out, "server_ports", &ports);
}

/// `mieru::ParseFromJson` (importing) + `ExportToJson`.
fn mieru(o: &Obj) -> Parsed {
    let mut out = base(o, "mieru");
    let transport = if o.contains_key("transport") {
        s(o, "transport").trim().to_uppercase()
    } else {
        "TCP".to_owned()
    };
    let server_ports = match o.get("server_ports") {
        Some(Value::String(v)) => v.trim().to_owned(),
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| v.as_str().unwrap_or_default().trim())
            .collect::<Vec<_>>()
            .join(","),
        _ => String::new(),
    };
    let (multiplexing, pattern) =
        mieru_import_tuning(s(o, "multiplexing"), s(o, "traffic_pattern"));
    mieru_fields(
        &mut out,
        &transport,
        s(o, "username"),
        s(o, "password"),
        &multiplexing,
        &pattern,
        &server_ports,
    );
    Ok(out)
}

/// The MASQUE constructor's SNI: Cloudflare WARP's.
pub(crate) const MASQUE_DEFAULT_SNI: &str = "consumer-masque.cloudflareclient.com";

/// `masque::HostPrefixed`: bare addresses get /32 or /128.
pub(crate) fn host_prefixed(addresses: &[String]) -> Vec<String> {
    addresses
        .iter()
        .map(|a| a.trim())
        .filter(|a| !a.is_empty())
        .map(|a| {
            if a.contains('/') {
                a.to_owned()
            } else if a.contains(':') {
                format!("{a}/128")
            } else {
                format!("{a}/32")
            }
        })
        .collect()
}

/// `masque::ParseFromJson` (importing) + `ExportToJson`.
fn masque(o: &Obj) -> Parsed {
    let mut out = base(o, "masque");
    if !o.contains_key("server_port") {
        out.insert("server_port".into(), 443.into());
    }
    put_str(&mut out, "private_key", s(o, "private_key"));
    put_str(&mut out, "peer_public_key", s(o, "peer_public_key"));
    if o.contains_key("address") {
        let kept: Vec<String> = host_prefixed(&listable(o.get("address")))
            .into_iter()
            .filter(|a| cidr_ok(a))
            .collect();
        put_list(&mut out, "address", &kept);
    }
    let mtu = if o.contains_key("mtu") {
        i(o, "mtu")
    } else {
        1280
    };
    put_positive(&mut out, "mtu", mtu);
    if o.contains_key("http_version") {
        let v = i(o, "http_version");
        if matches!(v, 2 | 3) {
            out.insert("http_version".into(), v.into());
        }
    }
    put_true(
        &mut out,
        "disable_version_fallback",
        b(o, "disable_version_fallback"),
    );
    let mut tls_obj = match o.get("tls").and_then(Value::as_object) {
        Some(t) => t.clone(),
        None if o.contains_key("tls") => Obj::new(),
        None => {
            let mut t = Obj::new();
            t.insert("server_name".into(), MASQUE_DEFAULT_SNI.into());
            t
        }
    };
    tls_obj.insert("enabled".into(), true.into());
    let mut wrapped = Obj::new();
    wrapped.insert("tls".into(), tls_obj.into());
    out.insert("tls".into(), tls(&wrapped, true).json.into());
    quic(o, &mut out);
    Ok(out)
}

/// `Checks::MasqueKey`: padded standard base64 (Go's StdEncoding).
fn masque_key_ok(text: &str, required: bool) -> bool {
    let t = text.trim();
    if t.is_empty() {
        return !required;
    }
    t.len().is_multiple_of(4) && qt_base64_ok(t)
}

/// `trustTunnelCongestionControls` without the empty entry.
pub(crate) const TRUSTTUNNEL_CONGESTION: &[&str] = &[
    "bbr",
    "cubic",
    "reno",
    "bbr_standard",
    "bbr2",
    "bbr_variant",
];

/// `trustTunnelImportCongestion`: legacy labels mapped back, unknown names dropped.
pub(crate) fn trusttunnel_import_congestion(value: &str) -> String {
    let cc = legacy_combo_value(value, TRUSTTUNNEL_CONGESTION);
    if one_of(&cc, TRUSTTUNNEL_CONGESTION) {
        cc
    } else {
        String::new()
    }
}

/// The fields `trusttunnel::ExportToJson` writes after the base, except TLS.
pub(crate) struct TrustTunnel {
    pub username: String,
    pub password: String,
    pub health_check: bool,
    pub quic: bool,
    pub congestion: String,
    pub custom_sni: String,
    pub client_random: String,
    pub client_random_auth_key: String,
}

impl TrustTunnel {
    pub(crate) fn export_into(&self, out: &mut Obj) {
        put_str(out, "username", &self.username);
        put_str(out, "password", &self.password);
        put_true(out, "health_check", self.health_check);
        if self.quic {
            out.insert("quic".into(), true.into());
            put_str(out, "quic_congestion_control", &self.congestion);
        }
        put_str(out, "custom_sni", &to_ace_host(&self.custom_sni));
        put_str(out, "client_random", &self.client_random);
        put_str(out, "client_random_auth_key", &self.client_random_auth_key);
    }
}

/// `trusttunnel::ParseFromJson` (importing) + `ExportToJson`.
fn trusttunnel(o: &Obj) -> Parsed {
    let mut out = base(o, "trusttunnel");
    TrustTunnel {
        username: s(o, "username").to_owned(),
        password: s(o, "password").to_owned(),
        health_check: b(o, "health_check"),
        quic: b(o, "quic"),
        congestion: if o.contains_key("quic_congestion_control") {
            trusttunnel_import_congestion(s(o, "quic_congestion_control"))
        } else {
            String::new()
        },
        custom_sni: s(o, "custom_sni").to_owned(),
        client_random: s(o, "client_random").to_owned(),
        client_random_auth_key: s(o, "client_random_auth_key").to_owned(),
    }
    .export_into(&mut out);
    let tls = tls(o, true);
    if tls.enabled {
        out.insert("tls".into(), tls.json.into());
    }
    Ok(out)
}

/// `Validation::Hex(text, min, max)` with an even length, empty allowed.
fn hex_ok(text: &str, min: usize, max: usize) -> bool {
    let t = text.trim();
    t.is_empty()
        || (t.bytes().all(|c| c.is_ascii_hexdigit())
            && t.len().is_multiple_of(2)
            && (max == 0 || t.len() <= max)
            && (min == 0 || t.len() >= min))
}

/// `trusttunnel::Validate`.
fn trusttunnel_problem(out: &Obj) -> Option<String> {
    let username = s(out, "username");
    let password = s(out, "password");
    if username.trim().is_empty() || password.is_empty() {
        return Some("TrustTunnel needs both a username and a password.".into());
    }
    let custom_sni = s(out, "custom_sni");
    if !custom_sni.trim().is_empty()
        && let Some(p) = host_problem(custom_sni.trim())
    {
        return Some(p.into());
    }
    let client_random = s(out, "client_random");
    let value = client_random.trim();
    if !value.is_empty() {
        let (prefix, mask) = match value.split_once('/') {
            Some((p, m)) => (p, Some(m)),
            None => (value, None),
        };
        let ok = !prefix.is_empty()
            && hex_ok(prefix, 2, 64)
            && mask.is_none_or(|m| m.len() == prefix.len() && hex_ok(m, 0, 0));
        if !ok {
            return Some("Use 1 to 32 bytes in hex, optionally followed by /mask of the same length, for example a0b0/f0f0.".into());
        }
    }
    let auth_key = s(out, "client_random_auth_key");
    if !hex_ok(auth_key, 0, 0) {
        return Some("Must be hexadecimal (0-9, a-f).".into());
    }
    if !client_random.is_empty() && !auth_key.is_empty() {
        return Some("Use either Client Random or Client Random Key, not both.".into());
    }
    let tls = obj(out, "tls");
    let disable_sni = b(&tls, "disable_sni");
    let tricks = b(&obj(&tls, "tls_tricks"), "mixedcase_sni");
    if !auth_key.is_empty() {
        let sni = [custom_sni, s(&tls, "server_name"), s(out, "server")]
            .into_iter()
            .find(|v| !v.is_empty())
            .unwrap_or_default();
        if disable_sni {
            return Some("Client Random Key cannot be combined with Disable SNI.".into());
        }
        if tricks {
            return Some("Client Random Key cannot be combined with mixed-case SNI.".into());
        }
        let name = sni.trim().trim_end_matches('.');
        if name.is_empty() || name.parse::<std::net::IpAddr>().is_ok() {
            return Some("Client Random Key needs a domain name as the SNI; set Custom SNI or the TLS server name.".into());
        }
    }
    let client_random_on = !client_random.is_empty() || !auth_key.is_empty();
    let custom = !custom_sni.is_empty();
    let ech = b(&obj(&tls, "ech"), "enabled");
    if client_random_on && ech {
        return Some("Client random cannot be combined with ECH.".into());
    }
    if custom && ech {
        return Some("Custom SNI cannot be combined with ECH.".into());
    }
    if custom && disable_sni {
        return Some("Custom SNI cannot be combined with Disable SNI.".into());
    }
    if b(out, "quic") {
        return None;
    }
    if (client_random_on || custom) && b(&obj(&tls, "reality"), "enabled") {
        return Some("Client random and custom SNI cannot be combined with REALITY.".into());
    }
    let utls = obj(&tls, "utls");
    if client_random_on && b(&utls, "enabled") && s(&utls, "fingerprint") == "custom" {
        return Some("Client random cannot be combined with the custom uTLS fingerprint.".into());
    }
    None
}

/// `dnstt` / `masterdns::ParseFromJson` (importing), checked on the bean, + `ExportToJson`.
fn dns_tunnel(o: &Obj) -> Parsed {
    let mut out = crate::dnstunnel::from_singbox(o).map_err(Problem::Refused)?;
    dial(o, &mut out);
    Ok(out)
}

fn shadowtls(o: &Obj) -> Parsed {
    let mut out = base(o, "shadowtls");
    let version = if o.contains_key("version") {
        variant_int(o.get("version"))
    } else {
        1
    };
    let password = s(o, "password");
    out.insert("version".into(), version.into());
    if version > 1 {
        put_str(&mut out, "password", password);
    }
    let tls = tls(o, true);
    if tls.enabled {
        out.insert("tls".into(), tls.json.into());
    }
    Ok(out)
}

/// sing-box listables: a bare string is one item.
fn listable(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::String(t)) => vec![t.clone()],
        _ => array_strings(v),
    }
}

fn non_blank(v: Option<&Value>) -> Vec<String> {
    listable(v)
        .iter()
        .map(|x| x.trim())
        .filter(|x| !x.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The algorithm a wire-format public key blob names (`sshKeyBlobType`).
fn ssh_key_blob_type(text: &str) -> Option<String> {
    if text.is_empty() || !text.len().is_multiple_of(4) {
        return None;
    }
    let blob = STANDARD.decode(text).ok()?;
    let len = u32::from_be_bytes(blob.get(..4)?.try_into().ok()?) as usize;
    if len == 0 || len > blob.len() - 4 {
        return None;
    }
    Some(String::from_utf8_lossy(&blob[4..4 + len]).into_owned())
}

fn ssh(o: &Obj) -> Parsed {
    let mut out = base(o, "ssh");
    put_str(&mut out, "user", s(o, "user"));
    put_str(&mut out, "password", s(o, "password"));
    let private_key = listable(o.get("private_key")).join("\n");
    put_str(&mut out, "private_key", &private_key);
    put_str(&mut out, "private_key_path", s(o, "private_key_path"));
    put_str(
        &mut out,
        "private_key_passphrase",
        s(o, "private_key_passphrase"),
    );
    let host_keys = non_blank(o.get("host_key"));
    put_list(&mut out, "host_key", &host_keys);
    put_list(
        &mut out,
        "host_key_algorithms",
        &non_blank(o.get("host_key_algorithms")),
    );
    put_str(&mut out, "client_version", s(o, "client_version"));
    Ok(out)
}

/// `portsToPorts`: `a-b` and `a:b` as `a:b`, a single port as `p:p`.
pub(crate) fn ports_to_ports(ports: &[String]) -> Vec<String> {
    ports
        .iter()
        .map(|raw| raw.trim())
        .filter(|v| !v.is_empty())
        .map(|v| {
            let range: Vec<&str> = v.split([':', '-']).collect();
            if range.len() == 2 {
                format!("{}:{}", range[0], range[1])
            } else {
                format!("{v}:{v}")
            }
        })
        .collect()
}

/// `Checks::HysteriaPortItem`: a port, or a range with `:` or `-` whose ends may be open.
fn hysteria_port_item_ok(item: &str) -> bool {
    let t = item.trim();
    if t.is_empty() {
        return true;
    }
    match t.split_once([':', '-']) {
        Some((a, z)) => {
            !z.contains([':', '-']) && (a.is_empty() || port_ok(a)) && (z.is_empty() || port_ok(z))
        }
        None => port_ok(t),
    }
}

/// `hysteriaJsonSpeedMbps`: a JSON number is bytes per second, a string digits and a unit.
fn json_speed_mbps(v: &Value) -> Option<i64> {
    let bytes_per_second = match v {
        Value::Number(n) => {
            let f = n.as_f64()?;
            if f < 0.0 || f.fract() != 0.0 {
                return None;
            }
            f
        }
        Value::String(text) => {
            let digits = text.bytes().take_while(u8::is_ascii_digit).count();
            if digits == 0 || digits == text.len() {
                return None;
            }
            let number = text[..digits].parse::<u64>().ok()?;
            let unit = speed_unit(text[digits..].trim());
            if unit == 0.0 {
                return None;
            }
            number as f64 * unit
        }
        _ => return None,
    };
    if bytes_per_second <= 0.0 {
        return Some(0);
    }
    let mbps = (bytes_per_second / 125_000.0).min(f64::from(i32::MAX));
    Some((mbps.round() as i64).max(1))
}

/// `hysteriaSpeedUnit`: sing byteformats units; only `<prefix>bps` counts bits.
fn speed_unit(unit: &str) -> f64 {
    const PREFIXES: &str = "KMGTPE";
    if unit == "Bps" {
        return 1.0;
    }
    let chars: Vec<char> = unit.chars().collect();
    if chars.len() == 4 && unit.ends_with("ps") && PREFIXES.contains(chars[0]) {
        let scale = 1000f64.powi(PREFIXES.find(chars[0]).unwrap_or(0) as i32 + 1);
        if chars[1] == 'B' {
            return scale;
        }
        if chars[1] == 'b' {
            return scale / 8.0;
        }
    }
    let lower = unit.to_lowercase();
    if lower == "b" {
        return 1.0;
    }
    let Some(first) = lower.chars().next() else {
        return 0.0;
    };
    let Some(power) = PREFIXES.find(first.to_ascii_uppercase()) else {
        return 0.0;
    };
    let power = power as i32 + 1;
    match &lower[first.len_utf8()..] {
        "" | "b" => 1000f64.powi(power),
        "i" | "ib" => 1024f64.powi(power),
        _ => 0.0,
    }
}

/// `hysteria::ParseFromJson` for version 1.
fn hysteria1(o: &Obj) -> Parsed {
    let mut out = base(o, "hysteria");
    let server_ports = string_list(o.get("server_ports"));
    put_list(&mut out, "server_ports", &ports_to_ports(&server_ports));
    if let Some(v) = import_duration(o, "hop_interval") {
        put_str(&mut out, "hop_interval", &v);
    }
    let mut up = i(o, "up_mbps");
    let mut down = i(o, "down_mbps");
    // The core prefers up/down over up_mbps/down_mbps when they are set.
    for (key, target) in [("up", &mut up), ("down", &mut down)] {
        if let Some(v) = o.get(key)
            && let Some(mbps) = json_speed_mbps(v)
            && mbps > 0
        {
            *target = mbps;
        }
    }
    put_positive(&mut out, "up_mbps", up);
    put_positive(&mut out, "down_mbps", down);
    put_str(&mut out, "obfs", s(o, "obfs"));
    if o.contains_key("auth_str") {
        put_str(&mut out, "auth_str", s(o, "auth_str"));
    } else if o.contains_key("auth") {
        put_str(&mut out, "auth", s(o, "auth"));
    }
    out.insert("tls".into(), tls(o, false).json.into());
    quic(o, &mut out);
    // hysteriaFoldV1Quic: the deprecated windows fill only unset QUIC fields.
    let window = |key: &str| match o.get(key) {
        Some(Value::Number(n)) => n
            .as_f64()
            .filter(|f| *f > 0.0)
            .map(|f| format!("{}", f as i64)),
        _ => None,
    };
    if let Some(b) = window("recv_window_conn")
        && !out.contains_key("connection_receive_window")
    {
        out.insert("connection_receive_window".into(), b.into());
    }
    if let Some(b) = window("recv_window")
        && !out.contains_key("stream_receive_window")
    {
        out.insert("stream_receive_window".into(), b.into());
    }
    if b(o, "disable_mtu_discovery") {
        out.insert("disable_path_mtu_discovery".into(), true.into());
    }
    Ok(out)
}

fn hysteria2(o: &Obj) -> Parsed {
    let mut out = base(o, "hysteria2");
    if o.get("realm").is_some_and(Value::is_object) {
        return Err(Problem::Unported("Hysteria2 realm outbounds".into()));
    }
    let server_ports = string_list(o.get("server_ports"));
    put_list(&mut out, "server_ports", &ports_to_ports(&server_ports));
    if let Some(v) = import_duration(o, "hop_interval") {
        put_str(&mut out, "hop_interval", &v);
    }
    put_positive(&mut out, "up_mbps", i(o, "up_mbps"));
    put_positive(&mut out, "down_mbps", i(o, "down_mbps"));
    let mut obfs = String::new();
    let mut obfs_type = "salamander".to_owned();
    let (mut min_size, mut max_size) = (0, 0);
    if o.contains_key("obfs") {
        let ob = obj(o, "obfs");
        obfs = s(&ob, "password").to_owned();
        if ob.contains_key("type") {
            obfs_type = match s(&ob, "type").trim().to_lowercase().as_str() {
                "none" | "plain" => String::new(),
                t => t.to_owned(),
            };
        }
        for (key, target) in [
            ("min_packet_size", &mut min_size),
            ("max_packet_size", &mut max_size),
        ] {
            if ob.contains_key(key) {
                let v = i(&ob, key);
                if (0..=2048).contains(&v) {
                    *target = v;
                }
            }
        }
        if obfs_type == "gecko" {
            return Err(Problem::Unported("Hysteria2 gecko obfuscation".into()));
        }
    }
    if o.contains_key("obfsPassword") {
        obfs = s(o, "obfsPassword").to_owned();
    }
    if !obfs.is_empty() {
        out.insert(
            "obfs".into(),
            json!({"type": obfs_type, "password": obfs, "min_packet_size": min_size, "max_packet_size": max_size}),
        );
    }
    put_str(&mut out, "password", s(o, "password"));
    if let Some(v) = import_duration(o, "hop_interval_max") {
        put_str(&mut out, "hop_interval_max", &v);
    }
    if o.contains_key("bbr_profile") {
        let v = s(o, "bbr_profile").trim();
        if one_of(v, &["standard", "conservative", "aggressive"]) {
            put_str(&mut out, "bbr_profile", v);
        }
    }
    put_true(
        &mut out,
        "disable_chrome_parrot",
        b(o, "disable_chrome_parrot"),
    );
    out.insert("tls".into(), tls(o, false).json.into());
    quic(o, &mut out);
    Ok(out)
}

/// `Validation::Base64Key(text, bytes)`: standard alphabet, padded.
pub(crate) fn base64_key_ok(text: &str, bytes: usize) -> bool {
    let t = text.trim();
    let data = bytes / 3 * 4
        + if bytes.is_multiple_of(3) {
            0
        } else {
            bytes % 3 + 1
        };
    let total = data
        + if bytes.is_multiple_of(3) {
            0
        } else {
            3 - bytes % 3
        };
    t.len() == total
        && t.bytes()
            .take(data)
            .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
        && t.bytes().skip(data).all(|c| c == b'=')
        && STANDARD.decode(t).is_ok_and(|k| k.len() == bytes)
}

/// `Validation::Cidr` (address with a prefix length).
pub(crate) fn cidr_ok(text: &str) -> bool {
    let t = text.trim();
    let Some((ip, bits)) = t.rsplit_once('/') else {
        return false;
    };
    let max = if is_ipv4(ip) {
        32
    } else if ip.parse::<std::net::Ipv6Addr>().is_ok() {
        128
    } else {
        return false;
    };
    !bits.is_empty()
        && bits.len() <= 3
        && bits.bytes().all(|c| c.is_ascii_digit())
        && !(bits.len() > 1 && bits.starts_with('0'))
        && bits.parse::<u32>().is_ok_and(|b| b <= max)
}

/// `Validation::IntOrRange(text, 0, max)`: `n` or `a-b` with a <= b.
pub(crate) fn int_or_range_ok(text: &str, max: i64) -> bool {
    let t = text.trim();
    if t.is_empty() {
        return true;
    }
    let (a, z) = t.split_once('-').unwrap_or((t, t));
    let parse = |p: &str| {
        (!p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()))
            .then(|| p.parse::<i64>().ok())
            .flatten()
            .filter(|v| *v <= max)
    };
    matches!((parse(a), parse(z)), (Some(x), Some(y)) if x <= y)
}

/// `Checks::WireguardReserved`: three numbers from 0 to 255, `,` or `-` separated.
pub(crate) fn wireguard_reserved(text: &str) -> Option<Vec<i64>> {
    let t = text.trim();
    let values: Option<Vec<i64>> = t
        .replace('-', ",")
        .split(',')
        .filter(|p| !p.is_empty())
        .map(|p| {
            p.trim()
                .parse::<i64>()
                .ok()
                .filter(|v| (0..=255).contains(v))
        })
        .collect();
    values.filter(|v| v.len() == 3)
}

fn wireguard(o: &Obj) -> Parsed {
    let mut out = Obj::new();
    out.insert("type".into(), "wireguard".into());
    put_str(&mut out, "tag", s(o, "tag"));
    dial(o, &mut out);
    let private_key = s(o, "private_key");
    put_str(&mut out, "private_key", private_key);
    // FixAddress, then wireguardDropBadAddresses.
    let address: Vec<String> = string_list(o.get("address"))
        .iter()
        .map(|a| a.trim())
        .filter(|a| !a.is_empty())
        .map(|a| {
            if a.contains('/') {
                a.to_owned()
            } else if a.contains(':') {
                format!("{a}/128")
            } else {
                format!("{a}/32")
            }
        })
        .filter(|a| cidr_ok(a))
        .collect();
    put_list(&mut out, "address", &address);
    let mtu = if o.contains_key("mtu") {
        i(o, "mtu")
    } else {
        1420
    };
    put_positive(&mut out, "mtu", mtu);
    put_true(&mut out, "system", b(o, "system"));
    let workers = if o.contains_key("workers") {
        i(o, "workers")
    } else {
        i(o, "worker_count")
    };
    put_positive(&mut out, "worker_count", workers);
    if let Some(v) = import_duration(o, "udp_timeout") {
        put_str(&mut out, "udp_timeout", &v);
    }
    let first_peer = o
        .get("peers")
        .and_then(Value::as_array)
        .and_then(|p| p.first())
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut peer = Obj::new();
    let peer_address = s(&first_peer, "address");
    let peer_port = i(&first_peer, "port");
    let public_key = s(&first_peer, "public_key");
    let psk = s(&first_peer, "pre_shared_key");
    put_str(&mut peer, "address", peer_address);
    put_positive(&mut peer, "port", peer_port);
    put_str(&mut peer, "public_key", public_key);
    put_str(&mut peer, "pre_shared_key", psk);
    if let Some(value) = first_peer.get("reserved") {
        let (bytes, text) = match value {
            Value::String(text) => {
                // Go decodes a JSON string into []uint8 as base64.
                let bytes = if base64_key_ok(text, 3) {
                    STANDARD
                        .decode(text.trim())
                        .unwrap_or_default()
                        .into_iter()
                        .map(i64::from)
                        .collect()
                } else {
                    Vec::new()
                };
                (bytes, text.clone())
            }
            other => (
                other
                    .as_array()
                    .map(|a| a.iter().map(|v| qint(Some(v))).collect())
                    .unwrap_or_default(),
                String::new(),
            ),
        };
        let joined = if bytes.is_empty() {
            text
        } else {
            bytes
                .iter()
                .map(i64::to_string)
                .collect::<Vec<_>>()
                .join(",")
        };
        if let Some(valid) = wireguard_reserved(&joined) {
            peer.insert("reserved".into(), json!(valid));
        }
    }
    if let Some(value) = first_peer.get("persistent_keepalive_interval") {
        let text = match value {
            Value::String(t) => t.clone(),
            other => qint(Some(other)).to_string(),
        };
        if int_or_range_ok(&text, i64::from(i32::MAX)) {
            // Peer::WriteKeepalive: a positive number as a number, a range as text.
            if let Ok(seconds) = text.parse::<i32>() {
                put_positive(
                    &mut peer,
                    "persistent_keepalive_interval",
                    i64::from(seconds),
                );
            } else if text.split_once('-').is_some_and(|(a, z)| {
                !a.is_empty()
                    && !z.is_empty()
                    && (a.to_owned() + z).bytes().all(|c| c.is_ascii_digit())
            }) {
                peer.insert("persistent_keepalive_interval".into(), text.into());
            }
        }
    }
    if let Some(a) = o
        .get("amnezia_wg")
        .and_then(Value::as_object)
        .filter(|a| !a.is_empty())
    {
        put_obj(
            &mut out,
            "amnezia_wg",
            crate::wireguard::Amnezia::from_json(a).export(),
        );
    }
    if !peer.is_empty() {
        out.insert("peers".into(), json!([peer]));
    }
    Ok(out)
}

/// `Checks::VlessFlow`: sing-box takes only Vision, and only on TLS (or REALITY) directly over TCP.
pub(crate) fn vless_flow_problem(
    flow: &str,
    tls_enabled: bool,
    transport_type: &str,
) -> Option<&'static str> {
    if flow.is_empty() {
        return None;
    }
    if flow == "xtls-rprx-vision-udp443" {
        return Some(
            "sing-box does not support xtls-rprx-vision-udp443; use xtls-rprx-vision, or the Xray VLESS type.",
        );
    }
    if flow != "xtls-rprx-vision" {
        return Some("Unknown flow.");
    }
    if !tls_enabled || !(transport_type.is_empty() || transport_type == "tcp") {
        return Some("XTLS Vision works only with TLS or REALITY directly over TCP.");
    }
    None
}

/// The import-time `Validate()` of a bean in its stored shape: an Error refuses the profile.
pub(crate) fn validate(out: &Obj) -> Result<(), Problem> {
    let kind = s(out, "type");
    let profile_type = crate::registry_id(kind);
    crate::diag::note_type(profile_type);
    if crate::diag::validate::ported(profile_type) {
        // The full issue list goes to the diagnostics scope; the first error refuses the profile.
        let found = crate::diag::validate::report(profile_type, out);
        return match found.iter().find(|i| i.is_error()) {
            Some(e) => Err(Problem::Refused(e.message.clone())),
            None => Ok(()),
        };
    }
    let required = |key: &str| -> Result<(), Problem> {
        if s(out, key).is_empty() {
            Err(refuse("Required."))
        } else {
            Ok(())
        }
    };
    match kind {
        "wireguard" => {
            let peer = out
                .get("peers")
                .and_then(Value::as_array)
                .and_then(|p| p.first())
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            let mut server = Obj::new();
            put_str(&mut server, "server", s(&peer, "address"));
            put_positive(&mut server, "server_port", i(&peer, "port"));
            validate_server(&server, false)?;
            let key = "Must be a 32-byte key in base64 (44 characters).";
            if !base64_key_ok(s(out, "private_key"), 32)
                || !base64_key_ok(s(&peer, "public_key"), 32)
            {
                return Err(refuse(key));
            }
            let psk = s(&peer, "pre_shared_key");
            if !psk.trim().is_empty() && !base64_key_ok(psk, 32) {
                return Err(refuse(key));
            }
            if string_list(out.get("address")).is_empty() {
                return Err(refuse(
                    "At least one local address is required, for example 10.0.0.2/32.",
                ));
            }
            if let Some(problem) = out
                .get("amnezia_wg")
                .and_then(Value::as_object)
                .and_then(crate::wireguard::amnezia_problem)
            {
                return Err(Problem::Refused(problem));
            }
            return Ok(());
        }
        "hysteria2" | "hysteria" => {
            let ports = string_list(out.get("server_ports"));
            let hopping = ports.iter().any(|p| !p.trim().is_empty());
            validate_server(out, hopping)?;
            if let Some(bad) = ports.iter().find(|p| !hysteria_port_item_ok(p)) {
                return Err(Problem::Refused(format!("Not a port or port range: {bad}")));
            }
            let obfs = obj(out, "obfs");
            let obfs_type = s(&obfs, "type");
            if !s(&obfs, "password").is_empty() && !one_of(obfs_type, &["salamander", "gecko"]) {
                return Err(Problem::Refused(format!("Unknown value \"{obfs_type}\".")));
            }
            return Ok(());
        }
        // Serverless; dns_tunnel checked the bean itself.
        "dnstt" | "masterdns" => return Ok(()),
        // The core dials port 22 when none is set; MASQUE dials 443.
        "ssh" | "masque" => validate_server(out, true)?,
        "mieru" => validate_server(out, !string_list(out.get("server_ports")).is_empty())?,
        _ => validate_server(out, false)?,
    }
    match kind {
        "shadowsocks" => {
            let method = s(out, "method");
            let password = s(out, "password");
            if !SHADOWSOCKS_METHODS.contains(&method) {
                return Err(refuse(&format!("Unknown value \"{method}\".")));
            }
            if method != "none" {
                required("password")?;
                if method == "2022-blake3-chacha20-poly1305" && password.contains(':') {
                    return Err(refuse(
                        "2022-blake3-chacha20-poly1305 takes a single key; several keys joined with : need an AES 2022 method.",
                    ));
                }
                if method.starts_with("2022-") && password.chars().any(char::is_whitespace) {
                    return Err(refuse("Must not contain spaces."));
                }
                if let Some(problem) = shadowsocks_2022_key_problem(method, password) {
                    return Err(Problem::Refused(problem));
                }
            }
            let plugin_name = s(out, "plugin").split(';').next().unwrap_or_default();
            if !one_of(plugin_name, &["obfs-local", "v2ray-plugin"]) {
                return Err(refuse(&format!("Unknown value \"{plugin_name}\".")));
            }
        }
        "trojan" | "anytls" => required("password")?,
        "masque" => {
            let key =
                "Must be the base64 key from WARP registration (standard base64 with = padding).";
            if s(out, "private_key").trim().is_empty() {
                return Err(refuse("Required."));
            }
            if !masque_key_ok(s(out, "private_key"), true)
                || !masque_key_ok(s(out, "peer_public_key"), false)
            {
                return Err(refuse(key));
            }
            let address = string_list(out.get("address"));
            if address.is_empty() {
                return Err(refuse(
                    "At least one local address is required, for example 10.0.0.2/32.",
                ));
            }
            if address
                .iter()
                .any(|a| !a.trim().is_empty() && !cidr_ok(a.trim()))
            {
                return Err(refuse("Not a CIDR."));
            }
            if !matches!(i(out, "http_version"), 0 | 2 | 3) {
                return Err(refuse("Unknown HTTP version."));
            }
        }
        "trusttunnel" => {
            if let Some(problem) = trusttunnel_problem(out) {
                return Err(Problem::Refused(problem));
            }
        }
        "mieru" => {
            required("username")?;
            required("password")?;
            let unknown = |v: &str| refuse(&format!("Unknown value \"{}\".", v.trim()));
            let transport = s(out, "transport");
            if !one_of(transport, &["TCP", "UDP"]) {
                return Err(unknown(transport));
            }
            let multiplexing = s(out, "multiplexing");
            if !one_of(multiplexing, MIERU_MULTIPLEXING) {
                return Err(unknown(multiplexing));
            }
            if let Some(bad) = string_list(out.get("server_ports"))
                .iter()
                .find(|p| !mieru_port_range_ok(p))
            {
                return Err(refuse(&format!("Not a port range: {bad}")));
            }
            if !mieru_traffic_pattern_ok(s(out, "traffic_pattern")) {
                return Err(refuse("Not valid base64."));
            }
        }
        "snell" => {
            required("psk")?;
            let userkey = s(out, "userkey").len();
            if userkey > 255 {
                return Err(refuse(&format!(
                    "Must be at most 255 bytes; this one is {userkey} bytes."
                )));
            }
            let unknown = |v: &str| refuse(&format!("Unknown value \"{}\".", v.trim()));
            let network = s(out, "network");
            if !one_of(network, &["tcp", "udp"]) {
                return Err(unknown(network));
            }
            if i(out, "version") == 6 {
                let mode = s(out, "mode");
                if !one_of(mode, &["default", "unshaped", "unsafe-raw"]) {
                    return Err(unknown(mode));
                }
            } else {
                let obfs = s(out, "obfs_mode");
                if !one_of(&obfs.to_lowercase(), SNELL_OBFS_MODES) {
                    return Err(unknown(obfs));
                }
            }
        }
        "naive" => {
            if b(out, "quic") {
                let cc = s(out, "quic_congestion_control");
                if !one_of(cc, NAIVE_CONGESTION_CONTROLS) {
                    return Err(refuse(&format!("Unknown value \"{}\".", cc.trim())));
                }
            }
        }
        "vmess" => {
            if s(out, "uuid").trim().is_empty() {
                return Err(refuse("Required."));
            }
        }
        "vless" => {
            if s(out, "uuid").trim().is_empty() {
                return Err(refuse("Required."));
            }
            let tls_on = b(&obj(out, "tls"), "enabled");
            let transport = obj(out, "transport");
            if let Some(problem) = vless_flow_problem(s(out, "flow"), tls_on, s(&transport, "type"))
            {
                return Err(refuse(problem));
            }
        }
        "tuic" => {
            if !is_uuid(s(out, "uuid").trim()) {
                return Err(refuse(
                    "Must be a UUID, for example 123e4567-e89b-12d3-a456-426614174000.",
                ));
            }
        }
        "shadowtls" => {
            let version = i(out, "version");
            if !(0..=3).contains(&version) {
                return Err(refuse("Use ShadowTLS version 1, 2 or 3."));
            }
            if version >= 2 && s(out, "password").is_empty() {
                return Err(refuse(
                    "ShadowTLS v2 and v3 need the password set on the server.",
                ));
            }
        }
        "ssh" => {
            let key = s(out, "private_key").trim();
            if !key.is_empty() && !(key.contains("-----BEGIN ") && key.contains("PRIVATE KEY-----"))
            {
                return Err(refuse(
                    "Not a private key: paste the whole block from -----BEGIN to the PRIVATE KEY----- line.",
                ));
            }
            for host_key in string_list(out.get("host_key")) {
                let fields: Vec<&str> = host_key.split_whitespace().collect();
                let typed = fields.len() >= 2
                    && ssh_key_blob_type(fields[1]).is_some_and(|t| t == fields[0]);
                if !typed {
                    // Checks::SshHostKey also accepts known_hosts lines; that form is not ported.
                    return Err(Problem::Unported("SSH known_hosts host keys".into()));
                }
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(v: Value) -> Obj {
        match entry(&v) {
            Entry::Profile(o) => o.into_json(),
            Entry::Refused(r) => panic!("refused: {r}"),
            Entry::Unported(k, w) => panic!("unported: {k} {w}"),
            Entry::Skip => panic!("skipped"),
        }
    }

    #[test]
    fn ws_early_data_and_host_header() {
        let o = parse(
            json!({"type": "trojan", "tag": "t", "server": "a.b", "server_port": 443, "password": "p",
            "transport": {"type": "websocket", "path": "/ws?ed=2048", "headers": {"Host": ["h1", "h2"]}}}),
        );
        assert_eq!(
            o["transport"],
            json!({"type": "ws", "path": "/ws", "max_early_data": 2048,
                "early_data_header_name": "Sec-WebSocket-Protocol", "headers": {"Host": "h1"}})
        );
    }

    #[test]
    fn refusals_and_skips() {
        assert!(matches!(entry(&json!({})), Entry::Refused(_)));
        assert!(matches!(entry(&json!({"type": "selector"})), Entry::Skip));
        assert!(matches!(
            entry(&json!({"type": "socks", "server_port": 1})),
            Entry::Refused(_)
        ));
        assert!(matches!(
            entry(&json!({"type": "dnstt", "server": "a", "server_port": 1})),
            Entry::Refused(_)
        ));
        assert!(matches!(entry(&json!({"type": "nope"})), Entry::Refused(_)));
    }

    #[test]
    fn pins_and_reality_padding() {
        assert_eq!(
            pins_from_hex(&["e3:b0:c4:42:98:fc:1c:14:9a:fb:f4:c8:99:6f:b9:24:27:ae:41:e4:64:9b:93:4c:a4:95:99:1b:78:52:b8:55".into()]),
            ["47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="]
        );
        assert_eq!(
            import_reality_key("jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0="),
            "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0"
        );
        assert_eq!(
            ports_to_ports(&["1000-2000".into(), "443".into()]),
            ["1000:2000", "443:443"]
        );
    }
}
