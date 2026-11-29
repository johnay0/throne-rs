//! The `ParseDiag` reports of `ParseFromLink` and `ParseFromJson` (importing) for the [`super::validate::ported`]
//! types, in 1.4.5's order. The parsers themselves (`links.rs`, `links2.rs`, `singbox.rs`) decide what is kept;
//! these functions only say what 1.4.5 says about it.

use serde_json::{Map, Value};

use super::rules::{self as v, Empty};
use super::validate::{
    MUX_PROTOCOLS, PACKET_ENCODINGS, SPOOF_METHODS, TUIC_CONGESTION, VMESS_SECURITY,
    cipher_suite_rule, dial_rule, sing_box_fingerprint, tls_curve, tls_version, vless_flow,
};
use super::{accept_optional, active, error, warn};
use crate::tls::LinkQuery;

type Obj = Map<String, Value>;

const DURATION_KEYS: [&str; 2] = ["idle_timeout", "ping_timeout"];

pub(super) fn s<'a>(o: &'a Obj, key: &str) -> &'a str {
    o.get(key).and_then(Value::as_str).unwrap_or_default()
}

pub(super) fn obj(o: &Obj, key: &str) -> Obj {
    o.get(key)
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

pub(crate) fn query_of(link: &str) -> LinkQuery {
    let before_fragment = link.split('#').next().unwrap_or_default();
    LinkQuery::new(before_fragment.split_once('?').map_or("", |(_, q)| q))
}

pub(super) fn scheme_of(link: &str) -> String {
    link.split_once("://")
        .map(|(s, _)| s.to_lowercase())
        .unwrap_or_default()
}

/// `ImportTlsFingerprint`: reports a fingerprint that is dropped.
pub(crate) fn tls_fingerprint(raw: &str, field: &str) {
    let fp = raw.trim();
    if let Some(message) = sing_box_fingerprint(fp)
        && sing_box_fingerprint(&fp.to_lowercase()).is_some()
    {
        accept_optional(field, Some(message), fp);
    }
}

fn cipher_suites(names: &[String], field: &str) {
    for name in names {
        accept_optional(field, cipher_suite_rule(name), name);
    }
}

fn curves(names: &[String], field: &str) {
    for name in names {
        let curve = name.trim();
        if !curve.is_empty() {
            accept_optional(field, tls_curve(curve), curve);
        }
    }
}

/// `splitCipherSuites`.
fn split_suites(value: &str) -> Vec<String> {
    value
        .replace(',', ":")
        .split(':')
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(str::to_owned)
        .collect()
}

/// `certificateSha256FromPcs` with a report field.
fn pins_from_pcs(pcs: &str, field: &str) {
    for value in pcs.split(',').map(str::trim).filter(|x| !x.is_empty()) {
        let hex: String = value.chars().filter(|c| *c != ':').collect();
        if !(hex.len() == 64 && hex.bytes().all(|c| c.is_ascii_hexdigit())) {
            error(
                field,
                "Each pin must be a SHA-256 in hexadecimal (64 characters, colons allowed).",
                value,
            );
        }
    }
}

// ---- links ------------------------------------------------------------------------------------------

/// `DialFields::ParseFromLink`.
pub(crate) fn dial_link(q: &LinkQuery) {
    for key in [
        "connect_timeout",
        "inet4_bind_address",
        "inet6_bind_address",
    ] {
        if let Some(value) = q.get(key) {
            let value = value.trim();
            accept_optional(key, dial_rule(key, value), value);
        }
    }
}

/// `TLS::ParseFromLink` with `uTLS::ParseFromLink` and `Reality::ParseFromLink`.
pub(super) fn tls_link(q: &LinkQuery, scheme: &str, utls_supported: bool) {
    for key in ["tls_min_version", "tls_max_version"] {
        if let Some(version) = q.get(key) {
            let version = version.trim();
            accept_optional(key, tls_version(version), version);
        }
    }
    for key in ["tls_cipher_suites", "cs"] {
        if let Some(value) = q.full(key) {
            cipher_suites(&split_suites(&value), key);
        }
    }
    if let Some(value) = q.get("tls_curve_preferences") {
        let names: Vec<String> = value.split(',').map(str::to_owned).collect();
        curves(&names, "tls_curve_preferences");
    }
    if let Some(pcs) = q.full("pcs") {
        pins_from_pcs(&pcs, "pcs");
    } else if let Some(pins) = q.full("pinSHA256")
        && !matches!(scheme, "hysteria" | "hysteria2" | "hy2")
    {
        pins_from_pcs(&pins, "pinSHA256");
    }
    if let Some(delay) = q.get("tls_fragment_fallback_delay") {
        let delay = delay.trim();
        accept_optional("tls_fragment_fallback_delay", v::duration(delay), delay);
    }
    if let Some(method) = q.get("tls_spoof_method") {
        let method = method.trim();
        accept_optional("tls_spoof_method", v::one_of(method, SPOOF_METHODS), method);
    }
    if utls_supported && let Some(fp) = q.get("fp") {
        tls_fingerprint(&fp, "fp");
    }
    if q.has("pbk") && !q.value("pqv").trim().is_empty() {
        error(
            "pqv",
            "sing-box cannot verify the REALITY ML-DSA-65 key, and ignoring it would weaken the server check. Only VLESS profiles running on Xray support it.",
            "",
        );
    }
    if q.value("security").trim().to_lowercase() == "reality" && !q.has("pbk") {
        error(
            "pbk",
            "REALITY needs the server's public key (43 characters, as printed by xray x25519).",
            "",
        );
    }
}

/// Whether `TLS::ParseFromLink` turns TLS on.
fn tls_link_enabled(q: &LinkQuery) -> bool {
    let security = q.value("security").trim().to_lowercase();
    let off = matches!(security.as_str(), "none" | "false" | "0");
    let mut enabled = matches!(security.as_str(), "tls" | "true" | "1" | "reality");
    let sni = q.get("peer").or_else(|| q.get("sni")).unwrap_or_default();
    if !off && !sni.is_empty() {
        enabled = true;
    }
    enabled
}

/// `Transport::ParseFromLink`.
fn transport_link(q: &LinkQuery) {
    if let Some(value) = q.get("method") {
        let value = value.trim();
        accept_optional("method", v::http_token(value, Empty::Allowed), value);
    }
    if let Some(raw) = q.full("headers")
        && !raw.is_empty()
        && raw.split('|').count() % 2 != 0
    {
        warn(
            "headers",
            "The headers must alternate names and values separated by |, for example User-Agent|curl, so they were ignored.",
            "",
        );
    }
    for key in DURATION_KEYS {
        if let Some(value) = q.get(key) {
            let value = value.trim();
            accept_optional(key, v::duration(value), value);
        }
    }
    read_query_int(q, "max_early_data");
}

/// `ReadQueryInt` with the default range.
pub(super) fn read_query_int(q: &LinkQuery, key: &str) {
    if let Some(text) = q.get(key) {
        let text = text.trim();
        accept_optional(
            key,
            v::int(text, 0, i64::from(i32::MAX), Empty::Allowed),
            text,
        );
    }
}

/// `Multiplex::ParseFromLink` (with `TcpBrutal::ParseFromLink`).
fn multiplex_link(q: &LinkQuery) {
    if let Some(value) = q.get("mux_protocol") {
        let value = value.trim();
        accept_optional("mux_protocol", v::one_of(value, MUX_PROTOCOLS), value);
    }
    for key in [
        "mux_max_connections",
        "mux_min_streams",
        "mux_max_streams",
        "brutal_up_mbps",
        "brutal_down_mbps",
    ] {
        read_query_int(q, key);
    }
}

/// `QUICFields::ParseFromLink`.
pub(super) fn quic_link(q: &LinkQuery) {
    for key in ["quic_idle_timeout", "quic_keep_alive_period"] {
        if let Some(value) = q.get(key) {
            let value = value.trim();
            accept_optional(key, v::duration(value), value);
        }
    }
    for key in [
        "quic_stream_receive_window",
        "quic_connection_receive_window",
    ] {
        if let Some(value) = q.get(key) {
            let value = value.trim();
            accept_optional(key, v::memory_bytes(value, true, Empty::Allowed), value);
        }
    }
    read_query_int(q, "quic_max_concurrent_streams");
    if let Some(value) = q.get("quic_initial_packet_size") {
        let value = value.trim();
        accept_optional(
            "quic_initial_packet_size",
            initial_packet_size(value),
            value,
        );
    }
}

/// `Checks::QuicInitialPacketSize`.
fn initial_packet_size(text: &str) -> v::Check {
    let value = v::to_int(text);
    if text.trim().is_empty()
        || value == Some(0)
        || value.is_some_and(|x| (1200..=1452).contains(&x))
    {
        return None;
    }
    Some("Must be 0 (the default) or from 1200 to 1452.".into())
}

fn socks_version(text: &str) {
    let value = text.trim().to_lowercase();
    if !value.is_empty() && !matches!(value.as_str(), "4" | "4a" | "5") {
        warn(
            "version",
            "Unknown SOCKS version, so SOCKS5 was used. Use 4, 4a or 5.",
            text.trim(),
        );
    }
}

pub(crate) fn packet_encoding(raw: &str) {
    let value = raw.trim();
    if value != "none" && !PACKET_ENCODINGS.contains(&value) {
        warn(
            "packet_encoding",
            "Unknown packet encoding, so none was used. Use packetaddr or xudp.",
            value,
        );
    }
}

pub(crate) fn vmess_security(raw: &str) {
    let value = raw.trim().to_lowercase();
    if !value.is_empty() && !VMESS_SECURITY.contains(&value.as_str()) {
        warn(
            "security",
            "Unknown security, so auto was used. Use auto, none, zero, aes-128-gcm, chacha20-poly1305 or aes-128-cfb.",
            raw.trim(),
        );
    }
}

/// `dropUnusableVlessFlow`.
pub(crate) fn vless_flow_drop(flow: &str, tls_enabled: bool, transport: &str) {
    if flow == "xtls-rprx-vision-udp443" {
        return;
    }
    accept_optional("flow", vless_flow(flow, tls_enabled, transport), flow);
}

pub(crate) fn tuic_congestion(raw: &str) {
    let value = crate::singbox::legacy_combo_value(raw, TUIC_CONGESTION);
    if !value.is_empty() {
        accept_optional(
            "congestion_control",
            v::one_of(&value, TUIC_CONGESTION),
            &value,
        );
    }
}

pub(crate) fn tuic_relay_mode(raw: &str) {
    let mode = crate::singbox::legacy_combo_value(raw, &["native", "quic"]);
    if !matches!(mode.as_str(), "native" | "quic") && !raw.trim().is_empty() {
        accept_optional(
            "udp_relay_mode",
            v::one_of(raw.trim(), &["native", "quic"]),
            raw,
        );
    }
}

fn tuic_heartbeat(raw: &str) {
    let value = raw.trim();
    accept_optional("heartbeat", v::duration(value), value);
}

/// The base64 body of a legacy `ss://` link (either alphabet), decoded.
fn ss_base64(text: &str) -> Option<String> {
    super::rules::decode_base64(text, true)
        .or_else(|| super::rules::decode_base64(text, false))
        .filter(|d| !d.is_empty())
        .map(|d| String::from_utf8_lossy(&d).into_owned())
}

/// `shadowsocks::ParseFromLink`'s userinfo errors; false when 1.4.5 refuses the link there.
fn shadowsocks_link(link: &str) -> bool {
    let before = link.split('#').next().unwrap_or_default();
    let rest = link.split_once("://").map_or("", |(_, r)| r);
    let rest = rest.split('#').next().unwrap_or_default();
    let (userinfo, hostpart) = if before.contains('@') {
        match rest.rsplit_once('@') {
            Some((u, h)) => (u.to_owned(), h.to_owned()),
            None => return true,
        }
    } else {
        let Some(decoded) = ss_base64(rest) else {
            error(
                "userinfo",
                "The link is neither ss://method:password@host:port nor valid base64.",
                "",
            );
            return false;
        };
        match decoded.rsplit_once('@') {
            Some((u, h)) => (u.to_owned(), h.to_owned()),
            None => return true,
        }
    };
    let _ = hostpart;
    if !userinfo.contains(':') {
        let user = percent_encoding::percent_decode_str(&userinfo)
            .decode_utf8_lossy()
            .into_owned();
        let Some(method_password) = ss_base64(&user) else {
            error(
                "userinfo",
                "The method and password are not valid base64.",
                "",
            );
            return false;
        };
        if !method_password.contains(':') {
            error(
                "userinfo",
                "The decoded userinfo must be method:password, for example aes-256-gcm:secret.",
                "",
            );
            return false;
        }
    }
    true
}

/// `ParseFromLink`'s reports for a link of `kind`.
pub(crate) fn link(kind: &str, link: &str) {
    if !active() {
        return;
    }
    let q = query_of(link);
    let scheme = scheme_of(link);
    match kind {
        "socks" => {
            dial_link(&q);
            if let Some(version) = q.get("version") {
                socks_version(&version);
            }
        }
        "http" => {
            dial_link(&q);
            if let Some(raw) = q.get("headers")
                && !raw.is_empty()
                && raw.split(',').count() % 2 != 0
            {
                warn(
                    "headers",
                    "The headers must alternate names and values separated by commas, for example User-Agent,curl, so they were ignored.",
                    "",
                );
            }
            if scheme == "https" || q.value("security") == "tls" {
                tls_link(&q, &scheme, true);
            }
        }
        "shadowsocks" => {
            if shadowsocks_link(link) {
                dial_link(&q);
                multiplex_link(&q);
            }
        }
        "trojan" => {
            dial_link(&q);
            tls_link(&q, &scheme, true);
            if !tls_link_enabled(&q) && q.value("security").trim().is_empty() {
                warn(
                    "security",
                    "The link sets neither security nor sni, so the profile connects without TLS, which most Trojan servers refuse.",
                    "",
                );
            }
            transport_link(&q);
            multiplex_link(&q);
        }
        "vless" => {
            dial_link(&q);
            transport_link(&q);
            tls_link(&q, &scheme, true);
            let encoding = q.value("packetEncoding");
            if !encoding.is_empty() {
                packet_encoding(&encoding);
            }
            multiplex_link(&q);
            let mut flow = q.value("flow").trim().to_lowercase();
            if flow == "none" {
                flow.clear();
            }
            let transport = link_transport_type(&q);
            vless_flow_drop(&flow, tls_link_enabled(&q), &transport);
        }
        "vmess" => vmess_link(link, &q),
        "tuic" => {
            dial_link(&q);
            if let Some(cc) = q.get("congestion_control") {
                tuic_congestion(&cc);
            }
            if let Some(mode) = q.get("udp_relay_mode") {
                tuic_relay_mode(&mode);
            }
            if let Some(hb) = q.get("heartbeat") {
                tuic_heartbeat(&hb);
            }
            tls_link(&q, &scheme, false);
            quic_link(&q);
        }
        "anytls" => {
            dial_link(&q);
            for key in ["idle_session_check_interval", "idle_session_timeout"] {
                if let Some(value) = q.get(key) {
                    let value = value.trim();
                    accept_optional(key, v::duration(value), value);
                }
            }
            if let Some(value) = q.get("min_idle_session") {
                let value = value.trim();
                accept_optional(
                    "min_idle_session",
                    v::int(value, 0, i64::from(i32::MAX), Empty::Allowed),
                    value,
                );
            }
            tls_link(&q, &scheme, true);
        }
        "shadowtls" => {
            dial_link(&q);
            let raw = q.value("version");
            let raw = raw.trim();
            if !raw.is_empty() && !v::to_int(raw).is_some_and(|x| (0..=3).contains(&x)) {
                error("version", "The version must be 1, 2 or 3.", raw);
                return;
            }
            tls_link(&q, &scheme, true);
        }
        _ => super::parse_ext::link(kind, link, &q, &scheme),
    }
}

/// The transport type `Transport::ParseFromLink` stores.
fn link_transport_type(q: &LinkQuery) -> String {
    let mut t = q.value("type").trim().to_lowercase();
    if t == "websocket" {
        t = "ws".into();
    }
    let raw_http = (t.is_empty() || t == "tcp" || t == "raw") && q.value("headerType") == "http";
    if q.has("type") && t == "raw" {
        t = "tcp".into();
    }
    if raw_http || t == "h2" {
        t = "http".into();
    }
    if !q.has("type") && !raw_http {
        t.clear();
    }
    t
}

/// `vmess::ParseFromLink`: the v2rayN JSON form, else the standard URL.
fn vmess_link(link: &str, q: &LinkQuery) {
    let payload = link
        .split_once("vmess://")
        .map_or("", |(_, r)| r)
        .split('#')
        .next()
        .unwrap_or_default();
    if let Some(decoded) = ss_base64(payload)
        && let Ok(Value::Object(o)) = serde_json::from_str::<Value>(&decoded)
        && !o.is_empty()
    {
        let scy = s(&o, "scy");
        if !scy.is_empty() {
            vmess_security(scy);
        }
        let tls = s(&o, "tls").trim();
        if !tls.is_empty() && !tls.eq_ignore_ascii_case("tls") && !tls.eq_ignore_ascii_case("none")
        {
            error(
                "tls",
                "Unsupported TLS mode; a VMess link can use only tls or none.",
                tls,
            );
        }
        if tls.eq_ignore_ascii_case("tls") {
            let fp = s(&o, "fp");
            if !fp.trim().is_empty() {
                tls_fingerprint(fp, "fp");
            }
            cipher_suites(&split_suites(s(&o, "cs")), "cs");
        }
        let extra = s(&o, "throneExtra");
        if !extra.is_empty() {
            let eq = LinkQuery::new(extra);
            transport_link(&eq);
            multiplex_link(&eq);
            if tls.eq_ignore_ascii_case("tls") {
                tls_link(&eq, "vmess", true);
            }
            dial_link(&eq);
            if let Some(enc) = eq.get("packetEncoding") {
                packet_encoding(&enc);
            }
        }
        return;
    }
    dial_link(q);
    vmess_security(&q.value("encryption"));
    transport_link(q);
    tls_link(q, "vmess", true);
    multiplex_link(q);
    if let Some(enc) = q.get("packetEncoding") {
        packet_encoding(&enc);
    }
}

// ---- sing-box JSON ----------------------------------------------------------------------------------

/// `JsonStringList`'s reports.
pub(crate) fn json_string_list(o: &Obj, key: &str, field: &str) -> Vec<String> {
    match o.get(key) {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(t)) => vec![t.clone()],
        Some(Value::Array(a)) => {
            if a.iter().any(|x| !x.is_string()) {
                warn(field, "List items that are not text were ignored.", "");
            }
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        }
        Some(_) => {
            warn(
                field,
                "Expected text or a list of text, so the value was ignored.",
                "",
            );
            Vec::new()
        }
    }
}

/// `DialFields::ParseFromJson` (importing).
pub(crate) fn dial_json(o: &Obj) {
    for key in [
        "connect_timeout",
        "inet4_bind_address",
        "inet6_bind_address",
    ] {
        if o.contains_key(key) {
            let value = s(o, key).trim();
            accept_optional(key, dial_rule(key, value), value);
        }
    }
    let mut dropped: Vec<String> = Vec::new();
    for key in o.keys() {
        let lower = key.to_lowercase();
        if lower == "detour" || lower == "tls_fragment" {
            dropped.push(lower);
        }
    }
    if !dropped.is_empty() {
        let mut message = format!(
            "These dial options are not supported and were ignored: {}.",
            dropped.join(", ")
        );
        if dropped.iter().any(|d| d == "detour") {
            message += " To reach this server through another one, build a chain profile instead of a detour.";
        }
        warn("", message, "");
    }
}

/// `TLS::ParseFromJson` (importing).
pub(super) fn tls_json(t: &Obj, utls_supported: bool) {
    if t.is_empty() {
        return;
    }
    if t.contains_key("alpn") {
        json_string_list(t, "alpn", "tls.alpn");
    }
    for key in ["min_version", "max_version"] {
        if t.contains_key(key) {
            let version = s(t, key).trim();
            accept_optional(&format!("tls.{key}"), tls_version(version), version);
        }
    }
    if t.contains_key("cipher_suites") {
        let names = json_string_list(t, "cipher_suites", "tls.cipher_suites");
        cipher_suites(&names, "tls.cipher_suites");
    }
    if t.contains_key("curve_preferences") {
        let names = json_string_list(t, "curve_preferences", "tls.curve_preferences");
        curves(&names, "tls.curve_preferences");
    }
    if t.contains_key("certificate") {
        json_string_list(t, "certificate", "tls.certificate");
    }
    for key in ["certificate_sha256", "certificate_public_key_sha256"] {
        if t.contains_key(key) {
            json_string_list(t, key, &format!("tls.{key}"));
        }
    }
    for key in ["client_certificate", "client_key"] {
        if t.contains_key(key) {
            json_string_list(t, key, &format!("tls.{key}"));
        }
    }
    if t.contains_key("fragment_fallback_delay") {
        let delay = s(t, "fragment_fallback_delay").trim();
        accept_optional("tls.fragment_fallback_delay", v::duration(delay), delay);
    }
    if t.contains_key("spoof_method") {
        let method = s(t, "spoof_method").trim();
        accept_optional("tls.spoof_method", v::one_of(method, SPOOF_METHODS), method);
    }
    let ech = obj(t, "ech");
    if !ech.is_empty() && ech.contains_key("config") {
        json_string_list(&ech, "config", "tls.ech.config");
    }
    let utls = obj(t, "utls");
    if utls_supported && !utls.is_empty() && utls.contains_key("fingerprint") {
        tls_fingerprint(s(&utls, "fingerprint"), "tls.utls.fingerprint");
    }
}

/// `Transport::ParseFromJson` (importing).
fn transport_json(t: &Obj) {
    if t.is_empty() {
        return;
    }
    if t.contains_key("method") {
        let value = s(t, "method").trim();
        accept_optional(
            "transport.method",
            v::http_token(value, Empty::Allowed),
            value,
        );
    }
    for key in DURATION_KEYS {
        if t.contains_key(key) {
            let value = s(t, key).trim();
            accept_optional(&format!("transport.{key}"), v::duration(value), value);
        }
    }
}

/// `Multiplex::ParseFromJson` (importing).
fn multiplex_json(m: &Obj) {
    if m.contains_key("protocol") {
        let value = s(m, "protocol");
        accept_optional("multiplex.protocol", v::one_of(value, MUX_PROTOCOLS), value);
    }
}

/// `QUICFields::ParseFromJson` (importing) on the top-level keys.
pub(super) fn quic_json(o: &Obj) {
    for key in ["idle_timeout", "keep_alive_period"] {
        if o.contains_key(key) {
            let value = s(o, key).trim();
            accept_optional(key, v::duration(value), value);
        }
    }
    for key in ["stream_receive_window", "connection_receive_window"] {
        if let Some(raw) = o.get(key) {
            let value = match raw {
                Value::Number(n) => n.to_string(),
                Value::String(t) => t.trim().to_owned(),
                _ => String::new(),
            };
            accept_optional(key, v::memory_bytes(&value, true, Empty::Allowed), &value);
        }
    }
    if let Some(size) = o.get("initial_packet_size") {
        let value = size
            .as_f64()
            .filter(|f| f.fract() == 0.0)
            .map_or(0, |f| f as i64)
            .to_string();
        accept_optional("initial_packet_size", initial_packet_size(&value), &value);
    }
}

/// `ParseFromJson`'s reports (importing) for a sing-box outbound of `kind`.
pub(crate) fn json(kind: &str, o: &Obj) {
    if !active() {
        return;
    }
    dial_json(o);
    let tls_supported = kind != "tuic";
    match kind {
        "socks" => {
            if o.contains_key("version") {
                let text = match o.get("version") {
                    Some(Value::String(t)) => t.clone(),
                    Some(Value::Number(n)) => n.to_string(),
                    Some(Value::Bool(b)) => b.to_string(),
                    _ => String::new(),
                };
                socks_version(&text);
            }
        }
        "http" => tls_json(&obj(o, "tls"), true),
        "shadowsocks" => multiplex_json(&obj(o, "multiplex")),
        "trojan" => {
            tls_json(&obj(o, "tls"), true);
            transport_json(&obj(o, "transport"));
            multiplex_json(&obj(o, "multiplex"));
        }
        "vless" | "vmess" => {
            tls_json(&obj(o, "tls"), true);
            transport_json(&obj(o, "transport"));
            multiplex_json(&obj(o, "multiplex"));
            if kind == "vmess" {
                vmess_security(s(o, "security"));
                packet_encoding(s(o, "packet_encoding"));
            } else {
                let mut flow = s(o, "flow").trim().to_lowercase();
                if flow == "none" {
                    flow.clear();
                }
                packet_encoding(s(o, "packet_encoding"));
                let tls = obj(o, "tls");
                let tls_on = tls.get("enabled").and_then(Value::as_bool).unwrap_or(false);
                let mut transport = s(&obj(o, "transport"), "type").trim().to_lowercase();
                if transport == "websocket" {
                    transport = "ws".into();
                }
                vless_flow_drop(&flow, tls_on, &transport);
            }
        }
        "tuic" => {
            if o.contains_key("congestion_control") {
                tuic_congestion(s(o, "congestion_control"));
            }
            if o.contains_key("udp_relay_mode") {
                tuic_relay_mode(s(o, "udp_relay_mode"));
            }
            if o.contains_key("heartbeat") {
                tuic_heartbeat(s(o, "heartbeat"));
            }
            tls_json(&obj(o, "tls"), tls_supported);
            quic_json(o);
        }
        "anytls" => {
            for key in ["idle_session_check_interval", "idle_session_timeout"] {
                if o.contains_key(key) {
                    let value = s(o, key).trim();
                    accept_optional(key, v::duration(value), value);
                }
            }
            tls_json(&obj(o, "tls"), true);
        }
        "shadowtls" => tls_json(&obj(o, "tls"), true),
        _ => super::parse_ext::json(kind, o),
    }
}
