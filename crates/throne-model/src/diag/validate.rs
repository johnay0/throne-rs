//! `outbound::Validate` and the per-type overrides (`src/configs/outbounds/*.cpp`, `src/configs/common/*.cpp`)
//! as issue lists, run on a bean in its stored (`outbound_json`) shape.
//!
//! Only the types in [`ported`] are covered; the others keep their first-error checks and say so through
//! [`super::note_type`].

use std::cell::RefCell;

use serde_json::{Map, Value};

use super::rules::{self as v, Check, Empty, Split};
use super::{Issue, Severity};
use crate::route_edit::checks::Family;

type Obj = Map<String, Value>;

/// Profile types whose `ParseFromJson`/`ParseFromLink` diagnostics and `Validate` throne-rs reports in full.
pub fn ported(profile_type: &str) -> bool {
    matches!(
        profile_type,
        "socks"
            | "http"
            | "shadowsocks"
            | "trojan"
            | "vmess"
            | "vless"
            | "anytls"
            | "tuic"
            | "shadowtls"
            | "chain"
            | "hysteria"
            | "wireguard"
            | "ssh"
            | "naive"
            | "mieru"
            | "snell"
            | "masque"
            | "trusttunnel"
            | "dnstt"
            | "masterdns"
            | "openvpn"
            | "openconnect"
            | "xrayvless"
            | "custom"
    )
}

/// The settings `Validate` reads.
#[derive(Debug, Clone, Default)]
pub struct Env {
    pub fragment_default_on: bool,
    pub fragment_custom: bool,
    pub utls_fingerprint: String,
}

impl Env {
    pub fn from_settings(s: &crate::Settings) -> Self {
        Self {
            fragment_default_on: s.fragment_default_on,
            fragment_custom: s.fragment_implementation == "custom",
            utls_fingerprint: s.utls_fingerprint.clone(),
        }
    }
}

thread_local! {
    static ENV: RefCell<Env> = RefCell::new(Env::default());
}

/// Runs `f` with `env` as the settings `Validate` reads on this thread.
pub fn with_env<R>(env: Env, f: impl FnOnce() -> R) -> R {
    let previous = ENV.with(|e| std::mem::replace(&mut *e.borrow_mut(), env));
    let result = f();
    ENV.with(|e| *e.borrow_mut() = previous);
    result
}

pub(crate) fn env() -> Env {
    ENV.with(|e| e.borrow().clone())
}

// ---- stored-JSON reading ----------------------------------------------------------------------------

pub(super) fn s<'a>(o: &'a Obj, key: &str) -> &'a str {
    o.get(key).and_then(Value::as_str).unwrap_or_default()
}

pub(super) fn b(o: &Obj, key: &str) -> bool {
    o.get(key).and_then(Value::as_bool).unwrap_or(false)
}

pub(super) fn i(o: &Obj, key: &str) -> i64 {
    o.get(key).and_then(Value::as_i64).unwrap_or(0)
}

pub(super) fn obj(o: &Obj, key: &str) -> Obj {
    o.get(key)
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

pub(super) fn list(o: &Obj, key: &str) -> Vec<String> {
    match o.get(key) {
        Some(Value::String(t)) => vec![t.clone()],
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_owned))
            .collect(),
        _ => Vec::new(),
    }
}

pub(super) struct Out(pub(super) Vec<Issue>);

impl Out {
    pub(super) fn add(&mut self, severity: Severity, field: &str, message: Check, value: &str) {
        if let Some(m) = message {
            self.0.push(Issue::new(severity, field, m, value));
        }
    }
    pub(super) fn err(&mut self, field: &str, message: Check, value: &str) {
        self.add(Severity::Error, field, message, value);
    }
    pub(super) fn warn(&mut self, field: &str, message: Check, value: &str) {
        self.add(Severity::Warning, field, message, value);
    }
}

/// What `outbound::Validate` needs to know about a type.
struct Traits {
    has_tls: bool,
    must_tls: bool,
    limited_tls: bool,
    utls_supported: bool,
    has_transport: bool,
    has_quic: bool,
    has_mux: bool,
    server_endpoint: bool,
    port_optional: bool,
    address_optional: bool,
}

fn traits(kind: &str, o: &Obj) -> Traits {
    let mut t = Traits {
        has_tls: false,
        must_tls: false,
        limited_tls: false,
        utls_supported: true,
        has_transport: false,
        has_quic: false,
        has_mux: false,
        server_endpoint: true,
        port_optional: false,
        address_optional: false,
    };
    match kind {
        "http" => t.has_tls = true,
        "trojan" | "vless" | "vmess" => {
            t.has_tls = true;
            t.has_mux = true;
            t.has_transport = true;
        }
        "shadowsocks" => t.has_mux = true,
        "anytls" | "shadowtls" => {
            t.has_tls = true;
            t.must_tls = true;
        }
        "tuic" => {
            t.has_tls = true;
            t.must_tls = true;
            t.has_quic = true;
            t.utls_supported = false;
        }
        "chain" | "tailscale" | "dnstt" | "masterdns" | "autoselector" | "custom" | "direct"
        | "extracore" => t.server_endpoint = false,
        "hysteria" | "hysteria2" => {
            t.has_tls = true;
            t.must_tls = true;
            t.has_quic = true;
            t.utls_supported = false;
            let realm = kind == "hysteria2" && o.get("realm").is_some_and(Value::is_object);
            t.port_optional = realm || !list(o, "server_ports").is_empty();
            t.address_optional = realm;
        }
        "naive" => {
            t.has_tls = true;
            t.must_tls = true;
            t.limited_tls = true;
            t.utls_supported = false;
        }
        "masque" => {
            t.has_tls = true;
            t.must_tls = true;
            t.has_quic = true;
            t.port_optional = true;
        }
        "trusttunnel" => {
            t.has_tls = true;
            t.must_tls = true;
        }
        "ssh" | "openconnect" => t.port_optional = true,
        "mieru" => t.port_optional = super::validate_ext::mieru_port_optional(o),
        "openvpn" => {
            let servers = super::validate_ext::openvpn_has_servers(o);
            t.port_optional = servers;
            t.address_optional = servers;
        }
        _ => {}
    }
    t
}

/// `GetAddress()` / `GetPort()`: WireGuard dials its peer.
fn endpoint(kind: &str, o: &Obj) -> (String, i64) {
    if kind == "wireguard" {
        let peer = o
            .get("peers")
            .and_then(Value::as_array)
            .and_then(|p| p.first())
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        return (s(&peer, "address").to_owned(), i(&peer, "port"));
    }
    (s(o, "server").to_owned(), i(o, "server_port"))
}

// ---- Checks shared by the common blocks ----------------------------------------------------------------

/// `Checks::ServerName`.
pub(crate) fn server_name(text: &str) -> Check {
    let message = v::host(text, Empty::Allowed)?;
    if v::host_port(text, true, Empty::Required).is_none() {
        return Some("Enter only the domain name, without a port.".into());
    }
    Some(message)
}

/// `Checks::HostHeader`.
fn host_header(text: &str, allow_list: bool) -> Check {
    let rule = |item: &str| v::host_port(item, false, Empty::Required);
    if allow_list {
        return v::each_item(text, Split::Comma, rule, Empty::Allowed, true);
    }
    if text.trim().is_empty() {
        None
    } else {
        rule(text)
    }
}

/// `tlsPemBlocks`: (label, body ok) per block, and whether text follows the last block.
fn pem_blocks(lines: &[String]) -> (Vec<(String, bool)>, bool) {
    let mut blocks = Vec::new();
    let mut trailing = false;
    let (mut label, mut body, mut inside) = (String::new(), String::new(), false);
    for raw in lines.join("\n").split('\n') {
        let line = raw.trim();
        if !inside {
            if line.starts_with("-----BEGIN ")
                && line.ends_with("-----")
                && line.chars().count() > 16
            {
                let c: Vec<char> = line.chars().collect();
                label = c[11..c.len() - 5].iter().collect();
                body.clear();
                inside = true;
            } else if !blocks.is_empty() && !line.is_empty() {
                trailing = true;
            }
            continue;
        }
        if line == format!("-----END {label}-----") {
            blocks.push((label.clone(), v::base64(&body, Empty::Allowed).is_none()));
            inside = false;
        } else if !line.contains(':') {
            body += line;
        }
    }
    (blocks, trailing)
}

fn has_text(lines: &[String]) -> bool {
    lines.iter().any(|l| !l.trim().is_empty())
}

fn pem_certificates(lines: &[String]) -> Check {
    if !has_text(lines) {
        return None;
    }
    let (blocks, _) = pem_blocks(lines);
    if blocks.iter().any(|(l, ok)| l == "CERTIFICATE" && *ok) {
        return None;
    }
    Some("Paste the certificate as PEM text, starting with -----BEGIN CERTIFICATE-----.".into())
}

fn pem_private_key(lines: &[String]) -> Check {
    if !has_text(lines) {
        return None;
    }
    let (blocks, _) = pem_blocks(lines);
    let key = blocks
        .iter()
        .find(|(l, _)| l == "PRIVATE KEY" || l.ends_with(" PRIVATE KEY"));
    if key.is_some_and(|(_, ok)| *ok) {
        return None;
    }
    Some("Paste the private key as PEM text, starting with -----BEGIN PRIVATE KEY-----.".into())
}

fn ech_config(lines: &[String]) -> Check {
    if !has_text(lines) {
        return None;
    }
    let (blocks, trailing) = pem_blocks(lines);
    if blocks.len() == 1 && blocks[0].0 == "ECH CONFIGS" && blocks[0].1 && !trailing {
        return None;
    }
    Some("Paste the ECH config list as base64, or as one -----BEGIN ECH CONFIGS----- block.".into())
}

/// `certificateSha256FromPcs(pin).size() == 1`.
fn single_hex_pin(pin: &str) -> bool {
    pin.split(',')
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .filter(|x| {
            let hex: String = x.chars().filter(|c| *c != ':').collect();
            hex.len() == 64 && hex.bytes().all(|c| c.is_ascii_hexdigit())
        })
        .count()
        == 1
}

fn certificate_pins(pins: &[String]) -> Check {
    let rule = |pin: &str| {
        if single_hex_pin(pin) {
            return Some(
                "This is a hexadecimal SHA-256; write it in base64 (44 characters ending in =)."
                    .to_owned(),
            );
        }
        v::base64_key(pin, 32, false, true, Empty::Required)
    };
    v::each_item(&pins.join("\n"), Split::Newline, rule, Empty::Allowed, true)
}

pub(crate) const TLS_SECURE_SUITES: &[&str] = &[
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

pub(crate) const TLS_INSECURE_SUITES: &[&str] = &[
    "TLS_RSA_WITH_RC4_128_SHA",
    "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    "TLS_RSA_WITH_AES_128_CBC_SHA",
    "TLS_RSA_WITH_AES_256_CBC_SHA",
    "TLS_RSA_WITH_AES_128_CBC_SHA256",
    "TLS_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
    "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
    "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
];

/// `tlsCipherSuiteRule`.
pub(crate) fn cipher_suite_rule(name: &str) -> Check {
    if TLS_SECURE_SUITES.contains(&name) {
        return None;
    }
    if TLS_INSECURE_SUITES.contains(&name) {
        return Some("sing-box refuses this suite because Go lists it as insecure (CBC-SHA256, RC4, 3DES and RSA key exchange); only VLESS profiles running on Xray can use it.".into());
    }
    Some("Unknown cipher suite. Use Go's names, for example TLS_AES_128_GCM_SHA256.".into())
}

pub(crate) const SING_BOX_FINGERPRINTS: &[&str] = &[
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

/// `Checks::SingBoxFingerprint`.
pub(crate) fn sing_box_fingerprint(fp: &str) -> Check {
    let t = fp.trim();
    if SING_BOX_FINGERPRINTS.contains(&t) {
        return None;
    }
    Some(format!(
        "Unknown fingerprint \"{t}\". Use chrome, firefox, safari, ios, android, edge, 360, qq, random, randomized or unsafe."
    ))
}

pub(crate) fn tls_version(version: &str) -> Check {
    v::one_of(version, &["1.0", "1.1", "1.2", "1.3"])
}

pub(crate) fn tls_curve(curve: &str) -> Check {
    v::one_of_cs(
        curve,
        &["P256", "P384", "P521", "X25519", "X25519MLKEM768"],
        Empty::Allowed,
        false,
    )
}

pub(crate) const SPOOF_METHODS: &[&str] = &[
    "",
    "wrong-sequence",
    "wrong-checksum",
    "wrong-ack",
    "wrong-md5",
    "wrong-timestamp",
];

/// `Checks::RealityPublicKey`.
pub(crate) fn reality_public_key(key: &str, required: bool) -> Check {
    let t = key.trim();
    if t.is_empty() {
        return required.then(|| {
            "REALITY needs the server's public key (43 characters, as printed by xray x25519)."
                .into()
        });
    }
    let message = v::base64_key(t, 32, true, false, Empty::Required)?;
    let unpadded = t.trim_end_matches('=');
    if unpadded != t && v::base64_key(unpadded, 32, true, false, Empty::Required).is_none() {
        return Some("Remove the trailing = padding.".into());
    }
    Some(message)
}

/// `Checks::SpoofServerName`.
fn spoof_server_name(spoof: &str, server_name: &str, disable_sni: bool) -> Check {
    let fake = spoof.trim();
    if fake.is_empty() {
        return None;
    }
    if disable_sni {
        return Some(
            "TLS spoof needs an SNI. Turn off Disable SNI, or set TLS Spoof to Off.".into(),
        );
    }
    let mut name = server_name.trim();
    if name.starts_with('[') && name.ends_with(']') {
        name = &name[1..name.len() - 1];
    }
    if name.is_empty() || v::ip(name, Family::Any, Empty::Required).is_none() {
        return Some(
            "TLS spoof needs a domain name as the SNI. Enter one in SNI, or set TLS Spoof to Off."
                .into(),
        );
    }
    if fake.to_lowercase() == name.to_lowercase() {
        return Some("The spoof SNI must differ from the real SNI.".into());
    }
    None
}

/// `TLS::Validate` on the stored `tls` object.
fn tls(out: &mut Out, t: &Obj, server_address: &str, limited: bool, utls_supported: bool) {
    let name = s(t, "server_name");
    out.warn("tls.server_name", server_name(name), name);
    out.err(
        "tls.certificate",
        pem_certificates(&list(t, "certificate")),
        "",
    );
    let ech = obj(t, "ech");
    if b(&ech, "enabled") {
        out.err("tls.ech.config", ech_config(&list(&ech, "config")), "");
        let q = s(&ech, "query_server_name");
        out.warn("tls.ech.query_server_name", v::host(q, Empty::Allowed), q);
    }
    if limited {
        return;
    }
    let (min, max) = (s(t, "min_version"), s(t, "max_version"));
    out.err("tls.min_version", tls_version(min), min);
    out.err("tls.max_version", tls_version(max), max);
    let (lo, hi) = (min.trim(), max.trim());
    if !lo.is_empty()
        && !hi.is_empty()
        && tls_version(lo).is_none()
        && tls_version(hi).is_none()
        && lo > hi
    {
        out.err(
            "tls.max_version",
            Some("The minimum TLS version is above the maximum.".into()),
            "",
        );
    }
    let suites = list(t, "cipher_suites").join(",").replace(':', ",");
    out.err(
        "tls.cipher_suites",
        v::each_item(
            &suites,
            Split::Comma,
            cipher_suite_rule,
            Empty::Allowed,
            true,
        ),
        "",
    );
    out.err(
        "tls.curve_preferences",
        v::each_item(
            &list(t, "curve_preferences").join(","),
            Split::Comma,
            tls_curve,
            Empty::Allowed,
            true,
        ),
        "",
    );
    let utls = obj(t, "utls");
    let fp = s(&utls, "fingerprint");
    if utls_supported && b(&utls, "enabled") {
        out.err("tls.utls.fingerprint", sing_box_fingerprint(fp), fp);
    }
    let pins = list(t, "certificate_sha256");
    let key_pins = list(t, "certificate_public_key_sha256");
    out.err("tls.certificate_sha256", certificate_pins(&pins), "");
    out.err(
        "tls.certificate_public_key_sha256",
        certificate_pins(&key_pins),
        "",
    );
    if (has_text(&pins) || has_text(&key_pins))
        && (has_text(&list(t, "certificate")) || !s(t, "certificate_path").is_empty())
    {
        out.err("tls.certificate_sha256", Some("A custom certificate cannot be combined with certificate pins; keep only one of them.".into()), "");
    }
    let client_cert = list(t, "client_certificate");
    let client_key = list(t, "client_key");
    out.err("tls.client_certificate", pem_certificates(&client_cert), "");
    out.err("tls.client_key", pem_private_key(&client_key), "");
    let has_cert = has_text(&client_cert) || !s(t, "client_certificate_path").is_empty();
    let has_key = has_text(&client_key) || !s(t, "client_key_path").is_empty();
    if has_cert != has_key {
        out.err(
            "tls.client_key",
            Some("Set the client certificate and the client key together.".into()),
            "",
        );
    }
    let e = env();
    let fragment_on = match t.get("fragment") {
        Some(f) => f.as_bool().unwrap_or(false),
        None => e.fragment_default_on,
    };
    let tls_fragment = fragment_on && !e.fragment_custom;
    if tls_fragment {
        let delay = s(t, "fragment_fallback_delay");
        out.err("tls.fragment_fallback_delay", v::duration(delay), delay);
    }
    let spoof = s(t, "spoof");
    let spoof_off = t.contains_key("spoof_enabled") && !b(t, "spoof_enabled");
    let own_spoof = if !spoof.trim().is_empty() && !spoof_off {
        spoof.trim()
    } else {
        ""
    };
    if !own_spoof.is_empty() {
        let method = s(t, "spoof_method");
        out.err("tls.spoof_method", v::one_of(method, SPOOF_METHODS), method);
    }
    let reality = obj(t, "reality");
    let reality_on = b(&reality, "enabled") || !s(&reality, "public_key").is_empty();
    if reality_on {
        out.err(
            "tls.reality.public_key",
            reality_public_key(s(&reality, "public_key"), true),
            "",
        );
        out.err(
            "tls.reality.short_id",
            v::hex(s(&reality, "short_id"), 0, 16, true, Empty::Allowed),
            "",
        );
        let conflict = if b(&ech, "enabled") {
            Some(
                "Reality cannot be combined with ECH. Turn off ECH in Advanced, or clear the Reality public key.",
            )
        } else if b(t, "disable_sni") && !b(t, "insecure") {
            Some("Reality cannot be used with Disable SNI. Turn off Disable SNI in Advanced.")
        } else if !own_spoof.is_empty() {
            Some("Reality cannot be combined with TLS spoof. Set TLS Spoof to Off in Advanced.")
        } else {
            None
        };
        out.err("tls.reality", conflict.map(str::to_owned), "");
    } else {
        let sni = if name.is_empty() {
            server_address
        } else {
            name
        };
        out.err(
            "tls.spoof",
            spoof_server_name(own_spoof, sni, b(t, "disable_sni")),
            own_spoof,
        );
    }
    let utls_built = utls_supported && {
        let mut fingerprint = if b(&utls, "enabled") { fp } else { "" }.to_owned();
        if fingerprint.is_empty() {
            fingerprint = e.utls_fingerprint.clone();
        }
        !fingerprint.is_empty() && fingerprint != "unsafe"
    };
    let utls_on = reality_on || utls_built;
    if !own_spoof.is_empty() && utls_on && (tls_fragment || b(t, "record_fragment")) {
        out.warn("tls.spoof", Some("TLS spoof is skipped while TLS fragment or record fragment is on with a uTLS fingerprint.".into()), "");
    }
}

const SING_BOX_TRANSPORTS: &[&str] = &["tcp", "ws", "httpupgrade", "http", "grpc", "quic"];

/// `Transport::Validate`.
fn transport(out: &mut Out, t: &Obj, tls_on: bool, utls: bool, reality: bool) {
    let kind = s(t, "type");
    let host = match kind {
        "ws" => {
            let headers = obj(t, "headers");
            match headers.get("Host") {
                Some(Value::String(h)) => h.clone(),
                Some(Value::Array(a)) => a
                    .iter()
                    .find_map(|x| x.as_str().map(str::to_owned))
                    .unwrap_or_default(),
                _ => s(t, "host").to_owned(),
            }
        }
        _ => match t.get("host") {
            Some(Value::Array(a)) => a
                .iter()
                .map(|x| x.as_str().unwrap_or_default())
                .collect::<Vec<_>>()
                .join(","),
            _ => s(t, "host").to_owned(),
        },
    };
    let trimmed = kind.trim();
    if !trimmed.is_empty() && !SING_BOX_TRANSPORTS.contains(&trimmed) {
        out.err("transport.type", Some(format!("sing-box does not support the transport \"{trimmed}\". Use ws, httpupgrade, http, grpc or quic.")), kind);
    }
    if matches!(kind, "http" | "ws" | "httpupgrade") {
        out.warn("transport.host", host_header(&host, kind == "http"), &host);
    }
    if kind == "http" {
        let method = s(t, "method");
        out.warn(
            "transport.method",
            v::http_token(method, Empty::Allowed),
            method,
        );
    }
    if matches!(kind, "http" | "grpc") {
        for key in ["idle_timeout", "ping_timeout"] {
            let value = s(t, key);
            out.err(&format!("transport.{key}"), v::duration(value), value);
        }
    }
    if kind == "quic" {
        let problem = if !tls_on {
            Some("The QUIC transport needs TLS. Set Security to tls.")
        } else if reality {
            Some(
                "Reality does not work with the QUIC transport. Clear the Reality key, or choose another transport.",
            )
        } else {
            None
        };
        out.err("transport.type", problem.map(str::to_owned), "");
        if tls_on && !reality && utls {
            out.warn(
                "tls.utls.fingerprint",
                Some("uTLS is not used with the QUIC transport.".into()),
                "",
            );
        }
    }
}

/// `QUICFields::Validate` (top-level keys).
fn quic(out: &mut Out, o: &Obj) {
    for key in ["idle_timeout", "keep_alive_period"] {
        let value = s(o, key);
        out.err(key, v::duration(value), value);
    }
    for key in ["stream_receive_window", "connection_receive_window"] {
        let value = match o.get(key) {
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::String(t)) => t.clone(),
            _ => String::new(),
        };
        out.err(key, v::memory_bytes(&value, true, Empty::Allowed), &value);
    }
    let size = i(o, "initial_packet_size");
    if size != 0 && !(1200..=1452).contains(&size) {
        let text = size.to_string();
        out.err(
            "initial_packet_size",
            Some("Must be 0 (the default) or from 1200 to 1452.".into()),
            &text,
        );
    }
}

pub(crate) const MUX_PROTOCOLS: &[&str] = &["smux", "yamux", "h2mux"];

/// `Multiplex::Validate`.
fn multiplex(out: &mut Out, m: &Obj) {
    let brutal = obj(m, "brutal");
    let brutal_on = b(&brutal, "enabled");
    let specified = m.contains_key("enabled");
    let own = !s(m, "protocol").is_empty()
        || i(m, "max_connections") > 0
        || i(m, "min_streams") > 0
        || i(m, "max_streams") > 0
        || b(m, "padding")
        || brutal_on;
    let custom = specified && b(m, "enabled") && own;
    if brutal_on && !custom {
        out.warn(
            "multiplex.brutal",
            Some("TCP Brutal only works with a custom multiplex. Set Multiplex to Custom.".into()),
            "",
        );
    }
    if !custom {
        return;
    }
    let protocol = s(m, "protocol");
    out.err(
        "multiplex.protocol",
        v::one_of(protocol, MUX_PROTOCOLS),
        protocol,
    );
    if brutal_on && (i(&brutal, "up_mbps") <= 0 || i(&brutal, "down_mbps") <= 0) {
        out.warn(
            "multiplex.brutal",
            Some("TCP Brutal needs both speeds; a missing one is sent as 1 Mbps.".into()),
            "",
        );
    }
}

/// `Checks::BindAddress6`.
pub(crate) fn bind_address6(text: &str) -> Check {
    let t = text.trim();
    if let Some(zone) = t.find('%')
        && zone > 0
        && zone < t.len() - 1
        && !t[zone + 1..].contains(':')
    {
        return v::ip(&t[..zone], Family::V6, Empty::Required);
    }
    v::ip(t, Family::V6, Empty::Allowed)
}

/// `dialFieldsRule`.
pub(crate) fn dial_rule(key: &str, value: &str) -> Check {
    if key.ends_with("connect_timeout") {
        v::duration(value)
    } else if key.ends_with("inet4_bind_address") {
        v::ip(value, Family::V4, Empty::Allowed)
    } else {
        bind_address6(value)
    }
}

/// `outbound::Validate`.
fn outbound(out: &mut Out, kind: &str, o: &Obj) {
    let t = traits(kind, o);
    let (address, port_number) = endpoint(kind, o);
    let address = address.trim().to_owned();
    if t.server_endpoint {
        if address.is_empty() {
            if !t.address_optional {
                out.err("server", Some("The server address is missing.".into()), "");
            }
        } else {
            out.err("server", v::host(&address, Empty::Required), &address);
        }
        let port = port_number.to_string();
        if port_number == 0 {
            if !t.port_optional {
                out.err(
                    "server_port",
                    Some("The server port is missing.".into()),
                    "",
                );
            }
        } else {
            out.err("server_port", v::port(&port, Empty::Required), &port);
        }
    }
    let (mut tls_on, mut own_utls, mut reality_on) = (false, false, false);
    if t.has_tls {
        let tls_obj = obj(o, "tls");
        tls_on = b(&tls_obj, "enabled") || t.must_tls;
        if tls_on {
            tls(out, &tls_obj, &address, t.limited_tls, t.utls_supported);
            let utls = obj(&tls_obj, "utls");
            let fp = s(&utls, "fingerprint").trim();
            own_utls = t.utls_supported && b(&utls, "enabled") && !fp.is_empty() && fp != "unsafe";
            let reality = obj(&tls_obj, "reality");
            reality_on = b(&reality, "enabled") || !s(&reality, "public_key").is_empty();
        }
    }
    if t.has_transport {
        transport(out, &obj(o, "transport"), tls_on, own_utls, reality_on);
    }
    if t.has_quic {
        quic(out, o);
    }
    if t.has_mux {
        multiplex(out, &obj(o, "multiplex"));
    }
    for key in [
        "connect_timeout",
        "inet4_bind_address",
        "inet6_bind_address",
    ] {
        let value = s(o, key);
        out.err(key, dial_rule(key, value), value);
    }
}

// ---- per type -----------------------------------------------------------------------------------------

/// `Checks::ExtraCoreArgs`: google/shlex `Split`, as ThroneCore reads the arguments.
pub fn extra_core_args(text: &str) -> Check {
    enum St {
        Start,
        Word,
        Escape,
        Single,
        Double,
        DoubleEscape,
        Comment,
    }
    let mut st = St::Start;
    for c in text.chars() {
        st = match st {
            St::Start if c == '#' => St::Comment,
            St::Start | St::Word if c.is_whitespace() => St::Start,
            St::Start | St::Word => match c {
                '\'' => St::Single,
                '"' => St::Double,
                '\\' => St::Escape,
                _ => St::Word,
            },
            St::Escape => St::Word,
            St::Single if c == '\'' => St::Word,
            St::Double if c == '"' => St::Word,
            St::Double if c == '\\' => St::DoubleEscape,
            St::DoubleEscape => St::Double,
            St::Comment if c == '\n' => St::Start,
            same => same,
        };
    }
    match st {
        St::Single | St::Double | St::DoubleEscape => {
            Some("A quote is not closed; end it with the same quote mark.".into())
        }
        St::Escape => Some(
            "The arguments end with a backslash; remove it or add the character it escapes.".into(),
        ),
        _ => None,
    }
}

/// `Checks::ExtraCoreConfigArg`: ThroneCore puts the config file's path into the first argument holding %s.
pub fn extra_core_config_arg(args: &str, config: &str) -> Check {
    if config.trim().is_empty() || args.contains("%s") {
        return None;
    }
    Some("Add %s to the arguments where the config file path goes; without it the config is not used.".into())
}

pub(crate) const SHADOWSOCKS_PLUGINS: &[&str] = &["", "obfs-local", "v2ray-plugin"];

/// `shadowsocksPluginArgs`: SIP003 options, first value wins.
fn shadowsocks_plugin_args(opts: &str) -> Result<Vec<(String, String)>, String> {
    let c: Vec<char> = opts.chars().collect();
    let n = c.len();
    let mut i = 0;
    let dangling = || "A backslash at the end has nothing to escape.".to_owned();
    let read = |i: &mut usize, terms: &[char], out: &mut String| -> bool {
        while *i < n && !terms.contains(&c[*i]) {
            if c[*i] == '\\' {
                *i += 1;
                if *i == n {
                    return false;
                }
            }
            out.push(c[*i]);
            *i += 1;
        }
        true
    };
    let mut args: Vec<(String, String)> = Vec::new();
    while i < n {
        let mut key = String::new();
        let mut value = "1".to_owned();
        if !read(&mut i, &['=', ';'], &mut key) {
            return Err(dangling());
        }
        if key.is_empty() {
            return Err("Every option needs a name, as in obfs=http;obfs-host=example.com.".into());
        }
        if i < n && c[i] == '=' {
            i += 1;
            value.clear();
            if !read(&mut i, &[';'], &mut value) {
                return Err(dangling());
            }
        }
        i += 1;
        if !args.iter().any(|(k, _)| *k == key) {
            args.push((key, value));
        }
    }
    Ok(args)
}

fn atoi_ok(text: &str) -> bool {
    let rest = text.strip_prefix('+').unwrap_or(text);
    rest == rest.trim()
        && !(text.starts_with('+') && rest.starts_with('-'))
        && v::to_int(rest).is_some()
}

/// `Checks::ShadowsocksPluginOpts`.
fn shadowsocks_plugin_opts(plugin: &str, opts: &str) -> Check {
    if plugin.is_empty() {
        return None;
    }
    let args = match shadowsocks_plugin_args(opts) {
        Ok(a) => a,
        Err(m) => return Some(m),
    };
    let get = |k: &str| {
        args.iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.clone())
    };
    if plugin == "obfs-local" {
        let mode = get("obfs").unwrap_or_else(|| "http".into());
        if mode != "http" && mode != "tls" {
            return Some(format!(
                "Unknown obfs mode \"{mode}\". Use obfs=http or obfs=tls."
            ));
        }
    } else if plugin == "v2ray-plugin" {
        let mode = get("mode").unwrap_or_else(|| "websocket".into());
        if mode != "websocket" && mode != "quic" {
            return Some(format!(
                "Unknown mode \"{mode}\". Use mode=websocket or mode=quic."
            ));
        }
        if mode == "websocket" && get("mux").is_some_and(|m| !atoi_ok(&m)) {
            return Some("mux must be a whole number, for example mux=1.".into());
        }
    }
    None
}

/// `Checks::ShadowsocksPassword`.
pub(crate) fn shadowsocks_password(method: &str, password: &str) -> Check {
    if method == "none" {
        return None;
    }
    let aes128 = method == "2022-blake3-aes-128-gcm";
    let chacha = method == "2022-blake3-chacha20-poly1305";
    if !aes128 && !chacha && method != "2022-blake3-aes-256-gcm" {
        return if password.is_empty() {
            v::required(password)
        } else {
            None
        };
    }
    let keys: Vec<&str> = password.split(':').collect();
    if chacha && keys.len() > 1 {
        return Some("2022-blake3-chacha20-poly1305 takes a single key; several keys joined with : need an AES 2022 method.".into());
    }
    for (n, key) in keys.iter().enumerate() {
        let message = if key.chars().any(char::is_whitespace) {
            Some("Must not contain spaces.".to_owned())
        } else {
            v::base64_key(
                key,
                if aes128 { 16 } else { 32 },
                false,
                true,
                Empty::Required,
            )
        };
        if let Some(m) = message {
            if keys.len() == 1 {
                return Some(m);
            }
            return Some(format!("Item {}: {m}", n + 1));
        }
    }
    None
}

pub(crate) const VMESS_SECURITY: &[&str] = &[
    "auto",
    "none",
    "zero",
    "aes-128-gcm",
    "chacha20-poly1305",
    "aes-128-cfb",
];
pub(crate) const PACKET_ENCODINGS: &[&str] = &["", "packetaddr", "xudp"];

/// `Checks::VlessFlow`.
pub(crate) fn vless_flow(flow: &str, tls_enabled: bool, transport_type: &str) -> Check {
    if flow.is_empty() {
        return None;
    }
    if flow == "xtls-rprx-vision-udp443" {
        return Some("sing-box does not support xtls-rprx-vision-udp443; use xtls-rprx-vision, or the Xray VLESS type.".into());
    }
    if flow != "xtls-rprx-vision" {
        return v::one_of(flow, &["xtls-rprx-vision"]);
    }
    if !tls_enabled || !(transport_type.is_empty() || transport_type == "tcp") {
        return Some("XTLS Vision works only with TLS or REALITY directly over TCP: turn on TLS and set the network to tcp, or clear the flow.".into());
    }
    None
}

pub(crate) const TUIC_CONGESTION: &[&str] = &["cubic", "new_reno", "bbr"];

fn type_issues(out: &mut Out, kind: &str, o: &Obj) {
    match kind {
        "extracore" => {
            let (address, args) = (s(o, "socks_address"), s(o, "extra_core_args"));
            out.err("socks_address", v::host(address, Empty::Required), address);
            let port = o
                .get("socks_port")
                .and_then(Value::as_i64)
                .unwrap_or(0)
                .to_string();
            out.err("socks_port", v::port(&port, Empty::Required), &port);
            out.err("extra_core_path", v::required(s(o, "extra_core_path")), "");
            out.err("extra_core_args", extra_core_args(args), "");
            out.err(
                "extra_core_conf",
                extra_core_config_arg(args, s(o, "extra_core_conf")),
                "",
            );
        }
        "socks" => {
            let password = s(o, "password");
            if !password.is_empty() {
                let version4 = matches!(s(o, "version"), "4" | "4a");
                let message = if version4 {
                    Some("SOCKS4 sends no password, so it is ignored.")
                } else if s(o, "username").is_empty() {
                    Some("Enter a user name too; without one the password is not sent.")
                } else {
                    None
                };
                out.warn("password", message.map(str::to_owned), "");
            }
        }
        "http" => {
            if !s(o, "password").is_empty() && s(o, "username").is_empty() {
                out.warn(
                    "password",
                    Some("Enter a user name too; without one the password is not sent.".into()),
                    "",
                );
            }
        }
        "trojan" => out.err("password", v::required(s(o, "password")), ""),
        "vless" => {
            out.err("uuid", v::required(s(o, "uuid")), "");
            let flow = s(o, "flow");
            let tls_on = b(&obj(o, "tls"), "enabled");
            out.err(
                "flow",
                vless_flow(flow, tls_on, s(&obj(o, "transport"), "type")),
                flow,
            );
            let enc = s(o, "packet_encoding");
            out.err("packet_encoding", v::one_of(enc, PACKET_ENCODINGS), enc);
        }
        "vmess" => {
            out.err("uuid", v::required(s(o, "uuid")), "");
            let security = if o.contains_key("security") {
                s(o, "security")
            } else {
                "auto"
            };
            out.err("security", v::one_of(security, VMESS_SECURITY), security);
            let enc = s(o, "packet_encoding");
            out.err("packet_encoding", v::one_of(enc, PACKET_ENCODINGS), enc);
        }
        "anytls" => {
            out.err("password", v::required(s(o, "password")), "");
            for key in ["idle_session_check_interval", "idle_session_timeout"] {
                let value = s(o, key);
                out.err(key, v::duration(value), value);
            }
        }
        "shadowtls" => {
            let version = i(o, "version");
            if !(0..=3).contains(&version) {
                out.err(
                    "version",
                    Some("The version must be 1, 2 or 3.".into()),
                    &version.to_string(),
                );
            } else if version >= 2 && s(o, "password").is_empty() {
                out.err(
                    "password",
                    Some("ShadowTLS v2 and v3 need the password set on the server.".into()),
                    "",
                );
            }
        }
        "tuic" => {
            out.err("uuid", v::uuid(s(o, "uuid"), Empty::Required), "");
            out.err("heartbeat", v::duration(s(o, "heartbeat")), "");
            let cc = s(o, "congestion_control");
            let canonical = crate::singbox::legacy_combo_value(cc, TUIC_CONGESTION);
            out.err(
                "congestion_control",
                v::one_of(&canonical, TUIC_CONGESTION),
                cc,
            );
        }
        "shadowsocks" => {
            let method = s(o, "method");
            if let Some(m) = v::one_of_cs(
                method,
                crate::singbox::SHADOWSOCKS_METHODS,
                Empty::Required,
                true,
            ) {
                out.err("method", Some(m), method);
            } else {
                out.err(
                    "password",
                    shadowsocks_password(method, s(o, "password")),
                    "",
                );
            }
            let plugin = s(o, "plugin");
            let name = plugin.split(';').next().unwrap_or_default();
            let opts = match plugin.split_once(';') {
                Some((_, rest)) => rest,
                None => s(o, "plugin_opts"),
            };
            if let Some(m) = v::one_of(name, SHADOWSOCKS_PLUGINS) {
                out.err("plugin", Some(m), name);
            } else {
                out.err("plugin_opts", shadowsocks_plugin_opts(name, opts), opts);
            }
        }
        "chain" => {
            let empty = o
                .get("list")
                .and_then(Value::as_array)
                .is_none_or(Vec::is_empty);
            if empty {
                out.err(
                    "list",
                    Some("Add at least one profile to the chain.".into()),
                    "",
                );
            }
        }
        _ => super::validate_ext::type_issues(out, kind, o),
    }
}

/// `Validate()` of a bean of a [`ported`] type in its stored shape; empty for the others.
/// `Validate()` as the window's editor runs it: [`issues`], plus the types that keep their own shape and are not
/// checked through [`issues`] elsewhere (Tailscale).
pub fn window_issues(profile_type: &str, bean: &Obj) -> Vec<Issue> {
    match profile_type {
        "tailscale" => crate::tailscale::Tailscale::from_json(bean)
            .unwrap_or_default()
            .issues(),
        _ => issues(profile_type, bean),
    }
}

pub fn issues(profile_type: &str, bean: &Obj) -> Vec<Issue> {
    // The auto selector keeps its own shape; its window editor runs this `Validate` too.
    if profile_type == "autoselector" {
        return crate::autoselector::AutoSelector::parse(bean)
            .map(|s| s.issues())
            .unwrap_or_default();
    }
    // Direct and Extra Core are edited only in the window, whose editor runs their `Validate` too.
    if !ported(profile_type) && !matches!(profile_type, "direct" | "extracore") {
        return Vec::new();
    }
    match profile_type {
        "xrayvless" => return crate::xray::XrayVless::load(bean).validate(),
        "custom" => {
            return crate::custom::Custom::from_json(bean)
                .map(|c| crate::custom::validate(&c.subtype, &c.config))
                .unwrap_or_default();
        }
        _ => {}
    }
    let kind = if profile_type == "hysteria" {
        s(bean, "type")
    } else {
        profile_type
    };
    let mut out = Out(Vec::new());
    outbound(&mut out, kind, bean);
    type_issues(&mut out, kind, bean);
    out.0
}

/// `Validate()` reporting into the active scope (after the parse's issues); the issues it found.
pub(crate) fn report(profile_type: &str, bean: &Obj) -> Vec<Issue> {
    let found = issues(profile_type, bean);
    super::mark_validate();
    super::stash_bean(bean);
    for issue in &found {
        super::report(issue.clone());
    }
    found
}
