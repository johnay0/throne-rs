//! The `TLS` bean (`src/configs/common/TLS.cpp`): its fields, the share-link reader (`ParseFromLink`)
//! and `ExportToJson`, shared by every import path.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value, json};

use crate::settings::is_valid_duration;
use crate::singbox::{import_fingerprint, import_reality_key, one_of, put_list, put_str, put_true};
use crate::to_ace_host;

type Obj = Map<String, Value>;

pub(crate) const TLS_SECURE_CIPHER_SUITES: &[&str] = &[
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

pub(crate) const TLS_SPOOF_METHODS: &[&str] = &[
    "wrong-sequence",
    "wrong-checksum",
    "wrong-ack",
    "wrong-md5",
    "wrong-timestamp",
];

const TLS_CURVES: &[&str] = &["P256", "P384", "P521", "X25519", "X25519MLKEM768"];

/// The bean's state; `None` tri-states are "keep the global preset".
#[derive(Debug, Clone, Default)]
pub(crate) struct TlsBean {
    pub enabled: bool,
    pub disable_sni: bool,
    pub server_name: String,
    pub insecure: bool,
    pub alpn: Vec<String>,
    pub min_version: String,
    pub max_version: String,
    pub cipher_suites: Vec<String>,
    pub curve_preferences: Vec<String>,
    pub certificate: Vec<String>,
    pub certificate_path: String,
    pub certificate_sha256: Vec<String>,
    pub certificate_public_key_sha256: Vec<String>,
    pub client_certificate: Vec<String>,
    pub client_certificate_path: String,
    pub client_key: Vec<String>,
    pub client_key_path: String,
    pub fragment: Option<bool>,
    pub fragment_fallback_delay: String,
    pub record_fragment: bool,
    pub spoof: String,
    pub spoof_method: String,
    pub spoof_enabled: Option<bool>,
    pub tls_tricks: Option<bool>,
    pub ech_enabled: bool,
    pub ech_config: Vec<String>,
    pub ech_config_path: String,
    pub ech_server_name: String,
    pub ech_resolver: String,
    pub utls_enabled: bool,
    pub utls_fingerprint: String,
    pub reality_enabled: bool,
    pub reality_public_key: String,
    pub reality_short_id: String,
}

/// `tlsLinkList`: comma list, trimmed, empty items dropped.
pub(crate) fn link_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// `ECH::NormalizeConfig`: base64 config text wrapped as a PEM block, PEM kept as it is.
pub(crate) fn normalize_ech_config(items: Vec<String>) -> Vec<String> {
    if items.iter().any(|i| i.contains("-----BEGIN")) {
        return items;
    }
    let joined = items.concat().trim().to_owned();
    if joined.is_empty() {
        return Vec::new();
    }
    vec![
        "-----BEGIN ECH CONFIGS-----".into(),
        joined,
        "-----END ECH CONFIGS-----".into(),
    ]
}

/// `certificateSha256FromPcs`: hex SHA-256 pins (colons allowed) as base64; a malformed pin is an error.
pub(crate) fn pins_from_pcs(pcs: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for value in pcs.split(',').map(str::trim).filter(|v| !v.is_empty()) {
        let hex: String = value.chars().filter(|&c| c != ':').collect();
        if hex.len() != 64 || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(
                "Each pin must be a SHA-256 in hexadecimal (64 characters, colons allowed).".into(),
            );
        }
        let bytes: Vec<u8> = (0..32)
            .map(|k| u8::from_str_radix(&hex[2 * k..2 * k + 2], 16).unwrap_or(0))
            .collect();
        out.push(STANDARD.encode(bytes));
    }
    Ok(out)
}

/// `Checks::TlsCurve` on import: known curves (any case), trimmed.
pub(crate) fn known_curves(names: &[String]) -> Vec<String> {
    names
        .iter()
        .map(|c| c.trim())
        .filter(|c| !c.is_empty() && TLS_CURVES.iter().any(|k| k.eq_ignore_ascii_case(c)))
        .map(str::to_owned)
        .collect()
}

/// `ImportTlsCipherSuites`: the suites sing-box accepts.
pub(crate) fn secure_suites(names: &[String]) -> Vec<String> {
    names
        .iter()
        .filter(|n| TLS_SECURE_CIPHER_SUITES.contains(&n.as_str()))
        .cloned()
        .collect()
}

/// `QUrl::PrettyDecoded` in a query value: these escapes stay encoded (checked against 1.4.5).
const KEPT_ENCODED: &[u8] = b"+/,%?:@[]$!'()*;";

/// Percent-decodes `s`, keeping the escapes of `keep` as written (upper-case hex); `+` is never a space.
fn percent_decode_keeping(s: &str, keep: &[u8]) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            if keep.contains(&v) {
                out.extend(format!("%{v:02X}").into_bytes());
            } else {
                out.push(v);
            }
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A share link's query, read as `QUrlQuery` does: `value` is the default PrettyDecoded form,
/// `full` the FullyDecoded one; `+` stays a plus in both.
pub(crate) struct LinkQuery {
    items: Vec<(String, String)>,
}

impl LinkQuery {
    pub fn new(query: &str) -> Self {
        Self {
            items: query
                .split('&')
                .filter(|p| !p.is_empty())
                .map(|p| match p.split_once('=') {
                    Some((k, v)) => (percent_decode_keeping(k, b""), v.to_owned()),
                    None => (percent_decode_keeping(p, b""), String::new()),
                })
                .collect(),
        }
    }

    pub fn has(&self, key: &str) -> bool {
        self.items.iter().any(|(k, _)| k == key)
    }

    /// `queryItemValue(key, QUrl::FullyEncoded)`: the value as written.
    pub fn raw(&self, key: &str) -> Option<&str> {
        self.items
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// `allQueryItemValues(key)`, PrettyDecoded.
    pub fn all(&self, key: &str) -> Vec<String> {
        self.items
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| percent_decode_keeping(v, KEPT_ENCODED))
            .collect()
    }

    /// `queryItemValue(key)`: the first value, empty when absent.
    pub fn value(&self, key: &str) -> String {
        self.raw(key)
            .map(|v| percent_decode_keeping(v, KEPT_ENCODED))
            .unwrap_or_default()
    }

    pub fn get(&self, key: &str) -> Option<String> {
        self.has(key).then(|| self.value(key))
    }

    /// `queryItemValue(key, QUrl::FullyDecoded)`.
    pub fn full(&self, key: &str) -> Option<String> {
        self.raw(key).map(|v| percent_decode_keeping(v, b""))
    }
}

/// `value.replace("1", "true") == "true"`, the flag reading of several link keys.
fn one_or_true(v: &str) -> bool {
    v.replace('1', "true") == "true"
}

impl TlsBean {
    /// `TLS::ParseFromLink`; `scheme` decides whether `pinSHA256` is read here.
    pub fn from_link(q: &LinkQuery, scheme: &str, utls_supported: bool) -> Result<Self, String> {
        let mut t = Self::default();
        let security = q.value("security").trim().to_lowercase();
        let security_off = matches!(security.as_str(), "none" | "false" | "0");
        if !security.is_empty() {
            t.enabled = matches!(security.as_str(), "tls" | "true" | "1" | "reality");
        }
        if let Some(v) = q.get("disable_sni") {
            t.disable_sni = one_or_true(&v);
        }
        if let Some(v) = q.get("sni") {
            t.server_name = v;
        }
        if let Some(v) = q.get("peer") {
            t.server_name = v;
        }
        for key in ["allowInsecure", "allow_insecure", "insecure"] {
            if let Some(v) = q.get(key) {
                t.insecure = one_or_true(&v);
            }
        }
        if let Some(v) = q.full("alpn") {
            t.alpn = link_list(&v);
        }
        for (key, target) in [
            ("tls_min_version", &mut t.min_version),
            ("tls_max_version", &mut t.max_version),
        ] {
            if let Some(v) = q.get(key) {
                let v = v.trim();
                if one_of(v, &["1.0", "1.1", "1.2", "1.3"]) {
                    *target = v.to_owned();
                }
            }
        }
        let split_suites = |v: &str| -> Vec<String> {
            v.replace(',', ":")
                .split(':')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        };
        if let Some(v) = q.full("tls_cipher_suites") {
            t.cipher_suites = secure_suites(&split_suites(&v));
        }
        if let Some(v) = q.full("cs") {
            t.cipher_suites = secure_suites(&split_suites(&v));
        }
        if let Some(v) = q.get("tls_curve_preferences") {
            t.curve_preferences =
                known_curves(&v.split(',').map(str::to_owned).collect::<Vec<_>>());
        }
        if let Some(v) = q.get("tls_certificate") {
            t.certificate = v.split(',').map(str::to_owned).collect();
        }
        if let Some(v) = q.get("tls_certificate_path") {
            t.certificate_path = v;
        }
        if let Some(v) = q.full("pcs") {
            t.certificate_sha256 = pins_from_pcs(&v)?;
        } else if let Some(v) = q.full("pinSHA256")
            && !matches!(
                scheme.to_lowercase().as_str(),
                "hysteria" | "hysteria2" | "hy2"
            )
        {
            t.certificate_sha256 = pins_from_pcs(&v)?;
        }
        if let Some(v) = q.get("tls_certificate_public_key_sha256") {
            t.certificate_public_key_sha256 = link_list(&v);
        }
        if let Some(v) = q.get("tls_client_certificate") {
            t.client_certificate = v.split(',').map(str::to_owned).collect();
        }
        if let Some(v) = q.get("tls_client_certificate_path") {
            t.client_certificate_path = v;
        }
        if let Some(v) = q.get("tls_client_key") {
            t.client_key = v.split(',').map(str::to_owned).collect();
        }
        if let Some(v) = q.get("tls_client_key_path") {
            t.client_key_path = v;
        }
        t.fragment = q.get("tls_fragment").map(|v| v == "true");
        if let Some(v) = q.get("tls_fragment_fallback_delay") {
            let v = v.trim();
            if is_valid_duration(v) {
                t.fragment_fallback_delay = v.to_owned();
            }
        }
        if let Some(v) = q.get("tls_record_fragment") {
            t.record_fragment = v == "true";
        }
        if let Some(v) = q.get("tls_spoof") {
            t.spoof = v.trim().to_owned();
        }
        if let Some(v) = q.get("tls_spoof_method") {
            let v = v.trim();
            if one_of(v, TLS_SPOOF_METHODS) {
                t.spoof_method = v.to_owned();
            }
        }
        t.spoof_enabled = q.get("tls_spoof_enabled").map(|v| v == "true");
        t.tls_tricks = q.get("tls_tricks").map(|v| v == "true");
        if !security_off && !t.server_name.is_empty() {
            t.enabled = true;
        }
        t.ech_from_link(q);
        // uTLS::ParseFromLink.
        if let Some(v) = q.get("fp") {
            t.utls_fingerprint = if utls_supported {
                import_fingerprint(&v)
            } else {
                v
            };
        }
        if !t.utls_fingerprint.is_empty() {
            t.utls_enabled = true;
        }
        // Reality::ParseFromLink.
        if let Some(pbk) = q.get("pbk") {
            t.reality_enabled = true;
            t.reality_public_key = import_reality_key(&pbk);
            t.reality_short_id = q.value("sid").trim().to_owned();
            if !q.value("pqv").trim().is_empty() {
                return Err("sing-box cannot verify the REALITY ML-DSA-65 key, and ignoring it would weaken the server check. Only VLESS profiles running on Xray support it.".into());
            }
        }
        if security == "reality" && !q.has("pbk") {
            return Err(
                "REALITY needs the server's public key (43 characters, as printed by xray x25519)."
                    .into(),
            );
        }
        Ok(t)
    }

    /// `ECH::ParseFromLink`.
    pub(crate) fn ech_from_link(&mut self, q: &LinkQuery) {
        if let Some(v) = q.full("ech") {
            let v = v.trim().to_owned();
            self.ech_enabled = !v.is_empty() && v != "0" && v != "false";
            if self.ech_enabled && v != "1" && v != "true" {
                if v.contains("://") || v.contains('.') {
                    self.set_ech_query_target(&v);
                } else {
                    self.ech_config = normalize_ech_config(vec![v]);
                }
            }
        }
        if let Some(v) = q.get("ech_enabled") {
            self.ech_enabled = v == "true";
        }
        if let Some(v) = q.get("ech_config") {
            self.ech_config = normalize_ech_config(
                v.split(',')
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect(),
            );
        }
        if let Some(v) = q.get("ech_config_path") {
            self.ech_config_path = v;
        }
        if let Some(v) = q.get("ech_server_name") {
            self.ech_server_name = v;
        }
    }

    /// `ECH::SetQueryTarget`: `name`, `resolver URL`, or `name+resolver URL`.
    fn set_ech_query_target(&mut self, target: &str) {
        let trimmed = target.trim();
        match trimmed.find("://") {
            Some(scheme) => match trimmed.find('+') {
                Some(plus) if plus > 0 && plus < scheme => {
                    self.ech_server_name = trimmed[..plus].trim().to_owned();
                    self.ech_resolver = trimmed[plus + 1..].trim().to_owned();
                }
                _ => {
                    self.ech_server_name.clear();
                    self.ech_resolver = trimmed.to_owned();
                }
            },
            None => {
                self.ech_server_name = trimmed.to_owned();
                self.ech_resolver.clear();
            }
        }
    }

    /// `TLS::ExportToJson`.
    pub fn export(&self) -> Obj {
        let mut out = Obj::new();
        if !self.enabled {
            return out;
        }
        out.insert("enabled".into(), true.into());
        put_true(&mut out, "disable_sni", self.disable_sni);
        put_str(&mut out, "server_name", &to_ace_host(&self.server_name));
        put_true(&mut out, "insecure", self.insecure);
        put_list(&mut out, "alpn", &self.alpn);
        put_str(&mut out, "min_version", &self.min_version);
        put_str(&mut out, "max_version", &self.max_version);
        put_list(&mut out, "cipher_suites", &self.cipher_suites);
        put_list(&mut out, "curve_preferences", &self.curve_preferences);
        put_list(&mut out, "certificate", &self.certificate);
        put_str(&mut out, "certificate_path", &self.certificate_path);
        put_list(&mut out, "certificate_sha256", &self.certificate_sha256);
        put_list(
            &mut out,
            "certificate_public_key_sha256",
            &self.certificate_public_key_sha256,
        );
        put_list(&mut out, "client_certificate", &self.client_certificate);
        put_str(
            &mut out,
            "client_certificate_path",
            &self.client_certificate_path,
        );
        put_list(&mut out, "client_key", &self.client_key);
        put_str(&mut out, "client_key_path", &self.client_key_path);
        if let Some(f) = self.fragment {
            out.insert("fragment".into(), f.into());
        }
        put_str(
            &mut out,
            "fragment_fallback_delay",
            &self.fragment_fallback_delay,
        );
        put_true(&mut out, "record_fragment", self.record_fragment);
        if let Some(s) = self.spoof_enabled {
            out.insert("spoof_enabled".into(), s.into());
        }
        if !self.spoof.is_empty() {
            out.insert("spoof".into(), self.spoof.clone().into());
            put_str(&mut out, "spoof_method", &self.spoof_method);
        }
        if let Some(t) = self.tls_tricks {
            out.insert("tls_tricks".into(), json!({"mixedcase_sni": t}));
        }
        if self.ech_enabled {
            let mut e = Obj::new();
            e.insert("enabled".into(), true.into());
            put_list(&mut e, "config", &self.ech_config);
            put_str(&mut e, "config_path", &self.ech_config_path);
            put_str(
                &mut e,
                "query_server_name",
                &to_ace_host(&self.ech_server_name),
            );
            put_str(&mut e, "resolver", &self.ech_resolver);
            out.insert("ech".into(), e.into());
        }
        if self.utls_enabled {
            let mut u = Obj::new();
            u.insert("enabled".into(), true.into());
            put_str(&mut u, "fingerprint", &self.utls_fingerprint);
            out.insert("utls".into(), u.into());
        }
        if self.reality_enabled {
            let mut r = Obj::new();
            r.insert("enabled".into(), true.into());
            put_str(&mut r, "public_key", &self.reality_public_key);
            put_str(&mut r, "short_id", &self.reality_short_id);
            out.insert("reality".into(), r.into());
        }
        out
    }
}

/// `DialFields::ParseFromLink` then `ExportToJson`, merged into `out`.
pub(crate) fn dial_from_link(q: &LinkQuery, out: &mut Obj) {
    for key in [
        "reuse_addr",
        "tcp_fast_open",
        "tcp_multi_path",
        "udp_fragment",
        "quic_opener",
    ] {
        if q.value(key) == "true" {
            out.insert(key.into(), true.into());
        } else if q.has(key) {
            out.remove(key);
        }
    }
    if let Some(v) = q.get("bind_interface") {
        put_str(out, "bind_interface", &v);
    }
    for key in [
        "connect_timeout",
        "inet4_bind_address",
        "inet6_bind_address",
    ] {
        let Some(v) = q.get(key) else { continue };
        let v = v.trim();
        let ok = v.is_empty()
            || match key {
                "connect_timeout" => is_valid_duration(v),
                "inet4_bind_address" => v.parse::<std::net::Ipv4Addr>().is_ok(),
                _ => {
                    let addr = v.split_once('%').map_or(v, |(a, _)| a);
                    addr.parse::<std::net::Ipv6Addr>().is_ok()
                }
            };
        if ok {
            put_str(out, key, v);
        }
    }
}

/// `QUICFields::ParseFromLink` then `ExportToJson`, merged into `out`.
pub(crate) fn quic_from_link(q: &LinkQuery, out: &mut Obj) {
    for (key, field) in [
        ("quic_idle_timeout", "idle_timeout"),
        ("quic_keep_alive_period", "keep_alive_period"),
    ] {
        if let Some(v) = q.get(key) {
            let v = v.trim();
            if is_valid_duration(v) {
                put_str(out, field, v);
            }
        }
    }
    for (key, field) in [
        ("quic_stream_receive_window", "stream_receive_window"),
        (
            "quic_connection_receive_window",
            "connection_receive_window",
        ),
    ] {
        if let Some(v) = q.get(key) {
            let v = v.trim();
            if crate::singbox::memory_bytes_ok(v) {
                put_str(out, field, v);
            }
        }
    }
    if let Some(v) = q.get("quic_max_concurrent_streams")
        && let Ok(n) = v.trim().parse::<i32>()
        && n > 0
    {
        out.insert("max_concurrent_streams".into(), n.into());
    }
    if let Some(v) = q.get("quic_initial_packet_size") {
        let v = v.trim();
        if let Ok(n) = v.parse::<i32>()
            && (1200..=1452).contains(&n)
        {
            out.insert("initial_packet_size".into(), n.into());
        }
    }
    if let Some(v) = q.get("quic_disable_path_mtu_discovery") {
        out.insert("disable_path_mtu_discovery".into(), (v == "true").into());
    }
}
