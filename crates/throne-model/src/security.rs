//! How well a profile protects its traffic (`SecurityInfo`, `outbound::GetSecurity`, `EffectiveSecurity`,
//! `DisplaySecurity` and every type's override in 1.4.5's `src/configs/outbounds/*.cpp`).
//!
//! Read straight from the stored bean, as 1.4.5's DB loader (`ParseFromJson` outside an import) reads it.
//! Labels are the English source texts of 1.4.5's `QObject::tr`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde_json::{Map, Value, json};

use crate::xray::{self, LegProtection};
use crate::{Group, Outbound, Profile, Settings};

type Obj = Map<String, Value>;

/// `SecurityLevel`: ordered worst to best, which the security sort relies on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum SecurityLevel {
    #[default]
    Unknown = 0,
    None = 1,
    Weak = 2,
    Secure = 3,
}

/// `SecurityInfo`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SecurityInfo {
    pub label: String,
    pub transport: String,
    pub level: SecurityLevel,
    /// Secure only through the CA check, which the global `skip_cert` setting turns off.
    pub ca_verified: bool,
    /// Weakened by that global setting rather than by the profile itself.
    pub compromised: bool,
    /// Set by a weaker leg to a public server, which a private profile address does not make moot.
    pub public_leg: bool,
}

impl SecurityInfo {
    fn new(label: &str, transport: &str, level: SecurityLevel) -> Self {
        Self {
            label: label.to_owned(),
            transport: transport.to_owned(),
            level,
            ..Self::default()
        }
    }

    /// `isDangerous`.
    pub fn is_dangerous(&self) -> bool {
        matches!(self.level, SecurityLevel::None | SecurityLevel::Weak)
    }

    /// `isInsecure`: what "Remove insecure" acts on; a global setting is no reason to delete a profile.
    pub fn is_insecure(&self) -> bool {
        self.is_dangerous() && !self.compromised
    }
}

/// `DisplayTransportName`: empty for the transports not worth showing (plain tcp / xray raw).
pub fn display_transport_name(kind: &str) -> String {
    match kind {
        "" | "tcp" | "raw" => String::new(),
        "ws" => "WebSocket".into(),
        "grpc" => "gRPC".into(),
        "http" => "HTTP".into(),
        "httpupgrade" => "HTTPUpgrade".into(),
        "xhttp" => "XHTTP".into(),
        "quic" => "QUIC".into(),
        other => other.to_uppercase(),
    }
}

// ---- IsPrivateHost --------------------------------------------------------------------------------

/// `qstrntoull(.., base 0)` as `parseIp4Internal` calls it: the value and the rest, `None` without digits.
fn qt_strtoull(s: &[u8]) -> Option<(u64, &[u8])> {
    let mut p = 0;
    while p < s.len() && matches!(s[p], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
        p += 1;
    }
    if p >= s.len() || s[p] == b'-' {
        return None;
    }
    if s[p] == b'+' {
        p += 1;
    }
    let mut base = 10;
    if s.get(p) == Some(&b'0') {
        if s.get(p + 1).is_some_and(|c| c | 0x20 == b'x') {
            base = 16;
            p += 2;
        } else {
            base = 8;
        }
    }
    let start = p;
    let mut value: u64 = 0;
    while let Some(d) = s.get(p).and_then(|c| char::from(*c).to_digit(base)) {
        value = value
            .checked_mul(u64::from(base))?
            .checked_add(u64::from(d))?;
        p += 1;
    }
    (p > start).then(|| (value, &s[p..]))
}

/// `QIPAddressUtils::parseIp4` as `QHostAddress` uses it: `inet_aton` forms, leading zeros allowed.
fn qt_parse_ipv4(text: &str) -> Option<Ipv4Addr> {
    if text.len() > 15 || !text.is_ascii() || text.contains('\0') {
        return None;
    }
    let mut ptr = text.as_bytes();
    let mut address: u32 = 0;
    let mut dots = 0;
    while dots < 4 {
        let (ll, rest) = qt_strtoull(ptr)?;
        let x = u32::try_from(ll).ok()?;
        let next = rest.first().copied();
        if next == Some(b'.') || dots == 3 {
            if x & !0xff != 0 {
                return None;
            }
            address <<= 8;
        } else if dots == 2 {
            if x & !0xffff != 0 {
                return None;
            }
            address <<= 16;
        } else if dots == 1 {
            if x & !0xff_ffff != 0 {
                return None;
            }
            address <<= 24;
        }
        address |= x;
        if dots == 3 || next.is_none() {
            return next.is_none().then_some(Ipv4Addr::from(address));
        }
        if next != Some(b'.') {
            return None;
        }
        dots += 1;
        ptr = &rest[1..];
    }
    None
}

/// `QHostAddress::setAddress`: an IPv6 address (a scope allowed) when there is a ':', else IPv4.
pub(crate) fn qt_host_address(text: &str) -> Option<IpAddr> {
    let simplified = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if simplified.is_empty() {
        return None;
    }
    if simplified.contains(':') {
        let bare = simplified
            .split_once('%')
            .map_or(simplified.as_str(), |(a, _)| a);
        if let Ok(v6) = bare.parse::<Ipv6Addr>() {
            return Some(IpAddr::V6(v6));
        }
    }
    qt_parse_ipv4(&simplified).map(IpAddr::V4)
}

fn in_v4(ip: Ipv4Addr, net: [u8; 4], len: u32) -> bool {
    let mask = u32::MAX.checked_shl(32 - len).unwrap_or(0);
    u32::from(ip) & mask == u32::from(Ipv4Addr::from(net)) & mask
}

fn in_v6(ip: Ipv6Addr, net: u128, len: u32) -> bool {
    let mask = u128::MAX.checked_shl(128 - len).unwrap_or(0);
    u128::from(ip) & mask == net & mask
}

/// `IsPrivateHost`: an address that never crosses the internet, or a name only a local resolver answers.
pub fn is_private_host(host: &str) -> bool {
    let mut bare = host.trim().to_lowercase().replace(['[', ']'], "");
    if bare.ends_with('.') {
        bare.pop();
    }
    if bare.is_empty() {
        return false;
    }
    if let Some(ip) = qt_host_address(&bare) {
        // Folds a v4-mapped IPv6 address (and the unspecified one) onto the IPv4 ranges.
        let ip = match ip {
            IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        return match ip {
            IpAddr::V4(v4) => [
                ([0, 0, 0, 0], 8),
                ([10, 0, 0, 0], 8),
                ([100, 64, 0, 0], 10),
                ([127, 0, 0, 0], 8),
                ([169, 254, 0, 0], 16),
                ([172, 16, 0, 0], 12),
                ([192, 0, 0, 0], 24),
                ([192, 0, 2, 0], 24),
                ([192, 88, 99, 0], 24),
                ([192, 168, 0, 0], 16),
                ([198, 18, 0, 0], 15),
                ([198, 51, 100, 0], 24),
                ([203, 0, 113, 0], 24),
                ([224, 0, 0, 0], 3),
            ]
            .iter()
            .any(|(net, len)| in_v4(v4, *net, *len)),
            IpAddr::V6(v6) => [
                (0u128, 127),
                (0xfc00u128 << 112, 7),
                (0xfe80u128 << 112, 10),
                (0xff00u128 << 112, 8),
            ]
            .iter()
            .any(|(net, len)| in_v6(v6, *net, *len)),
        };
    }
    const SUFFIXES: &[&str] = &[
        "lan",
        "localdomain",
        "example",
        "invalid",
        "localhost",
        "test",
        "local",
        "home.arpa",
        "internal",
    ];
    if SUFFIXES
        .iter()
        .any(|s| bare == *s || bare.ends_with(&format!(".{s}")))
    {
        return true;
    }
    // A dotless name only resolves through the local search domain: ^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$
    let b = bare.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0].is_ascii_lowercase()
        && (b[b.len() - 1].is_ascii_lowercase() || b[b.len() - 1].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// `WithPrivateServer`: traffic to a private address never crosses the internet, so its protection is moot.
pub fn with_private_server(mut info: SecurityInfo, host: &str) -> SecurityInfo {
    if info.is_dangerous() && !info.public_leg && is_private_host(host) {
        info.label = "Private".into();
        info.level = SecurityLevel::Secure;
        info.compromised = false;
    }
    info
}

/// `WithXrayDownloadLeg`: the XHTTP download leg carries what the server sends back, so a weaker one to a
/// public server sets the label.
pub(crate) fn with_xray_download_leg(
    mut info: SecurityInfo,
    host: &str,
    leg: &[Obj],
) -> SecurityInfo {
    if leg.is_empty() || info.level == SecurityLevel::Unknown {
        return info;
    }
    let (protection, server) = xray::download_leg_protection(leg);
    if protection == LegProtection::Verified || is_private_host(&server) {
        return info;
    }
    let level = if protection == LegProtection::Plain {
        SecurityLevel::None
    } else {
        SecurityLevel::Weak
    };
    // A label that already counts gives way only to a weaker leg.
    if info.is_dangerous() && !is_private_host(host) && info.level <= level {
        return info;
    }
    info.label = if protection == LegProtection::Plain {
        "Raw download"
    } else {
        "Insecure TLS download"
    }
    .into();
    info.level = level;
    info.ca_verified = false;
    info.public_leg = true;
    info
}

// ---- the bean's own security ----------------------------------------------------------------------

/// `QJsonValue::toString()`.
fn text(v: Option<&Value>) -> String {
    v.and_then(Value::as_str).unwrap_or_default().to_owned()
}

/// `QJsonValue::toBool()`.
fn flag(v: Option<&Value>) -> bool {
    v.and_then(Value::as_bool).unwrap_or(false)
}

fn object(v: Option<&Value>) -> Obj {
    v.and_then(Value::as_object).cloned().unwrap_or_default()
}

/// `JsonStringList`: a string is a one-item list; only the string items of an array count.
fn json_string_list_empty(v: Option<&Value>) -> bool {
    match v {
        Some(Value::String(_)) => false,
        Some(Value::Array(a)) => !a.iter().any(Value::is_string),
        _ => true,
    }
}

/// `ovpnListable` / `ocListable`: a string split on newlines (blanks skipped), or an array.
fn listable_empty(v: Option<&Value>) -> bool {
    match v {
        Some(Value::String(s)) => s.split('\n').all(str::is_empty),
        Some(Value::Array(a)) => a.is_empty(),
        _ => true,
    }
}

/// The 1.4.5 class a stored bean loads as (`Protocols::Find`): xray beans carry `protocol`.
fn class_of(o: &Obj) -> &str {
    if xray::is_xray_bean(o) {
        return "xrayvless";
    }
    match o.get("type").and_then(Value::as_str).unwrap_or_default() {
        "hysteria2" => "hysteria",
        other => other,
    }
}

/// `HasTLS()`.
fn has_tls(class: &str) -> bool {
    matches!(
        class,
        "anytls"
            | "http"
            | "hysteria"
            | "masque"
            | "naive"
            | "shadowtls"
            | "trojan"
            | "trusttunnel"
            | "tuic"
            | "vless"
            | "vmess"
    )
}

/// `MustTLS()`.
fn must_tls(class: &str) -> bool {
    matches!(
        class,
        "anytls" | "hysteria" | "masque" | "naive" | "shadowtls" | "trusttunnel" | "tuic"
    )
}

/// `LimitedTLS()`: naive builds its own TLS object, which skip_cert does not reach.
fn limited_tls(class: &str) -> bool {
    class == "naive"
}

/// `HasTransport()`.
fn has_transport(class: &str) -> bool {
    matches!(class, "trojan" | "vless" | "vmess")
}

/// `GetAddress()` of a bean of `class`.
fn address_of(class: &str, o: &Obj) -> String {
    match class {
        "wireguard" => match o.get("peers").and_then(Value::as_array) {
            Some(peers) if !peers.is_empty() => text(object(peers.first()).get("address")),
            _ => String::new(),
        },
        "tailscale" => text(o.get("control_url")),
        "custom" => crate::custom::security_address(o),
        "xrayvless" => xray::XrayVless::load(o).server,
        // outbound::ParseFromJson keeps an IDN host in its ACE form.
        _ => crate::to_ace_host(&text(o.get("server"))),
    }
}

/// `outbound::SecurityFromTLS`.
fn security_from_tls(class: &str, o: &Obj, transport: &str) -> SecurityInfo {
    let mut info = SecurityInfo {
        transport: transport.to_owned(),
        ..SecurityInfo::default()
    };
    if has_tls(class) {
        let tls = object(o.get("tls"));
        // naive keeps only the server name, certificates, ECH and fragment of its TLS object, enabled.
        let naive = class == "naive";
        let enabled = naive || flag(tls.get("enabled"));
        // TLS::Build emits nothing while TLS is off, Reality included.
        if enabled || must_tls(class) {
            let reality = !naive && flag(object(tls.get("reality")).get("enabled"));
            let pinned = !naive
                && (!json_string_list_empty(tls.get("certificate_sha256"))
                    || !json_string_list_empty(tls.get("certificate_public_key_sha256")));
            if reality {
                info.label = "Reality".into();
                info.level = SecurityLevel::Secure;
            } else if pinned {
                // The core checks a pinned certificate or key in place of the CA chain, insecure or not.
                info.label = "TLS".into();
                info.level = SecurityLevel::Secure;
            } else if !naive && flag(tls.get("insecure")) {
                info.label = "Insecure TLS".into();
                info.level = SecurityLevel::Weak;
            } else {
                info.label = "TLS".into();
                info.level = SecurityLevel::Secure;
                info.ca_verified = true;
            }
            return info;
        }
    }
    info.label = "Raw".into();
    info.level = SecurityLevel::None;
    info
}

/// `outbound::GetSecurity` for the sing-box types: TLS on the transport.
fn base_security(class: &str, o: &Obj) -> SecurityInfo {
    let transport = if has_transport(class) {
        let t = object(o.get("transport"));
        // Transport::ParseFromJson: SingBoxTransportType.
        let kind = text(t.get("type")).trim().to_lowercase();
        display_transport_name(if kind == "websocket" { "ws" } else { &kind })
    } else {
        String::new()
    };
    security_from_tls(class, o, &transport)
}

/// `xrayVless::GetSecurity`.
fn xray_vless_security(o: &Obj) -> SecurityInfo {
    let v = xray::XrayVless::load(o);
    let stream = &v.stream;
    let transport = if stream.is_xdns() {
        "XDNS".to_owned()
    } else {
        display_transport_name(&stream.network)
    };
    let mut info = match stream.security.as_str() {
        "reality" => SecurityInfo::new("Reality", &transport, SecurityLevel::Secure),
        "tls" => SecurityInfo::new("TLS", &transport, SecurityLevel::Secure),
        _ => SecurityInfo::new("Raw", &transport, SecurityLevel::None),
    };
    // VLESS Encryption wraps the whole XHTTP connection, so the download leg cannot weaken it.
    if xray::checks::vless_encrypted(&v.encryption) {
        if info.level == SecurityLevel::None {
            info.label = "Encrypted".into();
            info.level = SecurityLevel::Secure;
        }
        return info;
    }
    if xray::checks::normalize_network(&stream.network) != "xhttp" {
        return info;
    }
    let outbound =
        json!({"streamSettings": {"network": "xhttp", "xhttpSettings": stream.xhttp.export()}});
    let leg = xray::download_leg(&object(Some(&outbound)));
    with_xray_download_leg(info, &v.server, &leg)
}

/// `GetSecurity()` of a bean loaded as `class`.
pub(crate) fn bean_security(class: &str, o: &Obj) -> SecurityInfo {
    use SecurityLevel::{None as Plain, Secure, Weak};
    match class {
        "dnstt" | "mieru" | "snell" => SecurityInfo::new("Encrypted", "", Secure),
        "tailscale" => SecurityInfo::new("Encrypted", "WireGuard", Secure),
        "wireguard" => {
            let amnezia = !object(o.get("amnezia_wg")).is_empty();
            SecurityInfo::new("Encrypted", if amnezia { "AmneziaWG" } else { "" }, Secure)
        }
        "hysteria" | "tuic" => security_from_tls(class, o, "QUIC"),
        "naive" | "trusttunnel" => {
            let quic = flag(o.get("quic"));
            security_from_tls(class, o, if quic { "QUIC" } else { "" })
        }
        "masque" => {
            // The peer key pins the server certificate, which the core enforces even when insecure is set.
            if !text(o.get("peer_public_key")).is_empty() {
                return SecurityInfo::new("TLS", "", Secure);
            }
            security_from_tls(class, o, "")
        }
        "masterdns" => {
            let method = match o.get("encryption_method") {
                Some(v) => text(Some(v)).trim().to_lowercase(),
                None => "xor".into(),
            };
            if method == "none" {
                SecurityInfo::new("Raw", "", Plain)
            } else if method.starts_with("aes-") {
                // MasterDnsVPN's AES-GCM modes leave what the server sends back unencrypted.
                SecurityInfo::new("Plaintext Replies", "", Weak)
            } else {
                SecurityInfo::new("Weak Cipher", "", Weak)
            }
        }
        "openconnect" => {
            let tls = object(o.get("tls"));
            // The core still checks a pinned fingerprint when insecure is set.
            if flag(tls.get("insecure")) && listable_empty(tls.get("peer_fingerprint")) {
                SecurityInfo::new("Insecure TLS", "", Weak)
            } else {
                SecurityInfo::new("TLS", "", Secure)
            }
        }
        "openvpn" => {
            if text(o.get("mode")).trim() == "static_key" {
                return SecurityInfo::new("Static Key", "", Weak);
            }
            let tls = object(o.get("tls"));
            let pinned = !listable_empty(tls.get("certificate"))
                || !text(tls.get("certificate_path")).is_empty()
                || !listable_empty(tls.get("peer_fingerprint"));
            if pinned {
                SecurityInfo::new("TLS", "", Secure)
            } else {
                SecurityInfo::new("Unverified TLS", "", Weak)
            }
        }
        "shadowsocks" => {
            let method = text(o.get("method"));
            if method.is_empty() || method == "none" {
                return SecurityInfo::new("Raw", "", Plain);
            }
            // Pre-AEAD stream ciphers: no integrity, trivially detectable.
            const STREAM_CIPHERS: &[&str] = &[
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
            if STREAM_CIPHERS.contains(&method.as_str()) {
                SecurityInfo::new("Weak Cipher", "", Weak)
            } else {
                SecurityInfo::new("Encrypted", "", Secure)
            }
        }
        "ssh" => {
            // Without a host key the core accepts whatever key the server presents.
            let host_key = match o.get("host_key") {
                Some(Value::String(s)) => !s.trim().is_empty(),
                Some(Value::Array(a)) => a.iter().any(|v| !text(Some(v)).trim().is_empty()),
                _ => false,
            };
            if host_key {
                SecurityInfo::new("Encrypted", "", Secure)
            } else {
                SecurityInfo::new("Unverified Host Key", "", Weak)
            }
        }
        "vmess" => {
            let mut info = base_security(class, o);
            let security = match o.get("security") {
                Some(v) => text(Some(v)),
                None => "auto".into(),
            };
            // Encrypted, but VMess without TLS still counts as insecure; a no-op cipher stays Raw.
            if info.level == Plain && security != "none" && security != "zero" {
                info.label = "Insecure".into();
                info.level = Weak;
            }
            info
        }
        "xrayvless" => xray_vless_security(o),
        "custom" => crate::custom::security(o),
        "socks" | "http" | "trojan" | "vless" | "anytls" | "shadowtls" => base_security(class, o),
        // autoselector, chain, direct and extracore have no security of their own; an unknown type is unsupported.
        _ => SecurityInfo::default(),
    }
}

/// `analyzeSingBoxOutbound`'s part after the type checks: a sing-box outbound loaded as its own type, with
/// its server's privacy.
pub(crate) fn sing_box_outbound_security(o: &Obj) -> SecurityInfo {
    let class = match o.get("type").and_then(Value::as_str).unwrap_or_default() {
        "hysteria2" => "hysteria",
        other => other,
    };
    with_private_server(bean_security(class, o), &address_of(class, o))
}

/// `outbound::GetSecurity()`: what the profile's own settings give; most callers want [`effective_security`].
pub fn get_security(outbound: &Outbound) -> SecurityInfo {
    let o = outbound.json();
    bean_security(class_of(o), o)
}

/// [`effective_security`] given just the one setting it reads.
pub fn effective_security_with(outbound: &Outbound, skip_cert: bool) -> SecurityInfo {
    let o = outbound.json();
    let class = class_of(o);
    let mut info = bean_security(class, o);
    // Only TLS::Build injects skip_cert: naive builds its own TLS object, and custom JSON passes through untouched.
    if info.ca_verified && has_tls(class) && !limited_tls(class) && skip_cert {
        info.label = "Compromised".into();
        info.level = SecurityLevel::Weak;
        info.compromised = true;
    }
    if !info.is_dangerous() {
        return info;
    }
    with_private_server(info, &address_of(class, o))
}

/// `outbound::EffectiveSecurity()`: [`get_security`] plus what the profile can't see, a private server
/// and the global `skip_cert`.
pub fn effective_security(outbound: &Outbound, settings: &Settings) -> SecurityInfo {
    effective_security_with(outbound, settings.skip_cert)
}

/// `outbound::DisplaySecurity()`: "transport+label", behind "⚠️ " when dangerous; empty without a label.
/// The profiles table's Type column shows it as `"{DisplayType} ({this})"` when `show_config_security` is on.
pub fn display_security(outbound: &Outbound, settings: &Settings) -> String {
    let info = effective_security(outbound, settings);
    if info.label.is_empty() {
        return String::new();
    }
    let text = if info.transport.is_empty() {
        info.label.clone()
    } else {
        format!("{}+{}", info.transport, info.label)
    };
    if info.is_dangerous() {
        format!("⚠️ {text}")
    } else {
        text
    }
}

/// The Type column's tooltip with `show_config_security` on (`ProfilesTableModel::data`, English).
pub fn security_tooltip(outbound: &Outbound, settings: &Settings) -> Option<&'static str> {
    let info = effective_security(outbound, settings);
    if info.compromised {
        Some("Certificate checks off: \"Skip TLS certificate authentication\" is set.")
    } else if info.is_dangerous() {
        Some("This config's traffic is not properly protected.")
    } else {
        None
    }
}

/// What `MainWindow::on_menu_remove_insecure_triggered` deletes: the group's members, in member order,
/// whose [`effective_security`] is insecure. Members missing from `profiles` are skipped.
pub fn insecure_profiles(
    group: &Group,
    profiles: &HashMap<i64, Profile>,
    settings: &Settings,
) -> Vec<i64> {
    group
        .profile_order
        .iter()
        .filter(|id| {
            profiles
                .get(id)
                .is_some_and(|p| effective_security(&p.outbound, settings).is_insecure())
        })
        .copied()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use SecurityLevel::{None as Plain, Secure, Unknown, Weak};

    fn bean(v: Value) -> Outbound {
        Outbound::from_json(v.as_object().cloned().unwrap())
    }

    fn sec(v: Value) -> (String, String, SecurityLevel) {
        let i = get_security(&bean(v));
        (i.transport, i.label, i.level)
    }

    fn eff(v: Value, skip_cert: bool) -> SecurityInfo {
        effective_security_with(&bean(v), skip_cert)
    }

    fn t(transport: &str, label: &str, level: SecurityLevel) -> (String, String, SecurityLevel) {
        (transport.into(), label.into(), level)
    }

    fn custom(subtype: &str, config: Value) -> Value {
        json!({"type": "custom", "name": "c", "subtype": subtype, "config": config.to_string()})
    }

    #[test]
    fn transport_names() {
        for (k, n) in [
            ("", ""),
            ("tcp", ""),
            ("raw", ""),
            ("ws", "WebSocket"),
            ("grpc", "gRPC"),
            ("http", "HTTP"),
            ("httpupgrade", "HTTPUpgrade"),
            ("xhttp", "XHTTP"),
            ("quic", "QUIC"),
            ("kcp", "KCP"),
            ("splithttp", "SPLITHTTP"),
        ] {
            assert_eq!(display_transport_name(k), n, "{k}");
        }
    }

    #[test]
    fn private_hosts() {
        for host in [
            "10.1.2.3",
            " 192.168.0.1 ",
            "127.1",
            "0x0a.1",
            "100.64.0.1",
            "172.31.255.255",
            "198.19.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "1",
            "::1",
            "::",
            "[fe80::1%eth0]",
            "fd00::1",
            "ff02::1",
            "::ffff:10.0.0.1",
            "router",
            "Router.",
            "nas.lan",
            "lan",
            "x.home.arpa",
            "a.example",
            "svc.internal",
            "printer.local",
            "localhost",
        ] {
            assert!(is_private_host(host), "{host}");
        }
        for host in [
            "",
            "8.8.8.8",
            "1.2.3",
            "010.1.1.1",
            "256.1.1.1",
            "2001:db8::1",
            "::ffff:8.8.8.8",
            "::1.2.3.4",
            "example.com",
            "my.lan.example.com",
            "-router",
            "router-",
            "rou_ter",
            "сервер",
            "172.32.0.1",
            "1.2.3.4.5",
        ] {
            assert!(!is_private_host(host), "{host}");
        }
    }

    #[test]
    fn tls_types() {
        let tls = |tls: Value| json!({"type": "trojan", "server": "t.example.com", "tls": tls});
        assert_eq!(sec(tls(json!({}))), t("", "Raw", Plain));
        assert_eq!(sec(tls(json!({"enabled": true}))), t("", "TLS", Secure));
        assert!(get_security(&bean(tls(json!({"enabled": true})))).ca_verified);
        assert_eq!(
            sec(tls(json!({"enabled": true, "insecure": true}))),
            t("", "Insecure TLS", Weak)
        );
        // A pin replaces the CA check, insecure or not; an empty string still counts as a pin list.
        for pins in [
            json!({"certificate_sha256": ["ab"]}),
            json!({"certificate_public_key_sha256": "x"}),
            json!({"certificate_sha256": ""}),
        ] {
            let mut o = pins.as_object().cloned().unwrap();
            o.insert("enabled".into(), true.into());
            o.insert("insecure".into(), true.into());
            let i = get_security(&bean(tls(Value::Object(o))));
            assert_eq!(
                (i.label.as_str(), i.level, i.ca_verified),
                ("TLS", Secure, false)
            );
        }
        assert_eq!(
            sec(tls(
                json!({"enabled": true, "insecure": true, "certificate_sha256": [1, 2]})
            )),
            t("", "Insecure TLS", Weak)
        );
        // Reality only counts with TLS on, and outranks insecure.
        assert_eq!(
            sec(tls(json!({"reality": {"enabled": true}}))),
            t("", "Raw", Plain)
        );
        assert_eq!(
            sec(tls(
                json!({"enabled": true, "insecure": true, "reality": {"enabled": true}})
            )),
            t("", "Reality", Secure)
        );
        let ws = json!({"type": "vless", "tls": {"enabled": true}, "transport": {"type": " WebSocket "}});
        assert_eq!(sec(ws), t("WebSocket", "TLS", Secure));
        assert_eq!(
            sec(json!({"type": "vless", "transport": {"type": "grpc"}})),
            t("gRPC", "Raw", Plain)
        );
        // Types that must use TLS ignore enabled.
        assert_eq!(
            sec(json!({"type": "hysteria2", "tls": {"enabled": false, "insecure": true}})),
            t("QUIC", "Insecure TLS", Weak)
        );
        assert_eq!(sec(json!({"type": "tuic"})), t("QUIC", "TLS", Secure));
        assert_eq!(sec(json!({"type": "anytls"})), t("", "TLS", Secure));
        assert_eq!(sec(json!({"type": "shadowtls"})), t("", "TLS", Secure));
        assert_eq!(
            sec(json!({"type": "trusttunnel", "quic": true})),
            t("QUIC", "TLS", Secure)
        );
        assert_eq!(
            sec(json!({"type": "trusttunnel", "tls": {"insecure": true}})),
            t("", "Insecure TLS", Weak)
        );
        // http has TLS but no transport; socks has neither.
        assert_eq!(
            sec(json!({"type": "http", "transport": {"type": "ws"}})),
            t("", "Raw", Plain)
        );
        assert_eq!(
            sec(json!({"type": "http", "tls": {"enabled": true}})),
            t("", "TLS", Secure)
        );
        assert_eq!(
            sec(json!({"type": "socks", "tls": {"enabled": true}})),
            t("", "Raw", Plain)
        );
    }

    #[test]
    fn naive_and_masque() {
        // naive keeps none of insecure, the pins or Reality.
        let naive = json!({"type": "naive", "quic": true, "tls": {"insecure": true, "reality": {"enabled": true}}});
        assert_eq!(sec(naive.clone()), t("QUIC", "TLS", Secure));
        // skip_cert never reaches naive's own TLS object.
        assert_eq!(eff(naive, true).label, "TLS");
        assert_eq!(sec(json!({"type": "naive"})), t("", "TLS", Secure));
        let masque = json!({"type": "masque", "tls": {"insecure": true}});
        assert_eq!(sec(masque), t("", "Insecure TLS", Weak));
        let pinned = json!({"type": "masque", "peer_public_key": "k", "tls": {"insecure": true}});
        assert_eq!(sec(pinned.clone()), t("", "TLS", Secure));
        assert!(!get_security(&bean(pinned.clone())).ca_verified);
        assert_eq!(eff(pinned, true).label, "TLS");
        assert_eq!(eff(json!({"type": "masque"}), true).label, "Compromised");
    }

    #[test]
    fn own_encryption_types() {
        for kind in ["dnstt", "mieru", "snell"] {
            assert_eq!(sec(json!({"type": kind})), t("", "Encrypted", Secure));
        }
        assert_eq!(
            sec(json!({"type": "tailscale"})),
            t("WireGuard", "Encrypted", Secure)
        );
        assert_eq!(
            sec(json!({"type": "wireguard"})),
            t("", "Encrypted", Secure)
        );
        assert_eq!(
            sec(json!({"type": "wireguard", "amnezia_wg": {"jc": 4}})),
            t("AmneziaWG", "Encrypted", Secure)
        );
        assert_eq!(
            sec(json!({"type": "wireguard", "amnezia_wg": {}})),
            t("", "Encrypted", Secure)
        );
        for kind in ["autoselector", "chain", "direct", "extracore", "bogus"] {
            assert_eq!(sec(json!({"type": kind})), t("", "", Unknown));
        }
        assert_eq!(
            display_security(&bean(json!({"type": "direct"})), &Settings::default()),
            ""
        );
    }

    #[test]
    fn ciphers() {
        let ss = |m: Value| sec(json!({"type": "shadowsocks", "method": m}));
        assert_eq!(ss(json!("")), t("", "Raw", Plain));
        assert_eq!(ss(json!("none")), t("", "Raw", Plain));
        assert_eq!(ss(json!("rc4-md5")), t("", "Weak Cipher", Weak));
        assert_eq!(ss(json!("aes-256-cfb")), t("", "Weak Cipher", Weak));
        assert_eq!(ss(json!("aes-256-gcm")), t("", "Encrypted", Secure));
        assert_eq!(
            ss(json!("2022-blake3-aes-128-gcm")),
            t("", "Encrypted", Secure)
        );
        assert_eq!(sec(json!({"type": "shadowsocks"})), t("", "Raw", Plain));

        let mdns = |v: Value| {
            let mut o = json!({"type": "masterdns"});
            if !v.is_null() {
                o["encryption_method"] = v;
            }
            sec(o)
        };
        assert_eq!(mdns(Value::Null), t("", "Weak Cipher", Weak));
        assert_eq!(mdns(json!(" None ")), t("", "Raw", Plain));
        assert_eq!(mdns(json!("aes-128-gcm")), t("", "Plaintext Replies", Weak));
        assert_eq!(mdns(json!("chacha20")), t("", "Weak Cipher", Weak));
        assert_eq!(mdns(json!(3)), t("", "Weak Cipher", Weak));

        let vmess = |v: Value| sec(v);
        assert_eq!(vmess(json!({"type": "vmess"})), t("", "Insecure", Weak));
        assert_eq!(
            vmess(json!({"type": "vmess", "security": "none"})),
            t("", "Raw", Plain)
        );
        assert_eq!(
            vmess(json!({"type": "vmess", "security": "zero", "transport": {"type": "ws"}})),
            t("WebSocket", "Raw", Plain)
        );
        assert_eq!(
            vmess(json!({"type": "vmess", "security": "aes-128-gcm", "transport": {"type": "ws"}})),
            t("WebSocket", "Insecure", Weak)
        );
        assert_eq!(
            vmess(json!({"type": "vmess", "security": "none", "tls": {"enabled": true}})),
            t("", "TLS", Secure)
        );
    }

    #[test]
    fn vpn_and_ssh() {
        let oc = |tls: Value| sec(json!({"type": "openconnect", "tls": tls}));
        assert_eq!(oc(json!({})), t("", "TLS", Secure));
        assert_eq!(oc(json!({"insecure": true})), t("", "Insecure TLS", Weak));
        assert_eq!(
            oc(json!({"insecure": true, "peer_fingerprint": "\n\n"})),
            t("", "Insecure TLS", Weak)
        );
        assert_eq!(
            oc(json!({"insecure": true, "peer_fingerprint": ["pin-sha256:x"]})),
            t("", "TLS", Secure)
        );

        let ovpn = |v: Value| sec(v);
        assert_eq!(
            ovpn(
                json!({"type": "openvpn", "mode": " static_key ", "tls": {"certificate_path": "/ca"}})
            ),
            t("", "Static Key", Weak)
        );
        assert_eq!(
            ovpn(json!({"type": "openvpn"})),
            t("", "Unverified TLS", Weak)
        );
        for tls in [
            json!({"certificate": "-----BEGIN"}),
            json!({"certificate": [""]}),
            json!({"certificate_path": "/ca.pem"}),
            json!({"peer_fingerprint": ["ab"]}),
        ] {
            assert_eq!(
                ovpn(json!({"type": "openvpn", "tls": tls})),
                t("", "TLS", Secure),
                "{tls}"
            );
        }
        assert_eq!(
            ovpn(json!({"type": "openvpn", "tls": {"certificate": "\n"}})),
            t("", "Unverified TLS", Weak)
        );

        let ssh = |k: Value| sec(json!({"type": "ssh", "host_key": k}));
        assert_eq!(ssh(json!([" ", ""])), t("", "Unverified Host Key", Weak));
        assert_eq!(ssh(json!("  ")), t("", "Unverified Host Key", Weak));
        assert_eq!(ssh(json!(["ssh-ed25519 AAAA"])), t("", "Encrypted", Secure));
        assert_eq!(
            sec(json!({"type": "ssh"})),
            t("", "Unverified Host Key", Weak)
        );
    }

    #[test]
    fn effective_and_display() {
        let settings = Settings {
            skip_cert: true,
            ..Settings::default()
        };
        let trojan = json!({"type": "trojan", "server": "t.example.com", "tls": {"enabled": true}, "transport": {"type": "ws"}});
        let i = effective_security(&bean(trojan.clone()), &settings);
        assert_eq!((i.label.as_str(), i.level), ("Compromised", Weak));
        assert!(i.compromised && i.is_dangerous() && !i.is_insecure());
        assert_eq!(
            display_security(&bean(trojan.clone()), &settings),
            "⚠️ WebSocket+Compromised"
        );
        assert_eq!(
            security_tooltip(&bean(trojan.clone()), &settings),
            Some("Certificate checks off: \"Skip TLS certificate authentication\" is set.")
        );
        assert_eq!(
            display_security(&bean(trojan.clone()), &Settings::default()),
            "WebSocket+TLS"
        );
        assert_eq!(security_tooltip(&bean(trojan), &Settings::default()), None);
        // A private server makes any weakness moot, the global one included.
        let private = json!({"type": "trojan", "server": "192.168.1.2", "tls": {"enabled": true}});
        let i = eff(private, true);
        assert_eq!(
            (i.label.as_str(), i.level, i.compromised),
            ("Private", Secure, false)
        );
        let socks = json!({"type": "socks", "server": "proxy.lan"});
        assert_eq!(display_security(&bean(socks), &settings), "Private");
        let socks = json!({"type": "socks", "server": "203.0.114.1"});
        assert_eq!(display_security(&bean(socks.clone()), &settings), "⚠️ Raw");
        assert!(eff(socks.clone(), false).is_insecure());
        assert_eq!(
            security_tooltip(&bean(socks), &settings),
            Some("This config's traffic is not properly protected.")
        );
        // An IDN host is checked in its ACE form, which a dotless one makes a local name.
        let idn = json!({"type": "socks", "server": "сервер"});
        assert_eq!(eff(idn, false).label, "Private");
        // A WireGuard / Tailscale address is the peer's / the control URL; they are secure anyway.
        assert_eq!(
            eff(json!({"type": "http", "server": "8.8.8.8"}), false).label,
            "Raw"
        );
        // get_security does not see the private server.
        assert_eq!(
            get_security(&bean(json!({"type": "socks", "server": "10.0.0.1"}))).label,
            "Raw"
        );
    }

    fn xray(stream: Value, encryption: &str, server: &str) -> Value {
        json!({"protocol": "vless", "tag": "x",
            "settings": {"address": server, "port": 443, "id": "u", "encryption": encryption},
            "streamSettings": stream})
    }

    #[test]
    fn xray_vless() {
        let reality = xray(
            json!({"network": "grpc", "security": "reality", "realitySettings": {"serverName": "a"}}),
            "none",
            "v.example.com",
        );
        assert_eq!(sec(reality), t("gRPC", "Reality", Secure));
        let tls = xray(
            json!({"network": "ws", "security": "tls", "tlsSettings": {"allowInsecure": true}}),
            "none",
            "v.example.com",
        );
        // The Xray stream's TLS counts whatever it allows, and skip_cert does not reach it.
        assert_eq!(sec(tls.clone()), t("WebSocket", "TLS", Secure));
        assert_eq!(eff(tls, true).label, "TLS");
        let raw = xray(json!({"network": "raw"}), "none", "v.example.com");
        assert_eq!(sec(raw.clone()), t("", "Raw", Plain));
        assert_eq!(display_security(&bean(raw), &Settings::default()), "⚠️ Raw");
        let private = xray(json!({"network": "raw"}), "none", "10.0.0.9");
        assert_eq!(eff(private, false).label, "Private");
        let encrypted = xray(
            json!({"network": "raw"}),
            "mlkem768x25519plus.native.0rtt.x",
            "v.example.com",
        );
        assert_eq!(sec(encrypted), t("", "Encrypted", Secure));
        let kcp = xray(
            json!({"network": "kcp", "finalmask": {"udp": [{"type": "xdns", "settings": {"domain": "t.example.com"}}]}}),
            "none",
            "v.example.com",
        );
        assert_eq!(sec(kcp).0, "XDNS");
    }

    #[test]
    fn xray_download_leg() {
        let xhttp = |leg: Value, encryption: &str, server: &str| {
            xray(
                json!({"network": "xhttp", "security": "tls", "tlsSettings": {"serverName": "a"},
                    "xhttpSettings": {"path": "/p", "extra": {"downloadSettings": leg}}}),
                encryption,
                server,
            )
        };
        let plain = json!({"address": "dl.example.com", "port": 80, "network": "xhttp"});
        let i = get_security(&bean(xhttp(plain.clone(), "none", "v.example.com")));
        assert_eq!(
            (
                i.transport.as_str(),
                i.label.as_str(),
                i.level,
                i.public_leg
            ),
            ("XHTTP", "Raw download", Plain, true)
        );
        // A weaker public leg is not made moot by a private profile address.
        let i = eff(xhttp(plain.clone(), "none", "10.0.0.1"), false);
        assert_eq!(i.label, "Raw download");
        // VLESS Encryption wraps both legs.
        assert_eq!(
            sec(xhttp(
                plain,
                "mlkem768x25519plus.native.0rtt.x",
                "v.example.com"
            ))
            .1,
            "TLS"
        );
        let insecure = json!({"address": "dl.example.com", "port": 443, "network": "xhttp",
            "security": "tls", "tlsSettings": {"allowInsecure": true}});
        assert_eq!(
            sec(xhttp(insecure, "none", "v.example.com")),
            t("XHTTP", "Insecure TLS download", Weak)
        );
        let pinned = json!({"address": "dl.example.com", "port": 443, "network": "xhttp",
            "security": "tls", "tlsSettings": {"allowInsecure": true, "pinnedPeerCertSha256": " ,ab"}});
        assert_eq!(sec(xhttp(pinned, "none", "v.example.com")).1, "TLS");
        let blank_pin = json!({"address": "dl.example.com", "port": 443, "network": "xhttp",
            "security": "TLS", "tlsSettings": {"allowInsecure": true, "verifyPeerCertByName": " , "}});
        assert_eq!(
            sec(xhttp(blank_pin, "none", "v.example.com")).1,
            "Insecure TLS download"
        );
        let private_leg = json!({"address": "10.1.1.1", "port": 80, "network": "xhttp"});
        assert_eq!(sec(xhttp(private_leg, "none", "v.example.com")).1, "TLS");
        let reality_leg = json!({"address": "dl.example.com", "port": 443, "network": "xhttp", "security": "reality"});
        assert_eq!(sec(xhttp(reality_leg, "none", "v.example.com")).1, "TLS");
    }

    #[test]
    fn download_leg_rules() {
        let leg = |v: Value| vec![v.as_object().cloned().unwrap()];
        let base = SecurityInfo::new("TLS", "XHTTP", Secure);
        let plain = leg(json!({"address": "dl.example.com"}));
        let unverified = leg(
            json!({"address": "dl.example.com", "security": "tls", "tlsSettings": {"allowInsecure": true}}),
        );
        // Nothing to weaken: no leg, or an unknown label.
        assert_eq!(
            with_xray_download_leg(base.clone(), "h.example.com", &[]),
            base
        );
        assert_eq!(
            with_xray_download_leg(SecurityInfo::default(), "h.example.com", &plain),
            SecurityInfo::default()
        );
        // A dangerous label to a public host gives way only to a weaker leg.
        let weak = SecurityInfo::new("Insecure", "", Weak);
        assert_eq!(
            with_xray_download_leg(weak.clone(), "h.example.com", &unverified),
            weak
        );
        assert_eq!(
            with_xray_download_leg(weak.clone(), "h.example.com", &plain).label,
            "Raw download"
        );
        let raw = SecurityInfo::new("Raw", "", Plain);
        assert_eq!(
            with_xray_download_leg(raw.clone(), "h.example.com", &plain),
            raw
        );
        // To a private host the label does not count, so the leg sets it.
        assert_eq!(
            with_xray_download_leg(raw, "10.0.0.1", &plain).label,
            "Raw download"
        );
        assert_eq!(
            with_xray_download_leg(base, "h.example.com", &unverified).label,
            "Insecure TLS download"
        );
    }

    #[test]
    fn custom_sing_box() {
        let out = |c: Value| sec(custom("outbound", c));
        assert_eq!(
            out(
                json!({"type": "trojan", "server": "t.example.com", "tls": {"enabled": true, "insecure": true}})
            ),
            t("", "Insecure TLS", Weak)
        );
        // The inner outbound's private server counts even without EffectiveSecurity.
        assert_eq!(
            out(json!({"type": "socks", "server": "10.0.0.1"})),
            t("", "Private", Secure)
        );
        for kind in [
            "", "custom", "selector", "urltest", "direct", "block", "dns", "unknown",
        ] {
            assert_eq!(
                out(json!({"type": kind, "server": "s"})),
                t("", "", Unknown),
                "{kind}"
            );
        }
        // CA-verified inside custom JSON: skip_cert never reaches it.
        let tls = custom(
            "outbound",
            json!({"type": "vless", "server": "v.example.com", "tls": {"enabled": true}}),
        );
        assert_eq!(eff(tls, true).label, "TLS");
        // EffectiveSecurity reads the custom outbound's server.
        let socks = custom("outbound", json!({"type": "socks", "server": "8.8.8.8"}));
        assert_eq!(eff(socks, false).label, "Raw");

        let full = |c: Value| sec(custom("fullconfig", c));
        let outbounds = json!([
            {"type": "selector", "tag": "sel", "outbounds": ["b", "a"]},
            {"type": "shadowsocks", "tag": "a", "method": "aes-128-gcm"},
            {"type": "shadowsocks", "tag": "b", "method": "rc4-md5"},
            {"type": "urltest", "tag": "auto", "outbounds": ["a"], "default": ""},
            {"type": "direct", "tag": "d"}
        ]);
        assert_eq!(
            full(json!({"outbounds": outbounds})),
            t("", "Weak Cipher", Weak)
        );
        assert_eq!(
            full(json!({"outbounds": outbounds, "route": {"final": "auto"}})),
            t("", "Encrypted", Secure)
        );
        assert_eq!(
            full(json!({"outbounds": outbounds, "route": {"final": "d"}})),
            t("", "", Unknown)
        );
        assert_eq!(
            full(json!({"outbounds": outbounds, "route": {"final": "missing"}})),
            t("", "", Unknown)
        );
        let looped = json!([{"type": "selector", "tag": "s", "outbounds": ["s"]}]);
        assert_eq!(full(json!({"outbounds": looped})), t("", "", Unknown));
        assert_eq!(sec(custom("bogus", json!({}))), t("", "", Unknown));
    }

    #[test]
    fn custom_xray() {
        let out = |c: Value| sec(custom("xrayoutbound", c));
        let vmess = json!({"protocol": "vmess", "settings": {"vnext": [{"address": "v.example.com", "port": 1}]}});
        assert_eq!(out(vmess.clone()), t("", "Insecure", Weak));
        let mut ws = vmess.clone();
        ws["streamSettings"] =
            json!({"network": "WS", "security": "tls", "tlsSettings": {"allowInsecure": true}});
        assert_eq!(out(ws), t("WebSocket", "Insecure TLS", Weak));
        let private = json!({"protocol": "vless", "settings": {"vnext": [{"address": "10.0.0.2", "port": 1}]}});
        assert_eq!(out(private), t("", "Private", Secure));
        let ss = json!({"protocol": "shadowsocks", "settings": {"servers": [{"address": "s.example.com", "method": "AES-256-GCM"}]}});
        assert_eq!(out(ss), t("", "Encrypted", Secure));
        let ss_none = json!({"protocol": "shadowsocks", "settings": {"servers": [{"address": "s.example.com", "method": "plain"}]}});
        assert_eq!(out(ss_none), t("", "Raw", Plain));
        assert_eq!(
            out(json!({"protocol": "wireguard", "settings": {"address": "w.example.com"}})),
            t("", "Encrypted", Secure)
        );
        let vless_enc = json!({"protocol": "vless", "settings": {"vnext": [{"address": "v.example.com",
            "users": [{"id": "u", "encryption": "mlkem768x25519plus.native.0rtt.k"}]}]}});
        assert_eq!(out(vless_enc), t("", "Encrypted", Secure));
        // Disagreeing spellings: the protocol is unknown, a security only if every spelling agrees.
        let split = json!({"protocol": "vmess", "Protocol": "vless",
            "streamSettings": {"security": "tls"}, "StreamSettings": {"security": "TLS"}});
        assert_eq!(out(split), t("", "TLS", Secure));
        let disagree = json!({"protocol": "vmess", "streamSettings": {"security": "tls"}, "StreamSettings": {"security": "reality"}});
        assert_eq!(out(disagree), t("", "Insecure", Weak));
        let null_stream = json!({"protocol": "trojan", "streamSettings": {"security": "tls"}, "StreamSettings": null});
        assert_eq!(out(null_stream), t("", "Raw", Plain));
        for p in ["", "freedom", "Blackhole", "dns", "loopback"] {
            assert_eq!(out(json!({"protocol": p})), t("", "", Unknown), "{p}");
        }
        let leg = json!({"protocol": "trojan", "settings": {"servers": [{"address": "t.example.com"}]},
            "streamSettings": {"network": "xhttp", "security": "tls",
                "xhttpSettings": {"downloadSettings": {"address": "dl.example.com", "port": 80, "network": "xhttp"}}}});
        assert_eq!(out(leg), t("XHTTP", "Raw download", Plain));

        let full = |c: Value| sec(custom("xrayfullconfig", c));
        let config = json!({"outbounds": [
            {"protocol": "freedom", "tag": "direct"},
            {"protocol": "trojan", "settings": {"servers": [{"address": "t.example.com"}]},
             "streamSettings": {"security": "reality"}}
        ]});
        assert_eq!(full(config), t("", "Reality", Secure));
        assert_eq!(
            full(json!({"outbounds": [{"protocol": "dns"}]})),
            t("", "", Unknown)
        );

        // EffectiveSecurity's address is the destination Xray dials.
        let raw = custom(
            "xrayoutbound",
            json!({"protocol": "trojan", "settings": {"address": "8.8.4.4"}}),
        );
        assert_eq!(eff(raw, false).label, "Raw");
    }

    #[test]
    fn insecure_members() {
        let profile = |id: i64, v: Value| {
            let mut p = Profile::new(1, bean(v));
            p.id = id;
            (id, p)
        };
        let profiles: HashMap<i64, Profile> = [
            profile(1, json!({"type": "socks", "server": "8.8.8.8"})),
            profile(
                2,
                json!({"type": "trojan", "server": "t.example.com", "tls": {"enabled": true}}),
            ),
            profile(
                3,
                json!({"type": "shadowsocks", "server": "s.example.com", "method": "rc4-md5"}),
            ),
            profile(4, json!({"type": "socks", "server": "10.0.0.1"})),
            profile(5, json!({"type": "direct"})),
        ]
        .into_iter()
        .collect();
        let group = Group {
            profile_order: vec![3, 9, 2, 1, 4, 5],
            ..Group::default()
        };
        let settings = Settings {
            skip_cert: true,
            ..Settings::default()
        };
        // Compromised by skip_cert alone is no reason to delete.
        assert_eq!(insecure_profiles(&group, &profiles, &settings), [3, 1]);
    }
}
