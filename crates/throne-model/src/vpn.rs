//! The VPN endpoints: OpenVPN and OpenConnect, ported from `src/configs/outbounds/{openvpn,openconnect}.cpp`
//! and the file importers in `src/configs/sub/vpnFileImport.cpp` (`.ovpn` configurations, OpenConnect
//! command lines and option files, AnyConnect / Cisco Secure Client XML profiles).
//!
//! Beans are read with [`OpenVpn::from_json`] / [`OpenConnect::from_json`] (`ParseFromJson`; `importing`
//! is an active `ParseDiag` scope), stored with `to_json` (`ExportToJson`), checked with `problem` (the
//! errors of `Validate`) and built with `build_fields_for` (`Build()` without the dial fields and the tag);
//! a profile bound to an OTP entry takes its codes from the build environment of [`crate::vpn_auth`].
//! Interactive sign-in challenges are a runtime feature (throne-app's `vpn_auth`).

use std::net::{Ipv4Addr, Ipv6Addr};

use serde_json::{Map, Value};

use crate::diag::{Issue, Severity};
use crate::singbox::{host_problem, is_ipv4, to_ace_host};
use crate::xray::checks::{self, Check};

/// `reportItems`: the first item `rule` refuses.
fn report_items(
    report: &mut impl FnMut(&str, Check, &str),
    field: &str,
    items: &[String],
    rule: &dyn Fn(&str) -> Check,
) {
    if let Some((item, m)) = items.iter().find_map(|i| rule(i).map(|m| (i.clone(), m))) {
        report(field, Some(m), &item);
    }
}

/// `Checks::OtpPlaceholderUnbound`.
fn otp_placeholder_unbound(value: &str, otp_profile_id: i64) -> Option<String> {
    (otp_profile_id < 0 && value.contains("{otp}")).then(|| {
        "{otp} is replaced by a one-time code only when an OTP entry is selected.".to_owned()
    })
}

pub type Obj = Map<String, Value>;

pub mod editor;

/// `kTunnelDns*`: how a main profile uses the resolvers the server pushes.
pub const TUNNEL_DNS_NONE: &str = "none";
pub const TUNNEL_DNS_PREFER: &str = "prefer";
pub const TUNNEL_DNS_STRICT: &str = "strict";

// ---- QJsonValue semantics --------------------------------------------------------------------------

fn s<'a>(o: &'a Obj, key: &str) -> &'a str {
    o.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn b(o: &Obj, key: &str) -> bool {
    o.get(key).and_then(Value::as_bool).unwrap_or(false)
}

/// `toInt()`: a whole number within int, else 0.
fn qint(o: &Obj, key: &str) -> i64 {
    match o.get(key).and_then(Value::as_f64) {
        Some(n) if n.fract() == 0.0 && n >= f64::from(i32::MIN) && n <= f64::from(i32::MAX) => {
            n as i64
        }
        _ => 0,
    }
}

/// `toInteger()`: a whole number within qint64, else 0.
fn qint64(o: &Obj, key: &str) -> i64 {
    match o.get(key) {
        Some(Value::Number(n)) => n.as_i64().unwrap_or_else(|| {
            n.as_f64()
                .filter(|f| f.fract() == 0.0 && f.abs() < 9.2e18)
                .map_or(0, |f| f as i64)
        }),
        _ => 0,
    }
}

fn obj(o: &Obj, key: &str) -> Obj {
    o.get(key)
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

/// `ovpnListable` / `ocListable`: a bare string is split into its non-empty lines; an array gives every
/// item's `toString()`.
fn listable(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::String(t)) => t
            .split('\n')
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect(),
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| x.as_str().unwrap_or_default().to_owned())
            .collect(),
        _ => Vec::new(),
    }
}

/// `QListStr2QJsonArray`: blank items are left out.
fn str_array(items: &[String]) -> Value {
    Value::Array(
        items
            .iter()
            .filter(|x| !x.trim().is_empty())
            .map(|x| Value::String(x.clone()))
            .collect(),
    )
}

fn put_str(out: &mut Obj, key: &str, value: &str) {
    if !value.is_empty() {
        out.insert(key.into(), value.into());
    }
}

/// A non-empty list is written even when every item is blank (as an empty array).
fn put_list(out: &mut Obj, key: &str, items: &[String]) {
    if !items.is_empty() {
        out.insert(key.into(), str_array(items));
    }
}

fn put_true(out: &mut Obj, key: &str, value: bool) {
    if value {
        out.insert(key.into(), true.into());
    }
}

fn put_positive(out: &mut Obj, key: &str, value: i64) {
    if value > 0 {
        out.insert(key.into(), value.into());
    }
}

fn put_obj(out: &mut Obj, key: &str, value: Obj) {
    if !value.is_empty() {
        out.insert(key.into(), Value::Object(value));
    }
}

/// `QString::toUpper` of a trimmed name.
fn upper(text: &str) -> String {
    text.trim().to_uppercase()
}

// ---- Validation -------------------------------------------------------------------------------------

fn bad(message: &str) -> Check {
    Some(message.to_owned())
}

/// `Validation::ParseDurationNs`.
fn duration_ns(text: &str) -> Option<i64> {
    crate::dnstunnel::parse_duration_ns(text)
}

/// `Validation::Duration` (empty allowed, not negative).
fn duration(text: &str, whole_seconds: bool, max_ns: Option<i64>) -> Check {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    let Some(ns) = duration_ns(t) else {
        return bad(
            "Not a duration. Use a number followed by a unit (ns, us, ms, s, m, h or d), for example 500ms or 1m30s.",
        );
    };
    if ns < 0 {
        return bad("Must not be negative.");
    }
    if whole_seconds && ns % 1_000_000_000 != 0 {
        return bad("Use whole seconds, for example 30s.");
    }
    if max_ns.is_some_and(|max| ns > max) {
        return bad("Must be at most 10m.");
    }
    None
}

/// `IsValidDuration`: a non-empty duration the core reads.
fn is_valid_duration(text: &str) -> bool {
    !text.trim().is_empty() && duration(text, false, None).is_none()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    Any,
    V4,
    V6,
}

/// `Validation::Ip`.
fn ip(text: &str, family: Family, empty_allowed: bool) -> Check {
    let t = text.trim();
    if t.is_empty() {
        return if empty_allowed {
            None
        } else {
            bad("This field is required.")
        };
    }
    use crate::route_edit::checks::Family as F;
    let f = match family {
        Family::Any => F::Any,
        Family::V4 => F::V4,
        Family::V6 => F::V6,
    };
    crate::diag::rules::ip(t, f, crate::diag::rules::Empty::Required)
}

/// `Validation::Cidr` (required).
fn cidr(text: &str) -> Check {
    crate::diag::rules::cidr(
        text,
        crate::route_edit::checks::Family::Any,
        false,
        crate::diag::rules::Empty::Required,
    )
}

/// `Validation::OneOf` (empty allowed).
fn one_of(text: &str, allowed: &[&str]) -> Check {
    crate::diag::rules::one_of(text, allowed)
}

/// `Validation::OneOf` with an empty value refused.
fn one_of_required(text: &str, allowed: &[&str]) -> Check {
    if text.trim().is_empty() {
        return bad("This field is required.");
    }
    one_of(text, allowed)
}

/// `Validation::Required`.
fn required(text: &str) -> Check {
    if text.trim().is_empty() {
        bad("This field is required.")
    } else {
        None
    }
}

/// `QHostAddress(text).protocol() == IPv6Protocol` (a scope id allowed, no brackets).
fn is_qt_ipv6(text: &str) -> bool {
    let t = text.trim();
    let addr = t.rsplit_once('%').map_or(t, |(a, _)| a);
    addr.parse::<Ipv6Addr>().is_ok()
}

/// `WrapIPV6Host`.
fn wrap_ipv6_host(host: &str) -> String {
    if is_qt_ipv6(host) {
        format!("[{}]", host.replace(['[', ']'], ""))
    } else {
        host.to_owned()
    }
}

/// `QString::toInt` / `toLongLong` (base 10, surrounding whitespace and a sign accepted).
fn qt_to_int(text: &str) -> Option<i64> {
    let t = text.trim();
    let digits = t.strip_prefix(['+', '-']).unwrap_or(t);
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    t.parse::<i64>().ok()
}

/// `QString::toInt(&ok)` within int.
fn qt_to_int32(text: &str) -> Option<i64> {
    qt_to_int(text).filter(|v| i32::try_from(*v).is_ok())
}

/// `QString::toUInt(&ok)`.
fn qt_to_uint(text: &str) -> Option<u32> {
    let t = text.trim();
    let digits = t.strip_prefix('+').unwrap_or(t);
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u32>().ok()
}

/// `QHostAddress::setAddress` for an IPv4 netmask: `inet_aton`-style short forms are not needed here.
fn parse_netmask_prefix(mask: &str) -> Option<u32> {
    let addr: Ipv4Addr = mask.trim().parse().ok()?;
    let bits = u32::from(addr);
    let ones = bits.leading_ones();
    (bits.checked_shl(ones).unwrap_or(0) == 0).then_some(ones)
}

/// `QHostAddress::parseSubnet`: the network prefix (host bits cleared) and its length.
fn parse_subnet(subnet: &str) -> Option<(String, u32)> {
    if subnet.is_empty() {
        return None;
    }
    let slash = subnet.find('/');
    let net = slash.map_or(subnet, |i| &subnet[..i]);
    let is_v6 = net.contains(':');
    let mut netmask: Option<u32> = None;
    if let Some(i) = slash {
        let rest = &subnet[i + 1..];
        if !is_v6 && rest.contains('.') {
            netmask = Some(parse_netmask_prefix(rest)?);
        } else {
            netmask = Some(qt_to_uint(rest)?);
        }
    }
    if is_v6 {
        let bits = netmask.unwrap_or(128);
        if bits > 128 {
            return None;
        }
        let t = net.trim();
        let addr = t.rsplit_once('%').map_or(t, |(a, _)| a);
        let value = u128::from(addr.parse::<Ipv6Addr>().ok()?);
        let masked = if bits == 0 {
            0
        } else {
            value & (u128::MAX << (128 - bits))
        };
        return Some((Ipv6Addr::from(masked).to_string(), bits));
    }
    if netmask.is_some_and(|m| m > 32) {
        return None;
    }
    let mut parts: Vec<&str> = net.split('.').collect();
    if parts.len() > 4 {
        return None;
    }
    if parts.last().is_some_and(|p| p.is_empty()) {
        parts.pop();
    }
    let mut addr: u32 = 0;
    for i in 0..4 {
        let byte = match parts.get(i) {
            Some(p) => qt_to_uint(p).filter(|v| *v <= 255)?,
            None => 0,
        };
        addr = (addr << 8) | byte;
    }
    let bits = match netmask {
        None => 8 * parts.len() as u32,
        Some(0) => {
            addr = 0;
            0
        }
        Some(m) => {
            if m != 32 {
                addr &= u32::MAX << (32 - m);
            }
            m
        }
    };
    Some((Ipv4Addr::from(addr).to_string(), bits))
}

// ---- OpenVPN ----------------------------------------------------------------------------------------

/// `openvpnNetworks`.
const OPENVPN_NETWORKS: &[&str] = &["", "udp", "udp4", "udp6", "tcp", "tcp4", "tcp6"];

const OVPN_CBC_CIPHERS: &[&str] = &[
    "BF-CBC",
    "DES-CBC",
    "DES-EDE-CBC",
    "DES-EDE3-CBC",
    "CAST5-CBC",
    "AES-128-CBC",
    "AES-192-CBC",
    "AES-256-CBC",
    "ARIA-128-CBC",
    "ARIA-192-CBC",
    "ARIA-256-CBC",
    "CAMELLIA-128-CBC",
    "CAMELLIA-192-CBC",
    "CAMELLIA-256-CBC",
    "SEED-CBC",
    "SM4-CBC",
];

/// sing-openvpn `staticCipherKeySize`.
fn ovpn_static_cipher(name: &str) -> bool {
    name == "NONE" || OVPN_CBC_CIPHERS.contains(&name)
}

/// sing-openvpn `validateDataCipherName`.
fn ovpn_data_cipher(name: &str) -> bool {
    const AEAD: &[&str] = &[
        "AES-128-GCM",
        "AES-192-GCM",
        "AES-256-GCM",
        "CHACHA20-POLY1305",
    ];
    if ovpn_static_cipher(name) || AEAD.contains(&name) {
        return true;
    }
    if let Some(base) = name
        .strip_suffix("-CFB")
        .or_else(|| name.strip_suffix("-OFB"))
    {
        return OVPN_CBC_CIPHERS.contains(&format!("{base}-CBC").as_str());
    }
    false
}

/// `ovpnDurationNs`: an empty value is 0.
fn ovpn_duration_ns(text: &str) -> Option<i64> {
    let t = text.trim();
    if t.is_empty() {
        return Some(0);
    }
    duration_ns(t)
}

/// `ovpnDurationSet`: an unparsable value counts as set.
fn ovpn_duration_set(text: &str) -> bool {
    ovpn_duration_ns(text).unwrap_or(1) != 0
}

/// `ovpnDurationRule`.
fn ovpn_duration_rule(text: &str, whole_seconds: bool) -> Check {
    checks::check!(duration(text, whole_seconds, None));
    let ns = ovpn_duration_ns(text).unwrap_or(0);
    if ns > 0 && ns < 1_000_000_000 {
        return bad("Must be 0 or at least 1s.");
    }
    None
}

/// The OpenVPN rules of `Checks::OpenVPN*`.
pub mod ovpn_checks {
    use super::*;

    pub fn cipher_name(name: &str) -> Check {
        let up = upper(name);
        if up.is_empty() || ovpn_data_cipher(&up) {
            return None;
        }
        if up.contains(':') {
            return bad("Separate the ciphers with commas, not colons.");
        }
        bad(
            "Not an OpenVPN cipher name. Use a name such as AES-256-GCM, CHACHA20-POLY1305 or AES-256-CBC.",
        )
    }

    pub fn digest(name: &str) -> Check {
        one_of(
            &upper(name),
            &[
                "SHA1",
                "SHA224",
                "SHA256",
                "SHA384",
                "SHA512",
                "RIPEMD160",
                "MD5",
                "NONE",
            ],
        )
    }

    pub fn normalize_fingerprint(line: &str) -> String {
        line.chars()
            .filter(|c| *c != ':' && !c.is_whitespace())
            .flat_map(char::to_lowercase)
            .collect()
    }

    pub fn fingerprint(line: &str) -> Check {
        let hex = normalize_fingerprint(line);
        if hex.is_empty()
            || (hex.len() == 64 && hex.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
        {
            return None;
        }
        bad("Use the certificate's SHA-256 fingerprint: 64 hexadecimal characters, colons allowed.")
    }

    pub fn key_usage(item: &str) -> Check {
        // A refusal of `Validation::Hex` becomes the key usage message.
        checks::hex(item, 1, 16, false)?;
        bad("Use a hexadecimal key usage value such as a0 or 88.")
    }

    pub fn extended_key_usage(text: &str) -> Check {
        const NAMES: &[&str] = &[
            "server",
            "client",
            "TLS Web Server Authentication",
            "TLS Web Client Authentication",
            "Code Signing",
            "E-mail Protection",
            "IPSec End System",
            "IPSec Tunnel",
            "IPSec User",
            "Time Stamping",
            "OCSP Signing",
            "Any Extended Key Usage",
            "Microsoft Server Gated Crypto",
            "Netscape Server Gated Crypto",
            "Microsoft Commercial Code Signing",
            "Microsoft Individual Code Signing",
        ];
        let value = text.trim();
        if value.is_empty() || NAMES.contains(&value) {
            return None;
        }
        let parts: Vec<&str> = value.split('.').collect();
        let oid = parts.len() >= 2
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.len() <= 9 && p.bytes().all(|c| c.is_ascii_digit()));
        if oid {
            return None;
        }
        bad("Use a name such as TLS Web Server Authentication or an OID such as 1.3.6.1.5.5.7.3.1.")
    }

    /// OpenVPN's TLS-ECDHE-RSA-WITH-... spelling becomes the TLS_ECDHE_RSA_WITH_... name the core knows.
    pub fn normalize_tls_cipher(text: &str) -> String {
        text.trim()
            .split(':')
            .map(|token| {
                let up = token.to_uppercase();
                if up.starts_with("TLS-") && up.contains("-WITH-") {
                    up.replace('-', "_")
                } else {
                    token.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join(":")
    }

    pub fn tls_cipher(text: &str) -> Check {
        const KNOWN: &[&str] = &[
            "RC4-SHA",
            "DES-CBC3-SHA",
            "AES128-SHA",
            "AES256-SHA",
            "AES128-SHA256",
            "AES128-GCM-SHA256",
            "AES256-GCM-SHA384",
            "ECDHE-ECDSA-AES128-SHA",
            "ECDHE-ECDSA-AES256-SHA",
            "ECDHE-ECDSA-RC4-SHA",
            "ECDHE-RSA-RC4-SHA",
            "ECDHE-RSA-DES-CBC3-SHA",
            "ECDHE-RSA-AES128-SHA",
            "ECDHE-RSA-AES256-SHA",
            "ECDHE-ECDSA-AES128-SHA256",
            "ECDHE-RSA-AES128-SHA256",
            "ECDHE-ECDSA-AES128-GCM-SHA256",
            "ECDHE-RSA-AES128-GCM-SHA256",
            "ECDHE-ECDSA-AES256-GCM-SHA384",
            "ECDHE-RSA-AES256-GCM-SHA384",
            "ECDHE-ECDSA-CHACHA20-POLY1305",
            "ECDHE-RSA-CHACHA20-POLY1305",
            "TLS_RSA_WITH_RC4_128_SHA",
            "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
            "TLS_RSA_WITH_AES_128_CBC_SHA",
            "TLS_RSA_WITH_AES_256_CBC_SHA",
            "TLS_RSA_WITH_AES_128_CBC_SHA256",
            "TLS_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
            "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
            "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
            "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
            "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
            "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        ];
        let value = normalize_tls_cipher(text);
        if value.is_empty() {
            return None;
        }
        for token in value.split(':') {
            if token.is_empty() {
                return bad("Remove the empty entry between two colons.");
            }
            if !KNOWN.contains(&token) {
                return Some(format!(
                    "\"{token}\" is not a TLS 1.2 cipher suite the core supports, for example ECDHE-RSA-AES256-GCM-SHA384."
                ));
            }
        }
        None
    }

    pub fn tls_groups(text: &str) -> Check {
        const KNOWN: &[&str] = &[
            "X25519",
            "CURVE25519",
            "SECP256R1",
            "PRIME256V1",
            "P-256",
            "NISTP256",
            "SECP384R1",
            "P-384",
            "NISTP384",
            "SECP521R1",
            "P-521",
            "NISTP521",
        ];
        let value = upper(text);
        if value.is_empty() {
            return None;
        }
        for token in value.split(':') {
            if token.is_empty() {
                return bad("Remove the empty entry between two colons.");
            }
            if !KNOWN.contains(&token) {
                return Some(format!(
                    "\"{token}\" is not a TLS group the core supports. Use X25519, P-256, P-384 or P-521, separated by colons."
                ));
            }
        }
        None
    }

    pub fn interval(text: &str) -> Check {
        ovpn_duration_rule(text, false)
    }

    pub fn ping_interval(text: &str) -> Check {
        ovpn_duration_rule(text, true)
    }

    pub fn replay_window_time(text: &str) -> Check {
        duration(text, true, Some(600 * 1_000_000_000))
    }

    pub fn fragment(text: &str) -> Check {
        checks::check!(checks::int(text, 0, 65535));
        let value = checks::to_int(text).unwrap_or(0);
        if value > 0 && value < 68 {
            return bad("Must be 0 (off) or at least 68.");
        }
        None
    }

    pub fn replay_window(text: &str) -> Check {
        checks::int(text, 0, 65536)
    }

    pub fn remote_host(text: &str) -> Check {
        let host = text.trim();
        if host.starts_with('[') || host.ends_with(']') {
            return bad("Write the IPv6 address without brackets.");
        }
        checks::host(host)
    }

    pub fn remote_port(text: &str) -> Check {
        checks::port(text, true)
    }

    pub fn material_conflict(inline: &[String], path: &str) -> Check {
        if inline.is_empty() || path.trim().is_empty() {
            return None;
        }
        bad("Set both pasted and as a file; keep only one of them.")
    }
}

use ovpn_checks as oc;

/// One `remote` of a profile with several (`OpenVPNRemote`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct OvpnRemote {
    pub server: String,
    pub server_port: i64,
    pub network: String,
}

impl OvpnRemote {
    fn from_json(o: &Obj) -> Option<Self> {
        if o.is_empty() {
            return None;
        }
        Some(Self {
            server: s(o, "server").to_owned(),
            server_port: qint(o, "server_port"),
            network: s(o, "network").trim().to_owned(),
        })
    }

    fn to_json(&self) -> Obj {
        let mut o = Obj::new();
        put_str(&mut o, "server", &self.server);
        put_positive(&mut o, "server_port", self.server_port);
        put_str(&mut o, "network", &self.network);
        o
    }
}

/// `OpenVPNPullFilter`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct OvpnPullFilter {
    pub action: String,
    pub text: String,
}

impl OvpnPullFilter {
    fn from_json(o: &Obj) -> Option<Self> {
        if o.is_empty() {
            return None;
        }
        Some(Self {
            action: s(o, "action").trim().to_owned(),
            text: s(o, "text").to_owned(),
        })
    }

    fn to_json(&self) -> Obj {
        let mut o = Obj::new();
        if self.action.is_empty() && self.text.is_empty() {
            return o;
        }
        o.insert("action".into(), self.action.clone().into());
        o.insert("text".into(), self.text.clone().into());
        o
    }
}

/// `OpenVPNControlWrap`: tls-auth / tls-crypt / tls-crypt-v2.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct OvpnControlWrap {
    pub kind: String,
    pub key: Vec<String>,
    pub direction: String,
    pub key_path: String,
}

impl OvpnControlWrap {
    fn read(&mut self, o: &Obj) {
        if o.is_empty() {
            return;
        }
        if o.contains_key("type") {
            self.kind = s(o, "type").trim().to_owned();
        }
        if o.contains_key("key") {
            self.key = listable(o.get("key"));
        }
        if o.contains_key("key_path") {
            self.key_path = s(o, "key_path").to_owned();
        }
        if o.contains_key("direction") {
            self.direction = s(o, "direction").trim().to_owned();
        }
    }

    fn to_json(&self) -> Obj {
        let mut o = Obj::new();
        if self.kind.is_empty() {
            return o;
        }
        o.insert("type".into(), self.kind.clone().into());
        put_list(&mut o, "key", &self.key);
        put_str(&mut o, "key_path", &self.key_path);
        put_str(&mut o, "direction", &self.direction);
        o
    }
}

/// `OpenVPNTLS`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct OvpnTls {
    pub certificate: Vec<String>,
    pub client_certificate: Vec<String>,
    pub client_key: Vec<String>,
    pub control_wrap: OvpnControlWrap,
    pub server_name: String,
    pub server_name_type: String,
    pub certificate_path: String,
    pub client_certificate_path: String,
    pub client_key_path: String,
    pub peer_fingerprint: Vec<String>,
    pub crl_path: String,
    pub remote_certificate_ku: Vec<String>,
    pub remote_certificate_eku: String,
    pub remote_certificate_tls: String,
    pub certificate_profile: String,
    pub ns_certificate_type: String,
    pub version_min: String,
    pub version_max: String,
    pub cipher: String,
    pub groups: String,
}

/// `ovpnReadChecked`: trimmed; on import a value the rule refuses is dropped.
fn read_checked(
    o: &Obj,
    key: &str,
    target: &mut String,
    importing: bool,
    rule: impl Fn(&str) -> Check,
) {
    if !o.contains_key(key) {
        return;
    }
    let value = s(o, key).trim().to_owned();
    // `ovpnKeep` / `ocReadChecked`: the field of an OpenVPN TLS key is under "tls.".
    let field = if TLS_KEYS_READ.with(|t| t.get()) {
        format!("tls.{key}")
    } else {
        key.to_owned()
    };
    if !importing || crate::diag::accept_optional(&field, rule(&value), &value) {
        *target = value;
    }
}

thread_local! {
    static TLS_KEYS_READ: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// `ovpnKeepItems`: trimmed, empty items dropped, and on import the ones the rule refuses.
fn keep_items(
    field: &str,
    items: Vec<String>,
    importing: bool,
    rule: impl Fn(&str) -> Check,
) -> Vec<String> {
    items
        .iter()
        .map(|i| i.trim().to_owned())
        .filter(|i| {
            !i.is_empty() && (!importing || crate::diag::accept_optional(field, rule(i), i))
        })
        .collect()
}

impl OvpnTls {
    fn read(&mut self, o: &Obj, importing: bool) {
        if o.is_empty() {
            return;
        }
        let raw = |k: &str| s(o, k).to_owned();
        let trimmed = |k: &str| s(o, k).trim().to_owned();
        if o.contains_key("server_name") {
            self.server_name = raw("server_name");
        }
        if o.contains_key("server_name_type") {
            self.server_name_type = trimmed("server_name_type");
        }
        if o.contains_key("certificate") {
            self.certificate = listable(o.get("certificate"));
        }
        if o.contains_key("certificate_path") {
            self.certificate_path = raw("certificate_path");
        }
        if o.contains_key("client_certificate") {
            self.client_certificate = listable(o.get("client_certificate"));
        }
        if o.contains_key("client_certificate_path") {
            self.client_certificate_path = raw("client_certificate_path");
        }
        if o.contains_key("client_key") {
            self.client_key = listable(o.get("client_key"));
        }
        if o.contains_key("client_key_path") {
            self.client_key_path = raw("client_key_path");
        }
        if o.contains_key("peer_fingerprint") {
            self.peer_fingerprint = listable(o.get("peer_fingerprint"));
        }
        if o.contains_key("crl_path") {
            self.crl_path = raw("crl_path");
        }
        if o.contains_key("remote_certificate_ku") {
            self.remote_certificate_ku = listable(o.get("remote_certificate_ku"));
        }
        if o.contains_key("remote_certificate_eku") {
            self.remote_certificate_eku = raw("remote_certificate_eku");
        }
        if o.contains_key("remote_certificate_tls") {
            self.remote_certificate_tls = trimmed("remote_certificate_tls");
        }
        if o.contains_key("certificate_profile") {
            self.certificate_profile = trimmed("certificate_profile");
        }
        if o.contains_key("ns_certificate_type") {
            self.ns_certificate_type = trimmed("ns_certificate_type");
        }
        if o.contains_key("version_min") {
            self.version_min = trimmed("version_min");
        }
        if o.contains_key("version_max") {
            self.version_max = trimmed("version_max");
        }
        TLS_KEYS_READ.with(|t| t.set(true));
        read_checked(o, "cipher", &mut self.cipher, importing, oc::tls_cipher);
        read_checked(o, "groups", &mut self.groups, importing, oc::tls_groups);
        TLS_KEYS_READ.with(|t| t.set(false));
        if o.contains_key("control_wrap") {
            self.control_wrap.read(&obj(o, "control_wrap"));
        }
    }

    fn to_json(&self) -> Obj {
        let mut o = Obj::new();
        put_str(&mut o, "server_name", &self.server_name);
        put_str(&mut o, "server_name_type", &self.server_name_type);
        put_list(&mut o, "certificate", &self.certificate);
        put_str(&mut o, "certificate_path", &self.certificate_path);
        put_list(&mut o, "client_certificate", &self.client_certificate);
        put_str(
            &mut o,
            "client_certificate_path",
            &self.client_certificate_path,
        );
        put_list(&mut o, "client_key", &self.client_key);
        put_str(&mut o, "client_key_path", &self.client_key_path);
        put_list(&mut o, "peer_fingerprint", &self.peer_fingerprint);
        put_str(&mut o, "crl_path", &self.crl_path);
        put_list(&mut o, "remote_certificate_ku", &self.remote_certificate_ku);
        put_str(
            &mut o,
            "remote_certificate_eku",
            &self.remote_certificate_eku,
        );
        put_str(
            &mut o,
            "remote_certificate_tls",
            &self.remote_certificate_tls,
        );
        put_str(&mut o, "certificate_profile", &self.certificate_profile);
        put_str(&mut o, "ns_certificate_type", &self.ns_certificate_type);
        put_str(&mut o, "version_min", &self.version_min);
        put_str(&mut o, "version_max", &self.version_max);
        put_str(&mut o, "cipher", &self.cipher);
        put_str(&mut o, "groups", &self.groups);
        put_obj(&mut o, "control_wrap", self.control_wrap.to_json());
        o
    }

    /// `OpenVPNTLS::Build`: fingerprints as bare lower-case hex, the cipher in the core's spelling.
    fn build(&self) -> Obj {
        let mut o = self.to_json();
        if !self.peer_fingerprint.is_empty() {
            let hexes: Vec<String> = self
                .peer_fingerprint
                .iter()
                .map(|l| oc::normalize_fingerprint(l))
                .filter(|h| !h.is_empty())
                .collect();
            if hexes.is_empty() {
                o.remove("peer_fingerprint");
            } else {
                o.insert("peer_fingerprint".into(), str_array(&hexes));
            }
        }
        if !self.cipher.is_empty() {
            o.insert(
                "cipher".into(),
                oc::normalize_tls_cipher(&self.cipher).into(),
            );
        }
        if !self.groups.is_empty() {
            o.insert("groups".into(), upper(&self.groups).into());
        }
        o
    }
}

/// The `openvpn` bean.
#[derive(Debug, Clone, PartialEq)]
pub struct OpenVpn {
    pub name: String,
    pub server: String,
    pub server_port: i64,
    /// The dial fields as `DialFields::ExportToJson` writes them.
    pub dial: Obj,
    pub network: String,
    pub username: String,
    pub password: String,
    pub static_challenge: String,
    pub static_challenge_echo: bool,
    pub mtu: i64,
    pub tls: OvpnTls,
    pub otp_profile_id: i64,
    pub only_advertised_routes: bool,
    pub tunnel_dns: String,
    pub mode: String,
    pub servers: Vec<OvpnRemote>,
    pub remote_random: bool,
    pub address: Vec<String>,
    pub peer_address: String,
    pub peer_address_ipv6: String,
    pub topology: String,
    pub auth_retry: String,
    pub static_key: Vec<String>,
    pub static_key_path: String,
    pub key_direction: String,
    pub cipher: String,
    pub data_ciphers: Vec<String>,
    pub data_ciphers_fallback: String,
    pub auth: String,
    pub mss_fix: i64,
    pub mss_fix_disabled: bool,
    pub mss_fix_mode: String,
    pub fragment: i64,
    pub replay_window: i64,
    pub replay_window_time: String,
    pub compression: String,
    pub compression_lzo: String,
    pub allow_compression: String,
    pub route_no_pull: bool,
    pub pull_filters: Vec<OvpnPullFilter>,
    pub routes: Vec<String>,
    pub route_gateway: String,
    pub route_metric: i64,
    pub redirect_gateway: bool,
    pub redirect_gateway_flags: Vec<String>,
    pub redirect_private: bool,
    pub block_ipv6: bool,
    pub ping_interval: String,
    pub ping_restart: String,
    pub ping_restart_disabled: bool,
    pub renegotiate_interval: String,
    pub renegotiate_disabled: bool,
    pub renegotiate_bytes: i64,
    pub renegotiate_packets: i64,
    pub tls_timeout: String,
    pub handshake_window: String,
    pub explicit_exit_notify: i64,
    pub system: bool,
    /// sing-box `name` (the system interface name); the profile name is `tag`.
    pub interface_name: String,
    pub udp_timeout: String,
    pub udp_mapping: String,
    pub udp_filtering: String,
    pub udp_nat_max: i64,
}

impl Default for OpenVpn {
    fn default() -> Self {
        Self {
            name: String::new(),
            server: String::new(),
            server_port: 0,
            dial: Obj::new(),
            network: String::new(),
            username: String::new(),
            password: String::new(),
            static_challenge: String::new(),
            static_challenge_echo: false,
            mtu: 0,
            tls: OvpnTls::default(),
            otp_profile_id: -1,
            only_advertised_routes: true,
            tunnel_dns: TUNNEL_DNS_PREFER.into(),
            mode: String::new(),
            servers: Vec::new(),
            remote_random: false,
            address: Vec::new(),
            peer_address: String::new(),
            peer_address_ipv6: String::new(),
            topology: String::new(),
            auth_retry: String::new(),
            static_key: Vec::new(),
            static_key_path: String::new(),
            key_direction: String::new(),
            cipher: String::new(),
            data_ciphers: Vec::new(),
            data_ciphers_fallback: String::new(),
            auth: String::new(),
            mss_fix: 0,
            mss_fix_disabled: false,
            mss_fix_mode: String::new(),
            fragment: 0,
            replay_window: 0,
            replay_window_time: String::new(),
            compression: String::new(),
            compression_lzo: String::new(),
            allow_compression: String::new(),
            route_no_pull: false,
            pull_filters: Vec::new(),
            routes: Vec::new(),
            route_gateway: String::new(),
            route_metric: 0,
            redirect_gateway: false,
            redirect_gateway_flags: Vec::new(),
            redirect_private: false,
            block_ipv6: false,
            ping_interval: String::new(),
            ping_restart: String::new(),
            ping_restart_disabled: false,
            renegotiate_interval: String::new(),
            renegotiate_disabled: false,
            renegotiate_bytes: 0,
            renegotiate_packets: 0,
            tls_timeout: String::new(),
            handshake_window: String::new(),
            explicit_exit_notify: 0,
            system: false,
            interface_name: String::new(),
            udp_timeout: String::new(),
            udp_mapping: String::new(),
            udp_filtering: String::new(),
            udp_nat_max: 0,
        }
    }
}

/// `outbound::ParseFromJson`'s dial fields: the stored keys `DialFields::ExportToJson` writes.
fn dial_fields(o: &Obj) -> Obj {
    let mut out = Obj::new();
    crate::singbox::dial(o, &mut out);
    out
}

/// The legacy tunnel DNS checkboxes, or `tunnel_dns`.
fn read_tunnel_dns(o: &Obj, target: &mut String) {
    if o.contains_key("tunnel_dns") {
        *target = s(o, "tunnel_dns").to_owned();
    } else if b(o, "block_outside_dns") {
        *target = TUNNEL_DNS_STRICT.into();
    } else if o.contains_key("use_tunnel_dns") && !b(o, "use_tunnel_dns") {
        *target = TUNNEL_DNS_NONE.into();
    }
}

impl OpenVpn {
    /// `openvpn::ParseFromJson`; `None` when the object is not an OpenVPN profile.
    pub fn from_json(o: &Obj, importing: bool) -> Option<Self> {
        if o.is_empty() || !matches!(s(o, "type"), "openvpn" | "openvpn-client") {
            return None;
        }
        let mut p = Self::default();
        if o.contains_key("tag") {
            p.name = s(o, "tag").to_owned();
        }
        if o.contains_key("server") {
            p.server = to_ace_host(s(o, "server"));
        }
        if o.contains_key("server_port") {
            p.server_port = qint(o, "server_port");
        }
        p.dial = dial_fields(o);
        let raw = |k: &str| s(o, k).to_owned();
        let trimmed = |k: &str| s(o, k).trim().to_owned();
        let has = |k: &str| o.contains_key(k);
        if has("mode") {
            p.mode = trimmed("mode");
        }
        if has("network") {
            p.network = trimmed("network");
        }
        if has("servers") {
            p.servers = o
                .get("servers")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|item| OvpnRemote::from_json(item.as_object()?))
                .collect();
        }
        if has("remote_random") {
            p.remote_random = b(o, "remote_random");
        }
        if has("address") {
            p.address = listable(o.get("address"));
        }
        if has("peer_address") {
            p.peer_address = raw("peer_address");
        }
        if has("peer_address_ipv6") {
            p.peer_address_ipv6 = raw("peer_address_ipv6");
        }
        if has("topology") {
            p.topology = trimmed("topology");
        }
        if has("username") {
            p.username = raw("username");
        }
        if has("password") {
            p.password = raw("password");
        }
        if has("auth_retry") {
            p.auth_retry = trimmed("auth_retry");
        }
        if has("static_challenge") {
            p.static_challenge = raw("static_challenge");
        }
        if has("static_challenge_echo") {
            p.static_challenge_echo = b(o, "static_challenge_echo");
        }
        if has("static_key") {
            p.static_key = listable(o.get("static_key"));
        }
        if has("static_key_path") {
            p.static_key_path = raw("static_key_path");
        }
        if has("key_direction") {
            p.key_direction = trimmed("key_direction");
        }
        if has("tls") {
            p.tls.read(&obj(o, "tls"), importing);
        }
        if has("cipher") {
            p.cipher = raw("cipher");
        }
        if has("data_ciphers") {
            p.data_ciphers = keep_items(
                "data_ciphers",
                listable(o.get("data_ciphers")),
                importing,
                oc::cipher_name,
            );
        }
        read_checked(
            o,
            "data_ciphers_fallback",
            &mut p.data_ciphers_fallback,
            importing,
            oc::cipher_name,
        );
        if has("auth") {
            p.auth = raw("auth");
        }
        if has("mss_fix") {
            p.mss_fix = qint(o, "mss_fix");
        }
        if has("mss_fix_disabled") {
            p.mss_fix_disabled = b(o, "mss_fix_disabled");
        }
        if has("mss_fix_mode") {
            p.mss_fix_mode = trimmed("mss_fix_mode");
        }
        if has("fragment") {
            let value = qint(o, "fragment");
            let text = value.to_string();
            if !importing || crate::diag::accept_optional("fragment", oc::fragment(&text), &text) {
                p.fragment = value;
            }
        }
        if has("replay_window") {
            let value = qint(o, "replay_window");
            let text = value.to_string();
            if !importing
                || crate::diag::accept_optional("replay_window", oc::replay_window(&text), &text)
            {
                p.replay_window = value;
            }
        }
        read_checked(
            o,
            "replay_window_time",
            &mut p.replay_window_time,
            importing,
            oc::replay_window_time,
        );
        if has("compression") {
            p.compression = raw("compression");
        }
        if has("compression_lzo") {
            p.compression_lzo = raw("compression_lzo");
        }
        if has("allow_compression") {
            p.allow_compression = raw("allow_compression");
        }
        if has("route_no_pull") {
            p.route_no_pull = b(o, "route_no_pull");
        }
        if has("pull_filters") {
            p.pull_filters = o
                .get("pull_filters")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|item| OvpnPullFilter::from_json(item.as_object()?))
                .collect();
        }
        if has("routes") {
            p.routes = keep_items("routes", listable(o.get("routes")), importing, cidr);
        }
        read_checked(o, "route_gateway", &mut p.route_gateway, importing, |t| {
            ip(t, Family::Any, true)
        });
        if has("route_metric") {
            p.route_metric = qint(o, "route_metric");
        }
        if has("redirect_gateway") {
            p.redirect_gateway = b(o, "redirect_gateway");
        }
        if has("redirect_gateway_flags") {
            p.redirect_gateway_flags = listable(o.get("redirect_gateway_flags"));
        }
        if has("redirect_private") {
            p.redirect_private = b(o, "redirect_private");
        }
        if has("block_ipv6") {
            p.block_ipv6 = b(o, "block_ipv6");
        }
        read_checked(
            o,
            "ping_interval",
            &mut p.ping_interval,
            importing,
            oc::ping_interval,
        );
        read_checked(
            o,
            "ping_restart",
            &mut p.ping_restart,
            importing,
            oc::ping_interval,
        );
        if has("ping_restart_disabled") {
            p.ping_restart_disabled = b(o, "ping_restart_disabled");
        }
        read_checked(
            o,
            "renegotiate_interval",
            &mut p.renegotiate_interval,
            importing,
            oc::interval,
        );
        if has("renegotiate_disabled") {
            p.renegotiate_disabled = b(o, "renegotiate_disabled");
        }
        if has("renegotiate_bytes") {
            p.renegotiate_bytes = qint64(o, "renegotiate_bytes");
        }
        if has("renegotiate_packets") {
            p.renegotiate_packets = qint64(o, "renegotiate_packets");
        }
        read_checked(
            o,
            "tls_timeout",
            &mut p.tls_timeout,
            importing,
            oc::interval,
        );
        read_checked(
            o,
            "handshake_window",
            &mut p.handshake_window,
            importing,
            oc::interval,
        );
        if has("explicit_exit_notify") {
            p.explicit_exit_notify = qint(o, "explicit_exit_notify");
        }
        if has("system") {
            p.system = b(o, "system");
        }
        if has("name") {
            p.interface_name = raw("name");
        }
        if has("mtu") {
            p.mtu = qint(o, "mtu");
        }
        // The core also takes a bare number of seconds here; Throne stores and emits the duration string.
        if has("udp_timeout") {
            let seconds = match o.get("udp_timeout") {
                Some(Value::Number(_)) => qint64(o, "udp_timeout"),
                _ => 0,
            };
            if seconds > 0 {
                p.udp_timeout = format!("{seconds}s");
            } else {
                read_checked(o, "udp_timeout", &mut p.udp_timeout, importing, |t| {
                    duration(t, false, None)
                });
            }
        }
        if has("udp_mapping") {
            p.udp_mapping = raw("udp_mapping");
        }
        if has("udp_filtering") {
            p.udp_filtering = raw("udp_filtering");
        }
        if has("udp_nat_max") {
            p.udp_nat_max = qint(o, "udp_nat_max");
        }
        if has("otp_profile_id") {
            p.otp_profile_id = qint(o, "otp_profile_id");
        }
        if has("only_advertised_routes") {
            p.only_advertised_routes = b(o, "only_advertised_routes");
        }
        read_tunnel_dns(o, &mut p.tunnel_dns);
        Some(p)
    }

    /// `openvpn::ExportToJson`.
    pub fn to_json(&self) -> Obj {
        let mut o = Obj::new();
        o.insert("type".into(), "openvpn".into());
        put_str(&mut o, "tag", &self.name);
        put_str(&mut o, "server", &self.server);
        put_positive(&mut o, "server_port", self.server_port);
        o.extend(self.dial.clone());
        put_str(&mut o, "mode", &self.mode);
        put_str(&mut o, "network", &self.network);
        let remotes: Vec<Value> = self
            .servers
            .iter()
            .map(OvpnRemote::to_json)
            .filter(|r| !r.is_empty())
            .map(Value::Object)
            .collect();
        if !remotes.is_empty() {
            o.insert("servers".into(), remotes.into());
        }
        put_true(&mut o, "remote_random", self.remote_random);
        put_list(&mut o, "address", &self.address);
        put_str(&mut o, "peer_address", &self.peer_address);
        put_str(&mut o, "peer_address_ipv6", &self.peer_address_ipv6);
        put_str(&mut o, "topology", &self.topology);
        put_str(&mut o, "username", &self.username);
        put_str(&mut o, "password", &self.password);
        put_str(&mut o, "auth_retry", &self.auth_retry);
        put_str(&mut o, "static_challenge", &self.static_challenge);
        put_true(&mut o, "static_challenge_echo", self.static_challenge_echo);
        put_list(&mut o, "static_key", &self.static_key);
        put_str(&mut o, "static_key_path", &self.static_key_path);
        put_str(&mut o, "key_direction", &self.key_direction);
        put_obj(&mut o, "tls", self.tls.to_json());
        put_str(&mut o, "cipher", &self.cipher);
        put_list(&mut o, "data_ciphers", &self.data_ciphers);
        put_str(&mut o, "data_ciphers_fallback", &self.data_ciphers_fallback);
        put_str(&mut o, "auth", &self.auth);
        self.put_common(&mut o);
        if self.otp_profile_id >= 0 {
            o.insert("otp_profile_id".into(), self.otp_profile_id.into());
        }
        o.insert(
            "only_advertised_routes".into(),
            self.only_advertised_routes.into(),
        );
        o.insert("tunnel_dns".into(), self.tunnel_dns.clone().into());
        o
    }

    /// The options `ExportToJson` and `Build` write alike, from `mss_fix` on.
    fn put_common(&self, o: &mut Obj) {
        put_positive(o, "mss_fix", self.mss_fix);
        put_true(o, "mss_fix_disabled", self.mss_fix_disabled);
        put_str(o, "mss_fix_mode", &self.mss_fix_mode);
        put_positive(o, "fragment", self.fragment);
        put_positive(o, "replay_window", self.replay_window);
        put_str(o, "replay_window_time", &self.replay_window_time);
        put_str(o, "compression", &self.compression);
        put_str(o, "compression_lzo", &self.compression_lzo);
        put_str(o, "allow_compression", &self.allow_compression);
        put_true(o, "route_no_pull", self.route_no_pull);
        let filters: Vec<Value> = self
            .pull_filters
            .iter()
            .map(OvpnPullFilter::to_json)
            .filter(|f| !f.is_empty())
            .map(Value::Object)
            .collect();
        if !filters.is_empty() {
            o.insert("pull_filters".into(), filters.into());
        }
        put_list(o, "routes", &self.routes);
        put_str(o, "route_gateway", &self.route_gateway);
        put_positive(o, "route_metric", self.route_metric);
        put_true(o, "redirect_gateway", self.redirect_gateway);
        put_list(o, "redirect_gateway_flags", &self.redirect_gateway_flags);
        put_true(o, "redirect_private", self.redirect_private);
        put_true(o, "block_ipv6", self.block_ipv6);
        put_str(o, "ping_interval", &self.ping_interval);
        put_str(o, "ping_restart", &self.ping_restart);
        put_true(o, "ping_restart_disabled", self.ping_restart_disabled);
        put_str(o, "renegotiate_interval", &self.renegotiate_interval);
        put_true(o, "renegotiate_disabled", self.renegotiate_disabled);
        put_positive(o, "renegotiate_bytes", self.renegotiate_bytes);
        put_positive(o, "renegotiate_packets", self.renegotiate_packets);
        put_str(o, "tls_timeout", &self.tls_timeout);
        put_str(o, "handshake_window", &self.handshake_window);
        put_positive(o, "explicit_exit_notify", self.explicit_exit_notify);
        put_true(o, "system", self.system);
        put_str(o, "name", &self.interface_name);
        put_positive(o, "mtu", self.mtu);
        put_str(o, "udp_timeout", &self.udp_timeout);
        put_str(o, "udp_mapping", &self.udp_mapping);
        put_str(o, "udp_filtering", &self.udp_filtering);
        put_positive(o, "udp_nat_max", self.udp_nat_max);
    }

    /// [`Self::build_fields_for`] of no saved profile: no in-memory credentials apply.
    pub fn build_fields(&self) -> Obj {
        self.build_fields_for(-1)
    }

    /// `openvpn::Build` after the dial fields and the tag: the server or the remote list, credentials (the
    /// in-memory override of `profile_id`, an OTP code where the build environment resolves one), and every
    /// option the core reads.
    pub fn build_fields_for(&self, profile_id: i64) -> Obj {
        use crate::vpn_auth::{OTP_PLACEHOLDER, substitute_otp};
        let mut o = Obj::new();
        o.insert("type".into(), "openvpn-client".into());
        if self.servers.is_empty() {
            put_str(&mut o, "server", &self.server);
            put_positive(&mut o, "server_port", self.server_port);
        } else {
            let remotes: Vec<Value> = self
                .servers
                .iter()
                .map(OvpnRemote::to_json)
                .filter(|r| !r.is_empty())
                .map(Value::Object)
                .collect();
            o.insert("servers".into(), remotes.into());
            put_true(&mut o, "remote_random", self.remote_random);
        }
        let creds =
            crate::vpn_auth::resolve_credentials(profile_id, &self.username, &self.password);
        // Only a test box, which has no poller, gets a code built in; anywhere else it would be replayed on every
        // reconnect. Live, the core forgets each session's credentials and asks again (for the whole login when it
        // holds {otp}), and the poller answers with a fresh code.
        let live_otp = self.otp_profile_id >= 0 && !crate::vpn_auth::building_test();
        let query_credentials = live_otp
            && (creds.username.contains(OTP_PLACEHOLDER)
                || creds.password.contains(OTP_PLACEHOLDER));
        let live_challenge = query_credentials || (live_otp && !self.static_challenge.is_empty());
        let code = if live_otp {
            String::new()
        } else {
            crate::vpn_auth::resolve_otp_code(self.otp_profile_id)
        };
        let user = substitute_otp(&creds.username, &code);
        let mut pass = substitute_otp(&creds.password, &code);
        // Upstream packs a static-challenge answer as SCRV1:<b64 password>:<b64 answer>.
        let packed_challenge = !code.is_empty() && !self.static_challenge.is_empty();
        if packed_challenge {
            use base64::Engine;
            let b64 = |t: &str| base64::engine::general_purpose::STANDARD.encode(t.as_bytes());
            pass = format!("SCRV1:{}:{}", b64(&pass), b64(&code));
        }
        if query_credentials {
            o.insert("query_credentials".into(), true.into());
            // The username only prefills the prompt. Beside a static challenge it would make the core ask for the
            // secret alone and pack it with an empty password.
            if !user.contains(OTP_PLACEHOLDER) && self.static_challenge.is_empty() {
                put_str(&mut o, "username", &user);
            }
        } else {
            put_str(&mut o, "username", &user);
            put_str(&mut o, "password", &pass);
        }
        put_true(&mut o, "auth_nocache", live_challenge);
        if !packed_challenge {
            put_str(&mut o, "static_challenge", &self.static_challenge);
            put_true(&mut o, "static_challenge_echo", self.static_challenge_echo);
        }
        put_str(&mut o, "mode", &self.mode);
        put_str(&mut o, "network", &self.network);
        put_list(&mut o, "address", &self.address);
        put_str(&mut o, "peer_address", &self.peer_address);
        put_str(&mut o, "peer_address_ipv6", &self.peer_address_ipv6);
        put_str(&mut o, "topology", &self.topology);
        // "none" makes a rejected login terminal; anything else re-raises the challenge instead.
        if !self.auth_retry.is_empty() {
            o.insert("auth_retry".into(), self.auth_retry.clone().into());
        } else if live_challenge {
            o.insert("auth_retry".into(), "interact".into());
        }
        put_list(&mut o, "static_key", &self.static_key);
        put_str(&mut o, "static_key_path", &self.static_key_path);
        put_str(&mut o, "key_direction", &self.key_direction);
        put_obj(&mut o, "tls", self.tls.build());
        // The core matches the canonical upper-case names only.
        if !self.cipher.is_empty() {
            o.insert("cipher".into(), upper(&self.cipher).into());
        }
        if !self.data_ciphers.is_empty() {
            let names: Vec<String> = self.data_ciphers.iter().map(|c| upper(c)).collect();
            o.insert("data_ciphers".into(), str_array(&names));
        }
        if !self.data_ciphers_fallback.is_empty() {
            o.insert(
                "data_ciphers_fallback".into(),
                upper(&self.data_ciphers_fallback).into(),
            );
        }
        if !self.auth.is_empty() {
            o.insert("auth".into(), upper(&self.auth).into());
        }
        self.put_common(&mut o);
        o
    }

    fn static_mode(&self) -> bool {
        self.mode == "static_key"
    }

    /// `Checks::OpenVPNModeConflicts`.
    fn mode_conflicts(&self) -> Vec<&'static str> {
        let mut keys = Vec::new();
        let mut add = |set: bool, key: &'static str| {
            if set {
                keys.push(key);
            }
        };
        if !self.static_mode() {
            add(!self.static_key.is_empty(), "static_key");
            add(!self.static_key_path.is_empty(), "static_key_path");
            add(!self.key_direction.is_empty(), "key_direction");
            add(!self.cipher.is_empty(), "cipher");
            return keys;
        }
        let tls = &self.tls;
        add(!self.username.is_empty(), "username");
        add(!self.password.is_empty(), "password");
        add(
            !self.auth_retry.is_empty() && self.auth_retry != "none",
            "auth_retry",
        );
        add(!self.static_challenge.is_empty(), "static_challenge");
        add(self.static_challenge_echo, "static_challenge_echo");
        add(self.route_no_pull, "route_no_pull");
        add(
            self.pull_filters
                .iter()
                .any(|f| !f.action.is_empty() || !f.text.is_empty()),
            "pull_filters",
        );
        add(
            ovpn_duration_set(&self.renegotiate_interval),
            "renegotiate_interval",
        );
        add(self.renegotiate_disabled, "renegotiate_disabled");
        add(self.renegotiate_bytes > 0, "renegotiate_bytes");
        add(self.renegotiate_packets > 0, "renegotiate_packets");
        add(ovpn_duration_set(&self.tls_timeout), "tls_timeout");
        add(
            ovpn_duration_set(&self.handshake_window),
            "handshake_window",
        );
        add(!self.data_ciphers.is_empty(), "data_ciphers");
        add(
            !self.data_ciphers_fallback.is_empty(),
            "data_ciphers_fallback",
        );
        add(!tls.server_name.is_empty(), "tls.server_name");
        add(!tls.server_name_type.is_empty(), "tls.server_name_type");
        add(!tls.certificate.is_empty(), "tls.certificate");
        add(!tls.certificate_path.is_empty(), "tls.certificate_path");
        add(!tls.client_certificate.is_empty(), "tls.client_certificate");
        add(
            !tls.client_certificate_path.is_empty(),
            "tls.client_certificate_path",
        );
        add(!tls.client_key.is_empty(), "tls.client_key");
        add(!tls.client_key_path.is_empty(), "tls.client_key_path");
        add(!tls.peer_fingerprint.is_empty(), "tls.peer_fingerprint");
        add(!tls.crl_path.is_empty(), "tls.crl_path");
        add(
            !tls.remote_certificate_ku.is_empty(),
            "tls.remote_certificate_ku",
        );
        add(
            !tls.remote_certificate_eku.is_empty(),
            "tls.remote_certificate_eku",
        );
        add(
            !tls.remote_certificate_tls.is_empty(),
            "tls.remote_certificate_tls",
        );
        add(
            !tls.certificate_profile.is_empty(),
            "tls.certificate_profile",
        );
        add(
            !tls.ns_certificate_type.is_empty(),
            "tls.ns_certificate_type",
        );
        add(!tls.version_min.is_empty(), "tls.version_min");
        add(!tls.version_max.is_empty(), "tls.version_max");
        add(!tls.cipher.is_empty(), "tls.cipher");
        add(!tls.groups.is_empty(), "tls.groups");
        add(!tls.control_wrap.kind.is_empty(), "tls.control_wrap");
        keys
    }

    fn mode_conflict(&self, key: &str) -> Check {
        if self.static_mode() {
            return bad(
                "Static key mode does not use this setting; clear it or switch the mode to TLS.",
            );
        }
        match key {
            "cipher" => bad(
                "Only static key mode uses Cipher; in TLS mode list the cipher under Data Ciphers.",
            ),
            "key_direction" => bad(
                "Key direction applies only to static key mode; for tls_auth set the control channel wrap direction.",
            ),
            _ => bad(
                "Only static key mode uses a static key; clear it or switch the mode to static_key.",
            ),
        }
    }

    fn static_address(&self) -> Check {
        if !self.static_mode() {
            return None;
        }
        if self.address.is_empty() {
            return bad("Static key mode needs the tunnel address, for example 10.8.0.2/24.");
        }
        let (mut v4, mut v6) = (false, false);
        for item in &self.address {
            // A malformed item is reported by its own rule.
            if cidr(item).is_some() {
                return None;
            }
            if item.contains(':') {
                v6 = true;
            } else {
                v4 = true;
            }
        }
        let peer4 = !self.peer_address.trim().is_empty();
        let peer6 = !self.peer_address_ipv6.trim().is_empty();
        if v4 && !peer4 {
            return bad("Add the IPv4 peer address for the IPv4 tunnel address.");
        }
        if v6 && !peer6 {
            return bad("Add the IPv6 peer address for the IPv6 tunnel address.");
        }
        if peer4 && !v4 {
            return bad("The IPv4 peer address needs an IPv4 tunnel address.");
        }
        if peer6 && !v6 {
            return bad("The IPv6 peer address needs an IPv6 tunnel address.");
        }
        None
    }

    fn control_wrap_key(&self) -> Check {
        let wrap = &self.tls.control_wrap;
        let key = !wrap.key.is_empty() || !wrap.key_path.trim().is_empty();
        if wrap.kind.is_empty() {
            if !key {
                return None;
            }
            if self.static_mode() {
                return bad(
                    "Static key mode does not use the control channel wrap; clear its key.",
                );
            }
            return bad(
                "Pick the control channel wrap type for this key: tls_auth, tls_crypt or tls_crypt_v2.",
            );
        }
        checks::check!(one_of(
            &wrap.kind,
            &["tls_auth", "tls_crypt", "tls_crypt_v2"]
        ));
        if !key {
            return bad("The control channel wrap needs its key, pasted or as a file.");
        }
        None
    }

    fn control_wrap_direction(&self) -> Check {
        let wrap = &self.tls.control_wrap;
        if wrap.direction.is_empty() {
            return None;
        }
        checks::check!(one_of(&wrap.direction, &["server", "client"]));
        if wrap.kind != "tls_auth" {
            return bad("The key direction applies only to tls_auth.");
        }
        None
    }

    fn tls_versions(&self) -> Check {
        const ORDER: &[&str] = &["1.0", "1.1", "1.2", "1.3"];
        let index = |v: &str| ORDER.iter().position(|o| *o == v);
        let min = if self.tls.version_min.is_empty() {
            Some(2)
        } else {
            index(&self.tls.version_min)
        };
        match (min, index(&self.tls.version_max)) {
            (Some(min), Some(max)) if max < min => {
                bad("The maximum TLS version is below the minimum, which is 1.2 unless set.")
            }
            _ => None,
        }
    }

    fn mss_fix_check(&self) -> Check {
        if self.mss_fix_disabled && self.mss_fix > 0 {
            return bad("MSS clamping is disabled; clear the MSS fix value or enable it.");
        }
        if self.mss_fix_disabled && !self.mss_fix_mode.is_empty() {
            return bad("MSS clamping is disabled; clear the MSS fix mode or enable it.");
        }
        if self.mss_fix <= 0 && !self.mss_fix_mode.is_empty() {
            return bad("The MSS fix mode needs an MSS fix value.");
        }
        None
    }

    /// The first error of `openvpn::Validate` (the base server checks included).
    pub fn problem(&self) -> Option<String> {
        self.problems().into_iter().next()
    }

    /// The first error of `openvpn::Validate` (the base server checks included).
    fn problems(&self) -> Vec<String> {
        let mut errors = Vec::new();
        // outbound::Validate: a non-empty remote list replaces the profile's own server and port.
        let optional = !self.servers.is_empty();
        let address = self.server.trim();
        if address.is_empty() {
            if !optional {
                errors.push("The server address is missing.".to_owned());
            }
        } else if let Some(p) = host_problem(address) {
            errors.push(p.to_owned());
        }
        let port = self.server_port.to_string();
        if checks::to_int(&port).unwrap_or(0) == 0 {
            if !optional {
                errors.push("The server port is missing.".to_owned());
            }
        } else if let Some(p) = checks::port(&port, true) {
            errors.push(p);
        }
        errors.extend(dial_problem(&self.dial));
        errors.extend(
            self.type_issues()
                .into_iter()
                .filter(Issue::is_error)
                .map(|i| i.message),
        );
        errors
    }

    /// `openvpn::Validate` after `outbound::Validate`.
    pub fn type_issues(&self) -> Vec<Issue> {
        let mut issues: Vec<Issue> = Vec::new();
        let mut report = |field: &str, c: Check, value: &str| {
            if let Some(m) = c {
                issues.push(Issue::new(Severity::Error, field, m, value));
            }
        };
        report(
            "mode",
            one_of(&self.mode, &["tls", "static_key"]),
            &self.mode,
        );
        report(
            "network",
            one_of(&self.network, OPENVPN_NETWORKS),
            &self.network,
        );
        if self.servers.is_empty() && (self.server.starts_with('[') || self.server.ends_with(']')) {
            report("server", oc::remote_host(&self.server), &self.server);
        }
        for (i, remote) in self.servers.iter().enumerate() {
            let port = remote.server_port.to_string();
            report(
                &format!("servers[{i}].server"),
                oc::remote_host(&remote.server),
                &remote.server,
            );
            report(
                &format!("servers[{i}].server_port"),
                oc::remote_port(&port),
                &port,
            );
            report(
                &format!("servers[{i}].network"),
                one_of(&remote.network, OPENVPN_NETWORKS),
                &remote.network,
            );
        }
        report_items(&mut report, "address", &self.address, &cidr);
        report(
            "peer_address",
            ip(&self.peer_address, Family::V4, true),
            &self.peer_address,
        );
        report(
            "peer_address_ipv6",
            ip(&self.peer_address_ipv6, Family::V6, true),
            &self.peer_address_ipv6,
        );
        report(
            "topology",
            one_of(&self.topology, &["net30", "p2p", "subnet"]),
            &self.topology,
        );
        report(
            "auth_retry",
            one_of(&self.auth_retry, &["none", "nointeract", "interact"]),
            &self.auth_retry,
        );
        report(
            "key_direction",
            one_of(&self.key_direction, &["server", "client"]),
            &self.key_direction,
        );
        report("cipher", oc::cipher_name(&self.cipher), &self.cipher);
        report_items(
            &mut report,
            "data_ciphers",
            &self.data_ciphers,
            &oc::cipher_name,
        );
        report(
            "data_ciphers_fallback",
            oc::cipher_name(&self.data_ciphers_fallback),
            &self.data_ciphers_fallback,
        );
        report("auth", oc::digest(&self.auth), &self.auth);
        report(
            "mss_fix_mode",
            one_of(&self.mss_fix_mode, &["mtu", "fixed"]),
            &self.mss_fix_mode,
        );
        let fragment = self.fragment.to_string();
        report("fragment", oc::fragment(&fragment), &fragment);
        let window = self.replay_window.to_string();
        report("replay_window", oc::replay_window(&window), &window);
        report(
            "replay_window_time",
            oc::replay_window_time(&self.replay_window_time),
            &self.replay_window_time,
        );
        report_items(&mut report, "routes", &self.routes, &cidr);
        report(
            "route_gateway",
            ip(&self.route_gateway, Family::Any, true),
            &self.route_gateway,
        );
        report(
            "ping_interval",
            oc::ping_interval(&self.ping_interval),
            &self.ping_interval,
        );
        report(
            "ping_restart",
            oc::ping_interval(&self.ping_restart),
            &self.ping_restart,
        );
        report(
            "renegotiate_interval",
            oc::interval(&self.renegotiate_interval),
            &self.renegotiate_interval,
        );
        report(
            "tls_timeout",
            oc::interval(&self.tls_timeout),
            &self.tls_timeout,
        );
        report(
            "handshake_window",
            oc::interval(&self.handshake_window),
            &self.handshake_window,
        );
        report(
            "udp_timeout",
            duration(&self.udp_timeout, false, None),
            &self.udp_timeout,
        );
        for (i, filter) in self.pull_filters.iter().enumerate() {
            if filter.action.is_empty() && filter.text.is_empty() {
                continue;
            }
            report(
                &format!("pull_filters[{i}].action"),
                one_of_required(&filter.action, &["accept", "ignore", "reject"]),
                &filter.action,
            );
            report(
                &format!("pull_filters[{i}].text"),
                required(&filter.text),
                "",
            );
        }

        let tls = &self.tls;
        report(
            "tls.server_name_type",
            one_of(&tls.server_name_type, &["subject", "name", "name-prefix"]),
            &tls.server_name_type,
        );
        report_items(
            &mut report,
            "tls.peer_fingerprint",
            &tls.peer_fingerprint,
            &oc::fingerprint,
        );
        report_items(
            &mut report,
            "tls.remote_certificate_ku",
            &tls.remote_certificate_ku,
            &oc::key_usage,
        );
        report(
            "tls.remote_certificate_eku",
            oc::extended_key_usage(&tls.remote_certificate_eku),
            &tls.remote_certificate_eku,
        );
        report(
            "tls.remote_certificate_tls",
            one_of(&tls.remote_certificate_tls, &["server", "client", "none"]),
            &tls.remote_certificate_tls,
        );
        report(
            "tls.certificate_profile",
            one_of(
                &tls.certificate_profile,
                &["legacy", "preferred", "insecure", "suiteb"],
            ),
            &tls.certificate_profile,
        );
        report(
            "tls.ns_certificate_type",
            one_of(&tls.ns_certificate_type, &["server", "client"]),
            &tls.ns_certificate_type,
        );
        report(
            "tls.version_min",
            one_of(&tls.version_min, &["1.0", "1.1", "1.2", "1.3"]),
            &tls.version_min,
        );
        report(
            "tls.version_max",
            one_of(&tls.version_max, &["1.0", "1.1", "1.2", "1.3"]),
            &tls.version_max,
        );
        report("tls.cipher", oc::tls_cipher(&tls.cipher), &tls.cipher);
        report("tls.groups", oc::tls_groups(&tls.groups), &tls.groups);

        for key in self.mode_conflicts() {
            report(key, self.mode_conflict(key), "");
        }
        if self.static_mode() && self.static_key.is_empty() && self.static_key_path.is_empty() {
            report(
                "static_key",
                bad("Static key mode needs the static key, pasted or as a file."),
                "",
            );
        }
        report(
            "static_key",
            oc::material_conflict(&self.static_key, &self.static_key_path),
            "",
        );
        if self.static_mode() {
            let cipher = upper(&self.cipher);
            let problem = if cipher.is_empty() {
                bad("Static key mode needs a cipher, for example AES-256-CBC.")
            } else if ovpn_data_cipher(&cipher) && !ovpn_static_cipher(&cipher) {
                bad("Static key mode supports only the CBC ciphers, such as AES-256-CBC, and NONE.")
            } else {
                None
            };
            report("cipher", problem, &self.cipher);
        }
        report("address", self.static_address(), "");
        // sing-openvpn requireCAOrPeerFingerprint runs at session start, so a bare client pair still fails.
        if !self.static_mode()
            && tls.certificate.is_empty()
            && tls.certificate_path.trim().is_empty()
            && tls.peer_fingerprint.is_empty()
        {
            report(
                "tls.certificate",
                bad(
                    "TLS mode needs the CA certificate or a peer fingerprint to verify the server.",
                ),
                "",
            );
        }
        if !self.static_mode() {
            let certificate =
                !tls.client_certificate.is_empty() || !tls.client_certificate_path.is_empty();
            let key = !tls.client_key.is_empty() || !tls.client_key_path.is_empty();
            if certificate != key {
                report(
                    "tls.client_certificate",
                    bad(if certificate {
                        "Add the client key that belongs to this certificate."
                    } else {
                        "Add the client certificate that belongs to this key."
                    }),
                    "",
                );
            }
        }
        report(
            "tls.certificate",
            oc::material_conflict(&tls.certificate, &tls.certificate_path),
            "",
        );
        report(
            "tls.client_certificate",
            oc::material_conflict(&tls.client_certificate, &tls.client_certificate_path),
            "",
        );
        report(
            "tls.client_key",
            oc::material_conflict(&tls.client_key, &tls.client_key_path),
            "",
        );
        report(
            "tls.control_wrap.key",
            oc::material_conflict(&tls.control_wrap.key, &tls.control_wrap.key_path),
            "",
        );
        report(
            "tls.control_wrap.type",
            self.control_wrap_key(),
            &tls.control_wrap.kind,
        );
        report(
            "tls.control_wrap.direction",
            self.control_wrap_direction(),
            &tls.control_wrap.direction,
        );
        if !tls.remote_certificate_eku.trim().is_empty() && !tls.remote_certificate_tls.is_empty() {
            report(
                "tls.remote_certificate_eku",
                bad(
                    "Use either the remote certificate EKU or the remote certificate TLS role, not both.",
                ),
                "",
            );
        }
        report("tls.version_max", self.tls_versions(), &tls.version_max);
        report("mss_fix", self.mss_fix_check(), "");
        if self.ping_restart_disabled && ovpn_duration_ns(&self.ping_restart).unwrap_or(0) > 0 {
            report(
                "ping_restart",
                bad("Ping restart is disabled; clear the restart time or enable it."),
                "",
            );
        }
        if self.renegotiate_disabled
            && ovpn_duration_ns(&self.renegotiate_interval).unwrap_or(0) > 0
        {
            report(
                "renegotiate_interval",
                bad("Renegotiation is disabled; clear the interval or enable it."),
                "",
            );
        }
        for (field, value) in [("username", &self.username), ("password", &self.password)] {
            if let Some(m) = otp_placeholder_unbound(value, self.otp_profile_id) {
                issues.push(Issue::new(Severity::Warning, field, m, ""));
            }
        }
        issues
    }

    /// `openvpn::StripCredentials`: what a shared routing profile's endpoint must not carry.
    pub fn strip_credentials(&mut self) {
        self.username.clear();
        self.password.clear();
        self.static_key.clear();
        self.static_key_path.clear();
        self.otp_profile_id = -1;
        self.tls.client_key.clear();
        self.tls.client_key_path.clear();
        self.tls.control_wrap.key.clear();
        self.tls.control_wrap.key_path.clear();
        // Absolute local paths: meaningless on another machine and they carry the OS user name.
        self.tls.certificate_path.clear();
        self.tls.client_certificate_path.clear();
        self.tls.crl_path.clear();
    }

    /// `openvpn::StripForeignState`: the OTP binding belongs to this installation.
    pub fn strip_foreign_state(&mut self) {
        self.otp_profile_id = -1;
    }

    /// `StripForeignState` with its warnings.
    pub fn strip_issues(&mut self) -> Vec<Issue> {
        let mut issues = Vec::new();
        if self.otp_profile_id >= 0 {
            issues.push(Issue::new(Severity::Warning, "otp_profile_id", "Removed the link to an OTP entry; choose the entry again in the profile's settings.", ""));
        }
        self.strip_foreign_state();
        issues
    }

    /// The field of the first issue `StripForeignState` would report, if any.
    pub fn foreign_state_field(&self) -> Option<&'static str> {
        (self.otp_profile_id >= 0).then_some("otp_profile_id")
    }
}

/// `DialFields::Validate`.
fn dial_problem(dial: &Obj) -> Check {
    let connect_timeout = s(dial, "connect_timeout");
    checks::check!(duration(connect_timeout, false, None));
    let v4 = s(dial, "inet4_bind_address");
    if !v4.trim().is_empty() && !is_ipv4(v4.trim()) {
        return bad("Not a valid IPv4 address (four numbers from 0 to 255 separated by dots).");
    }
    let v6 = s(dial, "inet6_bind_address");
    if !v6.trim().is_empty() && !crate::singbox::is_ipv6(v6.trim()) {
        return bad("Not a valid IPv6 address.");
    }
    None
}

// ---- OpenConnect ------------------------------------------------------------------------------------

/// `kOpenConnectDefaultPort`.
const OPENCONNECT_DEFAULT_PORT: i64 = 443;

/// sing-openconnect's reported OS list for the anyconnect, gp and pulse flavors.
const OPENCONNECT_REPORTED_OS: &[&str] = &[
    "linux",
    "linux-64",
    "win",
    "mac-intel",
    "android",
    "apple-ios",
];

/// The OpenConnect rules of `Checks::OpenConnect*`.
pub mod oc_checks {
    use super::*;

    /// The core parses the composed server with net/url and refuses a query or fragment.
    pub fn server_path(text: &str) -> Check {
        let path: Vec<char> = text.trim().chars().collect();
        if path.contains(&'?') || path.contains(&'#') {
            return bad("Remove the part from ? or #; the server takes only a path such as /vpn.");
        }
        for (i, c) in path.iter().enumerate() {
            if *c != '%' {
                continue;
            }
            if i + 2 >= path.len()
                || !path[i + 1].is_ascii_hexdigit()
                || !path[i + 2].is_ascii_hexdigit()
            {
                return bad("A % must start an escape such as %20.");
            }
        }
        None
    }

    /// sing-openconnect `parsePeerFingerprint`.
    pub fn fingerprint(line: &str) -> Check {
        let value = line.trim();
        if value.is_empty() {
            return None;
        }
        let (encoded, maximum, base64) = if let Some(rest) = value.strip_prefix("sha1:") {
            (rest, 40, false)
        } else if let Some(rest) = value.strip_prefix("sha256:") {
            (rest, 64, false)
        } else if let Some(rest) = value.strip_prefix("pin-sha256:") {
            (rest, 44, true)
        } else if value.contains(':') {
            return bad(
                "Write the fingerprint without colons between the bytes, or as sha1:, sha256: or pin-sha256:.",
            );
        } else {
            (value, 40, false)
        };
        let chars: Vec<char> = encoded.chars().collect();
        let n = chars.len();
        let mut ok = (4..=maximum).contains(&n);
        if ok {
            ok = chars.iter().enumerate().all(|(i, c)| {
                if base64 {
                    c.is_ascii_alphanumeric() || *c == '+' || *c == '/' || (*c == '=' && i + 2 >= n)
                } else {
                    c.is_ascii_hexdigit()
                }
            });
        }
        if ok && base64 && n == maximum {
            ok = checks::base64_key(encoded, 32, false, true, true).is_none();
        }
        if ok {
            return None;
        }
        if base64 {
            return bad(
                "After pin-sha256: write the base64 SHA-256 of the public key (44 characters).",
            );
        }
        Some(format!(
            "Use at least 4 hexadecimal characters of the fingerprint (up to {maximum})."
        ))
    }

    pub fn reported_os(flavor: &str, os: &str) -> Check {
        if !flavor.is_empty() && !matches!(flavor, "anyconnect" | "gp" | "pulse") {
            return None;
        }
        one_of(os, OPENCONNECT_REPORTED_OS)
    }

    pub fn certificate_pair(
        certificate: &[String],
        certificate_path: &str,
        key: &[String],
        key_path: &str,
    ) -> Check {
        let has_certificate = !certificate.is_empty() || !certificate_path.trim().is_empty();
        let has_key = !key.is_empty() || !key_path.trim().is_empty();
        if has_certificate == has_key {
            return None;
        }
        bad(if has_certificate {
            "Add the key that belongs to this certificate."
        } else {
            "Add the certificate that belongs to this key."
        })
    }

    pub fn form_entry(entry: &OcFormEntry) -> Check {
        if entry.submission_key.is_empty() && (entry.form_id.is_empty() || entry.name.is_empty()) {
            return bad("Needs a submission key, or a form ID and a field name.");
        }
        if entry.promote && !entry.value.is_empty() {
            return bad(
                "A promoted field is asked for when connecting, so it cannot also have a value.",
            );
        }
        None
    }
}

/// `OpenConnectToken`: a software token.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct OcToken {
    pub mode: String,
    pub secret: String,
    pub secret_path: String,
    pub pin: String,
    pub password: String,
    pub device_id: String,
    pub counter: i64,
}

impl OcToken {
    fn read(&mut self, o: &Obj) {
        if o.is_empty() {
            return;
        }
        if o.contains_key("mode") {
            self.mode = s(o, "mode").trim().to_owned();
        }
        for (key, target) in [
            ("secret", &mut self.secret),
            ("secret_path", &mut self.secret_path),
            ("pin", &mut self.pin),
            ("password", &mut self.password),
            ("device_id", &mut self.device_id),
        ] {
            if o.contains_key(key) {
                *target = s(o, key).to_owned();
            }
        }
        if o.contains_key("counter") {
            self.counter = qint64(o, "counter");
        }
    }

    fn to_json(&self) -> Obj {
        let mut o = Obj::new();
        if self.mode.is_empty() {
            return o;
        }
        o.insert("mode".into(), self.mode.clone().into());
        put_str(&mut o, "secret", &self.secret);
        put_str(&mut o, "secret_path", &self.secret_path);
        put_str(&mut o, "pin", &self.pin);
        put_str(&mut o, "password", &self.password);
        put_str(&mut o, "device_id", &self.device_id);
        put_positive(&mut o, "counter", self.counter);
        o
    }
}

/// `OpenConnectMobile`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct OcMobile {
    pub platform_version: String,
    pub device_type: String,
    pub device_unique_id: String,
}

impl OcMobile {
    fn read(&mut self, o: &Obj) {
        for (key, target) in [
            ("platform_version", &mut self.platform_version),
            ("device_type", &mut self.device_type),
            ("device_unique_id", &mut self.device_unique_id),
        ] {
            if o.contains_key(key) {
                *target = s(o, key).to_owned();
            }
        }
    }

    fn to_json(&self) -> Obj {
        let mut o = Obj::new();
        if self.platform_version.is_empty()
            && self.device_type.is_empty()
            && self.device_unique_id.is_empty()
        {
            return o;
        }
        o.insert(
            "platform_version".into(),
            self.platform_version.clone().into(),
        );
        o.insert("device_type".into(), self.device_type.clone().into());
        o.insert(
            "device_unique_id".into(),
            self.device_unique_id.clone().into(),
        );
        o
    }
}

/// `OpenConnectTNCCCertificate`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct OcTnccCertificate {
    pub certificate: Vec<String>,
    pub certificate_path: String,
}

/// `OpenConnectTNCC`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct OcTncc {
    pub wrapper_path: String,
    pub device_id: String,
    pub user_agent: String,
    pub machine_identification_enabled: bool,
    pub certificates: Vec<OcTnccCertificate>,
}

impl OcTncc {
    fn read(&mut self, o: &Obj) {
        for (key, target) in [
            ("wrapper_path", &mut self.wrapper_path),
            ("device_id", &mut self.device_id),
            ("user_agent", &mut self.user_agent),
        ] {
            if o.contains_key(key) {
                *target = s(o, key).to_owned();
            }
        }
        if o.contains_key("machine_identification_enabled") {
            self.machine_identification_enabled = b(o, "machine_identification_enabled");
        }
        if o.contains_key("certificates") {
            self.certificates = o
                .get("certificates")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|item| {
                    let c = item.as_object().filter(|c| !c.is_empty())?;
                    let mut cert = OcTnccCertificate::default();
                    if c.contains_key("certificate") {
                        cert.certificate = listable(c.get("certificate"));
                    }
                    if c.contains_key("certificate_path") {
                        cert.certificate_path = s(c, "certificate_path").to_owned();
                    }
                    Some(cert)
                })
                .collect();
        }
    }

    fn to_json(&self) -> Obj {
        let mut o = Obj::new();
        put_str(&mut o, "wrapper_path", &self.wrapper_path);
        put_str(&mut o, "device_id", &self.device_id);
        put_str(&mut o, "user_agent", &self.user_agent);
        put_true(
            &mut o,
            "machine_identification_enabled",
            self.machine_identification_enabled,
        );
        let certs: Vec<Value> = self
            .certificates
            .iter()
            .map(|c| {
                let mut item = Obj::new();
                put_list(&mut item, "certificate", &c.certificate);
                put_str(&mut item, "certificate_path", &c.certificate_path);
                item
            })
            .filter(|c| !c.is_empty())
            .map(Value::Object)
            .collect();
        if !certs.is_empty() {
            o.insert("certificates".into(), certs.into());
        }
        o
    }
}

/// `OpenConnectFormEntry`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct OcFormEntry {
    pub form_id: String,
    pub submission_key: String,
    pub name: String,
    pub value: String,
    pub promote: bool,
}

impl OcFormEntry {
    fn from_json(o: &Obj) -> Option<Self> {
        if o.is_empty() {
            return None;
        }
        Some(Self {
            form_id: s(o, "form_id").to_owned(),
            submission_key: s(o, "submission_key").to_owned(),
            name: s(o, "name").to_owned(),
            value: s(o, "value").to_owned(),
            promote: b(o, "promote"),
        })
    }

    fn to_json(&self) -> Obj {
        let mut o = Obj::new();
        if self.submission_key.is_empty() && (self.form_id.is_empty() || self.name.is_empty()) {
            return o;
        }
        put_str(&mut o, "form_id", &self.form_id);
        put_str(&mut o, "submission_key", &self.submission_key);
        put_str(&mut o, "name", &self.name);
        put_str(&mut o, "value", &self.value);
        put_true(&mut o, "promote", self.promote);
        o
    }
}

/// `OpenConnectTLS`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct OcTls {
    pub insecure: bool,
    pub server_name: String,
    pub certificate_authority: Vec<String>,
    pub client_certificate: Vec<String>,
    pub client_key: Vec<String>,
    pub client_key_password: String,
    pub peer_fingerprint: Vec<String>,
    pub system_trust_disabled: bool,
    pub certificate_authority_path: String,
    pub client_certificate_path: String,
    pub client_key_path: String,
    pub mca_certificate: Vec<String>,
    pub mca_certificate_path: String,
    pub mca_key: Vec<String>,
    pub mca_key_path: String,
    pub mca_key_password: String,
}

impl OcTls {
    fn read(&mut self, o: &Obj) {
        if o.is_empty() {
            return;
        }
        if o.contains_key("insecure") {
            self.insecure = b(o, "insecure");
        }
        if o.contains_key("system_trust_disabled") {
            self.system_trust_disabled = b(o, "system_trust_disabled");
        }
        for (key, target) in [
            ("server_name", &mut self.server_name),
            (
                "certificate_authority_path",
                &mut self.certificate_authority_path,
            ),
            ("client_certificate_path", &mut self.client_certificate_path),
            ("client_key_path", &mut self.client_key_path),
            ("client_key_password", &mut self.client_key_password),
            ("mca_certificate_path", &mut self.mca_certificate_path),
            ("mca_key_path", &mut self.mca_key_path),
            ("mca_key_password", &mut self.mca_key_password),
        ] {
            if o.contains_key(key) {
                *target = s(o, key).to_owned();
            }
        }
        for (key, target) in [
            ("peer_fingerprint", &mut self.peer_fingerprint),
            ("certificate_authority", &mut self.certificate_authority),
            ("client_certificate", &mut self.client_certificate),
            ("client_key", &mut self.client_key),
            ("mca_certificate", &mut self.mca_certificate),
            ("mca_key", &mut self.mca_key),
        ] {
            if o.contains_key(key) {
                *target = listable(o.get(key));
            }
        }
    }

    fn to_json(&self) -> Obj {
        let mut o = Obj::new();
        put_true(&mut o, "insecure", self.insecure);
        put_str(&mut o, "server_name", &to_ace_host(&self.server_name));
        put_list(&mut o, "peer_fingerprint", &self.peer_fingerprint);
        put_true(&mut o, "system_trust_disabled", self.system_trust_disabled);
        put_list(&mut o, "certificate_authority", &self.certificate_authority);
        put_str(
            &mut o,
            "certificate_authority_path",
            &self.certificate_authority_path,
        );
        put_list(&mut o, "client_certificate", &self.client_certificate);
        put_str(
            &mut o,
            "client_certificate_path",
            &self.client_certificate_path,
        );
        put_list(&mut o, "client_key", &self.client_key);
        put_str(&mut o, "client_key_path", &self.client_key_path);
        put_str(&mut o, "client_key_password", &self.client_key_password);
        put_list(&mut o, "mca_certificate", &self.mca_certificate);
        put_str(&mut o, "mca_certificate_path", &self.mca_certificate_path);
        put_list(&mut o, "mca_key", &self.mca_key);
        put_str(&mut o, "mca_key_path", &self.mca_key_path);
        put_str(&mut o, "mca_key_password", &self.mca_key_password);
        o
    }

    /// `OpenConnectTLS::Build`: the core reads each fingerprint line verbatim, so they are trimmed.
    fn build(&self) -> Obj {
        let mut o = self.to_json();
        if !self.peer_fingerprint.is_empty() {
            let lines: Vec<String> = self
                .peer_fingerprint
                .iter()
                .map(|l| l.trim().to_owned())
                .filter(|l| !l.is_empty())
                .collect();
            if lines.is_empty() {
                o.remove("peer_fingerprint");
            } else {
                o.insert("peer_fingerprint".into(), str_array(&lines));
            }
        }
        o
    }
}

/// The `openconnect` bean.
#[derive(Debug, Clone, PartialEq)]
pub struct OpenConnect {
    pub name: String,
    /// The host alone; the port and path are kept apart and composed into one URL for the core.
    pub server: String,
    pub server_port: i64,
    pub dial: Obj,
    pub flavor: String,
    pub username: String,
    pub password: String,
    pub auth_group: String,
    pub server_path: String,
    pub mtu: i64,
    pub tls: OcTls,
    pub otp_profile_id: i64,
    pub only_advertised_routes: bool,
    pub tunnel_dns: String,
    pub cookie: String,
    pub token: OcToken,
    pub reported_os: String,
    pub user_agent: String,
    pub version: String,
    pub local_hostname: String,
    pub mobile: OcMobile,
    pub csd_wrapper_path: String,
    pub hip_wrapper_path: String,
    pub tncc: OcTncc,
    pub fortinet_hostcheck: String,
    pub fortinet_check_virtual_desktop: String,
    pub form_entries: Vec<OcFormEntry>,
    pub no_udp: bool,
    pub dtls_local_port: i64,
    pub compression_disabled: bool,
    pub compression_mode: String,
    pub ipv6_disabled: bool,
    pub http_keepalive_disabled: bool,
    pub xml_post_disabled: bool,
    pub external_auth_disabled: bool,
    pub password_authentication_disabled: bool,
    pub tcp_keep_alive_enabled: bool,
    pub pfs: bool,
    pub base_mtu: i64,
    pub dpd_interval: String,
    pub reconnect_timeout: String,
    pub trojan_interval: String,
    pub queue_length: i64,
    pub allow_insecure_crypto: bool,
    pub system: bool,
    pub interface_name: String,
    pub udp_timeout: String,
    pub udp_mapping: String,
    pub udp_filtering: String,
    pub udp_nat_max: i64,
}

impl Default for OpenConnect {
    fn default() -> Self {
        Self {
            name: String::new(),
            server: String::new(),
            server_port: 0,
            dial: Obj::new(),
            flavor: String::new(),
            username: String::new(),
            password: String::new(),
            auth_group: String::new(),
            server_path: String::new(),
            mtu: 0,
            tls: OcTls::default(),
            otp_profile_id: -1,
            only_advertised_routes: true,
            tunnel_dns: TUNNEL_DNS_PREFER.into(),
            cookie: String::new(),
            token: OcToken::default(),
            reported_os: String::new(),
            user_agent: String::new(),
            version: String::new(),
            local_hostname: String::new(),
            mobile: OcMobile::default(),
            csd_wrapper_path: String::new(),
            hip_wrapper_path: String::new(),
            tncc: OcTncc::default(),
            fortinet_hostcheck: String::new(),
            fortinet_check_virtual_desktop: String::new(),
            form_entries: Vec::new(),
            no_udp: false,
            dtls_local_port: 0,
            compression_disabled: false,
            compression_mode: String::new(),
            ipv6_disabled: false,
            http_keepalive_disabled: false,
            xml_post_disabled: false,
            external_auth_disabled: false,
            password_authentication_disabled: false,
            tcp_keep_alive_enabled: false,
            pfs: false,
            base_mtu: 0,
            dpd_interval: String::new(),
            reconnect_timeout: String::new(),
            trojan_interval: String::new(),
            queue_length: 0,
            allow_insecure_crypto: false,
            system: false,
            interface_name: String::new(),
            udp_timeout: String::new(),
            udp_mapping: String::new(),
            udp_filtering: String::new(),
            udp_nat_max: 0,
        }
    }
}

/// `QUrl` in tolerant mode, the parts `SetServerUrl` reads: `host(FullyEncoded)`, `port()` (-1 without
/// one) and `path()` (fully decoded). `None` for a URL `QUrl` calls invalid.
fn qurl_parts(text: &str) -> Option<(String, i64, String)> {
    let colon = text.find(':')?;
    let scheme = &text[..colon];
    let scheme_ok = scheme
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic())
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    let rest = text[colon + 1..].strip_prefix("//");
    let (Some(rest), true) = (rest, scheme_ok) else {
        // No authority: the whole text is a path.
        return Some((String::new(), -1, String::new()));
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let mut authority = &rest[..end];
    let after = &rest[end..];
    let path = if after.starts_with('/') {
        let stop = after.find(['?', '#']).unwrap_or(after.len());
        percent_encoding::percent_decode_str(&after[..stop])
            .decode_utf8_lossy()
            .into_owned()
    } else {
        String::new()
    };
    if let Some(at) = authority.find('@') {
        authority = &authority[at + 1..];
    }
    let mut colon = authority.rfind(':');
    if authority.starts_with('[')
        && let Some(c) = colon
        && authority.find(']').is_none_or(|close| close > c)
    {
        colon = None;
    }
    let mut port = -1;
    let mut host = authority;
    if let Some(c) = colon {
        let digits = &authority[c + 1..];
        if !digits.is_empty() {
            if !digits.bytes().all(|d| d.is_ascii_digit()) {
                return None;
            }
            port = digits.parse::<u32>().ok().filter(|p| *p <= 65535)?.into();
        }
        host = &authority[..c];
    }
    if host.is_empty() {
        return Some((String::new(), port, path));
    }
    let host = if let Some(inner) = host.strip_prefix('[') {
        let inner = inner.strip_suffix(']')?;
        let addr = inner.rsplit_once('%').map_or(inner, |(a, _)| a);
        addr.parse::<Ipv6Addr>().ok()?.to_string()
    } else {
        let decoded = percent_encoding::percent_decode_str(host)
            .decode_utf8()
            .ok()?
            .into_owned();
        if decoded.starts_with('.')
            || !decoded
                .chars()
                .all(|c| !c.is_ascii() || c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
        {
            return None;
        }
        let ace = to_ace_host(&decoded);
        if !ace.is_ascii() {
            return None;
        }
        ace.to_ascii_lowercase()
    };
    Some((host, port, path))
}

impl OpenConnect {
    /// `openconnect::ParseFromJson`; `None` when the object is not an OpenConnect profile.
    pub fn from_json(o: &Obj, importing: bool) -> Option<Self> {
        if o.is_empty() || s(o, "type") != "openconnect" {
            return None;
        }
        let mut p = Self::default();
        if o.contains_key("tag") {
            p.name = s(o, "tag").to_owned();
        }
        if o.contains_key("server") {
            p.server = to_ace_host(s(o, "server"));
        }
        if o.contains_key("server_port") {
            p.server_port = qint(o, "server_port");
        }
        p.dial = dial_fields(o);
        if o.contains_key("server") {
            p.set_server_url(s(o, "server"));
        }
        let raw = |k: &str| s(o, k).to_owned();
        let has = |k: &str| o.contains_key(k);
        if has("server_path") {
            p.server_path = raw("server_path");
        }
        if has("flavor") {
            p.flavor = s(o, "flavor").trim().to_owned();
        }
        if has("username") {
            p.username = raw("username");
        }
        if has("password") {
            p.password = raw("password");
        }
        if has("auth_group") {
            p.auth_group = raw("auth_group");
        }
        if has("cookie") {
            p.cookie = raw("cookie");
        }
        if has("token") {
            p.token.read(&obj(o, "token"));
        }
        let flavor = p.flavor.clone();
        read_checked(o, "reported_os", &mut p.reported_os, importing, |os| {
            oc_checks::reported_os(&flavor, os)
        });
        if has("user_agent") {
            p.user_agent = raw("user_agent");
        }
        if has("version") {
            p.version = raw("version");
        }
        if has("local_hostname") {
            p.local_hostname = raw("local_hostname");
        }
        if has("mobile") {
            p.mobile.read(&obj(o, "mobile"));
        }
        if has("csd") && obj(o, "csd").contains_key("wrapper_path") {
            p.csd_wrapper_path = s(&obj(o, "csd"), "wrapper_path").to_owned();
        }
        if has("hip") && obj(o, "hip").contains_key("wrapper_path") {
            p.hip_wrapper_path = s(&obj(o, "hip"), "wrapper_path").to_owned();
        }
        if has("tncc") {
            p.tncc.read(&obj(o, "tncc"));
        }
        if has("fortinet_host_check") {
            let f = obj(o, "fortinet_host_check");
            if f.contains_key("hostcheck") {
                p.fortinet_hostcheck = s(&f, "hostcheck").to_owned();
            }
            if f.contains_key("check_virtual_desktop") {
                p.fortinet_check_virtual_desktop = s(&f, "check_virtual_desktop").to_owned();
            }
        }
        if has("no_udp") {
            p.no_udp = b(o, "no_udp");
        }
        let read_int = |key: &str, target: &mut i64, rule: &dyn Fn(&str) -> Check| {
            if !o.contains_key(key) {
                return;
            }
            let value = qint(o, key);
            let text = value.to_string();
            if !importing || crate::diag::accept_optional(key, rule(&text), &text) {
                *target = value;
            }
        };
        read_int("dtls_local_port", &mut p.dtls_local_port, &|port| {
            if port == "0" {
                None
            } else {
                checks::port(port, true)
            }
        });
        if has("compression_disabled") {
            p.compression_disabled = b(o, "compression_disabled");
        }
        read_checked(
            o,
            "compression_mode",
            &mut p.compression_mode,
            importing,
            |m| one_of(m, &["stateless", "all"]),
        );
        for (key, target) in [
            ("ipv6_disabled", &mut p.ipv6_disabled),
            ("http_keepalive_disabled", &mut p.http_keepalive_disabled),
            ("xml_post_disabled", &mut p.xml_post_disabled),
            ("external_auth_disabled", &mut p.external_auth_disabled),
            (
                "password_authentication_disabled",
                &mut p.password_authentication_disabled,
            ),
            ("tcp_keep_alive_enabled", &mut p.tcp_keep_alive_enabled),
            ("pfs", &mut p.pfs),
        ] {
            if o.contains_key(key) {
                *target = b(o, key);
            }
        }
        let mtu_rule = |v: &str| checks::int(v, 0, 65535);
        read_int("mtu", &mut p.mtu, &mtu_rule);
        read_int("base_mtu", &mut p.base_mtu, &mtu_rule);
        let duration_rule = |t: &str| duration(t, false, None);
        read_checked(
            o,
            "dpd_interval",
            &mut p.dpd_interval,
            importing,
            duration_rule,
        );
        read_checked(
            o,
            "reconnect_timeout",
            &mut p.reconnect_timeout,
            importing,
            duration_rule,
        );
        read_checked(
            o,
            "trojan_interval",
            &mut p.trojan_interval,
            importing,
            duration_rule,
        );
        if has("queue_length") {
            p.queue_length = qint(o, "queue_length");
        }
        if has("allow_insecure_crypto") {
            p.allow_insecure_crypto = b(o, "allow_insecure_crypto");
        }
        if has("tls") {
            p.tls.read(&obj(o, "tls"));
        }
        if has("form_entries") {
            p.form_entries = o
                .get("form_entries")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|item| OcFormEntry::from_json(item.as_object()?))
                .collect();
        }
        if has("system") {
            p.system = b(o, "system");
        }
        if has("name") {
            p.interface_name = raw("name");
        }
        read_checked(
            o,
            "udp_timeout",
            &mut p.udp_timeout,
            importing,
            duration_rule,
        );
        if has("udp_mapping") {
            p.udp_mapping = raw("udp_mapping");
        }
        if has("udp_filtering") {
            p.udp_filtering = raw("udp_filtering");
        }
        if has("udp_nat_max") {
            p.udp_nat_max = qint(o, "udp_nat_max");
        }
        if has("otp_profile_id") {
            p.otp_profile_id = qint(o, "otp_profile_id");
        }
        if has("only_advertised_routes") {
            p.only_advertised_routes = b(o, "only_advertised_routes");
        }
        read_tunnel_dns(o, &mut p.tunnel_dns);
        Some(p)
    }

    /// `openconnect::SetServerUrl`: a URL, or a bare host taken as https.
    pub fn set_server_url(&mut self, url: &str) {
        let mut text = url.trim().to_owned();
        if text.is_empty() {
            return;
        }
        if !text.contains("://") {
            // A bare IPv6 literal has to be bracketed before QUrl will parse it.
            text = format!("https://{}", wrap_ipv6_host(&text));
        }
        let Some((host, port, path)) = qurl_parts(&text) else {
            return;
        };
        if host.is_empty() {
            return;
        }
        self.server = host;
        if port > 0 {
            self.server_port = port;
        }
        self.server_path = if path == "/" { String::new() } else { path };
    }

    /// `openconnect::ComposeServer`: host, a port other than 443, and the path; the core takes one URL.
    pub fn compose_server(&self) -> String {
        if self.server.is_empty() {
            return String::new();
        }
        let mut url = wrap_ipv6_host(&self.server);
        if self.server_port > 0 && self.server_port != OPENCONNECT_DEFAULT_PORT {
            url += &format!(":{}", self.server_port);
        }
        if !self.server_path.is_empty() {
            if !self.server_path.starts_with('/') {
                url.push('/');
            }
            url += &self.server_path;
        }
        url
    }

    /// `openconnect::ExportToJson`.
    pub fn to_json(&self) -> Obj {
        let mut o = Obj::new();
        o.insert("type".into(), "openconnect".into());
        put_str(&mut o, "tag", &self.name);
        put_str(&mut o, "server", &self.server);
        put_positive(&mut o, "server_port", self.server_port);
        o.extend(self.dial.clone());
        put_str(&mut o, "server_path", &self.server_path);
        put_str(&mut o, "flavor", &self.flavor);
        put_str(&mut o, "username", &self.username);
        put_str(&mut o, "password", &self.password);
        put_str(&mut o, "auth_group", &self.auth_group);
        put_str(&mut o, "cookie", &self.cookie);
        put_obj(&mut o, "token", self.token.to_json());
        self.put_options(&mut o, self.tls.to_json(), self.form_entries_json(false));
        if self.otp_profile_id >= 0 {
            o.insert("otp_profile_id".into(), self.otp_profile_id.into());
        }
        o.insert(
            "only_advertised_routes".into(),
            self.only_advertised_routes.into(),
        );
        o.insert("tunnel_dns".into(), self.tunnel_dns.clone().into());
        o
    }

    /// The form entries; a build reads every entry's `value` with `QJsonObject::operator[]`, which adds it.
    fn form_entries_json(&self, built: bool) -> Vec<Value> {
        self.form_entries
            .iter()
            .map(OcFormEntry::to_json)
            .filter(|e| !e.is_empty())
            .map(|mut e| {
                if built {
                    e.entry("value").or_insert_with(|| "".into());
                }
                Value::Object(e)
            })
            .collect()
    }

    /// The options `ExportToJson` and `Build` write alike, from `reported_os` on.
    fn put_options(&self, o: &mut Obj, tls: Obj, form_entries: Vec<Value>) {
        put_str(o, "reported_os", &self.reported_os);
        put_str(o, "user_agent", &self.user_agent);
        put_str(o, "version", &self.version);
        put_str(o, "local_hostname", &self.local_hostname);
        put_obj(o, "mobile", self.mobile.to_json());
        let wrapper = |path: &str| {
            let mut w = Obj::new();
            put_str(&mut w, "wrapper_path", path);
            w
        };
        put_obj(o, "csd", wrapper(&self.csd_wrapper_path));
        put_obj(o, "hip", wrapper(&self.hip_wrapper_path));
        put_obj(o, "tncc", self.tncc.to_json());
        if !self.fortinet_hostcheck.is_empty() {
            let mut f = Obj::new();
            f.insert("hostcheck".into(), self.fortinet_hostcheck.clone().into());
            put_str(
                &mut f,
                "check_virtual_desktop",
                &self.fortinet_check_virtual_desktop,
            );
            o.insert("fortinet_host_check".into(), Value::Object(f));
        }
        put_true(o, "no_udp", self.no_udp);
        put_positive(o, "dtls_local_port", self.dtls_local_port);
        put_true(o, "compression_disabled", self.compression_disabled);
        put_str(o, "compression_mode", &self.compression_mode);
        put_true(o, "ipv6_disabled", self.ipv6_disabled);
        put_true(o, "http_keepalive_disabled", self.http_keepalive_disabled);
        put_true(o, "xml_post_disabled", self.xml_post_disabled);
        put_true(o, "external_auth_disabled", self.external_auth_disabled);
        put_true(
            o,
            "password_authentication_disabled",
            self.password_authentication_disabled,
        );
        put_true(o, "tcp_keep_alive_enabled", self.tcp_keep_alive_enabled);
        put_true(o, "pfs", self.pfs);
        put_positive(o, "mtu", self.mtu);
        put_positive(o, "base_mtu", self.base_mtu);
        put_str(o, "dpd_interval", &self.dpd_interval);
        put_str(o, "reconnect_timeout", &self.reconnect_timeout);
        put_str(o, "trojan_interval", &self.trojan_interval);
        put_positive(o, "queue_length", self.queue_length);
        put_true(o, "allow_insecure_crypto", self.allow_insecure_crypto);
        put_obj(o, "tls", tls);
        if !form_entries.is_empty() {
            o.insert("form_entries".into(), form_entries.into());
        }
        put_true(o, "system", self.system);
        put_str(o, "name", &self.interface_name);
        put_str(o, "udp_timeout", &self.udp_timeout);
        put_str(o, "udp_mapping", &self.udp_mapping);
        put_str(o, "udp_filtering", &self.udp_filtering);
        put_positive(o, "udp_nat_max", self.udp_nat_max);
    }

    /// [`Self::build_fields_for`] of no saved profile: no in-memory credentials apply.
    pub fn build_fields(&self) -> Obj {
        self.build_fields_for(-1)
    }

    /// `openconnect::Build` after the dial fields and the tag. Credentials are the in-memory override of
    /// `profile_id`, else the stored ones; `{otp}` takes the code the build environment resolves (OpenConnect reads
    /// credentials once, so even a live build mints one), except in form entries of a live build, which are withheld
    /// so the poller answers them with a fresh code.
    pub fn build_fields_for(&self, profile_id: i64) -> Obj {
        use crate::vpn_auth::{OTP_PLACEHOLDER, substitute_otp};
        let mut o = Obj::new();
        o.insert("type".into(), "openconnect".into());
        put_str(&mut o, "server", &self.compose_server());
        let creds =
            crate::vpn_auth::resolve_credentials(profile_id, &self.username, &self.password);
        let code = crate::vpn_auth::resolve_otp_code(self.otp_profile_id);
        put_str(&mut o, "username", &substitute_otp(&creds.username, &code));
        put_str(&mut o, "password", &substitute_otp(&creds.password, &code));
        put_str(&mut o, "flavor", &self.flavor);
        put_str(&mut o, "auth_group", &self.auth_group);
        put_str(&mut o, "cookie", &self.cookie);
        let mut token = self.token.to_json();
        for key in ["pin", "password"] {
            if let Some(Value::String(v)) = token.get_mut(key) {
                *v = substitute_otp(v, &code);
            }
        }
        put_obj(&mut o, "token", token);
        // A form entry is never re-asked, so a baked code would be replayed forever.
        let withhold = self.otp_profile_id >= 0 && !crate::vpn_auth::building_test();
        let entries: Vec<Value> = self
            .form_entries_json(true)
            .into_iter()
            .filter_map(|mut e| {
                let raw = e["value"].as_str().unwrap_or_default().to_owned();
                if withhold && raw.contains(OTP_PLACEHOLDER) {
                    return None;
                }
                e["value"] = substitute_otp(&raw, &code).into();
                Some(e)
            })
            .collect();
        self.put_options(&mut o, self.tls.build(), entries);
        o
    }

    /// The form entries as the sign-in poller matches them against a challenge.
    pub fn auth_form_entries(&self) -> Vec<crate::vpn_auth::FormEntry> {
        self.form_entries
            .iter()
            .map(|e| crate::vpn_auth::FormEntry {
                submission_key: e.submission_key.clone(),
                name: e.name.clone(),
                value: e.value.clone(),
                promote: e.promote,
            })
            .collect()
    }

    /// The first error of `openconnect::Validate` (the base server checks included).
    pub fn problem(&self) -> Option<String> {
        let address = self.server.trim();
        if address.is_empty() {
            return bad("The server address is missing.");
        }
        if let Some(p) = host_problem(address) {
            return bad(p);
        }
        if self.server_port != 0 {
            checks::check!(checks::port(&self.server_port.to_string(), true));
        }
        checks::check!(dial_problem(&self.dial));
        self.type_issues()
            .into_iter()
            .find(Issue::is_error)
            .map(|i| i.message)
    }

    /// `openconnect::Validate` after `outbound::Validate`.
    pub fn type_issues(&self) -> Vec<Issue> {
        let mut issues: Vec<Issue> = Vec::new();
        let mut add = |severity: Severity, field: &str, c: Check, value: &str| {
            if let Some(m) = c {
                issues.push(Issue::new(severity, field, m, value));
            }
        };
        let e = Severity::Error;
        let w = Severity::Warning;
        add(
            e,
            "flavor",
            one_of(
                &self.flavor,
                &["anyconnect", "gp", "fortinet", "f5", "pulse", "nc"],
            ),
            &self.flavor,
        );
        add(
            e,
            "server_path",
            oc_checks::server_path(&self.server_path),
            &self.server_path,
        );
        let mtu_floor = |text: &str| {
            let v = checks::to_int(text).unwrap_or(0);
            (v > 0 && v < 576).then(|| "The core raises values below 576 to 576.".to_owned())
        };
        for (field, value) in [("mtu", self.mtu), ("base_mtu", self.base_mtu)] {
            let text = value.to_string();
            add(e, field, checks::int(&text, 0, 65535), &text);
            add(w, field, mtu_floor(&text), &text);
        }
        if self.dtls_local_port != 0 {
            let port = self.dtls_local_port.to_string();
            add(e, "dtls_local_port", checks::port(&port, true), &port);
        }
        add(
            e,
            "reported_os",
            oc_checks::reported_os(&self.flavor, &self.reported_os),
            &self.reported_os,
        );
        add(
            e,
            "compression_mode",
            one_of(&self.compression_mode, &["stateless", "all"]),
            &self.compression_mode,
        );
        add(
            e,
            "dpd_interval",
            duration(&self.dpd_interval, false, None),
            &self.dpd_interval,
        );
        let dpd = duration_ns(self.dpd_interval.trim()).unwrap_or(0);
        add(
            w,
            "dpd_interval",
            (dpd > 0 && dpd < 2_000_000_000)
                .then(|| "The core raises values below 2s to 2s.".to_owned()),
            &self.dpd_interval,
        );
        add(
            e,
            "reconnect_timeout",
            duration(&self.reconnect_timeout, false, None),
            &self.reconnect_timeout,
        );
        add(
            e,
            "trojan_interval",
            duration(&self.trojan_interval, false, None),
            &self.trojan_interval,
        );
        add(
            e,
            "udp_timeout",
            duration(&self.udp_timeout, false, None),
            &self.udp_timeout,
        );
        add(
            e,
            "tls.server_name",
            crate::diag::validate_ext::checks_server_name(&self.tls.server_name),
            &self.tls.server_name,
        );
        if let Some((line, m)) = self
            .tls
            .peer_fingerprint
            .iter()
            .find_map(|l| oc_checks::fingerprint(l).map(|m| (l.clone(), m)))
        {
            add(e, "tls.peer_fingerprint", Some(m), &line);
        }
        let tls = &self.tls;
        add(
            e,
            "tls.certificate_authority",
            oc::material_conflict(&tls.certificate_authority, &tls.certificate_authority_path),
            "",
        );
        add(
            e,
            "tls.client_certificate",
            oc::material_conflict(&tls.client_certificate, &tls.client_certificate_path),
            "",
        );
        add(
            e,
            "tls.client_key",
            oc::material_conflict(&tls.client_key, &tls.client_key_path),
            "",
        );
        add(
            e,
            "tls.mca_certificate",
            oc::material_conflict(&tls.mca_certificate, &tls.mca_certificate_path),
            "",
        );
        add(
            e,
            "tls.mca_key",
            oc::material_conflict(&tls.mca_key, &tls.mca_key_path),
            "",
        );
        add(
            e,
            "tls.client_certificate",
            oc_checks::certificate_pair(
                &tls.client_certificate,
                &tls.client_certificate_path,
                &tls.client_key,
                &tls.client_key_path,
            ),
            "",
        );
        add(
            e,
            "tls.mca_certificate",
            oc_checks::certificate_pair(
                &tls.mca_certificate,
                &tls.mca_certificate_path,
                &tls.mca_key,
                &tls.mca_key_path,
            ),
            "",
        );
        for (i, cert) in self.tncc.certificates.iter().enumerate() {
            add(
                e,
                &format!("tncc.certificates[{i}]"),
                oc::material_conflict(&cert.certificate, &cert.certificate_path),
                "",
            );
        }
        let token = &self.token;
        let token_problem = if token.mode.is_empty() {
            None
        } else if let Some(problem) = one_of(&token.mode, &["totp", "hotp", "stoken", "oidc"]) {
            Some(problem)
        } else if !token.secret.is_empty() && !token.secret_path.is_empty() {
            bad("Set the token secret either directly or as a file, not both.")
        } else if token.secret.is_empty() && token.secret_path.is_empty() {
            bad("The software token needs its secret, directly or as a file.")
        } else {
            None
        };
        add(e, "token", token_problem, &token.mode);
        let used = !token.secret.is_empty()
            || !token.secret_path.is_empty()
            || !token.pin.is_empty()
            || !token.password.is_empty()
            || !token.device_id.is_empty()
            || token.counter > 0;
        add(
            w,
            "token",
            (token.mode.is_empty() && used).then(|| "Without a token mode these settings are not used or saved; pick a mode or clear them.".to_owned()),
            "",
        );
        add(
            w,
            "token.counter",
            (token.counter > 0 && !token.mode.is_empty() && token.mode != "hotp")
                .then(|| "Only hotp tokens use the counter.".to_owned()),
            "",
        );
        let mobile = &self.mobile;
        let set = [
            &mobile.platform_version,
            &mobile.device_type,
            &mobile.device_unique_id,
        ]
        .iter()
        .filter(|v| !v.is_empty())
        .count();
        add(
            e,
            "mobile",
            (set != 0 && set != 3)
                .then(|| "Fill in all three mobile fields or leave them all empty.".to_owned()),
            "",
        );
        add(
            e,
            "compression_mode",
            (self.compression_disabled && self.compression_mode == "all").then(|| {
                "Compression is disabled, so the mode must be empty or stateless.".to_owned()
            }),
            &self.compression_mode,
        );
        for (i, entry) in self.form_entries.iter().enumerate() {
            add(
                e,
                &format!("form_entries[{i}]"),
                oc_checks::form_entry(entry),
                "",
            );
        }
        let mut otp = vec![&self.username, &self.password, &token.pin, &token.password];
        otp.extend(self.form_entries.iter().map(|f| &f.value));
        if let Some(m) = otp
            .into_iter()
            .find_map(|v| otp_placeholder_unbound(v, self.otp_profile_id))
        {
            add(w, "otp_profile_id", Some(m), "");
        }
        issues
    }

    /// `openconnect::StripCredentials`: what a shared routing profile's endpoint must not carry.
    pub fn strip_credentials(&mut self) {
        self.username.clear();
        self.password.clear();
        self.cookie.clear();
        self.otp_profile_id = -1;
        // Every field of the soft-token object is secret-bearing, so drop the whole object.
        self.token = OcToken::default();
        self.tls.client_key.clear();
        self.tls.client_key_path.clear();
        self.tls.client_key_password.clear();
        self.tls.mca_key.clear();
        self.tls.mca_key_path.clear();
        self.tls.mca_key_password.clear();
        for entry in &mut self.form_entries {
            entry.value.clear();
        }
        // Absolute local paths: meaningless on another machine and they carry the OS user name.
        self.tls.certificate_authority_path.clear();
        self.tls.client_certificate_path.clear();
        self.tls.mca_certificate_path.clear();
        self.token.secret_path.clear();
        self.csd_wrapper_path.clear();
        self.hip_wrapper_path.clear();
        self.tncc.wrapper_path.clear();
        for cert in &mut self.tncc.certificates {
            cert.certificate_path.clear();
        }
    }

    /// `openconnect::StripForeignState`: the OTP binding and the wrapper programs the core would start.
    pub fn strip_foreign_state(&mut self) {
        self.otp_profile_id = -1;
        self.csd_wrapper_path.clear();
        self.hip_wrapper_path.clear();
        self.tncc.wrapper_path.clear();
    }

    /// `StripForeignState` with its warnings.
    pub fn strip_issues(&mut self) -> Vec<Issue> {
        let mut issues = Vec::new();
        if self.otp_profile_id >= 0 {
            issues.push(Issue::new(Severity::Warning, "otp_profile_id", "Removed the link to an OTP entry; choose the entry again in the profile's settings.", ""));
        }
        for (field, path, what) in [
            ("csd.wrapper_path", &self.csd_wrapper_path, "CSD"),
            ("hip.wrapper_path", &self.hip_wrapper_path, "HIP"),
            ("tncc.wrapper_path", &self.tncc.wrapper_path, "TNCC"),
        ] {
            if !path.is_empty() {
                issues.push(Issue::new(
                    Severity::Warning,
                    field,
                    format!("Removed the {what} wrapper path from the imported profile; set it again in Advanced settings if you trust it."),
                    path,
                ));
            }
        }
        self.strip_foreign_state();
        issues
    }

    /// The field of the first issue `StripForeignState` would report, if any.
    pub fn foreign_state_field(&self) -> Option<&'static str> {
        if self.otp_profile_id >= 0 {
            Some("otp_profile_id")
        } else if !self.csd_wrapper_path.is_empty() {
            Some("csd.wrapper_path")
        } else if !self.hip_wrapper_path.is_empty() {
            Some("hip.wrapper_path")
        } else if !self.tncc.wrapper_path.is_empty() {
            Some("tncc.wrapper_path")
        } else {
            None
        }
    }
}

// ---- .ovpn import (vpnFileImport.cpp) ---------------------------------------------------------------

/// `kOvpnDefaultPort`.
const OVPN_DEFAULT_PORT: i64 = 1194;

/// `vpnfiTokenize`: `parse_line` treats `#`/`;` as a comment only where a parameter would start.
fn tokenize(line: &str) -> Vec<String> {
    let chars: Vec<char> = line.chars().collect();
    let mut tokens = Vec::new();
    let mut token = String::new();
    let mut quote: Option<char> = None;
    let mut in_token = false;
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else if ch == '\\'
                && q == '"'
                && i + 1 < chars.len()
                && matches!(chars[i + 1], '"' | '\\')
            {
                i += 1;
                token.push(chars[i]);
            } else {
                token.push(ch);
            }
            i += 1;
            continue;
        }
        if ch.is_whitespace() {
            if in_token {
                tokens.push(std::mem::take(&mut token));
                in_token = false;
            }
            i += 1;
            continue;
        }
        if !in_token && (ch == '#' || ch == ';') {
            break;
        }
        in_token = true;
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch == '\\' && i + 1 < chars.len() {
            i += 1;
            token.push(chars[i]);
        } else {
            token.push(ch);
        }
        i += 1;
    }
    if in_token {
        tokens.push(token);
    }
    tokens
}

struct Directive {
    args: Vec<String>,
    inline_tag: String,
    inline_body: Vec<String>,
}

/// `vpnfiReadOvpnDirectives`: directive lines (with `\` continuations) and inline `<tag>` blocks.
fn read_ovpn_directives(body: &str) -> Vec<Directive> {
    let lines: Vec<&str> = body.split('\n').collect();
    let clean = |l: &str| l.replace('\r', "").trim().to_owned();
    let mut result = Vec::new();
    let mut pending = String::new();
    let mut i = 0;
    while i < lines.len() {
        let trimmed = clean(lines[i]);
        if pending.is_empty()
            && trimmed.chars().count() > 2
            && trimmed.starts_with('<')
            && trimmed.ends_with('>')
            && !trimmed.starts_with("</")
        {
            let tag = trimmed[1..trimmed.len() - 1].trim().to_owned();
            let closing = format!("</{tag}>");
            let mut body_lines = Vec::new();
            i += 1;
            while i < lines.len() {
                let inner = clean(lines[i]);
                if inner == closing {
                    break;
                }
                body_lines.push(inner);
                i += 1;
            }
            while body_lines.last().is_some_and(String::is_empty) {
                body_lines.pop();
            }
            while body_lines.first().is_some_and(String::is_empty) {
                body_lines.remove(0);
            }
            result.push(Directive {
                args: Vec::new(),
                inline_tag: tag,
                inline_body: body_lines,
            });
            i += 1;
            continue;
        }
        if trimmed.ends_with('\\') && !trimmed.ends_with("\\\\") {
            pending += &trimmed[..trimmed.len() - 1];
            pending.push(' ');
            i += 1;
            continue;
        }
        let full = format!("{pending}{trimmed}");
        pending.clear();
        let args = tokenize(&full);
        if !args.is_empty() {
            result.push(Directive {
                args,
                inline_tag: String::new(),
                inline_body: Vec::new(),
            });
        }
        i += 1;
    }
    if !pending.is_empty() {
        let args = tokenize(&pending);
        if !args.is_empty() {
            result.push(Directive {
                args,
                inline_tag: String::new(),
                inline_body: Vec::new(),
            });
        }
    }
    result
}

/// `vpnfiAccept`: keeps a directive's value only when the endpoint accepts it.
fn accept(key: &str, value: &str, problem: Check, notes: &mut Vec<String>) -> bool {
    match problem {
        None => true,
        Some(message) => {
            notes.push(format!("Ignored {key} {value}: {message}"));
            false
        }
    }
}

/// `vpnfiDuration`: sing-box wants a duration string where `.ovpn` writes bare seconds.
fn import_duration(key: &str, value: &str, notes: &mut Vec<String>) -> String {
    match qt_to_int(value) {
        Some(seconds) if seconds >= 0 => {
            if seconds > 0 {
                format!("{seconds}s")
            } else {
                String::new()
            }
        }
        Some(_) => {
            notes.push(format!("Ignored an unreadable value: {key} {value}"));
            String::new()
        }
        None if is_valid_duration(value) => value.to_owned(),
        None => {
            notes.push(format!("Ignored an unreadable value: {key} {value}"));
            String::new()
        }
    }
}

/// `vpnfiDataCiphers`.
fn import_data_ciphers(key: &str, value: &str, notes: &mut Vec<String>) -> Vec<String> {
    let mut ciphers = Vec::new();
    for name in value.split(':').filter(|n| !n.is_empty()) {
        // OpenVPN 2.6 marks an optional cipher with '?'; the core takes only the bare name.
        let mut up = name.trim().to_uppercase();
        if up.starts_with('?') {
            up.remove(0);
        }
        if accept(key, name, oc::cipher_name(&up), notes) {
            ciphers.push(up);
        }
    }
    ciphers
}

/// `vpnfiPrefix`: `parseSubnet` takes both the /24 and the /255.255.255.0 spelling.
fn subnet_prefix(address: &str, mask: &str) -> String {
    parse_subnet(&format!("{address}/{mask}"))
        .map(|(net, bits)| format!("{net}/{bits}"))
        .unwrap_or_default()
}

fn normalize_prefix(prefix: &str) -> String {
    parse_subnet(prefix)
        .map(|(net, bits)| format!("{net}/{bits}"))
        .unwrap_or_default()
}

/// `vpnfiFingerprint`: 64 bare lower-case hex characters.
fn import_fingerprint(raw: &str) -> String {
    let hex = oc::normalize_fingerprint(raw);
    if !hex.is_empty() && oc::fingerprint(&hex).is_none() {
        hex
    } else {
        String::new()
    }
}

/// `vpnfiNetwork`.
fn ovpn_network(proto: &str) -> String {
    let value = proto.to_lowercase();
    match value.as_str() {
        "udp" | "udp4" | "udp6" | "tcp" | "tcp4" | "tcp6" => value,
        "tcp-client" => "tcp".into(),
        "tcp4-client" => "tcp4".into(),
        "tcp6-client" => "tcp6".into(),
        _ => String::new(),
    }
}

fn route_keyword(value: &str) -> bool {
    matches!(
        value,
        "vpn_gateway" | "net_gateway" | "remote_host" | "default" | "dhcp"
    )
}

#[derive(Default, Clone)]
struct ImportRemote {
    host: String,
    port: i64,
    network: String,
}

/// `vpnfiParseRemote`.
fn parse_remote(args: &[String]) -> ImportRemote {
    let mut remote = ImportRemote::default();
    if args.len() < 2 {
        return remote;
    }
    remote.host = args[1].clone();
    for arg in args.iter().take(4).skip(2) {
        match qt_to_int32(arg) {
            Some(port) if port > 0 => remote.port = port,
            _ => {
                let network = ovpn_network(arg);
                if !network.is_empty() {
                    remote.network = network;
                }
            }
        }
    }
    remote
}

/// No endpoint equivalent, or the endpoint already behaves this way.
const OVPN_IGNORED: &[&str] = &[
    "allow-recursive-routing",
    "auth-nocache",
    "auth-token",
    "auth-token-user",
    "bind",
    "block-outside-dns",
    "client",
    "connect-retry",
    "connect-retry-max",
    "connect-timeout",
    "daemon",
    "dco",
    "dev-node",
    "dh",
    "dhcp-option",
    "dhcp-release",
    "dhcp-renew",
    "disable-dco",
    "down",
    "down-pre",
    "echo",
    "errors-to-stderr",
    "fast-io",
    "float",
    "group",
    "hash-size",
    "ifconfig-noexec",
    "ifconfig-nowarn",
    "ipchange",
    "key-method",
    "log",
    "log-append",
    "lport",
    "machine-readable-output",
    "max-routes",
    "mode",
    "mssfix-default",
    "mtu-disc",
    "mtu-test",
    "multihome",
    "mute",
    "mute-replay-warnings",
    "ncp-disable",
    "nice",
    "nobind",
    "opt-verify",
    "passtos",
    "persist-key",
    "persist-local-ip",
    "persist-remote-ip",
    "persist-tun",
    "ping-timer-rem",
    "pull",
    "push-peer-info",
    "rcvbuf",
    "register-dns",
    "remap-usr1",
    "remote-random-hostname",
    "resolv-retry",
    "route-delay",
    "route-method",
    "route-pre-down",
    "route-up",
    "script-security",
    "server-poll-timeout",
    "service",
    "setenv-safe",
    "single-session",
    "sndbuf",
    "socket-flags",
    "status",
    "suppress-timestamps",
    "syslog",
    "tls-client",
    "tls-exit",
    "tls-verify",
    "topology-subnet",
    "tran-window",
    "tun-mtu-extra",
    "txqueuelen",
    "up",
    "up-delay",
    "up-restart",
    "user",
    "verb",
    "windows-driver",
    "writepid",
];

/// Recognised, but nothing in the endpoint carries them.
const OVPN_UNSUPPORTED: &[&str] = &[
    "askpass",
    "capath",
    "cryptoapicert",
    "engine",
    "extra-certs",
    "http-proxy",
    "http-proxy-option",
    "inactive",
    "link-mtu",
    "management",
    "management-hold",
    "management-query-passwords",
    "no-replay",
    "ping-exit",
    "pkcs11-id",
    "pkcs11-providers",
    "providers",
    "socks-proxy",
    "tls-ciphersuites",
    "tls-crypt-v2-verify",
    "tls-export-cert",
    "x509-track",
    "x509-username-field",
];

const OVPN_SERVER_ONLY: &[&str] = &[
    "client-config-dir",
    "ifconfig-pool",
    "push",
    "server",
    "server-bridge",
    "tls-server",
];

fn key_direction_of(value: &str) -> String {
    match value {
        "1" => "client".into(),
        "0" => "server".into(),
        _ => String::new(),
    }
}

/// `ParseOvpnConfig`: an `.ovpn` client configuration into `out`. `Err` carries the fatal reason; the
/// notes are the importer's warnings either way.
pub fn parse_ovpn_config(
    body: &str,
    out: &mut OpenVpn,
    notes: &mut Vec<String>,
) -> Result<(), String> {
    let directives = read_ovpn_directives(body);
    if directives.is_empty() {
        return Err("Empty OpenVPN configuration.".into());
    }
    out.servers.clear();
    out.address.clear();
    out.routes.clear();
    out.data_ciphers.clear();
    out.pull_filters.clear();
    out.redirect_gateway_flags.clear();
    out.tls.peer_fingerprint.clear();
    out.tls.remote_certificate_ku.clear();

    let mut remotes: Vec<ImportRemote> = Vec::new();
    let mut default_port: i64 = 0;
    let mut key_direction = String::new();
    let mut legacy_cipher = String::new();
    let mut ifconfig_local = String::new();
    let mut ifconfig_second = String::new();
    let mut fatal = String::new();
    let mut client_cert_switch = String::new();
    let mut friendly_name = String::new();

    // OpenVPN Connect keeps its display name in a comment, which the tokenizer drops.
    for line in body.split('\n') {
        let Some(rest) = line.trim().strip_prefix('#') else {
            continue;
        };
        if let Some(name) = rest.trim().strip_prefix("OVPN_FRIENDLY_PROFILE_NAME=") {
            friendly_name = name.trim().to_owned();
        }
    }

    for item in &directives {
        if !fatal.is_empty() {
            break;
        }
        if !item.inline_tag.is_empty() {
            let tag = item.inline_tag.as_str();
            let body = &item.inline_body;
            match tag {
                "connection" => {
                    let mut remote = ImportRemote::default();
                    let mut block_network = String::new();
                    let mut block_port = 0;
                    for line in body {
                        let args = tokenize(line);
                        if args.is_empty() {
                            continue;
                        }
                        if args[0] == "remote" {
                            remote = parse_remote(&args);
                        } else if args[0] == "proto" && args.len() > 1 {
                            block_network = ovpn_network(&args[1]);
                        } else if (args[0] == "port" || args[0] == "rport") && args.len() > 1 {
                            block_port = qt_to_int32(&args[1]).unwrap_or(0);
                        }
                    }
                    if remote.host.is_empty() {
                        notes.push("<connection> block without a remote, skipped.".into());
                        continue;
                    }
                    if remote.network.is_empty() {
                        remote.network = block_network;
                    }
                    if remote.port == 0 {
                        remote.port = block_port;
                    }
                    remotes.push(remote);
                }
                "ca" => out.tls.certificate = body.clone(),
                "cert" => out.tls.client_certificate = body.clone(),
                "key" => out.tls.client_key = body.clone(),
                "tls-auth" | "tls-crypt" | "tls-crypt-v2" => {
                    out.tls.control_wrap.kind = tag.replace('-', "_");
                    out.tls.control_wrap.key = body.clone();
                }
                "secret" => {
                    out.mode = "static_key".into();
                    out.static_key = body.clone();
                }
                "auth-user-pass" => {
                    if let Some(user) = body.first() {
                        out.username = user.clone();
                    }
                    if let Some(pass) = body.get(1) {
                        out.password = pass.clone();
                    }
                }
                "peer-fingerprint" => {
                    for line in body {
                        let hex = import_fingerprint(line);
                        if hex.is_empty() {
                            notes.push(format!("Ignored an unreadable peer fingerprint: {line}"));
                        } else {
                            out.tls.peer_fingerprint.push(hex);
                        }
                    }
                }
                "pkcs12" => {
                    fatal = "PKCS#12 bundles are not supported; export the CA, certificate and key as PEM.".into();
                }
                _ => notes.push(format!("Ignored inline block: <{tag}>")),
            }
            continue;
        }

        let args = &item.args;
        let key = args[0].as_str();
        let value = args.get(1).map(String::as_str).unwrap_or_default();
        let arg = |i: usize| args.get(i).map(String::as_str).unwrap_or_default();

        if OVPN_SERVER_ONLY.contains(&key) {
            fatal =
                format!("This is an OpenVPN server configuration ({key}), not a client profile.");
            continue;
        }
        match key {
            "pkcs12" => {
                fatal =
                    "PKCS#12 bundles are not supported; export the CA, certificate and key as PEM."
                        .into();
            }
            "dev" | "dev-type" => {
                if value.starts_with("tap") {
                    fatal = "TAP (layer 2) tunnels are not supported; only `dev tun` profiles can be imported.".into();
                }
            }
            "mode" => {
                if value == "server" {
                    fatal = "This is an OpenVPN server configuration (mode server), not a client profile.".into();
                }
            }
            "remote" => {
                let remote = parse_remote(args);
                if !remote.host.is_empty() {
                    remotes.push(remote);
                }
            }
            "proto" => {
                let network = ovpn_network(value);
                if !network.is_empty() {
                    out.network = network;
                } else if value.ends_with("-server") {
                    fatal = format!("`proto {value}` is a server transport.");
                } else {
                    notes.push(format!("Unknown transport: proto {value}"));
                }
            }
            "port" | "rport" => {
                if accept(key, value, checks::port(value, true), notes) {
                    default_port = qt_to_int32(value).unwrap_or(0);
                }
            }
            "remote-random" => out.remote_random = true,
            "ifconfig" if args.len() > 2 => {
                ifconfig_local = args[1].clone();
                ifconfig_second = args[2].clone();
            }
            "ifconfig-ipv6" if args.len() > 1 => {
                if normalize_prefix(&args[1]).is_empty() {
                    notes.push(format!(
                        "Ignored an unreadable IPv6 interface address: {}",
                        args[1]
                    ));
                } else {
                    out.address.push(args[1].clone());
                }
                if args.len() > 2 {
                    out.peer_address_ipv6 = args[2].clone();
                }
            }
            "topology" => out.topology = value.to_owned(),
            "auth-retry" => out.auth_retry = value.to_owned(),
            "auth-user-pass" => {
                if !value.is_empty() && value != "[inline]" {
                    notes.push(format!(
                        "Credentials live in {value}; enter them in the profile editor."
                    ));
                }
            }
            // OpenVPN 3 reads both as a client-side "log in without a client certificate".
            "client-cert-not-required" => client_cert_switch = key.to_owned(),
            "setenv" => {
                let setting = arg(2);
                if value == "CLIENT_CERT" && setting == "0" {
                    client_cert_switch = "setenv CLIENT_CERT 0".into();
                } else if value == "FRIENDLY_NAME" && !setting.is_empty() {
                    friendly_name = setting.to_owned();
                }
            }
            "static-challenge" => {
                out.static_challenge = value.to_owned();
                if args.len() > 2 {
                    out.static_challenge_echo = args[2] == "1";
                }
            }
            "key-direction" => key_direction = key_direction_of(value),
            "secret" => {
                out.mode = "static_key".into();
                if !value.is_empty() && value != "[inline]" {
                    out.static_key_path = value.to_owned();
                }
                if args.len() > 2 {
                    key_direction = key_direction_of(&args[2]);
                }
            }
            "ca" | "cert" | "key" | "crl-verify" => {
                if value.is_empty() || value == "[inline]" {
                    continue;
                }
                match key {
                    "ca" => out.tls.certificate_path = value.to_owned(),
                    "cert" => out.tls.client_certificate_path = value.to_owned(),
                    "key" => out.tls.client_key_path = value.to_owned(),
                    _ => {
                        out.tls.crl_path = value.to_owned();
                        if arg(2) == "dir" {
                            notes.push("A hash-directory CRL is not supported; point `crl-verify` at a PEM or DER file.".into());
                        }
                    }
                }
            }
            "tls-auth" | "tls-crypt" | "tls-crypt-v2" => {
                out.tls.control_wrap.kind = key.replace('-', "_");
                if !value.is_empty() && value != "[inline]" {
                    out.tls.control_wrap.key_path = value.to_owned();
                }
                if key == "tls-auth" && args.len() > 2 {
                    key_direction = key_direction_of(&args[2]);
                }
            }
            "peer-fingerprint" | "verify-hash" => {
                let hex = import_fingerprint(value);
                if hex.is_empty() {
                    notes.push(format!("Ignored an unreadable peer fingerprint: {value}"));
                } else {
                    out.tls.peer_fingerprint.push(hex);
                }
            }
            "remote-cert-tls" => out.tls.remote_certificate_tls = value.to_owned(),
            "remote-cert-ku" => out
                .tls
                .remote_certificate_ku
                .extend(args.iter().skip(1).cloned()),
            "remote-cert-eku" => out.tls.remote_certificate_eku = value.to_owned(),
            "ns-cert-type" => out.tls.ns_certificate_type = value.to_owned(),
            "verify-x509-name" => {
                out.tls.server_name = value.to_owned();
                out.tls.server_name_type = if args.len() > 2 {
                    args[2].clone()
                } else {
                    "subject".into()
                };
            }
            "tls-version-min" => out.tls.version_min = value.to_owned(),
            "tls-version-max" => out.tls.version_max = value.to_owned(),
            // Without them the endpoint's default suites and groups apply.
            "tls-cipher" => {
                let suites = oc::normalize_tls_cipher(value);
                if accept(key, value, oc::tls_cipher(&suites), notes) {
                    out.tls.cipher = suites;
                }
            }
            "tls-groups" => {
                let groups = upper(value);
                if accept(key, value, oc::tls_groups(&groups), notes) {
                    out.tls.groups = groups;
                }
            }
            "tls-cert-profile" => out.tls.certificate_profile = value.to_owned(),
            "cipher" => legacy_cipher = upper(value),
            "data-ciphers" | "ncp-ciphers" => {
                out.data_ciphers = import_data_ciphers(key, value, notes);
            }
            "data-ciphers-fallback" => {
                let cipher = upper(value);
                if accept(key, value, oc::cipher_name(&cipher), notes) {
                    out.data_ciphers_fallback = cipher;
                }
            }
            "auth" => out.auth = upper(value),
            "mssfix" => {
                if value.is_empty() {
                    continue;
                }
                if value == "0" {
                    out.mss_fix_disabled = true;
                } else if accept(key, value, checks::int(value, 0, 65535), notes) {
                    out.mss_fix = qt_to_int32(value).unwrap_or(0);
                    if matches!(arg(2), "mtu" | "fixed") {
                        out.mss_fix_mode = args[2].clone();
                    }
                }
            }
            "fragment" => {
                if accept(key, value, oc::fragment(value), notes) {
                    out.fragment = qt_to_int32(value).unwrap_or(0);
                }
            }
            "replay-window" => {
                if accept(key, value, oc::replay_window(value), notes) {
                    out.replay_window = qt_to_int32(value).unwrap_or(0);
                }
                if args.len() > 2 {
                    let window = import_duration(key, &args[2], notes);
                    if accept(key, &args[2], oc::replay_window_time(&window), notes) {
                        out.replay_window_time = window;
                    }
                }
            }
            "compress" => {
                let mode = value.to_lowercase();
                // The endpoint spells `compress lzo` as the identical comp-lzo mode.
                if mode == "lzo" {
                    out.compression_lzo = "yes".into();
                } else if mode.is_empty() {
                    out.compression = "stub".into();
                } else if mode == "migrate" {
                    out.compression = "none".into();
                } else {
                    out.compression = mode;
                }
            }
            "comp-lzo" => {
                out.compression_lzo = if value.is_empty() {
                    "adaptive".into()
                } else {
                    value.to_lowercase()
                };
            }
            "allow-compression" => out.allow_compression = value.to_lowercase(),
            "route-nopull" => out.route_no_pull = true,
            "pull-filter" if args.len() > 2 => out.pull_filters.push(OvpnPullFilter {
                action: args[1].clone(),
                text: args[2].clone(),
            }),
            "route" if args.len() > 1 => {
                if route_keyword(&args[1]) {
                    notes.push(format!(
                        "Ignored a symbolic route target: route {}",
                        args[1]
                    ));
                    continue;
                }
                let mut next = 2;
                let prefix = if args[1].contains('/') {
                    normalize_prefix(&args[1])
                } else if args.len() > 2
                    && !route_keyword(&args[2])
                    && !subnet_prefix(&args[1], &args[2]).is_empty()
                {
                    next = 3;
                    subnet_prefix(&args[1], &args[2])
                } else {
                    subnet_prefix(&args[1], "255.255.255.255")
                };
                if prefix.is_empty() {
                    notes.push(format!(
                        "Ignored an unreadable route: {}",
                        args[1..].join(" ")
                    ));
                    continue;
                }
                if !out.routes.contains(&prefix) {
                    out.routes.push(prefix);
                }
                // OpenVPN also takes a host name here; the endpoint needs an address.
                if args.len() > next
                    && !route_keyword(&args[next])
                    && out.route_gateway.is_empty()
                    && accept(key, &args[next], ip(&args[next], Family::Any, false), notes)
                {
                    out.route_gateway = args[next].clone();
                }
                if args.len() > next + 1
                    && out.route_metric == 0
                    && accept(
                        key,
                        &args[next + 1],
                        checks::int(&args[next + 1], 0, i64::from(i32::MAX)),
                        notes,
                    )
                {
                    out.route_metric = qt_to_int32(&args[next + 1]).unwrap_or(0);
                }
            }
            "route-ipv6" if args.len() > 1 => {
                let prefix = normalize_prefix(&args[1]);
                if prefix.is_empty() {
                    notes.push(format!(
                        "Ignored an unreadable route: {}",
                        args[1..].join(" ")
                    ));
                } else if !out.routes.contains(&prefix) {
                    out.routes.push(prefix);
                }
            }
            "route-gateway" => {
                if !route_keyword(value) && accept(key, value, ip(value, Family::Any, true), notes)
                {
                    out.route_gateway = value.to_owned();
                }
            }
            "route-metric" => {
                if accept(
                    key,
                    value,
                    checks::int(value, 0, i64::from(i32::MAX)),
                    notes,
                ) {
                    out.route_metric = qt_to_int32(value).unwrap_or(0);
                }
            }
            "redirect-gateway" | "redirect-private" => {
                if key == "redirect-gateway" {
                    out.redirect_gateway = true;
                } else {
                    out.redirect_private = true;
                }
                for flag in args.iter().skip(1).map(|f| f.to_lowercase()) {
                    // Host-route exceptions for the DHCP and DNS servers never apply per connection.
                    if flag == "bypass-dhcp" || flag == "bypass-dns" {
                        continue;
                    }
                    if flag == "block-local" {
                        notes.push(format!(
                            "redirect-gateway flag has no sing-box equivalent: {flag}"
                        ));
                        continue;
                    }
                    if !out.redirect_gateway_flags.contains(&flag) {
                        out.redirect_gateway_flags.push(flag);
                    }
                }
            }
            "block-ipv6" => out.block_ipv6 = true,
            "keepalive" if args.len() > 2 => {
                out.ping_interval = import_duration(key, &args[1], notes);
                out.ping_restart = import_duration(key, &args[2], notes);
            }
            "ping" => out.ping_interval = import_duration(key, value, notes),
            "ping-restart" => {
                if value == "0" {
                    out.ping_restart_disabled = true;
                } else {
                    out.ping_restart = import_duration(key, value, notes);
                }
            }
            "reneg-sec" => {
                if value == "0" {
                    out.renegotiate_disabled = true;
                } else {
                    out.renegotiate_interval = import_duration(key, value, notes);
                }
            }
            "reneg-bytes" => {
                if accept(key, value, checks::int(value, 0, i64::MAX), notes) {
                    out.renegotiate_bytes = qt_to_int(value).unwrap_or(0);
                }
            }
            "reneg-pkts" => {
                if accept(key, value, checks::int(value, 0, i64::MAX), notes) {
                    out.renegotiate_packets = qt_to_int(value).unwrap_or(0);
                }
            }
            "tls-timeout" => out.tls_timeout = import_duration(key, value, notes),
            "hand-window" => out.handshake_window = import_duration(key, value, notes),
            "explicit-exit-notify" => {
                if value.is_empty() {
                    out.explicit_exit_notify = 1;
                } else if accept(
                    key,
                    value,
                    checks::int(value, 0, i64::from(i32::MAX)),
                    notes,
                ) {
                    out.explicit_exit_notify = qt_to_int32(value).unwrap_or(0);
                }
            }
            "tun-mtu" => {
                if accept(key, value, checks::int(value, 0, 65535), notes) {
                    out.mtu = qt_to_int32(value).unwrap_or(0);
                }
            }
            _ if OVPN_IGNORED.contains(&key) => {}
            _ if OVPN_UNSUPPORTED.contains(&key) => {
                notes.push(format!(
                    "Not supported by the OpenVPN endpoint, ignored: {key}"
                ));
            }
            _ => notes.push(format!("Unknown OpenVPN directive, ignored: {key}")),
        }
    }

    if !fatal.is_empty() {
        return Err(fatal);
    }
    let tls = &mut out.tls;
    if !client_cert_switch.is_empty() {
        let dropped = !tls.client_certificate.is_empty()
            || !tls.client_certificate_path.is_empty()
            || !tls.client_key.is_empty()
            || !tls.client_key_path.is_empty();
        tls.client_certificate.clear();
        tls.client_certificate_path.clear();
        tls.client_key.clear();
        tls.client_key_path.clear();
        if dropped {
            notes.push(format!("`{client_cert_switch}` turns the client certificate off; it was dropped and the server has to accept password login."));
        }
    }
    // The core, like OpenVPN 2.x, refuses a lone certificate or key.
    let has_cert = !tls.client_certificate.is_empty() || !tls.client_certificate_path.is_empty();
    let has_key = !tls.client_key.is_empty() || !tls.client_key_path.is_empty();
    if has_cert != has_key {
        return Err(if has_cert {
            "`cert` without a `key`: add the private key, or `client-cert-not-required` for password-only login.".into()
        } else {
            "`key` without a `cert`: add the client certificate.".into()
        });
    }
    for remote in &mut remotes {
        if remote.port == 0 {
            remote.port = if default_port > 0 {
                default_port
            } else {
                OVPN_DEFAULT_PORT
            };
        }
    }
    if remotes.is_empty() {
        return Err("No `remote` server in the OpenVPN configuration.".into());
    }
    // `server`/`server_port` and `servers` conflict in the core.
    if remotes.len() == 1 {
        out.server = remotes[0].host.clone();
        out.server_port = remotes[0].port;
        if !remotes[0].network.is_empty() {
            out.network = remotes[0].network.clone();
        }
    } else {
        out.server.clear();
        out.server_port = 0;
        for remote in &remotes {
            out.servers.push(OvpnRemote {
                server: remote.host.clone(),
                server_port: remote.port,
                network: remote.network.clone(),
            });
        }
    }
    if !friendly_name.is_empty() {
        out.name = friendly_name;
    }
    if out.name.is_empty() {
        out.name = remotes[0].host.clone();
    }

    if !ifconfig_local.is_empty() && !ifconfig_second.is_empty() {
        // Only `--topology subnet` makes the second argument a netmask.
        let masked = out.topology == "subnet" || ifconfig_second.starts_with("255.");
        let mask = if masked {
            ifconfig_second.as_str()
        } else {
            "32"
        };
        match parse_subnet(&format!("{ifconfig_local}/{mask}")) {
            Some((_, bits)) => out.address.push(format!("{ifconfig_local}/{bits}")),
            None => notes.push(format!(
                "Ignored an unreadable interface address: {ifconfig_local}"
            )),
        }
        if !masked {
            out.peer_address = ifconfig_second;
        }
    }

    // `key-direction` binds to the control-channel wrap in TLS mode, the secret otherwise.
    if !key_direction.is_empty() {
        if out.tls.control_wrap.kind == "tls_auth" {
            out.tls.control_wrap.direction = key_direction;
        } else if out.mode == "static_key" {
            out.key_direction = key_direction;
        }
    }
    // Outside static-key mode `cipher` is the pre-negotiation data cipher.
    if !legacy_cipher.is_empty() {
        if out.mode == "static_key" {
            out.cipher = legacy_cipher;
        } else if out.data_ciphers_fallback.is_empty()
            && accept(
                "cipher",
                &legacy_cipher,
                oc::cipher_name(&legacy_cipher),
                notes,
            )
        {
            out.data_ciphers_fallback = legacy_cipher;
        }
    }
    if !out.tls.remote_certificate_eku.is_empty() && !out.tls.remote_certificate_tls.is_empty() {
        notes.push("`remote-cert-eku` replaces `remote-cert-tls`; the latter was dropped.".into());
        out.tls.remote_certificate_tls.clear();
    }
    // A redirect-gateway config is a full tunnel, not a management network.
    if out.redirect_gateway && !out.route_no_pull {
        out.only_advertised_routes = false;
    }
    // Every inline value conflicts with its own *_path in the core.
    let tls = &mut out.tls;
    if !tls.certificate.is_empty() {
        tls.certificate_path.clear();
    }
    if !tls.client_certificate.is_empty() {
        tls.client_certificate_path.clear();
    }
    if !tls.client_key.is_empty() {
        tls.client_key_path.clear();
    }
    if !tls.control_wrap.key.is_empty() {
        tls.control_wrap.key_path.clear();
    }
    if !out.static_key.is_empty() {
        out.static_key_path.clear();
    }
    Ok(())
}

// ---- OpenConnect import (vpnFileImport.cpp) ---------------------------------------------------------

/// `vpnfiOcOptionHasValue`.
const OC_OPTIONS_WITH_VALUE: &[&str] = &[
    "authgroup",
    "base-mtu",
    "cafile",
    "cert-expire-warning",
    "certificate",
    "compression",
    "config",
    "cookie",
    "csd-user",
    "csd-wrapper",
    "dpd",
    "dtls-local-port",
    "force-dpd",
    "force-trojan",
    "form-entry",
    "gnutls-priority",
    "http-auth",
    "interface",
    "key-password",
    "key-type",
    "local-hostname",
    "localname",
    "mca-certificate",
    "mca-key",
    "mca-key-password",
    "mtu",
    "os",
    "pid-file",
    "protocol",
    "proxy",
    "proxy-auth",
    "queue-len",
    "reconnect-timeout",
    "resolve",
    "script",
    "server",
    "servercert",
    "setuid",
    "sni",
    "sslkey",
    "token-mode",
    "token-secret",
    "user",
    "useragent",
    "user-agent",
    "usergroup",
    "version-string",
    "xmlconfig",
];

const OC_IGNORED: &[&str] = &[
    "authenticate",
    "background",
    "cert-expire-warning",
    "config",
    "cookie-on-stdin",
    "cookieonly",
    "csd-user",
    "deflate",
    "dump-http-traffic",
    "gnutls-debug",
    "gnutls-priority",
    "help",
    "interface",
    "key-password-from-fsid",
    "key-type",
    "libproxy",
    "no-deflate",
    "no-proxy",
    "non-inter",
    "passtos",
    "passwd-on-stdin",
    "pid-file",
    "printcookie",
    "quiet",
    "resolve",
    "script",
    "script-tun",
    "setuid",
    "syslog",
    "timestamp",
    "verbose",
    "version",
    "xmlconfig",
];

/// Kept apart so only an unknown option may swallow a detached argument.
const OC_FLAGS: &[&str] = &[
    "allow-insecure-crypto",
    "disable-ipv6",
    "juniper",
    "no-compression",
    "no-dtls",
    "no-external-auth",
    "no-http-keepalive",
    "no-passwd",
    "no-system-trust",
    "no-xmlpost",
    "pfs",
];

fn oc_has_value(name: &str) -> bool {
    OC_OPTIONS_WITH_VALUE.contains(&name)
}

/// `vpnfiOcLongName`.
fn oc_long_name(short: char) -> &'static str {
    match short {
        'b' => "background",
        'C' => "cookie",
        'c' => "certificate",
        'e' => "cert-expire-warning",
        'F' => "form-entry",
        'g' => "usergroup",
        'h' => "help",
        'i' => "interface",
        'k' => "sslkey",
        'l' => "syslog",
        'm' => "mtu",
        'p' => "key-password",
        'P' => "proxy",
        'Q' => "queue-len",
        'q' => "quiet",
        'S' => "script-tun",
        's' => "script",
        't' => "token-mode",
        'U' => "setuid",
        'u' => "user",
        'V' => "version",
        'v' => "verbose",
        'x' => "xmlconfig",
        _ => "",
    }
}

/// `vpnfiApplyOcOption`.
fn apply_oc_option(
    out: &mut OpenConnect,
    name: &str,
    value: &str,
    has_value: bool,
    notes: &mut Vec<String>,
) {
    match name {
        "protocol" => {
            let flavor = value.to_lowercase();
            if matches!(
                flavor.as_str(),
                "anyconnect" | "nc" | "gp" | "pulse" | "f5" | "fortinet"
            ) {
                out.flavor = flavor;
            } else {
                notes.push(format!(
                    "Unsupported OpenConnect protocol, ignored: {value}"
                ));
            }
        }
        "juniper" => out.flavor = "nc".into(),
        "server" => out.set_server_url(value),
        "user" => out.username = value.to_owned(),
        "authgroup" => out.auth_group = value.to_owned(),
        "usergroup" => out.server_path = value.to_owned(),
        "cookie" => out.cookie = value.to_owned(),
        "certificate" => out.tls.client_certificate_path = value.to_owned(),
        "sslkey" => out.tls.client_key_path = value.to_owned(),
        "key-password" => out.tls.client_key_password = value.to_owned(),
        "mca-certificate" => out.tls.mca_certificate_path = value.to_owned(),
        "mca-key" => out.tls.mca_key_path = value.to_owned(),
        "mca-key-password" => out.tls.mca_key_password = value.to_owned(),
        "cafile" => out.tls.certificate_authority_path = value.to_owned(),
        "servercert" => {
            if !value.is_empty() {
                out.tls.peer_fingerprint.push(value.to_owned());
            }
        }
        "no-system-trust" => out.tls.system_trust_disabled = true,
        "sni" => out.tls.server_name = value.to_owned(),
        "no-dtls" => out.no_udp = true,
        "dtls-local-port" => {
            if accept(name, value, checks::port(value, true), notes) {
                out.dtls_local_port = qt_to_int32(value).unwrap_or(0);
            }
        }
        "compression" => {
            let mode = value.to_lowercase();
            if mode == "none" {
                out.compression_disabled = true;
            } else if mode == "stateless" || mode == "all" {
                out.compression_mode = mode;
            } else {
                notes.push(format!("Unknown compression mode, ignored: {value}"));
            }
        }
        "no-compression" => out.compression_disabled = true,
        "disable-ipv6" => out.ipv6_disabled = true,
        "no-http-keepalive" => out.http_keepalive_disabled = true,
        "no-xmlpost" => out.xml_post_disabled = true,
        "no-external-auth" => out.external_auth_disabled = true,
        "no-passwd" => out.password_authentication_disabled = true,
        "pfs" => out.pfs = true,
        "allow-insecure-crypto" => out.allow_insecure_crypto = true,
        "mtu" => {
            if accept(name, value, checks::int(value, 0, 65535), notes) {
                out.mtu = qt_to_int32(value).unwrap_or(0);
            }
        }
        "base-mtu" => {
            if accept(name, value, checks::int(value, 0, 65535), notes) {
                out.base_mtu = qt_to_int32(value).unwrap_or(0);
            }
        }
        "dpd" | "force-dpd" => {
            let interval = import_duration(name, value, notes);
            // The core raises a shorter interval to 2s itself.
            let ns = duration_ns(&interval).unwrap_or(0);
            if ns > 0 && ns < 2_000_000_000 {
                notes.push(format!(
                    "Raised {name} {value} to 2s, the shortest interval the endpoint uses."
                ));
                out.dpd_interval = "2s".into();
            } else {
                out.dpd_interval = interval;
            }
        }
        "reconnect-timeout" => out.reconnect_timeout = import_duration(name, value, notes),
        "force-trojan" => out.trojan_interval = import_duration(name, value, notes),
        "queue-len" => {
            if accept(
                name,
                value,
                checks::int(value, 0, i64::from(i32::MAX)),
                notes,
            ) {
                out.queue_length = qt_to_int32(value).unwrap_or(0);
            }
        }
        "useragent" | "user-agent" => out.user_agent = value.to_owned(),
        "version-string" => out.version = value.to_owned(),
        "local-hostname" | "localname" => out.local_hostname = value.to_owned(),
        "os" => {
            let os = value.to_lowercase();
            if OPENCONNECT_REPORTED_OS.contains(&os.as_str()) {
                out.reported_os = os;
            } else {
                notes.push(format!("Unknown reported OS, ignored: {value}"));
            }
        }
        "csd-wrapper" => out.csd_wrapper_path = value.to_owned(),
        "token-mode" => {
            // OpenConnect's `rsa` is the endpoint's `stoken`.
            let mode = value.to_lowercase();
            match mode.as_str() {
                "rsa" | "stoken" => out.token.mode = "stoken".into(),
                "totp" | "hotp" | "oidc" => out.token.mode = mode,
                _ => notes.push(format!("Unsupported token mode, ignored: {value}")),
            }
        }
        "token-secret" => match value.strip_prefix('@') {
            Some(path) => out.token.secret_path = path.to_owned(),
            None => out.token.secret = value.to_owned(),
        },
        "form-entry" => {
            let colon = value.find(':');
            let equals = colon.and_then(|c| value[c + 1..].find('=').map(|e| c + 1 + e));
            let (Some(colon), Some(equals)) = (colon, equals) else {
                notes.push(format!(
                    "Expected --form-entry=FORM:OPTION=VALUE, ignored: {value}"
                ));
                return;
            };
            out.form_entries.push(OcFormEntry {
                form_id: value[..colon].to_owned(),
                name: value[colon + 1..equals].to_owned(),
                value: value[equals + 1..].to_owned(),
                ..OcFormEntry::default()
            });
        }
        "proxy" | "proxy-auth" | "http-auth" => notes.push(format!(
            "Configure a proxy through Throne's chain instead, ignored: {name}"
        )),
        _ if OC_IGNORED.contains(&name) => {}
        _ => notes.push(format!(
            "Unknown OpenConnect option, ignored: {}",
            if has_value {
                format!("{name}={value}")
            } else {
                name.to_owned()
            }
        )),
    }
}

/// `vpnfiWalkOcArgs`.
fn walk_oc_args(argv: &[String], out: &mut OpenConnect, notes: &mut Vec<String>) {
    let mut i = 0;
    while i < argv.len() {
        let token = argv[i].as_str();
        if i == 0
            && (token == "openconnect"
                || token.ends_with("/openconnect")
                || token.ends_with("openconnect.exe"))
        {
            i += 1;
            continue;
        }
        if let Some(rest) = token.strip_prefix("--") {
            let mut name = rest.to_owned();
            let mut value = String::new();
            let mut has_value = false;
            if let Some(eq) = rest.find('=') {
                value = rest[eq + 1..].to_owned();
                name = rest[..eq].to_owned();
                has_value = true;
            } else if oc_has_value(&name) && i + 1 < argv.len() {
                i += 1;
                value = argv[i].clone();
                has_value = true;
            } else if !OC_FLAGS.contains(&name.as_str())
                && !OC_IGNORED.contains(&name.as_str())
                && i + 2 < argv.len()
                && !argv[i + 1].starts_with('-')
            {
                // Swallow a detached value only while a trailing positional is left.
                i += 1;
                value = argv[i].clone();
                has_value = true;
            }
            apply_oc_option(out, &name, &value, has_value, notes);
            i += 1;
            continue;
        }
        let chars: Vec<char> = token.chars().collect();
        if chars.len() > 1 && chars[0] == '-' {
            for c in 1..chars.len() {
                let name = oc_long_name(chars[c]);
                if name.is_empty() {
                    notes.push(format!(
                        "Unknown OpenConnect option, ignored: -{}",
                        chars[c]
                    ));
                    break;
                }
                if !oc_has_value(name) {
                    apply_oc_option(out, name, "", false, notes);
                    continue;
                }
                let value = if c + 1 < chars.len() {
                    chars[c + 1..].iter().collect()
                } else if i + 1 < argv.len() {
                    i += 1;
                    argv[i].clone()
                } else {
                    String::new()
                };
                apply_oc_option(out, name, &value, true, notes);
                break;
            }
            i += 1;
            continue;
        }
        // `--usergroup` outranks the URL path whichever came first.
        let group = out.server_path.clone();
        out.set_server_url(token);
        if !group.is_empty() {
            out.server_path = group;
        }
        i += 1;
    }
}

fn looks_like_xml(text: &str) -> bool {
    text.starts_with("<?xml") || text.contains("<AnyConnectProfile") || text.contains("<ServerList")
}

/// `vpnfiIsOcCommandLine`.
fn is_oc_command_line(text: &str) -> bool {
    for line in text.split('\n') {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        return trimmed.starts_with("openconnect") || trimmed.starts_with('-');
    }
    false
}

#[derive(Default, Clone)]
struct HostEntry {
    name: String,
    address: String,
    group: String,
    protocol: String,
    fingerprints: Vec<String>,
}

/// `readElementText(IncludeChildElements)`: the text of every descendant, in order.
fn element_text(node: roxmltree::Node) -> String {
    node.descendants()
        .filter(|n| n.is_text())
        .filter_map(|n| n.text())
        .collect()
}

/// The `QXmlStreamReader` walk of `vpnfiReadAnyConnectHosts` over a parsed tree.
fn walk_hosts(
    node: roxmltree::Node,
    current: &mut HostEntry,
    in_entry: &mut bool,
    out: &mut Vec<HostEntry>,
) {
    for child in node.children().filter(|n| n.is_element()) {
        let element = child.tag_name().name();
        if element.eq_ignore_ascii_case("HostEntry") {
            *current = HostEntry::default();
            *in_entry = true;
            walk_hosts(child, current, in_entry, out);
            if *in_entry {
                out.push(std::mem::take(current));
                *in_entry = false;
            }
            continue;
        }
        if !*in_entry {
            walk_hosts(child, current, in_entry, out);
            continue;
        }
        let text = element_text(child).trim().to_owned();
        if text.is_empty() {
            continue;
        }
        if element.eq_ignore_ascii_case("HostName") {
            current.name = text;
        } else if element.eq_ignore_ascii_case("HostAddress") {
            current.address = text;
        } else if element.eq_ignore_ascii_case("UserGroup") {
            current.group = text;
        } else if element.eq_ignore_ascii_case("PrimaryProtocol") {
            current.protocol = text;
        } else if element.to_ascii_lowercase().ends_with("certificatehash") {
            current.fingerprints.push(text);
        }
    }
}

/// `vpnfiReadAnyConnectHosts`: the `HostEntry` elements of a profile; a DTD is refused (untrusted input).
fn read_anyconnect_hosts(xml: &str) -> Result<Vec<HostEntry>, String> {
    if xml.contains("<!DOCTYPE") {
        return Err("An AnyConnect profile carrying a DTD is not accepted.".into());
    }
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| format!("Malformed AnyConnect profile: {e}"))?;
    let mut out = Vec::new();
    let mut current = HostEntry::default();
    let mut in_entry = false;
    let root = doc.root();
    walk_hosts(root, &mut current, &mut in_entry, &mut out);
    if out.is_empty() {
        return Err("The AnyConnect profile lists no host entry.".into());
    }
    Ok(out)
}

/// `vpnfiApplyHostEntry`.
fn apply_host_entry(entry: &HostEntry, out: &mut OpenConnect, notes: &mut Vec<String>) -> bool {
    let address = if entry.address.is_empty() {
        &entry.name
    } else {
        &entry.address
    };
    if address.is_empty() {
        notes.push("Skipped a host entry without an address.".into());
        return false;
    }
    if entry.protocol.eq_ignore_ascii_case("IPsec") {
        notes.push(format!(
            "Skipped \"{address}\": IKEv2/IPsec is not spoken by the OpenConnect endpoint."
        ));
        return false;
    }
    out.flavor = "anyconnect".into();
    out.set_server_url(address);
    if out.server.is_empty() {
        notes.push(format!("Skipped an unreadable host address: {address}"));
        return false;
    }
    if !entry.group.is_empty() {
        out.server_path = entry.group.clone();
    }
    out.name = if entry.name.is_empty() {
        address.clone()
    } else {
        entry.name.clone()
    };
    out.tls
        .peer_fingerprint
        .extend(entry.fingerprints.iter().cloned());
    true
}

/// `ParseAnyConnectXml`: one profile per usable host entry. `Err` is the document's fatal problem.
pub fn parse_anyconnect_xml(
    xml: &str,
    notes: &mut Vec<String>,
) -> Result<Vec<OpenConnect>, String> {
    let entries = read_anyconnect_hosts(xml)?;
    let mut hosts = Vec::new();
    for entry in &entries {
        let mut host = OpenConnect::default();
        if apply_host_entry(entry, &mut host, notes) {
            hosts.push(host);
        }
    }
    if hosts.is_empty() {
        // 1.4.5 reports the document as unparsed, its last note being the reason.
        return Err(notes.pop().unwrap_or_else(|| "Could not be parsed.".into()));
    }
    Ok(hosts)
}

/// `ParseOpenConnectProfile`: an `openconnect` command line, an option file (`key=value` lines) or an
/// AnyConnect XML profile (its first usable host) into `out`.
pub fn parse_openconnect_profile(
    text: &str,
    out: &mut OpenConnect,
    notes: &mut Vec<String>,
) -> Result<(), String> {
    let body = text.trim();
    if body.is_empty() {
        return Err("Empty OpenConnect profile.".into());
    }
    if looks_like_xml(body) {
        let entries = read_anyconnect_hosts(body)?;
        for entry in &entries {
            if apply_host_entry(entry, out, notes) {
                return Ok(());
            }
        }
        return Err("The AnyConnect profile has no host entry this endpoint can use.".into());
    }
    out.tls.peer_fingerprint.clear();
    out.form_entries.clear();
    let mut argv: Vec<String> = Vec::new();
    if is_oc_command_line(body) {
        let mut joined = String::new();
        for line in body.split('\n') {
            let trimmed = line.trim().replace('\r', "");
            joined += trimmed.strip_suffix('\\').unwrap_or(&trimmed);
            joined.push(' ');
        }
        argv = tokenize(&joined);
    } else {
        for line in body.split('\n') {
            let tokens = tokenize(line);
            let Some(first) = tokens.first() else {
                continue;
            };
            if first.contains('=') {
                argv.push(format!("--{first}"));
            } else if tokens.len() > 1 {
                argv.push(format!("--{first}={}", tokens[1..].join(" ")));
            } else if oc_has_value(first)
                || OC_FLAGS.contains(&first.as_str())
                || OC_IGNORED.contains(&first.as_str())
            {
                // A lone word that names no option is the bare server address.
                argv.push(format!("--{first}"));
            } else {
                argv.push(first.clone());
            }
        }
    }
    if argv.is_empty() {
        return Err("No OpenConnect options found.".into());
    }
    walk_oc_args(&argv, out, notes);
    if out.server.is_empty() {
        return Err("No OpenConnect server address found.".into());
    }
    if out.name.is_empty() {
        out.name = out.server.clone();
    }
    if !out.tls.client_certificate.is_empty() {
        out.tls.client_certificate_path.clear();
    }
    if !out.tls.client_key.is_empty() {
        out.tls.client_key_path.clear();
    }
    if !out.tls.certificate_authority.is_empty() {
        out.tls.certificate_authority_path.clear();
    }
    if !out.token.secret.is_empty() {
        out.token.secret_path.clear();
    }
    Ok(())
}

// ---- Documents (SubscriptionParser.cpp) -------------------------------------------------------------

/// `scan::trim` on one line.
fn scan_trim(s: &str) -> &str {
    s.trim_matches(|c: char| {
        matches!(
            c,
            ' ' | '\t' | '\n' | '\r' | '\u{0B}' | '\u{0C}' | '\u{A0}' | '\u{FEFF}'
        )
    })
}

/// `looksLikeOvpnConfig`: a `remote` (or an inline CA, wrap key or secret) and a client marker.
pub fn looks_like_ovpn_config(text: &str) -> bool {
    let (mut has_remote, mut has_client_marker) = (false, false);
    for raw in text.split('\n') {
        let line = scan_trim(raw);
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with("remote ")
            || matches!(
                line,
                "<ca>" | "<tls-auth>" | "<tls-crypt>" | "<tls-crypt-v2>" | "<secret>"
            )
        {
            has_remote = true;
        }
        if line == "client"
            || line == "tls-client"
            || line.starts_with("dev ")
            || line.starts_with("dev-type ")
            || line.starts_with("proto ")
        {
            has_client_marker = true;
        }
        if has_remote && has_client_marker {
            return true;
        }
    }
    false
}

const OC_FLAVORS: &[&str] = &["anyconnect", "nc", "gp", "pulse", "f5", "fortinet"];

/// `(?:^|\s)--protocol[= ](?:flavors)\b`.
fn cli_protocol_match(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut from = 0;
    while let Some(pos) = line[from..].find("--protocol") {
        let start = from + pos;
        from = start + 1;
        let boundary_ok = start == 0
            || line[..start]
                .chars()
                .next_back()
                .is_some_and(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '\u{0B}' | '\u{0C}'));
        if !boundary_ok {
            continue;
        }
        let after = start + "--protocol".len();
        if !matches!(bytes.get(after), Some(b'=' | b' ')) {
            continue;
        }
        let rest = &line[after + 1..];
        for flavor in OC_FLAVORS {
            if let Some(tail) = rest.strip_prefix(flavor)
                && !tail
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                return true;
            }
        }
    }
    false
}

/// `^[ \t]*protocol[ \t]*=[ \t]*(?:flavors)[ \t]*$` on one line.
fn file_protocol_match(line: &str) -> bool {
    let rest = line.trim_start_matches([' ', '\t']);
    let Some(rest) = rest.strip_prefix("protocol") else {
        return false;
    };
    let Some(rest) = rest.trim_start_matches([' ', '\t']).strip_prefix('=') else {
        return false;
    };
    let rest = rest.trim_start_matches([' ', '\t']);
    OC_FLAVORS.iter().any(|f| {
        rest.strip_prefix(f)
            .is_some_and(|tail| tail.trim_matches([' ', '\t']).is_empty())
    })
}

/// `looksLikeOpenConnectProfile`: an AnyConnect XML profile, a `--protocol` option, a `protocol=` line, or
/// a first line that runs `openconnect`.
pub fn looks_like_openconnect_profile(text: &str) -> bool {
    if is_anyconnect_xml(text) {
        return true;
    }
    if text.contains("protocol") {
        for raw in text.split('\n') {
            if !raw.contains("protocol") {
                continue;
            }
            if cli_protocol_match(raw) || file_protocol_match(raw) {
                return true;
            }
        }
    }
    for raw in text.split('\n') {
        let line = scan_trim(raw);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        return line.starts_with("openconnect ");
    }
    false
}

/// The document is an AnyConnect XML profile (`openConnectProfile` routes it to `ParseAnyConnectXml`).
pub fn is_anyconnect_xml(text: &str) -> bool {
    text.contains("<AnyConnectProfile") || text.contains("<ServerList")
}

/// One profile a VPN document produced, or why it was refused.
pub enum VpnEntry {
    Profile(Obj),
    Refused(String),
}

/// `appendImporterNotes`: the importers' notes are warnings; when the import failed, the last is the reason.
fn report_notes(notes: &[String], failure: Option<&str>) {
    let fatal_is_last = failure.is_some_and(|f| notes.last().is_some_and(|l| l == f));
    for (i, note) in notes.iter().enumerate() {
        if fatal_is_last && i + 1 == notes.len() {
            crate::diag::error("", note.clone(), "");
        } else {
            crate::diag::warn("", note.clone(), "");
        }
    }
    if let Some(reason) = failure
        && !fatal_is_last
    {
        crate::diag::error("", reason, "");
    }
}

/// `StripForeignState`'s warnings, then the import's `Validate` (reported into the scope).
fn accept_vpn(json: Obj, stripped: Vec<Issue>, type_issues: Vec<Issue>) -> VpnEntry {
    for issue in stripped {
        crate::diag::report(issue);
    }
    crate::diag::validate_ext::set_parsed_issues(type_issues);
    match crate::singbox::validate(&json) {
        Ok(()) => VpnEntry::Profile(json),
        Err(crate::singbox::Problem::Refused(r) | crate::singbox::Problem::Unported(r)) => {
            VpnEntry::Refused(r)
        }
    }
}

/// `Parser::openVpnFile`: the parse, then `StripForeignState` and `Validate`; the entry and the profile's
/// name (the report's label).
pub fn import_ovpn(text: &str) -> (VpnEntry, String) {
    let mut profile = OpenVpn::default();
    let mut notes = Vec::new();
    if let Err(reason) = parse_ovpn_config(text.trim(), &mut profile, &mut notes) {
        report_notes(&notes, Some(&reason));
        return (VpnEntry::Refused(reason), profile.name);
    }
    report_notes(&notes, None);
    let stripped = profile.strip_issues();
    let entry = accept_vpn(profile.to_json(), stripped, profile.type_issues());
    (entry, profile.name)
}

/// An OpenVPN or OpenConnect profile's `ExportToJson` (a `throne://add/` or `json://` link): `ParseFromJson`
/// (importing), `StripForeignState` and `Validate`, reporting into the scope; `None` when the parse failed.
pub fn import_json(kind: &str, data: &Obj) -> Option<VpnEntry> {
    let (json, stripped, type_issues) = match kind {
        "openvpn" => {
            let mut p = OpenVpn::from_json(data, true)?;
            let stripped = p.strip_issues();
            (p.to_json(), stripped, p.type_issues())
        }
        "openconnect" => {
            let mut p = OpenConnect::from_json(data, true)?;
            let stripped = p.strip_issues();
            (p.to_json(), stripped, p.type_issues())
        }
        _ => return None,
    };
    Some(accept_vpn(json, stripped, type_issues))
}

/// One AnyConnect host or OpenConnect profile, stripped and validated (reporting into the scope).
pub fn accept_openconnect(mut profile: OpenConnect) -> (VpnEntry, String) {
    let stripped = profile.strip_issues();
    let entry = accept_vpn(profile.to_json(), stripped, profile.type_issues());
    (entry, profile.name)
}

/// What an OpenConnect document gave.
pub enum OpenConnectImport {
    /// An AnyConnect XML profile: the document's notes (reported into the scope) and its hosts.
    Hosts(Vec<OpenConnect>),
    /// The XML could not be read: reported into the scope as the document's issues.
    Failed,
    /// Any other OpenConnect profile, with its notes reported into the scope; the name labels it.
    Profile(VpnEntry, String),
}

/// `Parser::openConnectProfile`.
pub fn import_openconnect(text: &str) -> OpenConnectImport {
    let text = text.trim();
    let mut notes = Vec::new();
    if is_anyconnect_xml(text) {
        return match parse_anyconnect_xml(text, &mut notes) {
            Ok(hosts) => {
                report_notes(&notes, None);
                OpenConnectImport::Hosts(hosts)
            }
            Err(reason) => {
                report_notes(&notes, Some(&reason));
                OpenConnectImport::Failed
            }
        };
    }
    let mut profile = OpenConnect::default();
    match parse_openconnect_profile(text, &mut profile, &mut notes) {
        Ok(()) => {
            report_notes(&notes, None);
            let (entry, name) = accept_openconnect(profile);
            OpenConnectImport::Profile(entry, name)
        }
        Err(reason) => {
            report_notes(&notes, Some(&reason));
            OpenConnectImport::Profile(VpnEntry::Refused(reason), profile.name)
        }
    }
}

/// `DisplayAddress` of a stored OpenConnect bean: the composed server URL.
pub fn openconnect_display_address(bean: &Obj) -> String {
    OpenConnect::from_json(bean, false)
        .map(|p| p.compose_server())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tokenizer_quotes_comments_and_escapes() {
        assert_eq!(
            tokenize(r#"remote "a b" 1194 # comment"#),
            ["remote", "a b", "1194"]
        );
        assert_eq!(
            tokenize(r#"x "say \"hi\"" a\ b;c"#),
            ["x", "say \"hi\"", "a b;c"]
        );
        assert!(tokenize("; all comment").is_empty());
    }

    #[test]
    fn subnets_as_qt_parses_them() {
        assert_eq!(
            parse_subnet("10.10.1.7/255.255.0.0"),
            Some(("10.10.0.0".into(), 16))
        );
        assert_eq!(parse_subnet("192.168.1"), Some(("192.168.1.0".into(), 24)));
        assert_eq!(
            parse_subnet("fd00:1234::9/48"),
            Some(("fd00:1234::".into(), 48))
        );
        assert_eq!(parse_subnet("10.0.0.1/255.0.255.0"), None);
        assert_eq!(parse_subnet("not-an-address/32"), None);
    }

    #[test]
    fn server_urls() {
        let mut p = OpenConnect::default();
        p.set_server_url("https://VPN.Example.com:8443/group%20a?x=1");
        assert_eq!(
            (p.server.as_str(), p.server_port, p.server_path.as_str()),
            ("vpn.example.com", 8443, "/group a")
        );
        p.set_server_url("2001:db8::1");
        assert_eq!(p.server, "2001:db8::1");
        // A URL without a path clears it; the port stays.
        assert_eq!(p.compose_server(), "[2001:db8::1]:8443");
        p.server_port = 443;
        p.server_path = "vpn".into();
        assert_eq!(p.compose_server(), "[2001:db8::1]/vpn");
    }

    #[test]
    fn ovpn_import_and_build() {
        let text = "client\ndev tun\nremote vpn.example.com\nport 443\nproto tcp-client\ncipher aes-256-gcm\n\
                    data-ciphers AES-256-GCM:bogus\n<ca>\nCA\n\n</ca>\nreneg-sec 0\nkeepalive 10 60\n";
        let mut p = OpenVpn::default();
        let mut notes = Vec::new();
        parse_ovpn_config(text, &mut p, &mut notes).unwrap();
        assert_eq!((p.server.as_str(), p.server_port), ("vpn.example.com", 443));
        assert_eq!(p.network, "tcp");
        assert_eq!(p.data_ciphers, ["AES-256-GCM"]);
        assert_eq!(p.data_ciphers_fallback, "AES-256-GCM");
        assert!(p.renegotiate_disabled);
        assert_eq!(
            (p.ping_interval.as_str(), p.ping_restart.as_str()),
            ("10s", "60s")
        );
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(p.problem().is_none());
        let built = p.build_fields();
        assert_eq!(built["type"], json!("openvpn-client"));
        assert_eq!(built["tls"]["certificate"], json!(["CA"]));
    }

    #[test]
    fn ovpn_refusals() {
        let mut notes = Vec::new();
        let mut p = OpenVpn::default();
        assert!(parse_ovpn_config("client\ndev tap\nremote x\n", &mut p, &mut notes).is_err());
        let mut p = OpenVpn::default();
        parse_ovpn_config("client\nremote x 1194\n", &mut p, &mut notes).unwrap();
        assert!(
            p.problem().is_some(),
            "TLS mode needs a CA or a fingerprint"
        );
    }

    #[test]
    fn openconnect_command_line_and_xml() {
        let mut p = OpenConnect::default();
        let mut notes = Vec::new();
        parse_openconnect_profile(
            "openconnect --protocol=gp vpn.example.com --usergroup portal -u bob --csd-wrapper /x.sh",
            &mut p,
            &mut notes,
        )
        .unwrap();
        assert_eq!(
            (
                p.flavor.as_str(),
                p.username.as_str(),
                p.server_path.as_str()
            ),
            ("gp", "bob", "portal")
        );
        p.strip_foreign_state();
        assert!(p.csd_wrapper_path.is_empty());
        let xml = "<AnyConnectProfile><ServerList><HostEntry><HostName>A</HostName>\
                   <HostAddress>a.example.com</HostAddress></HostEntry>\
                   <HostEntry><HostName>B</HostName><PrimaryProtocol>IPsec</PrimaryProtocol></HostEntry>\
                   </ServerList></AnyConnectProfile>";
        let hosts = parse_anyconnect_xml(xml, &mut notes).unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].name, "A");
        assert!(read_anyconnect_hosts("<!DOCTYPE x><x/>").is_err());
    }

    #[test]
    fn document_detection() {
        assert!(looks_like_ovpn_config("# x\nclient\nremote a 1\n"));
        assert!(!looks_like_ovpn_config("remote a 1\n"));
        assert!(looks_like_openconnect_profile("x\n--protocol=nc host\n"));
        assert!(looks_like_openconnect_profile(
            "protocol = fortinet\nhost\n"
        ));
        assert!(!looks_like_openconnect_profile("protocol = fortinetx\n"));
        assert!(looks_like_openconnect_profile("# c\nopenconnect host\n"));
    }
}
