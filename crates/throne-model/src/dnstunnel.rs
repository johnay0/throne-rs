//! The DNS tunnels: dnstt (DNSTT and VayDNS) and MasterDNS, ported from
//! `src/configs/outbounds/{dnstt,masterdns}.cpp`, `src/configs/common/DnsTunnel.cpp` (dnst:// links,
//! base64, SSH key PEM) and `src/configs/common/ResolverSource.cpp` (resolver lines and their build).
//!
//! Beans are read with [`Dnstt::from_json`] / [`MasterDns::from_json`] (`ParseFromJson`; `importing`
//! is an active `ParseDiag` scope), stored with `to_json` (`ExportToJson`) and checked with `problem`
//! (the errors of `Validate`). A resolver IP list is read at build time from the lists the caller loaded
//! for the build ([`with_resolver_lists`], 1.4.5's `ResolverSourceScope` over `IpListsRepo`).

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Map, Value, json};

use crate::diag::rules as v;
use crate::diag::{Issue, Severity};
use crate::links::LinkError;
use crate::singbox::SHADOWSOCKS_METHODS;
use crate::{Outbound, to_ace_host};

pub type Obj = Map<String, Value>;

const MAX_LINK_SIZE: usize = 64 * 1024;

// ---- Diagnostics ---------------------------------------------------------------------------------

/// A `Validate` issue list.
#[derive(Default)]
struct Issues(Vec<Issue>);

impl Issues {
    fn err(&mut self, field: &str, message: Option<String>, value: &str) {
        if let Some(m) = message {
            self.0.push(Issue::new(Severity::Error, field, m, value));
        }
    }

    fn warn(&mut self, field: &str, message: &str, value: &str) {
        self.0
            .push(Issue::new(Severity::Warning, field, message, value));
    }
}

fn first_error(issues: Vec<Issue>) -> Option<String> {
    issues.into_iter().find(Issue::is_error).map(|i| i.message)
}

/// `ParseDiag::Error` before the parser returns false: the reason, reported.
fn fail(field: &str, message: impl Into<String>, value: &str) -> String {
    let message = message.into();
    crate::diag::error(field, message.clone(), value);
    crate::diag::fail_parse();
    message
}

/// `AcceptOptional`: whether the value is kept.
fn keep(field: &str, problem: Option<String>, value: &str) -> bool {
    crate::diag::accept_optional(field, problem, value)
}

/// The first `n` UTF-16 units of `text` (`QString::left`).
fn left(text: &str, n: usize) -> String {
    let mut units = 0;
    text.chars()
        .take_while(|c| {
            units += c.len_utf16();
            units <= n
        })
        .collect()
}

// ---- Qt and Validation semantics -------------------------------------------------------------------

fn s<'a>(o: &'a Obj, key: &str) -> &'a str {
    o.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn b(o: &Obj, key: &str) -> bool {
    o.get(key).and_then(Value::as_bool).unwrap_or(false)
}

/// `QJsonValue::toInt(default)`: a whole number within int, else the default.
fn qint_or(v: Option<&Value>, default: i64) -> i64 {
    match v.and_then(Value::as_f64) {
        Some(n) if n.fract() == 0.0 && n >= f64::from(i32::MIN) && n <= f64::from(i32::MAX) => {
            n as i64
        }
        _ => default,
    }
}

fn qint(o: &Obj, key: &str) -> i64 {
    qint_or(o.get(key), 0)
}

fn qdouble(o: &Obj, key: &str) -> f64 {
    o.get(key).and_then(Value::as_f64).unwrap_or(0.0)
}

fn obj(o: &Obj, key: &str) -> Obj {
    o.get(key)
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

/// `JsonStringList`: a string is one item; non-string array items are skipped.
fn json_string_list(v: Option<&Value>) -> Vec<String> {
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

fn str_array(items: &[String]) -> Value {
    Value::Array(items.iter().map(|x| Value::String(x.clone())).collect())
}

fn put_str(out: &mut Obj, key: &str, value: &str) {
    if !value.is_empty() {
        out.insert(key.into(), value.into());
    }
}

/// A double the way `QJsonDocument` writes it: whole values without a fraction.
fn json_number(x: f64) -> Value {
    if x.fract() == 0.0 && x.abs() < 9.0e15 {
        (x as i64).into()
    } else {
        json!(x)
    }
}

/// `QString::number(x, 'g', precision)`.
fn qt_number_g(x: f64, precision: usize) -> String {
    if x.is_nan() {
        return "nan".into();
    }
    if x.is_infinite() {
        return if x > 0.0 { "inf" } else { "-inf" }.into();
    }
    if x == 0.0 {
        return "0".into();
    }
    let p = precision.max(1);
    let e = format!("{:.*e}", p - 1, x);
    let (mantissa, exponent) = e.split_once('e').unwrap_or((&e, "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let strip = |t: &str| -> String {
        if t.contains('.') {
            t.trim_end_matches('0').trim_end_matches('.').to_owned()
        } else {
            t.to_owned()
        }
    };
    if exponent < -4 || exponent >= p as i32 {
        format!(
            "{}e{}{:02}",
            strip(mantissa),
            if exponent < 0 { '-' } else { '+' },
            exponent.unsigned_abs()
        )
    } else {
        let decimals = (p as i32 - 1 - exponent).max(0) as usize;
        strip(&format!("{x:.decimals$}"))
    }
}

/// `QString::toDouble`: C-locale decimal text.
fn qt_to_double(text: &str) -> Option<f64> {
    text.trim().parse::<f64>().ok()
}

/// `QUrl::fromPercentEncoding(text.toUtf8())`: every `%` with two characters after it is decoded.
fn qt_from_percent(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let digit = |c: u8| -> u32 {
        match c {
            b'0'..=b'9' => u32::from(c - b'0'),
            b'a'..=b'f' => u32::from(c - b'a' + 10),
            b'A'..=b'F' => u32::from(c - b'A' + 10),
            _ => u32::from(c),
        }
    };
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            out.push(((digit(bytes[i + 1]) << 4) | digit(bytes[i + 2])) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `dnstFormDecode`: `+` as a space, then percent decoding.
fn form_decode(text: &str) -> String {
    qt_from_percent(&text.replace('+', " "))
}

/// `QUrl::toPercentEncoding`.
fn to_percent_encoding(text: &str) -> String {
    crate::export::to_percent_encoding(text)
}

fn utf16_len(text: &str) -> usize {
    text.encode_utf16().count()
}

/// `QByteArray::fromBase64Encoding(…, AbortOnBase64DecodingErrors)`.
pub(crate) fn qt_base64_abort(input: &[u8], url: bool) -> Option<Vec<u8>> {
    let n = input.len();
    let mut buf: u32 = 0;
    let mut nbits = 0u32;
    let mut out = Vec::with_capacity(n * 3 / 4);
    let mut i = 0;
    while i < n {
        let ch = input[i];
        let d: Option<u32> = match ch {
            b'A'..=b'Z' => Some(u32::from(ch - b'A')),
            b'a'..=b'z' => Some(u32::from(ch - b'a' + 26)),
            b'0'..=b'9' => Some(u32::from(ch - b'0' + 52)),
            b'+' if !url => Some(62),
            b'-' if url => Some(62),
            b'/' if !url => Some(63),
            b'_' if url => Some(63),
            b'=' => {
                if !n.is_multiple_of(4) {
                    return None;
                }
                if i == n - 1 {
                } else if i == n - 2 && input[i + 1] == b'=' {
                    i += 1;
                } else {
                    return None;
                }
                None
            }
            _ => return None,
        };
        if let Some(d) = d {
            buf = (buf << 6) | d;
            nbits += 6;
            if nbits >= 8 {
                nbits -= 8;
                out.push((buf >> nbits) as u8);
                buf &= (1 << nbits) - 1;
            }
        }
        i += 1;
    }
    Some(out)
}

/// `DnsTunnelBase64`: either alphabet, padded or not; empty for anything else.
pub fn dns_tunnel_base64(text: &str) -> Vec<u8> {
    let mut data = Vec::with_capacity(text.len() + 3);
    for c in text.chars() {
        match c {
            '\r' | '\n' | '\t' => {}
            c if u32::from(c) >= 128 => return Vec::new(),
            ' ' | '+' => data.push(b'-'),
            '/' => data.push(b'_'),
            c => data.push(c as u8),
        }
    }
    while data.last() == Some(&b'=') {
        data.pop();
    }
    if data.is_empty() {
        return Vec::new();
    }
    while !data.len().is_multiple_of(4) {
        data.push(b'=');
    }
    qt_base64_abort(&data, true).unwrap_or_default()
}

/// `validationParseInt`: an optional '-' and decimal digits, within qint64.
fn parse_int(text: &str) -> Option<i64> {
    let (neg, digits) = match text.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, text),
    };
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let limit: u64 = i64::MAX as u64 + u64::from(neg);
    let mut v: u64 = 0;
    for c in digits.bytes() {
        let d = u64::from(c - b'0');
        if v > (limit - d) / 10 {
            return None;
        }
        v = v * 10 + d;
    }
    Some(if !neg {
        v as i64
    } else if v == limit {
        i64::MIN
    } else {
        -(v as i64)
    })
}

/// `Validation::Int` (empty allowed).
fn int_problem(text: &str, min: i64, max: i64) -> Option<String> {
    v::int(text, min, max, v::Empty::Allowed)
}

fn range_problem(value: i64, min: i64, max: i64) -> Option<String> {
    int_problem(&value.to_string(), min, max)
}

/// `Validation::Port` (required).
fn port_problem(text: &str) -> Option<String> {
    let t = text.trim();
    if t.is_empty() {
        return Some("This field is required.".into());
    }
    match parse_int(t) {
        Some(v) if (1..=65535).contains(&v) => None,
        _ => Some("Must be a port number from 1 to 65535.".into()),
    }
}

/// `Validation::OneOf` (trimmed, case-sensitive).
fn one_of_problem(text: &str, allowed: &[&str], required: bool) -> Option<String> {
    let e = if required {
        v::Empty::Required
    } else {
        v::Empty::Allowed
    };
    v::one_of_cs(text, allowed, e, true)
}

/// Go netip address text without a zone, not trimmed.
fn ip_exact(text: &str) -> bool {
    match text.find(['.', ':']) {
        Some(i) if text.as_bytes()[i] == b'.' => text.parse::<Ipv4Addr>().is_ok(),
        Some(_) => text.parse::<Ipv6Addr>().is_ok(),
        None => false,
    }
}

/// `Validation::Ip(text).isEmpty()`.
fn is_ip(text: &str) -> bool {
    let t = text.trim();
    !t.is_empty() && ip_exact(t)
}

/// `Validation::Cidr(text)` (any family, a prefix length required).
fn cidr_ok(text: &str) -> bool {
    let t = text.trim();
    let Some(slash) = t.rfind('/') else {
        return false;
    };
    let ip = &t[..slash];
    if !ip_exact(ip) {
        return false;
    }
    let bits = &t[slash + 1..];
    let max = if ip.parse::<Ipv4Addr>().is_ok() {
        32
    } else {
        128
    };
    !bits.is_empty()
        && bits.bytes().all(|c| c.is_ascii_digit())
        && !(bits.len() > 1 && bits.starts_with('0'))
        && bits.len() <= 3
        && bits.parse::<u32>().is_ok_and(|v| v <= max)
}

/// `Validation::Host` (required).
fn host_check(text: &str) -> Option<String> {
    v::host(text, v::Empty::Required)
}

fn duration_unit(unit: &[u8]) -> u64 {
    match unit {
        b"ns" => 1,
        b"us" | [0xC2, 0xB5, b's'] | [0xCE, 0xBC, b's'] => 1_000,
        b"ms" => 1_000_000,
        b"s" => 1_000_000_000,
        b"m" => 60_000_000_000,
        b"h" => 3_600_000_000_000,
        b"d" => 86_400_000_000_000,
        _ => 0,
    }
}

/// `Validation::ParseDurationNs` (sing's `my_time` format).
pub fn parse_duration_ns(text: &str) -> Option<i64> {
    const LIMIT: u64 = 1 << 63;
    let s = text.trim().as_bytes();
    let n = s.len();
    let mut p = 0;
    let mut neg = false;
    if p < n && (s[p] == b'-' || s[p] == b'+') {
        neg = s[p] == b'-';
        p += 1;
    }
    if n - p == 1 && s[p] == b'0' {
        return Some(0);
    }
    if p == n {
        return None;
    }
    let mut d: u64 = 0;
    while p < n {
        let mut v: u64 = 0;
        let mut f: u64 = 0;
        let mut scale = 1f64;
        if !(s[p] == b'.' || s[p].is_ascii_digit()) {
            return None;
        }
        let int_start = p;
        while p < n && s[p].is_ascii_digit() {
            if v > LIMIT / 10 {
                return None;
            }
            v = v * 10 + u64::from(s[p] - b'0');
            if v > LIMIT {
                return None;
            }
            p += 1;
        }
        let pre = p != int_start;
        let mut post = false;
        if p < n && s[p] == b'.' {
            p += 1;
            let frac_start = p;
            let mut overflow = false;
            while p < n && s[p].is_ascii_digit() {
                if !overflow {
                    if f > (LIMIT - 1) / 10 {
                        overflow = true;
                    } else {
                        let y = f * 10 + u64::from(s[p] - b'0');
                        if y > LIMIT {
                            overflow = true;
                        } else {
                            f = y;
                            scale *= 10.0;
                        }
                    }
                }
                p += 1;
            }
            post = p != frac_start;
        }
        if !pre && !post {
            return None;
        }
        let unit_start = p;
        while p < n && s[p] != b'.' && !s[p].is_ascii_digit() {
            p += 1;
        }
        if p == unit_start {
            return None;
        }
        let unit = duration_unit(&s[unit_start..p]);
        if unit == 0 || v > LIMIT / unit {
            return None;
        }
        v *= unit;
        if f > 0 {
            v += (f as f64 * (unit as f64 / scale)) as u64;
            if v > LIMIT {
                return None;
            }
        }
        d += v;
        if d > LIMIT {
            return None;
        }
    }
    if neg {
        return Some(if d == LIMIT { i64::MIN } else { -(d as i64) });
    }
    if d > LIMIT - 1 {
        return None;
    }
    Some(d as i64)
}

/// `Validation::Duration` with `minNs` 1ms (empty allowed).
fn positive_duration_problem(text: &str) -> Option<String> {
    v::duration_rule(
        text,
        v::DurationRule {
            min_ns: Some(1_000_000),
            ..v::DurationRule::default()
        },
    )
}

/// `QHostAddress::toString` of an IPv6 address.
pub(crate) fn qt_ipv6(address: Ipv6Addr) -> String {
    let a = address.octets();
    let mut embedded_v4 = false;
    if a[..10].iter().all(|x| *x == 0) {
        if a[10] == 0xff && a[11] == 0xff {
            embedded_v4 = true;
        } else if a[10] == 0 && a[11] == 0 {
            if a[12] != 0 || a[13] != 0 || a[14] != 0 {
                embedded_v4 = true;
            } else if a[15] == 0 {
                return "::".into();
            }
        }
    }
    let (mut run_length, mut run_offset) = (0usize, 0usize);
    let mut i = 0;
    while i < 16 {
        if a[i] == 0 && a[i + 1] == 0 {
            let mut j = i;
            while j < 16 && a[j] == 0 && a[j + 1] == 0 {
                j += 2;
            }
            if j - i > run_length {
                run_length = j - i;
                run_offset = i;
                i = j;
            }
        }
        i += 2;
    }
    let mut out = String::new();
    let run_offset = if run_length < 4 {
        None
    } else {
        if run_offset == 0 {
            out.push(':');
        }
        Some(run_offset)
    };
    let mut i = 0;
    while i < 16 {
        if Some(i) == run_offset {
            out.push(':');
            i += run_length;
            continue;
        }
        if i == 12 && embedded_v4 {
            out.push_str(&Ipv4Addr::new(a[12], a[13], a[14], a[15]).to_string());
            return out;
        }
        out.push_str(&format!("{:x}", u16::from_be_bytes([a[i], a[i + 1]])));
        if i != 14 {
            out.push(':');
        }
        i += 2;
    }
    out
}

/// `QHostAddress(ip).toString()`, or the text when it is no address.
fn canonical_ip(ip: &str) -> String {
    if let Ok(v4) = ip.parse::<Ipv4Addr>() {
        v4.to_string()
    } else if let Ok(v6) = ip.parse::<Ipv6Addr>() {
        qt_ipv6(v6)
    } else {
        ip.to_owned()
    }
}

// ---- SSH keys ----------------------------------------------------------------------------------------

fn der_element(der: &[u8], pos: usize) -> Option<(u8, usize, usize)> {
    if pos + 2 > der.len() {
        return None;
    }
    let tag = der[pos];
    let mut length = u64::from(der[pos + 1]);
    let mut start = pos + 2;
    if length & 0x80 != 0 {
        let bytes = (length & 0x7f) as usize;
        if bytes == 0 || bytes > 4 || start + bytes > der.len() {
            return None;
        }
        length = 0;
        for i in 0..bytes {
            length = (length << 8) | u64::from(der[start + i]);
        }
        start += bytes;
    }
    if length > (der.len() - start) as u64 {
        return None;
    }
    Some((tag, start, start + length as usize))
}

/// `dnstPemType`: the PEM type a private key's DER (or OpenSSH) structure has.
fn pem_type(der: &[u8]) -> Option<&'static str> {
    if der.starts_with(b"openssh-key-v1\0") {
        return Some("OPENSSH PRIVATE KEY");
    }
    let (tag, start, end) = der_element(der, 0)?;
    if tag != 0x30 || end != der.len() {
        return None;
    }
    let mut tags = Vec::new();
    let mut first_integer: &[u8] = &[];
    let mut pos = start;
    while pos < end && tags.len() <= 16 {
        let (child, child_start, child_end) = der_element(der, pos)?;
        if child_end > end {
            return None;
        }
        if tags.is_empty() && child == 0x02 {
            first_integer = &der[child_start..child_end];
        }
        tags.push(child);
        pos = child_end;
    }
    let leading = tags.iter().take_while(|t| **t == 0x02).count();
    if tags.len() >= 3 && tags[0] == 0x02 && tags[1] == 0x30 && tags[2] == 0x04 {
        return Some("PRIVATE KEY");
    }
    if tags.len() == 2 && tags[0] == 0x30 && tags[1] == 0x04 {
        return Some("ENCRYPTED PRIVATE KEY");
    }
    if tags.len() >= 2 && tags[0] == 0x02 && tags[1] == 0x04 && first_integer == [1] {
        return Some("EC PRIVATE KEY");
    }
    if tags.len() == 6 && leading == 6 {
        return Some("DSA PRIVATE KEY");
    }
    if leading >= 9 {
        return Some("RSA PRIVATE KEY");
    }
    None
}

/// `DnstPrivateKeyPem`: the link's `pk` (base64 DER without its PEM type) as PEM; empty when unreadable.
pub fn private_key_pem(param: &str) -> String {
    let der = dns_tunnel_base64(param.trim());
    let Some(kind) = (!der.is_empty()).then(|| pem_type(&der)).flatten() else {
        return String::new();
    };
    let mut lines = vec![format!("-----BEGIN {kind}-----")];
    let encoded = STANDARD.encode(&der);
    for piece in encoded.as_bytes().chunks(64) {
        lines.push(String::from_utf8_lossy(piece).into_owned());
    }
    lines.push(format!("-----END {kind}-----"));
    lines.join("\n")
}

/// `DnstPrivateKeyParam`: the PEM body as base64url; empty for a legacy encrypted key or bad base64.
pub fn private_key_param(pem: &str) -> String {
    let text = pem.trim();
    let Some(begin) = text.find("-----BEGIN ") else {
        return String::new();
    };
    let Some(label_end) = text[begin + 11..].find("-----").map(|i| i + begin + 11) else {
        return String::new();
    };
    let Some(end) = text[label_end + 5..]
        .find("-----END ")
        .map(|i| i + label_end + 5)
    else {
        return String::new();
    };
    let body = &text[label_end + 5..end];
    if body.contains(':') {
        return String::new();
    }
    let compact: Vec<u8> = body
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| if c.is_ascii() { c as u8 } else { b'!' })
        .collect();
    match qt_base64_abort(&compact, false) {
        Some(der) if !der.is_empty() => URL_SAFE_NO_PAD.encode(der),
        _ => String::new(),
    }
}

// ---- dnst:// links -----------------------------------------------------------------------------------

const DNST_PARAMS: &[&str] = &[
    "pubkey",
    "cert",
    "record-type",
    "dnstt-compat",
    "clientid-size",
    "idle-timeout",
    "keepalive",
    "mkey",
    "encryption",
    "user",
    "password",
    "pk",
    "method",
];

const DNST_TRANSPORT_PARAMS: &[&str] = &[
    "pubkey",
    "cert",
    "record-type",
    "dnstt-compat",
    "clientid-size",
    "idle-timeout",
    "keepalive",
    "mkey",
    "encryption",
];

/// `DnstLink`.
#[derive(Default, Debug, Clone)]
pub struct DnstLink {
    pub tag: String,
    pub domain: String,
    pub transport: String,
    pub backend: String,
    pub params: HashMap<String, String>,
    pub resolvers: Vec<String>,
    pub has_resolvers: bool,
}

impl DnstLink {
    fn param(&self, name: &str) -> String {
        self.params.get(name).cloned().unwrap_or_default()
    }
}

/// `dnstJsonText`.
fn dnst_json_text(v: &Value) -> String {
    match v {
        Value::String(t) => t.clone(),
        Value::Bool(t) => t.to_string(),
        Value::Number(n) => {
            let x = n.as_f64().unwrap_or(0.0);
            if x.is_finite() && x == x.trunc() && x.abs() < 1e15 {
                format!("{}", x as i64)
            } else {
                qt_number_g(x, 6)
            }
        }
        _ => String::new(),
    }
}

/// `dnstDecode`; `Err` is the message `DecodeDnstLink` reports.
fn dnst_decode(link: &str, full: bool) -> Result<DnstLink, String> {
    let mut out = DnstLink::default();
    if utf16_len(link) > MAX_LINK_SIZE {
        return Err("The link is too long.".into());
    }
    if !link
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("dnst://"))
    {
        return Err("Not a dnst:// link.".into());
    }
    let mut rest = link[7..].trim();
    let mut fragment = String::new();
    if let Some(hash) = rest.find('#') {
        fragment = qt_from_percent(&rest[hash + 1..]).trim().to_owned();
        rest = &rest[..hash];
    }
    let mut query = "";
    if let Some(mark) = rest.find('?') {
        query = &rest[mark + 1..];
        rest = &rest[..mark];
    }
    if rest.contains('/') {
        let parts: Vec<&str> = rest.split('/').collect();
        let part = |i: usize| qt_from_percent(parts.get(i).copied().unwrap_or_default());
        out.tag = fragment;
        out.domain = part(0).trim().to_owned();
        out.transport = part(1).trim().to_lowercase();
        out.backend = part(2).trim().to_lowercase();
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (key, value) = match pair.find('=') {
                Some(eq) => (&pair[..eq], Some(&pair[eq + 1..])),
                None => (pair, None),
            };
            let key = form_decode(key).trim().to_lowercase();
            if DNST_PARAMS.contains(&key.as_str()) {
                out.params
                    .insert(key, value.map(form_decode).unwrap_or_default());
            }
        }
    } else {
        let bytes = dns_tunnel_base64(rest);
        if bytes.is_empty() {
            return Err("The link is damaged: its payload is not valid base64.".into());
        }
        let Ok(Value::Object(root)) = serde_json::from_slice::<Value>(&bytes) else {
            return Err("The link is damaged: its payload is not a JSON object.".into());
        };
        let transport = obj(&root, "transport");
        let backend = obj(&root, "backend");
        out.tag = s(&root, "tag").trim().to_owned();
        if out.tag.is_empty() {
            out.tag = fragment;
        }
        out.domain = s(&transport, "domain").trim().to_owned();
        out.transport = s(&transport, "type").trim().to_lowercase();
        out.backend = s(&backend, "type").trim().to_lowercase();
        for name in DNST_PARAMS {
            let key = name.replace('-', "_");
            let layer = if DNST_TRANSPORT_PARAMS.contains(name) {
                &transport
            } else {
                &backend
            };
            if let Some(v) = layer.get(&key) {
                out.params.insert((*name).to_owned(), dnst_json_text(v));
            }
        }
        if full && root.contains_key("resolvers") {
            out.resolvers = crate::diag::parse::json_string_list(&root, "resolvers", "resolvers");
            out.has_resolvers = true;
        }
    }
    if out.transport.is_empty() {
        return Err("The link does not name the tunnel type.".into());
    }
    if full {
        let key = out.param("pk").trim().to_owned();
        if !key.is_empty() {
            let pem = if key.contains("-----BEGIN ") {
                key
            } else {
                private_key_pem(&key)
            };
            if pem.is_empty() {
                crate::diag::warn(
                    "ssh_private_key",
                    "The SSH private key in the link could not be read; it was ignored.",
                    "",
                );
                out.params.remove("pk");
            } else {
                out.params.insert("pk".into(), pem);
            }
        }
    }
    Ok(out)
}

/// `DecodeDnstLink`.
pub fn decode_dnst_link(link: &str) -> Result<DnstLink, String> {
    dnst_decode(link, true)
}

/// `DnstLinkTransport`: the tunnel type a dnst:// link names, empty when it does not decode.
pub fn dnst_link_transport(link: &str) -> String {
    dnst_decode(link, false)
        .map(|l| l.transport)
        .unwrap_or_default()
}

/// `EncodeDnstLink`.
pub fn encode_dnst_link(link: &DnstLink, as_json: bool) -> String {
    let value = |name: &str| link.params.get(name).cloned().unwrap_or_default();
    if as_json {
        let mut transport = Obj::new();
        transport.insert("type".into(), link.transport.clone().into());
        transport.insert("domain".into(), link.domain.clone().into());
        let mut backend = Obj::new();
        backend.insert("type".into(), link.backend.clone().into());
        for name in DNST_PARAMS {
            let v = value(name);
            if v.is_empty() {
                continue;
            }
            let json: Value = match *name {
                "dnstt-compat" => (v == "true").into(),
                "clientid-size" | "encryption" => qt_to_int(&v).into(),
                _ => v.into(),
            };
            let layer = if DNST_TRANSPORT_PARAMS.contains(name) {
                &mut transport
            } else {
                &mut backend
            };
            layer.insert(name.replace('-', "_"), json);
        }
        let mut root = Obj::new();
        if !link.tag.is_empty() {
            root.insert("tag".into(), link.tag.clone().into());
        }
        root.insert("transport".into(), transport.into());
        root.insert("backend".into(), backend.into());
        // QJsonObject keeps its keys sorted, as serde_json's map does.
        let compact = serde_json::to_vec(&Value::Object(root)).unwrap_or_default();
        return format!("dnst://{}", URL_SAFE_NO_PAD.encode(compact));
    }
    let mut text = format!("dnst://{}/{}/{}", link.domain, link.transport, link.backend);
    let mut query = Vec::new();
    for name in DNST_PARAMS {
        let mut v = value(name);
        if *name == "pk" && !v.is_empty() {
            v = private_key_param(&v);
        }
        if v.is_empty() {
            continue;
        }
        query.push(format!("{name}={}", to_percent_encoding(&v)));
    }
    if !query.is_empty() {
        text.push('?');
        text.push_str(&query.join("&"));
    }
    if !link.tag.is_empty() {
        text.push('#');
        text.push_str(&to_percent_encoding(&link.tag));
    }
    text
}

/// `QString::toInt`: 0 for anything but a whole number within int.
fn qt_to_int(text: &str) -> i64 {
    text.trim()
        .parse::<i32>()
        .map(i64::from)
        .unwrap_or_default()
}

/// `Checks::DnsTunnelDomain`.
pub fn dns_tunnel_domain_problem(text: &str) -> Option<String> {
    let domain = text.trim();
    if domain.is_empty() {
        return Some("Enter the tunnel domain, for example t.example.com.".into());
    }
    if let Some(problem) = host_check(domain) {
        return Some(problem);
    }
    let bare = domain.strip_suffix('.').unwrap_or(domain);
    if domain.starts_with('[') || is_ip(bare) || !bare.contains('.') {
        return Some(
            "Use the domain name delegated to the tunnel server, for example t.example.com.".into(),
        );
    }
    None
}

// ---- Resolver sources --------------------------------------------------------------------------------

const DNSTT_RANGE_HOSTS: i64 = 256;
const MASTERDNS_RANGE_HOSTS: i64 = 65536;
const MAX_EXPANDED: usize = 4096;
const MAX_IMPORT_LINES: usize = 4096;
/// `kResolverSourceMaxXdns`: Xray's xdns client opens a socket and a reader goroutine per resolver.
const MAX_XDNS: usize = 256;

/// `ResolverFlavor`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ResolverFlavor {
    Dnstt,
    MasterDns,
    /// The resolvers of an Xray VLESS xdns mask.
    Xdns,
}

/// A resolver IP list as a build reads it (`ResolverSourceList`): its entries (canonical CIDR, port or 0)
/// in list order, at most `kResolverSourceMaxListEntries`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ResolverList {
    pub name: String,
    pub entries: Vec<(String, i64)>,
    /// The list held more entries than the cap.
    pub truncated: bool,
}

thread_local! {
    static RESOLVER_LISTS: std::cell::RefCell<Option<std::rc::Rc<HashMap<i64, ResolverList>>>> =
        const { std::cell::RefCell::new(None) };
}

/// Runs `f` with the resolver IP lists a build may read (`ResolverSourceScope`); an id missing from
/// `lists` is a list that no longer exists. Builds outside a scope see no lists.
pub fn with_resolver_lists<R>(lists: HashMap<i64, ResolverList>, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<std::rc::Rc<HashMap<i64, ResolverList>>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let previous = self.0.take();
            RESOLVER_LISTS.with(|l| *l.borrow_mut() = previous);
        }
    }
    let previous = RESOLVER_LISTS.with(|l| l.borrow_mut().replace(std::rc::Rc::new(lists)));
    let _restore = Restore(previous);
    f()
}

/// `resolverSourceReadList`: `None` when the list is gone.
fn read_resolver_list(id: i64) -> Option<ResolverList> {
    RESOLVER_LISTS.with(|l| l.borrow().as_ref().and_then(|m| m.get(&id).cloned()))
}

/// The resolver IP list ids a stored bean names (`resolver_list`, `xdnsResolverList`), at any depth.
pub fn referenced_resolver_lists(bean: &Value, out: &mut Vec<i64>) {
    match bean {
        Value::Object(o) => {
            for (k, v) in o {
                if k == "resolver_list" || k == "xdnsResolverList" {
                    let id = qint_or(Some(v), -1);
                    if id >= 0 && !out.contains(&id) {
                        out.push(id);
                    }
                }
                referenced_resolver_lists(v, out);
            }
        }
        Value::Array(a) => a.iter().for_each(|v| referenced_resolver_lists(v, out)),
        _ => {}
    }
}

/// `ResolverSource`: resolver lines, and the IP list read at build time.
#[derive(Clone, Debug, PartialEq)]
pub struct ResolverSource {
    pub lines: Vec<String>,
    pub ip_list_id: i64,
}

impl Default for ResolverSource {
    fn default() -> Self {
        Self {
            lines: Vec::new(),
            ip_list_id: -1,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
enum LineKind {
    #[default]
    Skip,
    System,
    Host,
    Range,
    Url,
}

#[derive(Default, Debug, Clone)]
struct ResolverLine {
    kind: LineKind,
    scheme: String,
    host: String,
    port: i64,
    path: String,
    bits: i64,
    v6: bool,
    error: Option<String>,
}

fn shape_message(flavor: ResolverFlavor) -> String {
    match flavor {
        ResolverFlavor::Dnstt => "Use system, an IP address with an optional port, a range such as 192.0.2.0/24, or a udp://, tcp://, tls:// or https:// address.",
        ResolverFlavor::MasterDns => "Use system, an IP address or a range such as 192.0.2.0/24, each with an optional :port.",
        ResolverFlavor::Xdns => "Use an IP address with an optional port, or a udp://, tcp:// or https:// address.",
    }
    .to_owned()
}

fn invalid_line(message: String) -> ResolverLine {
    ResolverLine {
        error: Some(message),
        ..ResolverLine::default()
    }
}

/// `resolverSourceTarget`: an IP address or a range.
fn resolver_target(text: &str, line: &mut ResolverLine) -> bool {
    if text.contains('/') {
        if !cidr_ok(text) {
            return false;
        }
        let slash = text.rfind('/').unwrap_or_default();
        line.kind = LineKind::Range;
        line.host = canonical_ip(&text[..slash]);
        line.bits = qt_to_int(&text[slash + 1..]);
    } else {
        if !is_ip(text) {
            return false;
        }
        line.kind = LineKind::Host;
        line.host = canonical_ip(text);
    }
    line.v6 = line.host.contains(':');
    true
}

/// `resolverSourceParseUrl` (the Dnstt and Xdns flavors).
fn resolver_parse_url(text: &str, flavor: ResolverFlavor) -> ResolverLine {
    let invalid = || invalid_line(shape_message(flavor));
    let sep = text.find("://").unwrap_or_default();
    let scheme = text[..sep].to_lowercase();
    if !["udp", "tcp", "tls", "https"].contains(&scheme.as_str())
        || (flavor == ResolverFlavor::Xdns && scheme == "tls")
    {
        return invalid();
    }
    let mut authority = &text[sep + 3..];
    let mut path = "";
    if let Some(slash) = authority.find('/') {
        path = &authority[slash..];
        authority = &authority[..slash];
    }
    let bad = |c: char| c.is_whitespace() || matches!(c, '?' | '#' | '@');
    if authority.is_empty() || authority.chars().any(bad) || path.chars().any(bad) {
        return invalid();
    }
    if !path.is_empty() && path != "/" && scheme != "https" {
        return invalid_line("Only https:// addresses take a path.".into());
    }
    let mut host = authority;
    let mut port: Option<&str> = None;
    if let Some(inner) = authority.strip_prefix('[') {
        let Some(close) = inner.find(']') else {
            return invalid();
        };
        host = &inner[..close];
        let after = &inner[close + 1..];
        if !after.is_empty() {
            let Some(p) = after.strip_prefix(':') else {
                return invalid();
            };
            port = Some(p);
        }
        if !host.contains(':') || !ip_exact(host) {
            return invalid();
        }
    } else if let Some(colon) = authority.rfind(':') {
        if authority.find(':') != Some(colon) {
            return invalid();
        }
        host = &authority[..colon];
        port = Some(&authority[colon + 1..]);
    }
    if let Some(problem) = host_check(host) {
        return invalid_line(problem);
    }
    let mut line = ResolverLine::default();
    if let Some(port) = port {
        if port.is_empty() {
            return invalid();
        }
        if let Some(problem) = port_problem(port) {
            return invalid_line(problem);
        }
        line.port = qt_to_int(port);
    }
    line.kind = LineKind::Url;
    line.scheme = scheme;
    line.host = if is_ip(host) {
        canonical_ip(host)
    } else {
        to_ace_host(host)
    };
    line.v6 = host.contains(':');
    line.path = if path == "/" {
        String::new()
    } else {
        path.to_owned()
    };
    line
}

/// `resolverSourceParse`.
fn resolver_parse(raw: &str, flavor: ResolverFlavor) -> ResolverLine {
    let text = raw.trim();
    let mut line = ResolverLine::default();
    if text.is_empty() || text.starts_with('#') {
        return line;
    }
    if text.eq_ignore_ascii_case("system") {
        line.kind = LineKind::System;
        return line;
    }
    if text.contains("://") {
        if flavor == ResolverFlavor::Dnstt {
            return resolver_parse_url(text, flavor);
        }
        return invalid_line(shape_message(flavor));
    }
    if resolver_target(text, &mut line) {
        return line;
    }
    let (mut host_part, mut port_part) = ("", "");
    if let Some(inner) = text.strip_prefix('[') {
        if let Some(close) = inner.find(']')
            && close > 0
            && inner[close + 1..].starts_with(':')
        {
            host_part = inner[..close].trim();
            port_part = inner[close + 2..].trim();
        }
    } else if let Some(colon) = text.rfind(':')
        && colon > 0
    {
        host_part = text[..colon].trim();
        port_part = text[colon + 1..].trim();
    }
    let mut target = ResolverLine::default();
    if host_part.is_empty() || port_part.is_empty() || !resolver_target(host_part, &mut target) {
        return invalid_line(shape_message(flavor));
    }
    if let Some(problem) = port_problem(port_part) {
        return invalid_line(problem);
    }
    target.port = qt_to_int(port_part);
    target
}

/// `resolverSourceParseXdns`: Xray's xdns mask reads an address without a scheme as udp://, and Go's URL
/// parser splits a bare IPv6 at its last colon.
fn resolver_parse_xdns(raw: &str) -> ResolverLine {
    let text = raw.trim();
    if text.is_empty() || text.starts_with('#') {
        return ResolverLine::default();
    }
    if text.contains("://") {
        return resolver_parse_url(text, ResolverFlavor::Xdns);
    }
    if text.eq_ignore_ascii_case("system") {
        return invalid_line(
            "XDNS has no system resolver: enter the address of a DNS resolver.".into(),
        );
    }
    if let Some(slash) = text.find('/') {
        let head = text[..slash].replace('[', "");
        return invalid_line(if is_ip(&head) {
            "Enter single addresses here; a range works only from an IP list.".into()
        } else {
            shape_message(ResolverFlavor::Xdns)
        });
    }
    if is_ip(text) && text.contains(':') {
        return invalid_line(
            "Put an IPv6 address in brackets, for example [2001:db8::1]:53.".into(),
        );
    }
    let line = resolver_parse_url(&format!("udp://{text}"), ResolverFlavor::Xdns);
    if line.error.is_none() && !is_ip(&line.host) {
        return invalid_line(shape_message(ResolverFlavor::Xdns));
    }
    line
}

/// `resolverSourceXdnsAddress`.
fn xdns_address(line: &ResolverLine) -> String {
    let host = line.host.to_lowercase();
    if line.scheme != "https" {
        let port = if line.port > 0 { line.port } else { 53 };
        return format!("{}://{}", line.scheme, host_port(&host, line.v6, port));
    }
    let authority = if line.v6 { format!("[{host}]") } else { host };
    if line.port > 0 {
        format!("https://{authority}:{}{}", line.port, line.path)
    } else {
        format!("https://{authority}{}", line.path)
    }
}

/// `XdnsResolverAddress`: the address an xdns resolver line builds to, `None` for a blank or bad line.
pub fn xdns_resolver_address(line: &str) -> Option<String> {
    let parsed = resolver_parse_xdns(line);
    (parsed.error.is_none() && parsed.kind == LineKind::Url).then(|| xdns_address(&parsed))
}

/// `Checks::XdnsResolverLine`.
pub fn xdns_line_problem(line: &str) -> Option<String> {
    resolver_parse_xdns(line).error
}

fn range_hosts(line: &ResolverLine) -> i64 {
    let host_bits = if line.v6 { 128 } else { 32 } - line.bits;
    if host_bits > 40 {
        return i64::MAX;
    }
    let total = 1i64 << host_bits;
    if !line.v6 {
        if line.bits < 31 { total - 2 } else { total }
    } else if line.bits < 127 {
        total - 1
    } else {
        total
    }
}

fn range_limit(line: &ResolverLine, limit: i64) -> Option<String> {
    if line.kind != LineKind::Range || range_hosts(line) <= limit {
        return None;
    }
    let (v4, v6) = if limit <= DNSTT_RANGE_HOSTS {
        ("24", "120")
    } else {
        ("16", "112")
    };
    Some(format!(
        "A range may hold at most {limit} addresses: use /{v4} or longer for IPv4 and /{v6} or longer for IPv6."
    ))
}

/// `resolverSourceRangeAddresses`: only for ranges whose host bits sit in the last byte.
fn range_addresses(line: &ResolverLine) -> Vec<String> {
    let host_bits = if line.v6 { 128 } else { 32 } - line.bits;
    if !(0..=8).contains(&host_bits) {
        return Vec::new();
    }
    let count = 1u32 << host_bits;
    let drop_first = if line.v6 {
        line.bits < 127
    } else {
        line.bits < 31
    };
    let drop_last = !line.v6 && line.bits < 31;
    let mut out = Vec::new();
    if line.v6 {
        let Ok(base) = line.host.parse::<Ipv6Addr>() else {
            return out;
        };
        let mut bytes = base.octets();
        let network = (u32::from(bytes[15]) & (0xFFu32 << host_bits)) as u8;
        for i in u32::from(drop_first)..count {
            bytes[15] = network | i as u8;
            out.push(qt_ipv6(Ipv6Addr::from(bytes)));
        }
    } else {
        let Ok(base) = line.host.parse::<Ipv4Addr>() else {
            return out;
        };
        let network = u32::from(base) & !(count - 1);
        let end = if drop_last { count - 1 } else { count };
        for i in u32::from(drop_first)..end {
            out.push(Ipv4Addr::from(network + i).to_string());
        }
    }
    out
}

fn host_port(host: &str, v6: bool, port: i64) -> String {
    if port <= 0 {
        return host.to_owned();
    }
    if v6 {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// `Checks::DnsttResolverLine` / `Checks::MasterDnsResolverLine`.
pub fn resolver_line_problem(line: &str, flavor: ResolverFlavor) -> Option<String> {
    if flavor == ResolverFlavor::Xdns {
        return xdns_line_problem(line);
    }
    let parsed = resolver_parse(line, flavor);
    if let Some(error) = parsed.error {
        return Some(error);
    }
    range_limit(
        &parsed,
        if flavor == ResolverFlavor::Dnstt {
            DNSTT_RANGE_HOSTS
        } else {
            MASTERDNS_RANGE_HOSTS
        },
    )
}

/// `ImportResolverLines`: outside an import the lines stay as stored.
fn import_resolver_lines(lines: &[String], flavor: ResolverFlavor, importing: bool) -> Vec<String> {
    if !importing {
        return lines.to_vec();
    }
    let mut kept = Vec::new();
    let mut truncated = false;
    for raw in lines {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if kept.len() >= MAX_IMPORT_LINES {
            truncated = true;
            break;
        }
        if keep("resolvers", resolver_line_problem(line, flavor), line) {
            kept.push(line.to_owned());
        }
    }
    if truncated {
        crate::diag::warn(
            "resolvers",
            format!("Only the first {MAX_IMPORT_LINES} resolvers were kept."),
            "",
        );
    }
    kept
}

/// `DnsttResolverObjectLine`: a sing-box DNS server object as a resolver line.
fn dnstt_resolver_object_line(o: &Obj, tcp_fallback: &mut bool, why: &mut String) -> String {
    let kind = s(o, "type").trim().to_lowercase();
    if kind == "system" {
        return "system".into();
    }
    let server = to_ace_host(s(o, "server").trim());
    if !["udp", "tcp", "tls", "https"].contains(&kind.as_str()) || server.is_empty() {
        *why = "Only system, udp, tcp, tls and https resolvers with a server are supported.".into();
        return String::new();
    }
    if kind == "udp" && b(o, "tcp_fallback") {
        *tcp_fallback = true;
    }
    let port = qint_or(o.get("server_port"), 0);
    let v6 = server.contains(':');
    if kind == "udp" && is_ip(&server) {
        return host_port(&server, v6, port);
    }
    let bracketed = if v6 {
        format!("[{server}]")
    } else {
        server.clone()
    };
    let mut line = format!("{kind}://{}", host_port(&bracketed, false, port));
    let path = s(o, "path").trim();
    if kind == "https" && !path.is_empty() {
        if !path.starts_with('/') {
            line.push('/');
        }
        line.push_str(path);
    }
    let server_name = s(&obj(o, "tls"), "server_name").trim().to_owned();
    if !server_name.is_empty() && to_ace_host(&server_name) != server {
        *why = "A TLS server name other than the resolver's own host is not kept.".into();
    }
    line
}

/// Why a resolver build fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolverBuildError {
    /// Throne refuses the build too, with this message.
    Refused(String),
}

/// `BuildResolvers`: the resolver lines, then the IP list; an empty result builds as the system resolver
/// (xdns keeps the mask's own resolvers instead).
pub fn build_resolvers(
    source: &ResolverSource,
    flavor: ResolverFlavor,
    owner: &str,
    utls_fingerprint: &str,
) -> Result<Vec<Value>, ResolverBuildError> {
    let dnstt = flavor == ResolverFlavor::Dnstt;
    let cap = match flavor {
        ResolverFlavor::MasterDns => usize::MAX,
        ResolverFlavor::Xdns => MAX_XDNS,
        ResolverFlavor::Dnstt => MAX_EXPANDED,
    };
    let mut out: Vec<Value> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    // False when the cap left it out.
    let mut add = |value: Value, key: String| {
        if seen.contains(&key) {
            return true;
        }
        if out.len() >= cap {
            return false;
        }
        seen.insert(key);
        out.push(value);
        true
    };
    let key_of = |o: &Obj| {
        format!(
            "{}|{}|{}|{}",
            s(o, "type"),
            s(o, "server"),
            qint(o, "server_port"),
            s(o, "path")
        )
    };
    let udp = |host: &str, port: i64| {
        let mut o = Obj::new();
        o.insert("type".into(), "udp".into());
        o.insert("server".into(), host.into());
        if port > 0 {
            o.insert("server_port".into(), port.into());
        }
        o
    };
    let invalid = |raw: &str, error: String| {
        ResolverBuildError::Refused(format!(
            "{owner}: the resolver \"{}\" is invalid: {error}",
            raw.trim()
        ))
    };
    for raw in &source.lines {
        if flavor == ResolverFlavor::Xdns {
            let line = resolver_parse_xdns(raw);
            if let Some(error) = line.error {
                return Err(invalid(raw, error));
            }
            if line.kind == LineKind::Url {
                let text = xdns_address(&line);
                add(text.clone().into(), text);
            }
            continue;
        }
        let line = resolver_parse(raw, flavor);
        let error = line.error.clone().or_else(|| {
            range_limit(
                &line,
                if dnstt {
                    DNSTT_RANGE_HOSTS
                } else {
                    MASTERDNS_RANGE_HOSTS
                },
            )
        });
        if let Some(error) = error {
            return Err(invalid(raw, error));
        }
        match line.kind {
            LineKind::Skip => {}
            LineKind::System => {
                if dnstt {
                    add(json!({"type": "system"}), "system".into());
                } else {
                    add("system".into(), "system".into());
                }
            }
            LineKind::Url => {
                let mut o = Obj::new();
                o.insert("type".into(), line.scheme.clone().into());
                o.insert("server".into(), line.host.clone().into());
                if line.port > 0 {
                    o.insert("server_port".into(), line.port.into());
                }
                if line.scheme == "https" && !line.path.is_empty() {
                    o.insert("path".into(), line.path.clone().into());
                }
                if line.scheme == "tls" || line.scheme == "https" {
                    let mut tls = Obj::new();
                    tls.insert("enabled".into(), true.into());
                    if !is_ip(&line.host) {
                        tls.insert("server_name".into(), line.host.clone().into());
                    }
                    let fingerprint = utls_fingerprint.trim();
                    if !fingerprint.is_empty() && fingerprint != "unsafe" {
                        tls.insert(
                            "utls".into(),
                            json!({"enabled": true, "fingerprint": fingerprint}),
                        );
                    }
                    o.insert("tls".into(), tls.into());
                }
                let key = key_of(&o);
                add(o.into(), key);
            }
            LineKind::Host | LineKind::Range => {
                if !dnstt {
                    let text = masterdns_text(&line);
                    add(text.clone().into(), text);
                } else if line.kind == LineKind::Host {
                    let o = udp(&line.host, line.port);
                    let key = key_of(&o);
                    add(o.into(), key);
                } else {
                    for address in range_addresses(&line) {
                        let o = udp(&address, line.port);
                        let key = key_of(&o);
                        add(o.into(), key);
                    }
                }
            }
        }
    }
    if source.ip_list_id >= 0 {
        // A gone, empty, truncated or partly skipped list only logs in Throne.
        for (cidr, port) in read_resolver_list(source.ip_list_id)
            .map(|l| l.entries)
            .unwrap_or_default()
        {
            let mut line = ResolverLine::default();
            if !resolver_target(cidr.trim(), &mut line) {
                continue;
            }
            line.port = if (1..=65535).contains(&port) { port } else { 0 };
            if flavor == ResolverFlavor::MasterDns {
                if range_limit(&line, MASTERDNS_RANGE_HOSTS).is_none() {
                    let text = masterdns_text(&line);
                    add(text.clone().into(), text);
                }
                continue;
            }
            if range_limit(&line, DNSTT_RANGE_HOSTS).is_some() {
                continue;
            }
            let addresses = if line.kind == LineKind::Range {
                range_addresses(&line)
            } else {
                vec![line.host.clone()]
            };
            for address in addresses {
                if dnstt {
                    let o = udp(&address, line.port);
                    let key = key_of(&o);
                    add(o.into(), key);
                } else {
                    let port = if line.port > 0 { line.port } else { 53 };
                    let text = format!("udp://{}", host_port(&address, line.v6, port));
                    add(text.clone().into(), text);
                }
            }
        }
    }
    if out.is_empty() && flavor != ResolverFlavor::Xdns {
        out.push(if dnstt {
            json!({"type": "system"})
        } else {
            "system".into()
        });
    }
    Ok(out)
}

/// The MasterDNS resolver text of a host or range line.
fn masterdns_text(line: &ResolverLine) -> String {
    let target = if line.kind == LineKind::Range {
        format!("{}/{}", line.host, line.bits)
    } else {
        line.host.clone()
    };
    host_port(&target, line.v6, line.port)
}

// ---- dnstt ---------------------------------------------------------------------------------------------

const DNSTT_MODES: &[&str] = &["dnstt", "vaydns"];
const DNSTT_RECORD_TYPES: &[&str] = &[
    "txt", "null", "cname", "a", "aaaa", "mx", "ns", "srv", "caa",
];
const DNSTT_RESOLVER_STRATEGIES: &[&str] = &["round_robin", "failover", "fanout"];
const DNSTT_BACKENDS: &[&str] = &["socks", "shadowsocks", "ssh"];
const DNSTT_MIN_MTU: i64 = 25;
const DNSTT_IDLE_NS: i64 = 120_000_000_000;
const DNSTT_KEEPALIVE_NS: i64 = 10_000_000_000;
const VAYDNS_IDLE_NS: i64 = 10_000_000_000;
const VAYDNS_KEEPALIVE_NS: i64 = 2_000_000_000;

fn vay_native(mode: &str, compat: bool) -> bool {
    mode == "vaydns" && !compat
}

/// `Checks::DnsttRecordType`.
fn dnstt_record_type_problem(mode: &str, compat: bool, record_type: &str) -> Option<String> {
    if let Some(p) = one_of_problem(record_type, DNSTT_RECORD_TYPES, false) {
        return Some(p);
    }
    if !vay_native(mode, compat) && !record_type.is_empty() && record_type != "txt" {
        return Some("The classic dnstt wire only uses TXT records.".into());
    }
    None
}

/// `Checks::DnsttClientIdSize`.
fn dnstt_client_id_size_problem(mode: &str, compat: bool, size: i64) -> Option<String> {
    if vay_native(mode, compat) {
        return range_problem(size, 0, 253);
    }
    if size == 0 || size == 8 {
        return None;
    }
    Some("The classic dnstt wire always uses 8-byte client IDs.".into())
}

/// `Checks::DnsttMtu`: payload bytes per query as the core computes them.
pub fn dnstt_mtu(
    mode: &str,
    compat: bool,
    domain: &str,
    max_qname_len: i64,
    client_id_size: i64,
) -> i64 {
    let name = to_ace_host(domain.trim());
    let name = name.trim_end_matches('.');
    let used: i64 = name
        .split('.')
        .filter(|l| !l.is_empty())
        .map(|l| utf16_len(l) as i64 + 1)
        .sum();
    let mut capacity = 254 - used;
    let mut overhead = 13;
    if mode == "vaydns" {
        let mut budget = if compat { 253 } else { 101 };
        if max_qname_len > 0 {
            budget = max_qname_len.min(253);
        }
        capacity = (budget - used).max(0);
        if !compat {
            overhead = if client_id_size > 0 {
                client_id_size
            } else {
                2
            } + 1;
        }
    }
    capacity * 63 / 64 * 5 / 8 - overhead
}

/// `Checks::DnsttKeepalive`.
fn dnstt_keepalive_problem(
    mode: &str,
    compat: bool,
    idle: &str,
    keepalive: &str,
) -> Option<String> {
    let vay = vay_native(mode, compat);
    let idle = if idle.trim().is_empty() {
        Some(if vay { VAYDNS_IDLE_NS } else { DNSTT_IDLE_NS })
    } else {
        parse_duration_ns(idle.trim())
    };
    let alive = if keepalive.trim().is_empty() {
        Some(if vay {
            VAYDNS_KEEPALIVE_NS
        } else {
            DNSTT_KEEPALIVE_NS
        })
    } else {
        parse_duration_ns(keepalive.trim())
    };
    match (idle, alive) {
        (Some(i), Some(a)) if i > 0 && a > 0 && a >= i => {
            Some("The keepalive interval must be shorter than the idle timeout.".into())
        }
        _ => None,
    }
}

/// `dnsttReadBool`: true or false; anything else is dropped.
/// `dnsttReadBool` (field `dnstt_compat`, the only one it reads).
fn read_bool(text: &str, target: &mut bool) {
    let value = text.trim().to_lowercase();
    match value.as_str() {
        "true" | "1" | "yes" => *target = true,
        "" | "false" | "0" | "no" => *target = false,
        _ => {
            keep("dnstt_compat", Some("Use true or false.".into()), &value);
        }
    }
}

/// `sing-box`'s `udp_over_tcp`: a bool or `{enabled, version}`.
fn udp_over_tcp(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Object(o)) => b(o, "enabled"),
        Some(Value::Bool(t)) => *t,
        _ => false,
    }
}

fn non_blank_items(v: Option<&Value>) -> Vec<String> {
    let items = match v {
        Some(Value::String(t)) => vec![t.clone()],
        _ => array_strings(v),
    };
    items
        .iter()
        .map(|x| x.trim())
        .filter(|x| !x.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The `dnstt` bean.
#[derive(Debug, Clone)]
pub struct Dnstt {
    pub name: String,
    pub mode: String,
    pub dnstt_compat: bool,
    pub domain: String,
    pub public_key: String,
    pub record_type: String,
    pub client_id_size: i64,
    pub max_qname_len: i64,
    pub rps: f64,
    pub idle_timeout: String,
    pub keepalive_interval: String,
    pub resolvers: ResolverSource,
    pub resolver_strategy: String,
    pub tcp_fallback: bool,
    pub backend: String,
    pub socks_username: String,
    pub socks_password: String,
    pub socks_udp_over_tcp: bool,
    pub ss_method: String,
    pub ss_password: String,
    pub ss_udp_over_tcp: bool,
    pub ssh_user: String,
    pub ssh_password: String,
    pub ssh_private_key: String,
    pub ssh_private_key_path: String,
    pub ssh_private_key_passphrase: String,
    pub ssh_host_key: Vec<String>,
    pub ssh_host_key_algorithms: Vec<String>,
    pub ssh_client_version: String,
}

impl Default for Dnstt {
    fn default() -> Self {
        Self {
            name: String::new(),
            mode: "dnstt".into(),
            dnstt_compat: false,
            domain: String::new(),
            public_key: String::new(),
            record_type: String::new(),
            client_id_size: 0,
            max_qname_len: 0,
            rps: 0.0,
            idle_timeout: String::new(),
            keepalive_interval: String::new(),
            resolvers: ResolverSource::default(),
            resolver_strategy: String::new(),
            tcp_fallback: false,
            backend: String::new(),
            socks_username: String::new(),
            socks_password: String::new(),
            socks_udp_over_tcp: false,
            ss_method: String::new(),
            ss_password: String::new(),
            ss_udp_over_tcp: false,
            ssh_user: String::new(),
            ssh_password: String::new(),
            ssh_private_key: String::new(),
            ssh_private_key_path: String::new(),
            ssh_private_key_passphrase: String::new(),
            ssh_host_key: Vec::new(),
            ssh_host_key_algorithms: Vec::new(),
            ssh_client_version: String::new(),
        }
    }
}

impl Dnstt {
    /// `dnstt::ParseFromJson`; `Err` is a `ParseDiag::Error` of an import.
    pub fn from_json(o: &Obj, importing: bool) -> Result<Self, String> {
        let mut d = Self::default();
        if o.contains_key("tag") {
            d.name = s(o, "tag").to_owned();
        }
        if o.contains_key("mode") {
            d.mode = s(o, "mode").trim().to_lowercase();
        }
        if d.mode.is_empty() {
            d.mode = "dnstt".into();
        }
        d.dnstt_compat = b(o, "dnstt_compat");
        if o.contains_key("domain") {
            d.domain = to_ace_host(s(o, "domain").trim());
        }
        if o.contains_key("public_key") {
            d.public_key = s(o, "public_key").trim().to_owned();
        }
        if o.contains_key("record_type") {
            d.record_type = s(o, "record_type").trim().to_lowercase();
        }
        d.client_id_size = qint(o, "client_id_size");
        d.max_qname_len = qint(o, "max_qname_len");
        d.rps = qdouble(o, "rps");
        if o.contains_key("idle_timeout") {
            d.idle_timeout = s(o, "idle_timeout").trim().to_owned();
        }
        if o.contains_key("keepalive_interval") {
            d.keepalive_interval = s(o, "keepalive_interval").trim().to_owned();
        }
        if o.contains_key("resolver_strategy") {
            d.resolver_strategy = s(o, "resolver_strategy").trim().to_lowercase();
        }
        d.tcp_fallback = b(o, "tcp_fallback");
        if let Some(value) = o.get("resolvers") {
            let items = match value {
                Value::Array(a) => a.clone(),
                other => vec![other.clone()],
            };
            let mut lines = Vec::new();
            for item in &items {
                match item {
                    Value::String(t) => lines.push(t.clone()),
                    Value::Object(r) => {
                        let mut why = String::new();
                        let line = dnstt_resolver_object_line(r, &mut d.tcp_fallback, &mut why);
                        if !why.is_empty() {
                            crate::diag::warn("resolvers", why, &line);
                        }
                        if !line.is_empty() {
                            lines.push(line);
                        }
                    }
                    Value::Null => {}
                    _ => crate::diag::warn(
                        "resolvers",
                        "List items that are not text were ignored.",
                        "",
                    ),
                }
            }
            d.resolvers.lines = import_resolver_lines(&lines, ResolverFlavor::Dnstt, importing);
        }
        if o.contains_key("resolver_list") {
            if importing {
                crate::diag::warn(
                    "resolver_list",
                    "The resolver IP list belongs to another installation, so it was not imported.",
                    "",
                );
            } else {
                d.resolvers.ip_list_id = qint_or(o.get("resolver_list"), -1);
            }
        }
        let backends: Vec<&str> = DNSTT_BACKENDS
            .iter()
            .copied()
            .filter(|n| o.get(*n).is_some_and(Value::is_object))
            .collect();
        if backends.len() > 1 {
            crate::diag::error(
                "backend",
                "Use only one of socks, shadowsocks and ssh.",
                &backends.join(", "),
            );
        }
        d.backend = backends.first().copied().unwrap_or_default().to_owned();
        let options = obj(o, &d.backend);
        match d.backend.as_str() {
            "socks" => {
                d.socks_username = s(&options, "username").to_owned();
                d.socks_password = s(&options, "password").to_owned();
                d.socks_udp_over_tcp = udp_over_tcp(options.get("udp_over_tcp"));
            }
            "shadowsocks" => {
                d.ss_method = s(&options, "method").trim().to_lowercase();
                d.ss_password = s(&options, "password").to_owned();
                d.ss_udp_over_tcp = udp_over_tcp(options.get("udp_over_tcp"));
            }
            "ssh" => {
                d.ssh_user = s(&options, "user").to_owned();
                d.ssh_password = s(&options, "password").to_owned();
                // The core joins private_key lines with '\n'.
                if let Some(key) = options.get("private_key") {
                    d.ssh_private_key = match key {
                        Value::String(t) => t.clone(),
                        other => array_strings(Some(other)).join("\n"),
                    };
                }
                d.ssh_private_key_path = s(&options, "private_key_path").to_owned();
                d.ssh_private_key_passphrase = s(&options, "private_key_passphrase").to_owned();
                d.ssh_host_key = non_blank_items(options.get("host_key"));
                d.ssh_host_key_algorithms = non_blank_items(options.get("host_key_algorithms"));
                d.ssh_client_version = s(&options, "client_version").to_owned();
            }
            _ => {}
        }
        Ok(d)
    }

    fn backend_object(&self) -> Obj {
        let mut o = Obj::new();
        match self.backend.as_str() {
            "socks" => {
                put_str(&mut o, "username", &self.socks_username);
                put_str(&mut o, "password", &self.socks_password);
                if self.socks_udp_over_tcp {
                    o.insert("udp_over_tcp".into(), true.into());
                }
            }
            "shadowsocks" => {
                put_str(&mut o, "method", &self.ss_method);
                put_str(&mut o, "password", &self.ss_password);
                if self.ss_udp_over_tcp {
                    o.insert("udp_over_tcp".into(), true.into());
                }
            }
            "ssh" => {
                put_str(&mut o, "user", &self.ssh_user);
                put_str(&mut o, "password", &self.ssh_password);
                put_str(&mut o, "private_key", &self.ssh_private_key);
                put_str(&mut o, "private_key_path", &self.ssh_private_key_path);
                put_str(
                    &mut o,
                    "private_key_passphrase",
                    &self.ssh_private_key_passphrase,
                );
                if !self.ssh_host_key.is_empty() {
                    o.insert("host_key".into(), str_array(&self.ssh_host_key));
                }
                if !self.ssh_host_key_algorithms.is_empty() {
                    o.insert(
                        "host_key_algorithms".into(),
                        str_array(&self.ssh_host_key_algorithms),
                    );
                }
                put_str(&mut o, "client_version", &self.ssh_client_version);
            }
            _ => {}
        }
        o
    }

    /// `dnsttWriteCommon`.
    fn write_common(&self, out: &mut Obj) {
        out.insert(
            "mode".into(),
            if self.mode.is_empty() {
                "dnstt"
            } else {
                &self.mode
            }
            .into(),
        );
        if self.mode == "vaydns" && self.dnstt_compat {
            out.insert("dnstt_compat".into(), true.into());
        }
        put_str(out, "domain", &self.domain);
        if !self.public_key.is_empty() {
            out.insert(
                "public_key".into(),
                self.public_key.trim().to_lowercase().into(),
            );
        }
        put_str(out, "record_type", &self.record_type);
        if self.client_id_size > 0 {
            out.insert("client_id_size".into(), self.client_id_size.into());
        }
        if self.max_qname_len > 0 {
            out.insert("max_qname_len".into(), self.max_qname_len.into());
        }
        if self.rps > 0.0 {
            out.insert("rps".into(), json_number(self.rps));
        }
        put_str(out, "idle_timeout", self.idle_timeout.trim());
        put_str(out, "keepalive_interval", self.keepalive_interval.trim());
        put_str(out, "resolver_strategy", &self.resolver_strategy);
        if DNSTT_BACKENDS.contains(&self.backend.as_str()) {
            out.insert(self.backend.clone(), self.backend_object().into());
        }
    }

    /// `dnstt::ExportToJson` without the dial fields.
    pub fn to_json(&self) -> Obj {
        let mut out = Obj::new();
        out.insert("type".into(), "dnstt".into());
        put_str(&mut out, "tag", &self.name);
        self.write_common(&mut out);
        if !self.resolvers.lines.is_empty() {
            out.insert("resolvers".into(), str_array(&self.resolvers.lines));
        }
        if self.resolvers.ip_list_id >= 0 {
            out.insert("resolver_list".into(), self.resolvers.ip_list_id.into());
        }
        if self.tcp_fallback {
            out.insert("tcp_fallback".into(), true.into());
        }
        out
    }

    /// `DisplayType`.
    pub fn display_type(&self) -> &'static str {
        if self.mode == "vaydns" {
            "VayDNS"
        } else {
            "DNSTT"
        }
    }

    /// `DisplayTypeAndName`.
    pub fn display_type_and_name(&self) -> String {
        let name = if self.name.is_empty() {
            &self.domain
        } else {
            &self.name
        };
        format!("[{}] {name}", self.display_type())
    }

    /// `dnstt::Build` without the base fields: the common fields and the built resolvers.
    pub fn build_fields(&self, utls_fingerprint: &str) -> Result<Obj, ResolverBuildError> {
        let mut out = Obj::new();
        self.write_common(&mut out);
        let mut resolvers = build_resolvers(
            &self.resolvers,
            ResolverFlavor::Dnstt,
            &self.display_type_and_name(),
            utls_fingerprint,
        )?;
        if self.tcp_fallback {
            for resolver in &mut resolvers {
                if let Value::Object(r) = resolver
                    && s(r, "type") == "udp"
                {
                    r.insert("tcp_fallback".into(), true.into());
                }
            }
        }
        out.insert("resolvers".into(), resolvers.into());
        Ok(out)
    }

    /// The errors of `dnstt::Validate`.
    /// The first error of `dnstt::Validate`.
    pub fn problem(&self) -> Option<String> {
        first_error(self.issues())
    }

    /// `dnstt::Validate` after `outbound::Validate` (whose dial checks the caller runs).
    pub fn issues(&self) -> Vec<Issue> {
        let mut out = Issues::default();
        let (mode, compat) = (&self.mode, self.dnstt_compat);
        out.err("mode", one_of_problem(mode, DNSTT_MODES, true), mode);
        let domain = dns_tunnel_domain_problem(&self.domain);
        out.err("domain", domain.clone(), &self.domain);
        out.err(
            "public_key",
            v::hex(self.public_key.trim(), 64, 64, true, v::Empty::Required).map(|_| {
                "Use the server's public key: 64 hexadecimal digits, as the server prints it."
                    .to_owned()
            }),
            "",
        );
        out.err(
            "record_type",
            dnstt_record_type_problem(mode, compat, &self.record_type),
            &self.record_type,
        );
        let size = self.client_id_size.to_string();
        out.err(
            "client_id_size",
            dnstt_client_id_size_problem(mode, compat, self.client_id_size),
            &size,
        );
        let qname = self.max_qname_len.to_string();
        out.err(
            "max_qname_len",
            range_problem(self.max_qname_len, 0, 253),
            &qname,
        );
        if domain.is_none() {
            let mtu = dnstt_mtu(
                mode,
                compat,
                &self.domain,
                self.max_qname_len,
                self.client_id_size,
            );
            out.err(
                "domain",
                (mtu < DNSTT_MIN_MTU).then(|| format!("Each query would carry {} bytes, fewer than the {DNSTT_MIN_MTU} the tunnel needs: use a shorter domain or a longer maximum QNAME length.", mtu.max(0))),
                &self.domain,
            );
        }
        let rps = if !self.rps.is_finite() {
            Some("Must be a number.".to_owned())
        } else if self.rps < 0.0 {
            Some("Must not be negative.".to_owned())
        } else {
            None
        };
        out.err("rps", rps, &qt_number_g(self.rps, 6));
        out.err(
            "idle_timeout",
            positive_duration_problem(&self.idle_timeout),
            &self.idle_timeout,
        );
        out.err(
            "keepalive_interval",
            positive_duration_problem(&self.keepalive_interval),
            &self.keepalive_interval,
        );
        out.err(
            "keepalive_interval",
            dnstt_keepalive_problem(mode, compat, &self.idle_timeout, &self.keepalive_interval),
            &self.keepalive_interval,
        );
        if let Some((line, m)) = self.resolvers.lines.iter().find_map(|l| {
            resolver_line_problem(l, ResolverFlavor::Dnstt).map(|m| (l.trim().to_owned(), m))
        }) {
            out.err("resolvers", Some(m), &line);
        }
        out.err(
            "resolver_strategy",
            one_of_problem(&self.resolver_strategy, DNSTT_RESOLVER_STRATEGIES, false),
            &self.resolver_strategy,
        );
        out.err(
            "backend",
            one_of_problem(&self.backend, DNSTT_BACKENDS, false),
            &self.backend,
        );
        if self.backend.is_empty() {
            out.warn(
                "backend",
                "Without a backend, only a profile chained over this one can use the tunnel.",
                "",
            );
        }
        match self.backend.as_str() {
            "shadowsocks" => {
                out.err(
                    "ss_method",
                    one_of_problem(&self.ss_method, SHADOWSOCKS_METHODS, true),
                    &self.ss_method,
                );
                out.err(
                    "ss_password",
                    crate::diag::validate::shadowsocks_password(&self.ss_method, &self.ss_password),
                    "",
                );
            }
            "ssh" => {
                let key = &self.ssh_private_key;
                let path = &self.ssh_private_key_path;
                if self.ssh_password.is_empty() && key.trim().is_empty() && path.trim().is_empty() {
                    out.warn("ssh_auth", "Without a password or a private key, only a server that allows logging in without authentication accepts this profile.", "");
                }
                out.err(
                    "ssh_private_key",
                    crate::diag::validate_ext::ssh_private_key(key),
                    "",
                );
                if !key.trim().is_empty() && !path.trim().is_empty() {
                    out.warn(
                        "ssh_private_key",
                        "Both a pasted key and a key file are set; the pasted key is used.",
                        "",
                    );
                }
                if let Some((k, m)) = self.ssh_host_key.iter().find_map(|k| {
                    crate::diag::validate_ext::ssh_host_key(k).map(|m| (k.clone(), m))
                }) {
                    out.err("ssh_host_key", Some(m), &k);
                }
                let version = self.ssh_client_version.trim();
                if !version.is_empty() && !version.starts_with("SSH-2.0-") {
                    out.warn("ssh_client_version", "Servers expect a version starting with SSH-2.0-, for example SSH-2.0-OpenSSH_9.6.", &self.ssh_client_version);
                }
            }
            _ => {}
        }
        out.0
    }

    /// `dnstt::ExportToLink`.
    pub fn export_link(&self) -> String {
        let mut link = DnstLink {
            tag: self.name.clone(),
            domain: self.domain.clone(),
            transport: if self.mode == "vaydns" {
                "vaydns"
            } else {
                "dnstt"
            }
            .into(),
            backend: if self.backend.is_empty() {
                "custom".into()
            } else {
                self.backend.clone()
            },
            ..DnstLink::default()
        };
        let params = &mut link.params;
        let mut put = |k: &str, v: &str| {
            params.insert(k.to_owned(), v.to_owned());
        };
        put("pubkey", &self.public_key.trim().to_lowercase());
        if self.mode == "vaydns" {
            put("record-type", &self.record_type);
            if self.dnstt_compat {
                put("dnstt-compat", "true");
            }
            if self.client_id_size > 0 {
                put("clientid-size", &self.client_id_size.to_string());
            }
            put("idle-timeout", self.idle_timeout.trim());
            put("keepalive", self.keepalive_interval.trim());
        }
        let mut needs_json = false;
        match self.backend.as_str() {
            "socks" => {
                put("user", &self.socks_username);
                put("password", &self.socks_password);
            }
            "ssh" => {
                put("user", &self.ssh_user);
                put("password", &self.ssh_password);
                let key = self.ssh_private_key.trim();
                if !key.is_empty() {
                    put("pk", key);
                    needs_json = private_key_param(key).is_empty();
                }
            }
            "shadowsocks" => {
                put("method", &self.ss_method);
                put("password", &self.ss_password);
            }
            _ => {}
        }
        encode_dnst_link(&link, needs_json)
    }

    /// `dnstt::ExportIdentity`.
    pub fn identity(&self) -> Value {
        let mut o = Obj::new();
        o.insert("type".into(), "dnstt".into());
        o.insert("mode".into(), self.mode.clone().into());
        o.insert("domain".into(), self.domain.to_lowercase().into());
        o.insert(
            "public_key".into(),
            self.public_key.trim().to_lowercase().into(),
        );
        if self.mode == "vaydns" && self.dnstt_compat {
            o.insert("dnstt_compat".into(), true.into());
        }
        if !self.backend.is_empty() {
            let mut identity = Obj::new();
            identity.insert("type".into(), self.backend.clone().into());
            match self.backend.as_str() {
                "socks" => {
                    identity.insert("username".into(), self.socks_username.clone().into());
                }
                "ssh" => {
                    identity.insert("user".into(), self.ssh_user.clone().into());
                }
                "shadowsocks" => {
                    identity.insert("method".into(), self.ss_method.clone().into());
                }
                _ => {}
            }
            o.insert("backend".into(), identity.into());
        }
        Value::Object(o)
    }

    /// The VayDNS knobs of a dnst:// link (`dnsttReadVayKnobs`).
    fn read_vay_knobs(&mut self, link: &DnstLink) {
        if link.params.contains_key("dnstt-compat") {
            read_bool(&link.param("dnstt-compat"), &mut self.dnstt_compat);
        }
        let text = link.param("record-type").trim().to_lowercase();
        if !text.is_empty()
            && keep(
                "record_type",
                dnstt_record_type_problem(&self.mode, self.dnstt_compat, &text),
                &text,
            )
        {
            self.record_type = text;
        }
        let text = link.param("clientid-size").trim().to_owned();
        if !text.is_empty() {
            let problem = int_problem(&text, 0, 253).or_else(|| {
                dnstt_client_id_size_problem(&self.mode, self.dnstt_compat, qt_to_int(&text))
            });
            if keep("client_id_size", problem, &text) {
                self.client_id_size = qt_to_int(&text);
            }
        }
        let text = link.param("idle-timeout").trim().to_owned();
        if !text.is_empty() && keep("idle_timeout", positive_duration_problem(&text), &text) {
            self.idle_timeout = text;
        }
        let text = link.param("keepalive").trim().to_owned();
        if !text.is_empty()
            && keep(
                "keepalive_interval",
                positive_duration_problem(&text),
                &text,
            )
        {
            self.keepalive_interval = text;
        }
    }

    /// `dnsttParseDnst`.
    fn from_dnst(link: &str) -> Result<Self, String> {
        let parsed = decode_dnst_link(link).map_err(|e| fail("link", e, ""))?;
        if !DNSTT_MODES.contains(&parsed.transport.as_str()) {
            return Err(fail(
                "mode",
                "This DNS tunnel type is not supported.",
                &parsed.transport,
            ));
        }
        let mut d = Self {
            mode: parsed.transport.clone(),
            name: parsed.tag.clone(),
            domain: to_ace_host(&parsed.domain),
            public_key: parsed.param("pubkey").trim().to_owned(),
            ..Self::default()
        };
        if d.mode == "vaydns" {
            d.read_vay_knobs(&parsed);
        }
        let user = parsed.param("user");
        let password = parsed.param("password");
        match parsed.backend.as_str() {
            "socks" => {
                d.backend = "socks".into();
                d.socks_username = user;
                d.socks_password = password;
            }
            "ssh" => {
                d.backend = "ssh".into();
                d.ssh_user = user;
                d.ssh_password = password;
                d.ssh_private_key = parsed.param("pk");
            }
            "shadowsocks" => {
                d.backend = "shadowsocks".into();
                d.ss_method = parsed.param("method").trim().to_lowercase();
                d.ss_password = password;
            }
            "custom" => d.backend.clear(),
            "" => {
                return Err(fail(
                    "backend",
                    "The link does not name the service behind the tunnel.",
                    "",
                ));
            }
            other => {
                return Err(fail(
                    "backend",
                    "This service behind the tunnel is not supported.",
                    other,
                ));
            }
        }
        if parsed.has_resolvers {
            d.resolvers.lines =
                import_resolver_lines(&parsed.resolvers, ResolverFlavor::Dnstt, true);
        }
        Ok(d)
    }

    /// `dnsttParseSlipnet`: positional `|` fields of SlipNet versions 16 to 28.
    fn from_slipnet(link: &str) -> Result<Self, String> {
        let mut payload = &link["slipnet://".len()..];
        if let Some(hash) = payload.find('#') {
            payload = &payload[..hash];
        }
        let bytes = dns_tunnel_base64(payload.trim());
        if bytes.is_empty() {
            return Err(fail(
                "link",
                "The link is damaged: its payload is not valid base64.",
                "",
            ));
        }
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let fields: Vec<&str> = text.split('|').collect();
        let field = |i: usize| fields.get(i).map(|f| f.trim()).unwrap_or_default();
        let raw = |i: usize| fields.get(i).copied().unwrap_or_default().to_owned();
        let version = match field(0).parse::<i32>() {
            Ok(v) if v >= 16 => v,
            _ => {
                return Err(fail(
                    "link",
                    "This SlipNet link version is not supported.",
                    &left(field(0), 16),
                ));
            }
        };
        let needed = if version >= 28 {
            79
        } else if version >= 22 {
            60
        } else if version >= 20 {
            50
        } else {
            36
        };
        if fields.len() < needed {
            return Err(fail(
                "link",
                "The link is damaged: it is shorter than its version allows.",
                "",
            ));
        }
        if version > 28 {
            crate::diag::warn(
                "link",
                "This link comes from a newer SlipNet version; check the imported settings.",
                field(0),
            );
        }
        let mut kind = field(1).to_lowercase();
        let ssh_type = kind.ends_with("_ssh");
        if ssh_type {
            kind.truncate(kind.len() - 4);
        }
        let mut d = Self::default();
        match kind.as_str() {
            "dnstt" | "vaydns" => d.mode = kind.clone(),
            "sayedns" => {
                d.mode = "dnstt".into();
                crate::diag::warn(
                    "mode",
                    "NoizDNS was imported as plain DNSTT: its server accepts that, but without NoizDNS's DPI evasion.",
                    "",
                );
            }
            _ => {
                return Err(fail(
                    "mode",
                    "This SlipNet profile type is not supported.",
                    &left(field(1), 32),
                ));
            }
        }
        d.name = field(2).to_owned();
        d.domain = to_ace_host(field(3));
        d.public_key = field(11).to_owned();
        let resolver = slipnet_resolver(field(4), field(22));
        if !resolver.is_empty() {
            d.resolvers.lines = import_resolver_lines(&[resolver], ResolverFlavor::Dnstt, true);
        }
        if ssh_type || field(14) == "1" {
            d.backend = "ssh".into();
            d.ssh_user = field(15).to_owned();
            d.ssh_password = raw(16);
            let key = field(24);
            if !key.is_empty() {
                d.ssh_private_key = if key.contains("-----BEGIN ") {
                    key.to_owned()
                } else {
                    private_key_pem(key)
                };
                if d.ssh_private_key.is_empty() {
                    crate::diag::warn(
                        "ssh_private_key",
                        "The SSH private key in the link could not be read; it was ignored.",
                        "",
                    );
                }
            }
        } else {
            d.backend = "socks".into();
            d.socks_username = field(12).to_owned();
            d.socks_password = raw(13);
        }
        if d.mode == "vaydns" {
            let text = field(42).to_lowercase();
            if !text.is_empty()
                && keep(
                    "record_type",
                    dnstt_record_type_problem(&d.mode, false, &text),
                    &text,
                )
            {
                d.record_type = text;
            }
            let text = field(43);
            if !text.is_empty()
                && text != "0"
                && keep("max_qname_len", int_problem(text, 1, 253), text)
            {
                d.max_qname_len = qt_to_int(text);
            }
            let text = field(44);
            if !text.is_empty() && text != "0" {
                let rps = qt_to_double(text).unwrap_or(f64::NAN);
                let problem = if !rps.is_finite() {
                    Some("Must be a number.".to_owned())
                } else if rps < 0.0 {
                    Some("Must not be negative.".to_owned())
                } else {
                    None
                };
                if keep("rps", problem, text) {
                    d.rps = rps;
                }
            }
            let text = field(49);
            if !text.is_empty()
                && text != "0"
                && keep("client_id_size", int_problem(text, 1, 253), text)
            {
                d.client_id_size = qt_to_int(text);
            }
        }
        Ok(d)
    }

    /// `dnstt::ParseFromLink`.
    pub fn from_link(link: &str) -> Result<Self, String> {
        if utf16_len(link) > MAX_LINK_SIZE {
            return Err(fail("link", "The link is too long.", ""));
        }
        if link.starts_with("slipnet://") {
            return Self::from_slipnet(link);
        }
        if link.starts_with("slipnet-") {
            return Err(fail(
                "link",
                "Encrypted SlipNet links cannot be read: export the profile from SlipNet without encryption.",
                "",
            ));
        }
        Self::from_dnst(link)
    }
}

/// `dnsttSlipnetResolver`: "ip:port:flag", reached over the named transport.
fn slipnet_resolver(text: &str, transport: &str) -> String {
    let mut parts: Vec<&str> = text.split(':').collect();
    if parts.len() == 3 {
        parts.pop();
    }
    let address = parts.join(":");
    if address.is_empty() {
        return String::new();
    }
    let kind = transport.trim().to_lowercase();
    match kind.as_str() {
        "" | "udp" => address,
        "tcp" => format!("tcp://{address}"),
        "dot" | "tls" => format!("tls://{address}"),
        _ => {
            crate::diag::warn(
                "resolvers",
                "The resolver's transport is unknown, so it is used over UDP.",
                &kind,
            );
            address
        }
    }
}

// ---- MasterDNS -----------------------------------------------------------------------------------------

const MASTERDNS_MODES: &[&str] = &["socks5", "tcp"];
const MASTERDNS_ENCRYPTION_METHODS: &[&str] = &[
    "none",
    "xor",
    "chacha20",
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
];
const MASTERDNS_COMPRESSIONS: &[&str] = &["off", "zstd", "lz4", "zlib"];
const MASTERDNS_BALANCING_STRATEGIES: &[&str] = &[
    "round_robin",
    "random",
    "least_loss",
    "lowest_latency",
    "hybrid",
    "loss_then_latency",
    "least_loss_top_random",
    "least_loss_top_round_robin",
];
/// `RESOLVER_BALANCING_STRATEGY` ids: 0 and 2 are both round robin.
const MASTERDNS_BALANCING_IDS: &[&str] = &[
    "round_robin",
    "random",
    "round_robin",
    "least_loss",
    "lowest_latency",
    "hybrid",
    "loss_then_latency",
    "least_loss_top_random",
    "least_loss_top_round_robin",
];
const MASTERDNS_MAX_SETUP_DUPLICATION: i64 = 12;

/// `masterDnsLocalKey`: client settings about this computer, which the profile has no use for.
fn masterdns_local_key(key: &str) -> bool {
    matches!(
        key,
        "LOG_LEVEL"
            | "MTU_USING_SECTION_SEPARATOR_TEXT"
            | "MTU_SERVERS_FILE_NAME"
            | "FD_CONTROL_UNIX_SOCKET"
            | "RESOLVERS_FILE_PATH"
    ) || ["LISTEN_", "SOCKS5_", "LOCAL_DNS_", "SAVE_MTU_"]
        .iter()
        .any(|p| key.starts_with(p))
        || (key.starts_with("MTU_") && key.ends_with("_FORMAT"))
}

/// `masterDnsSeparators`: `[,;\s]+`.
fn split_separators(text: &str) -> Vec<String> {
    text.split([',', ';', ' ', '\t', '\n', '\x0B', '\x0C', '\r'])
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect()
}

/// `masterDnsDomains`: ACE, without blanks and duplicates.
fn masterdns_domains(items: &[String]) -> Vec<String> {
    let mut domains: Vec<String> = Vec::new();
    for item in items {
        let domain = to_ace_host(item.trim());
        if !domain.is_empty() && !domains.contains(&domain) {
            domains.push(domain);
        }
    }
    domains
}

/// The `masterdns` bean.
#[derive(Debug, Clone)]
pub struct MasterDns {
    pub name: String,
    pub domains: Vec<String>,
    pub resolvers: ResolverSource,
    pub mode: String,
    pub encryption_method: String,
    pub encryption_key: String,
    pub base64_response: bool,
    pub upload_compression: String,
    pub download_compression: String,
    pub balancing_strategy: String,
    pub packet_duplication: i64,
    pub setup_packet_duplication: i64,
    pub mtu_min_upload: i64,
    pub mtu_max_upload: i64,
    pub mtu_min_download: i64,
    pub mtu_max_download: i64,
    pub mtu_test_retries: i64,
    pub mtu_test_timeout: String,
    pub mtu_test_parallelism: i64,
    pub mtu_auto_remove_low: bool,
}

impl Default for MasterDns {
    fn default() -> Self {
        Self {
            name: String::new(),
            domains: Vec::new(),
            resolvers: ResolverSource::default(),
            mode: "socks5".into(),
            encryption_method: "xor".into(),
            encryption_key: String::new(),
            base64_response: false,
            upload_compression: String::new(),
            download_compression: String::new(),
            balancing_strategy: String::new(),
            packet_duplication: 0,
            setup_packet_duplication: 0,
            mtu_min_upload: 0,
            mtu_max_upload: 0,
            mtu_min_download: 0,
            mtu_max_download: 0,
            mtu_test_retries: 0,
            mtu_test_timeout: String::new(),
            mtu_test_parallelism: 0,
            mtu_auto_remove_low: true,
        }
    }
}

/// `masterDnsReadMethod`: `DATA_ENCRYPTION_METHOD` as links carry it; empty is XOR.
fn read_method(m: &mut MasterDns, text: &str) -> Result<(), String> {
    let value = text.trim();
    if value.is_empty() {
        m.encryption_method = "xor".into();
        return Ok(());
    }
    match parse_int(value) {
        Some(id) if (0..MASTERDNS_ENCRYPTION_METHODS.len() as i64).contains(&id) => {
            m.encryption_method = MASTERDNS_ENCRYPTION_METHODS[id as usize].into();
            Ok(())
        }
        _ => Err(fail(
            "encryption_method",
            "Unknown encryption method: use a number from 0 to 5.",
            &left(value, 16),
        )),
    }
}

/// `masterDnsReadId`.
fn read_id(field: &str, text: &str, names: &[&str], zero_is_default: bool, target: &mut String) {
    let value = text.trim();
    if value.is_empty() || !keep(field, int_problem(value, 0, names.len() as i64 - 1), value) {
        return;
    }
    let id = qt_to_int(value) as usize;
    *target = if zero_is_default && id == 0 {
        String::new()
    } else {
        names[id].to_owned()
    };
}

/// `masterDnsReadCount`.
fn read_count(field: &str, text: &str, min: i64, max: i64, target: &mut i64) {
    let value = text.trim();
    if !value.is_empty() && keep(field, int_problem(value, min, max), value) {
        *target = qt_to_int(value);
    }
}

/// `masterDnsReadBool`: only a TOML boolean is taken.
fn read_toml_bool(field: &str, value: &Value, target: &mut bool) {
    match value {
        Value::Bool(v) => *target = *v,
        other => {
            let shown = match other {
                Value::String(t) => t.clone(),
                Value::Number(n) => qt_number_g(n.as_f64().unwrap_or(0.0), 17),
                _ => String::new(),
            };
            keep(field, Some("Use true or false.".into()), &left(&shown, 32));
        }
    }
}

/// The TOML subset MasterDnsVPN client configs use (`MasterDnsToml`).
struct Toml {
    text: Vec<char>,
    pos: usize,
}

impl Toml {
    fn at_end(&self) -> bool {
        self.pos >= self.text.len()
    }

    fn cur(&self) -> char {
        self.text[self.pos]
    }

    fn skip_space(&mut self, newlines: bool) {
        while !self.at_end() {
            let c = self.cur();
            if c == '#' {
                while !self.at_end() && self.cur() != '\n' {
                    self.pos += 1;
                }
            } else if c == ' ' || c == '\t' || c == '\r' || (newlines && c == '\n') {
                self.pos += 1;
            } else {
                return;
            }
        }
    }

    fn read(&mut self) -> Option<(HashMap<String, Value>, Vec<String>)> {
        let mut values = HashMap::new();
        let mut order: Vec<String> = Vec::new();
        loop {
            self.skip_space(true);
            if self.at_end() {
                return Some((values, order));
            }
            if self.cur() == '[' {
                while !self.at_end() && self.cur() != '\n' {
                    self.pos += 1;
                }
                continue;
            }
            let start = self.pos;
            while !self.at_end() && {
                let c = self.cur();
                c.is_alphanumeric() || c == '_' || c == '-'
            } {
                self.pos += 1;
            }
            let key: String = self.text[start..self.pos].iter().collect();
            self.skip_space(false);
            if key.is_empty() || self.at_end() || self.cur() != '=' {
                return None;
            }
            self.pos += 1;
            let value = self.read_value(false)?;
            self.skip_space(false);
            if !self.at_end() && self.cur() != '\n' {
                return None;
            }
            if !values.contains_key(&key) {
                if order.len() >= 512 {
                    return None;
                }
                order.push(key.clone());
            }
            values.insert(key, value);
        }
    }

    fn read_string(&mut self) -> Option<String> {
        let quote = self.cur();
        self.pos += 1;
        let mut out = String::new();
        while !self.at_end() {
            let c = self.cur();
            self.pos += 1;
            if c == quote {
                return Some(out);
            }
            if c == '\n' {
                return None;
            }
            if c != '\\' || quote == '\'' {
                out.push(c);
                continue;
            }
            if self.at_end() {
                return None;
            }
            let escape = self.cur();
            self.pos += 1;
            match escape {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                'b' => out.push('\u{8}'),
                'f' => out.push('\u{c}'),
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'u' | 'U' => {
                    let digits = if escape == 'u' { 4 } else { 8 };
                    if self.pos + digits > self.text.len() {
                        return None;
                    }
                    let hex: String = self.text[self.pos..self.pos + digits].iter().collect();
                    let code = u32::from_str_radix(&hex, 16).ok()?;
                    let ch = char::from_u32(code)?;
                    self.pos += digits;
                    out.push(ch);
                }
                _ => return None,
            }
        }
        None
    }

    fn read_value(&mut self, in_array: bool) -> Option<Value> {
        self.skip_space(in_array);
        if self.at_end() {
            return None;
        }
        let c = self.cur();
        if c == '"' || c == '\'' {
            return self.read_string().map(Value::String);
        }
        if c == '[' {
            if in_array {
                return None;
            }
            self.pos += 1;
            let mut array = Vec::new();
            loop {
                self.skip_space(true);
                if self.at_end() {
                    return None;
                }
                if self.cur() == ']' {
                    break;
                }
                if array.len() >= 4096 {
                    return None;
                }
                array.push(self.read_value(true)?);
                self.skip_space(true);
                if self.at_end() {
                    return None;
                }
                if self.cur() == ',' {
                    self.pos += 1;
                } else if self.cur() != ']' {
                    return None;
                }
            }
            self.pos += 1;
            return Some(Value::Array(array));
        }
        let start = self.pos;
        while !self.at_end() && !matches!(self.cur(), ',' | ']' | '#' | '\n' | '\r' | '\t' | ' ') {
            self.pos += 1;
        }
        let word: String = self.text[start..self.pos].iter().collect();
        if word == "true" || word == "false" {
            return Some(Value::Bool(word == "true"));
        }
        let number = qt_to_double(&word.replace('_', ""))?;
        if !number.is_finite() {
            return None;
        }
        Some(json!(number))
    }
}

impl MasterDns {
    /// `masterdns::ParseFromJson`.
    pub fn from_json(o: &Obj, importing: bool) -> Self {
        let mut m = Self::default();
        if o.contains_key("tag") {
            m.name = s(o, "tag").to_owned();
        }
        if o.contains_key("domain") {
            m.domains =
                masterdns_domains(&crate::diag::parse::json_string_list(o, "domain", "domain"));
        }
        if o.contains_key("resolvers") {
            m.resolvers.lines = import_resolver_lines(
                &crate::diag::parse::json_string_list(o, "resolvers", "resolvers"),
                ResolverFlavor::MasterDns,
                importing,
            );
        }
        if o.contains_key("resolver_list") {
            if importing {
                crate::diag::warn(
                    "resolver_list",
                    "The resolver IP list belongs to another installation, so it was not imported.",
                    "",
                );
            } else {
                m.resolvers.ip_list_id = qint_or(o.get("resolver_list"), -1);
            }
        }
        if o.contains_key("mode") {
            m.mode = s(o, "mode").trim().to_lowercase();
        }
        if o.contains_key("encryption_method") {
            m.encryption_method = s(o, "encryption_method").trim().to_lowercase();
        }
        m.encryption_key = s(o, "encryption_key").to_owned();
        m.base64_response = b(o, "base64_response");
        m.upload_compression = s(o, "upload_compression").trim().to_lowercase();
        m.download_compression = s(o, "download_compression").trim().to_lowercase();
        m.balancing_strategy = s(o, "balancing_strategy").trim().to_lowercase();
        m.packet_duplication = qint(o, "packet_duplication");
        m.setup_packet_duplication = qint(o, "setup_packet_duplication");
        let mtu = obj(o, "mtu");
        m.mtu_min_upload = qint(&mtu, "min_upload");
        m.mtu_max_upload = qint(&mtu, "max_upload");
        m.mtu_min_download = qint(&mtu, "min_download");
        m.mtu_max_download = qint(&mtu, "max_download");
        m.mtu_test_retries = qint(&mtu, "test_retries");
        m.mtu_test_timeout = s(&mtu, "test_timeout").trim().to_owned();
        m.mtu_test_parallelism = qint(&mtu, "test_parallelism");
        m.mtu_auto_remove_low = mtu
            .get("auto_remove_low")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        m
    }

    /// `masterDnsWriteCommon`.
    fn write_common(&self, out: &mut Obj) {
        out.insert("domain".into(), str_array(&self.domains));
        out.insert(
            "mode".into(),
            if self.mode.is_empty() {
                "socks5"
            } else {
                &self.mode
            }
            .into(),
        );
        out.insert(
            "encryption_method".into(),
            if self.encryption_method.is_empty() {
                "xor"
            } else {
                &self.encryption_method
            }
            .into(),
        );
        put_str(out, "encryption_key", &self.encryption_key);
        if self.base64_response {
            out.insert("base64_response".into(), true.into());
        }
        put_str(out, "upload_compression", &self.upload_compression);
        put_str(out, "download_compression", &self.download_compression);
        put_str(out, "balancing_strategy", &self.balancing_strategy);
        if self.packet_duplication > 0 {
            out.insert("packet_duplication".into(), self.packet_duplication.into());
        }
        if self.setup_packet_duplication > 0 {
            out.insert(
                "setup_packet_duplication".into(),
                self.setup_packet_duplication.into(),
            );
        }
        let mut mtu = Obj::new();
        for (key, value) in [
            ("min_upload", self.mtu_min_upload),
            ("max_upload", self.mtu_max_upload),
            ("min_download", self.mtu_min_download),
            ("max_download", self.mtu_max_download),
            ("test_retries", self.mtu_test_retries),
        ] {
            if value > 0 {
                mtu.insert(key.into(), value.into());
            }
        }
        put_str(&mut mtu, "test_timeout", self.mtu_test_timeout.trim());
        if self.mtu_test_parallelism > 0 {
            mtu.insert("test_parallelism".into(), self.mtu_test_parallelism.into());
        }
        if !self.mtu_auto_remove_low {
            mtu.insert("auto_remove_low".into(), false.into());
        }
        if !mtu.is_empty() {
            out.insert("mtu".into(), mtu.into());
        }
    }

    /// `masterdns::ExportToJson` without the dial fields.
    pub fn to_json(&self) -> Obj {
        let mut out = Obj::new();
        out.insert("type".into(), "masterdns".into());
        put_str(&mut out, "tag", &self.name);
        self.write_common(&mut out);
        if !self.resolvers.lines.is_empty() {
            out.insert("resolvers".into(), str_array(&self.resolvers.lines));
        }
        if self.resolvers.ip_list_id >= 0 {
            out.insert("resolver_list".into(), self.resolvers.ip_list_id.into());
        }
        out
    }

    /// `DisplayTypeAndName`.
    pub fn display_type_and_name(&self) -> String {
        let name = if !self.name.is_empty() {
            self.name.clone()
        } else if self.domains.len() <= 1 {
            self.domains.first().cloned().unwrap_or_default()
        } else {
            format!("{} +{}", self.domains[0], self.domains.len() - 1)
        };
        format!("[MasterDNS] {name}")
    }

    /// `masterdns::Build` without the base fields.
    pub fn build_fields(&self) -> Result<Obj, ResolverBuildError> {
        let mut out = Obj::new();
        self.write_common(&mut out);
        let resolvers = build_resolvers(
            &self.resolvers,
            ResolverFlavor::MasterDns,
            &self.display_type_and_name(),
            "",
        )?;
        out.insert("resolvers".into(), resolvers.into());
        Ok(out)
    }

    /// The errors of `masterdns::Validate`.
    /// The first error of `masterdns::Validate`.
    pub fn problem(&self) -> Option<String> {
        first_error(self.issues())
    }

    /// `masterdns::Validate` after `outbound::Validate` (whose dial checks the caller runs).
    pub fn issues(&self) -> Vec<Issue> {
        let mtu_range = |min: i64, max: i64, default_min: i64, default_max: i64| {
            if min < 0 || max < 0 {
                return Some("Must not be negative.".to_owned());
            }
            let low = if min > 0 { min } else { default_min };
            let high = if max > 0 { max } else { default_max };
            (low > high).then(|| format!("The minimum MTU {low} is above the maximum {high}."))
        };
        let mut out = Issues::default();
        if self.domains.is_empty() {
            out.err("domain", dns_tunnel_domain_problem(""), "");
        }
        if let Some((d, m)) = self
            .domains
            .iter()
            .find_map(|d| dns_tunnel_domain_problem(d).map(|m| (d.clone(), m)))
        {
            out.err("domain", Some(m), &d);
        }
        out.err(
            "mode",
            one_of_problem(&self.mode, MASTERDNS_MODES, true),
            &self.mode,
        );
        out.err(
            "encryption_method",
            one_of_problem(&self.encryption_method, MASTERDNS_ENCRYPTION_METHODS, true),
            &self.encryption_method,
        );
        out.err(
            "encryption_key",
            (self.encryption_method != "none" && self.encryption_key.is_empty())
                .then(|| "Enter the encryption key the server uses.".to_owned()),
            "",
        );
        for (field, value) in [
            ("upload_compression", &self.upload_compression),
            ("download_compression", &self.download_compression),
        ] {
            out.err(
                field,
                one_of_problem(value, MASTERDNS_COMPRESSIONS, false),
                value,
            );
        }
        out.err(
            "balancing_strategy",
            one_of_problem(
                &self.balancing_strategy,
                MASTERDNS_BALANCING_STRATEGIES,
                false,
            ),
            &self.balancing_strategy,
        );
        let dup = self.packet_duplication.to_string();
        out.err(
            "packet_duplication",
            range_problem(self.packet_duplication, 0, 10),
            &dup,
        );
        let setup = self.setup_packet_duplication.to_string();
        out.err(
            "setup_packet_duplication",
            range_problem(
                self.setup_packet_duplication,
                0,
                MASTERDNS_MAX_SETUP_DUPLICATION,
            ),
            &setup,
        );
        out.err(
            "mtu_min_upload",
            mtu_range(self.mtu_min_upload, self.mtu_max_upload, 38, 150),
            "",
        );
        out.err(
            "mtu_min_download",
            mtu_range(self.mtu_min_download, self.mtu_max_download, 200, 4000),
            "",
        );
        let retries = self.mtu_test_retries.to_string();
        out.err(
            "mtu_test_retries",
            range_problem(self.mtu_test_retries, 0, i64::from(i32::MAX)),
            &retries,
        );
        out.err(
            "mtu_test_timeout",
            positive_duration_problem(&self.mtu_test_timeout),
            &self.mtu_test_timeout,
        );
        let parallel = self.mtu_test_parallelism.to_string();
        out.err(
            "mtu_test_parallelism",
            range_problem(self.mtu_test_parallelism, 0, i64::from(i32::MAX)),
            &parallel,
        );
        if let Some((line, m)) = self.resolvers.lines.iter().find_map(|l| {
            resolver_line_problem(l, ResolverFlavor::MasterDns).map(|m| (l.trim().to_owned(), m))
        }) {
            out.err("resolvers", Some(m), &line);
        }
        out.0
    }

    /// `masterdns::ExportToLink`.
    pub fn export_link(&self) -> String {
        let mut link = DnstLink {
            tag: self.name.clone(),
            domain: self.domains.first().cloned().unwrap_or_default(),
            transport: "masterdns".into(),
            backend: if self.mode == "tcp" {
                "custom"
            } else {
                "socks"
            }
            .into(),
            ..DnstLink::default()
        };
        link.params
            .insert("mkey".into(), self.encryption_key.clone());
        let method = MASTERDNS_ENCRYPTION_METHODS
            .iter()
            .position(|m| *m == self.encryption_method)
            .unwrap_or(1);
        link.params.insert("encryption".into(), method.to_string());
        encode_dnst_link(&link, false)
    }

    /// `masterdns::ExportIdentity`.
    pub fn identity(&self) -> Value {
        let lowered: Vec<String> = self.domains.iter().map(|d| d.to_lowercase()).collect();
        json!({
            "type": "masterdns",
            "domain": lowered,
            "mode": self.mode,
            "encryption_method": self.encryption_method,
            "encryption_key": self.encryption_key,
        })
    }

    /// `masterDnsParseDnst`.
    fn from_dnst(link: &str) -> Result<Self, String> {
        let parsed = decode_dnst_link(link).map_err(|e| fail("link", e, ""))?;
        if parsed.transport != "masterdns" {
            return Err(fail(
                "mode",
                "This DNS tunnel type is not supported.",
                &parsed.transport,
            ));
        }
        let mut m = Self {
            name: parsed.tag.clone(),
            domains: masterdns_domains(std::slice::from_ref(&parsed.domain)),
            encryption_key: parsed.param("mkey"),
            ..Self::default()
        };
        read_method(&mut m, &parsed.param("encryption"))?;
        match parsed.backend.as_str() {
            // Its user name and password guard only a local listener, which this profile does not open.
            "socks" => m.mode = "socks5".into(),
            "custom" => m.mode = "tcp".into(),
            "" => {
                return Err(fail(
                    "mode",
                    "The link does not name the service behind the tunnel.",
                    "",
                ));
            }
            other => {
                return Err(fail(
                    "mode",
                    "MasterDNS only carries a SOCKS or a custom service.",
                    other,
                ));
            }
        }
        if parsed.has_resolvers {
            m.resolvers.lines =
                import_resolver_lines(&parsed.resolvers, ResolverFlavor::MasterDns, true);
        }
        Ok(m)
    }

    /// `masterDnsParseYptun`: `v1?domains=&key=&enc=&resolvers=[&bal=][&dup=][&proxy=]#name`.
    fn from_yptun(rest: &str) -> Result<Self, String> {
        let mut m = Self::default();
        let mut rest = rest;
        if let Some(hash) = rest.find('#') {
            m.name = qt_from_percent(&rest[hash + 1..]).trim().to_owned();
            rest = &rest[..hash];
        }
        let rest = rest.strip_prefix('?').unwrap_or(rest);
        let mut query: HashMap<String, String> = HashMap::new();
        for pair in rest.split('&').filter(|p| !p.is_empty()) {
            let (key, value) = match pair.find('=') {
                Some(eq) => (&pair[..eq], Some(&pair[eq + 1..])),
                None => (pair, None),
            };
            let key = qt_from_percent(key).trim().to_lowercase();
            query
                .entry(key)
                .or_insert_with(|| value.map(qt_from_percent).unwrap_or_default());
        }
        let value = |k: &str| query.get(k).cloned().unwrap_or_default();
        m.domains = masterdns_domains(&split_separators(&value("domains")));
        m.encryption_key = value("key");
        read_method(&mut m, &value("enc"))?;
        if query.contains_key("resolvers") {
            m.resolvers.lines = import_resolver_lines(
                &split_separators(&value("resolvers")),
                ResolverFlavor::MasterDns,
                true,
            );
        }
        // 0 leaves both to the client's default.
        read_id(
            "balancing_strategy",
            &value("bal"),
            MASTERDNS_BALANCING_IDS,
            true,
            &mut m.balancing_strategy,
        );
        read_count(
            "packet_duplication",
            &value("dup"),
            0,
            10,
            &mut m.packet_duplication,
        );
        if !value("proxy").trim().is_empty() {
            crate::diag::warn(
                "link",
                "The link also carries a proxy to run over the tunnel; import that proxy separately and chain it over this profile.",
                "",
            );
        }
        Ok(m)
    }

    /// `masterDnsParseProfile`: the WhiteDNS / Hidden-Node profile JSON, schema version 1.
    fn from_profile(payload: &str) -> Result<Self, String> {
        let mut payload = payload;
        for mark in ['#', '?'] {
            if let Some(at) = payload.find(mark) {
                payload = &payload[..at];
            }
        }
        let bytes = dns_tunnel_base64(payload.trim());
        if bytes.is_empty() {
            return Err(fail(
                "link",
                "The link is damaged: its payload is not valid base64.",
                "",
            ));
        }
        let Ok(Value::Object(root)) = serde_json::from_slice::<Value>(&bytes) else {
            return Err(fail(
                "link",
                "The link is damaged: its payload is not a JSON object.",
                "",
            ));
        };
        let schema = s(&root, "schema").trim().to_lowercase();
        if !["whitedns.profile", "masterdns.profile", "stormdns.profile"].contains(&schema.as_str())
        {
            return Err(fail(
                "link",
                "This MasterDNS link format is not supported.",
                &left(&schema, 64),
            ));
        }
        let version = match root.get("version") {
            Some(Value::String(t)) => t.trim().to_owned(),
            Some(Value::Bool(t)) => t.to_string(),
            Some(Value::Number(n)) => qt_number_g(n.as_f64().unwrap_or(0.0), 17),
            _ => String::new(),
        };
        if version != "1" {
            return Err(fail(
                "link",
                "This MasterDNS link version is not supported.",
                &left(&version, 16),
            ));
        }
        let profile = obj(&root, "profile");
        let server = obj(&profile, "server");
        let pick = |snake: &str, camel: &str| {
            server
                .get(snake)
                .or_else(|| server.get(camel))
                .cloned()
                .unwrap_or(Value::Null)
        };
        let mut m = Self {
            name: s(&profile, "name").trim().to_owned(),
            ..Self::default()
        };
        let mut domains = Vec::new();
        if server.contains_key("domain") {
            domains.push(s(&server, "domain").to_owned());
        }
        if server.contains_key("domains") {
            domains.extend(crate::diag::parse::json_string_list(
                &server, "domains", "domain",
            ));
        }
        m.domains = masterdns_domains(&domains);
        m.encryption_key = pick("encryption_key", "encryptionKey")
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let method = match pick("encryption_method", "encryptionMethod") {
            Value::Number(n) => qt_number_g(n.as_f64().unwrap_or(0.0), 6),
            Value::String(t) => t,
            _ => String::new(),
        };
        read_method(&mut m, &method)?;
        Ok(m)
    }

    /// `masterDnsParseToml`: lucx-ui's `v1/<base64url of the client TOML>`.
    fn from_toml(payload: &str) -> Result<Self, String> {
        let mut m = Self::default();
        let mut payload = payload;
        if let Some(hash) = payload.find('#') {
            m.name = qt_from_percent(&payload[hash + 1..]).trim().to_owned();
            payload = &payload[..hash];
        }
        let bytes = dns_tunnel_base64(payload.trim());
        if bytes.is_empty() {
            return Err(fail(
                "link",
                "The link is damaged: its payload is not valid base64.",
                "",
            ));
        }
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let Some((values, order)) = (Toml {
            text: text.chars().collect(),
            pos: 0,
        })
        .read() else {
            return Err(fail(
                "link",
                "The link is damaged: its client configuration cannot be read.",
                "",
            ));
        };
        let text_of = |v: &Value| match v {
            Value::String(t) => t.clone(),
            Value::Bool(t) => t.to_string(),
            Value::Number(n) => qt_number_g(n.as_f64().unwrap_or(0.0), 15),
            _ => String::new(),
        };
        let mut unsupported: Vec<String> = Vec::new();
        for key in &order {
            let upper = key.to_uppercase();
            let value = &values[key];
            let full = text_of(value);
            let text = full.trim();
            match upper.as_str() {
                "DOMAINS" => {
                    let items = match value {
                        Value::Array(a) => a
                            .iter()
                            .filter_map(|x| x.as_str().map(str::to_owned))
                            .collect(),
                        _ => split_separators(text),
                    };
                    m.domains = masterdns_domains(&items);
                }
                "DATA_ENCRYPTION_METHOD" => read_method(&mut m, text)?,
                "ENCRYPTION_KEY" => m.encryption_key = full.clone(),
                "PROTOCOL_TYPE" => {
                    if text.eq_ignore_ascii_case("SOCKS5") {
                        m.mode = "socks5".into();
                    } else if text.eq_ignore_ascii_case("TCP") {
                        m.mode = "tcp".into();
                    } else {
                        return Err(fail(
                            "mode",
                            "Unknown protocol type: use SOCKS5 or TCP.",
                            &left(text, 32),
                        ));
                    }
                }
                "BASE_ENCODE_DATA" => {
                    read_toml_bool("base64_response", value, &mut m.base64_response)
                }
                "UPLOAD_COMPRESSION_TYPE" => read_id(
                    "upload_compression",
                    text,
                    MASTERDNS_COMPRESSIONS,
                    false,
                    &mut m.upload_compression,
                ),
                "DOWNLOAD_COMPRESSION_TYPE" => read_id(
                    "download_compression",
                    text,
                    MASTERDNS_COMPRESSIONS,
                    false,
                    &mut m.download_compression,
                ),
                "RESOLVER_BALANCING_STRATEGY" => read_id(
                    "balancing_strategy",
                    text,
                    MASTERDNS_BALANCING_IDS,
                    false,
                    &mut m.balancing_strategy,
                ),
                "PACKET_DUPLICATION_COUNT" => {
                    read_count("packet_duplication", text, 1, 10, &mut m.packet_duplication)
                }
                "SETUP_PACKET_DUPLICATION_COUNT" => read_count(
                    "setup_packet_duplication",
                    text,
                    1,
                    MASTERDNS_MAX_SETUP_DUPLICATION,
                    &mut m.setup_packet_duplication,
                ),
                "MIN_UPLOAD_MTU" => {
                    read_count("mtu_min_upload", text, 0, 65535, &mut m.mtu_min_upload)
                }
                "MAX_UPLOAD_MTU" => {
                    read_count("mtu_max_upload", text, 0, 65535, &mut m.mtu_max_upload)
                }
                "MIN_DOWNLOAD_MTU" => {
                    read_count("mtu_min_download", text, 0, 65535, &mut m.mtu_min_download)
                }
                "MAX_DOWNLOAD_MTU" => {
                    read_count("mtu_max_download", text, 0, 65535, &mut m.mtu_max_download)
                }
                "AUTO_REMOVE_LOW_MTU_SERVERS" => {
                    read_toml_bool("mtu_auto_remove_low", value, &mut m.mtu_auto_remove_low);
                }
                "MTU_TEST_RETRIES" => {
                    read_count("mtu_test_retries", text, 0, 1000, &mut m.mtu_test_retries)
                }
                "MTU_TEST_TIMEOUT" => {
                    let seconds = qt_to_double(text).filter(|s| *s > 0.0 && *s < 86400.0);
                    let problem = seconds
                        .is_none()
                        .then(|| "Use a number of seconds above 0.".to_owned());
                    if keep("mtu_test_timeout", problem, &left(text, 32))
                        && let Some(seconds) = seconds
                    {
                        m.mtu_test_timeout = format!("{}s", qt_number_g(seconds, 15));
                    }
                }
                "MTU_TEST_PARALLELISM" => read_count(
                    "mtu_test_parallelism",
                    text,
                    1,
                    4096,
                    &mut m.mtu_test_parallelism,
                ),
                other if !masterdns_local_key(other) => unsupported.push(left(key, 64)),
                _ => {}
            }
        }
        if !unsupported.is_empty() {
            crate::diag::warn(
                "link",
                "Settings this profile does not support were ignored.",
                &left(&unsupported.join(", "), 256),
            );
        }
        Ok(m)
    }

    /// `masterdns::ParseFromLink`.
    pub fn from_link(link: &str) -> Result<Self, String> {
        if utf16_len(link) > MAX_LINK_SIZE {
            return Err(fail("link", "The link is too long.", ""));
        }
        if link
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("dnst://"))
        {
            return Self::from_dnst(link);
        }
        let Some(separator) = link.find("://") else {
            return Err("Could not be parsed.".into());
        };
        let rest = link[separator + 3..].trim();
        let head = |n: usize| rest.get(..n).map(str::to_ascii_lowercase);
        if head(3).as_deref() == Some("v1/") {
            return Self::from_toml(&rest[3..]);
        }
        if rest.eq_ignore_ascii_case("v1") || matches!(head(3).as_deref(), Some("v1?" | "v1#")) {
            return Self::from_yptun(&rest[2..]);
        }
        Self::from_profile(rest)
    }
}

// ---- Import entry points -----------------------------------------------------------------------------

/// The import's `Validate()` (through the diagnostics scope); an Error refuses the profile.
fn finish(out: Obj) -> Result<Outbound, LinkError> {
    match crate::singbox::validate(&out) {
        Ok(()) => Ok(Outbound::from_json(out)),
        Err(crate::singbox::Problem::Refused(r) | crate::singbox::Problem::Unported(r)) => {
            Err(LinkError::Invalid(r))
        }
    }
}

/// A dnst://, slipnet:// or MasterDNS share link (`Parser::link` picks masterdns for a dnst:// link of
/// the masterdns transport).
pub(crate) fn parse_link(link: &str, kind: &str) -> Result<Outbound, LinkError> {
    let masterdns = kind == "masterdns"
        || (link.starts_with("dnst://") && dnst_link_transport(link) == "masterdns");
    parse_link_as(link, masterdns)
}

/// `ParseFromLink` of the given type, whatever the link names (the API's config edit).
pub(crate) fn parse_link_as(link: &str, masterdns: bool) -> Result<Outbound, LinkError> {
    if masterdns {
        let m = MasterDns::from_link(link).map_err(LinkError::Invalid)?;
        crate::diag::validate_ext::set_parsed_issues(m.issues());
        finish(m.to_json())
    } else {
        let d = Dnstt::from_link(link).map_err(LinkError::Invalid)?;
        crate::diag::validate_ext::set_parsed_issues(d.issues());
        finish(d.to_json())
    }
}

/// A sing-box `dnstt` or `masterdns` outbound, imported and checked; the dial fields are the caller's.
/// (`Validate` runs on the stored bean afterwards.)
pub(crate) fn from_singbox(o: &Obj) -> Result<Obj, String> {
    if s(o, "type") == "masterdns" {
        let m = MasterDns::from_json(o, true);
        crate::diag::validate_ext::set_parsed_issues(m.issues());
        Ok(m.to_json())
    } else {
        let d = Dnstt::from_json(o, true)?;
        crate::diag::validate_ext::set_parsed_issues(d.issues());
        Ok(d.to_json())
    }
}

/// The share link of a stored DNS tunnel bean.
pub(crate) fn export_link(bean: &Obj) -> String {
    if s(bean, "type") == "masterdns" {
        MasterDns::from_json(bean, false).export_link()
    } else {
        Dnstt::from_json(bean, false)
            .map(|d| d.export_link())
            .unwrap_or_default()
    }
}

/// `DisplayAddress` of a stored DNS tunnel bean: the domain, or the first domain and how many more.
pub(crate) fn display_address(bean: &Obj) -> String {
    if s(bean, "type") == "masterdns" {
        let domains = MasterDns::from_json(bean, false).domains;
        match domains.len() {
            0 | 1 => domains.first().cloned().unwrap_or_default(),
            n => format!("{} +{}", domains[0], n - 1),
        }
    } else {
        Dnstt::from_json(bean, false)
            .map(|d| d.domain)
            .unwrap_or_default()
    }
}

/// `ExportIdentity` of a stored DNS tunnel bean.
pub(crate) fn export_identity(bean: &Obj) -> Value {
    if s(bean, "type") == "masterdns" {
        MasterDns::from_json(bean, false).identity()
    } else {
        Dnstt::from_json(bean, false)
            .map(|d| d.identity())
            .unwrap_or(Value::Null)
    }
}

/// The domains a built tunnel outbound queries (`collectDnsTunnelDomains`): ACE, lower case, without a
/// trailing dot.
pub fn tunnel_domains(built: &Obj) -> Vec<String> {
    let domains = match s(built, "type") {
        "dnstt" => vec![s(built, "domain").to_owned()],
        "masterdns" => json_string_list(built.get("domain")),
        _ => Vec::new(),
    };
    domains
        .iter()
        .map(|d| {
            let name = to_ace_host(d.trim()).to_lowercase();
            name.strip_suffix('.').unwrap_or(&name).to_owned()
        })
        .filter(|d| !d.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_rules() {
        assert_eq!(dns_tunnel_base64("aGk"), b"hi");
        assert_eq!(dns_tunnel_base64("aGk="), b"hi");
        assert!(dns_tunnel_base64("a").is_empty());
        assert!(dns_tunnel_base64("a=b").is_empty());
        assert_eq!(dns_tunnel_base64("+/8"), dns_tunnel_base64("-_8"));
    }

    #[test]
    fn g_format() {
        assert_eq!(qt_number_g(1.5, 6), "1.5");
        assert_eq!(qt_number_g(1e6, 6), "1e+06");
        assert_eq!(qt_number_g(100000.0, 6), "100000");
        assert_eq!(qt_number_g(0.0001, 6), "0.0001");
        assert_eq!(qt_number_g(0.00001, 6), "1e-05");
        assert_eq!(qt_number_g(2.5, 15), "2.5");
    }

    #[test]
    fn ipv6_text() {
        let t = |s: &str| qt_ipv6(s.parse().unwrap());
        assert_eq!(t("::1"), "::1");
        assert_eq!(t("::ffff:1.2.3.4"), "::ffff:1.2.3.4");
        assert_eq!(t("::1.2.3.4"), "::1.2.3.4");
        assert_eq!(t("2001:db8::1"), "2001:db8::1");
        assert_eq!(t("2001:db8:0:1::"), "2001:db8:0:1::");
        assert_eq!(t("1:0:0:2:0:0:0:3"), "1:0:0:2::3");
    }

    #[test]
    fn dnst_round_trip() {
        let link = "dnst://t.example.com/vaydns/socks?pubkey=AB&record-type=TXT&user=u&password=p%20w#Name";
        let parsed = decode_dnst_link(link).unwrap();
        assert_eq!(parsed.transport, "vaydns");
        assert_eq!(parsed.param("password"), "p w");
        assert_eq!(parsed.tag, "Name");
        assert_eq!(
            encode_dnst_link(&parsed, false),
            "dnst://t.example.com/vaydns/socks?pubkey=AB&record-type=TXT&user=u&password=p%20w#Name"
        );
    }

    #[test]
    fn resolver_lines() {
        let p = |l: &str| resolver_line_problem(l, ResolverFlavor::Dnstt);
        assert!(p("8.8.8.8").is_none());
        assert!(p("8.8.8.8:53").is_none());
        assert!(p("[2001:db8::1]:53").is_none());
        assert!(p("192.0.2.0/24").is_none());
        assert!(p("192.0.2.0/23").is_some());
        assert!(p("https://dns.example/dns-query").is_none());
        assert!(p("tcp://dns.example/x").is_some());
        assert!(resolver_line_problem("tls://1.1.1.1", ResolverFlavor::MasterDns).is_some());
        assert!(resolver_line_problem("10.0.0.0/16:53", ResolverFlavor::MasterDns).is_none());
    }

    #[test]
    fn duration() {
        assert_eq!(parse_duration_ns("1m30s"), Some(90_000_000_000));
        assert_eq!(parse_duration_ns("1.5s"), Some(1_500_000_000));
        assert_eq!(parse_duration_ns("10"), None);
    }
}
