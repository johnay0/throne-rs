//! The `Validation::*` checks (`src/global/Validation.cpp`) with 1.4.5's messages: `None` is acceptable,
//! `Some(message)` one sentence without a field label. Text is trimmed first; whitespace-only counts as empty.

#![allow(dead_code)]

use crate::route_edit::checks::{self as ck, Family, IpKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Empty {
    Allowed,
    Required,
}

pub type Check = Option<String>;

const REQUIRED: &str = "This field is required.";
const PORT: &str = "Must be a port number from 1 to 65535.";
const HOST: &str = "Not a valid host name or IP address.";

fn chars(t: &str) -> Vec<char> {
    t.chars().collect()
}

/// `validationEmpty`.
fn empty(e: Empty) -> Check {
    (e == Empty::Required).then(|| REQUIRED.to_owned())
}

/// `validationParseInt`: optional '-', digits only, overflow-checked.
pub fn parse_int(s: &str) -> Option<i64> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// `Validation::ToInt`.
pub fn to_int(text: &str) -> Option<i64> {
    parse_int(text.trim())
}

fn signed_digits(s: &str) -> bool {
    let d = s.strip_prefix('-').unwrap_or(s);
    !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit())
}

fn range_message(min: i64, max: i64) -> String {
    format!("Must be from {min} to {max}.")
}

pub fn required(text: &str) -> Check {
    text.trim().is_empty().then(|| REQUIRED.to_owned())
}

pub fn int(text: &str, min: i64, max: i64, e: Empty) -> Check {
    let t = text.trim();
    if t.is_empty() {
        return empty(e);
    }
    match parse_int(t) {
        None if signed_digits(t) => Some(range_message(min, max)),
        None => Some("Must be a whole number.".into()),
        Some(v) if v < min || v > max => Some(range_message(min, max)),
        Some(_) => None,
    }
}

pub fn port(text: &str, e: Empty) -> Check {
    let t = text.trim();
    if t.is_empty() {
        return empty(e);
    }
    match parse_int(t) {
        Some(v) if (1..=65535).contains(&v) => None,
        _ => Some(PORT.into()),
    }
}

#[derive(Debug, Clone, Copy)]
pub struct PortRangeStyle {
    pub dash: bool,
    pub allow_single: bool,
    pub allow_open_ends: bool,
    pub check_order: bool,
}

impl Default for PortRangeStyle {
    fn default() -> Self {
        Self {
            dash: false,
            allow_single: false,
            allow_open_ends: false,
            check_order: true,
        }
    }
}

pub fn port_range(text: &str, style: PortRangeStyle) -> Check {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    let c = chars(t);
    let sep = if style.dash { '-' } else { ':' };
    let format = || {
        Some(if style.dash {
            "Use a range like 20000-30000.".to_owned()
        } else {
            "Use a range like 20000:30000.".to_owned()
        })
    };
    let too_large = || Some("Ports must be at most 65535.".to_owned());
    let Some(at) = c.iter().position(|x| *x == sep) else {
        if ck::parse_u16(&c).is_some() {
            if style.allow_single {
                return None;
            }
            return Some(format!(
                "\"{t}\" is a single port; write it as {t}{sep}{t}."
            ));
        }
        return if ck::all_digits(&c) {
            too_large()
        } else {
            format()
        };
    };
    let (left, right) = (&c[..at], &c[at + 1..]);
    let (mut start, mut end) = (0u32, 65535u32);
    for (side, value) in [(left, &mut start), (right, &mut end)] {
        if side.is_empty() {
            if !style.allow_open_ends {
                return format();
            }
            continue;
        }
        match ck::parse_u16(side) {
            Some(v) => *value = v,
            None => {
                return if ck::all_digits(side) {
                    too_large()
                } else {
                    format()
                };
            }
        }
    }
    if style.check_order && start > end {
        return Some("The range starts after it ends, so it matches nothing.".into());
    }
    None
}

pub fn port_range_order(text: &str, style: PortRangeStyle) -> Check {
    let mut syntax = style;
    syntax.check_order = false;
    if port_range(text, syntax).is_some() {
        return None;
    }
    syntax.check_order = true;
    port_range(text, syntax)
}

pub fn int_or_range(text: &str, min: i64, max: i64, e: Empty, allow_reversed: bool) -> Check {
    let t = text.trim();
    if t.is_empty() {
        return empty(e);
    }
    let negative = min < 0;
    let from = usize::from(negative && t.starts_with('-'));
    let dash = t[from..].find('-').map(|d| d + from);
    let (a, b) = match dash {
        None => (t, t),
        Some(d) => (&t[..d], &t[d + 1..]),
    };
    let format = || Some("Must be a whole number or a range like 10-20.".to_owned());
    let mut values = [0i64; 2];
    for (k, part) in [a, b].into_iter().enumerate() {
        if !signed_digits(part) || (!negative && part.starts_with('-')) {
            return format();
        }
        match parse_int(part) {
            Some(v) if v >= min && v <= max => values[k] = v,
            _ => return Some(range_message(min, max)),
        }
    }
    if !allow_reversed && values[0] > values[1] {
        return Some("The range starts after it ends; put the smaller number first.".into());
    }
    None
}

/// `validationFormatDuration`.
fn format_duration(ns: i64) -> String {
    if ns == 0 {
        return "0s".into();
    }
    let mut out = String::new();
    let mut v = ns.unsigned_abs();
    if ns < 0 {
        out.push('-');
    }
    for (unit, name) in [
        (3_600_000_000_000u64, "h"),
        (60_000_000_000, "m"),
        (1_000_000_000, "s"),
        (1_000_000, "ms"),
        (1_000, "us"),
        (1, "ns"),
    ] {
        let q = v / unit;
        if q > 0 {
            out += &format!("{q}{name}");
            v %= unit;
        }
    }
    out
}

#[derive(Debug, Clone, Copy, Default)]
pub struct DurationRule {
    pub required: bool,
    pub allow_negative: bool,
    pub whole_seconds: bool,
    pub min_ns: Option<i64>,
    pub max_ns: Option<i64>,
}

/// `Validation::ParseDurationNs`.
pub fn parse_duration_ns(text: &str) -> Option<i64> {
    crate::dnstunnel::parse_duration_ns(text)
}

pub fn duration_rule(text: &str, rule: DurationRule) -> Check {
    let t = text.trim();
    if t.is_empty() {
        return empty(if rule.required {
            Empty::Required
        } else {
            Empty::Allowed
        });
    }
    let Some(ns) = parse_duration_ns(t) else {
        let bare = match t.find('.') {
            None => t.bytes().all(|c| c.is_ascii_digit()),
            Some(dot) => {
                let all = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit());
                all(&t[..dot]) && all(&t[dot + 1..])
            }
        };
        return Some(if bare {
            format!("Add a unit: write {t}ms or {t}s, not {t}.")
        } else {
            "Not a duration. Use a number followed by a unit (ns, us, ms, s, m, h or d), for example 500ms or 1m30s.".into()
        });
    };
    if !rule.allow_negative && ns < 0 {
        return Some("Must not be negative.".into());
    }
    if rule.whole_seconds && ns % 1_000_000_000 != 0 {
        return Some("Use whole seconds, for example 30s.".into());
    }
    if let Some(min) = rule.min_ns
        && ns < min
    {
        return Some(format!("Must be at least {}.", format_duration(min)));
    }
    if let Some(max) = rule.max_ns
        && ns > max
    {
        return Some(format!("Must be at most {}.", format_duration(max)));
    }
    None
}

/// `Validation::Duration` with the default rule (empty allowed, not negative).
pub fn duration(text: &str) -> Check {
    duration_rule(text, DurationRule::default())
}

pub fn memory_bytes(text: &str, allow_bare_integer: bool, e: Empty) -> Check {
    let t = text.trim();
    if t.is_empty() {
        return empty(e);
    }
    let c = chars(t);
    let whole = || Some("Use a whole number before the unit.".to_owned());
    let too_large = || Some("The number is too large.".to_owned());
    let mut i = 0;
    while i < c.len() && c[i].is_ascii_digit() {
        i += 1;
    }
    if i == c.len() {
        if !allow_bare_integer {
            return Some("Add a unit, for example 8m or 512kb.".into());
        }
        return if parse_int(t).is_some() {
            None
        } else {
            too_large()
        };
    }
    let digit_next = i + 1 < c.len() && c[i + 1].is_ascii_digit();
    if i == 0 {
        if c[0] == '-' && digit_next {
            return Some("Must not be negative.".into());
        }
        if c[0] == '.' && digit_next {
            return whole();
        }
        return Some(
            "Not a size. Use a whole number followed by a unit, for example 8m or 512kb.".into(),
        );
    }
    if (c[i] == '.' || c[i] == ',') && digit_next {
        return whole();
    }
    let digits: String = c[..i].iter().collect();
    let Ok(value) = digits.parse::<u64>() else {
        return too_large();
    };
    let unit: String = c[i..].iter().collect::<String>().trim().to_owned();
    let unit_value: u64 = match unit.to_lowercase().as_str() {
        "b" => 1,
        "k" | "kb" => 1 << 10,
        "m" | "mb" => 1 << 20,
        "g" | "gb" => 1 << 30,
        "t" | "tb" => 1 << 40,
        "p" | "pb" => 1 << 50,
        "e" | "eb" => 1 << 60,
        _ => {
            return Some(format!(
                "Unknown unit \"{}\". Use b, k, kb, m, mb, g or gb.",
                ck::short(&unit)
            ));
        }
    };
    if value > u64::MAX / unit_value {
        return too_large();
    }
    None
}

pub fn ip(text: &str, family: Family, e: Empty) -> Check {
    let t = text.trim();
    if t.is_empty() {
        return empty(e);
    }
    ck::check_ip(ck::parse_ip(&chars(t)), family)
}

pub fn cidr(text: &str, family: Family, allow_bare_ip: bool, e: Empty) -> Check {
    let t = text.trim();
    if t.is_empty() {
        return empty(e);
    }
    if family == Family::Any {
        return ck::cidr(t, allow_bare_ip);
    }
    let c = chars(t);
    let need_prefix =
        || Some("Use an address with a prefix length, for example 10.0.0.0/8 or fd00::/8.".into());
    let Some(slash) = c.iter().rposition(|x| *x == '/') else {
        if allow_bare_ip {
            return ck::check_ip(ck::parse_ip(&c), family);
        }
        return need_prefix();
    };
    let parsed = ck::parse_ip(&c[..slash]);
    if let Some(m) = ck::check_ip(parsed, family) {
        return Some(m);
    }
    ck::cidr(t, allow_bare_ip)
}

pub fn host(text: &str, e: Empty) -> Check {
    if text.trim().is_empty() {
        return empty(e);
    }
    ck::host(text)
}

pub fn host_port(text: &str, port_required: bool, e: Empty) -> Check {
    let t = text.trim();
    if t.is_empty() {
        return empty(e);
    }
    if t.contains("://") {
        return Some("Enter only the host name, without a scheme such as https://.".into());
    }
    let bracket = || {
        Some(
            "Put an IPv6 address in brackets before the port, for example [2001:db8::1]:443."
                .to_owned(),
        )
    };
    let c = chars(t);
    let mut port_text = String::new();
    let mut has_port = false;
    if c[0] == '[' {
        let close = c.iter().position(|x| *x == ']');
        let Some(close) = close.filter(|&cl| ck::parse_ip(&c[1..cl]).0 == IpKind::V6) else {
            return Some(ck::ip_message(Family::V6));
        };
        let rest = &c[close + 1..];
        if !rest.is_empty() {
            if rest[0] != ':' {
                return Some(HOST.into());
            }
            port_text = rest[1..].iter().collect();
            has_port = true;
        }
    } else {
        if ck::parse_ip(&c).0 == IpKind::V6 {
            return if port_required || ck::zone_has_colon(&c) {
                bracket()
            } else {
                None
            };
        }
        let mut host_part: &[char] = &c;
        if let Some(colon) = c.iter().rposition(|x| *x == ':') {
            host_part = &c[..colon];
            port_text = c[colon + 1..].iter().collect();
            has_port = true;
            if host_part.contains(&':') {
                return if ck::ipv6_like(host_part) {
                    bracket()
                } else {
                    Some(HOST.into())
                };
            }
        }
        if host_part.is_empty() {
            return Some(HOST.into());
        }
        if let Some(m) = ck::host(&host_part.iter().collect::<String>()) {
            return Some(m);
        }
    }
    if !has_port {
        return port_required
            .then(|| "Add the port after a colon, for example example.com:443.".into());
    }
    match parse_int(&port_text) {
        Some(v) if (1..=65535).contains(&v) => None,
        _ => Some(PORT.into()),
    }
}

fn base64_char(c: char, url: bool) -> bool {
    c.is_ascii_alphanumeric()
        || if url {
            c == '-' || c == '_'
        } else {
            c == '+' || c == '/'
        }
}

/// Qt's strict base64 decoding (`AbortOnBase64DecodingErrors`): padding optional, trailing bits ignored.
pub(crate) fn decode_base64(t: &str, url: bool) -> Option<Vec<u8>> {
    use base64::Engine;
    use base64::alphabet::{STANDARD, URL_SAFE};
    use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
    let config = GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent);
    let engine = GeneralPurpose::new(if url { &URL_SAFE } else { &STANDARD }, config);
    engine.decode(t).ok()
}

pub fn base64_key(text: &str, bytes: usize, url: bool, padded: bool, e: Empty) -> Check {
    let t = text.trim();
    if t.is_empty() {
        return empty(e);
    }
    let remainder = bytes % 3;
    let data_chars = bytes / 3 * 4 + if remainder > 0 { remainder + 1 } else { 0 };
    let total = data_chars
        + if padded && remainder > 0 {
            3 - remainder
        } else {
            0
        };
    let c = chars(t);
    let mut ok = c.len() == total;
    for (i, ch) in c.iter().enumerate().take(total) {
        if !ok {
            break;
        }
        ok = if i < data_chars {
            base64_char(*ch, url)
        } else {
            *ch == '='
        };
    }
    if ok {
        ok = decode_base64(t, url).is_some_and(|d| d.len() == bytes);
    }
    if ok {
        return None;
    }
    Some(match (url, padded) {
        (true, false) => format!(
            "Must be a {bytes}-byte key in URL-safe base64 without padding ({total} characters)."
        ),
        (true, true) => {
            format!("Must be a {bytes}-byte key in URL-safe base64 ({total} characters).")
        }
        (false, false) => {
            format!("Must be a {bytes}-byte key in base64 without padding ({total} characters).")
        }
        (false, true) => format!("Must be a {bytes}-byte key in base64 ({total} characters)."),
    })
}

pub fn base64(text: &str, e: Empty) -> Check {
    let t = text.trim();
    if t.is_empty() {
        return empty(e);
    }
    let c = chars(t);
    let equals = c.iter().rev().take_while(|x| **x == '=').count();
    let data = c.len() - equals;
    let mut ok = data > 0
        && equals <= 2
        && if equals > 0 {
            c.len().is_multiple_of(4)
        } else {
            c.len() % 4 != 1
        };
    ok = ok && c[..data].iter().all(|x| base64_char(*x, false));
    if ok {
        ok = decode_base64(t, false).is_some_and(|d| !d.is_empty());
    }
    (!ok).then(|| "Not valid base64.".into())
}

pub fn hex(text: &str, min_chars: usize, max_chars: usize, even: bool, e: Empty) -> Check {
    let t = text.trim();
    if t.is_empty() {
        return empty(e);
    }
    let n = t.chars().count();
    if !t.chars().all(|c| c.is_ascii_hexdigit()) {
        return Some("Must be hexadecimal (0-9, a-f).".into());
    }
    if even && n % 2 == 1 {
        return Some("Must have an even number of characters.".into());
    }
    if max_chars > 0 && n > max_chars {
        return Some(format!("Must be at most {max_chars} characters long."));
    }
    if min_chars > 0 && n < min_chars {
        return Some(format!("Must be at least {min_chars} characters long."));
    }
    None
}

/// `validationGofrsUuid`.
fn gofrs_uuid(t: &str) -> bool {
    let b = t.as_bytes();
    let b: &[u8] = match b.len() {
        32 | 36 => b,
        34 | 38 if b[0] == b'{' && b[b.len() - 1] == b'}' => &b[1..b.len() - 1],
        41 | 45 if t.starts_with("urn:uuid:") => &b[9..],
        _ => return false,
    };
    b.iter().enumerate().all(|(i, c)| {
        let dash = b.len() == 36 && matches!(i, 8 | 13 | 18 | 23);
        if dash {
            *c == b'-'
        } else {
            c.is_ascii_hexdigit()
        }
    })
}

pub fn uuid(text: &str, e: Empty) -> Check {
    let t = text.trim();
    if t.is_empty() {
        return empty(e);
    }
    (!gofrs_uuid(t))
        .then(|| "Must be a UUID, for example 123e4567-e89b-12d3-a456-426614174000.".into())
}

pub fn one_of_cs(text: &str, allowed: &[&str], e: Empty, case_sensitive: bool) -> Check {
    let t = text.trim();
    if t.is_empty() {
        return empty(e);
    }
    let found = allowed.iter().any(|a| {
        if case_sensitive {
            *a == t
        } else {
            a.to_lowercase() == t.to_lowercase()
        }
    });
    if found {
        return None;
    }
    let mut shown: Vec<&str> = Vec::new();
    for value in allowed.iter().filter(|v| !v.is_empty()) {
        if shown.len() == 12 {
            shown.push("\u{2026}");
            break;
        }
        shown.push(value);
    }
    Some(format!(
        "Unknown value \"{}\". Use one of: {}.",
        ck::short(t),
        shown.join(", ")
    ))
}

pub fn one_of(text: &str, allowed: &[&str]) -> Check {
    one_of_cs(text, allowed, Empty::Allowed, true)
}

pub fn http_token(text: &str, e: Empty) -> Check {
    let t = text.trim();
    if t.is_empty() {
        return empty(e);
    }
    let ok = t
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c));
    (!ok).then(|| "Must not contain spaces or special characters.".into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Split {
    Comma,
    Newline,
    CommaOrNewline,
    Whitespace,
}

/// `Validation::Items`: trimmed, empty items dropped.
pub fn items(text: &str, split: Split) -> Vec<String> {
    let parts: Vec<String> = match split {
        Split::Comma => text.split(',').map(str::to_owned).collect(),
        Split::Newline => text.split('\n').map(str::to_owned).collect(),
        Split::CommaOrNewline => text
            .replace('\n', ",")
            .split(',')
            .map(str::to_owned)
            .collect(),
        Split::Whitespace => text.split_whitespace().map(str::to_owned).collect(),
    };
    parts
        .into_iter()
        .map(|p| p.trim().to_owned())
        .filter(|p| !p.is_empty())
        .collect()
}

/// `Validation::EachItem`: the first bad item, numbered.
pub fn each_item(
    text: &str,
    split: Split,
    rule: impl Fn(&str) -> Check,
    e: Empty,
    echo: bool,
) -> Check {
    let list = items(text, split);
    if list.is_empty() {
        return empty(e);
    }
    for (i, item) in list.iter().enumerate() {
        if let Some(message) = rule(item) {
            return Some(if echo {
                format!("Item {} (\"{}\"): {message}", i + 1, ck::short(item))
            } else {
                format!("Item {}: {message}", i + 1)
            });
        }
    }
    None
}

/// `validationUrlPort`: the port text of a `scheme://host:port` URL, empty when it names none.
fn url_port(t: &str) -> Option<String> {
    let c: Vec<char> = t.chars().collect();
    let sep = t.find("://").map(|b| t[..b].chars().count())?;
    let scheme_char = |x: char| x.is_ascii_alphanumeric() || matches!(x, '+' | '-' | '.');
    if sep == 0 || !c[0].is_ascii_alphabetic() || !c[..sep].iter().all(|x| scheme_char(*x)) {
        return None;
    }
    let mut end = sep + 3;
    while end < c.len() && !matches!(c[end], '/' | '?' | '#') {
        end += 1;
    }
    let mut host: &[char] = &c[sep + 3..end];
    if let Some(at) = host.iter().rposition(|x| *x == '@') {
        host = &host[at + 1..];
    }
    if host.first() == Some(&'[') {
        let close = host.iter().position(|x| *x == ']')?;
        if close + 1 >= host.len() || host[close + 1] != ':' {
            return None;
        }
        return Some(host[close + 2..].iter().collect());
    }
    let colon = host.iter().rposition(|x| *x == ':')?;
    Some(host[colon + 1..].iter().collect())
}

/// `QUrl(t, QUrl::TolerantMode).scheme()`.
fn url_scheme(t: &str) -> String {
    let Some(colon) = t.find(':') else {
        return String::new();
    };
    let scheme = &t[..colon];
    let ok = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    if ok { scheme.to_owned() } else { String::new() }
}

/// `Validation::Url`.
pub fn url(text: &str, schemes: &[&str], e: Empty) -> Check {
    let t = text.trim();
    if t.is_empty() {
        return empty(e);
    }
    if t.chars().any(char::is_whitespace) {
        return Some("Must not contain spaces.".into());
    }
    let scheme = url_scheme(t);
    if !schemes.is_empty() && !schemes.iter().any(|s| s.eq_ignore_ascii_case(&scheme)) {
        let shown: Vec<String> = schemes
            .iter()
            .map(|s| format!("{}://", s.to_lowercase()))
            .collect();
        let list = if shown.len() == 1 {
            shown[0].clone()
        } else {
            format!(
                "{} or {}",
                shown[..shown.len() - 1].join(", "),
                shown[shown.len() - 1]
            )
        };
        return Some(format!("Must be a URL starting with {list}."));
    }
    if let Some(port) = url_port(t).filter(|p| !p.is_empty()) {
        match parse_int(&port) {
            Some(v) if (1..=65535).contains(&v) => {}
            _ => return Some(PORT.into()),
        }
    }
    let valid = url::Url::parse(t).is_ok_and(|u| u.host_str().is_some_and(|h| !h.is_empty()));
    if !valid || scheme.is_empty() {
        return Some("Not a valid URL.".into());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages() {
        assert_eq!(port("70000", Empty::Required).as_deref(), Some(PORT));
        assert_eq!(
            base64_key("short", 16, false, true, Empty::Required).as_deref(),
            Some("Must be a 16-byte key in base64 (24 characters).")
        );
        assert_eq!(
            each_item(
                "1000-900,x",
                Split::Comma,
                |t| port(t, Empty::Required),
                Empty::Allowed,
                true
            )
            .as_deref(),
            Some("Item 1 (\"1000-900\"): Must be a port number from 1 to 65535.")
        );
        assert_eq!(
            duration("5").as_deref(),
            Some("Add a unit: write 5ms or 5s, not 5.")
        );
        assert!(uuid("123e4567-e89b-12d3-a456-426614174000", Empty::Required).is_none());
        assert_eq!(
            int_or_range("10-5", 0, 100, Empty::Allowed, false).as_deref(),
            Some("The range starts after it ends; put the smaller number first.")
        );
        assert_eq!(
            memory_bytes("8x", true, Empty::Allowed).as_deref(),
            Some("Unknown unit \"x\". Use b, k, kb, m, mb, g or gb.")
        );
        assert_eq!(
            host_port("example.com", true, Empty::Required).as_deref(),
            Some("Add the port after a colon, for example example.com:443.")
        );
    }
}
