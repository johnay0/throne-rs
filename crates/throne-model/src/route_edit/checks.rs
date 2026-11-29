//! The `Validation::*` rules routing rules use, with 1.4.5's messages (`src/global/Validation.cpp`).
//! `None` is fine, `Some(message)` a problem.

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Family {
    Any,
    V4,
    V6,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum IpKind {
    Invalid,
    V4,
    V6,
}

pub(crate) fn all_digits(s: &[char]) -> bool {
    !s.is_empty() && s.iter().all(char::is_ascii_digit)
}

fn hex_value(c: char) -> Option<u32> {
    c.to_digit(16)
}

/// Go netip `parseIPv4Fields`.
fn ipv4_fields(s: &[char]) -> bool {
    let (mut val, mut pos, mut dig_len) = (0u32, 0, 0);
    for (i, c) in s.iter().enumerate() {
        if c.is_ascii_digit() {
            if dig_len == 1 && val == 0 {
                return false;
            }
            val = val * 10 + c.to_digit(10).unwrap_or(0);
            dig_len += 1;
            if val > 255 {
                return false;
            }
        } else if *c == '.' {
            if i == 0 || i == s.len() - 1 || s[i - 1] == '.' {
                return false;
            }
            if pos == 3 {
                return false;
            }
            pos += 1;
            val = 0;
            dig_len = 0;
        } else {
            return false;
        }
    }
    pos == 3
}

/// Go netip `parseIPv6`; `Some(zoned)` when valid.
fn ipv6(input: &[char]) -> Option<bool> {
    let mut s = input;
    let mut zoned = false;
    if let Some(pct) = s.iter().position(|c| *c == '%') {
        if pct == s.len() - 1 {
            return None;
        }
        zoned = true;
        s = &s[..pct];
    }
    let n = s.len();
    let mut p = 0;
    let mut ellipsis: i32 = -1;
    if n >= 2 && s[0] == ':' && s[1] == ':' {
        ellipsis = 0;
        p = 2;
        if p == n {
            return Some(zoned);
        }
    }
    let mut i: i32 = 0;
    while i < 16 {
        let mut off = 0;
        let mut acc: u32 = 0;
        while p + off < n {
            let Some(v) = hex_value(s[p + off]) else {
                break;
            };
            acc = (acc << 4) + v;
            if off > 3 || acc > 0xFFFF {
                return None;
            }
            off += 1;
        }
        if off == 0 {
            return None;
        }
        if p + off < n && s[p + off] == '.' {
            if ellipsis < 0 && i != 12 {
                return None;
            }
            if i + 4 > 16 {
                return None;
            }
            if !ipv4_fields(&s[p..]) {
                return None;
            }
            p = n;
            i += 4;
            break;
        }
        i += 2;
        p += off;
        if p == n {
            break;
        }
        if s[p] != ':' || p + 1 == n {
            return None;
        }
        p += 1;
        if s[p] == ':' {
            if ellipsis >= 0 {
                return None;
            }
            ellipsis = i;
            p += 1;
            if p == n {
                break;
            }
        }
    }
    if p != n {
        return None;
    }
    let ok = if i < 16 { ellipsis >= 0 } else { ellipsis < 0 };
    ok.then_some(zoned)
}

/// `validationParseIp`: Go netip.ParseAddr dispatches on the first '.' or ':'.
pub(crate) fn parse_ip(s: &[char]) -> (IpKind, bool) {
    for c in s {
        match c {
            '.' => {
                return (
                    if ipv4_fields(s) {
                        IpKind::V4
                    } else {
                        IpKind::Invalid
                    },
                    false,
                );
            }
            ':' => {
                return match ipv6(s) {
                    Some(zoned) => (IpKind::V6, zoned),
                    None => (IpKind::Invalid, false),
                };
            }
            '%' => break,
            _ => {}
        }
    }
    (IpKind::Invalid, false)
}

pub(crate) fn ip_message(family: Family) -> String {
    match family {
        Family::V4 => {
            "Not a valid IPv4 address (four numbers from 0 to 255 separated by dots).".into()
        }
        Family::V6 => "Not a valid IPv6 address.".into(),
        Family::Any => "Not a valid IP address.".into(),
    }
}

pub(crate) fn check_ip(ip: (IpKind, bool), family: Family) -> Option<String> {
    if ip.0 == IpKind::Invalid
        || (family == Family::V4 && ip.0 != IpKind::V4)
        || (family == Family::V6 && ip.0 != IpKind::V6)
    {
        return Some(ip_message(family));
    }
    if ip.1 {
        return Some("An IPv6 zone (the part starting with %) is not allowed here.".into());
    }
    None
}

const HOST_MESSAGE: &str = "Not a valid host name or IP address.";
const PORT_MESSAGE: &str = "Must be a port number from 1 to 65535.";

fn chars(text: &str) -> Vec<char> {
    text.trim().chars().collect()
}

/// `Validation::Ip` (any family, required).
pub(crate) fn ip(text: &str) -> Option<String> {
    let t = chars(text);
    if t.is_empty() {
        return Some("This field is required.".into());
    }
    check_ip(parse_ip(&t), Family::Any)
}

/// `Validation::Cidr` (any family, required).
pub(crate) fn cidr(text: &str, allow_bare_ip: bool) -> Option<String> {
    let t = chars(text);
    if t.is_empty() {
        return Some("This field is required.".into());
    }
    let need_prefix =
        || Some("Use an address with a prefix length, for example 10.0.0.0/8 or fd00::/8.".into());
    let Some(slash) = t.iter().rposition(|c| *c == '/') else {
        if allow_bare_ip {
            return check_ip(parse_ip(&t), Family::Any);
        }
        return need_prefix();
    };
    let ip = parse_ip(&t[..slash]);
    if let Some(message) = check_ip(ip, Family::Any) {
        return Some(message);
    }
    let bits = &t[slash + 1..];
    if bits.contains(&'.') {
        return Some("Use a prefix length instead of a netmask, for example 10.0.0.0/8.".into());
    }
    if !all_digits(bits) {
        return need_prefix();
    }
    if bits.len() > 1 && bits[0] == '0' {
        return Some("Write the prefix length without leading zeros.".into());
    }
    let max_bits = if ip.0 == IpKind::V4 { 32 } else { 128 };
    if bits.len() > 3
        || bits
            .iter()
            .collect::<String>()
            .parse::<u32>()
            .unwrap_or(u32::MAX)
            > max_bits
    {
        return Some(format!("The prefix length must be from 0 to {max_bits}."));
    }
    None
}

fn hex_or(c: char, extra: &[char]) -> bool {
    c.is_ascii_hexdigit() || extra.contains(&c)
}

/// `validationZoneHasColon`.
pub(crate) fn zone_has_colon(s: &[char]) -> bool {
    s.iter()
        .position(|c| *c == '%')
        .is_some_and(|pct| s[pct + 1..].contains(&':'))
}

/// `validationIpv6Like`.
pub(crate) fn ipv6_like(s: &[char]) -> bool {
    let address = match s.iter().position(|c| *c == '%') {
        Some(pct) => &s[..pct],
        None => s,
    };
    let colon = address.iter().position(|c| *c == ':');
    let dot = address.iter().position(|c| *c == '.');
    match (colon, dot) {
        (None, _) => false,
        (Some(c), Some(d)) if d < c => false,
        _ => address.iter().all(|c| hex_or(*c, &[':', '.'])),
    }
}

/// `QUrl::toAce`: empty when the name cannot be converted.
fn to_ace(t: &str) -> String {
    if t.is_ascii() {
        return t.to_ascii_lowercase();
    }
    idna::domain_to_ascii(t).unwrap_or_default()
}

/// `Validation::Host` (required).
pub(crate) fn host(text: &str) -> Option<String> {
    let t = chars(text);
    if t.is_empty() {
        return Some("This field is required.".into());
    }
    let s: String = t.iter().collect();
    if s.contains("://") {
        return Some("Enter only the host name, without a scheme such as https://.".into());
    }
    if t.iter().any(|c| c.is_whitespace()) {
        return Some("Must not contain spaces.".into());
    }
    if t.iter().any(|c| matches!(c, '/' | '?' | '#' | '@')) {
        return Some("Enter only the host name, without a path or user name.".into());
    }
    let port_message = || Some("Enter the port in its own field.".to_owned());
    if t[0] == '[' {
        let Some(close) = t.iter().position(|c| *c == ']') else {
            return Some(HOST_MESSAGE.into());
        };
        if parse_ip(&t[1..close]).0 != IpKind::V6 {
            return Some(HOST_MESSAGE.into());
        }
        let rest = &t[close + 1..];
        if rest.is_empty() {
            return None;
        }
        if rest[0] == ':' && all_digits(&rest[1..]) {
            return port_message();
        }
        return Some(HOST_MESSAGE.into());
    }
    if parse_ip(&t).0 != IpKind::Invalid {
        if !zone_has_colon(&t) {
            return None;
        }
        let last = t.iter().rposition(|c| *c == ':').unwrap_or(0);
        return if all_digits(&t[last + 1..]) {
            port_message()
        } else {
            Some(ip_message(Family::V6))
        };
    }
    if let Some(colon) = t.iter().rposition(|c| *c == ':') {
        if t.iter().position(|c| *c == ':') != Some(colon) {
            return Some(if ipv6_like(&t) {
                ip_message(Family::V6)
            } else {
                HOST_MESSAGE.into()
            });
        }
        if all_digits(&t[colon + 1..]) {
            return port_message();
        }
        return Some(HOST_MESSAGE.into());
    }
    if t.iter().all(|c| c.is_ascii_digit() || *c == '.') {
        return Some(ip_message(Family::V4));
    }
    let ace = to_ace(&s);
    let name = ace.strip_suffix('.').unwrap_or(&ace);
    if name.is_empty() || name.len() > 253 {
        return Some(HOST_MESSAGE.into());
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return Some(HOST_MESSAGE.into());
        }
        if !label
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            return Some(HOST_MESSAGE.into());
        }
    }
    None
}

/// `validationParseInt`.
fn parse_int(s: &[char]) -> Option<i64> {
    let text: String = s.iter().collect();
    let digits = text.strip_prefix('-').unwrap_or(&text);
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// `Validation::Port` (required).
pub(crate) fn port(text: &str) -> Option<String> {
    let t = chars(text);
    if t.is_empty() {
        return Some("This field is required.".into());
    }
    match parse_int(&t) {
        Some(v) if (1..=65535).contains(&v) => None,
        _ => Some(PORT_MESSAGE.into()),
    }
}

/// `validationParseUint16`: decimal digits only, leading zeros allowed.
pub(crate) fn parse_u16(s: &[char]) -> Option<u32> {
    if !all_digits(s) {
        return None;
    }
    let mut i = 0;
    while i < s.len() - 1 && s[i] == '0' {
        i += 1;
    }
    let s = &s[i..];
    if s.len() > 5 {
        return None;
    }
    let v: u32 = s.iter().collect::<String>().parse().ok()?;
    (v <= 65535).then_some(v)
}

/// `Validation::PortRange` in the routing rules' style: `a:b`, open ends allowed, no single port.
pub(crate) fn port_range(text: &str, check_order: bool) -> Option<String> {
    let t = chars(text);
    if t.is_empty() {
        return None;
    }
    let format = || Some("Use a range like 20000:30000.".to_owned());
    let too_large = || Some("Ports must be at most 65535.".to_owned());
    let Some(at) = t.iter().position(|c| *c == ':') else {
        if parse_u16(&t).is_some() {
            let s: String = t.iter().collect();
            return Some(format!("\"{s}\" is a single port; write it as {s}:{s}."));
        }
        return if all_digits(&t) {
            too_large()
        } else {
            format()
        };
    };
    let (left, right) = (&t[..at], &t[at + 1..]);
    let mut start = 0;
    let mut end = 65535;
    for (side, value) in [(left, &mut start), (right, &mut end)] {
        if side.is_empty() {
            continue;
        }
        match parse_u16(side) {
            Some(v) => *value = v,
            None => {
                return if all_digits(side) {
                    too_large()
                } else {
                    format()
                };
            }
        }
    }
    if check_order && start > end {
        return Some("The range starts after it ends, so it matches nothing.".into());
    }
    None
}

/// `Validation::PortRangeOrder`.
pub(crate) fn port_range_order(text: &str) -> Option<String> {
    if port_range(text, false).is_some() {
        return None;
    }
    port_range(text, true)
}

/// `Validation::Duration` with the default rule (empty allowed, not negative).
pub(crate) fn duration(text: &str) -> Option<String> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    match crate::dnstunnel::parse_duration_ns(t) {
        None => {
            let c: Vec<char> = t.chars().collect();
            let bare = match c.iter().position(|x| *x == '.') {
                None => all_digits(&c),
                Some(dot) => all_digits(&c[..dot]) && all_digits(&c[dot + 1..]),
            };
            Some(if bare {
                format!("Add a unit: write {t}ms or {t}s, not {t}.")
            } else {
                "Not a duration. Use a number followed by a unit (ns, us, ms, s, m, h or d), for example 500ms or 1m30s.".into()
            })
        }
        Some(ns) if ns < 0 => Some("Must not be negative.".into()),
        Some(_) => None,
    }
}

/// `validationShort`.
pub(crate) fn short(text: &str) -> String {
    if text.chars().count() > 40 {
        text.chars().take(40).collect::<String>() + "\u{2026}"
    } else {
        text.to_owned()
    }
}

/// `Validation::OneOf` (empty allowed, case-sensitive).
pub(crate) fn one_of(text: &str, allowed: &[&str]) -> Option<String> {
    let t = text.trim();
    if t.is_empty() || allowed.contains(&t) {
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
        short(t),
        shown.join(", ")
    ))
}

/// `routeRuleHasPortSuffix`: "host:1234", not an IPv6 address.
pub(crate) fn has_port_suffix(text: &str) -> bool {
    let c: Vec<char> = text.chars().collect();
    match (
        c.iter().rposition(|x| *x == ':'),
        c.iter().position(|x| *x == ':'),
    ) {
        (Some(last), Some(first)) => last > 0 && first == last && all_digits(&c[last + 1..]),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages() {
        assert_eq!(cidr("10.0.0.0/8", true), None);
        assert_eq!(cidr("10.0.0.1", true), None);
        assert_eq!(
            cidr("10.0.0.0/33", true),
            Some("The prefix length must be from 0 to 32.".into())
        );
        assert_eq!(
            cidr("10.0.0.0/255.0.0.0", true),
            Some("Use a prefix length instead of a netmask, for example 10.0.0.0/8.".into())
        );
        assert_eq!(cidr("fd00::/8", true), None);
        assert_eq!(cidr("nope", true), Some("Not a valid IP address.".into()));
        assert_eq!(host("example.com"), None);
        assert_eq!(
            host("example.com:443"),
            Some("Enter the port in its own field.".into())
        );
        assert_eq!(host("1.2.3"), Some(ip_message(Family::V4)));
        assert_eq!(port_range("1000:2000", false), None);
        assert_eq!(port_range(":2000", false), None);
        assert_eq!(
            port_range("1000", false),
            Some("\"1000\" is a single port; write it as 1000:1000.".into())
        );
        assert_eq!(
            port_range_order("3000:2000"),
            Some("The range starts after it ends, so it matches nothing.".into())
        );
        assert_eq!(
            duration("300"),
            Some("Add a unit: write 300ms or 300s, not 300.".into())
        );
        assert_eq!(duration("300ms"), None);
        assert_eq!(
            one_of("x", &["", "4", "6"]),
            Some("Unknown value \"x\". Use one of: 4, 6.".into())
        );
        assert!(has_port_suffix("1.2.3.4:80"));
        assert!(!has_port_suffix("::1"));
    }
}
