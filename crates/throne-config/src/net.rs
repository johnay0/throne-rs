//! Address helpers shared by the DNS and route sections (`generate_dns.cpp`, `generate_route.cpp`,
//! `src/configs/common/utils.cpp`).

use std::net::{IpAddr, Ipv6Addr};

/// `isCanonicalDecimal`: digits only, no leading zero, at most `max_digits`.
pub fn is_canonical_decimal(text: &str, max_digits: usize) -> bool {
    !text.is_empty()
        && text.len() <= max_digits
        && !(text.len() > 1 && text.starts_with('0'))
        && text.bytes().all(|b| b.is_ascii_digit())
}

/// `isCanonicalIPv4`: Go netip's form, so no "10.1" or "010.0.0.1".
pub fn is_canonical_ipv4(text: &str) -> bool {
    let octets: Vec<&str> = text.split('.').collect();
    octets.len() == 4
        && octets
            .iter()
            .all(|o| is_canonical_decimal(o, 3) && o.parse::<u16>().is_ok_and(|v| v <= 255))
}

/// `isIPv6Literal`.
pub fn is_ipv6_literal(text: &str, allow_zone: bool) -> bool {
    if !text.contains(':') || (!allow_zone && text.contains('%')) {
        return false;
    }
    let addr = match text.split_once('%') {
        Some((addr, zone)) if !zone.is_empty() => addr,
        Some(_) => return false,
        None => text,
    };
    addr.parse::<Ipv6Addr>().is_ok()
}

/// `toAceHost`: IDNA for non-ASCII names, each item of a comma list on its own.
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

/// The hostname check `ParseDnsAddress` applies (letters, digits, `_` and inner `-`; labels up to 63;
/// up to 253 characters plus an optional root dot).
pub fn is_hostname(host: &str) -> bool {
    let body = host.strip_suffix('.').unwrap_or(host);
    if body.is_empty() || body.len() > 253 {
        return false;
    }
    body.split('.').all(|label| {
        let b = label.as_bytes();
        !b.is_empty()
            && b.len() <= 63
            && b.iter()
                .all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
            && b[0] != b'-'
            && b[b.len() - 1] != b'-'
    })
}

/// `routeExcludePrefix`: a bare address gets its full length; empty when unparsable.
pub fn route_exclude_prefix(range: &str) -> String {
    let text = range.trim();
    let (addr, bits) = match text.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (text, None),
    };
    let max_bits = if is_canonical_ipv4(addr) {
        32
    } else if is_ipv6_literal(addr, false) {
        128
    } else {
        return String::new();
    };
    match bits {
        None => format!("{addr}/{max_bits}"),
        Some(b) if is_canonical_decimal(b, 3) && b.parse::<u32>().is_ok_and(|v| v <= max_bits) => {
            text.to_owned()
        }
        Some(_) => String::new(),
    }
}

/// `QHostAddress::setAddress` + `toString` with the scope dropped, as `ParsePredefinedDNS` uses it.
pub fn normalize_ip(text: &str) -> Option<String> {
    let bare = text.split_once('%').map_or(text, |(a, _)| a);
    bare.parse::<IpAddr>().ok().map(|ip| ip.to_string())
}

/// `QHostAddress::parseSubnet`: `addr/len` (or an IPv4 dotted netmask); `None` where Qt returns -1.
pub fn qt_parse_subnet(text: &str) -> Option<(IpAddr, u8)> {
    let (addr, mask) = text.trim().split_once('/')?;
    let ip: IpAddr = addr.trim().parse().ok()?;
    let max: u8 = if ip.is_ipv4() { 32 } else { 128 };
    let mask = mask.trim();
    let len = if let Ok(len) = mask.parse::<u8>() {
        (len <= max).then_some(len)?
    } else if ip.is_ipv4() {
        let m: std::net::Ipv4Addr = mask.parse().ok()?;
        let bits = u32::from(m);
        let len = bits.leading_ones();
        (bits.checked_shl(len).unwrap_or(0) == 0).then_some(len as u8)?
    } else {
        return None;
    };
    Some((ip, len))
}

fn in_subnet(addr: IpAddr, net: IpAddr, len: u8) -> bool {
    match (addr, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let mask = if len == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(len))
            };
            u32::from(a) & mask == u32::from(n) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let mask = if len == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(len))
            };
            u128::from(a) & mask == u128::from(n) & mask
        }
        _ => false,
    }
}

/// `prefixesOverlap`.
pub fn prefixes_overlap(lhs: &str, rhs: &str) -> bool {
    let (Some((a, al)), Some((b, bl))) = (qt_parse_subnet(lhs), qt_parse_subnet(rhs)) else {
        return false;
    };
    if a.is_ipv4() != b.is_ipv4() {
        return false;
    }
    if al <= bl {
        in_subnet(b, a, al)
    } else {
        in_subnet(a, b, bl)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes() {
        assert_eq!(route_exclude_prefix("10.0.0.0/8"), "10.0.0.0/8");
        assert_eq!(route_exclude_prefix(" 192.168.1.1 "), "192.168.1.1/32");
        assert_eq!(route_exclude_prefix("fc00::/7"), "fc00::/7");
        assert_eq!(route_exclude_prefix("fe80::1%eth0"), "");
        assert_eq!(route_exclude_prefix("10.0.0.0/33"), "");
        assert_eq!(route_exclude_prefix("10.0.0.0/08"), "");
        assert_eq!(route_exclude_prefix("010.0.0.0/8"), "");
    }

    #[test]
    fn overlaps() {
        assert!(prefixes_overlap("10.0.0.0/8", "10.1.2.0/24"));
        assert!(prefixes_overlap("10.1.2.0/24", "10.0.0.0/8"));
        assert!(!prefixes_overlap("10.0.0.0/8", "192.168.0.0/16"));
        assert!(
            !prefixes_overlap("10.0.0.0/8", "10.1.2.3"),
            "no prefix: Qt refuses it"
        );
        assert!(prefixes_overlap(
            "192.168.0.0/16",
            "192.168.1.0/255.255.255.0"
        ));
        assert!(!prefixes_overlap("fc00::/7", "10.0.0.0/8"));
    }

    #[test]
    fn hosts() {
        assert!(
            is_hostname("dns.google")
                && is_hostname("a_b.example.")
                && !is_hostname("-a.example")
                && !is_hostname("")
        );
        assert_eq!(to_ace_host("bücher.example"), "xn--bcher-kva.example");
        assert!(is_ipv6_literal("fe80::1%eth0", true) && !is_ipv6_literal("fe80::1%eth0", false));
        assert_eq!(normalize_ip("0:0:0:0:0:0:0:1").as_deref(), Some("::1"));
    }
}
