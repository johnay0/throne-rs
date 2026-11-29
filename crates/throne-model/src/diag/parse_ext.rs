//! The `ParseDiag` reports of `ParseFromLink` and `ParseFromJson` (importing) for the types of
//! [`super::validate_ext`], in 1.4.5's order. As in [`super::parse`], the parsers decide what is kept.

use serde_json::{Map, Value};

use super::parse::{dial_link, json_string_list, obj, quic_json, quic_link, s, tls_json, tls_link};
use super::rules::{self as v, Check, Empty, Split};
use super::validate_ext::{
    HYSTERIA_BBR_PROFILES, MIERU_MULTIPLEXING_LEVELS, hysteria_gecko_sizes, hysteria_obfs_type,
    mieru_port_range, mieru_traffic_pattern, wireguard_keepalive, wireguard_reserved,
};
use super::{accept_optional, error, warn};
use crate::route_edit::checks::Family;
use crate::tls::LinkQuery;

type Obj = Map<String, Value>;

const INT_MAX: i64 = i32::MAX as i64;

/// `xKeep`: an optional value that is dropped with a warning when `rule` refuses it.
fn keep(field: &str, value: &str, rule: Check) -> bool {
    accept_optional(field, rule, value)
}

/// Whether `QUrl` would call `link` valid (an invalid port counts as valid where `allow_bad_port`).
fn url_valid(link: &str, allow_bad_port: bool) -> bool {
    match crate::links2::QtUrl::parse(link) {
        Ok(u) => allow_bad_port || u.bad_port.is_none(),
        Err(_) => false,
    }
}

/// `Validation::Cidr` with the defaults.
pub(crate) fn cidr(text: &str) -> Check {
    v::cidr(text, Family::Any, false, Empty::Required)
}

// ---- Hysteria ---------------------------------------------------------------------------------------

/// `hysteriaBandwidth`: what `clashBandwidthToMbps` cannot read is reported unless it is 0.
pub(crate) fn hysteria_bandwidth(field: &str, text: &str) {
    if crate::clash::bandwidth_mbps(text) == 0 && v::to_int(text) != Some(0) {
        warn(
            field,
            "Not a bandwidth such as 100 Mbps or 50 MB/s, so it was ignored.",
            text,
        );
    }
}

/// `hysteriaDropBadGeckoSizes`.
fn gecko_sizes(min: i64, max: i64) {
    accept_optional(
        "obfs.min_packet_size",
        hysteria_gecko_sizes(min, max),
        &format!("{min}/{max}"),
    );
}

/// `QString::toInt`: digits with an optional sign, else 0.
fn qt_to_int(text: &str) -> i64 {
    text.trim()
        .parse::<i64>()
        .ok()
        .filter(|x| i32::try_from(*x).is_ok())
        .unwrap_or(0)
}

/// `hysteria::ParseFromLink`.
fn hysteria_link(link: &str, q: &LinkQuery, scheme: &str) {
    if !url_valid(link, true) {
        return;
    }
    dial_link(q);
    if scheme == "hysteria" {
        if q.has("protocol") {
            let t = q.value("protocol");
            if !t.trim().is_empty() && !t.trim().eq_ignore_ascii_case("udp") {
                error(
                    "protocol",
                    "Only the udp protocol is supported, so this server cannot be reached.",
                    &t,
                );
            }
        }
    } else {
        let obfs_type = if let Some(t) = q.get("obfs") {
            hysteria_obfs_type(&t)
        } else if q.has("min_packet_size") || q.has("max_packet_size") {
            "gecko".to_owned()
        } else {
            "salamander".to_owned()
        };
        let mut sizes = [0i64; 2];
        for (n, key) in ["min_packet_size", "max_packet_size"].iter().enumerate() {
            if !q.has(key) {
                continue;
            }
            let value = q.value(key).trim().to_owned();
            if keep(key, &value, v::int(&value, 0, 2048, Empty::Allowed)) {
                sizes[n] = qt_to_int(&value);
            }
        }
        if obfs_type == "gecko" {
            gecko_sizes(sizes[0], sizes[1]);
        }
        if q.has("hop_interval_max") {
            let value = q.value("hop_interval_max").trim().to_owned();
            keep("hop_interval_max", &value, v::duration(&value));
        }
        if q.has("bbr_profile") {
            let value = q.value("bbr_profile").trim().to_owned();
            keep(
                "bbr_profile",
                &value,
                v::one_of(&value, HYSTERIA_BBR_PROFILES),
            );
        }
    }
    for key in ["upmbps", "downmbps"] {
        if let Some(text) = q.full(key) {
            hysteria_bandwidth(key, &text);
        }
    }
    if q.has("hop_interval") {
        let value = q.value("hop_interval").trim().to_owned();
        keep("hop_interval", &value, v::duration(&value));
    }
    tls_link(q, scheme, false);
    if let Some(pins) = q.full("pinSHA256") {
        for pin in pins.split(',').filter(|p| !p.is_empty()) {
            let pin = pin.trim();
            let hex: String = pin.chars().filter(|c| *c != ':' && *c != '-').collect();
            let ok = v::hex(&hex, 64, 64, true, Empty::Required).is_none()
                || v::base64_key(pin, 32, false, true, Empty::Required).is_none()
                || v::base64_key(pin, 32, false, false, Empty::Required).is_none();
            if !ok {
                error(
                    "pinSHA256",
                    "The certificate pin must be a SHA-256 hash in hex (64 characters) or base64 (44 characters).",
                    pin,
                );
            }
        }
    }
    quic_link(q);
}

/// `QString::number(double)`: up to six significant digits.
fn qt_number(f: f64) -> String {
    if f.fract() == 0.0 && f.abs() < 1e15 {
        return format!("{}", f as i64);
    }
    let text = format!("{f:.6}");
    let trimmed = text.trim_end_matches('0').trim_end_matches('.');
    trimmed.to_owned()
}

/// `QJsonValue::toInt()`: an integral number, else 0.
fn json_int(value: Option<&Value>) -> i64 {
    match value.and_then(Value::as_f64) {
        Some(f) if f.fract() == 0.0 && f.abs() <= INT_MAX as f64 => f as i64,
        _ => 0,
    }
}

/// `hysteria::ParseFromJson` (importing).
fn hysteria_json(kind: &str, o: &Obj) {
    if o.contains_key("server_ports") {
        json_string_list(o, "server_ports", "server_ports");
    }
    if o.contains_key("hop_interval") {
        let value = s(o, "hop_interval").trim();
        keep("hop_interval", value, v::duration(value));
    }
    if kind == "hysteria" {
        for key in ["up", "down"] {
            let Some(value) = o.get(key) else {
                continue;
            };
            if crate::singbox::json_speed_mbps(value).is_none() {
                let shown = match value {
                    Value::String(t) => t.clone(),
                    other => qt_number(other.as_f64().unwrap_or(0.0)),
                };
                warn(
                    key,
                    "Not a speed such as 100 Mbps or 12 MBps, so it was ignored.",
                    &shown,
                );
            }
        }
    } else {
        if o.contains_key("obfs") {
            let ob = obj(o, "obfs");
            let obfs_type = if ob.contains_key("type") {
                hysteria_obfs_type(s(&ob, "type"))
            } else {
                "salamander".to_owned()
            };
            let mut sizes = [0i64; 2];
            for (n, key) in ["min_packet_size", "max_packet_size"].iter().enumerate() {
                if !ob.contains_key(*key) {
                    continue;
                }
                let value = json_int(ob.get(*key));
                let text = value.to_string();
                if keep(
                    &format!("obfs.{key}"),
                    &text,
                    v::int(&text, 0, 2048, Empty::Allowed),
                ) {
                    sizes[n] = value;
                }
            }
            if obfs_type == "gecko" {
                gecko_sizes(sizes[0], sizes[1]);
            }
        }
        if o.contains_key("hop_interval_max") {
            let value = s(o, "hop_interval_max").trim();
            keep("hop_interval_max", value, v::duration(value));
        }
        if o.contains_key("bbr_profile") {
            let value = s(o, "bbr_profile").trim();
            keep(
                "bbr_profile",
                value,
                v::one_of(value, HYSTERIA_BBR_PROFILES),
            );
        }
    }
    if o.contains_key("tls") {
        tls_json(&obj(o, "tls"), false);
    }
    quic_json(o);
}

// ---- WireGuard --------------------------------------------------------------------------------------

/// `wireguardAmneziaInt`: S1-S4 must match the server, so a bad one is an Error.
pub(crate) fn amnezia_int(field: &str, value: &str, max: i64, must_match_server: bool) {
    let message = v::int(value, 0, max, Empty::Allowed);
    if message.is_none() {
        return;
    }
    if must_match_server {
        error(field, message.unwrap_or_default(), value);
    } else {
        accept_optional(field, message, value);
    }
}

fn amnezia_int_limits(key: &str) -> Option<(i64, bool)> {
    match key {
        "jc" | "jmin" | "jmax" => Some((INT_MAX, false)),
        "s1" | "s2" | "s3" | "s4" => Some((65535, true)),
        _ => None,
    }
}

/// `FixAddress` then `wireguardDropBadAddresses`.
fn wireguard_addresses(addresses: &[String]) {
    for a in addresses {
        let t = a.trim();
        if t.is_empty() {
            continue;
        }
        let fixed = if t.contains('/') {
            t.to_owned()
        } else if t.contains(':') {
            format!("{t}/128")
        } else {
            format!("{t}/32")
        };
        accept_optional("address", cidr(&fixed), &fixed);
    }
}

/// `Peer::ParseFromLink`'s reports.
fn peer_link(q: &LinkQuery) {
    if q.has("reserved") {
        let raw = q.full("reserved").unwrap_or_default();
        accept_optional("reserved", wireguard_reserved(&raw).err(), &raw);
    }
    for key in [
        "persistent_keepalive_interval",
        "persistent_keepalive",
        "keepalive",
    ] {
        if !q.has(key) {
            continue;
        }
        let value = q.full(key).unwrap_or_default().trim().to_owned();
        keep(key, &value, wireguard_keepalive(&value));
        break;
    }
}

/// `wireguard::ParseFromLink` (the URL form).
fn wireguard_link(link: &str, q: &LinkQuery) {
    if !url_valid(link, false) {
        return;
    }
    dial_link(q);
    peer_link(q);
    let address = ["local_address", "address", "ip"]
        .iter()
        .find(|k| q.has(k))
        .map(|k| {
            let mut text = q.full(k).unwrap_or_default().replace(' ', "");
            if *k == "local_address" {
                text = text.replace('-', ",");
            }
            text.split(',')
                .filter(|x| !x.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    for key in ["mtu", "workers"] {
        if q.has(key) {
            let value = q.full(key).unwrap_or_default().trim().to_owned();
            keep(key, &value, v::int(&value, 0, INT_MAX, Empty::Allowed));
        }
    }
    if q.has("udp_timeout") {
        let value = q.full("udp_timeout").unwrap_or_default().trim().to_owned();
        keep("udp_timeout", &value, v::duration(&value));
    }
    for key in ["jc", "jmin", "jmax", "s1", "s2", "s3", "s4"] {
        if q.has(key)
            && let Some((max, must)) = amnezia_int_limits(key)
        {
            amnezia_int(key, &q.full(key).unwrap_or_default(), max, must);
        }
    }
    wireguard_addresses(&address);
}

/// `QHostAddress::parseSubnet`: the family (true for IPv6) and prefix length, `None` when invalid.
fn parse_subnet(subnet: &str) -> Option<(bool, u32)> {
    if subnet.is_empty() {
        return None;
    }
    let (net, mask) = match subnet.split_once('/') {
        Some((n, m)) => (n, Some(m)),
        None => (subnet, None),
    };
    let v6 = net.contains(':');
    let mut bits: Option<u32> = None;
    if let Some(m) = mask {
        if !v6 && m.contains('.') {
            let ip: std::net::Ipv4Addr = m.parse().ok()?;
            let value = u32::from(ip);
            let ones = value.leading_ones();
            if value.checked_shl(ones).unwrap_or(0) != 0 {
                return None;
            }
            bits = Some(ones);
        } else {
            bits = Some(m.parse::<u32>().ok()?);
        }
    }
    if v6 {
        let b = bits.unwrap_or(128);
        if b > 128 || net.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        return Some((true, b));
    }
    if bits.is_some_and(|b| b > 32) {
        return None;
    }
    let mut parts: Vec<&str> = net.split('.').collect();
    if parts.len() > 4 {
        return None;
    }
    if parts.last().is_some_and(|p| p.is_empty()) {
        parts.pop();
    }
    for p in &parts {
        if !p.parse::<u32>().is_ok_and(|b| b <= 255) {
            return None;
        }
    }
    Some((false, bits.unwrap_or(8 * parts.len() as u32)))
}

/// `wireguardFullTunnel`.
pub(crate) fn full_tunnel(allowed: &[String]) -> bool {
    let (mut v4, mut v6) = (0.0f64, 0.0f64);
    for cidr in allowed {
        if let Some((six, prefix)) = parse_subnet(cidr) {
            let share = 2f64.powi(-(prefix as i32));
            if six {
                v6 += share;
            } else {
                v4 += share;
            }
        }
    }
    v4 >= 0.5 || v6 >= 0.5
}

const WG_CONF_KEYS: &[&str] = &[
    "privatekey",
    "address",
    "mtu",
    "publickey",
    "presharedkey",
    "preshared_key",
    "psk",
    "persistentkeepalive",
    "persistent_keepalive",
    "endpoint",
    "h1",
    "h2",
    "h3",
    "h4",
    "i1",
    "i2",
    "i3",
    "i4",
    "i5",
    "headerprotectionkey",
    "header_protection_key",
    "contentpaddingaddition",
    "content_padding_addition",
    "rekeyaftertime",
    "rekey_after_time",
    "rekeytimeout",
    "rekey_timeout",
    "rejectaftertime",
    "reject_after_time",
    "keepalivetimeout",
    "keepalive_timeout",
    "maxhandshakeattempts",
    "max_handshake_attempts",
    "randomtrailers",
    "random_trailers",
    "disablecookies",
    "disable_cookies",
    "allowedips",
    // wg-quick's host-side settings: Throne owns DNS and routing.
    "dns",
    "listenport",
    "table",
    "fwmark",
    "saveconfig",
    "preup",
    "postup",
    "predown",
    "postdown",
];

/// `wireguard::ParseFromLink`'s `.conf` branch, with `Parser::wireguardFile`'s missing-key errors for a
/// `file`; whether the parse succeeds.
pub(crate) fn wireguard_conf(text: &str, file: bool) -> bool {
    let (mut peers, mut allowed) = (0, Vec::<String>::new());
    let (mut private_key, mut public_key, mut server) = (false, false, false);
    let mut addresses: Vec<String> = Vec::new();
    for line in text.split('\n') {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        if line == "[Peer]" {
            peers += 1;
            continue;
        }
        if line == "[Interface]" {
            continue;
        }
        let Some((raw_key, value)) = line.split_once('=') else {
            continue;
        };
        let raw_key = raw_key.trim();
        let key = raw_key.to_lowercase();
        let value = value.trim();
        match key.as_str() {
            "privatekey" => private_key = !value.is_empty(),
            "publickey" => public_key = !value.is_empty(),
            "address" => addresses.extend(
                value
                    .replace(' ', "")
                    .split(',')
                    .filter(|x| !x.is_empty())
                    .map(str::to_owned),
            ),
            "mtu" => {
                keep(raw_key, value, v::int(value, 0, INT_MAX, Empty::Allowed));
            }
            "persistentkeepalive" | "persistent_keepalive" => {
                keep(raw_key, value, wireguard_keepalive(value));
            }
            "endpoint" => {
                if let Some(colon) = value.rfind(':') {
                    let port = value[colon + 1..].trim();
                    if let Some(m) = v::port(port, Empty::Required) {
                        error(raw_key, m, value);
                    }
                    let mut host = value[..colon].trim();
                    if host.starts_with('[') && host.ends_with(']') && host.len() >= 2 {
                        host = &host[1..host.len() - 1];
                    }
                    server = !host.is_empty();
                }
            }
            "allowedips" => allowed.extend(
                value
                    .replace(' ', "")
                    .split(',')
                    .filter(|x| !x.is_empty())
                    .map(str::to_owned),
            ),
            k => {
                if let Some((max, must)) = amnezia_int_limits(k) {
                    amnezia_int(raw_key, value, max, must);
                } else if !WG_CONF_KEYS.contains(&k) {
                    warn(raw_key, "Unknown setting, ignored.", "");
                }
            }
        }
    }
    if peers > 1 {
        warn(
            "[Peer]",
            format!("Only the last of the {peers} [Peer] sections is used."),
            "",
        );
    }
    if !allowed.is_empty() && !full_tunnel(&allowed) {
        warn(
            "AllowedIPs",
            "Ignored; Throne sends all traffic of this profile through the tunnel.",
            &allowed.join(", "),
        );
    }
    wireguard_addresses(&addresses);
    if !private_key || !public_key {
        super::fail_parse();
        if !file || super::reported_error() {
            return false;
        }
        if !private_key {
            error(
                "PrivateKey",
                "The [Interface] section has no PrivateKey.",
                "",
            );
        }
        if !public_key {
            error("PublicKey", "The [Peer] section has no PublicKey.", "");
        }
        return false;
    }
    if !server {
        error(
            "Endpoint",
            "The [Peer] section has no Endpoint such as vpn.example.com:51820.",
            "",
        );
        super::fail_parse();
        return false;
    }
    true
}

/// `Peer::ParseFromJson`'s reports.
fn peer_json(p: &Obj) {
    if let Some(value) = p.get("reserved") {
        let (bytes, text): (Vec<i64>, String) = match value {
            Value::String(t) => {
                let decoded = if v::base64_key(t, 3, false, true, Empty::Required).is_none() {
                    super::rules::decode_base64(t, false)
                        .unwrap_or_default()
                        .into_iter()
                        .map(i64::from)
                        .collect()
                } else {
                    Vec::new()
                };
                (decoded, t.clone())
            }
            Value::Array(a) => (a.iter().map(|x| json_int(Some(x))).collect(), String::new()),
            _ => (Vec::new(), String::new()),
        };
        if !bytes.is_empty() || !text.is_empty() {
            let joined = if bytes.is_empty() {
                text
            } else {
                bytes
                    .iter()
                    .map(i64::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            };
            accept_optional("reserved", wireguard_reserved(&joined).err(), &joined);
        }
    }
    if let Some(value) = p.get("persistent_keepalive_interval") {
        let text = match value {
            Value::String(t) => t.clone(),
            other => json_int(Some(other)).to_string(),
        };
        keep(
            "persistent_keepalive_interval",
            &text,
            wireguard_keepalive(&text),
        );
    }
}

/// `wireguard::ParseFromJson` (importing).
fn wireguard_json(o: &Obj) {
    if let Some(Value::Array(peers)) = o.get("peers")
        && !peers.is_empty()
    {
        peer_json(peers[0].as_object().unwrap_or(&Obj::new()));
        if peers.len() > 1 {
            warn(
                "peers",
                format!("Only the first of the {} peers is used.", peers.len()),
                "",
            );
        }
    }
    let mut address = Vec::new();
    if o.contains_key("address") {
        address = json_string_list(o, "address", "address");
    }
    if o.contains_key("udp_timeout") {
        let value = s(o, "udp_timeout").trim();
        keep("udp_timeout", value, v::duration(value));
    }
    wireguard_addresses(&address);
}

// ---- SSH --------------------------------------------------------------------------------------------

/// `sshLinkItems`: each item is base64 without padding, joined by '-'.
fn ssh_link_items(raw: &str, field: &str) {
    for item in raw.split('-').filter(|x| !x.is_empty()) {
        let mut padded = item.to_owned();
        while !padded.len().is_multiple_of(4) {
            padded.push('=');
        }
        let ok = padded
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'='))
            && super::rules::decode_base64(&padded, false).is_some_and(|d| !d.is_empty());
        if !ok {
            warn(
                field,
                "An entry that is not valid base64 was ignored.",
                item,
            );
        }
    }
}

// ---- Naive ------------------------------------------------------------------------------------------

/// `parseExtraHeaders`' reports.
fn naive_extra_headers(q: &LinkQuery) {
    let raw = q.raw("extra-headers").unwrap_or_default().replace('+', " ");
    let text = percent_encoding::percent_decode_str(&raw)
        .decode_utf8_lossy()
        .into_owned();
    for line in text.split('\n').filter(|l| !l.is_empty()) {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let name = match line.find(':') {
            Some(c) if c > 0 => line[..c].trim(),
            _ => "",
        };
        if name.is_empty() && !line.trim().is_empty() {
            warn(
                "extra-headers",
                "A header line without a name and a colon was ignored; write each line as Name: value.",
                "",
            );
        }
    }
}

fn naive_link(link: &str, q: &LinkQuery, scheme: &str) {
    // `escapeUserInfoAts`: QtUrl already splits the userinfo at the last '@'.
    if !url_valid(link, false) {
        return;
    }
    dial_link(q);
    if q.has("insecure-concurrency") {
        let value = q.value("insecure-concurrency").trim().to_owned();
        keep(
            "insecure-concurrency",
            &value,
            v::int(&value, 0, INT_MAX, Empty::Allowed),
        );
    }
    if q.has("extra-headers") {
        naive_extra_headers(q);
    }
    if scheme == "naive+quic" && q.has("congestion_control") {
        let value = crate::singbox::legacy_combo_value(
            &q.value("congestion_control"),
            crate::singbox::NAIVE_CONGESTION_CONTROLS,
        );
        keep(
            "congestion_control",
            &value,
            v::one_of(&value, crate::singbox::NAIVE_CONGESTION_CONTROLS),
        );
    }
}

fn naive_json(o: &Obj) {
    if o.contains_key("quic_congestion_control") {
        let value = crate::singbox::legacy_combo_value(
            s(o, "quic_congestion_control"),
            crate::singbox::NAIVE_CONGESTION_CONTROLS,
        );
        keep(
            "quic_congestion_control",
            &value,
            v::one_of(&value, crate::singbox::NAIVE_CONGESTION_CONTROLS),
        );
    }
    if o.contains_key("tls") {
        tls_json(&crate::singbox::naive_tls(&obj(o, "tls"), true), false);
    }
}

// ---- Mieru ------------------------------------------------------------------------------------------

/// `mieruImportTuning`'s reports.
fn mieru_tuning(multiplexing: &str, traffic_pattern: &str) {
    let multiplexing = multiplexing.trim();
    accept_optional(
        "multiplexing",
        v::one_of(multiplexing, MIERU_MULTIPLEXING_LEVELS),
        multiplexing,
    );
    let mut pattern = traffic_pattern.trim().to_owned();
    if v::base64(&pattern, Empty::Allowed).is_none() {
        while !pattern.len().is_multiple_of(4) {
            pattern.push('=');
        }
    }
    accept_optional("traffic_pattern", mieru_traffic_pattern(&pattern), "");
}

fn mieru_link(link: &str, q: &LinkQuery) {
    let Ok(u) = crate::links2::QtUrl::parse(link) else {
        return;
    };
    if u.bad_port.is_some() || u.host.is_empty() || !link.contains('?') {
        return;
    }
    dial_link(q);
    for port in q.all("port") {
        let port = port.trim();
        if port.is_empty() {
            continue;
        }
        if port.contains('-') {
            accept_optional("port", mieru_port_range(port), port);
        } else {
            accept_optional("port", v::port(port, Empty::Required), port);
        }
    }
    let pattern = if q.has("traffic-pattern") {
        q.full("traffic-pattern").unwrap_or_default()
    } else {
        String::new()
    };
    mieru_tuning(&q.value("multiplexing"), &pattern);
}

// ---- Snell ------------------------------------------------------------------------------------------

/// `supportedVersion`.
fn snell_version(version: i64) -> bool {
    if version == 4 || version == 6 {
        return true;
    }
    error(
        "version",
        "Only Snell versions 4 and 6 are supported.",
        &version.to_string(),
    );
    super::fail_parse();
    false
}

/// `snellImportNetwork`'s report; the network kept.
pub(crate) fn snell_network(raw: &str) -> String {
    let items = v::items(&raw.to_lowercase(), Split::Comma);
    if items.iter().all(|x| x == "tcp" || x == "udp") {
        if items.iter().any(|x| x == "tcp") && items.iter().any(|x| x == "udp") {
            return String::new();
        }
        return items.first().cloned().unwrap_or_default();
    }
    warn(
        "network",
        "Unknown network, so both TCP and UDP are used. Use tcp or udp.",
        raw.trim(),
    );
    String::new()
}

fn snell_link(link: &str, q: &LinkQuery) {
    let Ok(u) = crate::links2::QtUrl::parse(link) else {
        return;
    };
    if u.bad_port.is_some() || u.host.is_empty() {
        return;
    }
    dial_link(q);
    let version = if q.has("version") {
        qt_to_int(&q.value("version"))
    } else {
        4
    };
    if !snell_version(version) {
        return;
    }
    if q.has("network") {
        snell_network(&q.value("network"));
    }
}

fn snell_json(o: &Obj) {
    let version = if o.contains_key("version") {
        json_int(o.get("version"))
    } else {
        4
    };
    if !snell_version(version) {
        return;
    }
    let network = match o.get("network") {
        Some(Value::Array(a)) => snell_network(
            &a.iter()
                .map(|x| x.as_str().unwrap_or_default())
                .collect::<Vec<_>>()
                .join(","),
        ),
        Some(x) => x.as_str().unwrap_or_default().to_owned(),
        None => String::new(),
    };
    snell_network(&network);
}

// ---- MASQUE -----------------------------------------------------------------------------------------

fn masque_json(o: &Obj) {
    if o.contains_key("address") {
        let address = json_string_list(o, "address", "address");
        wireguard_addresses(&address);
    }
    if o.contains_key("http_version") {
        let version = json_int(o.get("http_version")).to_string();
        keep(
            "http_version",
            &version,
            v::one_of(&version, &["0", "2", "3"]),
        );
    }
    if o.contains_key("tls") {
        tls_json(&obj(o, "tls"), true);
    }
    quic_json(o);
}

// ---- TrustTunnel ------------------------------------------------------------------------------------

const TRUSTTUNNEL_CONGESTION: &[&str] = &[
    "",
    "bbr",
    "cubic",
    "reno",
    "bbr_standard",
    "bbr2",
    "bbr_variant",
];

/// `trustTunnelImportCongestion`'s report.
fn trusttunnel_congestion(raw: &str) {
    let value = crate::singbox::legacy_combo_value(raw, TRUSTTUNNEL_CONGESTION);
    accept_optional(
        "quic_congestion_control",
        v::one_of(&value, TRUSTTUNNEL_CONGESTION),
        &value,
    );
}

fn trusttunnel_link(link: &str, q: &LinkQuery, scheme: &str) {
    let Ok(u) = crate::links2::QtUrl::parse(link) else {
        return;
    };
    if u.bad_port.is_some() {
        return;
    }
    // The deep link (`ParseFromDeepLink`) reports its extra addresses itself.
    if u.host.is_empty() && link.contains('?') {
        return;
    }
    dial_link(q);
    if q.has("congestion_control") {
        trusttunnel_congestion(&q.value("congestion_control"));
    }
    tls_link(q, scheme, true);
}

fn trusttunnel_json(o: &Obj) {
    if o.contains_key("quic_congestion_control") {
        trusttunnel_congestion(s(o, "quic_congestion_control"));
    }
    if o.contains_key("tls") {
        tls_json(&obj(o, "tls"), true);
    }
}

// ---- dispatch ---------------------------------------------------------------------------------------

/// `ParseFromLink`'s reports for the types of this module (the `.conf` form of WireGuard aside).
pub(super) fn link(kind: &str, link: &str, q: &LinkQuery, scheme: &str) {
    match kind {
        "hysteria" => hysteria_link(link, q, scheme),
        // The `.conf` form reports through [`wireguard_conf`].
        "wireguard" if !crate::wireguard::has_sections(link) => wireguard_link(link, q),
        "ssh" => {
            if url_valid(link, false) {
                dial_link(q);
                ssh_link_items(&q.value("host_key"), "host_key");
                ssh_link_items(&q.value("host_key_algorithms"), "host_key_algorithms");
            }
        }
        "naive" => naive_link(link, q, scheme),
        "mieru" => mieru_link(link, q),
        "snell" => snell_link(link, q),
        "trusttunnel" => trusttunnel_link(link, q, scheme),
        _ => {}
    }
}

/// `ParseFromJson`'s reports (importing) after the dial fields', for the types of this module.
pub(super) fn json(kind: &str, o: &Obj) {
    match kind {
        "hysteria" | "hysteria2" => hysteria_json(kind, o),
        "wireguard" => wireguard_json(o),
        "naive" => naive_json(o),
        "mieru" => mieru_tuning(s(o, "multiplexing"), s(o, "traffic_pattern")),
        "snell" => snell_json(o),
        "masque" => masque_json(o),
        "trusttunnel" => trusttunnel_json(o),
        _ => {}
    }
}
