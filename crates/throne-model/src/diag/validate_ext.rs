//! The per-type `Validate` issue lists of the types ported after the first ten: Hysteria, WireGuard, SSH,
//! Naive, Mieru, Snell, MASQUE and TrustTunnel (`src/configs/outbounds/*.cpp`), over the stored bean.

use serde_json::{Map, Value};

use super::rules::{self as v, Check, Empty, PortRangeStyle, Split};
use super::validate::{Out, b, i, list, obj, s, server_name};
use crate::route_edit::checks::Family;

type Obj = Map<String, Value>;

// ---- Hysteria ---------------------------------------------------------------------------------------

const HYSTERIA_MIN_HOP_NS: i64 = 5_000_000_000;
pub(crate) const HYSTERIA_BBR_PROFILES: &[&str] = &["standard", "conservative", "aggressive"];
pub(crate) const HYSTERIA_OBFS_TYPES: &[&str] = &["salamander", "gecko"];

/// `hysteriaRangeStyle`: ':' or '-' ranges with open ends, unordered.
fn hysteria_range_style(item: &str) -> Option<PortRangeStyle> {
    let style = |dash| PortRangeStyle {
        dash,
        allow_single: false,
        allow_open_ends: true,
        check_order: false,
    };
    if item.contains(':') {
        Some(style(false))
    } else if item.contains('-') {
        Some(style(true))
    } else {
        None
    }
}

/// `Checks::HysteriaPortItem`.
pub(crate) fn hysteria_port_item(item: &str) -> Check {
    let t = item.trim();
    if t.is_empty() {
        return None;
    }
    match hysteria_range_style(t) {
        Some(style) => v::port_range(t, style),
        None => v::port(t, Empty::Required),
    }
}

fn hysteria_port_item_order(item: &str) -> Check {
    let t = item.trim();
    hysteria_range_style(t).and_then(|style| v::port_range_order(t, style))
}

fn hop_minimum(hopping: bool, interval: &str) -> Check {
    if !hopping {
        return None;
    }
    match v::parse_duration_ns(interval) {
        Some(ns) if ns > 0 && ns < HYSTERIA_MIN_HOP_NS => {
            Some("Port hopping needs at least 5s between hops, for example 30s.".into())
        }
        _ => None,
    }
}

fn hop_maximum(hopping: bool, interval: &str, interval_max: &str) -> Check {
    if !hopping || interval.trim().is_empty() {
        return None;
    }
    let max = v::parse_duration_ns(interval_max)?;
    if max <= 0 {
        return None;
    }
    let min = v::parse_duration_ns(interval)?;
    if min == 0 {
        return Some(
            "Needs a Hop Interval above 0 as well, for example 30s with a maximum of 60s.".into(),
        );
    }
    (min > max).then(|| "Must not be shorter than Hop Interval.".into())
}

fn hop_maximum_ignored(hopping: bool, interval: &str, interval_max: &str) -> Check {
    if !hopping || !interval.trim().is_empty() {
        return None;
    }
    let max = v::parse_duration_ns(interval_max)?;
    (max > 0).then(|| "Ignored without a Hop Interval; set one as well, for example 30s with a maximum of 60s.".into())
}

/// `Checks::HysteriaGeckoSizes`.
pub(crate) fn hysteria_gecko_sizes(min: i64, max: i64) -> Check {
    if min < 0 || max < 0 || min > 2048 || max > 2048 {
        return Some("Packet sizes must be from 0 to 2048; 0 uses the default.".into());
    }
    let lo = if min == 0 { 512 } else { min };
    let hi = if max == 0 { 1200 } else { max };
    (lo > hi).then(|| "The minimum packet size must not exceed the maximum; 0 means the default, 512 for the minimum and 1200 for the maximum.".into())
}

fn hysteria_auth(auth_type: &str, auth: &str) -> Check {
    if auth_type != "BASE64" || auth.is_empty() {
        return None;
    }
    if auth == auth.trim()
        && auth.len().is_multiple_of(4)
        && v::base64(auth, Empty::Allowed).is_none()
    {
        return None;
    }
    Some(
        "Not valid base64. Choose STRING as the authentication type for a plain-text payload."
            .into(),
    )
}

/// `hysteriaObfsType`.
pub(crate) fn hysteria_obfs_type(raw: &str) -> String {
    let t = raw.trim().to_lowercase();
    if t == "none" || t == "plain" {
        String::new()
    } else {
        t
    }
}

/// `Checks::HysteriaRealm`.
pub fn hysteria_realm(
    url: &str,
    id: &str,
    stun: &[String],
    port_mapping: bool,
    ip_version: i64,
    timeout: &str,
    lifetime: &str,
) -> Check {
    if url.trim().is_empty() || id.trim().is_empty() || stun.is_empty() {
        return Some("Realm needs a URL, an ID and at least one STUN server.".into());
    }
    if let Some(m) = v::url(url, &["http", "https"], Empty::Required) {
        return Some(format!("Realm URL: {m}"));
    }
    let hosts = |t: &str| v::host_port(t, false, Empty::Required);
    if let Some(m) = v::each_item(&stun.join(","), Split::Comma, hosts, Empty::Allowed, true) {
        return Some(format!("STUN Servers: {m}"));
    }
    if port_mapping && ip_version != 6 {
        if let Some(m) = v::duration(timeout) {
            return Some(format!("Mapping Timeout: {m}"));
        }
        if let Some(m) = v::duration(lifetime) {
            return Some(format!("Mapping Lifetime: {m}"));
        }
    }
    None
}

fn hysteria(out: &mut Out, kind: &str, o: &Obj) {
    let realm = kind == "hysteria2" && o.get("realm").is_some_and(Value::is_object);
    let ports = list(o, "server_ports");
    if !realm {
        for (n, raw) in ports.iter().enumerate() {
            let item = raw.trim();
            let numbered = |m: String| Some(format!("Item {} (\"{item}\"): {m}", n + 1));
            if let Some(m) = hysteria_port_item(item) {
                out.err("server_ports", numbered(m), "");
            } else if let Some(m) = hysteria_port_item_order(item) {
                out.warn("server_ports", numbered(m), "");
            }
        }
    }
    let hopping = !realm && !ports.is_empty();
    let interval = s(o, "hop_interval");
    if !realm {
        out.err("hop_interval", v::duration(interval), "");
    }
    out.err("hop_interval", hop_minimum(hopping, interval), "");
    if kind == "hysteria" {
        let (up, down) = (i(o, "up_mbps"), i(o, "down_mbps"));
        if up <= 0 || down <= 0 {
            out.warn("up_mbps", Some("Hysteria v1 needs both Up Mbps and Down Mbps; 10 up and 50 down is used for a missing one. Set your real line speed for the best results.".into()), "");
        }
        let (auth_type, auth) = if o.contains_key("auth_str") {
            ("STRING", s(o, "auth_str"))
        } else if o.contains_key("auth") {
            ("BASE64", s(o, "auth"))
        } else {
            ("", "")
        };
        out.err("auth", hysteria_auth(auth_type, auth), "");
        return;
    }
    let interval_max = s(o, "hop_interval_max");
    if !realm {
        out.err("hop_interval_max", v::duration(interval_max), "");
    }
    out.err(
        "hop_interval_max",
        hop_maximum(hopping, interval, interval_max),
        "",
    );
    out.warn(
        "hop_interval_max",
        hop_maximum_ignored(hopping, interval, interval_max),
        "",
    );
    if realm {
        let r = obj(o, "realm");
        let stun = list(&r, "stun_servers");
        let mapping = obj(&r, "port_mapping");
        out.err(
            "realm",
            hysteria_realm(
                s(&r, "server_url"),
                s(&r, "realm_id"),
                &stun,
                b(&mapping, "enabled"),
                i(&r, "ip_version"),
                s(&mapping, "timeout"),
                s(&mapping, "lifetime"),
            ),
            "",
        );
    }
    let obfs = obj(o, "obfs");
    let obfs_type = if obfs.contains_key("type") {
        hysteria_obfs_type(s(&obfs, "type"))
    } else {
        "salamander".to_owned()
    };
    if !s(&obfs, "password").is_empty() && !obfs_type.trim().is_empty() {
        let t = obfs_type.trim().to_lowercase();
        if let Some(m) = v::one_of(&t, HYSTERIA_OBFS_TYPES) {
            out.err("obfs.type", Some(m), &obfs_type);
        } else if t == "gecko" {
            out.err(
                "obfs.min_packet_size",
                hysteria_gecko_sizes(i(&obfs, "min_packet_size"), i(&obfs, "max_packet_size")),
                "",
            );
        }
    }
}

// ---- WireGuard --------------------------------------------------------------------------------------

const INT_MAX: i64 = i32::MAX as i64;
const UINT32_MAX: i64 = u32::MAX as i64;

/// `Checks::WireguardReserved`: the three bytes, or the problem.
pub(crate) fn wireguard_reserved(text: &str) -> Result<Vec<i64>, String> {
    let t = text.trim();
    if t.is_empty() {
        return Ok(Vec::new());
    }
    let mut values = Vec::new();
    for part in t.replace('-', ",").split(',').filter(|p| !p.is_empty()) {
        match v::to_int(part) {
            Some(x) if (0..=255).contains(&x) => values.push(x),
            _ => {
                values.clear();
                break;
            }
        }
    }
    if values.len() != 3 {
        return Err("Use three numbers from 0 to 255, for example 12,34,56.".into());
    }
    Ok(values)
}

/// `Checks::WireguardKeepalive`.
pub(crate) fn wireguard_keepalive(text: &str) -> Check {
    v::int_or_range(text, 0, INT_MAX, Empty::Allowed, false)
}

/// `Checks::AmneziaRange`.
pub(crate) fn amnezia_range(text: &str) -> Check {
    v::int_or_range(text, 0, UINT32_MAX, Empty::Allowed, false)
}

fn amnezia_headers(headers: &[String]) -> Check {
    let mut ranges = Vec::new();
    for (n, h) in headers.iter().enumerate() {
        let t = h.trim();
        if t.is_empty() {
            ranges.push((n as i64 + 1, n as i64 + 1));
            continue;
        }
        if amnezia_range(t).is_some() {
            return None;
        }
        let (lo, hi) = match t.split_once('-') {
            Some((a, z)) => (v::to_int(a)?, v::to_int(z)?),
            None => (v::to_int(t)?, v::to_int(t)?),
        };
        ranges.push((lo, hi));
    }
    for a in 0..ranges.len() {
        for z in a + 1..ranges.len() {
            if ranges[a].0 <= ranges[z].1 && ranges[z].0 <= ranges[a].1 {
                return Some(format!(
                    "H{} and H{} overlap; each magic header needs its own number or range (unset ones are 1, 2, 3 and 4).",
                    a + 1,
                    z + 1
                ));
            }
        }
    }
    None
}

/// `Checks::AmneziaSignature`.
pub(crate) fn amnezia_signature(spec: &str) -> Check {
    let chars: Vec<char> = spec.chars().collect();
    let mut pos = 0;
    loop {
        let start = chars[pos.min(chars.len())..]
            .iter()
            .position(|c| *c == '<')?
            + pos;
        let Some(end) = chars[start..]
            .iter()
            .position(|c| *c == '>')
            .map(|e| e + start)
        else {
            return Some("A tag is missing its closing >.".into());
        };
        let inner: String = chars[start + 1..end].iter().collect();
        let parts: Vec<&str> = inner.split_whitespace().collect();
        pos = end + 1;
        let Some(tag) = parts.first().copied() else {
            return Some(
                "Empty tag <>. Use <b 0x...>, <r N>, <rc N>, <rd N>, <dz N>, <t>, <d> or <ds>."
                    .into(),
            );
        };
        let argument = parts.get(1).copied().unwrap_or_default();
        match tag {
            "b" => {
                let hex = argument.strip_prefix("0x").unwrap_or(argument);
                if hex.is_empty() || v::hex(hex, 0, 0, true, Empty::Allowed).is_some() {
                    return Some(
                        "<b> needs an even number of hex digits, for example <b 0x1a2b>.".into(),
                    );
                }
            }
            "r" | "rc" | "rd" | "dz" => {
                let n = argument.strip_prefix('+').unwrap_or(argument);
                if !v::to_int(n).is_some_and(|x| x >= 0) {
                    return Some(format!(
                        "<{tag}> needs a whole number of bytes, for example <{tag} 16>."
                    ));
                }
            }
            "t" | "d" | "ds" => {}
            other => {
                return Some(format!(
                    "Unknown tag <{other}>. Use <b 0x...>, <r N>, <rc N>, <rd N>, <dz N>, <t>, <d> or <ds>."
                ));
            }
        }
    }
}

/// `AmneziaRangeFromJson`: text as written, a number as its decimal form.
fn amnezia_text(a: &Obj, key: &str) -> String {
    match a.get(key) {
        None => String::new(),
        Some(Value::String(t)) => t.clone(),
        Some(x) => x.as_i64().unwrap_or(0).to_string(),
    }
}

/// `wireguard::AmneziaIssues` over the stored `amnezia_wg`.
pub(super) fn amnezia_issues(out: &mut Out, a: &Obj) {
    let int = |k: &str| i(a, k);
    for k in ["s1", "s2", "s3", "s4"] {
        if int(k) > 65535 {
            out.err(k, v::int(&int(k).to_string(), 0, 65535, Empty::Allowed), "");
        }
    }
    let headers: Vec<String> = ["h1", "h2", "h3", "h4"]
        .iter()
        .map(|k| s(a, k).trim().to_owned())
        .collect();
    for (n, h) in headers.iter().enumerate() {
        out.err(&format!("h{}", n + 1), amnezia_range(h), h);
    }
    out.err("h1", amnezia_headers(&headers), "");
    for k in ["i1", "i2", "i3", "i4", "i5"] {
        out.err(k, amnezia_signature(s(a, k)), "");
    }
    let key = s(a, "header_protection_key");
    out.err(
        "header_protection_key",
        v::base64_key(key, 32, false, true, Empty::Allowed),
        "",
    );
    if !key.trim().is_empty() {
        for (n, k) in ["s1", "s2", "s3", "s4"].iter().enumerate() {
            if int(k) < 12 {
                out.err(
                    "header_protection_key",
                    Some(format!(
                        "Header protection needs S1 to S4 of at least 12 each; S{} is {}.",
                        n + 1,
                        int(k)
                    )),
                    "",
                );
                break;
            }
        }
    }
    for k in [
        "content_padding_addition",
        "rekey_after_time",
        "rekey_timeout",
        "reject_after_time",
        "keepalive_timeout",
        "max_handshake_attempts",
    ] {
        let value = amnezia_text(a, k);
        out.err(k, amnezia_range(&value), &value);
    }
    if int("jmin") > int("jmax") {
        out.warn(
            "jmin",
            Some("Jmin is larger than Jmax, so every junk packet will be Jmin bytes.".into()),
            "",
        );
    }
}

fn wireguard(out: &mut Out, o: &Obj) {
    let peer = o
        .get("peers")
        .and_then(Value::as_array)
        .and_then(|p| p.first())
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    out.err(
        "private_key",
        v::base64_key(s(o, "private_key"), 32, false, true, Empty::Required),
        "",
    );
    out.err(
        "public_key",
        v::base64_key(s(&peer, "public_key"), 32, false, true, Empty::Required),
        "",
    );
    out.err(
        "pre_shared_key",
        v::base64_key(s(&peer, "pre_shared_key"), 32, false, true, Empty::Allowed),
        "",
    );
    if let Some(Value::Array(bytes)) = peer.get("reserved")
        && !bytes.is_empty()
    {
        let text: Vec<String> = bytes
            .iter()
            .map(|x| x.as_i64().unwrap_or(0).to_string())
            .collect();
        out.err("reserved", wireguard_reserved(&text.join(",")).err(), "");
    }
    let keepalive = match peer.get("persistent_keepalive_interval") {
        Some(Value::String(t)) => t.clone(),
        Some(x) => x.as_i64().unwrap_or(0).to_string(),
        None => String::new(),
    };
    out.err(
        "persistent_keepalive_interval",
        wireguard_keepalive(&keepalive),
        &keepalive,
    );
    let address = list(o, "address");
    if address.is_empty() {
        out.err(
            "address",
            Some("At least one local address is required, for example 10.0.0.2/32.".into()),
            "",
        );
    } else {
        out.err(
            "address",
            v::each_item(
                &address.join(","),
                Split::Comma,
                |a| v::cidr(a, Family::Any, false, Empty::Required),
                Empty::Allowed,
                true,
            ),
            "",
        );
    }
    out.err("udp_timeout", v::duration(s(o, "udp_timeout")), "");
    if let Some(Value::Object(a)) = o.get("amnezia_wg")
        && !a.is_empty()
    {
        amnezia_issues(out, a);
    }
}

// ---- SSH --------------------------------------------------------------------------------------------

/// `Checks::SshPrivateKey`.
pub(crate) fn ssh_private_key(text: &str) -> Check {
    let key = text.trim();
    if key.is_empty() || (key.contains("-----BEGIN ") && key.contains("PRIVATE KEY-----")) {
        return None;
    }
    // ^(\S+\s+)?(ssh-|ecdsa-sha2-|sk-)\S+\s+AAAA
    let words: Vec<&str> = key.split_whitespace().collect();
    let typed_blob = |at: usize| {
        let algo = words.get(at).copied().unwrap_or_default();
        ["ssh-", "ecdsa-sha2-", "sk-"]
            .iter()
            .any(|p| algo.len() > p.len() && algo.starts_with(p))
            && words.get(at + 1).is_some_and(|w| w.starts_with("AAAA"))
    };
    let public = typed_blob(0) || typed_blob(1);
    if public {
        return Some("This is a public key; paste the private key, the block that starts with -----BEGIN and ends with PRIVATE KEY-----.".into());
    }
    if key.starts_with("PuTTY-User-Key-File") {
        return Some(
            "PuTTY keys are not supported; export the key in OpenSSH format with PuTTYgen.".into(),
        );
    }
    Some(
        "Not a private key: paste the whole block from -----BEGIN to the PRIVATE KEY----- line."
            .into(),
    )
}

/// `Checks::SshHostKey`: a key line, after at most one options field (a known_hosts host list too).
pub(crate) fn ssh_host_key(item: &str) -> Check {
    let line = item.trim();
    let typed = |text: &str| {
        let fields: Vec<&str> = text.split_whitespace().collect();
        fields.len() >= 2
            && crate::singbox::ssh_key_blob_type(fields[1]).is_some_and(|t| t == fields[0])
    };
    if typed(line) {
        return None;
    }
    let c: Vec<char> = line.chars().collect();
    let mut quoted = false;
    let mut end = 0;
    while end < c.len() {
        let ch = c[end];
        if !quoted && (ch == ' ' || ch == '\t') {
            break;
        }
        if ch == '"' && (end == 0 || c[end - 1] != '\\') {
            quoted = !quoted;
        }
        end += 1;
    }
    if end < c.len() && typed(&c[end..].iter().collect::<String>()) {
        return None;
    }
    Some("Use the server's public key line, for example ssh-ed25519 AAAAC3Nza... as printed by ssh-keyscan.".into())
}

fn ssh(out: &mut Out, o: &Obj) {
    let password = s(o, "password");
    let key = s(o, "private_key");
    let path = s(o, "private_key_path");
    if password.is_empty() && key.trim().is_empty() && path.trim().is_empty() {
        out.warn("auth", Some("Without a password or a private key, only a server that allows logging in without authentication accepts this profile.".into()), "");
    }
    out.err("private_key", ssh_private_key(key), "");
    if !key.trim().is_empty() && !path.trim().is_empty() {
        out.warn(
            "private_key",
            Some("Both a pasted key and a key file are set; the pasted key is used.".into()),
            "",
        );
    }
    for host_key in list(o, "host_key") {
        if let Some(m) = ssh_host_key(&host_key) {
            out.err("host_key", Some(m), &host_key);
            break;
        }
    }
    let version = s(o, "client_version");
    let t = version.trim();
    if !t.is_empty() && !t.starts_with("SSH-2.0-") {
        out.warn(
            "client_version",
            Some(
                "Servers expect a version starting with SSH-2.0-, for example SSH-2.0-OpenSSH_9.6."
                    .into(),
            ),
            version,
        );
    }
}

// ---- Naive ------------------------------------------------------------------------------------------

fn naive(out: &mut Out, o: &Obj) {
    if b(o, "quic") {
        let cc = s(o, "quic_congestion_control");
        out.err(
            "quic_congestion_control",
            v::one_of(cc, crate::singbox::NAIVE_CONGESTION_CONTROLS),
            cc,
        );
    }
    for (name, _) in obj(o, "extra_headers") {
        if let Some(m) = v::http_token(&name, Empty::Required) {
            out.warn(
                "extra_headers",
                Some(format!("Header name \"{name}\": {m}")),
                "",
            );
            break;
        }
    }
}

// ---- Mieru ------------------------------------------------------------------------------------------

pub(crate) const MIERU_MULTIPLEXING_LEVELS: &[&str] = &[
    "",
    "MULTIPLEXING_OFF",
    "MULTIPLEXING_LOW",
    "MULTIPLEXING_MIDDLE",
    "MULTIPLEXING_HIGH",
    "MULTIPLEXING_DEFAULT",
];

/// `mieruPortRange`.
pub(crate) fn mieru_port_range(item: &str) -> Check {
    let style = PortRangeStyle {
        dash: true,
        allow_single: false,
        allow_open_ends: false,
        check_order: false,
    };
    if let Some(m) = v::port_range(item, style) {
        return Some(m);
    }
    let t = item.trim();
    let (a, z) = t.split_once('-').unwrap_or((t, ""));
    let (begin, end) = (a.parse::<i64>().unwrap_or(0), z.parse::<i64>().unwrap_or(0));
    if begin == 0 || end == 0 {
        return Some("Ports must be from 1 to 65535.".into());
    }
    (begin > end).then(|| format!("The range starts after it ends; write it as {end}-{begin}."))
}

/// `Checks::MieruTrafficPattern`.
pub(crate) fn mieru_traffic_pattern(pattern: &str) -> Check {
    if let Some(m) = v::base64(pattern, Empty::Allowed) {
        return Some(m);
    }
    (!pattern.trim().len().is_multiple_of(4))
        .then(|| "The = padding at the end is missing; copy the whole pattern.".into())
}

/// `mieru::ServerPortOptional`.
pub(crate) fn mieru_port_optional(o: &Obj) -> bool {
    list(o, "server_ports").iter().any(|p| !p.trim().is_empty())
}

fn mieru(out: &mut Out, o: &Obj) {
    out.err("username", v::required(s(o, "username")), "");
    out.err("password", v::required(s(o, "password")), "");
    let transport = s(o, "transport");
    out.err(
        "transport",
        v::one_of(transport, &["TCP", "UDP"]),
        transport,
    );
    let multiplexing = s(o, "multiplexing");
    out.err(
        "multiplexing",
        v::one_of(multiplexing, MIERU_MULTIPLEXING_LEVELS),
        multiplexing,
    );
    let ports = list(o, "server_ports").join(",");
    out.err(
        "server_ports",
        v::each_item(&ports, Split::Comma, mieru_port_range, Empty::Allowed, true),
        &ports,
    );
    out.err(
        "traffic_pattern",
        mieru_traffic_pattern(s(o, "traffic_pattern")),
        "",
    );
}

// ---- Snell ------------------------------------------------------------------------------------------

/// The keys `snell::ExportToJson` drops for the other version; `Validate` runs before they go.
pub(crate) const SNELL_V4_ONLY: &[&str] = &["obfs_mode", "obfs_host"];

fn snell(out: &mut Out, o: &Obj) {
    out.err("psk", v::required(s(o, "psk")), "");
    let userkey = s(o, "userkey").len();
    if userkey > 255 {
        out.err(
            "userkey",
            Some(format!(
                "Must be at most 255 bytes; this one is {userkey} bytes."
            )),
            "",
        );
    }
    let network = s(o, "network");
    out.err("network", v::one_of(network, &["", "tcp", "udp"]), network);
    let (obfs_mode, obfs_host, mode) = (s(o, "obfs_mode"), s(o, "obfs_host"), s(o, "mode"));
    if i(o, "version") == 6 {
        out.err(
            "mode",
            v::one_of(mode, &["", "default", "unshaped", "unsafe-raw"]),
            mode,
        );
        if (!obfs_mode.is_empty() && !obfs_mode.eq_ignore_ascii_case("none"))
            || !obfs_host.is_empty()
        {
            out.warn(
                "obfs_mode",
                Some("Snell v6 has no obfuscation, so these settings are ignored.".into()),
                "",
            );
        }
    } else {
        if let Some(m) = v::one_of_cs(
            obfs_mode,
            &["", "none", "http", "tls"],
            Empty::Allowed,
            false,
        ) {
            out.err("obfs_mode", Some(m), obfs_mode);
        } else {
            let obfs = obfs_mode.trim().to_lowercase();
            if !obfs_host.trim().is_empty() && obfs != "http" && obfs != "tls" {
                out.warn("obfs_host", Some("The obfuscation host is used only with http or tls obfuscation, so it is ignored.".into()), obfs_host);
            }
        }
        if !mode.is_empty() {
            out.warn(
                "mode",
                Some("The mode is used only by Snell v6, so it is ignored.".into()),
                mode,
            );
        }
    }
}

/// `snell::ExportToJson`: drops the other version's options from a bean `Validate` has seen.
pub(crate) fn snell_strip(o: &mut Obj) {
    if i(o, "version") == 6 {
        for k in SNELL_V4_ONLY {
            o.remove(*k);
        }
    } else {
        o.remove("mode");
    }
}

// ---- MASQUE -----------------------------------------------------------------------------------------

/// `Checks::MasqueKey`.
pub(crate) fn masque_key(text: &str, e: Empty) -> Check {
    let t = text.trim();
    if t.is_empty() {
        return if e == Empty::Required {
            v::required(t)
        } else {
            None
        };
    }
    if t.len().is_multiple_of(4) && v::base64(t, Empty::Allowed).is_none() {
        return None;
    }
    Some("Must be the base64 key from WARP registration (standard base64 with = padding).".into())
}

fn masque(out: &mut Out, o: &Obj) {
    out.err(
        "private_key",
        masque_key(s(o, "private_key"), Empty::Required),
        "",
    );
    out.err(
        "peer_public_key",
        masque_key(s(o, "peer_public_key"), Empty::Allowed),
        "",
    );
    let address = list(o, "address");
    if address.is_empty() {
        out.err(
            "address",
            Some("At least one local address is required, for example 10.0.0.2/32.".into()),
            "",
        );
    } else {
        out.err(
            "address",
            v::each_item(
                &address.join(","),
                Split::Comma,
                |a| v::cidr(a, Family::Any, false, Empty::Required),
                Empty::Allowed,
                true,
            ),
            "",
        );
    }
    let version = i(o, "http_version").to_string();
    out.err(
        "http_version",
        v::one_of(&version, &["0", "2", "3"]),
        &version,
    );
}

// ---- TrustTunnel ------------------------------------------------------------------------------------

fn trusttunnel_client_random(text: &str) -> Check {
    let value = text.trim();
    if value.is_empty() {
        return None;
    }
    let (prefix, mask) = match value.split_once('/') {
        Some((p, m)) => (p, Some(m)),
        None => (value, None),
    };
    let mut ok = !prefix.is_empty() && v::hex(prefix, 2, 64, true, Empty::Allowed).is_none();
    if ok && let Some(m) = mask {
        ok = m.chars().count() == prefix.chars().count()
            && v::hex(m, 0, 0, true, Empty::Allowed).is_none();
    }
    (!ok).then(|| "Use 1 to 32 bytes in hex, optionally followed by /mask of the same length, for example a0b0/f0f0.".into())
}

fn trusttunnel(out: &mut Out, o: &Obj) {
    let (username, password) = (s(o, "username"), s(o, "password"));
    if username.trim().is_empty() || password.is_empty() {
        out.err(
            "username",
            Some("TrustTunnel needs both a username and a password.".into()),
            "",
        );
    }
    let custom_sni = s(o, "custom_sni");
    out.err("custom_sni", server_name(custom_sni), custom_sni);
    let client_random = s(o, "client_random");
    let auth_key = s(o, "client_random_auth_key");
    out.err(
        "client_random",
        trusttunnel_client_random(client_random),
        "",
    );
    out.err(
        "client_random_auth_key",
        v::hex(auth_key, 0, 0, true, Empty::Allowed),
        "",
    );
    if !client_random.is_empty() && !auth_key.is_empty() {
        out.err(
            "client_random_auth_key",
            Some("Use either Client Random or Client Random Key, not both.".into()),
            "",
        );
    }
    let tls = obj(o, "tls");
    let disable_sni = b(&tls, "disable_sni");
    if !auth_key.is_empty() {
        let sni = [custom_sni, s(&tls, "server_name"), s(o, "server")]
            .into_iter()
            .find(|x| !x.is_empty())
            .unwrap_or_default();
        let problem = if disable_sni {
            Some("Client Random Key cannot be combined with Disable SNI.")
        } else if b(&obj(&tls, "tls_tricks"), "mixedcase_sni") {
            Some("Client Random Key cannot be combined with mixed-case SNI.")
        } else {
            let name = sni.trim().trim_end_matches('.');
            (name.is_empty() || name.parse::<std::net::IpAddr>().is_ok()).then_some(
                "Client Random Key needs a domain name as the SNI; set Custom SNI or the TLS server name.",
            )
        };
        out.err("client_random_auth_key", problem.map(str::to_owned), "");
    }
    let random_on = !client_random.is_empty() || !auth_key.is_empty();
    let custom = !custom_sni.is_empty();
    let ech = b(&obj(&tls, "ech"), "enabled");
    let reality = b(&obj(&tls, "reality"), "enabled");
    let utls = obj(&tls, "utls");
    let fingerprint = if b(&utls, "enabled") {
        s(&utls, "fingerprint")
    } else {
        ""
    };
    let conflict = if random_on && ech {
        Some("Client random cannot be combined with ECH.")
    } else if custom && ech {
        Some("Custom SNI cannot be combined with ECH.")
    } else if custom && disable_sni {
        Some("Custom SNI cannot be combined with Disable SNI.")
    } else if b(o, "quic") {
        None
    } else if (random_on || custom) && reality {
        Some("Client random and custom SNI cannot be combined with REALITY.")
    } else if random_on && fingerprint == "custom" {
        Some("Client random cannot be combined with the custom uTLS fingerprint.")
    } else {
        None
    };
    out.err("tls", conflict.map(str::to_owned), "");
}

// ---- dispatch ---------------------------------------------------------------------------------------

thread_local! {
    static PARSED: std::cell::RefCell<Option<Vec<super::Issue>>> = const { std::cell::RefCell::new(None) };
}

/// The type issues of the bean a parser just read, for the `Validate` of its stored form that follows.
pub(crate) fn set_parsed_issues(issues: Vec<super::Issue>) {
    PARSED.with(|p| *p.borrow_mut() = Some(issues));
}

/// The type part of `Validate` for the types of this module.
pub(super) fn type_issues(out: &mut Out, kind: &str, o: &Obj) {
    match kind {
        "hysteria" | "hysteria2" => hysteria(out, kind, o),
        "wireguard" => wireguard(out, o),
        "ssh" => ssh(out, o),
        "naive" => naive(out, o),
        "mieru" => mieru(out, o),
        "snell" => snell(out, o),
        "masque" => masque(out, o),
        "trusttunnel" => trusttunnel(out, o),
        // The parser's own bean, when it left one: `ExportToJson` drops values `Validate` reports.
        "openvpn" | "openconnect" => match PARSED.with(|p| p.borrow_mut().take()) {
            Some(issues) => out.0.extend(issues),
            None if kind == "openvpn" => {
                if let Some(p) = crate::vpn::OpenVpn::from_json(o, false) {
                    out.0.extend(p.type_issues());
                }
            }
            None => {
                if let Some(p) = crate::vpn::OpenConnect::from_json(o, false) {
                    out.0.extend(p.type_issues());
                }
            }
        },
        "dnstt" | "masterdns" => match PARSED.with(|p| p.borrow_mut().take()) {
            Some(issues) => out.0.extend(issues),
            None if kind == "dnstt" => {
                if let Ok(d) = crate::dnstunnel::Dnstt::from_json(o, false) {
                    out.0.extend(d.issues());
                }
            }
            None => out
                .0
                .extend(crate::dnstunnel::MasterDns::from_json(o, false).issues()),
        },
        _ => {}
    }
}

/// `Checks::ServerName`, for the modules outside `diag`.
pub(crate) fn checks_server_name(text: &str) -> Check {
    server_name(text)
}

/// `openvpn::ServerPortOptional`: a server list supplies the endpoint.
pub(crate) fn openvpn_has_servers(o: &Obj) -> bool {
    o.get("servers")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn issues(bean: Value) -> Vec<String> {
        let o = bean.as_object().cloned().unwrap_or_default();
        let kind = s(&o, "type").to_owned();
        crate::diag::validate::issues(crate::registry_id(&kind), &o)
            .iter()
            .map(|i| i.line())
            .collect()
    }

    #[test]
    fn hysteria_ports_and_hops() {
        assert_eq!(
            issues(
                json!({"type": "hysteria2", "server": "h.example.com", "server_ports": ["7000:6000", "x"], "hop_interval": "1s"})
            ),
            [
                "server_ports: Item 1 (\"7000:6000\"): The range starts after it ends, so it matches nothing.",
                "server_ports: Item 2 (\"x\"): Must be a port number from 1 to 65535.",
                "hop_interval: Port hopping needs at least 5s between hops, for example 30s.",
            ]
        );
        let v1 = issues(
            json!({"type": "hysteria", "server": "h.example.com", "server_port": 443, "auth": "!!"}),
        );
        assert!(
            v1.iter()
                .any(|l| l.starts_with("up_mbps: Hysteria v1 needs both"))
        );
        assert!(v1.iter().any(|l| l.starts_with("auth: Not valid base64.")));
    }

    #[test]
    fn amnezia_signatures_and_wireguard() {
        assert_eq!(amnezia_signature("<b 0x1a2b><r 16><t>"), None);
        assert_eq!(
            amnezia_signature("<b 0xabc>").as_deref(),
            Some("<b> needs an even number of hex digits, for example <b 0x1a2b>.")
        );
        assert_eq!(
            amnezia_signature("<q>").as_deref(),
            Some(
                "Unknown tag <q>. Use <b 0x...>, <r N>, <rc N>, <rd N>, <dz N>, <t>, <d> or <ds>."
            )
        );
        let wg = issues(
            json!({"type": "wireguard", "private_key": "x", "peers": [{"address": "wg.example.com", "port": 51820}]}),
        );
        assert_eq!(
            wg,
            [
                "private_key: Must be a 32-byte key in base64 (44 characters).",
                "public_key: This field is required.",
                "address: At least one local address is required, for example 10.0.0.2/32.",
            ]
        );
    }

    #[test]
    fn ssh_keys() {
        assert!(
            ssh_private_key("ssh-ed25519 AAAAC3Nza key")
                .unwrap()
                .starts_with("This is a public key")
        );
        assert!(
            ssh_private_key("PuTTY-User-Key-File-3: ssh-ed25519")
                .unwrap()
                .starts_with("PuTTY keys")
        );
        let line =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";
        assert_eq!(ssh_host_key(line), None);
        assert_eq!(ssh_host_key(&format!("@cert-authority {line}")), None);
        assert!(ssh_host_key("junk").is_some());
    }
}
