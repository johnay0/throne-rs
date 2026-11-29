//! Clash / mihomo YAML read the way Throne 1.4.5 imports it: `Parser::clash` and `clashProxy`
//! (`src/configs/sub/SubscriptionParser.cpp`), the `clash::Proxies` decoding (`src/configs/sub/clash.cpp`)
//! and each bean's `ParseFromClash`, stored in the bean's `ExportToJson` shape and checked by the same
//! `Validate` as every other import path.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use yaml_rust2::{Yaml, YamlLoader, yaml::Hash};

use crate::Outbound;
use crate::singbox::{
    Entry, Obj, Problem, TransportBean, cidr_ok, import_fingerprint, import_reality_key,
    int_or_range_ok, legacy_combo_value, one_of, ports_to_ports, put_list, put_obj, put_positive,
    put_str, put_true, refuse, to_ace_host, validate, vless_flow_problem, wireguard_reserved,
};

/// What a Clash document produced: one entry per proxy, or a reason the whole document was refused.
pub(crate) enum Document {
    Proxies(Vec<(String, Entry, crate::import::ItemDiag)>),
    Refused(String),
}

/// `Parser::clash`.
pub(crate) fn document(text: &str) -> Document {
    // sanitizeClashYaml: NULs and a leading BOM removed.
    let text: String = text.chars().filter(|&c| c != '\0').collect();
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
    let root = match YamlLoader::load_from_str(text) {
        Ok(docs) => docs.into_iter().next().unwrap_or(Yaml::Null),
        Err(e) => return Document::Refused(format!("Could not read the Clash config: {e}.")),
    };
    let merges = text.contains("<<");
    let Yaml::Hash(root) = root else {
        return Document::Refused("This Clash config has no proxies list.".into());
    };
    let root = if merges {
        flatten(&Yaml::Hash(root), 0)
    } else {
        Yaml::Hash(root)
    };
    let Yaml::Hash(root) = root else {
        return Document::Refused("This Clash config has no proxies list.".into());
    };
    match get(&root, "proxies") {
        Some(Yaml::Array(items)) if !items.is_empty() => Document::Proxies(
            items
                .iter()
                .enumerate()
                .map(|(index, node)| {
                    let name = match node {
                        Yaml::Hash(h) => match get(h, "name") {
                            Some(Yaml::String(n)) => n.trim().to_owned(),
                            _ => String::new(),
                        },
                        _ => String::new(),
                    };
                    let source = if name.is_empty() {
                        format!("Clash proxy #{}", index + 1)
                    } else {
                        format!("Clash proxy \"{name}\"")
                    };
                    let (entry, diag) = crate::import::scoped(|| proxy(node));
                    (source, entry, diag)
                })
                .collect(),
        ),
        _ if get(&root, "proxy-providers").is_some() => Document::Refused(
            "This Clash config only lists proxy-providers, which are not downloaded. Add each provider's URL as a subscription instead."
                .into(),
        ),
        _ => Document::Refused("This Clash config has no proxies list.".into()),
    }
}

// ---- YAML merge keys (ClashMerges: gopkg.in/yaml.v3 semantics) ------------------------------------

const MERGE_DEPTH: usize = 32;

fn is_merge_key(k: &Yaml) -> bool {
    matches!(k, Yaml::String(s) if s == "<<")
}

/// Explicit keys win; within a list of merged mappings, earlier ones win; merges nest.
fn flatten(node: &Yaml, depth: usize) -> Yaml {
    if depth > MERGE_DEPTH {
        return node.clone();
    }
    match node {
        Yaml::Hash(map) => {
            let mut out = Hash::new();
            let mut merge = None;
            for (k, v) in map {
                if is_merge_key(k) {
                    merge = Some(v);
                } else if !out.contains_key(k) {
                    out.insert(k.clone(), flatten(v, depth + 1));
                }
            }
            if let Some(m) = merge {
                merge_from(&mut out, m, depth + 1);
            }
            Yaml::Hash(out)
        }
        Yaml::Array(items) => Yaml::Array(items.iter().map(|i| flatten(i, depth + 1)).collect()),
        other => other.clone(),
    }
}

fn merge_from(out: &mut Hash, value: &Yaml, depth: usize) {
    if depth > MERGE_DEPTH {
        return;
    }
    match value {
        Yaml::Hash(source) => merge_mapping(out, source, depth),
        Yaml::Array(items) if items.iter().all(|i| matches!(i, Yaml::Hash(_))) => {
            for item in items {
                if let Yaml::Hash(source) = item {
                    merge_mapping(out, source, depth);
                }
            }
        }
        _ => {}
    }
}

fn merge_mapping(out: &mut Hash, source: &Hash, depth: usize) {
    let mut nested = None;
    for (k, v) in source {
        if is_merge_key(k) {
            nested = Some(v);
        } else if !out.contains_key(k) {
            out.insert(k.clone(), flatten(v, depth + 1));
        }
    }
    if let Some(n) = nested {
        merge_from(out, n, depth + 1);
    }
}

// ---- clash::Proxies decoding --------------------------------------------------------------------------

/// Thrown by fkYAML when a value has the wrong type for its field: the entry is refused.
pub(crate) struct Unreadable(pub(crate) String);

pub(crate) fn get<'a>(h: &'a Hash, key: &str) -> Option<&'a Yaml> {
    h.get(&Yaml::String(key.to_owned()))
}

pub(crate) fn number_text(y: &Yaml) -> Option<String> {
    match y {
        Yaml::String(s) => Some(s.clone()),
        Yaml::Integer(i) => Some(i.to_string()),
        Yaml::Real(r) => Some(match r.parse::<f64>() {
            Ok(f) if f.fract() == 0.0 && f.abs() < 1e15 => format!("{}", f as i64),
            Ok(f) => format!("{f}"),
            Err(_) => r.clone(),
        }),
        Yaml::Boolean(b) => Some(b.to_string()),
        _ => None,
    }
}

/// `load_opt<std::string>`: scalars as text, anything else leaves it empty.
pub(crate) fn string(h: &Hash, key: &str) -> String {
    get(h, key).and_then(number_text).unwrap_or_default()
}

/// `clashReadInt`: a whole number in int range, as a number or decimal text; else 0.
pub(crate) fn my_int(h: &Hash, key: &str) -> i64 {
    let range = |v: i64| (i64::from(i32::MIN)..=i64::from(i32::MAX)).contains(&v);
    match get(h, key) {
        Some(Yaml::Integer(v)) if range(*v) => *v,
        Some(Yaml::Real(r)) => match r.parse::<f64>() {
            Ok(f) if f.is_finite() && f.fract() == 0.0 && range(f as i64) => f as i64,
            _ => 0,
        },
        Some(Yaml::String(s)) => s.trim().parse::<i32>().map_or(0, i64::from),
        _ => 0,
    }
}

/// `clashReadBool`: true/false/1/0 only (mihomo refuses yes/no/on/off).
pub(crate) fn my_bool(h: &Hash, key: &str) -> bool {
    match get(h, key) {
        Some(Yaml::Boolean(b)) => *b,
        Some(Yaml::Integer(1)) => true,
        Some(Yaml::String(s)) => matches!(s.trim().to_lowercase().as_str(), "true" | "1"),
        _ => false,
    }
}

/// A nested options mapping; any other value reads as empty options.
pub(crate) fn sub<'a>(h: &'a Hash, key: &str) -> std::borrow::Cow<'a, Hash> {
    match get(h, key) {
        Some(Yaml::Hash(m)) => std::borrow::Cow::Borrowed(m),
        _ => std::borrow::Cow::Owned(Hash::new()),
    }
}

/// A string or a list of strings (`alpn`, `host-key`, `h2-opts.host`); a non-string item is unreadable.
pub(crate) fn str_list(h: &Hash, key: &str) -> Result<Vec<String>, Unreadable> {
    match get(h, key) {
        Some(Yaml::String(s)) => Ok(vec![s.clone()]),
        Some(Yaml::Array(items)) => items
            .iter()
            .map(|i| match i {
                Yaml::String(s) => Ok(s.clone()),
                _ => Err(Unreadable(format!("{key}: expected a list of text"))),
            })
            .collect(),
        _ => Ok(Vec::new()),
    }
}

/// `std::vector<std::string>` read with `get_value`: the value must be a list of strings.
fn strict_list(h: &Hash, key: &str) -> Result<Vec<String>, Unreadable> {
    match get(h, key) {
        None => Ok(Vec::new()),
        Some(Yaml::Array(_)) => str_list(h, key),
        Some(_) => Err(Unreadable(format!("{key}: expected a list"))),
    }
}

/// `std::map<std::string, std::string>`: a mapping of text to text, in key order (std::map).
pub(crate) fn str_map(h: &Hash, key: &str) -> Result<Vec<(String, String)>, Unreadable> {
    let bad = || Unreadable(format!("{key}: expected a mapping of text"));
    match get(h, key) {
        None => Ok(Vec::new()),
        Some(Yaml::Hash(m)) => {
            let mut pairs = m
                .iter()
                .map(|(k, v)| match (k, v) {
                    (Yaml::String(k), Yaml::String(v)) => Ok((k.clone(), v.clone())),
                    _ => Err(bad()),
                })
                .collect::<Result<Vec<_>, _>>()?;
            pairs.sort_by(|a, b| a.0.cmp(&b.0));
            Ok(pairs)
        }
        Some(_) => Err(bad()),
    }
}

/// `http-opts.headers`: `std::map<std::string, std::vector<std::string>>`.
fn header_lists(h: &Hash, key: &str) -> Result<Vec<(String, Vec<String>)>, Unreadable> {
    let bad = || Unreadable(format!("{key}: expected a mapping of lists"));
    match get(h, key) {
        None => Ok(Vec::new()),
        Some(Yaml::Hash(m)) => m
            .iter()
            .map(|(k, v)| {
                let Yaml::String(k) = k else {
                    return Err(bad());
                };
                let Yaml::Array(items) = v else {
                    return Err(bad());
                };
                let values = items
                    .iter()
                    .map(|i| match i {
                        Yaml::String(s) => Ok(s.clone()),
                        _ => Err(bad()),
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                Ok((k.clone(), values))
            })
            .collect(),
        Some(_) => Err(bad()),
    }
}

/// fkYAML's name of a node type in its `type_error` texts.
fn yaml_type(y: &Yaml) -> &'static str {
    match y {
        Yaml::Null | Yaml::BadValue => "NULL_OBJECT",
        Yaml::Array(_) => "SEQUENCE",
        Yaml::Hash(_) => "MAPPING",
        Yaml::Boolean(_) => "BOOLEAN",
        Yaml::Integer(_) => "INTEGER",
        Yaml::Real(_) => "FLOAT",
        _ => "STRING",
    }
}

fn not_string(y: &Yaml) -> Unreadable {
    Unreadable(format!(
        "type_error: The target node value type is not string type. type={}",
        yaml_type(y)
    ))
}

fn not_mapping(y: &Yaml) -> Unreadable {
    Unreadable(format!(
        "type_error: The target node value type is not mapping type. type={}",
        yaml_type(y)
    ))
}

fn not_sequence(y: &Yaml) -> Unreadable {
    Unreadable(format!(
        "type_error: The target node value is not sequence type. type={}",
        yaml_type(y)
    ))
}

/// `QString::number(d, 'g', 15)`.
fn qt_g15(f: f64) -> String {
    if !f.is_finite() {
        return if f.is_nan() {
            "nan".into()
        } else if f > 0.0 {
            "inf".into()
        } else {
            "-inf".into()
        };
    }
    if f == 0.0 {
        return "0".into();
    }
    let sci = format!("{f:.14e}");
    let (mantissa, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let trim = |t: &str| -> String {
        if t.contains('.') {
            t.trim_end_matches('0').trim_end_matches('.').to_owned()
        } else {
            t.to_owned()
        }
    };
    if !(-4..15).contains(&exp) {
        let sign = if exp < 0 { '-' } else { '+' };
        return format!("{}e{sign}{:02}", trim(mantissa), exp.abs());
    }
    trim(&format!("{f:.*}", (14 - exp).max(0) as usize))
}

/// `clashNodeText`: a value as the conversion notes show it.
fn node_text(y: &Yaml) -> String {
    match y {
        Yaml::String(s) => s.clone(),
        Yaml::Integer(i) => i.to_string(),
        Yaml::Real(r) => r.parse::<f64>().map(qt_g15).unwrap_or_else(|_| r.clone()),
        Yaml::Boolean(b) => b.to_string(),
        Yaml::Array(_) => "[\u{2026}]".into(),
        Yaml::Hash(_) => "{\u{2026}}".into(),
        _ => String::new(),
    }
}

/// `clashReadInt`: a whole decimal number in int range.
fn read_int(y: &Yaml) -> Option<i64> {
    let range = |v: i64| (i64::from(i32::MIN)..=i64::from(i32::MAX)).contains(&v);
    match y {
        Yaml::Integer(v) if range(*v) => Some(*v),
        Yaml::Real(r) => match r.parse::<f64>() {
            Ok(f) if f.is_finite() && f.fract() == 0.0 && range(f as i64) => Some(f as i64),
            _ => None,
        },
        Yaml::String(s) => s.trim().parse::<i32>().ok().map(i64::from),
        _ => None,
    }
}

/// `clashReadBool`: true/false/1/0 only.
fn read_bool(y: &Yaml) -> Option<bool> {
    match y {
        Yaml::Boolean(b) => Some(*b),
        Yaml::Integer(0) => Some(false),
        Yaml::Integer(1) => Some(true),
        Yaml::String(s) => match s.trim().to_lowercase().as_str() {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// `get_value<clash::Proxies>()`: the conversion notes `load_opt` leaves for whole numbers and switches of the
/// wrong type, in `from_node` order, or what fkYAML throws for a value of the wrong type.
struct Decode {
    notes: Vec<crate::diag::Issue>,
}

impl Decode {
    fn int(&mut self, h: &Hash, key: &str) {
        if let Some(y) = get(h, key)
            && !matches!(y, Yaml::Null)
            && read_int(y).is_none()
        {
            self.notes.push(crate::diag::Issue::new(
                crate::diag::Severity::Warning,
                key,
                "Expected a whole number; ignored.",
                &node_text(y),
            ));
        }
    }

    fn flag(&mut self, h: &Hash, key: &str) {
        if let Some(y) = get(h, key)
            && !matches!(y, Yaml::Null)
            && read_bool(y).is_none()
        {
            self.notes.push(crate::diag::Issue::new(
                crate::diag::Severity::Warning,
                key,
                "Expected true or false; ignored.",
                &node_text(y),
            ));
        }
    }
}

fn string_item(y: &Yaml) -> Result<(), Unreadable> {
    match y {
        Yaml::String(_) => Ok(()),
        other => Err(not_string(other)),
    }
}

/// `get_value<std::vector<std::string>>`.
fn string_vector(y: &Yaml) -> Result<(), Unreadable> {
    match y {
        Yaml::Array(items) => items.iter().try_for_each(string_item),
        other => Err(not_sequence(other)),
    }
}

/// `get_value<std::map<std::string, V>>` with `value` checking each value.
fn mapping_of(y: &Yaml, value: fn(&Yaml) -> Result<(), Unreadable>) -> Result<(), Unreadable> {
    match y {
        Yaml::Hash(m) => m.iter().try_for_each(|(k, v)| {
            string_item(k)?;
            value(v)
        }),
        other => Err(not_mapping(other)),
    }
}

/// A string or a list of strings read in place (`alpn`, `host-key`, `h2-opts.host`).
fn string_or_list(h: &Hash, key: &str) -> Result<(), Unreadable> {
    match get(h, key) {
        Some(y @ Yaml::Array(_)) => string_vector(y),
        _ => Ok(()),
    }
}

fn decode(h: &Hash) -> Result<Vec<crate::diag::Issue>, Unreadable> {
    let mut d = Decode { notes: Vec::new() };
    d.int(h, "port");
    d.int(h, "alterId");
    d.flag(h, "udp");
    d.flag(h, "tls");
    d.flag(h, "skip-cert-verify");
    if let Some(Yaml::Hash(ws)) = get(h, "ws-opts") {
        if let Some(y) = get(ws, "headers") {
            mapping_of(y, string_item)?;
        }
        d.int(ws, "max-early-data");
        d.flag(ws, "v2ray-http-upgrade");
    }
    if let Some(y) = get(h, "ws-headers") {
        mapping_of(y, string_item)?;
    }
    if let Some(Yaml::Hash(x)) = get(h, "xhttp-opts") {
        if let Some(y) = get(x, "headers") {
            mapping_of(y, string_item)?;
        }
        d.flag(x, "no-grpc-header");
        d.flag(x, "x-padding-obfs-mode");
        if let Some(Yaml::Hash(ds)) = get(x, "download-settings") {
            if let Some(y) = get(ds, "headers").filter(|y| !matches!(y, Yaml::Null)) {
                mapping_of(y, string_item)?;
            }
            d.int(ds, "port");
            d.flag(ds, "tls");
            string_or_list(ds, "alpn")?;
            d.flag(ds, "x-padding-obfs-mode");
        }
    }
    if let Some(Yaml::Hash(h2)) = get(h, "h2-opts") {
        string_or_list(h2, "host")?;
    }
    if let Some(Yaml::Hash(http)) = get(h, "http-opts") {
        if let Some(y) = get(http, "headers") {
            mapping_of(y, string_vector)?;
        }
        if let Some(y) = get(http, "path") {
            string_vector(y)?;
        }
    }
    string_or_list(h, "alpn")?;
    if string(h, "type") == "ss"
        && string(h, "plugin") == "v2ray-plugin"
        && let Some(Yaml::Hash(opts)) = get(h, "plugin-opts")
    {
        d.flag(opts, "tls");
        d.flag(opts, "mux");
    }
    d.flag(h, "disable_mtu_discovery");
    d.flag(h, "fast-open");
    d.int(h, "recv-window");
    d.int(h, "recv-window-conn");
    d.int(h, "recv_window");
    d.int(h, "recv_window_conn");
    if let Some(Yaml::Hash(smux)) = get(h, "smux") {
        d.flag(smux, "enabled");
        d.int(smux, "max-connections");
        d.int(smux, "max-streams");
        d.int(smux, "min-streams");
        d.flag(smux, "padding");
    }
    d.flag(h, "udp-over-tcp");
    d.int(h, "udp-over-tcp-version");
    string_or_list(h, "host-key")?;
    string_or_list(h, "host-key-algorithms")?;
    match get(h, "peers") {
        None => {}
        Some(Yaml::Array(peers)) => {
            for peer in peers {
                if let Yaml::Hash(peer) = peer {
                    d.int(peer, "port");
                }
            }
        }
        Some(other) => return Err(not_sequence(other)),
    }
    d.int(h, "workers");
    if let Some(Yaml::Hash(awg)) = get(h, "amnezia-wg-option") {
        d.flag(awg, "random-trailers");
        d.flag(awg, "disable-cookies");
    }
    d.int(h, "mtu");
    d.flag(h, "disable-sni");
    d.flag(h, "reduce-rtt");
    d.int(h, "heartbeat-interval");
    d.flag(h, "tfo");
    d.flag(h, "mptcp");
    d.int(h, "idle-session-check-interval");
    d.int(h, "idle-session-timeout");
    d.int(h, "min-idle-session");
    d.int(h, "version");
    Ok(d.notes)
}

/// `isClashInfraType`.
fn is_infra(kind: &str) -> bool {
    matches!(
        kind.to_lowercase().as_str(),
        "direct"
            | "reject"
            | "reject-drop"
            | "dns"
            | "pass"
            | "compatible"
            | "relay"
            | "select"
            | "url-test"
            | "fallback"
            | "load-balance"
    )
}

/// `Parser::clashProxy`.
fn proxy(node: &Yaml) -> Entry {
    let empty = Hash::new();
    let h = match node {
        Yaml::Hash(h) => h,
        _ => &empty,
    };
    let notes = match decode(h) {
        Ok(notes) => notes,
        Err(Unreadable(reason)) => return Entry::Refused(format!("Could not be read: {reason}")),
    };
    let kind = string(h, "type");
    if is_infra(&kind) {
        return Entry::Skip;
    }
    for note in notes {
        crate::diag::report(note);
    }
    let parsed = match kind.as_str() {
        "socks5" => socks(h),
        "http" => http(h),
        "ss" => shadowsocks(h),
        "trojan" => trojan(h),
        "vmess" => vmess(h),
        "vless" if uses_xray_vless(h) => {
            return match crate::xray::clash::Proxy::read(h) {
                Ok(p) => crate::xray::clash::proxy(&p),
                Err(Unreadable(reason)) => Entry::Refused(format!("Could not be read: {reason}")),
            };
        }
        "vless" => vless(h),
        "hysteria2" => hysteria2(h),
        "hysteria" => hysteria1(h),
        "tuic" => tuic(h),
        "anytls" => anytls(h),
        "ssh" => ssh(h),
        "wireguard" => wireguard(h),
        "snell" => snell(h),
        "masque" => masque(h),
        "" => return refused_warning("Missing \"type\".".into()),
        k if is_infra(k) => return Entry::Skip,
        k => return refused_warning(format!("Unsupported Clash type \"{k}\".")),
    };
    let checked = parsed.and_then(|out| validate(&out).map(|()| out));
    match checked {
        Ok(out) => Entry::Profile(Outbound::from_json(crate::singbox::stored(out))),
        Err(Problem::Refused(reason)) => Entry::Refused(reason),
        Err(Problem::Unported(what)) => Entry::Unported(crate::registry_id(&kind).into(), what),
    }
}

/// A refusal 1.4.5 reports as a warning (an unknown or missing type).
pub(crate) fn refused_warning(message: String) -> Entry {
    crate::diag::warn("", message.clone(), "");
    Entry::Refused(message)
}

/// `clashUsesXrayVless` with the default VLESS preference (xhttp and REALITY on Xray).
fn uses_xray_vless(h: &Hash) -> bool {
    let flow = string(h, "flow").trim().to_lowercase();
    let network = string(h, "network");
    let transport = if network == "tcp" {
        "raw".to_owned()
    } else {
        network
    };
    let reality = my_bool(h, "tls") && !string(&sub(h, "reality-opts"), "public-key").is_empty();
    let encryption = string(h, "encryption");
    let xray_only = (!encryption.is_empty() && encryption != "none")
        || !(flow.is_empty() || flow == "none" || flow == "xtls-rprx-vision");
    crate::links::use_xray_vless_traits(&transport, reality, xray_only, false)
}

// ---- Shared blocks ---------------------------------------------------------------------------------------

/// `outbound::ParseFromClash`: name, server (ACE), port.
fn base(h: &Hash, kind: &str) -> Obj {
    let mut out = Obj::new();
    out.insert("type".into(), kind.into());
    put_str(&mut out, "tag", &string(h, "name"));
    put_str(&mut out, "server", &to_ace_host(&string(h, "server")));
    put_positive(&mut out, "server_port", my_int(h, "port"));
    out
}

/// `TLS::ParseFromClash` then `ExportToJson`; `forced` turns TLS on for the TLS-only protocols.
fn tls(h: &Hash, read_pin: bool, forced: bool, utls_supported: bool) -> Result<Obj, Problem> {
    let enabled = forced || my_bool(h, "tls");
    let server_name = [
        string(h, "servername"),
        string(h, "sni"),
        string(h, "server"),
    ]
    .into_iter()
    .find(|v| !v.is_empty())
    .unwrap_or_default();
    let alpn: Vec<String> = str_list(h, "alpn")
        .unwrap_or_default()
        .iter()
        .map(|a| a.trim())
        .filter(|a| !a.is_empty())
        .map(str::to_owned)
        .collect();
    // mihomo's fingerprint is the certificate pin (hex); client-fingerprint is the uTLS hello.
    let mut pins = Vec::new();
    let pin_text = string(h, "fingerprint");
    if read_pin && !pin_text.is_empty() {
        for value in pin_text.split(',').map(str::trim).filter(|v| !v.is_empty()) {
            let hex: String = value.chars().filter(|&c| c != ':').collect();
            if hex.len() != 64 || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
                crate::diag::error(
                    "fingerprint",
                    "Each pin must be a SHA-256 in hexadecimal (64 characters, colons allowed).",
                    value,
                );
                continue;
            }
            let bytes: Vec<u8> = (0..32)
                .map(|k| u8::from_str_radix(&hex[2 * k..2 * k + 2], 16).unwrap_or(0))
                .collect();
            pins.push(STANDARD.encode(bytes));
        }
    }
    let fingerprint_raw = string(h, "client-fingerprint");
    let fingerprint = if fingerprint_raw.is_empty() {
        String::new()
    } else if fingerprint_raw.trim().eq_ignore_ascii_case("none") {
        // mihomo's "none" turns uTLS off, which Throne's unsafe does.
        if utls_supported {
            "unsafe".into()
        } else {
            String::new()
        }
    } else if utls_supported {
        crate::diag::parse::tls_fingerprint(&fingerprint_raw, "client-fingerprint");
        import_fingerprint(&fingerprint_raw)
    } else {
        fingerprint_raw
    };
    let reality = sub(h, "reality-opts");
    let public_key = string(&reality, "public-key");

    let mut out = Obj::new();
    if !enabled {
        return Ok(out);
    }
    out.insert("enabled".into(), true.into());
    put_str(&mut out, "server_name", &to_ace_host(&server_name));
    put_true(&mut out, "insecure", my_bool(h, "skip-cert-verify"));
    put_list(&mut out, "alpn", &alpn);
    put_list(&mut out, "certificate_sha256", &pins);
    if !fingerprint.is_empty() {
        out.insert(
            "utls".into(),
            json!({"enabled": true, "fingerprint": fingerprint}),
        );
    }
    if !public_key.is_empty() {
        let mut r = Obj::new();
        r.insert("enabled".into(), true.into());
        put_str(&mut r, "public_key", &import_reality_key(&public_key));
        put_str(&mut r, "short_id", string(&reality, "short-id").trim());
        out.insert("reality".into(), r.into());
    }
    Ok(out)
}

/// `Transport::ParseFromClash` then `ExportToJson`.
fn transport(h: &Hash) -> (String, Obj) {
    let network = string(h, "network");
    let ws = sub(h, "ws-opts");
    let grpc = sub(h, "grpc-opts");
    let h2 = sub(h, "h2-opts");
    let http = sub(h, "http-opts");
    let mut bean = TransportBean::default();
    let ws_path = string(&ws, "path");
    if !ws_path.is_empty() || network == "ws" {
        if my_bool(&ws, "v2ray-http-upgrade") {
            bean.kind = "httpupgrade".into();
        } else {
            bean.kind = "ws".into();
            bean.early_data_header_name = string(&ws, "early-data-header-name");
            bean.max_early_data = my_int(&ws, "max-early-data");
        }
        let mut header_host = String::new();
        for (name, value) in str_map(&ws, "headers").unwrap_or_default() {
            // Host belongs in the host field, which the export writes back as the ws Host header.
            if name.eq_ignore_ascii_case("host") {
                if header_host.is_empty() {
                    header_host = value;
                }
                continue;
            }
            bean.headers.push((name, value));
        }
        bean.host = if header_host.is_empty() {
            string(h, "servername")
        } else {
            header_host
        };
        bean.path = ws_path;
    } else if !string(&grpc, "grpc-service-name").is_empty() {
        bean.kind = "grpc".into();
        bean.service_name = string(&grpc, "grpc-service-name");
    } else if !string(&h2, "path").is_empty() || network == "h2" {
        bean.kind = "http".into();
        bean.host = str_list(&h2, "host")
            .unwrap_or_default()
            .into_iter()
            .next()
            .unwrap_or_default();
        bean.path = string(&h2, "path");
    } else if !string(&http, "method").is_empty() {
        bean.kind = "http".into();
        if let Some((_, hosts)) = header_lists(&http, "headers")
            .unwrap_or_default()
            .into_iter()
            .find(|(k, _)| k == "Host")
        {
            bean.host = hosts.into_iter().next().unwrap_or_default();
        }
        bean.path = strict_list(&http, "path")
            .unwrap_or_default()
            .into_iter()
            .next()
            .unwrap_or_default();
        bean.method = string(&http, "method");
    }
    (bean.kind.clone(), bean.export())
}

/// `Multiplex::ParseFromClash` then `ExportToJson`: always stored, on or off.
fn multiplex(h: &Hash) -> Obj {
    let smux = sub(h, "smux");
    let mut out = Obj::new();
    let enabled = my_bool(&smux, "enabled");
    out.insert("enabled".into(), enabled.into());
    let protocol = string(&smux, "protocol").trim().to_owned();
    let protocol_ok = !protocol.is_empty()
        && crate::diag::accept_optional(
            "smux.protocol",
            crate::diag::rules::one_of(&protocol, crate::diag::validate::MUX_PROTOCOLS),
            &protocol,
        );
    if !enabled {
        return out;
    }
    if protocol_ok && one_of(&protocol, &["smux", "yamux", "h2mux"]) {
        out.insert("protocol".into(), protocol.into());
    }
    let max_streams = my_int(&smux, "max-streams");
    if max_streams > 0 {
        out.insert("max_streams".into(), max_streams.into());
    } else {
        put_positive(
            &mut out,
            "max_connections",
            my_int(&smux, "max-connections"),
        );
        put_positive(&mut out, "min_streams", my_int(&smux, "min-streams"));
    }
    put_true(&mut out, "padding", my_bool(&smux, "padding"));
    out
}

/// `vPacketEncoding` on import: `none` and unknown values become the empty encoding.
fn packet_encoding(h: &Hash) -> String {
    match string(h, "packet-encoding").trim() {
        v @ ("packetaddr" | "xudp") => v.to_owned(),
        _ => String::new(),
    }
}

// ---- Types ----------------------------------------------------------------------------------------------

type Parsed = Result<Obj, Problem>;

fn socks(h: &Hash) -> Parsed {
    let mut out = base(h, "socks");
    put_str(&mut out, "username", &string(h, "username"));
    put_str(&mut out, "password", &string(h, "password"));
    Ok(out)
}

fn http(h: &Hash) -> Parsed {
    let mut out = base(h, "http");
    put_str(&mut out, "username", &string(h, "username"));
    put_str(&mut out, "password", &string(h, "password"));
    let on = my_bool(h, "tls");
    put_obj(&mut out, "tls", tls(h, on, false, true)?);
    Ok(out)
}

fn shadowsocks(h: &Hash) -> Parsed {
    let mut out = base(h, "shadowsocks");
    put_str(
        &mut out,
        "method",
        &string(h, "cipher").trim().to_lowercase(),
    );
    put_str(&mut out, "password", &string(h, "password"));
    let plugin = string(h, "plugin");
    let opts = sub(h, "plugin-opts");
    match plugin.as_str() {
        "" => {}
        "v2ray-plugin" => {
            let mut parts = Vec::new();
            if my_bool(&opts, "tls") {
                parts.push("tls".to_owned());
            }
            for (key, label) in [("host", "host"), ("path", "path"), ("mode", "mode")] {
                let v = string(&opts, key);
                if !v.is_empty() {
                    parts.push(format!("{label}={v}"));
                }
            }
            if my_bool(&opts, "mux") {
                parts.push("mux".into());
            }
            out.insert("plugin".into(), "v2ray-plugin".into());
            put_str(&mut out, "plugin_opts", &parts.join(";"));
        }
        "obfs" => {
            let mut parts = Vec::new();
            for (key, label) in [("mode", "obfs"), ("host", "obfs-host")] {
                let v = string(&opts, key);
                if !v.is_empty() {
                    parts.push(format!("{label}={v}"));
                }
            }
            out.insert("plugin".into(), "obfs-local".into());
            put_str(&mut out, "plugin_opts", &parts.join(";"));
        }
        _ => crate::diag::error(
            "plugin",
            "Unsupported plugin; only obfs and v2ray-plugin work.",
            &plugin,
        ),
    }
    put_true(&mut out, "udp_over_tcp", my_bool(h, "udp-over-tcp"));
    out.insert("multiplex".into(), multiplex(h).into());
    Ok(out)
}

fn trojan(h: &Hash) -> Parsed {
    let mut out = base(h, "trojan");
    put_str(&mut out, "password", &string(h, "password"));
    put_obj(&mut out, "tls", tls(h, true, true, true)?);
    put_obj(&mut out, "transport", transport(h).1);
    out.insert("multiplex".into(), multiplex(h).into());
    Ok(out)
}

fn vless(h: &Hash) -> Parsed {
    let mut out = base(h, "vless");
    put_str(&mut out, "uuid", &string(h, "uuid"));
    let mut flow = string(h, "flow").trim().to_lowercase();
    if flow == "none" {
        flow.clear();
    }
    crate::diag::parse::packet_encoding(&string(h, "packet-encoding"));
    let on = my_bool(h, "tls");
    let tls = tls(h, on, false, true)?;
    let (transport_type, transport) = transport(h);
    let mux = multiplex(h);
    // dropUnusableVlessFlow.
    crate::diag::parse::vless_flow_drop(&flow, !tls.is_empty(), &transport_type);
    if flow != "xtls-rprx-vision-udp443"
        && vless_flow_problem(&flow, !tls.is_empty(), &transport_type).is_some()
    {
        flow.clear();
    }
    put_str(&mut out, "flow", &flow);
    out.insert("packet_encoding".into(), packet_encoding(h).into());
    put_obj(&mut out, "tls", tls);
    put_obj(&mut out, "transport", transport);
    out.insert("multiplex".into(), mux.into());
    Ok(out)
}

fn vmess(h: &Hash) -> Parsed {
    let mut out = base(h, "vmess");
    put_str(&mut out, "uuid", &string(h, "uuid"));
    let cipher = string(h, "cipher");
    if !cipher.is_empty() {
        crate::diag::parse::vmess_security(&cipher);
        let security = cipher.trim().to_lowercase();
        if matches!(
            security.as_str(),
            "none" | "zero" | "aes-128-gcm" | "chacha20-poly1305" | "aes-128-cfb"
        ) {
            out.insert("security".into(), security.into());
        }
    }
    put_positive(&mut out, "alter_id", my_int(h, "alterId"));
    crate::diag::parse::packet_encoding(&string(h, "packet-encoding"));
    out.insert("packet_encoding".into(), packet_encoding(h).into());
    let on = my_bool(h, "tls");
    put_obj(&mut out, "tls", tls(h, on, false, true)?);
    put_obj(&mut out, "transport", transport(h).1);
    out.insert("multiplex".into(), multiplex(h).into());
    Ok(out)
}

/// `clashBandwidthToMbps`: `100`, `100 Mbps`, `50MB/s`, `1 Gbps`, …; 0 when not a bandwidth.
pub(crate) fn bandwidth_mbps(text: &str) -> i64 {
    let t = text.trim();
    let digits = t
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(t.len());
    let (number, rest) = t.split_at(digits);
    let valid_number = !number.is_empty()
        && !number.starts_with('.')
        && !number.ends_with('.')
        && number.matches('.').count() <= 1;
    let Ok(value) = number.parse::<f64>() else {
        return 0;
    };
    if !valid_number || !value.is_finite() {
        return 0;
    }
    let rest = rest.trim_start();
    let (prefix, unit_part) = match rest.chars().next() {
        Some(c) if "KMGTkmgt".contains(c) => (c.to_ascii_uppercase().to_string(), &rest[1..]),
        _ => (String::new(), rest),
    };
    let unit = match unit_part {
        "" | "ps" => String::new(),
        u => {
            let (b, tail) = u.split_at(1);
            if !(b == "b" || b == "B") || !matches!(tail, "" | "ps" | "/s") {
                return 0;
            }
            b.to_owned()
        }
    };
    let mut mbps = value;
    if !prefix.is_empty() || !unit.is_empty() {
        let mut scale = match prefix.as_str() {
            "K" => 1e-3,
            "M" => 1.0,
            "G" => 1e3,
            "T" => 1e6,
            _ => 1e-6,
        };
        if unit == "B" {
            scale *= 8.0;
        }
        mbps = value * scale;
    }
    if mbps <= 0.0 {
        return 0;
    }
    (mbps.min(f64::from(i32::MAX)).round() as i64).max(1)
}

/// `hysteria::ParseFromClash` for version 1.
fn hysteria1(h: &Hash) -> Parsed {
    let mut out = base(h, "hysteria");
    let ports: Vec<String> = string(h, "ports")
        .split([',', '/'])
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect();
    put_list(&mut out, "server_ports", &ports_to_ports(&ports));
    for (key, field) in [("up", "up_mbps"), ("down", "down_mbps")] {
        let text = string(h, key);
        if !text.is_empty() {
            crate::diag::parse_ext::hysteria_bandwidth(key, &text);
            put_positive(&mut out, field, bandwidth_mbps(&text));
        }
    }
    // hysteriaRejectTransport.
    let protocol = string(h, "protocol");
    if !protocol.trim().is_empty() && !protocol.trim().eq_ignore_ascii_case("udp") {
        crate::diag::error(
            "protocol",
            "Only the udp protocol is supported, so this server cannot be reached.",
            &protocol,
        );
    }
    let auth = [string(h, "auth-str"), string(h, "auth_str")]
        .into_iter()
        .find(|a| !a.is_empty())
        .unwrap_or_default();
    put_str(&mut out, "auth_str", &auth);
    put_str(&mut out, "obfs", &string(h, "obfs"));
    out.insert("tls".into(), tls(h, true, true, false)?.into());
    let conn = [my_int(h, "recv-window-conn"), my_int(h, "recv_window_conn")]
        .into_iter()
        .find(|v| *v > 0)
        .unwrap_or(0);
    let stream = [my_int(h, "recv-window"), my_int(h, "recv_window")]
        .into_iter()
        .find(|v| *v > 0)
        .unwrap_or(0);
    if conn > 0 {
        out.insert("connection_receive_window".into(), conn.to_string().into());
    }
    if stream > 0 {
        out.insert("stream_receive_window".into(), stream.to_string().into());
    }
    if my_bool(h, "disable_mtu_discovery") {
        out.insert("disable_path_mtu_discovery".into(), true.into());
    }
    Ok(out)
}

fn hysteria2(h: &Hash) -> Parsed {
    let mut out = base(h, "hysteria2");
    let ports: Vec<String> = string(h, "ports")
        .split([',', '/'])
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect();
    put_list(&mut out, "server_ports", &ports_to_ports(&ports));
    for (key, field) in [("up", "up_mbps"), ("down", "down_mbps")] {
        let text = string(h, key);
        if !text.is_empty() {
            crate::diag::parse_ext::hysteria_bandwidth(key, &text);
            put_positive(&mut out, field, bandwidth_mbps(&text));
        }
    }
    put_str(&mut out, "password", &string(h, "password"));
    // mihomo turns obfs on only by its type; a lone obfs-password keeps an empty type.
    let obfs_type = match string(h, "obfs").trim().to_lowercase().as_str() {
        "none" | "plain" => String::new(),
        t => t.to_owned(),
    };
    let obfs = string(h, "obfs-password");
    if !obfs.is_empty() {
        out.insert(
            "obfs".into(),
            json!({"type": obfs_type, "password": obfs, "min_packet_size": 0, "max_packet_size": 0}),
        );
    }
    out.insert("tls".into(), tls(h, true, true, false)?.into());
    Ok(out)
}

fn tuic(h: &Hash) -> Parsed {
    const CC: &[&str] = &["cubic", "new_reno", "bbr"];
    let mut out = base(h, "tuic");
    let uuid = string(h, "uuid");
    if uuid.trim().is_empty() {
        const MISSING: &str = "Missing UUID. TUIC v4 (token authentication) is not supported; only TUIC v5 servers work.";
        crate::diag::error("uuid", MISSING, "");
        return Err(refuse(MISSING));
    }
    put_str(&mut out, "uuid", &uuid);
    put_str(&mut out, "password", &string(h, "password"));
    let cc_raw = string(h, "congestion-controller");
    if !cc_raw.is_empty() {
        crate::diag::parse::tuic_congestion(&cc_raw);
        let cc = legacy_combo_value(&cc_raw, CC);
        if one_of(&cc, CC) {
            put_str(&mut out, "congestion_control", &cc);
        }
    }
    let relay_raw = string(h, "udp-relay-mode");
    if !relay_raw.is_empty() {
        crate::diag::parse::tuic_relay_mode(&relay_raw);
    }
    let relay = legacy_combo_value(&relay_raw, &["native", "quic"]);
    if relay == "native" || relay == "quic" {
        out.insert("udp_relay_mode".into(), relay.into());
    }
    put_true(&mut out, "zero_rtt_handshake", my_bool(h, "reduce-rtt"));
    let heartbeat = my_int(h, "heartbeat-interval");
    if heartbeat > 0 {
        out.insert("heartbeat".into(), format!("{heartbeat}ms").into());
    }
    let ip = string(h, "ip");
    if !ip.is_empty() {
        out.insert("server".into(), ip.into());
    }
    out.insert("tls".into(), tls(h, true, true, false)?.into());
    Ok(out)
}

fn anytls(h: &Hash) -> Parsed {
    let mut out = base(h, "anytls");
    put_str(&mut out, "password", &string(h, "password"));
    for (key, field) in [
        ("idle-session-check-interval", "idle_session_check_interval"),
        ("idle-session-timeout", "idle_session_timeout"),
    ] {
        let seconds = my_int(h, key);
        let value = if seconds > 0 {
            format!("{seconds}s")
        } else {
            "30s".into()
        };
        out.insert(field.into(), value.into());
    }
    let min_idle = match my_int(h, "min-idle-session") {
        v if v > 0 => v,
        _ => 5,
    };
    out.insert("min_idle_session".into(), min_idle.into());
    out.insert("tls".into(), tls(h, true, true, true)?.into());
    Ok(out)
}

/// `masque::ParseFromClash`.
fn masque(h: &Hash) -> Parsed {
    use crate::singbox::{MASQUE_DEFAULT_SNI, host_prefixed};
    let mut out = base(h, "masque");
    if !out.contains_key("server_port") {
        out.insert("server_port".into(), 443.into());
    }
    let private_key = string(h, "private-key");
    if private_key.is_empty() {
        return Err(refuse("Could not be parsed."));
    }
    put_str(&mut out, "private_key", &private_key);
    put_str(&mut out, "peer_public_key", &string(h, "public-key"));
    put_list(
        &mut out,
        "address",
        &host_prefixed(&[string(h, "ip"), string(h, "ipv6")]),
    );
    let mtu = match my_int(h, "mtu") {
        v if v > 0 => v,
        _ => 1280,
    };
    out.insert("mtu".into(), mtu.into());
    if string(h, "network") == "h2" {
        out.insert("http_version".into(), 2.into());
    } else {
        out.insert("http_version".into(), 3.into());
        out.insert("disable_version_fallback".into(), true.into());
    }
    let sni = string(h, "sni");
    let mut tls = Obj::new();
    tls.insert("enabled".into(), true.into());
    put_str(
        &mut tls,
        "server_name",
        &to_ace_host(if sni.is_empty() {
            MASQUE_DEFAULT_SNI
        } else {
            &sni
        }),
    );
    put_true(&mut tls, "insecure", my_bool(h, "skip-cert-verify"));
    out.insert("tls".into(), tls.into());
    Ok(out)
}

/// `snell::ParseFromClash`.
fn snell(h: &Hash) -> Parsed {
    use crate::singbox::{SNELL_OBFS_MODES, snell_fields, snell_version_problem};
    let mut out = base(h, "snell");
    let version = match my_int(h, "version") {
        v if v > 0 => v,
        _ => 4,
    };
    if let Some(p) = snell_version_problem(version) {
        if let Problem::Refused(message) = &p {
            crate::diag::error("version", message.clone(), &version.to_string());
        }
        return Err(p);
    }
    let opts = sub(h, "obfs-opts");
    let obfs_mode = string(&opts, "mode").trim().to_lowercase();
    if !obfs_mode.is_empty() && !SNELL_OBFS_MODES.contains(&obfs_mode.as_str()) {
        const UNSUPPORTED: &str = "Unsupported obfuscation; Snell can use only none, http or tls.";
        crate::diag::error("obfs", UNSUPPORTED, &obfs_mode);
        return Err(refuse(UNSUPPORTED));
    }
    let network = if my_bool(h, "udp") { "" } else { "tcp" };
    snell_fields(
        &mut out,
        version,
        &string(h, "psk"),
        "",
        false,
        network,
        &obfs_mode,
        &string(&opts, "host"),
        "",
    );
    Ok(out)
}

fn ssh(h: &Hash) -> Parsed {
    let mut out = base(h, "ssh");
    put_str(&mut out, "user", &string(h, "username"));
    put_str(&mut out, "password", &string(h, "password"));
    put_str(&mut out, "private_key", &string(h, "private-key"));
    put_str(
        &mut out,
        "private_key_passphrase",
        &string(h, "private-key-passphrase"),
    );
    let trimmed = |key| -> Vec<String> {
        str_list(h, key)
            .unwrap_or_default()
            .iter()
            .map(|k| k.trim())
            .filter(|k| !k.is_empty())
            .map(str::to_owned)
            .collect()
    };
    put_list(&mut out, "host_key", &trimmed("host-key"));
    put_list(
        &mut out,
        "host_key_algorithms",
        &trimmed("host-key-algorithms"),
    );
    Ok(out)
}

/// `from_node(WgReserved)` then `wireguardClashReserved`: three bytes, or nothing.
fn reserved(v: Option<&Yaml>) -> Option<Vec<i64>> {
    let text = match v? {
        Yaml::String(s) => {
            // Go's StdEncoding: padded, so the length is a multiple of four.
            match STANDARD.decode(s) {
                Ok(bytes) if s.len().is_multiple_of(4) => bytes
                    .iter()
                    .map(u8::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
                _ => s.clone(),
            }
        }
        Yaml::Array(items) => items
            .iter()
            .map(|i| number_text(i).unwrap_or_default())
            .collect::<Vec<_>>()
            .join(","),
        Yaml::Null => return None,
        other => number_text(other).unwrap_or_default(),
    };
    if text.is_empty() {
        return None;
    }
    wireguard_reserved(&text)
}

/// `wireguard::ParseFromClash`'s notes about the peers, in its order.
fn wireguard_peer_notes(h: &Hash) {
    let Some(Yaml::Array(peers)) = get(h, "peers") else {
        return;
    };
    let Some(first) = peers.first() else { return };
    let mut allowed: Vec<String> = Vec::new();
    if let Yaml::Hash(first) = first {
        // mihomo folds '_' into '-' when matching keys.
        for key in ["allowed-ips", "allowed_ips"] {
            let Some(ips) = get(first, key) else { continue };
            let items: Vec<String> = match ips {
                Yaml::String(s) => vec![s.clone()],
                Yaml::Array(a) => a
                    .iter()
                    .filter_map(|i| i.as_str().map(str::to_owned))
                    .collect(),
                _ => Vec::new(),
            };
            for ip in items {
                allowed.extend(
                    ip.replace(' ', "")
                        .split(',')
                        .filter(|a| !a.is_empty())
                        .map(str::to_owned),
                );
            }
            break;
        }
    }
    if !allowed.is_empty() && !crate::diag::parse_ext::full_tunnel(&allowed) {
        crate::diag::warn(
            "peers[0].allowed-ips",
            "Ignored; Throne sends all traffic of this profile through the tunnel.",
            &allowed.join(", "),
        );
    }
    if peers.len() > 1 {
        crate::diag::warn(
            "peers",
            format!("Only the first of the {} peers is used.", peers.len()),
            "",
        );
    }
}

fn wireguard(h: &Hash) -> Parsed {
    wireguard_peer_notes(h);
    let persistent = string(h, "persistent-keepalive");
    let keepalive_field = if persistent.is_empty() {
        "keepalive"
    } else {
        "persistent-keepalive"
    };
    let keepalive = if persistent.is_empty() {
        string(h, "keepalive")
    } else {
        persistent
    }
    .trim()
    .to_owned();
    let keepalive_ok = keepalive.is_empty()
        || crate::diag::accept_optional(
            keepalive_field,
            crate::diag::validate_ext::wireguard_keepalive(&keepalive),
            &keepalive,
        );
    let mut amnezia: Option<crate::wireguard::Amnezia> = None;
    let awg = match get(h, "amnezia-wg-option") {
        Some(Yaml::Hash(m)) => Some(m.clone()),
        _ => None,
    };
    if let Some(awg) = &awg {
        let a = amnezia.get_or_insert_with(Default::default);
        for (key, max, must) in [
            ("jc", i64::from(i32::MAX), false),
            ("jmin", i64::from(i32::MAX), false),
            ("jmax", i64::from(i32::MAX), false),
            ("s1", 65535, true),
            ("s2", 65535, true),
            ("s3", 65535, true),
            ("s4", 65535, true),
        ] {
            let text = string(awg, key);
            if text.is_empty() {
                continue;
            }
            crate::diag::parse_ext::amnezia_int(
                &format!("amnezia-wg-option.{key}"),
                &text,
                max,
                must,
            );
            if crate::diag::rules::int(&text, 0, max, crate::diag::rules::Empty::Allowed).is_none()
            {
                a.set_text(key, text.trim());
            }
        }
        for key in ["h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5"] {
            let text = string(awg, key);
            if !text.is_empty() {
                a.set_text(key, text.trim());
            }
        }
        for (yaml, key) in [
            ("header-protection-key", "header_protection_key"),
            ("content-padding-addition", "content_padding_addition"),
            ("rekey-after-time", "rekey_after_time"),
            ("rekey-timeout", "rekey_timeout"),
            ("reject-after-time", "reject_after_time"),
            ("keepalive-timeout", "keepalive_timeout"),
            ("max-handshake-attempts", "max_handshake_attempts"),
        ] {
            let text = string(awg, yaml);
            if !text.is_empty() {
                a.set_text(key, text.trim());
            }
        }
        a.random_trailers = my_bool(awg, "random-trailers");
        a.disable_cookies = my_bool(awg, "disable-cookies");
    }
    // GFW-knocker noise datagrams precede each handshake, as AmneziaWG junk packets do.
    let mut quic_opener = false;
    let wnoise = string(h, "wnoise").trim().to_owned();
    if crate::wireguard::noise_on(&wnoise) {
        let count = crate::wireguard::noise_range(&string(h, "wnoisecount"), 1, 2, 50).1;
        if count > 0 {
            quic_opener = wnoise == "quicinit";
            let explicit_junk = awg.as_ref().is_some_and(|m| {
                ["jc", "jmin", "jmax"]
                    .iter()
                    .any(|k| !string(m, k).is_empty())
            });
            if !explicit_junk {
                let (jmin, jmax) =
                    crate::wireguard::noise_range(&string(h, "wpayloadsize"), 5, 10, 100);
                let a = amnezia.get_or_insert_with(Default::default);
                a.jmin = jmin;
                a.jmax = jmax;
                a.jc = count;
            }
        }
    }
    let mut out = Obj::new();
    out.insert("type".into(), "wireguard".into());
    put_str(&mut out, "tag", &string(h, "name"));
    put_true(&mut out, "quic_opener", quic_opener);
    if let Some(a) = &amnezia {
        let o = a.export();
        if !o.is_empty() {
            out.insert("amnezia_wg".into(), o.into());
        }
    }
    let private_key = string(h, "private-key").trim().to_owned();
    put_str(&mut out, "private_key", &private_key);

    let peers: Vec<Hash> = match get(h, "peers") {
        Some(Yaml::Array(items)) => items
            .iter()
            .map(|p| match p {
                Yaml::Hash(m) => m.clone(),
                _ => Hash::new(),
            })
            .collect(),
        _ => Vec::new(),
    };
    let (address, port, public_key, psk, reserved_bytes) = match peers.first() {
        None => (
            to_ace_host(&string(h, "server")),
            my_int(h, "port"),
            string(h, "public-key").trim().to_owned(),
            string(h, "pre-shared-key").trim().to_owned(),
            reserved(get(h, "reserved")),
        ),
        Some(first) => {
            // mihomo's bind falls back to the proxy-wide reserved for a peer without its own.
            let own = get(first, "reserved").filter(|v| reserved_present(v));
            (
                to_ace_host(&string(first, "server")),
                my_int(first, "port"),
                string(first, "public-key").trim().to_owned(),
                string(first, "pre-shared-key").trim().to_owned(),
                reserved(own.or_else(|| get(h, "reserved"))),
            )
        }
    };
    // FixAddress, then wireguardDropBadAddresses.
    let addresses: Vec<String> = [string(h, "ip"), string(h, "ipv6")]
        .iter()
        .flat_map(|ip| {
            ip.replace(' ', "")
                .split(',')
                .filter(|a| !a.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .map(|a| {
            if a.contains('/') {
                a
            } else if a.contains(':') {
                format!("{a}/128")
            } else {
                format!("{a}/32")
            }
        })
        .filter(|a| {
            crate::diag::accept_optional("address", crate::diag::parse_ext::cidr(a), a)
                && cidr_ok(a)
        })
        .collect();
    put_list(&mut out, "address", &addresses);
    let mtu = match my_int(h, "mtu") {
        v if v > 0 => v,
        _ => 1420,
    };
    out.insert("mtu".into(), mtu.into());
    put_positive(&mut out, "worker_count", my_int(h, "workers"));

    let peer_field = if peers.is_empty() { "" } else { "peers[0]." };
    if private_key.is_empty() {
        crate::diag::error("private-key", "This field is required.", "");
    }
    if public_key.is_empty() {
        crate::diag::error(
            &format!("{peer_field}public-key"),
            "This field is required.",
            "",
        );
    }
    if address.is_empty() {
        crate::diag::error(
            &format!("{peer_field}server"),
            "The server address is missing.",
            "",
        );
    }
    if private_key.is_empty() || public_key.is_empty() || address.is_empty() {
        return Err(refuse(
            "The private key, the peer's public key and the server are required.",
        ));
    }
    let mut peer = Obj::new();
    put_str(&mut peer, "address", &address);
    put_positive(&mut peer, "port", port);
    put_str(&mut peer, "public_key", &public_key);
    put_str(&mut peer, "pre_shared_key", &psk);
    if let Some(bytes) = reserved_bytes {
        peer.insert("reserved".into(), json!(bytes));
    }
    if !keepalive.is_empty() && keepalive_ok && int_or_range_ok(&keepalive, i64::from(i32::MAX)) {
        // Peer::WriteKeepalive: a positive number as a number, a range as text.
        if let Ok(seconds) = keepalive.parse::<i32>() {
            put_positive(
                &mut peer,
                "persistent_keepalive_interval",
                i64::from(seconds),
            );
        } else if keepalive.contains('-') {
            peer.insert("persistent_keepalive_interval".into(), keepalive.into());
        }
    }
    out.insert("peers".into(), Value::Array(vec![peer.into()]));
    Ok(out)
}

/// `wireguardClashHasReserved`.
fn reserved_present(v: &Yaml) -> bool {
    match v {
        Yaml::Null => false,
        Yaml::String(s) => !s.is_empty(),
        Yaml::Array(a) => !a.is_empty(),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bandwidths() {
        assert_eq!(bandwidth_mbps("100 Mbps"), 100);
        assert_eq!(bandwidth_mbps("50MB/s"), 400);
        assert_eq!(bandwidth_mbps("10"), 10);
        assert_eq!(bandwidth_mbps("1 Gbps"), 1000);
        assert_eq!(bandwidth_mbps("fast"), 0);
    }

    #[test]
    fn merge_keys() {
        let doc = "base: &b {type: trojan, port: 443}\nproxies:\n  - <<: *b\n    name: x\n    port: 8443\n";
        let Document::Proxies(items) = document(doc) else {
            panic!("refused")
        };
        let Entry::Refused(reason) = &items[0].1 else {
            panic!("expected the missing server to refuse")
        };
        assert!(reason.contains("server"), "{reason}");
    }
}
