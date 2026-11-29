//! Custom profiles (`src/configs/outbounds/custom.cpp`): `StripForeignState`, which removes what would start
//! programs, open ports or write files, and `Validate`, for the sing-box outbound and full-config subtypes and
//! the Xray ones (whose strip lives in `xray::document`).

use serde_json::{Map, Value};

use crate::Outbound;
use crate::diag::rules::{self as v, Empty};
use crate::diag::{Issue, Severity};
use crate::xray::Issues;

type Obj = Map<String, Value>;

pub(crate) const OUTBOUND: &str = "outbound";
pub(crate) const FULL_CONFIG: &str = "fullconfig";
pub(crate) const XRAY_OUTBOUND: &str = "xrayoutbound";
pub(crate) const XRAY_FULL_CONFIG: &str = "xrayfullconfig";

const OPENS_PORT: &str = "Removed from the imported configuration: it would open a port on this computer that other devices could reach.";
const WRITES_FILE: &str = "Removed from the imported configuration: it would write a file on this computer at a path the sender chose.";

/// `keysNamed`: the core matches keys case-insensitively, so every spelling sets the same option.
fn keys_named(o: &Obj, name: &str) -> Vec<String> {
    o.keys()
        .filter(|k| k.to_lowercase() == name.to_lowercase())
        .cloned()
        .collect()
}

/// `customValueNamed`: the first spelling's value.
fn value_named<'a>(o: &'a Obj, name: &str) -> Option<&'a Value> {
    keys_named(o, name).first().and_then(|k| o.get(k))
}

fn text(v: Option<&Value>) -> String {
    v.and_then(Value::as_str).unwrap_or_default().to_owned()
}

fn truthy(v: Option<&Value>) -> bool {
    v.and_then(Value::as_bool).unwrap_or(false)
}

/// `isBlank`.
fn is_blank(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    }
}

/// `QString2QJsonObject`: the text as an object, empty when it is not one.
fn parse_object(config: &str) -> Obj {
    match crate::qtjson::parse(config) {
        Ok(Value::Object(o)) => o,
        _ => Obj::new(),
    }
}

/// `stripNamed`.
fn strip_named(
    o: &mut Obj,
    name: &str,
    at: &str,
    message: &str,
    show_value: bool,
    out: &mut Issues,
) -> bool {
    let mut removed = false;
    for key in keys_named(o, name) {
        if o.get(&key).is_some_and(is_blank) {
            continue;
        }
        let value = if show_value {
            text(o.get(&key))
        } else {
            String::new()
        };
        out.warn(&format!("{at}{key}"), Some(message.into()), &value);
        o.remove(&key);
        removed = true;
    }
    removed
}

type Edit<'a> = &'a mut dyn FnMut(&mut Obj, &str, &mut Issues) -> bool;

/// `editObjectNamed`.
fn edit_objects(o: &mut Obj, name: &str, at: &str, out: &mut Issues, edit: Edit) -> bool {
    let mut changed = false;
    for key in keys_named(o, name) {
        if let Some(Value::Object(inner)) = o.get_mut(&key) {
            changed |= edit(inner, &format!("{at}{key}."), out);
        }
    }
    changed
}

/// `editListNamed`.
fn edit_lists(o: &mut Obj, name: &str, at: &str, out: &mut Issues, edit: Edit) -> bool {
    let mut changed = false;
    for key in keys_named(o, name) {
        if let Some(Value::Array(items)) = o.get_mut(&key) {
            for (i, item) in items.iter_mut().enumerate() {
                if let Value::Object(inner) = item {
                    changed |= edit(inner, &format!("{at}{key}[{i}]."), out);
                }
            }
        }
    }
    changed
}

/// `isTorOptionName`: torrc keys reach Tor's SETCONF unescaped.
fn tor_option_name(key: &str) -> bool {
    !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// `isTorPluginOption`: Tor also takes abbreviated option names.
fn tor_plugin_option(key: &str) -> bool {
    let k = key.to_lowercase();
    key.chars().count() >= 4
        && ("clienttransportplugin".starts_with(&k) || "servertransportplugin".starts_with(&k))
}

/// `stripLaunchers`: what would make the core start a program or let tailnet peers reach this computer.
fn strip_launchers(o: &mut Obj, at: &str, out: &mut Issues) -> bool {
    let mut removed = false;
    let kind = text(o.get("type"));
    let strip = |o: &mut Obj, name: &str, message: &str, show: bool, out: &mut Issues| {
        strip_named(o, name, at, message, show, out)
    };
    match kind.as_str() {
        "tor" => {
            removed |= strip(
                o,
                "executable_path",
                "Removed the Tor executable path from the imported configuration; add it back only if you trust that program.",
                true,
                out,
            );
            removed |= strip(
                o,
                "extra_args",
                "Removed the Tor command-line arguments from the imported configuration: they can make Tor start other programs.",
                false,
                out,
            );
            removed |= strip(
                o,
                "data_directory",
                "Removed the Tor data directory from the imported configuration: Tor reads its torrc file from there, which can make it start other programs.",
                true,
                out,
            );
            for torrc_key in keys_named(o, "torrc") {
                let mut torrc = o
                    .get(&torrc_key)
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                let mut changed = false;
                for key in torrc.keys().cloned().collect::<Vec<_>>() {
                    if !tor_option_name(&key) {
                        out.warn(
                            &format!("{at}{torrc_key}"),
                            Some("Removed a Tor option with an invalid name from the imported configuration: option names use only letters, digits and underscores, like UseBridges.".into()),
                            &key,
                        );
                    } else if tor_plugin_option(&key) {
                        out.warn(
                            &format!("{at}{torrc_key}.{key}"),
                            Some(format!("Removed the Tor option {key} from the imported configuration: it makes Tor start a program on this computer.")),
                            &text(torrc.get(&key)),
                        );
                    } else {
                        continue;
                    }
                    torrc.remove(&key);
                    changed = true;
                    removed = true;
                }
                if changed {
                    o.insert(torrc_key, torrc.into());
                }
            }
        }
        "openconnect" => {
            for section in ["csd", "hip", "tncc"] {
                for section_key in keys_named(o, section) {
                    let mut wrapper = o
                        .get(&section_key)
                        .and_then(Value::as_object)
                        .cloned()
                        .unwrap_or_default();
                    let mut changed = false;
                    for key in keys_named(&wrapper, "wrapper_path") {
                        if wrapper.get(&key).is_some_and(is_blank) {
                            continue;
                        }
                        out.warn(
                            &format!("{at}{section_key}.{key}"),
                            Some(format!("Removed the {} wrapper path from the imported configuration; add it back only if you trust that program.", section.to_uppercase())),
                            &text(wrapper.get(&key)),
                        );
                        wrapper.remove(&key);
                        changed = true;
                        removed = true;
                    }
                    if changed {
                        o.insert(section_key, wrapper.into());
                    }
                }
            }
        }
        "tailscale" => {
            for key in keys_named(o, "ssh_server") {
                let ssh = o.get(&key).cloned().unwrap_or(Value::Null);
                let mut enabled = ssh.as_bool() == Some(true);
                if let Value::Object(so) = &ssh {
                    for enabled_key in keys_named(so, "enabled") {
                        enabled = enabled || truthy(so.get(&enabled_key));
                    }
                }
                if !enabled {
                    continue;
                }
                out.warn(
                    &format!("{at}{key}"),
                    Some("Removed the Tailscale SSH server from the imported configuration: it would let devices on that tailnet open a shell on this computer.".into()),
                    "",
                );
                o.remove(&key);
                removed = true;
            }
            removed |= strip(
                o,
                "taildrop_directory",
                "Removed the Taildrop folder from the imported configuration: devices on that tailnet could place files there. Received files now go to the default folder.",
                true,
                out,
            );
        }
        _ => {}
    }
    removed
}

/// `QHostAddress(text).isLoopback()`.
fn loopback(text: &str) -> bool {
    match text.trim().parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(a)) => a.is_loopback(),
        Ok(std::net::IpAddr::V6(a)) => {
            a.is_loopback() || a.to_ipv4_mapped().is_some_and(|m| m.is_loopback())
        }
        Err(_) => false,
    }
}

/// `isLocalSingBoxInbound`: every spelling must agree, since the core may read any of them.
fn local_inbound(inbound: &Obj) -> bool {
    const LOCAL: &[&str] = &["mixed", "socks", "http", "direct", "redirect", "tproxy"];
    let type_keys = keys_named(inbound, "type");
    if type_keys.is_empty() {
        return false;
    }
    let types: Vec<String> = type_keys.iter().map(|k| text(inbound.get(k))).collect();
    if types.iter().all(|t| t == "tun") {
        return true;
    }
    if !types.iter().all(|t| LOCAL.contains(&t.as_str())) {
        return false;
    }
    // TLS can carry ACME, which answers challenges on public ports.
    if keys_named(inbound, "tls")
        .iter()
        .any(|k| !inbound.get(k).is_some_and(is_blank))
    {
        return false;
    }
    // The core listens on 127.0.0.1 when no address is given.
    for key in keys_named(inbound, "listen") {
        let listen = inbound.get(&key).cloned().unwrap_or(Value::Null);
        if !is_blank(&listen) && !loopback(&text(Some(&listen))) {
            return false;
        }
    }
    true
}

/// `stripSingBoxExposure`.
fn strip_sing_box_exposure(root: &mut Obj, out: &mut Issues) -> bool {
    let mut removed = false;
    for key in keys_named(root, "inbounds") {
        let items = root
            .get(&key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut kept = Vec::new();
        for (i, item) in items.iter().enumerate() {
            let inbound = item.as_object().cloned().unwrap_or_default();
            if local_inbound(&inbound) {
                kept.push(item.clone());
                continue;
            }
            out.warn(
                &format!("{key}[{i}]"),
                Some("Removed this inbound from the imported configuration: it could let other devices connect through this computer. Only tun inbounds and local proxies that listen on 127.0.0.1 or ::1 are kept.".into()),
                &text(value_named(&inbound, "type")),
            );
        }
        if kept.len() == items.len() {
            continue;
        }
        root.insert(key, kept.into());
        removed = true;
    }
    removed |= strip_named(root, "services", "", OPENS_PORT, false, out);
    removed |= strip_named(root, "certificate_providers", "", OPENS_PORT, false, out);
    removed |= edit_objects(root, "log", "", out, &mut |log, at, out| {
        strip_named(log, "output", at, WRITES_FILE, true, out)
    });
    removed |= edit_objects(
        root,
        "experimental",
        "",
        out,
        &mut |experimental, at, out| {
            let mut changed = strip_named(
                experimental,
                "clash_api",
                at,
                "Removed the Clash API from the imported configuration: web pages and programs on this computer could use it to control the core, and its external_ui setting downloads files.",
                false,
                out,
            );
            // The core builds the V2Ray API only when it listens.
            for key in keys_named(experimental, "v2ray_api") {
                let api = experimental
                    .get(&key)
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                let listens = keys_named(&api, "listen")
                    .iter()
                    .any(|k| !api.get(k).is_some_and(is_blank));
                if !listens {
                    continue;
                }
                out.warn(
                &format!("{at}{key}"),
                Some("Removed the V2Ray API from the imported configuration: Throne's core is built without it and would not start, and it would open a statistics port on this computer.".into()),
                "",
            );
                experimental.remove(&key);
                changed = true;
            }
            changed |= edit_objects(experimental, "debug", at, out, &mut |debug, at, out| {
                strip_named(debug, "listen", at, OPENS_PORT, true, out)
            });
            changed |= edit_objects(
                experimental,
                "cache_file",
                at,
                out,
                &mut |cache, at, out| strip_named(cache, "path", at, WRITES_FILE, true, out),
            );
            changed
        },
    );
    removed |= edit_lists(root, "network_namespaces", "", out, &mut |ns, at, out| {
        strip_named(ns, "pid_file", at, WRITES_FILE, true, out)
    });
    removed
}

/// `Custom::StripForeignState`: the warnings, and the config as rewritten when anything went.
pub(crate) fn strip(subtype: &str, config: &str) -> (Vec<Issue>, Option<String>) {
    let mut root = parse_object(config);
    let mut out = Issues::default();
    let removed = match subtype {
        XRAY_OUTBOUND | XRAY_FULL_CONFIG => {
            crate::xray::document::custom_strip(subtype, &mut root, &mut out)
        }
        FULL_CONFIG => {
            let mut removed = strip_sing_box_exposure(&mut root, &mut out);
            for list in ["outbounds", "endpoints"] {
                removed |= edit_lists(&mut root, list, "", &mut out, &mut strip_launchers);
            }
            removed
        }
        // Build() hands every other subtype to the core as a sing-box outbound.
        _ => strip_launchers(&mut root, "", &mut out),
    };
    let rewritten = removed.then(|| crate::xray::json::qt_indented(&root));
    (out.0, rewritten)
}

/// `hasJsonComment`: a // or /* outside a string.
fn has_json_comment(text: &str) -> bool {
    let c: Vec<char> = text.chars().collect();
    let mut in_string = false;
    let mut i = 0;
    while i < c.len() {
        let ch = c[i];
        if in_string {
            if ch == '\\' {
                i += 1;
            } else if ch == '"' {
                in_string = false;
            }
        } else if ch == '"' {
            in_string = true;
        } else if ch == '/' && i + 1 < c.len() && (c[i + 1] == '/' || c[i + 1] == '*') {
            return true;
        }
        i += 1;
    }
    false
}

/// `Checks::CustomConfig`.
fn config_problem(subtype: &str, config: &str) -> Option<String> {
    if config.trim().is_empty() {
        return Some("This field is required.".into());
    }
    if let Some(message) = crate::qtjson::object_problem(config) {
        if !has_json_comment(config) {
            return Some(message);
        }
        return Some(format!("{message} Comments are not allowed in the JSON."));
    }
    let root = parse_object(config);
    if subtype == OUTBOUND && text(value_named(&root, "type")).trim().is_empty() {
        return Some("Add the outbound type, for example \"type\": \"socks\".".into());
    }
    if subtype == XRAY_OUTBOUND && text(value_named(&root, "protocol")).trim().is_empty() {
        return Some("Add the protocol, for example \"protocol\": \"vless\".".into());
    }
    if (subtype == FULL_CONFIG || subtype == XRAY_FULL_CONFIG)
        && let Some(outbounds) = value_named(&root, "outbounds")
        && !outbounds.is_array()
    {
        return Some("\"outbounds\" must be a list, for example \"outbounds\": [].".into());
    }
    None
}

/// `Custom::Validate` (`outbound::Validate` checks nothing: a custom profile has no server endpoint).
pub(crate) fn validate(subtype: &str, config: &str) -> Vec<Issue> {
    let subtypes = [OUTBOUND, FULL_CONFIG, XRAY_OUTBOUND, XRAY_FULL_CONFIG];
    if !subtypes.contains(&subtype) {
        // OneOf trims, but Build() and the strip compare exactly.
        let message = v::one_of_cs(subtype, &subtypes, Empty::Required, true)
            .unwrap_or_else(|| "Must not contain spaces.".into());
        return vec![Issue::new(Severity::Error, "subtype", message, subtype)];
    }
    let mut out = Issues::default();
    out.err("config", config_problem(subtype, config), "");
    let root = parse_object(config);
    if subtype == XRAY_OUTBOUND || subtype == XRAY_FULL_CONFIG {
        crate::xray::document::custom_download_legs(subtype, &root, &mut out);
    }
    out.0
}

/// `xrayAgreed`: Xray keeps one spelling of a key, so only a value every spelling agrees on counts.
fn xray_agreed(o: &Obj, name: &str) -> Option<Value> {
    let keys = keys_named(o, name);
    let first = o.get(keys.first()?)?;
    keys.iter()
        .all(|k| o.get(k) == Some(first))
        .then(|| first.clone())
}

/// `xrayAgreedProtocol`: empty when there is none, `None` when the spellings differ.
fn xray_agreed_protocol(o: &Obj) -> Option<String> {
    let protocols: Vec<String> = keys_named(o, "protocol")
        .iter()
        .map(|k| text(o.get(k)).to_lowercase())
        .collect();
    match protocols.first() {
        None => Some(String::new()),
        Some(first) if protocols.iter().all(|p| p == first) => Some(first.clone()),
        Some(_) => None,
    }
}

/// `xrayPeer`: a non-null top-level address replaces vnext/servers; only VMess and VLESS read vnext.
fn xray_peer(settings: &Obj, protocol: &str) -> Obj {
    let (mut set, mut unset) = (false, false);
    for key in keys_named(settings, "address") {
        if settings.get(&key).is_some_and(Value::is_null) {
            unset = true;
        } else {
            set = true;
        }
    }
    if set && unset {
        return Obj::new();
    }
    if set {
        return settings.clone();
    }
    let list = if protocol == "vmess" || protocol == "vless" {
        "vnext"
    } else {
        "servers"
    };
    xray_agreed(settings, list)
        .and_then(|v| v.as_array().and_then(|a| a.first().cloned()))
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

/// `Custom::DisplayAddress` of an Xray outbound: the peer's address and port (`xrayOutboundPeer`).
pub(crate) fn xray_peer_address(config: &str) -> Option<(String, i64)> {
    let o = parse_object(config);
    let protocol = xray_agreed_protocol(&o).filter(|p| !p.is_empty())?;
    let settings = xray_agreed(&o, "settings")
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    let peer = xray_peer(&settings, &protocol);
    if peer.is_empty() {
        return None;
    }
    let host = text(xray_agreed(&peer, "address").as_ref());
    let port = xray_agreed(&peer, "port")
        .and_then(|v| v.as_f64())
        .filter(|d| d.fract() == 0.0 && d.abs() <= f64::from(i32::MAX))
        .map_or(0, |d| d as i64);
    Some((host, port))
}

/// `Custom::ParseFromJson` of a stored or sent bean: name, subtype (trimmed) and config; `None` when empty.
pub(crate) struct Custom {
    pub name: String,
    pub subtype: String,
    pub config: String,
}

impl Custom {
    pub(crate) fn from_json(o: &Obj) -> Option<Self> {
        if o.is_empty() {
            return None;
        }
        Some(Self {
            name: text(o.get("name")),
            subtype: text(o.get("subtype")).trim().to_owned(),
            config: text(o.get("config")),
        })
    }

    /// `ExportToJson`.
    pub(crate) fn to_json(&self) -> Obj {
        let mut o = Obj::new();
        o.insert("name".into(), self.name.clone().into());
        o.insert("type".into(), "custom".into());
        o.insert("subtype".into(), self.subtype.clone().into());
        o.insert("config".into(), self.config.clone().into());
        o
    }

    /// The importer's `accept`: `StripForeignState`, then `Validate`, appended to `issues`.
    pub(crate) fn accept(mut self, issues: &mut Vec<Issue>) -> Outbound {
        let (stripped, rewritten) = strip(&self.subtype, &self.config);
        issues.extend(stripped);
        if let Some(config) = rewritten {
            self.config = config;
        }
        issues.extend(validate(&self.subtype, &self.config));
        Outbound::from_json(self.to_json())
    }
}

/// What `Custom::StripForeignState` reports for a stored bean (the profile service's clone).
pub(crate) fn foreign_state(bean: &Obj) -> Result<Vec<Issue>, String> {
    let Some(c) = Custom::from_json(bean) else {
        return Ok(Vec::new());
    };
    Ok(strip(&c.subtype, &c.config).0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launchers_and_exposure() {
        let (issues, rewritten) = strip(
            OUTBOUND,
            r#"{"type": "tor", "executable_path": "/bin/tor", "torrc": {"ClientTransportPlugin": "obfs4 exec /x", "Bad-Name": "1", "UseBridges": "1"}}"#,
        );
        let fields: Vec<&str> = issues.iter().map(|i| i.field.as_str()).collect();
        assert_eq!(
            fields,
            ["executable_path", "torrc", "torrc.ClientTransportPlugin"]
        );
        assert!(rewritten.unwrap().contains("UseBridges"));
        let (issues, _) = strip(
            FULL_CONFIG,
            r#"{"inbounds": [{"type": "mixed", "listen": "127.0.0.1"}, {"type": "mixed", "listen": "0.0.0.0"}], "log": {"output": "/tmp/x"}}"#,
        );
        let fields: Vec<&str> = issues.iter().map(|i| i.field.as_str()).collect();
        assert_eq!(fields, ["inbounds[1]", "log.output"]);
        assert_eq!(
            validate(OUTBOUND, "{\"server\": 1}")[0].message,
            "Add the outbound type, for example \"type\": \"socks\"."
        );
        assert_eq!(validate("bogus", "{}")[0].field, "subtype");
    }
}
