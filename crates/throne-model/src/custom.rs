//! Custom profiles (`src/configs/outbounds/custom.cpp`): `StripForeignState`, which removes what would start
//! programs, open ports or write files, and `Validate`, for the sing-box outbound and full-config subtypes and
//! the Xray ones (whose strip lives in `xray::document`).

use serde_json::{Map, Value};

use crate::Outbound;
use crate::diag::rules::{self as v, Empty};
use crate::diag::{Issue, Severity};
use crate::security::{
    SecurityInfo, SecurityLevel, display_transport_name, with_private_server,
    with_xray_download_leg,
};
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

/// `xrayInlinePeer`: Xray lets a non-null top-level address replace vnext/servers, taking the inline user
/// with it; `None` when the spellings disagree.
fn xray_inline_peer(settings: &Obj) -> Option<bool> {
    let (mut set, mut unset) = (false, false);
    for key in keys_named(settings, "address") {
        if settings.get(&key).is_some_and(Value::is_null) {
            unset = true;
        } else {
            set = true;
        }
    }
    if set && unset { None } else { Some(set) }
}

/// `xrayPeer`: a non-null top-level address replaces vnext/servers; only VMess and VLESS read vnext.
fn xray_peer(settings: &Obj, protocol: &str) -> Obj {
    let Some(inline) = xray_inline_peer(settings) else {
        return Obj::new();
    };
    if inline {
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

// ---- security (`Custom::GetSecurity`, `Custom::GetAddress`) ----

/// `xrayAgreed(..).toObject()`.
fn xray_agreed_object(o: &Obj, name: &str) -> Obj {
    xray_agreed(o, name)
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

/// `xrayAgreed(..).toArray().at(0).toObject()`.
fn xray_agreed_first(o: &Obj, name: &str) -> Obj {
    xray_agreed(o, name)
        .and_then(|v| v.as_array().and_then(|a| a.first().cloned()))
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

/// `xrayOutboundPeer`: empty when the protocol is missing or its spellings disagree.
fn xray_outbound_peer(o: &Obj) -> Obj {
    match xray_agreed_protocol(o) {
        Some(protocol) if !protocol.is_empty() => {
            xray_peer(&xray_agreed_object(o, "settings"), &protocol)
        }
        _ => Obj::new(),
    }
}

/// `xrayOutboundAddress`: the destination Xray dials.
fn xray_outbound_address(o: &Obj) -> String {
    text(xray_agreed(&xray_outbound_peer(o), "address").as_ref())
}

/// `xrayVlessEncryption`.
fn xray_vless_encryption(settings: &Obj) -> String {
    let Some(inline) = xray_inline_peer(settings) else {
        return String::new();
    };
    let user = if inline {
        settings.clone()
    } else {
        xray_agreed_first(&xray_peer(settings, "vless"), "users")
    };
    text(xray_agreed(&user, "encryption").as_ref())
}

/// `isXrayInfra`: direct and block are Xray's aliases of freedom and blackhole.
fn xray_infra(protocol: &str) -> bool {
    matches!(
        protocol,
        "freedom" | "direct" | "blackhole" | "block" | "dns" | "loopback"
    )
}

/// `isSingBoxInfra`.
fn sing_box_infra(kind: &str) -> bool {
    matches!(kind, "direct" | "block" | "dns")
}

/// `xrayAgreedName`: empty when there are none, `None` when they differ.
fn xray_agreed_name(lower_cased: &[String]) -> Option<String> {
    match lower_cased.first() {
        None => Some(String::new()),
        Some(first) if lower_cased.iter().all(|n| n == first) => Some(first.clone()),
        Some(_) => None,
    }
}

/// `xrayOutboundSecurity`.
fn xray_outbound_security(o: &Obj) -> SecurityInfo {
    let agreed = xray_agreed_protocol(o);
    if agreed
        .as_deref()
        .is_some_and(|p| p.is_empty() || xray_infra(p))
    {
        return SecurityInfo::default();
    }
    // Disagreeing spellings leave the protocol unknown, so only TLS or REALITY lift the label above Raw.
    let protocol = agreed.unwrap_or_default();

    // Go's decoder fills one stream from every spelling of streamSettings; a null one discards those decoded before it.
    let mut streams: Vec<Obj> = Vec::new();
    let mut streams_known = true;
    for key in keys_named(o, "streamSettings") {
        let v = o.get(&key);
        streams_known = streams_known && v.is_some_and(Value::is_object);
        streams.push(v.and_then(Value::as_object).cloned().unwrap_or_default());
    }
    let first = streams.first().cloned().unwrap_or_default();
    let network = text(value_named(&first, "network")).to_lowercase();
    let finalmask = value_named(&first, "finalmask")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let transport = if crate::xray::checks::normalize_network(&network) == "kcp"
        && crate::xray::finalmask::has_xdns(&finalmask)
    {
        "XDNS".to_owned()
    } else {
        display_transport_name(&network)
    };
    let mut info = SecurityInfo {
        transport,
        ..SecurityInfo::default()
    };

    let mut securities = Vec::new();
    for stream in &streams {
        for key in keys_named(stream, "security") {
            securities.push(text(stream.get(&key)).to_lowercase());
        }
    }
    let security = if streams_known {
        xray_agreed_name(&securities).unwrap_or_default()
    } else {
        String::new()
    };
    if security == "reality" {
        info.label = "Reality".into();
        info.level = SecurityLevel::Secure;
    } else if security == "tls" {
        let mut insecure = false;
        for stream in &streams {
            for tls_key in keys_named(stream, "tlsSettings") {
                let tls = stream
                    .get(&tls_key)
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                for key in keys_named(&tls, "allowInsecure") {
                    insecure = insecure || truthy(tls.get(&key));
                }
            }
        }
        info.label = if insecure { "Insecure TLS" } else { "TLS" }.into();
        info.level = if insecure {
            SecurityLevel::Weak
        } else {
            SecurityLevel::Secure
        };
    } else {
        info.label = "Raw".into();
        info.level = SecurityLevel::None;
    }
    // Shadowsocks, WireGuard and VLESS Encryption wrap the whole connection, both XHTTP legs included; Xray's none and plain ciphers do not encrypt.
    let ss_method = crate::xray::checks::xray_lower(&text(
        xray_agreed(&xray_outbound_peer(o), "method").as_ref(),
    ));
    let encrypts = (protocol == "shadowsocks"
        && !ss_method.is_empty()
        && ss_method != "none"
        && ss_method != "plain")
        || protocol == "wireguard"
        || (protocol == "vless"
            && crate::xray::checks::vless_encrypted(&xray_vless_encryption(&xray_agreed_object(
                o, "settings",
            ))));
    if !encrypts {
        info = with_xray_download_leg(
            info,
            &xray_outbound_address(o),
            &crate::xray::download_leg(o),
        );
    }
    if info.level != SecurityLevel::None {
        return info;
    }
    // Without transport security those still encrypt; VMess counts as insecure.
    if encrypts {
        info.label = "Encrypted".into();
        info.level = SecurityLevel::Secure;
        return info;
    }
    if protocol == "vmess" {
        info.label = "Insecure".into();
        info.level = SecurityLevel::Weak;
    }
    info
}

/// `analyzeXrayOutbound`.
fn analyze_xray_outbound(o: &Obj) -> SecurityInfo {
    with_private_server(xray_outbound_security(o), &xray_outbound_address(o))
}

/// `analyzeSingBoxOutbound`: the outbound loaded as its own type (an unknown one has no security).
fn analyze_sing_box_outbound(o: &Obj) -> SecurityInfo {
    let kind = text(o.get("type"));
    if kind.is_empty()
        || kind == "custom"
        || kind == "selector"
        || kind == "urltest"
        || sing_box_infra(&kind)
    {
        return SecurityInfo::default();
    }
    crate::security::sing_box_outbound_security(o)
}

/// `resolveSingBoxEgress`: the named tag, or the first outbound (sing-box's default egress), through
/// selectors and URL tests.
fn resolve_sing_box_egress(outbounds: &[Value], tag: &str, depth: i32) -> Obj {
    if depth <= 0 || outbounds.is_empty() {
        return Obj::new();
    }
    let as_object = |v: &Value| v.as_object().cloned().unwrap_or_default();
    let target = if tag.is_empty() {
        as_object(&outbounds[0])
    } else {
        outbounds
            .iter()
            .map(as_object)
            .find(|o| text(o.get("tag")) == tag)
            .unwrap_or_default()
    };
    if target.is_empty() {
        return Obj::new();
    }
    let kind = text(target.get("type"));
    if kind == "selector" || kind == "urltest" {
        let subs = target
            .get("outbounds")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut next = text(target.get("default"));
        if next.is_empty() && !subs.is_empty() {
            next = text(subs.first());
        }
        return resolve_sing_box_egress(outbounds, &next, depth - 1);
    }
    if kind.is_empty() || sing_box_infra(&kind) {
        return Obj::new();
    }
    target
}

/// `firstXrayEgress`: Xray routes to the first outbound by default; the first real proxy.
fn first_xray_egress(outbounds: &[Value]) -> Obj {
    outbounds
        .iter()
        .map(|v| v.as_object().cloned().unwrap_or_default())
        .find(|o| !xray_infra(&text(o.get("protocol"))))
        .unwrap_or_default()
}

fn array_of(o: &Obj, key: &str) -> Vec<Value> {
    o.get(key)
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

/// `Custom::GetSecurity` of a stored bean.
pub(crate) fn security(bean: &Obj) -> SecurityInfo {
    let Some(c) = Custom::from_json(bean) else {
        return SecurityInfo::default();
    };
    let config = parse_object(&c.config);
    match c.subtype.as_str() {
        OUTBOUND => analyze_sing_box_outbound(&config),
        FULL_CONFIG => {
            let route = config
                .get("route")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            let egress = resolve_sing_box_egress(
                &array_of(&config, "outbounds"),
                &text(route.get("final")),
                5,
            );
            if egress.is_empty() {
                SecurityInfo::default()
            } else {
                analyze_sing_box_outbound(&egress)
            }
        }
        XRAY_OUTBOUND => analyze_xray_outbound(&config),
        XRAY_FULL_CONFIG => {
            let egress = first_xray_egress(&array_of(&config, "outbounds"));
            if egress.is_empty() {
                SecurityInfo::default()
            } else {
                analyze_xray_outbound(&egress)
            }
        }
        _ => SecurityInfo::default(),
    }
}

/// `Custom::GetAddress` of a stored bean: what `EffectiveSecurity`'s private-server check reads.
pub(crate) fn security_address(bean: &Obj) -> String {
    let Some(c) = Custom::from_json(bean) else {
        return String::new();
    };
    match c.subtype.as_str() {
        OUTBOUND => text(parse_object(&c.config).get("server")),
        XRAY_OUTBOUND => xray_outbound_address(&parse_object(&c.config)),
        _ => String::new(),
    }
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
        Outbound::from_json(self.strip_and_validate(issues))
    }

    /// `StripForeignState`, then `Validate`, appended to `issues`; the bean as stored.
    pub(crate) fn strip_and_validate(&mut self, issues: &mut Vec<Issue>) -> Obj {
        let (stripped, rewritten) = strip(&self.subtype, &self.config);
        issues.extend(stripped);
        if let Some(config) = rewritten {
            self.config = config;
        }
        issues.extend(validate(&self.subtype, &self.config));
        self.to_json()
    }
}

/// What `Custom::StripForeignState` reports for a stored bean (the profile service's clone).
pub(crate) fn foreign_state(bean: &Obj) -> Vec<Issue> {
    let Some(c) = Custom::from_json(bean) else {
        return Vec::new();
    };
    strip(&c.subtype, &c.config).0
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

    fn fields(issues: &[Issue]) -> Vec<&str> {
        issues.iter().map(|i| i.field.as_str()).collect()
    }

    #[test]
    fn sing_box_full_config_exposure_and_launchers() {
        let config = r#"{
            "log": {"output": "/var/log/box.log", "level": "info"},
            "inbounds": [
                {"type": "tun"},
                {"type": "mixed", "listen": "::1"},
                {"type": "socks", "listen": "0.0.0.0", "listen_port": 1080},
                {"type": "http", "tls": {"enabled": true}},
                {"type": "shadowsocks"}
            ],
            "services": [{"type": "resolved"}],
            "certificate_providers": [],
            "experimental": {
                "clash_api": {"external_controller": "0.0.0.0:9090"},
                "v2ray_api": {"stats": {"enabled": true}},
                "V2Ray_API": {"listen": "127.0.0.1:8080"},
                "debug": {"listen": "0.0.0.0:6060"},
                "cache_file": {"enabled": true, "path": "/tmp/cache.db"}
            },
            "network_namespaces": [{"pid_file": "/run/ns.pid"}, {"name": "x"}],
            "outbounds": [
                {"type": "tor", "executable_path": "/usr/bin/tor", "data_directory": "/var/tor", "torrc": {"ServerTransportPlugin": "x exec /y"}},
                {"type": "openconnect", "tncc": {"wrapper_path": "/bin/tncc"}}
            ],
            "endpoints": [{"type": "tailscale", "ssh_server": true, "taildrop_directory": "/home/x"}]
        }"#;
        let (issues, rewritten) = strip(FULL_CONFIG, config);
        assert_eq!(
            fields(&issues),
            [
                "inbounds[2]",
                "inbounds[3]",
                "inbounds[4]",
                "services",
                "log.output",
                "experimental.clash_api",
                "experimental.V2Ray_API",
                "experimental.debug.listen",
                "experimental.cache_file.path",
                "network_namespaces[0].pid_file",
                "outbounds[0].executable_path",
                "outbounds[0].data_directory",
                "outbounds[0].torrc.ServerTransportPlugin",
                "outbounds[1].tncc.wrapper_path",
                "endpoints[0].ssh_server",
                "endpoints[0].taildrop_directory",
            ]
        );
        assert_eq!(issues[0].value, "socks");
        assert_eq!(issues[4].value, "/var/log/box.log");
        assert!(issues.iter().all(|i| !i.is_error()));
        let root = parse_object(&rewritten.unwrap());
        assert_eq!(root["inbounds"].as_array().unwrap().len(), 2);
        assert_eq!(root["log"], serde_json::json!({"level": "info"}));
        assert_eq!(
            root["experimental"]["v2ray_api"],
            serde_json::json!({"stats": {"enabled": true}}),
            "a V2Ray API that does not listen stays"
        );
        assert_eq!(root["certificate_providers"], serde_json::json!([]));
        // Nothing to remove: the config is kept as written.
        let (issues, rewritten) = strip(FULL_CONFIG, r#"{"inbounds": [{"type": "tun"}]}"#);
        assert!(issues.is_empty() && rewritten.is_none());
    }

    #[test]
    fn xray_full_config_exposure() {
        let config = r#"{
            "api": {"tag": "api"},
            "metrics": {},
            "reverse": {"bridges": [{"tag": "b"}]},
            "env": {"XRAY_LOCATION_ASSET": "/tmp"},
            "geodata": {"url": "https://x"},
            "inbounds": [{"protocol": "socks", "port": 1080}],
            "log": {"access": "/tmp/a.log", "error": "none", "loglevel": "debug"},
            "routing": {"rules": [{"outboundTag": "p", "webhook": {"url": "https://h"}}, {"outboundTag": "d"}]},
            "outbounds": [{
                "protocol": "vless",
                "settings": {"reverse": {"tag": "r"}},
                "streamSettings": {
                    "security": "tls",
                    "tlsSettings": {"masterKeyLog": "/tmp/keys"},
                    "xhttpSettings": {"extra": {"downloadSettings": {"realitySettings": {"masterKeyLog": "/tmp/dl"}}}}
                }
            }]
        }"#;
        let (issues, rewritten) = strip(XRAY_FULL_CONFIG, config);
        assert_eq!(
            fields(&issues),
            [
                "inbounds",
                "api",
                "reverse",
                "env",
                "geodata",
                "routing.rules[0].webhook",
                "log.access",
                "outbounds[0].settings.reverse",
                "outbounds[0].streamSettings.tlsSettings.masterKeyLog",
                "outbounds[0].streamSettings.xhttpSettings.extra.downloadSettings.realitySettings.masterKeyLog",
            ],
            "an empty metrics object and an \"none\" log are no exposure"
        );
        let root = parse_object(&rewritten.unwrap());
        assert_eq!(
            root["log"],
            serde_json::json!({"error": "none", "loglevel": "debug"})
        );
        assert_eq!(root["metrics"], serde_json::json!({}));
        let (issues, _) = strip(
            XRAY_OUTBOUND,
            r#"{"protocol": "vless", "settings": {"Reverse": {"tag": "r"}}}"#,
        );
        assert_eq!(fields(&issues), ["settings.Reverse"]);
    }

    #[test]
    fn stored_beans() {
        let mut bean = Obj::new();
        assert!(foreign_state(&bean).is_empty());
        bean.insert("subtype".into(), " outbound ".into());
        bean.insert(
            "config".into(),
            r#"{"type": "tailscale", "ssh_server": {"enabled": true}}"#.into(),
        );
        assert_eq!(fields(&foreign_state(&bean)), ["ssh_server"]);
    }
}
