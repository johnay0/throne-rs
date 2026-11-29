//! Xray JSON documents (`Parser::xray`, `Parser::xrayOutbound`): VLESS outbounds become `xrayvless`
//! profiles unless a verbatim copy keeps more, everything else a custom Xray outbound; config arrays become
//! custom Xray full configs. The custom profiles' `StripForeignState` and `Validate` (`custom.cpp`) too.

use serde_json::Value;

use super::checks::Check;
use super::checks::check;
use super::json::{Obj, array, keys_named, object, qt_indented, same_name, text};
use super::{Diag, XrayVless, finalmask, legs};
use crate::Outbound;
use crate::singbox::Entry;

/// `XraySubType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sub {
    OutboundInJson,
    OutboundArray,
    OutboundObject,
    ConfigArray,
}

fn has_protocol_outbound(o: &Obj) -> bool {
    o.contains_key("outbounds")
        && array(o.get("outbounds"))
            .iter()
            .any(|i| i.as_object().is_some_and(|i| i.contains_key("protocol")))
}

/// `getXraySubType`: Xray tags outbounds with "protocol" where sing-box uses "type".
pub(crate) fn sub_type(doc: &Value) -> Option<Sub> {
    match doc {
        Value::Object(o) => {
            if has_protocol_outbound(o) {
                Some(Sub::OutboundInJson)
            } else if o.contains_key("protocol") {
                Some(Sub::OutboundObject)
            } else {
                None
            }
        }
        Value::Array(a) => {
            let first = a.first()?.as_object()?;
            if first.contains_key("protocol") {
                Some(Sub::OutboundArray)
            } else if has_protocol_outbound(first) {
                Some(Sub::ConfigArray)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// One entry of the document: its report source, the name an unported entry is listed under, and what it became.
pub(crate) type Item = (String, String, Entry);

/// `parserElide`.
fn elide(text: &str) -> String {
    let t = text.trim();
    if t.chars().count() > 64 {
        format!("{}\u{2026}", t.chars().take(64).collect::<String>())
    } else {
        t.to_owned()
    }
}

fn outbound_source(tag: &str, index: usize) -> String {
    let name = elide(tag);
    if name.is_empty() {
        format!("Xray outbound #{index}")
    } else {
        format!("Xray outbound \"{name}\"")
    }
}

/// `Parser::xray` (and `xrayOutbound` for a single outbound object).
pub(crate) fn entries(doc: &Value, sub: Sub) -> Vec<Item> {
    let mut out = Vec::new();
    match sub {
        Sub::OutboundObject => {
            if let Some(o) = doc.as_object()
                && let Some(item) = outbound(o, 1)
            {
                out.push(item);
            }
        }
        Sub::ConfigArray => {
            for (i, c) in doc.as_array().into_iter().flatten().enumerate() {
                let Some(cfg) = c.as_object() else { continue };
                if !cfg.contains_key("outbounds") {
                    continue;
                }
                let mut cfg = cfg.clone();
                // Throne injects its own bridge inbound; the config's rules keep matching through it.
                legs::route_listener_rules_via_bridge(&mut cfg);
                cfg.remove("inbounds");
                let remarks = text(cfg.get("remarks"));
                let name = elide(&remarks);
                let source = if name.is_empty() {
                    format!("Xray config #{}", i + 1)
                } else {
                    format!("Xray config \"{name}\"")
                };
                out.push((source, String::new(), custom(FULL_CONFIG, &remarks, cfg)));
            }
        }
        Sub::OutboundInJson | Sub::OutboundArray => {
            let list = if sub == Sub::OutboundInJson {
                array(doc.get("outbounds"))
            } else {
                doc.as_array().cloned().unwrap_or_default()
            };
            for (i, o) in list.iter().enumerate() {
                if let Some(o) = o.as_object()
                    && let Some(item) = outbound(o, i + 1)
                {
                    out.push(item);
                }
            }
        }
    }
    out
}

/// `isXrayInfraProtocol`.
fn is_infra(protocol: &str) -> bool {
    matches!(
        protocol,
        "freedom" | "direct" | "blackhole" | "block" | "dns" | "loopback"
    )
}

/// `normalizeXrayVlessForParse`: real Xray VLESS nests the server under settings.vnext[0]. The flag is
/// whether only the first server or user was taken (a warning).
fn normalize_vless(out: &Obj) -> Option<(Obj, bool)> {
    if text(out.get("protocol")) != "vless" {
        return None;
    }
    let settings = object(out.get("settings"));
    if settings.contains_key("address") && !settings.contains_key("vnext") {
        return Some((out.clone(), false));
    }
    let vnext = array(settings.get("vnext"));
    let first = object(vnext.first());
    if first.is_empty() {
        return None;
    }
    let users = array(first.get("users"));
    if users.is_empty() {
        return None;
    }
    let user = object(users.first());
    let mut simple = Obj::new();
    for (key, value) in [
        ("address", first.get("address")),
        ("port", first.get("port")),
        ("id", user.get("id")),
        ("flow", user.get("flow")),
    ] {
        if let Some(v) = value {
            simple.insert(key.into(), v.clone());
        }
    }
    simple.insert(
        "encryption".into(),
        user.get("encryption")
            .cloned()
            .unwrap_or_else(|| "none".into()),
    );
    let mut normalized = out.clone();
    normalized.insert("settings".into(), simple.into());
    Some((normalized, vnext.len() > 1 || users.len() > 1))
}

#[derive(Clone, Copy)]
enum Kind {
    Flag,
    Text,
    TextOrList,
    Object,
}

/// `xrayValueSet`: a value of the wrong type makes Xray refuse the outbound, so it does not count.
fn value_set(v: &Value, kind: Kind) -> bool {
    let txt = v.as_str().is_some_and(|s| !s.trim().is_empty());
    match kind {
        Kind::Flag => v.as_bool() == Some(true),
        Kind::Text => txt,
        Kind::TextOrList => txt || v.as_array().is_some_and(|a| !a.is_empty()),
        Kind::Object => v.as_object().is_some_and(|o| !o.is_empty()),
    }
}

/// An unmodelled key: whether the model reads another spelling of it, and whether it protects the connection.
struct Unmodelled {
    modelled: bool,
    protects: bool,
}

fn collect(o: &Obj, keys: &[(&str, Kind, bool, bool)], found: &mut Vec<Unmodelled>) {
    for (key, value) in o {
        for &(name, kind, modelled, protects) in keys {
            if !same_name(key, name) {
                continue;
            }
            if (!modelled || key != name) && value_set(value, kind) {
                found.push(Unmodelled { modelled, protects });
            }
            break;
        }
    }
}

/// `xrayUnmodelledKeys`: set security keys Xray reads that the typed VLESS model would drop.
fn unmodelled_keys(out: &Obj) -> Vec<Unmodelled> {
    use Kind::*;
    let mut found = Vec::new();
    collect(out, &[("streamSettings", Object, true, true)], &mut found);
    let stream = object(out.get("streamSettings"));
    collect(&stream, &[("security", Text, true, true)], &mut found);
    let security = text(stream.get("security")).trim().to_lowercase();
    let cased = stream
        .iter()
        .any(|(k, v)| k != "security" && same_name(k, "security") && value_set(v, Text));
    if cased || security == "tls" {
        collect(&stream, &[("tlsSettings", Object, true, true)], &mut found);
    }
    if cased || security == "reality" {
        collect(
            &stream,
            &[("realitySettings", Object, true, true)],
            &mut found,
        );
    }
    if security == "tls" {
        collect(
            &object(stream.get("tlsSettings")),
            &[
                ("serverName", Text, true, false),
                ("pinnedPeerCertSha256", Text, true, true),
                ("verifyPeerCertByName", Text, true, true),
                ("alpn", TextOrList, true, false),
                ("fingerprint", Text, true, false),
                ("cipherSuites", Text, true, false),
                ("echConfigList", Text, true, true),
                ("useSystemCA", Flag, true, false),
                ("allowInsecure", Flag, false, false),
                ("minVersion", Text, false, false),
                ("maxVersion", Text, false, false),
                ("curvePreferences", TextOrList, false, false),
            ],
            &mut found,
        );
    } else if security == "reality" {
        collect(
            &object(stream.get("realitySettings")),
            &[
                ("serverName", Text, true, false),
                ("fingerprint", Text, true, false),
                ("password", Text, true, true),
                ("publicKey", Text, true, true),
                ("shortId", Text, true, true),
                ("spiderX", Text, true, false),
                ("mldsa65Verify", Text, true, true),
            ],
            &mut found,
        );
    }
    found
}

/// `xrayTypedRepaired`: values the typed parse fixes without a note, which a verbatim copy would keep.
fn typed_repaired(out: &Obj, typed: &XrayVless) -> bool {
    let differs = |o: &Obj, key: &str, kept: &str| text(o.get(key)) != kept;
    let settings = object(out.get("settings"));
    let user = if settings.contains_key("vnext") {
        let first = object(array(settings.get("vnext")).first());
        object(array(first.get("users")).first())
    } else {
        settings
    };
    if differs(&user, "flow", &typed.flow) || differs(&user, "encryption", &typed.encryption) {
        return true;
    }
    let stream = object(out.get("streamSettings"));
    let s = &typed.stream;
    if stream.contains_key("security") && text(stream.get("security")).to_lowercase() != s.security
    {
        return true;
    }
    if s.finalmask != object(stream.get("finalmask")) {
        return true;
    }
    for (k, v) in &stream {
        if !same_name(k, "sockopt") {
            continue;
        }
        let sockopt = object(Some(v));
        if sockopt
            .keys()
            .any(|key| same_name(key, "dialerProxy") || same_name(key, "domainStrategy"))
        {
            return true;
        }
    }
    for mut leg in legs::download_leg(out) {
        if legs::strip_dialer_state(&mut leg) {
            return true;
        }
    }
    if s.security == "tls" {
        return differs(
            &object(stream.get("tlsSettings")),
            "fingerprint",
            &s.tls.fingerprint,
        );
    }
    if s.security != "reality" {
        return false;
    }
    let reality = object(stream.get("realitySettings"));
    let password = text(reality.get("password"));
    if !password.is_empty() && password.trim().is_empty() {
        return true;
    }
    let key_field = if password.trim().is_empty() {
        "publicKey"
    } else {
        "password"
    };
    let r = &s.reality;
    r.fingerprint.to_lowercase() == "unsafe"
        || differs(&reality, "fingerprint", &r.fingerprint)
        || differs(&reality, key_field, &r.password)
        || differs(&reality, "shortId", &r.short_id)
        || differs(&reality, "mldsa65Verify", &r.mldsa65_verify)
}

/// `Parser::xrayOutbound`.
fn outbound(out: &Obj, index: usize) -> Option<Item> {
    let protocol = text(out.get("protocol"));
    if out.is_empty() || is_infra(&protocol) {
        return None;
    }
    let source = outbound_source(&text(out.get("tag")), index);
    if protocol == "vless"
        && let Some((normalized, only_first)) = normalize_vless(out)
    {
        let mut diag = Diag::import();
        let mut typed = XrayVless::default();
        if typed.parse_json(&normalized, &mut diag) {
            let name = typed.name.clone();
            if let Some(what) = diag.unported {
                return Some((source, name, Entry::Unported("xrayvless".into(), what)));
            }
            let unmodelled = unmodelled_keys(out);
            let typed_fits = unmodelled.is_empty()
                || typed.validate().is_some()
                || only_first
                || diag.warned
                || typed_repaired(out, &typed);
            if typed_fits {
                if unmodelled.iter().any(|u| u.modelled && u.protects) {
                    return Some((
                        source,
                        name,
                        Entry::Refused(
                            "Rename this key: Throne reads only Xray's spelling, and dropping its value would weaken the connection's security."
                                .into(),
                        ),
                    ));
                }
                let entry = match typed.accept() {
                    Ok(o) => Entry::Profile(o),
                    Err(reason) => Entry::Refused(reason),
                };
                return Some((source, name, entry));
            }
        }
    }
    // Kept verbatim, so nothing was lost.
    let tag = text(out.get("tag"));
    Some((source, String::new(), custom(OUTBOUND, &tag, out.clone())))
}

const OUTBOUND: &str = "xrayoutbound";
const FULL_CONFIG: &str = "xrayfullconfig";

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

/// `stripNamed`: every non-blank spelling removed; true when any went.
fn strip_named(o: &mut Obj, name: &str) -> bool {
    let mut removed = false;
    for key in keys_named(o, name) {
        if o.get(&key).is_some_and(is_blank) {
            continue;
        }
        o.remove(&key);
        removed = true;
    }
    removed
}

/// `editObjectNamed`.
fn edit_objects(o: &mut Obj, name: &str, edit: &mut dyn FnMut(&mut Obj) -> bool) -> bool {
    let mut changed = false;
    for key in keys_named(o, name) {
        if let Some(Value::Object(inner)) = o.get_mut(&key) {
            changed |= edit(inner);
        }
    }
    changed
}

/// `editListNamed`.
fn edit_lists(o: &mut Obj, name: &str, edit: &mut dyn FnMut(&mut Obj) -> bool) -> bool {
    let mut changed = false;
    for key in keys_named(o, name) {
        if let Some(Value::Array(items)) = o.get_mut(&key) {
            for item in items.iter_mut() {
                if let Value::Object(inner) = item {
                    changed |= edit(inner);
                }
            }
        }
    }
    changed
}

/// `stripXrayFilePath`: Xray reads "none" as no file.
fn strip_file_path(o: &mut Obj, name: &str) -> bool {
    let mut removed = false;
    for key in keys_named(o, name) {
        let v = &o[&key];
        if is_blank(v) || v.as_str() == Some("none") {
            continue;
        }
        o.remove(&key);
        removed = true;
    }
    removed
}

/// `stripXrayKeyLog` (`StripXrayStreamKeyLog`): TLS key logs of a stream, its download leg and xdns resolvers.
pub(crate) fn strip_stream_key_log(stream: &mut Obj) -> bool {
    let mut removed = false;
    for name in ["tlsSettings", "realitySettings"] {
        removed |= edit_objects(stream, name, &mut |security| {
            strip_file_path(security, "masterKeyLog")
        });
    }
    fn strip_download(o: &mut Obj) -> bool {
        edit_objects(o, "downloadSettings", &mut strip_stream_key_log)
    }
    for name in ["xhttpSettings", "splithttpSettings"] {
        removed |= edit_objects(stream, name, &mut |xhttp| {
            let a = strip_download(xhttp);
            let b = edit_objects(xhttp, "extra", &mut strip_download);
            a || b
        });
    }
    removed |= edit_objects(stream, "finalmask", &mut finalmask::strip_key_log);
    removed
}

/// `stripXrayOutbound`.
pub(crate) fn strip_outbound(outbound: &mut Obj) -> bool {
    let a = edit_objects(outbound, "settings", &mut |settings| {
        strip_named(settings, "reverse")
    });
    let b = edit_objects(outbound, "streamSettings", &mut strip_stream_key_log);
    a || b
}

/// `stripXrayExposure`: what would open ports, write files or reach out on the sender's behalf.
pub(crate) fn strip_exposure(root: &mut Obj) -> bool {
    let mut removed = false;
    for name in ["inbounds", "api", "metrics", "reverse", "env", "geodata"] {
        removed |= strip_named(root, name);
    }
    removed |= edit_objects(root, "routing", &mut |routing| {
        edit_lists(routing, "rules", &mut |rule| strip_named(rule, "webhook"))
    });
    removed |= edit_objects(root, "log", &mut |log| {
        let a = strip_file_path(log, "access");
        let b = strip_file_path(log, "error");
        a || b
    });
    removed |= edit_lists(root, "outbounds", &mut strip_outbound);
    removed
}

/// `customValueNamed`: the first spelling's value.
fn value_named<'a>(o: &'a Obj, name: &str) -> Option<&'a Value> {
    keys_named(o, name).first().and_then(|k| o.get(k))
}

/// The errors of `Custom::Validate` for the Xray subtypes.
fn custom_errors(subtype: &str, root: &Obj) -> Check {
    if subtype == OUTBOUND {
        if text(value_named(root, "protocol")).trim().is_empty() {
            return Some("Add the protocol, for example \"protocol\": \"vless\".".into());
        }
        return legs::download_leg_errors(root);
    }
    if let Some(outbounds) = value_named(root, "outbounds")
        && !outbounds.is_array()
    {
        return Some("\"outbounds\" must be a list, for example \"outbounds\": [].".into());
    }
    for key in keys_named(root, "outbounds") {
        for item in array(root.get(&key)) {
            check!(legs::download_leg_errors(&object(Some(&item))));
        }
    }
    None
}

/// A custom Xray profile holding `root` as Qt writes it, after `StripForeignState` and `Validate`.
fn custom(subtype: &str, name: &str, mut root: Obj) -> Entry {
    if subtype == OUTBOUND {
        strip_outbound(&mut root);
    } else {
        strip_exposure(&mut root);
    }
    if let Some(problem) = custom_errors(subtype, &root) {
        return Entry::Refused(problem);
    }
    let mut o = Obj::new();
    o.insert("name".into(), name.into());
    o.insert("type".into(), "custom".into());
    o.insert("subtype".into(), subtype.into());
    o.insert("config".into(), qt_indented(&root).into());
    Entry::Profile(Outbound::from_json(o))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn run(doc: Value) -> Vec<Entry> {
        entries(&doc, sub_type(&doc).unwrap())
            .into_iter()
            .map(|(_, _, e)| e)
            .collect()
    }

    #[test]
    fn vnext_vless_is_typed_others_custom() {
        let out = run(json!({"outbounds": [
            {"tag": "v", "protocol": "vless", "settings": {"vnext": [{"address": "a.example", "port": 443, "users": [{"id": "11111111-2222-3333-4444-555555555555", "encryption": "none"}]}]},
             "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "a.example"}}},
            {"tag": "t", "protocol": "trojan", "settings": {"servers": [{"address": "t", "port": 443, "password": "p"}]}},
            {"tag": "direct", "protocol": "freedom"}
        ]}));
        assert_eq!(out.len(), 2);
        let Entry::Profile(v) = &out[0] else { panic!() };
        assert_eq!(v.json()["streamSettings"]["network"], json!("raw"));
        let Entry::Profile(c) = &out[1] else { panic!() };
        assert_eq!(c.json()["subtype"], json!("xrayoutbound"));
        assert_eq!(c.json()["name"], json!("t"));
    }
}
