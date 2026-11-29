//! Xray JSON documents (`Parser::xray`, `Parser::xrayOutbound`): VLESS outbounds become `xrayvless`
//! profiles unless a verbatim copy keeps more, everything else a custom Xray outbound; config arrays become
//! custom Xray full configs. The custom profiles' `StripForeignState` and `Validate` (`custom.cpp`) too.

use serde_json::Value;

use super::json::{Obj, array, keys_named, object, qt_indented, same_name, text};
use super::{Diag, Issues, XrayVless, finalmask, legs};
use crate::diag::{Issue, Scope};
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

/// One entry of the document: its report source, the name an unported entry is listed under, what it became
/// and the issues `Parser::accept` reports with it.
pub(crate) type Item = (String, String, Entry, Vec<Issue>);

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
                let (entry, issues) = custom(FULL_CONFIG, &remarks, cfg, Vec::new());
                out.push((source, String::new(), entry, issues));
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

/// `normalizeXrayVlessForParse`: real Xray VLESS nests the server under settings.vnext[0]; taking only the
/// first server or user is noted.
fn normalize_vless(out: &Obj, notes: &mut Vec<Issue>) -> Option<Obj> {
    if text(out.get("protocol")) != "vless" {
        return None;
    }
    let settings = object(out.get("settings"));
    if settings.contains_key("address") && !settings.contains_key("vnext") {
        return Some(out.clone());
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
    if vnext.len() > 1 {
        notes.push(Issue::warning(
            "vnext",
            format!("Only the first server of {} was imported.", vnext.len()),
        ));
    }
    if users.len() > 1 {
        notes.push(Issue::warning(
            "users",
            format!("Only the first user of {} was imported.", users.len()),
        ));
    }
    let user = object(users.first());
    let mut simple = Obj::new();
    for (key, value) in [
        ("address", first.get("address")),
        ("port", first.get("port")),
        ("id", user.get("id")),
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
    if let Some(v) = user.get("flow") {
        simple.insert("flow".into(), v.clone());
    }
    let mut normalized = out.clone();
    normalized.insert("settings".into(), simple.into());
    Some(normalized)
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

/// An unmodelled key (`XrayUnmodelledKey`): its path, the spelling the model reads (empty when it cannot
/// store the key), and whether losing it weakens the connection.
struct Unmodelled {
    path: String,
    spelling: &'static str,
    protects: bool,
}

fn collect(
    o: &Obj,
    at: &str,
    keys: &[(&'static str, Kind, bool, bool)],
    found: &mut Vec<Unmodelled>,
) {
    for (key, value) in o {
        for &(name, kind, modelled, protects) in keys {
            if !same_name(key, name) {
                continue;
            }
            if (!modelled || key != name) && value_set(value, kind) {
                found.push(Unmodelled {
                    path: format!("{at}{key}"),
                    spelling: if modelled { name } else { "" },
                    protects,
                });
            }
            break;
        }
    }
}

/// `xrayUnmodelledIssue`.
fn unmodelled_issue(key: &Unmodelled) -> Issue {
    if key.spelling.is_empty() {
        return Issue::warning(
            &key.path,
            "A VLESS profile cannot store this setting, so it was ignored. Such an outbound is kept as written only when nothing else in it needs fixing.",
        );
    }
    if key.protects {
        return Issue::error(
            &key.path,
            format!(
                "Rename this key to \"{}\": Throne reads only that spelling, and dropping its value would weaken the connection's security.",
                key.spelling
            ),
        );
    }
    Issue::warning(
        &key.path,
        format!(
            "Rename this key to \"{}\": Throne reads only that spelling, so its value was ignored.",
            key.spelling
        ),
    )
}

/// `xrayUnmodelledKeys`: set security keys Xray reads that the typed VLESS model would drop.
fn unmodelled_keys(out: &Obj) -> Vec<Unmodelled> {
    use Kind::*;
    let mut found = Vec::new();
    collect(
        out,
        "",
        &[("streamSettings", Object, true, true)],
        &mut found,
    );
    let stream = object(out.get("streamSettings"));
    let at = "streamSettings.";
    collect(&stream, at, &[("security", Text, true, true)], &mut found);
    let security = text(stream.get("security")).trim().to_lowercase();
    let cased = stream
        .iter()
        .any(|(k, v)| k != "security" && same_name(k, "security") && value_set(v, Text));
    if cased || security == "tls" {
        collect(
            &stream,
            at,
            &[("tlsSettings", Object, true, true)],
            &mut found,
        );
    }
    if cased || security == "reality" {
        collect(
            &stream,
            at,
            &[("realitySettings", Object, true, true)],
            &mut found,
        );
    }
    if security == "tls" {
        collect(
            &object(stream.get("tlsSettings")),
            "streamSettings.tlsSettings.",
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
            "streamSettings.realitySettings.",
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
    let mut verbatim_issues = Vec::new();
    if protocol == "vless" {
        let mut issues = Vec::new();
        if let Some(normalized) = normalize_vless(out, &mut issues) {
            let mut typed = XrayVless::default();
            let scope = Scope::new();
            let parsed = typed.parse_json(&normalized, &mut Diag::import());
            issues.extend(scope.take());
            drop(scope);
            if parsed {
                let name = typed.name.clone();
                let unmodelled = unmodelled_keys(out);
                let checked = if unmodelled.is_empty() {
                    Vec::new()
                } else {
                    typed.validate()
                };
                // A verbatim copy keeps the original values, so it fits only when Xray accepts them and the typed
                // parse fixed nothing.
                if unmodelled.is_empty()
                    || crate::diag::has_error(&checked)
                    || !issues.is_empty()
                    || typed_repaired(out, &typed)
                {
                    issues.extend(unmodelled.iter().map(unmodelled_issue));
                    let profile = typed.accept(&mut issues);
                    return Some((source, name, Entry::Profile(profile), issues));
                }
                let paths: Vec<&str> = unmodelled.iter().map(|u| u.path.as_str()).collect();
                verbatim_issues.push(Issue::warning(
                    "",
                    format!(
                        "Imported as a custom Xray outbound to keep {}, which a VLESS profile would drop.",
                        paths.join(", ")
                    ),
                ));
            }
        }
    }
    // Kept verbatim, so nothing was lost; the notes of a failed typed parse no longer apply.
    let tag = text(out.get("tag"));
    let (entry, issues) = custom(OUTBOUND, &tag, out.clone(), verbatim_issues);
    Some((source, String::new(), entry, issues))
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

/// `stripNamed`: every non-blank spelling removed, each with a warning; true when any went.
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

type EditAt<'a> = &'a mut dyn FnMut(&mut Obj, &str, &mut Issues) -> bool;

/// `editObjectNamed`.
fn edit_objects(o: &mut Obj, name: &str, at: &str, out: &mut Issues, edit: EditAt) -> bool {
    let mut changed = false;
    for key in keys_named(o, name) {
        if let Some(Value::Object(inner)) = o.get_mut(&key) {
            changed |= edit(inner, &format!("{at}{key}."), out);
        }
    }
    changed
}

/// `editListNamed`.
fn edit_lists(o: &mut Obj, name: &str, at: &str, out: &mut Issues, edit: EditAt) -> bool {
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

/// `stripXrayFilePath`: Xray reads "none" as no file.
fn strip_file_path(o: &mut Obj, name: &str, at: &str, out: &mut Issues) -> bool {
    let mut removed = false;
    for key in keys_named(o, name) {
        let v = &o[&key];
        if is_blank(v) || v.as_str() == Some("none") {
            continue;
        }
        out.warn(
            &format!("{at}{key}"),
            Some(finalmask::WRITES_FILE.into()),
            &text(Some(v)),
        );
        o.remove(&key);
        removed = true;
    }
    removed
}

/// `stripXrayKeyLog` (`StripXrayStreamKeyLog`): TLS key logs of a stream, its download leg and xdns resolvers.
pub(crate) fn strip_stream_key_log(stream: &mut Obj, at: &str, out: &mut Issues) -> bool {
    let mut removed = false;
    for name in ["tlsSettings", "realitySettings"] {
        removed |= edit_objects(stream, name, at, out, &mut |security, at, out| {
            strip_file_path(security, "masterKeyLog", at, out)
        });
    }
    fn strip_download(o: &mut Obj, at: &str, out: &mut Issues) -> bool {
        edit_objects(o, "downloadSettings", at, out, &mut strip_stream_key_log)
    }
    for name in ["xhttpSettings", "splithttpSettings"] {
        removed |= edit_objects(stream, name, at, out, &mut |xhttp, at, out| {
            let a = strip_download(xhttp, at, out);
            let b = edit_objects(xhttp, "extra", at, out, &mut strip_download);
            a || b
        });
    }
    removed |= edit_objects(stream, "finalmask", at, out, &mut finalmask::strip_key_log);
    removed
}

const XRAY_REVERSE: &str = "Removed the reverse proxy from the imported configuration: it would let the server reach this computer and its network.";
const OPENS_PORT: &str = "Removed from the imported configuration: it would open a port on this computer that other devices could reach.";

/// `stripXrayOutbound`.
pub(crate) fn strip_outbound(outbound: &mut Obj, at: &str, out: &mut Issues) -> bool {
    let a = edit_objects(outbound, "settings", at, out, &mut |settings, at, out| {
        strip_named(settings, "reverse", at, XRAY_REVERSE, false, out)
    });
    let b = edit_objects(
        outbound,
        "streamSettings",
        at,
        out,
        &mut strip_stream_key_log,
    );
    a || b
}

/// `stripXrayExposure`: what would open ports, write files or reach out on the sender's behalf.
pub(crate) fn strip_exposure(root: &mut Obj, out: &mut Issues) -> bool {
    let mut removed = strip_named(
        root,
        "inbounds",
        "",
        "Removed the inbounds from the imported configuration: Throne adds its own local inbound, and these could let other devices connect through this computer.",
        false,
        out,
    );
    removed |= strip_named(root, "api", "", OPENS_PORT, false, out);
    removed |= strip_named(root, "metrics", "", OPENS_PORT, false, out);
    removed |= strip_named(root, "reverse", "", XRAY_REVERSE, false, out);
    removed |= strip_named(
        root,
        "env",
        "",
        "Removed the environment variables from the imported configuration: they would apply to Throne's core and to the programs it starts.",
        false,
        out,
    );
    removed |= strip_named(
        root,
        "geodata",
        "",
        "Removed the geodata updater from the imported configuration: it would download files from addresses the sender chose and replace files in Throne's folder.",
        false,
        out,
    );
    removed |= edit_objects(root, "routing", "", out, &mut |routing, at, out| {
        edit_lists(routing, "rules", at, out, &mut |rule, at, out| {
            strip_named(
                rule,
                "webhook",
                at,
                "Removed the webhook from this routing rule: it would send the details of every matching connection to an address the sender chose.",
                false,
                out,
            )
        })
    });
    removed |= edit_objects(root, "log", "", out, &mut |log, at, out| {
        let a = strip_file_path(log, "access", at, out);
        let b = strip_file_path(log, "error", at, out);
        a || b
    });
    removed |= edit_lists(root, "outbounds", "", out, &mut strip_outbound);
    removed
}

/// The download-leg checks of `Custom::Validate` for the Xray subtypes.
pub(crate) fn custom_download_legs(subtype: &str, root: &Obj, out: &mut Issues) {
    if subtype == OUTBOUND {
        legs::download_leg_issues(root, "", out);
        return;
    }
    for key in keys_named(root, "outbounds") {
        for (i, item) in array(root.get(&key)).iter().enumerate() {
            legs::download_leg_issues(&object(Some(item)), &format!("{key}[{i}]."), out);
        }
    }
}

/// `Custom::StripForeignState` for the Xray subtypes.
pub(crate) fn custom_strip(subtype: &str, root: &mut Obj, out: &mut Issues) -> bool {
    if subtype == OUTBOUND {
        strip_outbound(root, "", out)
    } else {
        strip_exposure(root, out)
    }
}

/// A custom Xray profile holding `root` as Qt writes it, after `StripForeignState` and `Validate`, with the
/// issues `Parser::accept` reports.
fn custom(subtype: &str, name: &str, root: Obj, mut issues: Vec<Issue>) -> (Entry, Vec<Issue>) {
    let profile = crate::custom::Custom {
        name: name.to_owned(),
        subtype: subtype.to_owned(),
        config: qt_indented(&root),
    }
    .accept(&mut issues);
    (Entry::Profile(profile), issues)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn run(doc: Value) -> Vec<Entry> {
        entries(&doc, sub_type(&doc).unwrap())
            .into_iter()
            .map(|(_, _, e, _)| e)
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
