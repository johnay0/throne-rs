//! The spellings Go merges into one Xray stream, and the XHTTP download leg Xray dials with them
//! (`xrayStreamEditLive`, `XrayDownloadLeg`, `SetXrayDialerProxy`, `BindXrayDownloadLeg`, `UseXraySystemCA`,
//! `StripXrayDialerState`, `Checks::XrayXHTTPDownloadLeg`, `RouteXrayListenerRulesViaBridge`).
//!
//! An object is addressed by its key path from the outbound, so several spellings can be edited in place.

use serde_json::Value;

use super::Issues;
use super::checks::xray_lower;
use super::json::{Obj, keys_named, remove_named, text};

pub(crate) type Path = Vec<String>;

fn at<'a>(root: &'a Obj, path: &[String]) -> Option<&'a Obj> {
    let mut o = root;
    for key in path {
        o = o.get(key)?.as_object()?;
    }
    Some(o)
}

fn at_mut<'a>(root: &'a mut Obj, path: &[String]) -> Option<&'a mut Obj> {
    let mut o = root;
    for key in path {
        o = o.get_mut(key)?.as_object_mut()?;
    }
    Some(o)
}

fn child(path: &[String], key: &str) -> Path {
    let mut p = path.to_vec();
    p.push(key.to_owned());
    p
}

type Edit<'a> = &'a mut dyn FnMut(&mut Obj, &[Path]);

/// `xrayStreamEditLive`: Go merges every spelling of a pointer field, holders in turn, and a null discards
/// the earlier ones; those are dropped, the live object spellings edited (one created when asked).
fn edit_live(root: &mut Obj, holders: &[Path], name: &str, create: bool, edit: Edit) {
    let mut spellings: Vec<(usize, String)> = Vec::new();
    for (i, holder) in holders.iter().enumerate() {
        if let Some(o) = at(root, holder) {
            for key in keys_named(o, name) {
                spellings.push((i, key));
            }
        }
    }
    let value = |root: &Obj, (h, k): &(usize, String)| {
        at(root, &holders[*h]).and_then(|o| o.get(k)).cloned()
    };
    let discarded = spellings
        .iter()
        .rposition(|s| value(root, s).is_some_and(|v| v.is_null()))
        .map_or(0, |i| i + 1);
    for (h, k) in &spellings[..discarded] {
        if let Some(o) = at_mut(root, &holders[*h]) {
            o.remove(k);
        }
    }
    spellings.drain(..discarded);
    spellings.retain(|s| value(root, s).is_some_and(|v| v.is_object()));
    if spellings.is_empty() {
        if !create || holders.is_empty() {
            return;
        }
        let last = holders.len() - 1;
        if let Some(o) = at_mut(root, &holders[last]) {
            o.insert(name.to_owned(), Value::Object(Obj::new()));
        }
        spellings.push((last, name.to_owned()));
    }
    let live: Vec<Path> = spellings
        .iter()
        .map(|(h, k)| child(&holders[*h], k))
        .collect();
    edit(root, &live);
}

/// `xrayStreamLast`: the value Go keeps across spellings (the last; a null resets only a pointer field).
fn last(root: &Obj, nodes: &[Path], name: &str, pointer: bool) -> Option<Value> {
    let mut result = None;
    for node in nodes {
        let Some(o) = at(root, node) else { continue };
        for key in keys_named(o, name) {
            let v = &o[&key];
            if v.is_null() && !pointer {
                continue;
            }
            result = Some(v.clone());
        }
    }
    result
}

/// `xrayStreamDialsXHTTP`: a set method outranks network; only the XHTTP dialer reads downloadSettings.
fn dials_xhttp(root: &Obj, streams: &[Path]) -> bool {
    let transport = match last(root, streams, "method", true) {
        Some(v) if !v.is_null() => Some(v),
        _ => last(root, streams, "network", true),
    };
    let name = xray_lower(&text(transport.as_ref()));
    name == "xhttp" || name == "splithttp"
}

fn leg_from_holders(root: &mut Obj, holders: &[Path], edit: Edit) {
    let mut extra: Option<Path> = None;
    for holder in holders {
        if let Some(o) = at(root, holder) {
            for key in keys_named(o, "extra") {
                extra = Some(child(holder, &key));
            }
        }
    }
    match extra {
        None => edit_live(root, holders, "downloadSettings", false, edit),
        Some(path) => {
            if at(root, &path).is_some() {
                edit_live(root, &[path], "downloadSettings", false, edit);
            }
        }
    }
}

/// `xrayStreamEditDownloadLeg`: xhttpSettings outranks splithttpSettings, and the last extra spelling wins.
fn edit_download_leg(root: &mut Obj, streams: &[Path], edit: Edit) {
    let mut xhttp = false;
    edit_live(
        root,
        streams,
        "xhttpSettings",
        false,
        &mut |root, holders| {
            xhttp = true;
            leg_from_holders(root, holders, &mut *edit);
        },
    );
    if !xhttp {
        edit_live(
            root,
            streams,
            "splithttpSettings",
            false,
            &mut |root, holders| {
                leg_from_holders(root, holders, &mut *edit);
            },
        );
    }
}

/// `xrayStreamSetSockopt`: every spelling loses the key, written once into the last live sockopt.
fn set_sockopt(root: &mut Obj, streams: &[Path], key: &str, value: &str) {
    edit_live(root, streams, "sockopt", true, &mut |root, sockopts| {
        for s in sockopts {
            if let Some(o) = at_mut(root, s) {
                remove_named(o, key);
            }
        }
        if let Some(o) = sockopts.last().and_then(|s| at_mut(root, s)) {
            o.insert(key.to_owned(), value.into());
        }
    });
}

fn root() -> Vec<Path> {
    vec![Vec::new()]
}

/// `XrayDownloadLeg`: the spellings of the download leg Xray dials for this outbound, in decode order.
pub(crate) fn download_leg(outbound: &Obj) -> Vec<Obj> {
    let mut copy = outbound.clone();
    let mut leg = Vec::new();
    edit_live(
        &mut copy,
        &root(),
        "streamSettings",
        false,
        &mut |root, streams| {
            if !dials_xhttp(root, streams) {
                return;
            }
            edit_download_leg(root, streams, &mut |root, spellings| {
                for s in spellings {
                    if let Some(o) = at(root, s) {
                        leg.push(o.clone());
                    }
                }
            });
        },
    );
    leg
}

/// `XrayLegProtection`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LegProtection {
    Verified,
    Unverified,
    Plain,
}

/// `XrayDownloadLegProtection`: how the leg's spellings protect it, and the server it dials.
pub(crate) fn download_leg_protection(leg: &[Obj]) -> (LegProtection, String) {
    let mut root = Obj::new();
    let mut nodes: Vec<Path> = Vec::new();
    for (i, spelling) in leg.iter().enumerate() {
        root.insert(i.to_string(), Value::Object(spelling.clone()));
        nodes.push(vec![i.to_string()]);
    }
    let server = text(last(&root, &nodes, "address", true).as_ref());
    let security = xray_lower(&text(last(&root, &nodes, "security", false).as_ref()));
    if security == "reality" {
        return (LegProtection::Verified, server);
    }
    if security != "tls" {
        return (LegProtection::Plain, server);
    }
    let mut insecure = false;
    let mut pinned = false;
    edit_live(&mut root, &nodes, "tlsSettings", false, &mut |root, tls| {
        insecure = last(root, tls, "allowInsecure", false)
            .as_ref()
            .and_then(Value::as_bool)
            .unwrap_or(false);
        // Xray verifies against a pin or the names it is given even with allowInsecure; it splits both on commas and skips blanks.
        for name in ["pinnedPeerCertSha256", "verifyPeerCertByName"] {
            let entries = text(last(root, tls, name, false).as_ref());
            pinned = pinned || entries.split(',').any(|e| !e.trim().is_empty());
        }
    });
    let protection = if insecure && !pinned {
        LegProtection::Unverified
    } else {
        LegProtection::Verified
    };
    (protection, server)
}

/// `SetXrayDialerProxy`: every leg dials through the outbound tagged `tag`.
pub fn set_dialer_proxy(outbound: &mut Obj, tag: &str) {
    edit_live(
        outbound,
        &root(),
        "streamSettings",
        true,
        &mut |root, streams| {
            set_sockopt(root, streams, "dialerProxy", tag);
            edit_download_leg(root, streams, &mut |root, leg| {
                set_sockopt(root, leg, "dialerProxy", tag)
            });
        },
    );
}

/// `BindXrayDownloadLeg`: the download leg binds to `iface` unless it names an interface of its own.
pub(crate) fn bind_download_leg(outbound: &mut Obj, iface: &str) {
    if iface.is_empty() {
        return;
    }
    edit_live(
        outbound,
        &root(),
        "streamSettings",
        false,
        &mut |root, streams| {
            edit_download_leg(root, streams, &mut |root, leg| {
                let mut pinned = false;
                edit_live(root, leg, "sockopt", false, &mut |root, sockopts| {
                    pinned = !text(last(root, sockopts, "interface", false).as_ref()).is_empty();
                });
                if !pinned {
                    set_sockopt(root, leg, "interface", iface);
                }
            });
        },
    );
}

/// `StripXrayDialerState`: dialerProxy and domainStrategy leave every sockopt spelling; true when any went.
pub(crate) fn strip_dialer_state(stream: &mut Obj) -> bool {
    let mut changed = false;
    for key in keys_named(stream, "sockopt") {
        if let Some(Value::Object(sockopt)) = stream.get_mut(&key) {
            let a = remove_named(sockopt, "dialerProxy");
            let b = remove_named(sockopt, "domainStrategy");
            changed |= a || b;
        }
    }
    changed
}

/// `UseXraySystemCA`: useSystemCA in every TLS block Xray reads, unless the block sets it itself.
pub fn use_system_ca(outbound: &mut Obj) {
    fn apply(root: &mut Obj, streams: &[Path]) {
        if xray_lower(&text(last(root, streams, "security", false).as_ref())) != "tls" {
            return;
        }
        edit_live(root, streams, "tlsSettings", true, &mut |root, tls| {
            if last(root, tls, "useSystemCA", false).is_some() {
                return;
            }
            if let Some(o) = tls.last().and_then(|p| at_mut(root, p)) {
                o.insert("useSystemCA".into(), true.into());
            }
        });
    }
    edit_live(
        outbound,
        &root(),
        "streamSettings",
        false,
        &mut |root, streams| {
            apply(root, streams);
            edit_download_leg(root, streams, &mut |root, leg| apply(root, leg));
        },
    );
}

/// A node's path in messages: the prefix, then its keys, ending in '.' ("" for the root itself).
fn node_at(prefix: &str, path: &[String]) -> String {
    let mut at = prefix.to_owned();
    for key in path {
        at.push_str(key);
        at.push('.');
    }
    at
}

/// `xrayStreamLast` with `at`: the value and the path of the spelling it came from.
fn last_at(
    root: &Obj,
    nodes: &[Path],
    name: &str,
    pointer: bool,
    prefix: &str,
) -> Option<(Value, String)> {
    let mut result = None;
    for node in nodes {
        let Some(o) = at(root, node) else { continue };
        for key in keys_named(o, name) {
            let v = &o[&key];
            if v.is_null() && !pointer {
                continue;
            }
            result = Some((v.clone(), node_at(prefix, node) + &key));
        }
    }
    result
}

/// `xrayStreamDownloadEndpoint`: what crashes Xray's XHTTP dialer.
fn download_endpoint_issues(root: &Obj, leg: &[Path], prefix: &str, out: &mut Issues) {
    let at = leg
        .last()
        .map(|p| node_at(prefix, p))
        .unwrap_or_else(|| prefix.to_owned());
    let address = last_at(root, leg, "address", true, prefix);
    let port = last_at(root, leg, "port", false, prefix);
    let method = last_at(root, leg, "method", true, prefix);
    let network = last_at(root, leg, "network", true, prefix);
    let by_method = matches!(&method, Some((v, _)) if !v.is_null());
    let (transport, transport_at) = if by_method {
        method.clone().unwrap_or((Value::Null, String::new()))
    } else {
        match &network {
            Some((v, p)) => (v.clone(), p.clone()),
            None => (Value::Null, at.clone() + "network"),
        }
    };
    let undefined = !by_method && network.is_none();
    let name = match &transport {
        Value::String(s) => xray_lower(s),
        Value::Null => "tcp".into(),
        _ if undefined => "tcp".into(),
        _ => String::new(),
    };
    if name != "xhttp" && name != "splithttp" {
        out.err(
            &transport_at,
            Some("The download leg must use XHTTP too: write \"network\": \"xhttp\".".into()),
            &text(Some(&transport)),
        );
    }
    let address_ok = matches!(&address, Some((Value::String(s), _)) if !s.trim().is_empty());
    if !address_ok {
        let address_at = address.map_or_else(|| at.clone() + "address", |(_, p)| p);
        out.err(
            &address_at,
            Some(
                "Add the download server's address, for example \"address\": \"dl.example.com\"."
                    .into(),
            ),
            "",
        );
    }
    let port_ok = matches!(&port, Some((Value::Number(n), _)) if n.as_f64().is_some_and(|d| d.fract() == 0.0 && (1.0..=65535.0).contains(&d)));
    if !port_ok {
        let port_at = port.map_or_else(|| at.clone() + "port", |(_, p)| p);
        out.err(
            &port_at,
            Some("Must be a port number from 1 to 65535, written without quotes, for example \"port\": 443.".into()),
            "",
        );
    }
}

/// `Checks::XrayXHTTPDownloadLeg`: the download leg's problems, paths starting at `prefix`.
pub(crate) fn download_leg_issues(outbound: &Obj, prefix: &str, out: &mut Issues) {
    let mut copy = outbound.clone();
    edit_live(
        &mut copy,
        &root(),
        "streamSettings",
        false,
        &mut |root, streams| {
            if !dials_xhttp(root, streams) {
                return;
            }
            edit_download_leg(root, streams, &mut |root, leg| {
                download_endpoint_issues(root, leg, prefix, out);
            });
        },
    );
}

/// The first error of `Checks::XrayXHTTPDownloadLeg` for an outbound.
#[cfg(test)]
fn download_leg_errors(outbound: &Obj) -> super::checks::Check {
    let mut out = Issues::default();
    download_leg_issues(outbound, "", &mut out);
    out.0
        .iter()
        .find(|i| i.is_error())
        .map(|i| i.message.clone())
}

/// The inbound Throne feeds an Xray full config through.
pub const FULL_CONFIG_BRIDGE_TAG: &str = "throne-bridge";

/// `RouteXrayListenerRulesViaBridge`: rules bound to a client listener inbound also take the bridge.
pub fn route_listener_rules_via_bridge(config: &mut Obj) {
    let mut listeners: Vec<String> = Vec::new();
    for inbound in super::json::array(config.get("inbounds")) {
        let inbound = super::json::object(Some(&inbound));
        let tag = text(inbound.get("tag"));
        if tag.is_empty() {
            continue;
        }
        let protocol = xray_lower(&text(inbound.get("protocol")));
        let transparent = (protocol == "dokodemo-door" || protocol == "tunnel")
            && super::json::flag(
                super::json::object(inbound.get("settings")).get("followRedirect"),
            );
        if transparent || matches!(protocol.as_str(), "socks" | "mixed" | "http" | "tun") {
            listeners.push(tag);
        }
    }
    if listeners.is_empty() {
        return;
    }
    let mut routing = super::json::object(config.get("routing"));
    let mut rules = super::json::array(routing.get("rules"));
    let mut changed = false;
    for rule in rules.iter_mut() {
        let mut r = super::json::object(Some(rule));
        let tags: Vec<String> = match r.get("inboundTag") {
            Some(Value::String(s)) => s.split(',').map(str::to_owned).collect(),
            Some(Value::Array(a)) => a.iter().map(|t| text(Some(t))).collect(),
            _ => Vec::new(),
        };
        if tags.iter().any(|t| t == FULL_CONFIG_BRIDGE_TAG)
            || !tags.iter().any(|t| listeners.contains(t))
        {
            continue;
        }
        let mut tags = tags;
        tags.push(FULL_CONFIG_BRIDGE_TAG.into());
        r.insert("inboundTag".into(), tags.into());
        *rule = Value::Object(r);
        changed = true;
    }
    if !changed {
        return;
    }
    routing.insert("rules".into(), rules.into());
    config.insert("routing".into(), routing.into());
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn o(v: Value) -> Obj {
        v.as_object().cloned().unwrap()
    }

    #[test]
    fn dialer_proxy_reaches_the_download_leg() {
        let mut out = o(
            json!({"protocol": "vless", "streamSettings": {"network": "xhttp",
            "xhttpSettings": {"extra": {"downloadSettings": {"address": "dl", "port": 443, "network": "xhttp",
            "sockopt": {"DialerProxy": "x"}}}}}}),
        );
        set_dialer_proxy(&mut out, "config-1");
        assert_eq!(
            out["streamSettings"]["sockopt"],
            json!({"dialerProxy": "config-1"})
        );
        assert_eq!(
            out["streamSettings"]["xhttpSettings"]["extra"]["downloadSettings"]["sockopt"],
            json!({"dialerProxy": "config-1"})
        );
        assert!(download_leg_errors(&out).is_none());
        let bad = o(
            json!({"streamSettings": {"network": "xhttp", "xhttpSettings": {"downloadSettings": {"port": 443}}}}),
        );
        assert!(download_leg_errors(&bad).is_some());
    }

    #[test]
    fn system_ca_only_under_tls() {
        let mut out =
            o(json!({"streamSettings": {"security": "tls", "tlsSettings": {"serverName": "a"}}}));
        use_system_ca(&mut out);
        assert_eq!(
            out["streamSettings"]["tlsSettings"]["useSystemCA"],
            json!(true)
        );
        let mut plain = o(json!({"streamSettings": {"security": "none"}}));
        use_system_ca(&mut plain);
        assert_eq!(plain, o(json!({"streamSettings": {"security": "none"}})));
    }
}
