//! What 1.4.5's editors add around the stored fields: the warnings only the editor raises (`bindValidation`
//! rules no `Validate` holds), DNSTT's "Payload per Query" readout (`EditDnstt::updatePayload`), the bind
//! interface and address suggestions (`populateBindCombo`, with their histories), and whether an edit moved the
//! server, which clears the profile's test results (`DialogEditProfile::accept`).

use serde_json::Value;
use throne_model::diag::{Issue, Severity};

use super::{Checked, Form, Obj, states, store};

/// The rows taking the bind suggestions, and the history each keeps (`dial_*_history`).
const BIND_ROWS: [(&str, &str); 3] = [
    ("bind_interface", "dial_bind_ifc_history"),
    ("inet4_bind_address", "dial_inet4_bind_history"),
    ("inet6_bind_address", "dial_inet6_bind_history"),
];

fn warning(field: &str, message: &str) -> Issue {
    Issue::new(Severity::Warning, field, message, "")
}

/// `ECH::SetQueryTarget`'s resolver part of the Query Name / Resolver text.
fn ech_resolver(text: &str) -> &str {
    let v = text.trim();
    match v.find("://") {
        Some(scheme) => match v.find('+') {
            Some(plus) if plus > 0 && plus < scheme => v[plus + 1..].trim(),
            _ => v,
        },
        None => "",
    }
}

/// The editor-only warnings for these values and the bean they store.
pub fn editor_warnings(
    form: &Form,
    values: &[String],
    bean: &Obj,
    settings: &throne_model::Settings,
) -> Vec<Issue> {
    let shown = states(form, values);
    let get = |key: &str| -> Option<&str> {
        let i = form.index(key)?;
        shown[i].visible.then(|| values[i].as_str())
    };
    let mut out = Vec::new();
    // `dialog_edit_profile_singbox.cpp`.
    if let Some(sid) = get("tls.reality.short_id")
        && !sid.trim().is_empty()
        && get("tls.reality.public_key").is_none_or(|k| k.trim().is_empty())
    {
        out.push(warning(
            "tls.reality.short_id",
            "The short ID has no effect without a Reality public key, so Reality stays off.",
        ));
    }
    // `EditAdvanced::bindValidation`.
    if get("tcp_fast_open") == Some("true") {
        if form.profile_type == "anytls" {
            out.push(warning(
                "tcp_fast_open",
                "AnyTLS does not support TCP Fast Open, so it is turned off when the profile starts.",
            ));
        }
        // `CustomFragmentApplies`: the build drops TFO for the dialer's fragment.
        let mut probe = bean.clone();
        probe.insert("tcp_fast_open".into(), true.into());
        let built =
            throne_config::build_outbound(&throne_model::Outbound::from_json(probe), settings);
        if built.is_ok_and(|o| o.contains_key("tls_fragment")) {
            out.push(warning(
                "tcp_fast_open",
                "TCP Fast Open is ignored while the custom TLS fragment is on.",
            ));
        }
    }
    if let Some(target) = get("tls.ech.query_server_name") {
        let resolver = ech_resolver(target);
        if !resolver.is_empty() {
            match throne_config::parse_dns_address(resolver) {
                Err(why) => out.push(warning("tls.ech.query_server_name", &why)),
                Ok(a) if a.kind == "dhcp" => out.push(warning(
                    "tls.ech.query_server_name",
                    "A dhcp:// resolver cannot fetch the ECH config. Use a udp://, tls:// or https:// address.",
                )),
                Ok(_) => {}
            }
        }
    }
    // `EditHysteria`: a v2 obfuscation with no password is off.
    if form.profile_type == "hysteria"
        && get("version") == Some("2")
        && get("obfs.type").is_some_and(|t| t != "None" && !t.is_empty())
        && get("obfs").is_some_and(str::is_empty)
    {
        out.push(warning(
            "obfs",
            "Obfuscation needs a password; without one, it is off.",
        ));
    }
    // `EditSnell`.
    if form.profile_type == "snell"
        && let Some(host) = get("obfs_host")
        && !host.trim().is_empty()
        && !matches!(get("obfs_mode"), Some("http" | "tls"))
    {
        out.push(warning(
            "obfs_host",
            "Obfuscation Host is used only with http or tls obfuscation.",
        ));
    }
    out
}

/// Places [`editor_warnings`] under their rows.
pub fn add_editor_warnings(
    form: &Form,
    values: &[String],
    original: &Obj,
    settings: &throne_model::Settings,
    checked: &mut Checked,
) {
    let bean = store(form, values, original);
    let shown = states(form, values);
    for issue in editor_warnings(form, values, &bean, settings) {
        checked.place(form, &shown, &issue);
    }
}

/// `Checks::DnsttMtu` as "%1 bytes", or nothing while the domain is not usable.
pub fn dnstt_payload(
    mode: &str,
    domain: &str,
    max_qname_len: &str,
    client_id_size: &str,
) -> String {
    let domain = domain.trim();
    if throne_model::dnstunnel::dns_tunnel_domain_problem(domain).is_some() {
        return String::new();
    }
    // `QString::toInt`: anything else is 0.
    let int = |t: &str| t.trim().parse::<i32>().map_or(0, i64::from);
    let (vay, compat, native) = match mode {
        "VayDNS" => (true, false, true),
        "VayDNS (dnstt-compatible)" => (true, true, false),
        _ => (false, false, false),
    };
    let mtu = throne_model::dnstunnel::dnstt_mtu(
        if vay { "vaydns" } else { "dnstt" },
        compat,
        domain,
        if vay { int(max_qname_len) } else { 0 },
        if native { int(client_id_size) } else { 0 },
    );
    crate::i18n::tr("%1 bytes").replace("%1", &mtu.max(0).to_string())
}

/// The rows the form derives from the others: DNSTT's payload readout.
pub fn derive(form: &Form, values: &mut [String]) {
    if form.profile_type != "dnstt" {
        return;
    }
    let get = |k: &str| form.index(k).map_or("", |i| values[i].as_str());
    let payload = dnstt_payload(
        get("mode"),
        get("domain"),
        get("max_qname_len"),
        get("client_id_size"),
    );
    if let Some(i) = form.index("payload") {
        values[i] = payload;
    }
}

/// The system's interface names, IPv4 and IPv6 addresses (`QNetworkInterface`).
fn system_bind_items() -> [Vec<String>; 3] {
    let mut out: [Vec<String>; 3] = Default::default();
    for iface in if_addrs::get_if_addrs().unwrap_or_default() {
        if !out[0].contains(&iface.name) {
            out[0].push(iface.name.clone());
        }
        let (slot, ip) = match iface.ip() {
            std::net::IpAddr::V4(a) => (1, a.to_string()),
            std::net::IpAddr::V6(a) => (2, a.to_string()),
        };
        if !out[slot].contains(&ip) {
            out[slot].push(ip);
        }
    }
    out
}

fn history(db: &throne_db::Database, key: &str) -> Vec<String> {
    db.setting(key)
        .ok()
        .flatten()
        .and_then(|v| serde_json::from_str(&v).ok())
        .unwrap_or_default()
}

/// `populateBindCombo`'s items: empty, the system's, then the history the system lacks.
pub fn bind_items(system: &[String], history: &[String]) -> Vec<String> {
    std::iter::once(String::new())
        .chain(system.iter().cloned())
        .chain(history.iter().filter(|h| !system.contains(h)).cloned())
        .collect()
}

/// The bind rows' suggestions.
pub fn fill_bind_choices(form: &mut Form, db: &throne_db::Database) {
    if form.index(BIND_ROWS[0].0).is_none() {
        return;
    }
    let system = system_bind_items();
    for (i, (key, history_key)) in BIND_ROWS.iter().enumerate() {
        let items = bind_items(&system[i], &history(db, history_key));
        form.set_choices(key, items.clone(), items);
    }
}

/// `updateHistory`: a typed value the system does not list goes first in its history, five kept.
pub fn updated_history(history: &[String], system: &[String], value: &str) -> Option<Vec<String>> {
    if value.is_empty() || system.iter().any(|s| s == value) {
        return None;
    }
    let mut out: Vec<String> = std::iter::once(value.to_owned())
        .chain(history.iter().filter(|h| *h != value).cloned())
        .collect();
    out.truncate(5);
    Some(out)
}

/// Saves the bind rows' typed values into their histories.
pub fn remember_bind_history(form: &Form, values: &[String], db: &throne_db::Database) {
    if form.index(BIND_ROWS[0].0).is_none() {
        return;
    }
    let system = system_bind_items();
    for (i, (key, history_key)) in BIND_ROWS.iter().enumerate() {
        let Some(v) = form.index(key).map(|r| values[r].trim()) else {
            continue;
        };
        if let Some(list) = updated_history(&history(db, history_key), &system[i], v) {
            let _ = db.set_setting(
                history_key,
                &serde_json::to_string(&list).unwrap_or_default(),
            );
        }
    }
}

/// `GetAddress` / `GetPort` changed between the stored outbound and the edited one.
pub fn server_moved(old: &Obj, new: &Obj) -> bool {
    let port = |o: &Obj| -> Option<Value> {
        let peer_port = || o.get("peers")?.as_array()?.first()?.get("port").cloned();
        match o.get("type").and_then(Value::as_str) {
            Some("wireguard") => peer_port(),
            _ => o.get("server_port").cloned(),
        }
        .filter(|v| v.as_i64() != Some(0))
    };
    let address = |o: &Obj| throne_model::Outbound::from_json(o.clone()).get_address();
    address(old) != address(new) || port(old) != port(new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile_form::{form_for, load, set_by_key};
    use serde_json::json;

    fn obj(v: Value) -> Obj {
        v.as_object().unwrap().clone()
    }

    fn warnings_for(kind: &str, bean: Value, edits: &[(&str, &str)]) -> Vec<String> {
        let mut form = form_for(kind).unwrap();
        let original = obj(bean);
        let mut values = load(&form, &original);
        for (k, v) in edits {
            set_by_key(&form, &mut values, k, v);
        }
        form.choices.clear();
        let bean = store(&form, &values, &original);
        editor_warnings(&form, &values, &bean, &throne_model::Settings::default())
            .into_iter()
            .map(|i| format!("{}: {}", i.field, i.message))
            .collect()
    }

    #[test]
    fn editor_only_warnings() {
        let w = warnings_for(
            "anytls",
            json!({"type": "anytls", "tag": "a", "server": "a.example.com", "server_port": 443,
                   "password": "p", "tls": {"enabled": true, "server_name": "a.example.com"}}),
            &[("tcp_fast_open", "true")],
        );
        assert!(
            w.iter().any(|l| l.starts_with("tcp_fast_open: AnyTLS")),
            "{w:?}"
        );
        let w = warnings_for(
            "hysteria",
            json!({"type": "hysteria2", "tag": "h", "server": "h.example.com", "server_port": 443,
                   "password": "p", "obfs": {"type": "salamander", "password": "x"}}),
            &[("obfs", "")],
        );
        assert!(
            w.iter()
                .any(|l| l == "obfs: Obfuscation needs a password; without one, it is off."),
            "{w:?}"
        );
        let w = warnings_for(
            "snell",
            json!({"type": "snell", "tag": "s", "server": "s.example.com", "server_port": 443,
                   "psk": "k", "version": 4, "obfs_mode": "none", "obfs_host": "x.example.com"}),
            &[],
        );
        assert!(w.iter().any(|l| l.starts_with("obfs_host:")), "{w:?}");
        let w = warnings_for(
            "trojan",
            json!({"type": "trojan", "tag": "t", "server": "t.example.com", "server_port": 443,
                   "password": "p", "tls": {"enabled": true, "server_name": "t.example.com",
                   "ech": {"enabled": true, "resolver": "dhcp://auto"}}}),
            &[],
        );
        assert!(w.iter().any(|l| l.contains("dhcp:// resolver")), "{w:?}");
        let w = warnings_for(
            "vless",
            json!({"type": "vless", "tag": "v", "server": "v.example.com", "server_port": 443,
                   "uuid": "00000000-0000-0000-0000-000000000000",
                   "tls": {"enabled": true, "server_name": "v.example.com",
                           "reality": {"short_id": "ab"}}}),
            &[],
        );
        assert!(
            w.iter().any(|l| l.starts_with("tls.reality.short_id:")),
            "{w:?}"
        );
        // Nothing for a plain profile.
        let w = warnings_for(
            "trojan",
            json!({"type": "trojan", "tag": "t", "server": "t.example.com", "server_port": 443, "password": "p"}),
            &[],
        );
        assert!(w.is_empty(), "{w:?}");
    }

    #[test]
    fn dnstt_payload_readout() {
        // (254 - 14) * 63 / 64 * 5 / 8 - 13.
        assert_eq!(dnstt_payload("DNSTT", "t.example.com", "", ""), "134 bytes");
        assert_eq!(dnstt_payload("DNSTT", "", "", ""), "");
        assert_eq!(dnstt_payload("DNSTT", "1.2.3.4", "", ""), "");
        let vay = dnstt_payload("VayDNS", "t.example.com", "", "");
        let compat = dnstt_payload("VayDNS (dnstt-compatible)", "t.example.com", "", "");
        assert_ne!(vay, compat);
        assert!(vay.ends_with(" bytes"));
    }

    #[test]
    fn bind_suggestions_and_history() {
        let system = vec!["eth0".to_owned(), "lo".to_owned()];
        let history = vec!["wg0".to_owned(), "eth0".to_owned()];
        assert_eq!(bind_items(&system, &history), ["", "eth0", "lo", "wg0"]);
        assert_eq!(updated_history(&history, &system, "eth0"), None);
        assert_eq!(updated_history(&history, &system, ""), None);
        assert_eq!(
            updated_history(&history, &system, "tun9"),
            Some(vec!["tun9".into(), "wg0".into(), "eth0".into()])
        );
        let long: Vec<String> = (0..5).map(|i| format!("i{i}")).collect();
        assert_eq!(
            updated_history(&long, &[], "i3").unwrap(),
            ["i3", "i0", "i1", "i2", "i4"]
        );
        assert_eq!(updated_history(&long, &[], "new").unwrap().len(), 5);
    }

    #[test]
    fn moved_servers() {
        let a = obj(json!({"type": "socks", "server": "a.example.com", "server_port": 1080}));
        let b = obj(json!({"type": "socks", "server": "a.example.com", "server_port": 1081}));
        let c = obj(
            json!({"type": "socks", "server": "a.example.com", "server_port": 1080, "tag": "renamed"}),
        );
        assert!(server_moved(&a, &b));
        assert!(!server_moved(&a, &c));
        let w1 =
            obj(json!({"type": "wireguard", "peers": [{"address": "1.1.1.1", "port": 51820}]}));
        let w2 =
            obj(json!({"type": "wireguard", "peers": [{"address": "1.1.1.1", "port": 51821}]}));
        assert!(server_moved(&w1, &w2));
        assert!(!server_moved(&w1, &w1.clone()));
    }
}
