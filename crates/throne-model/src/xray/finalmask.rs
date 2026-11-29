//! Xray `finalmask`: the upgrades of old spellings (`UpgradeXrayFinalmask`), the mKCP legacy masks, the
//! XDNS checks and key-log strip (`src/configs/common/xrayStreamSetting.cpp`).

use serde_json::{Value, json};

use super::Issues;
use super::checks::xray_lower;
use super::json::{Obj, array, keys_named, object, remove_named, text};

/// `xrayStreamValue`: the value Go keeps for `name` across spellings, a null resetting only a pointer field.
pub(crate) fn stream_value(o: &Obj, name: &str, pointer: bool) -> Option<Value> {
    let mut result = None;
    for key in keys_named(o, name) {
        let value = &o[&key];
        if value.is_null() && !pointer {
            continue;
        }
        result = Some(value.clone());
    }
    result
}

/// `xrayMaskType`.
pub(crate) fn mask_type(mask: &Value) -> String {
    let o = object(Some(mask));
    xray_lower(&text(stream_value(&o, "type", false).as_ref()))
}

/// `xrayShareFinalmask`: filter only screens a listener's sources, and a client core older than Xray 26.10.21
/// refuses the type, so a share link leaves those masks out.
pub(crate) fn share(finalmask: &Obj) -> Obj {
    let mut out = finalmask.clone();
    for layer in ["tcp", "udp"] {
        for key in keys_named(finalmask, layer) {
            let Some(Value::Array(masks)) = finalmask.get(&key) else {
                continue;
            };
            let kept: Vec<Value> = masks
                .iter()
                .filter(|m| mask_type(m) != "filter")
                .cloned()
                .collect();
            if kept.is_empty() {
                out.remove(&key);
            } else {
                out.insert(key, kept.into());
            }
        }
    }
    out
}

/// `xrayCanonicalMask`: Go reads a mask's keys case-insensitively, and lower-cases its type.
fn canonical_mask(mask: &mut Obj) -> bool {
    let original = mask.clone();
    let kind = stream_value(mask, "type", false);
    let settings = stream_value(mask, "settings", true);
    remove_named(mask, "type");
    remove_named(mask, "settings");
    if let Some(kind) = kind {
        let v = match kind {
            Value::String(s) => Value::String(xray_lower(&s)),
            other => other,
        };
        mask.insert("type".into(), v);
    }
    if let Some(settings) = settings.filter(|s| !s.is_null()) {
        mask.insert("settings".into(), settings);
    }
    *mask != original
}

/// `xrayUpgradeMkcpMask`: Xray 26.5.29 folded these into mkcp-legacy.
fn upgrade_mkcp_mask(mask: &mut Obj) -> bool {
    const HEADERS: &[&str] = &["dns", "dtls", "srtp", "utp", "wechat", "wireguard"];
    let kind = text(mask.get("type"));
    let settings = object(mask.get("settings"));
    let mut legacy = Obj::new();
    if kind == "mkcp-aes128gcm" {
        let password = text(stream_value(&settings, "password", false).as_ref());
        if password.is_empty() {
            return false;
        }
        legacy.insert("value".into(), password.into());
    } else if let Some(header) = kind.strip_prefix("header-").filter(|h| HEADERS.contains(h)) {
        legacy.insert("header".into(), header.into());
        let domain = text(stream_value(&settings, "domain", false).as_ref());
        if kind == "header-dns" && !domain.is_empty() {
            legacy.insert("value".into(), domain.into());
        }
    } else if kind != "mkcp-original" {
        return false;
    }
    *mask = Obj::new();
    mask.insert("type".into(), "mkcp-legacy".into());
    if !legacy.is_empty() {
        mask.insert("settings".into(), legacy.into());
    }
    true
}

/// `xrayLegacyXdnsDomain`: the "name[:txt|a|aaaa]" spec of the pre-26.9.30 xdns lists.
fn legacy_xdns_domain(spec: &str) -> Option<Obj> {
    let mut name = spec.trim().to_owned();
    let mut method = String::new();
    if let Some(colon) = name.rfind(':') {
        method = name[colon + 1..].to_lowercase();
        name.truncate(colon);
    }
    let name = name
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_owned();
    let kind = match method.as_str() {
        "" | "txt" => 16,
        "a" => 1,
        "aaaa" => 28,
        _ => return None,
    };
    if name.is_empty() {
        return None;
    }
    Some(
        json!({"names": [name], "types": [kind], "edns0": 1232})
            .as_object()
            .cloned()
            .unwrap_or_default(),
    )
}

/// `xrayUpgradeXdnsSettings` (3x-ui's maskcompat.UpgradeLegacyXdns).
fn upgrade_xdns_settings(settings: &mut Obj) -> bool {
    let raw_domains = array(settings.get("domains"));
    let raw_resolvers = array(settings.get("resolvers"));
    let legacy_domain =
        |v: &Value| v.is_string() || v.as_object().is_some_and(|o| o.contains_key("name"));
    let legacy_resolver =
        |v: &Value| v.is_string() || v.as_object().is_some_and(|o| !o.contains_key("addrs"));
    let legacy = raw_domains.iter().any(legacy_domain) || raw_resolvers.iter().any(legacy_resolver);
    if !legacy {
        return false;
    }
    let mut domains: Vec<Value> = Vec::new();
    let mut listed: Vec<String> = Vec::new();
    let add_domain = |domain: Obj, domains: &mut Vec<Value>, listed: &mut Vec<String>| {
        for name in array(domain.get("names")) {
            if let Value::String(s) = name {
                listed.push(xray_lower(&s));
            }
        }
        domains.push(Value::Object(domain));
    };
    let add_legacy = |domain: Obj, domains: &mut Vec<Value>, listed: &mut Vec<String>| {
        let first = text(array(domain.get("names")).first());
        if !listed.contains(&xray_lower(&first)) {
            add_domain(domain, domains, listed);
        }
    };
    for entry in &raw_domains {
        match entry {
            Value::Object(o) => {
                let mut domain = o.clone();
                if domain.contains_key("name") {
                    let name = text(domain.remove("name").as_ref()).trim().to_owned();
                    let mut names = array(domain.get("names"));
                    if !name.is_empty() && !names.contains(&Value::String(name.clone())) {
                        names.insert(0, name.into());
                    }
                    domain.insert("names".into(), names.into());
                }
                add_domain(domain, &mut domains, &mut listed);
            }
            Value::String(s) => {
                if let Some(domain) = legacy_xdns_domain(s) {
                    add_legacy(domain, &mut domains, &mut listed);
                }
            }
            _ => {}
        }
    }
    let mut resolvers: Vec<Value> = Vec::new();
    for entry in &raw_resolvers {
        match entry {
            Value::String(s) => {
                let Some(cut) = s.find("+udp://") else {
                    continue;
                };
                let addr = s[cut + 7..].trim();
                let Some(domain) = (!addr.is_empty())
                    .then(|| legacy_xdns_domain(&s[..cut]))
                    .flatten()
                else {
                    continue;
                };
                add_legacy(domain, &mut domains, &mut listed);
                resolvers.push(json!({"addrs": [format!("udp://{addr}")]}));
            }
            Value::Object(_) if legacy_resolver(entry) => {
                let resolver = object(Some(entry));
                let kind = text(resolver.get("type")).trim().to_lowercase();
                let addr = text(object(resolver.get("settings")).get("addr"))
                    .trim()
                    .to_owned();
                if (kind == "udp" || kind == "tcp") && !addr.is_empty() {
                    resolvers.push(json!({"addrs": [format!("{kind}://{addr}")]}));
                }
            }
            other => resolvers.push(other.clone()),
        }
    }
    settings.insert("domains".into(), domains.into());
    if resolvers.is_empty() {
        settings.remove("resolvers");
    } else {
        settings.insert("resolvers".into(), resolvers.into());
    }
    true
}

/// `UpgradeXrayFinalmask`; true when anything changed.
pub(crate) fn upgrade(finalmask: &mut Obj) -> bool {
    let mut changed = false;
    for layer in ["tcp", "udp"] {
        let keys = keys_named(finalmask, layer);
        if keys.is_empty() {
            continue;
        }
        if keys != [layer] {
            let value = stream_value(finalmask, layer, true);
            remove_named(finalmask, layer);
            if let Some(v) = value.filter(|v| !v.is_null()) {
                finalmask.insert(layer.into(), v);
            }
            changed = true;
        }
        let Some(Value::Array(masks)) = finalmask.get(layer).cloned() else {
            continue;
        };
        let mut masks = masks;
        let mut edited = false;
        for item in &mut masks {
            let Value::Object(mask) = item else { continue };
            let mut mask_changed = canonical_mask(mask);
            if layer == "udp" {
                mask_changed |= upgrade_mkcp_mask(mask);
                if text(mask.get("type")) == "xdns"
                    && let Some(Value::Object(settings)) = mask.get_mut("settings")
                    && upgrade_xdns_settings(settings)
                {
                    mask_changed = true;
                }
            }
            edited |= mask_changed;
        }
        if edited {
            finalmask.insert(layer.into(), masks.into());
            changed = true;
        }
    }
    changed
}

/// `xrayKCPLegacyHeader`: the old mKCP header types; `None` for one Xray never had.
fn kcp_legacy_header(kind: &str) -> Option<String> {
    let t = xray_lower(kind.trim());
    match t.as_str() {
        "" | "none" => Some(String::new()),
        "wechat-video" => Some("wechat".into()),
        "dns" | "dtls" | "srtp" | "utp" | "wireguard" => Some(t),
        _ => None,
    }
}

/// A header type Xray knows (an unknown one is ignored with a warning).
pub(crate) fn kcp_header_known(kind: &str) -> bool {
    kcp_legacy_header(kind).is_some()
}

/// `xrayKCPImportLegacy` (via `xrayKCPLegacyMasks`): the seed's cipher, then the header, before any xdns mask.
pub(crate) fn kcp_import_legacy(finalmask: &mut Obj, kind: &str, domain: &str, seed: &str) {
    let header = kcp_legacy_header(kind).unwrap_or_default();
    let domain = if header == "dns" { domain } else { "" };
    if header.is_empty() && seed.is_empty() {
        return;
    }
    let mut udp = array(finalmask.get("udp"));
    let mut at = udp.len();
    for (i, mask) in udp.iter().enumerate() {
        let t = mask_type(mask);
        if t == "mkcp-legacy" {
            return;
        }
        if t == "xdns" && at == udp.len() {
            at = i;
        }
    }
    let mut cipher = json!({"type": "mkcp-legacy"});
    if !seed.is_empty() {
        cipher["settings"] = json!({"value": seed});
    }
    udp.insert(at, cipher);
    at += 1;
    if !header.is_empty() {
        let mut settings = json!({"header": header});
        if !domain.is_empty() {
            settings["value"] = domain.into();
        }
        udp.insert(at, json!({"type": "mkcp-legacy", "settings": settings}));
    }
    finalmask.insert("udp".into(), udp.into());
}

/// `XrayFinalmaskHasXdns`.
pub(crate) fn has_xdns(finalmask: &Obj) -> bool {
    array(stream_value(finalmask, "udp", true).as_ref())
        .iter()
        .any(|m| mask_type(m) == "xdns")
}

/// `xrayXdnsNames`.
pub(crate) fn xdns_names(settings: &Obj) -> Vec<String> {
    let mut names = Vec::new();
    for domain in array(stream_value(settings, "domains", true).as_ref()) {
        let d = object(Some(&domain));
        for name in array(stream_value(&d, "names", true).as_ref()) {
            let t = text(Some(&name)).trim().to_owned();
            if !t.is_empty() {
                names.push(t);
            }
        }
    }
    names
}

/// `xrayXdnsSourcedResolvers`: a DoH address keeps the settings of the mask resolver that listed it, else gets
/// the serverName Xray's DoH dialer needs; the other addresses share one resolver, first.
fn xdns_sourced_resolvers(settings: &Obj, addresses: &[Value]) -> Vec<Value> {
    let mut known: std::collections::HashMap<String, Obj> = std::collections::HashMap::new();
    for entry in array(stream_value(settings, "resolvers", true).as_ref()) {
        let mut resolver = object(Some(&entry));
        let addrs = array(stream_value(&resolver, "addrs", true).as_ref());
        remove_named(&mut resolver, "addrs");
        for addr in addrs {
            if let Some(key) = crate::dnstunnel::xdns_resolver_address(&text(Some(&addr))) {
                known.entry(key).or_insert_with(|| resolver.clone());
            }
        }
    }
    let mut plain = Vec::new();
    let mut resolvers = Vec::new();
    for value in addresses {
        let address = text(Some(value));
        let Some(rest) = address.strip_prefix("https://") else {
            plain.push(Value::from(address));
            continue;
        };
        let mut resolver = known.get(&address).cloned().unwrap_or_else(|| {
            // QUrl(address).host(): the authority without port or brackets.
            let authority = rest.split('/').next().unwrap_or_default();
            let host = match authority.strip_prefix('[') {
                Some(v6) => v6.split(']').next().unwrap_or_default(),
                None => authority.split(':').next().unwrap_or_default(),
            };
            let mut o = Obj::new();
            o.insert("tlsConfig".into(), json!({"serverName": host}));
            o
        });
        resolver.insert("addrs".into(), json!([address]));
        resolvers.push(Value::from(resolver));
    }
    if !plain.is_empty() {
        resolvers.insert(0, json!({"addrs": plain}));
    }
    resolvers
}

/// `xrayXdnsReplaceResolvers`: every xdns mask's resolvers become the built addresses.
pub(crate) fn xdns_replace_resolvers(finalmask: &mut Obj, addresses: &[Value]) {
    for layer in keys_named(finalmask, "udp") {
        let Some(Value::Array(masks)) = finalmask.get(&layer) else {
            continue;
        };
        let mut masks = masks.clone();
        for mask_value in &mut masks {
            if mask_type(mask_value) != "xdns" {
                continue;
            }
            let mut mask = object(Some(mask_value));
            let mut settings = object(stream_value(&mask, "settings", true).as_ref());
            let resolvers = xdns_sourced_resolvers(&settings, addresses);
            remove_named(&mut settings, "resolvers");
            settings.insert("resolvers".into(), resolvers.into());
            remove_named(&mut mask, "settings");
            mask.insert("settings".into(), settings.into());
            *mask_value = mask.into();
        }
        finalmask.insert(layer, masks.into());
    }
}

/// `xrayStreamLast(xrayStreamRoot(o, at), name, pointer, &path)`: the value and the path of its spelling.
fn last_at(o: &Obj, name: &str, pointer: bool, at: &str) -> (Option<Value>, String) {
    let mut result = (None, format!("{at}{name}"));
    for key in keys_named(o, name) {
        let value = &o[&key];
        if value.is_null() && !pointer {
            continue;
        }
        result = (Some(value.clone()), format!("{at}{key}"));
    }
    result
}

/// `xrayXdnsIssues`.
fn xdns_issues(out: &mut Issues, at: &str, mask: &Obj, resolvers_replaced: bool) {
    let (settings, settings_at) = last_at(mask, "settings", true, at);
    let settings = object(settings.as_ref());
    let base = format!("{settings_at}.");
    if xdns_names(&settings).is_empty() {
        out.err(
            &format!("{base}domains"),
            Some("Add the tunnel domain the server answers for, for example \"domains\": [{\"names\": [\"t.example.com\"]}].".into()),
            "",
        );
    }
    let mut resolved = false;
    for (i, resolver) in array(stream_value(&settings, "resolvers", true).as_ref())
        .iter()
        .enumerate()
    {
        let resolver = object(Some(resolver));
        let resolver_at = format!("{base}resolvers[{i}].");
        let mut doh = false;
        for addr in array(stream_value(&resolver, "addrs", true).as_ref()) {
            let t = text(Some(&addr)).trim().to_owned();
            if t.is_empty() {
                continue;
            }
            resolved = true;
            let scheme = match t.find("://") {
                Some(i) => t[..i].to_lowercase(),
                None => "udp".into(),
            };
            doh |= scheme == "https";
            if !matches!(scheme.as_str(), "udp" | "tcp" | "https") {
                out.err(
                    &format!("{resolver_at}addrs"),
                    Some("Use udp://, tcp:// or https:// resolver addresses.".into()),
                    &t,
                );
            }
        }
        if !doh {
            continue;
        }
        let Some(Value::Object(tls)) = stream_value(&resolver, "tlsConfig", true) else {
            out.err(
                &format!("{resolver_at}tlsConfig"),
                Some("A DoH resolver needs \"tlsConfig\", for example \"tlsConfig\": {\"serverName\": \"dns.google\"}.".into()),
                "",
            );
            continue;
        };
        let alpn = stream_value(&tls, "alpn", true);
        let h3 = match &alpn {
            Some(Value::String(s)) => s == "h3",
            Some(Value::Array(a)) => a.len() == 1 && a[0] == "h3",
            _ => false,
        };
        if h3 {
            let quic = object(stream_value(&resolver, "quicConfig", true).as_ref());
            if xray_lower(&text(stream_value(&quic, "congestion", false).as_ref())) == "brutal" {
                out.err(
                    &format!("{resolver_at}quicConfig.congestion"),
                    Some("Over h3 the brutal congestion control crashes Xray; use bbr, reno or force-brutal.".into()),
                    "",
                );
            }
            continue;
        }
        let named = |name: &str| {
            text(stream_value(&tls, name, false).as_ref())
                .trim()
                .is_empty()
        };
        let insecure =
            stream_value(&tls, "allowInsecure", false).and_then(|v| v.as_bool()) == Some(true);
        if named("serverName")
            && named("pinnedPeerCertSha256")
            && named("verifyPeerCertByName")
            && !insecure
        {
            out.warn(
                &format!("{resolver_at}tlsConfig.serverName"),
                Some("Set \"serverName\" in tlsConfig: over HTTP/2 Xray does not take it from the URL, so the TLS handshake fails.".into()),
                "",
            );
        }
    }
    if !resolved && !resolvers_replaced {
        out.warn(
            &format!("{base}resolvers"),
            Some("Add a DNS resolver to send the tunnel's queries through, for example \"resolvers\": [{\"addrs\": [\"udp://8.8.8.8:53\"]}]; without one Xray cannot connect.".into()),
            "",
        );
    }
}

/// `Checks::XrayFinalmask`: the xdns mask's problems, paths starting at `at`.
pub(crate) fn issues(out: &mut Issues, at: &str, finalmask: &Obj, resolvers_replaced: bool) {
    let (udp, udp_at) = last_at(finalmask, "udp", true, at);
    let udp = array(udp.as_ref());
    let mut xdns: Option<usize> = None;
    let mut reported = false;
    for (i, mask) in udp.iter().enumerate() {
        let t = mask_type(mask);
        if let Some(first) = xdns
            && !reported
            && t != "filter"
        {
            out.err(
                &format!("{udp_at}[{first}].type"),
                Some("The xdns mask must be the last udp mask: it sends the DNS queries itself, so Xray skips the masks after it.".into()),
                "",
            );
            reported = true;
        }
        if t != "xdns" {
            continue;
        }
        if xdns.is_none() {
            xdns = Some(i);
        }
        xdns_issues(
            out,
            &format!("{udp_at}[{i}]."),
            &object(Some(mask)),
            resolvers_replaced,
        );
    }
}

/// The message of a removed file path (`writesFileMessage`).
pub(crate) const WRITES_FILE: &str = "Removed from the imported configuration: it would write a file on this computer at a path the sender chose.";

/// `xrayStripResolverKeyLog`.
fn strip_resolver_key_log(resolver: &mut Obj, at: &str, out: &mut Issues) -> bool {
    let mut removed = false;
    for tls_key in keys_named(resolver, "tlsConfig") {
        let Some(Value::Object(tls)) = resolver.get_mut(&tls_key) else {
            continue;
        };
        for key in keys_named(tls, "masterKeyLog") {
            let path = text(tls.get(&key)).trim().to_owned();
            if path.is_empty() || path == "none" {
                continue;
            }
            out.warn(
                &format!("{at}{tls_key}.{key}"),
                Some(WRITES_FILE.into()),
                &path,
            );
            tls.remove(&key);
            removed = true;
        }
    }
    removed
}

/// `StripXrayFinalmaskKeyLog`: masterKeyLog removed from the xdns resolvers' TLS; true when any went.
pub(crate) fn strip_key_log(finalmask: &mut Obj, at: &str, out: &mut Issues) -> bool {
    let mut removed = false;
    for layer_key in keys_named(finalmask, "udp") {
        let Some(Value::Array(masks)) = finalmask.get_mut(&layer_key) else {
            continue;
        };
        for (i, mask) in masks.iter_mut().enumerate() {
            if mask_type(mask) != "xdns" {
                continue;
            }
            let Value::Object(mask) = mask else { continue };
            let mask_at = format!("{at}{layer_key}[{i}].");
            for settings_key in keys_named(mask, "settings") {
                let Some(Value::Object(settings)) = mask.get_mut(&settings_key) else {
                    continue;
                };
                for resolvers_key in keys_named(settings, "resolvers") {
                    let Some(Value::Array(resolvers)) = settings.get_mut(&resolvers_key) else {
                        continue;
                    };
                    for (j, resolver) in resolvers.iter_mut().enumerate() {
                        // toObject() of a non-object resolver edits an empty copy.
                        if let Value::Object(r) = resolver {
                            let resolver_at =
                                format!("{mask_at}{settings_key}.{resolvers_key}[{j}].");
                            removed |= strip_resolver_key_log(r, &resolver_at, out);
                        }
                    }
                }
            }
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mkcp_and_xdns_upgrades() {
        let mut fm = json!({"UDP": [{"Type": "Header-DNS", "settings": {"domain": "d.example"}}, {"type": "mkcp-aes128gcm", "settings": {"password": "pw"}}]})
            .as_object()
            .cloned()
            .unwrap();
        assert!(upgrade(&mut fm));
        assert_eq!(
            Value::Object(fm),
            json!({"udp": [
                {"type": "mkcp-legacy", "settings": {"header": "dns", "value": "d.example"}},
                {"type": "mkcp-legacy", "settings": {"value": "pw"}}
            ]})
        );
        let mut fm = json!({"udp": [{"type": "xdns", "settings": {"domains": ["t.example.com:a"], "resolvers": ["x+udp://8.8.8.8:53"]}}]})
            .as_object()
            .cloned()
            .unwrap();
        assert!(upgrade(&mut fm));
        assert_eq!(
            fm["udp"][0]["settings"],
            json!({"domains": [{"names": ["t.example.com"], "types": [1], "edns0": 1232}, {"names": ["x"], "types": [16], "edns0": 1232}], "resolvers": [{"addrs": ["udp://8.8.8.8:53"]}]})
        );
    }

    #[test]
    fn legacy_kcp_masks_go_before_xdns() {
        let mut fm = json!({"udp": [{"type": "xdns"}]})
            .as_object()
            .cloned()
            .unwrap();
        kcp_import_legacy(&mut fm, "wechat-video", "", "seed");
        assert_eq!(
            fm["udp"],
            json!([{"type": "mkcp-legacy", "settings": {"value": "seed"}}, {"type": "mkcp-legacy", "settings": {"header": "wechat"}}, {"type": "xdns"}])
        );
    }
}
