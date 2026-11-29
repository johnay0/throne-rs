//! The `dns` section (`src/configs/generate_dns.cpp`).

use std::collections::HashMap;

use serde_json::{Map, Value, json};

use crate::net::{is_canonical_ipv4, is_hostname, is_ipv6_literal, normalize_ip, to_ace_host};
use crate::{Ctx, Os, tags};

/// `DnsAddress`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DnsAddress {
    pub kind: String,
    pub server: String,
    pub port: u16,
    pub path: String,
    pub iface: String,
}

/// `ParseDnsAddress`; the error is the reason shown to the user.
pub fn parse_dns_address(text: &str) -> Result<DnsAddress, String> {
    let address = text.trim();
    if address.is_empty() {
        return Err("The DNS address is empty.".into());
    }
    let mut res = DnsAddress::default();
    if address
        .get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case("local"))
    {
        res.kind = "local".into();
        return Ok(res);
    }
    let (scheme, mut rest) = match address.find("://") {
        Some(i) => (address[..i].to_ascii_lowercase(), &address[i + 3..]),
        None => ("udp".to_owned(), address),
    };
    if scheme == "dhcp" {
        if rest.is_empty() {
            return Err("Name an interface after dhcp://, or use dhcp://auto.".into());
        }
        if rest.chars().any(|c| c.is_whitespace() || c == '/') {
            return Err(format!("\"{rest}\" is not a valid interface name."));
        }
        res.kind = "dhcp".into();
        if !rest.eq_ignore_ascii_case("auto") {
            res.iface = rest.to_owned();
        }
        return Ok(res);
    }
    let path_scheme = matches!(scheme.as_str(), "https" | "h3");
    if !path_scheme && !matches!(scheme.as_str(), "udp" | "tcp" | "tls" | "quic") {
        return Err(format!(
            "\"{scheme}\" is not a supported DNS scheme; use udp, tcp, tls, quic, https, h3, dhcp or local."
        ));
    }
    res.kind = scheme;
    if let Some(slash) = rest.find('/') {
        if !path_scheme {
            return Err("Only https:// and h3:// DNS addresses take a path.".into());
        }
        res.path = rest[slash..].to_owned();
        rest = &rest[..slash];
    }
    let mut host = rest.to_owned();
    let mut port_text = None;
    if let Some(inner) = rest.strip_prefix('[') {
        let close = inner
            .find(']')
            .ok_or("The IPv6 address is missing its closing bracket.")?;
        host = inner[..close].to_owned();
        let tail = &inner[close + 1..];
        if !tail.is_empty() {
            port_text = Some(
                tail.strip_prefix(':')
                    .ok_or("Only a port may follow a bracketed IPv6 address.")?
                    .to_owned(),
            );
        }
        if !is_ipv6_literal(&host, true) {
            return Err(format!("\"{host}\" is not a valid IPv6 address."));
        }
    } else if rest.matches(':').count() > 1 {
        if !is_ipv6_literal(rest, true) {
            return Err(format!(
                "\"{rest}\" is not a valid IPv6 address; put it in brackets to add a port."
            ));
        }
    } else {
        if let Some((h, p)) = rest.split_once(':') {
            host = h.to_owned();
            port_text = Some(p.to_owned());
        }
        if host.is_empty() {
            return Err("The DNS server address is missing.".into());
        }
        if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            if !is_canonical_ipv4(&host) {
                return Err(format!("\"{host}\" is not a valid IPv4 address."));
            }
        } else if !is_hostname(&to_ace_host(&host)) {
            return Err(format!(
                "\"{host}\" is not a valid IP address or host name."
            ));
        }
    }
    if let Some(p) = port_text {
        if p.is_empty() {
            return Err("The port is missing after the colon.".into());
        }
        let port = if p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()) {
            p.parse::<u32>().unwrap_or(0)
        } else {
            0
        };
        if !(1..=65535).contains(&port) {
            return Err(format!(
                "\"{p}\" is not a valid port; use a number from 1 to 65535."
            ));
        }
        res.port = port as u16;
    }
    res.server = to_ace_host(&host);
    Ok(res)
}

/// `legacyDnsObj`: the pre-`ParseDnsAddress` split, kept for refused addresses so they build as they always did.
fn legacy_dns_obj(address: &str) -> Map<String, Value> {
    let mut obj = Map::new();
    if let Some(iface) = address.strip_prefix("dhcp://") {
        obj.insert("type".into(), "dhcp".into());
        obj.insert(
            "interface".into(),
            if iface == "auto" { "" } else { iface }.into(),
        );
        return obj;
    }
    let mut addr = address.to_owned();
    let mut kind = "udp";
    let mut path = String::new();
    if let Some(r) = address.strip_prefix("udp://") {
        addr = r.to_owned();
    }
    for (prefix, k) in [
        ("tcp://", "tcp"),
        ("tls://", "tls"),
        ("quic://", "quic"),
        ("https://", "https"),
        ("h3://", "h3"),
    ] {
        if address.starts_with(prefix) {
            kind = k;
            addr = addr.replace(prefix, "");
            if matches!(k, "https" | "h3")
                && let Some(slash) = addr.find('/')
            {
                path = addr[slash..].to_owned();
                addr.truncate(slash);
            }
        }
    }
    let mut port = None;
    if addr.contains(':') {
        let parts: Vec<&str> = addr.split(':').collect();
        // QString::toInt: 0 when not a number.
        port = Some(parts[1].trim().parse::<i32>().unwrap_or(0));
        addr = parts[0].to_owned();
    }
    obj.insert("type".into(), kind.into());
    obj.insert("server".into(), addr.into());
    if let Some(p) = port {
        obj.insert("server_port".into(), p.into());
    }
    if !path.is_empty() {
        obj.insert("path".into(), path.into());
    }
    obj
}

/// `buildDnsObj`.
pub(crate) fn build_dns_obj(ctx: &Ctx, address: &str) -> Map<String, Value> {
    let Ok(parsed) = parse_dns_address(address) else {
        return legacy_dns_obj(address);
    };
    let mut obj = Map::new();
    match parsed.kind.as_str() {
        "local" => {
            // The kill switch drops resolved's own upstream queries, so with resolved the core talks to the network directly (#1975).
            // A test box outlives Tun toggles, so it resolves as if Tun were on (`dnsAsIfTun`).
            let as_tun = ctx.tun || ctx.test;
            let underlying = (ctx.host.systemd_resolved && (as_tun || ctx.settings.kill_switch))
                || (ctx.host.os == Os::Darwin && as_tun);
            obj.insert(
                "type".into(),
                if underlying { "underlying" } else { "local" }.into(),
            );
        }
        "dhcp" => {
            obj.insert("type".into(), "dhcp".into());
            obj.insert("interface".into(), parsed.iface.into());
        }
        _ => {
            obj.insert("type".into(), parsed.kind.into());
            obj.insert("server".into(), parsed.server.into());
            if parsed.port > 0 {
                obj.insert("server_port".into(), parsed.port.into());
            }
            if !parsed.path.is_empty() {
                obj.insert("path".into(), parsed.path.into());
            }
        }
    }
    obj
}

/// `SplitDnsAddresses`: comma-separated, trimmed, empties and duplicates dropped.
pub fn split_dns_addresses(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in text.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if !out.iter().any(|o| o == item) {
            out.push(item.to_owned());
        }
    }
    out
}

/// One `ParsePredefinedDNS` entry.
#[derive(Debug, Clone, PartialEq)]
pub struct PredefinedDns {
    pub domain: String,
    pub v4: Vec<String>,
    pub v6: Vec<String>,
}

/// `ParsePredefinedDNS`: hosts-file lines; any bad line voids the whole list.
pub fn parse_predefined_dns(lines: &[String]) -> Option<Vec<PredefinedDns>> {
    let mut out: Vec<PredefinedDns> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for raw in lines {
        let line = raw.split('#').next().unwrap_or_default();
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.is_empty() {
            continue;
        }
        let addr = normalize_ip(fields[0]);
        let (Some(addr), true) = (addr, fields.len() >= 2) else {
            return None;
        };
        let v6 = addr.contains(':');
        for field in &fields[1..] {
            let domain = field.to_lowercase().trim_end_matches('.').to_owned();
            if domain.is_empty() {
                return None;
            }
            let i = *index.entry(domain.clone()).or_insert_with(|| {
                out.push(PredefinedDns {
                    domain,
                    v4: Vec::new(),
                    v6: Vec::new(),
                });
                out.len() - 1
            });
            let bucket = if v6 { &mut out[i].v6 } else { &mut out[i].v4 };
            if !bucket.contains(&addr) {
                bucket.push(addr.clone());
            }
        }
    }
    Some(out)
}

/// A role tag (dns-remote, dns-direct) → its servers, lead first; more than one races.
#[derive(Default)]
struct DnsRace {
    members: HashMap<String, Vec<String>>,
    groups: usize,
}

fn role_tags(lead: &str, count: usize) -> Vec<String> {
    (0..count.max(1))
        .map(|i| {
            if i == 0 {
                lead.to_owned()
            } else {
                format!("{lead}-{i}")
            }
        })
        .collect()
}

/// `appendDnsRoute`.
fn append_dns_route(
    rules: &mut Vec<Value>,
    conditions: &Map<String, Value>,
    server: &str,
    disable_ipv6: bool,
    race: &mut DnsRace,
) {
    if disable_ipv6 {
        let mut guard = conditions.clone();
        guard.insert("query_type".into(), json!(["AAAA"]));
        guard.insert("action".into(), "predefined".into());
        rules.push(guard.into());
    }
    let members = race.members.get(server).cloned().unwrap_or_default();
    if members.len() < 2 {
        let mut route = conditions.clone();
        route.insert("action".into(), "route".into());
        route.insert("server".into(), server.into());
        rules.push(route.into());
        return;
    }
    // Evaluates precede the race rules: an armed race rule would hold back each later evaluate.
    let prefix = format!("race{}-", race.groups);
    race.groups += 1;
    for (i, member) in members.iter().enumerate() {
        let mut evaluate = conditions.clone();
        evaluate.insert("action".into(), "evaluate".into());
        evaluate.insert("server".into(), member.clone().into());
        evaluate.insert("tag".into(), format!("{prefix}{i}").into());
        rules.push(evaluate.into());
    }
    for rcode in ["NOERROR", "NXDOMAIN"] {
        for i in 0..members.len() {
            rules.push(json!({"match_response": format!("{prefix}{i}"), "response_rcode": rcode, "action": "respond", "race": true}));
        }
    }
    let mut fail = conditions.clone();
    fail.insert("action".into(), "predefined".into());
    fail.insert("rcode".into(), "SERVFAIL".into());
    rules.push(fail.into());
}

/// `appendDnsRoutingRules`.
fn append_dns_routing_rules(
    rules: &mut Vec<Value>,
    selectors: &crate::rules::Selectors,
    server: &str,
    disable_ipv6: bool,
    race: &mut DnsRace,
) {
    if !selectors.rule_sets.is_empty() {
        let mut cond = Map::new();
        cond.insert("rule_set".into(), selectors.rule_sets.clone().into());
        append_dns_route(rules, &cond, server, disable_ipv6, race);
    }
    if selectors.has_inline_domains() {
        let mut cond = Map::new();
        cond.insert("domain".into(), selectors.domains.clone().into());
        cond.insert("domain_suffix".into(), selectors.suffixes.clone().into());
        cond.insert("domain_keyword".into(), selectors.keywords.clone().into());
        cond.insert("domain_regex".into(), selectors.regexes.clone().into());
        append_dns_route(rules, &cond, server, disable_ipv6, race);
    }
}

/// `buildDNSSection` for a run build.
pub(crate) fn build_dns_section(ctx: &Ctx) -> Value {
    let settings = ctx.settings;
    // A test box never takes the DNS object (`useDnsObj` false); it builds only direct DNS (`fullDns` off).
    let full = !ctx.test;
    if full && !ctx.route_owns_dns && settings.use_dns_object {
        // `QString2QJsonObject`: anything but an object becomes {}.
        return match serde_json::from_str::<Value>(&settings.dns_object) {
            Ok(v @ Value::Object(_)) => v,
            _ => json!({}),
        };
    }
    let dns = &ctx.dns;
    let mut servers: Vec<Value> = Vec::new();
    let mut rules: Vec<Value> = Vec::new();
    let mut head_rules: Vec<Value> = Vec::new();
    let mut race = DnsRace::default();
    let role_addresses = |text: &str| {
        let res = split_dns_addresses(text);
        if res.is_empty() {
            vec![text.to_owned()]
        } else {
            res
        }
    };

    let direct_addresses = role_addresses(&dns.direct_dns);
    race.members.insert(
        tags::DNS_DIRECT.into(),
        role_tags(tags::DNS_DIRECT, direct_addresses.len()),
    );
    let remote_addresses = if full {
        role_addresses(&dns.remote_dns)
    } else {
        Vec::new()
    };
    let remote_tags = role_tags(tags::DNS_REMOTE, remote_addresses.len());
    if full {
        race.members
            .insert(tags::DNS_REMOTE.into(), remote_tags.clone());
    }
    for (address, tag) in remote_addresses.iter().zip(&remote_tags) {
        let mut obj = build_dns_obj(ctx, address);
        // Xray handles UDP DNS poorly.
        if ctx.proxy_uses_xray
            && matches!(
                obj.get("type").and_then(Value::as_str),
                Some("udp" | "quic")
            )
        {
            let server = obj
                .get("server")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            obj = build_dns_obj(ctx, &crate::xray::upgrade_udp_dns_to_doh(&server));
        }
        obj.insert("tag".into(), tag.clone().into());
        obj.insert("domain_resolver".into(), tags::DNS_LOCAL.into());
        obj.insert("detour".into(), tags::PROXY.into());
        servers.push(obj.into());
    }
    if full && let Some(global_dns) = ctx.tailscale {
        let mut cond = Map::new();
        cond.insert(
            "domain".into(),
            json!([
                "controlplane.tailscale.com",
                "login.tailscale.com",
                "log.tailscale.io"
            ]),
        );
        cond.insert(
            "domain_suffix".into(),
            json!(["tailscale.com", "tailscale.net", "tailscale.io"]),
        );
        append_dns_route(&mut rules, &cond, tags::DNS_DIRECT, false, &mut race);
        servers.push(json!({
            "type": "tailscale",
            "tag": "dns-tailscale",
            "endpoint": tags::PROXY,
            "accept_default_resolvers": global_dns,
        }));
        rules.push(json!({
            "domain_suffix": ["ts.net", "tailscale.net"],
            "action": "route",
            "server": "dns-tailscale",
        }));
    }
    let direct_tags = race.members[tags::DNS_DIRECT].clone();
    for (address, tag) in direct_addresses.iter().zip(&direct_tags) {
        let mut obj = build_dns_obj(ctx, address);
        obj.insert("tag".into(), tag.clone().into());
        obj.insert("domain_resolver".into(), tags::DNS_LOCAL.into());
        servers.push(obj.into());
    }

    if full && settings.dns_predefined_enable {
        // "*." is rewritten to the queried name by the core.
        for entry in parse_predefined_dns(&settings.dns_predefined_rules).unwrap_or_default() {
            for (addrs, kind) in [(&entry.v4, "A"), (&entry.v6, "AAAA")] {
                if addrs.is_empty() {
                    head_rules.push(json!({"domain": entry.domain, "action": "predefined", "query_type": kind, "rcode": "NXDOMAIN"}));
                } else {
                    let answers: Vec<String> =
                        addrs.iter().map(|a| format!("*. IN {kind} {a}")).collect();
                    head_rules.push(json!({"domain": entry.domain, "action": "predefined", "query_type": kind, "rcode": "NOERROR", "answer": answers}));
                }
            }
        }
    }
    if full && settings.dns_use_hosts {
        servers.push(json!({"tag": tags::DNS_HOSTS, "type": "hosts"}));
        head_rules.push(json!({
            "preferred_by": [tags::DNS_HOSTS],
            "query_type": ["A", "AAAA"],
            "action": "route",
            "server": tags::DNS_HOSTS,
            "disable_cache": true,
        }));
    }
    // Without a static config the core fetches a hop's ECH list over DNS first; via dns-remote that would
    // dial the same hop.
    if full && !ctx.ech_query_names.is_empty() {
        let mut conditions = Map::new();
        conditions.insert("domain".into(), json!(ctx.ech_query_names));
        conditions.insert("query_type".into(), json!(["HTTPS"]));
        append_dns_route(
            &mut head_rules,
            &conditions,
            tags::DNS_DIRECT,
            false,
            &mut race,
        );
    }
    // `collectDnsTunnelDomains`: a DNS tunnel's own queries must not loop back into it.
    let mut tunnel_domains: Vec<String> = Vec::new();
    for hop in &ctx.route_outbounds {
        for domain in throne_model::dnstunnel::tunnel_domains(hop) {
            if !tunnel_domains.contains(&domain) {
                tunnel_domains.push(domain);
            }
        }
    }
    if full && !tunnel_domains.is_empty() {
        let mut conditions = Map::new();
        conditions.insert("domain_suffix".into(), json!(tunnel_domains));
        append_dns_route(
            &mut head_rules,
            &conditions,
            tags::DNS_DIRECT,
            false,
            &mut race,
        );
    }

    // Each VPN endpoint's pushed resolvers answer the names it claims; strict tunnel DNS takes every
    // query that would otherwise go to dns-remote.
    let mut remote_dns_tag = tags::DNS_REMOTE.to_owned();
    if full {
        // The routing profile's endpoints in rule order first: a tag-keyed walk would put aux-10 before aux-2.
        let order = ctx
            .vpn
            .aux_tags
            .iter()
            .filter_map(|tag| ctx.vpn.endpoint_tags.get_key_value(tag))
            .chain(
                ctx.vpn
                    .endpoint_tags
                    .iter()
                    .filter(|(tag, _)| !ctx.vpn.aux_tags.contains(tag)),
            );
        for (endpoint_tag, kind) in order {
            let dns_tag = format!("dns-vpn-{endpoint_tag}");
            let mut server = json!({"tag": dns_tag, "type": kind, "endpoint": endpoint_tag});
            if *endpoint_tag == ctx.vpn.strict_tag {
                server["accept_default_resolvers"] = true.into();
                server["accept_search_domain"] = true.into();
                remote_dns_tag = dns_tag.clone();
            }
            servers.push(server);
            head_rules
                .push(json!({"preferred_by": [dns_tag], "action": "route", "server": dns_tag}));
        }
    }

    // The extra core's own lookups go out direct.
    if full && !ctx.extra_core_path.is_empty() {
        let mut conditions = Map::new();
        conditions.insert(
            "process_path".into(),
            crate::extra_core_process_paths(&ctx.extra_core_path),
        );
        append_dns_route(
            &mut rules,
            &conditions,
            tags::DNS_DIRECT,
            dns.direct_dns_disable_ipv6,
            &mut race,
        );
    }

    let mut independent_cache = false;
    if dns.fake_dns {
        let mut fake =
            json!({"tag": tags::DNS_FAKE, "type": "fakeip", "inet4_range": "198.18.0.0/15"});
        if !dns.fakeip_disable_ipv6 {
            fake["inet6_range"] = "2001:db8::/32".into();
        }
        servers.push(fake);
        rules.push(
            json!({"query_type": ["A", "AAAA"], "action": "route", "server": tags::DNS_FAKE}),
        );
        independent_cache = true;
    }

    if let Some(direct) = &ctx.dns_direct {
        append_dns_routing_rules(
            &mut rules,
            direct,
            tags::DNS_DIRECT,
            dns.direct_dns_disable_ipv6,
            &mut race,
        );
    }
    // A test box has no dns-remote server, so its fall-through goes out direct.
    let direct_final = !full || dns.dns_final_out == tags::DIRECT;
    // With a direct final DNS, names routed to the proxy need an explicit remote-DNS carve-out.
    if let Some(proxy) = ctx.dns_proxy.as_ref().filter(|_| full && direct_final) {
        append_dns_routing_rules(
            &mut rules,
            proxy,
            &remote_dns_tag,
            dns.remote_dns_disable_ipv6,
            &mut race,
        );
    }
    let (final_server, final_v6_off) = if direct_final {
        (tags::DNS_DIRECT, dns.direct_dns_disable_ipv6)
    } else {
        (remote_dns_tag.as_str(), dns.remote_dns_disable_ipv6)
    };
    append_dns_route(
        &mut rules,
        &Map::new(),
        final_server,
        final_v6_off,
        &mut race,
    );

    let local_address = if settings.core_box_underlying_dns.is_empty() {
        "local"
    } else {
        &settings.core_box_underlying_dns
    };
    let mut local = build_dns_obj(ctx, local_address);
    local.insert("tag".into(), tags::DNS_LOCAL.into());
    servers.push(local.into());

    // A hop's own ECH resolver answers its HTTPS query; each rule goes in front of the head rules.
    for (idx, (name, resolver)) in ctx.ech_resolvers.iter().enumerate() {
        let tag = format!("dns-ech-{idx}");
        let mut obj = build_dns_obj(ctx, resolver);
        obj.insert("tag".into(), tag.clone().into());
        obj.insert("domain_resolver".into(), tags::DNS_LOCAL.into());
        servers.push(obj.into());
        head_rules.insert(
            0,
            json!({"domain": [name], "query_type": ["HTTPS"], "action": "route", "server": tag}),
        );
    }

    head_rules.extend(rules);
    let mut obj = json!({
        "servers": servers,
        "rules": head_rules,
        "cache_capacity": settings.dns_cache_capacity,
    });
    if settings.dns_disable_cache {
        obj["disable_cache"] = true.into();
    }
    if settings.dns_disable_expire {
        obj["disable_expire"] = true.into();
    }
    if settings.dns_reverse_mapping {
        obj["reverse_mapping"] = true.into();
    }
    if independent_cache {
        obj["independent_cache"] = true.into();
    }
    if !settings.dns_query_timeout.is_empty() {
        obj["timeout"] = settings.dns_query_timeout.clone().into();
    }
    // The core refuses optimistic together with either cache switch.
    if settings.dns_optimistic && !settings.dns_disable_cache && !settings.dns_disable_expire {
        obj["optimistic"] = if settings.dns_optimistic_timeout.is_empty() {
            true.into()
        } else {
            json!({"enabled": true, "timeout": settings.dns_optimistic_timeout})
        };
    }
    obj
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_addresses() {
        let p = |a| parse_dns_address(a).unwrap();
        assert_eq!(p("localhost").kind, "local");
        assert_eq!(
            p("https://8.8.8.8/dns-query"),
            DnsAddress {
                kind: "https".into(),
                server: "8.8.8.8".into(),
                path: "/dns-query".into(),
                ..Default::default()
            }
        );
        assert_eq!(p("tls://[2606:4700::1111]:853").port, 853);
        assert_eq!(p("2001:4860:4860::8888").server, "2001:4860:4860::8888");
        assert_eq!(p("dhcp://auto").iface, "");
        assert!(parse_dns_address("ftp://x").is_err());
        assert!(parse_dns_address("tcp://1.1.1.1/x").is_err());
        assert!(parse_dns_address("10.1").is_err());
        assert!(parse_dns_address("1.1.1.1:0").is_err());
    }

    #[test]
    fn legacy_fallback() {
        assert_eq!(
            Value::Object(legacy_dns_obj("10.1:53")),
            json!({"type": "udp", "server": "10.1", "server_port": 53})
        );
    }

    #[test]
    fn predefined() {
        let lines = [
            "127.0.0.1 localhost Example.COM.".to_owned(),
            "::1 localhost # loop".to_owned(),
        ];
        let parsed = parse_predefined_dns(&lines).unwrap();
        assert_eq!(
            parsed[0],
            PredefinedDns {
                domain: "localhost".into(),
                v4: vec!["127.0.0.1".into()],
                v6: vec!["::1".into()]
            }
        );
        assert_eq!(parsed[1].domain, "example.com");
        assert!(parse_predefined_dns(&["nonsense".to_owned()]).is_none());
    }

    #[test]
    fn race_rules() {
        let mut race = DnsRace::default();
        race.members
            .insert("dns-remote".into(), role_tags("dns-remote", 2));
        let mut rules = Vec::new();
        append_dns_route(&mut rules, &Map::new(), "dns-remote", true, &mut race);
        assert_eq!(
            rules[0],
            json!({"query_type": ["AAAA"], "action": "predefined"})
        );
        assert_eq!(
            rules[1],
            json!({"action": "evaluate", "server": "dns-remote", "tag": "race0-0"})
        );
        assert_eq!(
            rules[2],
            json!({"action": "evaluate", "server": "dns-remote-1", "tag": "race0-1"})
        );
        assert_eq!(rules.len(), 1 + 2 + 4 + 1);
        assert_eq!(
            rules.last().unwrap(),
            &json!({"action": "predefined", "rcode": "SERVFAIL"})
        );
    }
}
