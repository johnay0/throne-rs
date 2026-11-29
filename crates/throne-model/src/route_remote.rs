//! Remote and subscription routing profiles, the parts of Throne 1.4.5's `RouteUpdate`
//! (`src/configs/sub/RouteUpdater.cpp`) that need no network or database: how fetched rules replace a
//! profile's remote ones (`replaceRules`), whether that changed anything (`routeFingerprint`), and a
//! subscription's routing profile (`ParseSubscriptionRoute`: Happ's `happ://routing/add/<base64>`, its bare
//! JSON, or `throne://route/…`).

use std::net::IpAddr;

use serde_json::{Map, Value};

use crate::RouteRule;
use crate::route::{BLOCK_ID, DIRECT_ID, PROXY_ID};
use crate::route_edit::{DraftRule, RouteDraft, RouteEnv, rule_type as rt};
use crate::route_share::{self, ShareEnv, SimpleTarget};

/// `replaceRules`: local rules (endpoint rules included) stay put; the fetched rules take the old remote
/// slots in order, extras follow the last slot (the top when there was none: remote takes precedence), and
/// slots left over close up. A rule switched off locally stays off across refreshes, matched by name.
pub fn replace_rules(env: &dyn RouteEnv, profile: &mut RouteDraft, fetched: &RouteDraft) {
    let mut remote_at = Vec::new();
    let mut disabled_names = Vec::new();
    let mut local = Vec::new();
    for (i, rule) in profile.rules.iter().enumerate() {
        if !rule.remote {
            local.push(rule.clone());
            continue;
        }
        remote_at.push(i);
        if rule.rule.disabled {
            disabled_names.push(rule.rule.name.clone());
        }
    }
    profile.is_raw = false;
    profile.raw_route.clear();
    profile.rules = local;
    let mut next = remote_at.last().map_or(0, |l| l + 1);
    let mut placed = 0;
    for r in &fetched.rules {
        if r.rule.kind == rt::ENDPOINT_PREFERRED_BY {
            continue;
        }
        let mut rule = r.rule.clone();
        if disabled_names.contains(&rule.name) {
            rule.disabled = true;
        }
        let at = if placed < remote_at.len() {
            remote_at[placed]
        } else {
            next += 1;
            next - 1
        };
        let at = at.min(profile.rules.len());
        profile.rules.insert(at, DraftRule { rule, remote: true });
        placed += 1;
    }
    crate::route_edit::sync_endpoint_rules(env, profile);
    profile.default_outbound_id = fetched.default_outbound_id;
}

/// `routeFingerprint`: what a refresh compares to tell whether the profile changed.
pub fn route_fingerprint(env: &dyn RouteEnv, profile: &RouteDraft) -> Value {
    let rules: Vec<Value> = profile
        .rules
        .iter()
        .map(|r| Value::Object(route_share::rule_share_json(env, &r.rule).unwrap_or_default()))
        .collect();
    serde_json::json!({
        "default": profile.default_outbound_id,
        "raw": profile.is_raw,
        "rawRoute": profile.raw_route,
        "rules": rules,
    })
}

fn builtin_outbound(id: i64) -> bool {
    id == PROXY_ID || id == DIRECT_ID || id == BLOCK_ID
}

/// `subscriptionSafeRule`: nothing that names a local server, rewrites the destination or needs a local
/// WARP or endpoint setup.
fn subscription_safe_rule(rule: &RouteRule) -> bool {
    if rule.kind == rt::ENDPOINT_PREFERRED_BY {
        return false;
    }
    if !rule.override_address.is_empty() || !rule.override_port.is_empty() {
        return false;
    }
    if rule.action == "route" || rule.action == "bypass" {
        return builtin_outbound(rule.outbound_id) || rule.outbound_id == -4;
    }
    matches!(
        rule.action.as_str(),
        "reject" | "hijack-dns" | "sniff" | "resolve" | "route-options"
    )
}

/// `decodeLenientBase64`: standard or URL-safe, padded or not, possibly wrapped.
fn decode_lenient_base64(text: &str) -> Vec<u8> {
    let mut bytes = String::with_capacity(text.len() + 3);
    for c in text.chars() {
        if c.is_whitespace() {
            continue;
        }
        bytes.push(match c {
            '-' => '+',
            '_' => '/',
            c => c,
        });
    }
    while bytes.ends_with('=') {
        bytes.pop();
    }
    crate::diag::rules::decode_base64(&bytes, false).unwrap_or_default()
}

/// `happValue`: the key in any case.
fn happ_value<'a>(object: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    object
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v)
}

/// `happList`: an array's strings, or a comma-separated string.
fn happ_list(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        Some(Value::String(s)) => s
            .split(',')
            .filter(|p| !p.is_empty())
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

/// `QJsonValue::toString()`: a string's text, else empty.
fn happ_text(value: Option<&Value>) -> String {
    value.and_then(Value::as_str).unwrap_or_default().to_owned()
}

/// `QHostAddress::parseSubnet`: an address (IPv4 may be shortened) and a prefix length or IPv4 netmask.
fn subnet_ok(text: &str) -> bool {
    let Some((address, mask)) = text.split_once('/') else {
        return false;
    };
    let (address, mask) = (address.trim(), mask.trim());
    let v4 = !address.contains(':');
    let parsed = if v4 {
        let parts: Vec<&str> = address.split('.').collect();
        if parts.is_empty() || parts.len() > 4 || parts.iter().any(|p| p.parse::<u8>().is_err()) {
            return false;
        }
        let mut full = parts.join(".");
        for _ in parts.len()..4 {
            full.push_str(".0");
        }
        full.parse::<IpAddr>().is_ok()
    } else {
        address.parse::<std::net::Ipv6Addr>().is_ok()
    };
    if !parsed {
        return false;
    }
    let max = if v4 { 32 } else { 128 };
    if let Ok(n) = mask.parse::<u32>() {
        return n <= max;
    }
    v4 && mask.parse::<std::net::Ipv4Addr>().is_ok_and(|m| {
        let bits = u32::from(m);
        bits.leading_ones() + bits.trailing_zeros() == 32
    })
}

enum HappEntry {
    Skip,
    Line(String),
    PrivateIp,
    Dropped,
}

/// `happEntry`: an Xray-style entry as a simple-rule line ("suffix:example.com", "ruleset:geosite-google",
/// "ip:10.0.0.0/8").
fn happ_entry(raw: &str, ip_list: bool) -> HappEntry {
    let entry = raw.trim();
    if entry.is_empty() {
        return HappEntry::Skip;
    }
    if entry.starts_with('!') || entry.contains('@') {
        return HappEntry::Dropped;
    }
    if (entry.contains('.') || entry.contains(':'))
        && (entry.parse::<IpAddr>().is_ok() || (entry.contains('/') && subnet_ok(entry)))
    {
        return HappEntry::Line(format!("ip:{entry}"));
    }
    let Some((prefix, value)) = entry.split_once(':') else {
        if ip_list {
            return HappEntry::Dropped;
        }
        return HappEntry::Line(format!("keyword:{}", entry.to_lowercase()));
    };
    let prefix = prefix.trim().to_lowercase();
    let value = value.trim();
    if value.is_empty() {
        return HappEntry::Dropped;
    }
    if prefix == "geoip" && value.eq_ignore_ascii_case("private") {
        return HappEntry::PrivateIp;
    }
    HappEntry::Line(match prefix.as_str() {
        "geosite" | "geoip" => format!("ruleset:{prefix}-{}", value.to_lowercase()),
        "domain" => format!("suffix:{}", value.to_lowercase()),
        "full" => format!("domain:{}", value.to_lowercase()),
        "regexp" => format!("regex:{value}"),
        "keyword" => format!("keyword:{}", value.to_lowercase()),
        _ => return HappEntry::Dropped,
    })
}

/// What a subscription's routing profile became: the profile, or why it was ignored (`None` with an empty
/// error: nothing is provided, or "off").
#[derive(Debug, Default)]
pub struct SubscriptionRoute {
    pub profile: Option<RouteDraft>,
    pub imported: usize,
    pub dropped: usize,
    pub error: String,
}

/// `fromHapp`.
fn from_happ(env: &dyn RouteEnv, object: &Map<String, Value>, out: &mut SubscriptionRoute) {
    const KEYS: [&str; 8] = [
        "Name",
        "GlobalProxy",
        "DirectSites",
        "DirectIp",
        "ProxySites",
        "ProxyIp",
        "BlockSites",
        "BlockIp",
    ];
    if !KEYS.iter().any(|k| happ_value(object, k).is_some()) {
        out.error = "the routing profile is not in the Happ format".into();
        return;
    }
    let mut profile = RouteDraft {
        name: happ_text(happ_value(object, "Name")).trim().to_owned(),
        ..RouteDraft::default()
    };
    let global = happ_value(object, "GlobalProxy");
    let global_proxy = match global {
        Some(Value::Bool(b)) => *b,
        other => !happ_text(other).trim().eq_ignore_ascii_case("false"),
    };
    profile.default_outbound_id = if global_proxy { PROXY_ID } else { DIRECT_ID };

    let mut order: Vec<SimpleTarget> = Vec::new();
    let mut append = |t: SimpleTarget| {
        if !order.contains(&t) {
            order.push(t);
        }
    };
    let order_value = happ_value(object, "RouteOrder");
    let words: Vec<String> = if let Some(Value::Array(_)) = order_value {
        happ_list(order_value)
    } else {
        happ_text(order_value)
            .split(|c: char| !c.is_ascii_alphabetic())
            .filter(|w| !w.is_empty())
            .map(str::to_owned)
            .collect()
    };
    for word in words {
        match word.trim().to_lowercase().as_str() {
            "block" => append(SimpleTarget::Block),
            "proxy" => append(SimpleTarget::Proxy),
            "direct" => append(SimpleTarget::Bypass),
            _ => {}
        }
    }
    for t in [
        SimpleTarget::Block,
        SimpleTarget::Proxy,
        SimpleTarget::Bypass,
    ] {
        append(t);
    }

    for action in order {
        let (sites_key, ip_key) = match action {
            SimpleTarget::Block => ("BlockSites", "BlockIp"),
            SimpleTarget::Proxy => ("ProxySites", "ProxyIp"),
            _ => ("DirectSites", "DirectIp"),
        };
        let mut private_ip = false;
        let mut lines = Vec::new();
        for ip_list in [false, true] {
            let key = if ip_list { ip_key } else { sites_key };
            for item in happ_list(happ_value(object, key)) {
                match happ_entry(&item, ip_list) {
                    HappEntry::Skip => {}
                    HappEntry::Dropped => out.dropped += 1,
                    HappEntry::PrivateIp => private_ip = true,
                    HappEntry::Line(line) => lines.push(line),
                }
            }
        }
        // Simple rules ignore ip_is_private, so private ranges get a rule of their own.
        if private_ip {
            let mut rule = RouteRule {
                name: match action {
                    SimpleTarget::Block => "Private IP Block",
                    SimpleTarget::Proxy => "Private IP Proxy",
                    _ => "Private IP Bypass",
                }
                .into(),
                ip_is_private: true,
                ..RouteRule::default()
            };
            if action == SimpleTarget::Block {
                rule.action = "reject".into();
            } else {
                rule.outbound_id = if action == SimpleTarget::Proxy {
                    PROXY_ID
                } else {
                    DIRECT_ID
                };
            }
            profile.rules.push(DraftRule {
                rule,
                remote: false,
            });
            out.imported += 1;
        }
        for line in lines {
            if route_share::append_simple_rule(env, &mut profile, &line, action).is_ok() {
                out.imported += 1;
            } else {
                out.dropped += 1;
            }
        }
    }
    out.profile = Some(profile);
}

/// `fromThroneShare`: cut down to proxy/direct/block rules with no DNS or endpoints.
fn from_throne_share(env: &dyn ShareEnv, text: &str, out: &mut SubscriptionRoute) {
    let parsed = route_share::from_share_input(env, text, false, false);
    let Some(mut profile) = parsed.profile else {
        out.error = if parsed.fatal.is_empty() {
            "could not parse a routing profile from the response".into()
        } else {
            parsed.fatal
        };
        return;
    };
    if profile.is_raw {
        out.error = "a raw routing profile is not accepted from a subscription".into();
        return;
    }
    profile.custom_dns = false;
    profile.dns = None;
    profile.endpoint_profile_ids.clear();
    profile.inner_hop_endpoint_ids.clear();
    let mut kept = Vec::new();
    for rule in profile.rules {
        if subscription_safe_rule(&rule.rule) {
            kept.push(rule);
            out.imported += 1;
        } else {
            out.dropped += 1;
        }
    }
    profile.rules = kept;
    if !builtin_outbound(profile.default_outbound_id) {
        profile.default_outbound_id = PROXY_ID;
    }
    out.profile = Some(profile);
}

/// `RouteUpdate::ParseSubscriptionRoute`.
pub fn parse_subscription_route(env: &dyn ShareEnv, value: &str) -> SubscriptionRoute {
    let mut out = SubscriptionRoute::default();
    let mut text = value.trim().to_owned();
    if text.is_empty() || text.eq_ignore_ascii_case("off") {
        return out;
    }
    const THRONE: &str = "throne://route/";
    if text.len() >= THRONE.len() && text[..THRONE.len()].eq_ignore_ascii_case(THRONE) {
        from_throne_share(env, &text, &mut out);
        return out;
    }
    const ROUTING: &str = "://routing/";
    if let Some(marker) = text.to_ascii_lowercase().find(ROUTING) {
        let rest = text[marker + ROUTING.len()..].to_owned();
        let (verb, data) = match rest.split_once('/') {
            Some((v, d)) => (v, Some(d)),
            None => (rest.as_str(), None),
        };
        let verb = verb.trim().to_lowercase();
        if verb == "off" {
            return out;
        }
        if verb != "add" && verb != "onadd" {
            out.error = format!("unknown routing link action \"{verb}\"");
            return out;
        }
        text = data
            .map(|d| {
                percent_encoding::percent_decode_str(d)
                    .decode_utf8_lossy()
                    .trim()
                    .to_owned()
            })
            .unwrap_or_default();
        if text.is_empty() {
            return out;
        }
    }
    let json = if text.starts_with('{') {
        text.into_bytes()
    } else {
        decode_lenient_base64(&text)
    };
    if json.is_empty() {
        out.error = "the routing profile is not valid base64".into();
        return out;
    }
    let Ok(Value::Object(object)) = crate::qtjson::parse(&String::from_utf8_lossy(&json)) else {
        out.error = "the routing profile is not a JSON object".into();
        return out;
    };
    from_happ(env, &object, &mut out);
    out
}

/// `ShippedRoutingLink`: the first `<scheme>://routing/…` line of a subscription body (decoded first when
/// the body is base64), where a panel puts its routing profile when the `routing` header carries none.
pub fn shipped_routing_link(body: &[u8]) -> String {
    let text = crate::import::decoded_document(body);
    for line in text.lines() {
        let line = line.trim();
        let Some((scheme, rest)) = line.split_once("://") else {
            continue;
        };
        let scheme_ok = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'));
        if scheme_ok && rest.len() >= 8 && rest[..8].eq_ignore_ascii_case("routing/") {
            return line.to_owned();
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route_share::tests::Env;

    #[test]
    fn happ_profile() {
        let env = Env::default();
        let json = r#"{"Name":" Mine ","GlobalProxy":"false","RouteOrder":"direct-proxy",
            "DirectSites":["geosite:ru","domain:Example.COM","full:a.b","!bad"],
            "DirectIp":["geoip:private","10.0.0.0/8","x"],
            "ProxySites":"keyword:Tube,regexp:^a$","BlockIp":["1.2.3.4"]}"#;
        use base64::Engine;
        let link = format!(
            "happ://routing/add/{}",
            base64::engine::general_purpose::STANDARD.encode(json)
        );
        let r = parse_subscription_route(&env, &link);
        assert!(r.error.is_empty(), "{}", r.error);
        let p = r.profile.unwrap();
        assert_eq!(p.name, "Mine");
        assert_eq!(p.default_outbound_id, DIRECT_ID);
        let names: Vec<&str> = p.rules.iter().map(|r| r.rule.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "Private IP Bypass",
                "Simple Address Bypass",
                "Simple Address Proxy",
                "Simple Address Block"
            ]
        );
        assert_eq!(p.rules[1].rule.rule_set, ["geosite-ru"]);
        assert_eq!(p.rules[1].rule.domain_suffix, ["example.com"]);
        assert_eq!(p.rules[1].rule.domain, ["a.b"]);
        assert_eq!(p.rules[1].rule.ip_cidr, ["10.0.0.0/8"]);
        assert_eq!(p.rules[2].rule.domain_keyword, ["tube"]);
        assert_eq!(r.dropped, 2);
        assert_eq!(r.imported, 8);
        assert!(parse_subscription_route(&env, "off").profile.is_none());
        assert_eq!(
            parse_subscription_route(&env, "happ://routing/remove/x").error,
            "unknown routing link action \"remove\""
        );
        assert_eq!(
            parse_subscription_route(&env, "{\"a\":1}").error,
            "the routing profile is not in the Happ format"
        );
    }

    #[test]
    fn replace_keeps_local_rules_and_slots() {
        let env = Env::default();
        let rule = |name: &str, remote: bool| DraftRule {
            rule: RouteRule {
                name: name.into(),
                domain: vec![format!("{name}.com")],
                ..RouteRule::default()
            },
            remote,
        };
        let mut profile = RouteDraft {
            rules: vec![
                rule("l1", false),
                rule("r1", true),
                rule("l2", false),
                rule("r2", true),
            ],
            ..RouteDraft::default()
        };
        profile.rules[3].rule.disabled = true;
        let fetched = RouteDraft {
            rules: vec![rule("n1", false), rule("r2", false), rule("n3", false)],
            default_outbound_id: DIRECT_ID,
            ..RouteDraft::default()
        };
        let before = route_fingerprint(&env, &profile);
        replace_rules(&env, &mut profile, &fetched);
        let names: Vec<(&str, bool, bool)> = profile
            .rules
            .iter()
            .map(|r| (r.rule.name.as_str(), r.remote, r.rule.disabled))
            .collect();
        assert_eq!(
            names,
            [
                ("l1", false, false),
                ("n1", true, false),
                ("l2", false, false),
                ("r2", true, true),
                ("n3", true, false)
            ]
        );
        assert_eq!(profile.default_outbound_id, DIRECT_ID);
        assert_ne!(before, route_fingerprint(&env, &profile));
    }

    #[test]
    fn shipped_link() {
        assert_eq!(
            shipped_routing_link(b"vless://x@a:1\nhapp://routing/onadd/abc\n"),
            "happ://routing/onadd/abc"
        );
        assert_eq!(shipped_routing_link(b"vless://x@a:1"), "");
    }
}
