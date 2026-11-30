//! Routing rules → sing-box (`RouteRule::get_rule_json`, `RouteProfile::get_route_rules`,
//! `buildRuleSetArray`, `parseSelectorList`).

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde_json::{Map, Value, json};
use throne_model::RouteRule;
use throne_model::route::{ATTRIBUTES, AttrJson, AttrValue, rule_type};

use crate::{BuildError, tags};

/// The rule-set list Throne 1.4.5 shipped, read out of the release binary (`parity/extract_srslist.py`).
/// Throne downloads `srslist.h` unpinned at build time; this is the exact list that release carries.
static SRSLIST: &str = include_str!("../data/srslist-1.4.5.tsv");

/// `ruleSetUrl`: the URL behind a built-in rule-set name.
pub fn rule_set_url(name: &str) -> Option<&'static str> {
    static MAP: OnceLock<BTreeMap<&'static str, &'static str>> = OnceLock::new();
    MAP.get_or_init(|| SRSLIST.lines().filter_map(|l| l.split_once('\t')).collect())
        .get(name)
        .copied()
}

/// `ruleSetList`'s names, sorted as the list is.
pub fn rule_set_names() -> impl Iterator<Item = &'static str> {
    SRSLIST
        .lines()
        .filter_map(|l| l.split_once('\t').map(|(name, _)| name))
}

/// `qHash(QByteArray)` with Qt 6's default seed 0, as the 1.4.5 release's Qt (6.12) computes it on 64-bit
/// hosts: `qHashBits` takes MurmurHash64A up to 8 bytes and SipHash-1-2 keyed `(0, len)` beyond; the
/// AES path only runs for a non-zero seed.
fn qt_qhash(data: &[u8]) -> u64 {
    let len = data.len() as u64;
    if data.len() <= 8 {
        const M: u64 = 0xc6a4_a793_5bd1_e995;
        let mut h = len.wrapping_mul(M);
        if data.len() == 8 {
            let mut k = u64::from_le_bytes(data.try_into().expect("8 bytes")).wrapping_mul(M);
            k ^= k >> 47;
            h ^= k.wrapping_mul(M);
            h = h.wrapping_mul(M);
        } else if !data.is_empty() {
            // The tail bytes in order, the first one highest.
            let k = data.iter().fold(0u64, |k, &b| (k << 8) | u64::from(b));
            h ^= k;
            h = h.wrapping_mul(M);
        }
        h ^= h >> 47;
        h = h.wrapping_mul(M);
        h ^= h >> 47;
        return h;
    }
    let (k0, k1) = (0u64, len);
    let mut v = [
        k0 ^ 0x736f_6d65_7073_6575,
        k1 ^ 0x646f_7261_6e64_6f6d,
        k0 ^ 0x6c79_6765_6e65_7261,
        k1 ^ 0x7465_6462_7974_6573,
    ];
    let round = |v: &mut [u64; 4]| {
        v[0] = v[0].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(13) ^ v[0];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(16) ^ v[2];
        v[0] = v[0].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(21) ^ v[0];
        v[2] = v[2].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(17) ^ v[2];
        v[2] = v[2].rotate_left(32);
    };
    let (chunks, tail) = data.as_chunks::<8>();
    for chunk in chunks {
        let m = u64::from_le_bytes(*chunk);
        v[3] ^= m;
        round(&mut v);
        v[0] ^= m;
    }
    let mut b = len << 56;
    for (i, &byte) in tail.iter().enumerate() {
        b |= u64::from(byte) << (8 * i);
    }
    v[3] ^= b;
    round(&mut v);
    v[0] ^= b;
    v[2] ^= 0xff;
    round(&mut v);
    round(&mut v);
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

/// What `QUrl(item)` makes of a rule-set item.
#[derive(Debug, PartialEq, Eq)]
enum RuleSetItem {
    /// A valid URL whose file name holds ".srs": a remote rule-set named after the URL's encoded form.
    Url { encoded: String, file_name: String },
    /// Anything else: a built-in name.
    Name,
    /// A URL whose `QUrl` parse and re-encoding throne-rs does not reproduce (percent escapes, non-ASCII,
    /// user info, IP literals Qt rewrites, ...).
    Unsupported,
}

/// Characters `QUrl` keeps as they are in a path, query or fragment (`toEncoded`, tolerant mode).
fn url_safe(c: char) -> bool {
    c.is_ascii_alphanumeric() || "-._~!$&'()*+,;=:@/?".contains(c)
}

/// `QUrl(item)`: `isValid()`, `fileName()` and `toEncoded()`, for the URLs throne-rs reproduces.
fn classify_rule_set(item: &str) -> RuleSetItem {
    // `.srs` can only come from the text itself unless a percent escape spells it.
    if !item.contains(".srs") && !item.contains('%') {
        return RuleSetItem::Name;
    }
    // Leading blanks cannot start a scheme, so a colon before the first slash makes the relative URL
    // invalid (a stored rule-set item keeps its blanks; only the rule's copy is trimmed).
    if item.starts_with(char::is_whitespace) {
        let first = item.split('#').next().and_then(|h| h.split('?').next());
        if first
            .and_then(|p| p.split('/').next())
            .is_some_and(|seg| seg.contains(':'))
        {
            return RuleSetItem::Name;
        }
        return RuleSetItem::Unsupported;
    }
    if item.is_empty() || !item.chars().all(|c| url_safe(c) || c == '#') {
        return RuleSetItem::Unsupported;
    }
    // QUrlPrivate::parse: the fragment starts at the first '#', the query at the first '?' before it, and
    // the scheme ends at the first ':' before the query.
    let (rest, fragment) = match item.split_once('#') {
        Some((r, f)) => (r, Some(f)),
        None => (item, None),
    };
    if fragment.is_some_and(|f| f.contains('#')) {
        return RuleSetItem::Unsupported;
    }
    let (hier, query) = match rest.split_once('?') {
        Some((h, q)) => (h, Some(q)),
        None => (rest, None),
    };
    let mut scheme = None;
    let mut hier_part = hier;
    if let Some(colon) = hier.find(':') {
        let candidate = &hier[..colon];
        let mut chars = candidate.chars();
        if chars.next().is_some_and(|c| c.is_ascii_alphabetic())
            && chars.all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
        {
            scheme = Some(candidate.to_ascii_lowercase());
            hier_part = &hier[colon + 1..];
        }
    }
    let mut encoded = String::new();
    if let Some(scheme) = &scheme {
        encoded.push_str(scheme);
        encoded.push(':');
    }
    let path = if let Some(after) = hier_part.strip_prefix("//") {
        let end = after.find('/').unwrap_or(after.len());
        let (authority, path) = after.split_at(end);
        if authority.contains('@') || authority.contains('[') {
            return RuleSetItem::Unsupported;
        }
        let (host, port) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        // Plain LDH labels; Qt's IDNA pass rewrites or refuses anything else.
        let host_ok = !host.is_empty()
            && host.split('.').all(|label| {
                !label.is_empty()
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && !label.to_ascii_lowercase().starts_with("xn--")
                    && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            });
        // Qt reads an all-numeric host as IPv4 and rewrites short or zero-padded forms; only the
        // canonical dotted quad is kept as is.
        let numeric = !host.is_empty() && host.chars().all(|c| c.is_ascii_digit() || c == '.');
        if !host_ok
            || (numeric
                && host.parse::<std::net::Ipv4Addr>().map(|a| a.to_string()) != Ok(host.to_owned()))
        {
            return RuleSetItem::Unsupported;
        }
        encoded.push_str("//");
        encoded.push_str(&host.to_ascii_lowercase());
        match port {
            None => {}
            Some(p) if !p.is_empty() && p.len() <= 5 && p.chars().all(|c| c.is_ascii_digit()) => {
                if p.parse::<u32>().unwrap_or(u32::MAX) > 65535 {
                    return RuleSetItem::Name;
                }
                encoded.push(':');
                encoded.push_str(p);
            }
            // An empty port, or one that is not a number (Qt marks the URL invalid).
            Some(_) => return RuleSetItem::Unsupported,
        }
        path
    } else {
        // A relative path with a colon before its first slash is invalid without a scheme.
        if scheme.is_none() && hier_part.split('/').next().is_some_and(|s| s.contains(':')) {
            return RuleSetItem::Name;
        }
        if hier_part.starts_with("//") {
            return RuleSetItem::Unsupported;
        }
        hier_part
    };
    encoded.push_str(path);
    if let Some(q) = query {
        encoded.push('?');
        encoded.push_str(q);
    }
    if let Some(f) = fragment {
        encoded.push('#');
        encoded.push_str(f);
    }
    let file_name = path.rsplit('/').next().unwrap_or_default();
    if !file_name.contains(".srs") {
        return RuleSetItem::Name;
    }
    if encoded.is_empty() {
        return RuleSetItem::Name;
    }
    RuleSetItem::Url {
        file_name: file_name.to_owned(),
        encoded,
    }
}

/// `get_rule_set_name`: a `.srs` URL is named after its file and the `qHash` of its encoded form.
pub fn rule_set_name(item: &str) -> String {
    match classify_rule_set(item) {
        RuleSetItem::Url { encoded, file_name } => format!(
            "{}-{}",
            file_name.replace(".srs", "-srs"),
            qt_qhash(encoded.as_bytes())
        ),
        _ => item.to_owned(),
    }
}

/// `QString::toInt`.
fn to_int(text: &str) -> i64 {
    text.trim().parse::<i32>().map(i64::from).unwrap_or(0)
}

/// `get_as_array`: trimmed, blank items dropped, optionally as numbers.
fn as_array(items: &[String], numbers: bool) -> Value {
    items
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| {
            if numbers {
                Value::from(to_int(s))
            } else {
                Value::from(s)
            }
        })
        .collect::<Vec<_>>()
        .into()
}

/// `get_rule_json(false, outboundTag)`.
pub fn rule_json(rule: &RouteRule, outbound_tag: &str) -> Map<String, Value> {
    // An endpoint rule persists only the endpoint's id; the gate comes from its resolved tag.
    if rule.kind == rule_type::ENDPOINT_PREFERRED_BY {
        let mut obj = Map::new();
        obj.insert("preferred_by".into(), json!([outbound_tag]));
        obj.insert("action".into(), "route".into());
        obj.insert("outbound".into(), outbound_tag.into());
        return obj;
    }
    let mut obj = Map::new();
    let action = rule.effective_action().to_owned();
    obj.insert("action".into(), action.clone().into());
    for attr in ATTRIBUTES {
        if attr.json == AttrJson::ByHand
            || (!attr.scope.is_empty() && !attr.scope.contains(&action.as_str()))
        {
            continue;
        }
        if !attr.needs.is_empty() && !obj.contains_key(attr.needs) {
            continue;
        }
        match attr.value {
            AttrValue::Flag(get, _) => {
                if *get(rule) {
                    obj.insert(attr.name.into(), true.into());
                }
            }
            AttrValue::Text(get, _) => {
                let value = get(rule).trim();
                match attr.json {
                    AttrJson::PositiveNumber => {
                        if to_int(value) > 0 {
                            obj.insert(attr.name.into(), to_int(value).into());
                        }
                    }
                    _ if value.is_empty() => {}
                    AttrJson::Number => {
                        obj.insert(attr.name.into(), to_int(value).into());
                    }
                    _ => {
                        obj.insert(attr.name.into(), value.into());
                    }
                }
            }
            AttrValue::List(get, _) => {
                let list = get(rule);
                if list.iter().any(|s| !s.trim().is_empty()) {
                    let value = if attr.json == AttrJson::RuleSets {
                        let names: Vec<String> = list
                            .iter()
                            .map(|s| s.trim().to_owned())
                            .filter(|s| !s.is_empty())
                            .map(|s| rule_set_name(&s))
                            .collect();
                        as_array(&names, false)
                    } else {
                        as_array(list, attr.json == AttrJson::Numbers)
                    };
                    obj.insert(attr.name.into(), value);
                }
            }
        }
    }
    if action == "reject" {
        // The core fails on an unknown method and on no_drop alongside drop.
        let method = rule.reject_method.trim().to_lowercase();
        if matches!(method.as_str(), "default" | "drop" | "reply") {
            obj.insert("method".into(), method.clone().into());
        }
        if rule.no_drop && method != "drop" {
            obj.insert("no_drop".into(), true.into());
        }
    }
    if action == "route" || action == "bypass" {
        obj.insert(
            "outbound".into(),
            if outbound_tag.is_empty() {
                rule.outbound_id.into()
            } else {
                outbound_tag.into()
            },
        );
    }
    obj
}

/// `get_route_rules(false, outboundMap)`; the adblock rule goes before the first route rule.
pub fn route_rules(
    rules: &[RouteRule],
    outbound_map: &BTreeMap<i64, String>,
    adblock: bool,
) -> Vec<Value> {
    route_rules_indexed(rules, outbound_map, adblock).0
}

/// `route_rules` with `sourceIndexes`: each built rule's index in `rules`, -1 for the adblock rule.
pub fn route_rules_indexed(
    rules: &[RouteRule],
    outbound_map: &BTreeMap<i64, String>,
    adblock: bool,
) -> (Vec<Value>, Vec<i64>) {
    let adblock_rule = || json!({"action": "reject", "rule_set": [tags::ADBLOCK_RULE_SET]});
    let mut res = Vec::new();
    let mut sources = Vec::new();
    let mut added_adblock = false;
    for (index, rule) in rules.iter().enumerate() {
        if rule.disabled || (rule.kind != rule_type::CUSTOM && rule.simple_is_empty()) {
            continue;
        }
        let tag = outbound_map
            .get(&rule.outbound_id)
            .cloned()
            .unwrap_or_default();
        // An endpoint that left the list has no tag to gate on.
        if rule.kind == rule_type::ENDPOINT_PREFERRED_BY && tag.is_empty() {
            continue;
        }
        let obj = rule_json(rule, &tag);
        if !added_adblock && adblock && obj.get("action").and_then(Value::as_str) == Some("route") {
            res.push(adblock_rule());
            sources.push(-1);
            added_adblock = true;
        }
        res.push(Value::Object(obj));
        sources.push(index as i64);
    }
    if !added_adblock && adblock {
        res.push(adblock_rule());
        sources.push(-1);
    }
    (res, sources)
}

/// `withL3BridgeTwins`: a pre-match twin ahead of each plain rule to the direct outbound.
pub fn with_l3_bridge_twins(rules: Vec<Value>) -> Vec<Value> {
    let mut origins = Vec::new();
    with_l3_bridge_twins_tracked(rules, &mut origins)
}

/// `with_l3_bridge_twins` keeping `origins` in step (each twin an `L3Bridge` copy of its rule); origins
/// that do not match the rules are dropped.
pub fn with_l3_bridge_twins_tracked(
    rules: Vec<Value>,
    origins: &mut Vec<throne_model::route::RuleOrigin>,
) -> Vec<Value> {
    let tracked = origins.len() == rules.len();
    let mut res_origins = Vec::new();
    let mut res = Vec::with_capacity(rules.len());
    for (i, rule) in rules.into_iter().enumerate() {
        let action = rule
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if (action.is_empty() || action == "route")
            && rule.get("preferred_by").is_none()
            && rule.get("outbound").and_then(Value::as_str) == Some(tags::DIRECT)
        {
            let mut twin = rule.clone();
            twin["preferred_by"] = json!([tags::L3_DIRECT]);
            twin["action"] = "route".into();
            twin["outbound"] = tags::L3_DIRECT.into();
            res.push(twin);
            if tracked {
                res_origins.push(throne_model::route::RuleOrigin {
                    kind: throne_model::route::RuleOriginKind::L3Bridge,
                    ..origins[i].clone()
                });
            }
        }
        res.push(rule);
        if tracked {
            res_origins.push(origins[i].clone());
        }
    }
    *origins = res_origins;
    res
}

/// Prefixed selectors (`ruleset:`, `domain:`, `suffix:`, `keyword:`, `regex:`, `ip:`), split by kind.
#[derive(Debug, Default, Clone)]
pub struct Selectors {
    pub rule_sets: Vec<String>,
    pub domains: Vec<String>,
    pub suffixes: Vec<String>,
    pub keywords: Vec<String>,
    pub regexes: Vec<String>,
    pub ip_cidrs: Vec<String>,
}

impl Selectors {
    /// `parseSelectorList`.
    pub fn parse(items: &[String]) -> Self {
        let mut s = Self::default();
        for raw in items {
            let item = raw.trim();
            let targets: [(&str, &mut Vec<String>); 6] = [
                ("ruleset:", &mut s.rule_sets),
                ("domain:", &mut s.domains),
                ("suffix:", &mut s.suffixes),
                ("keyword:", &mut s.keywords),
                ("regex:", &mut s.regexes),
                ("ip:", &mut s.ip_cidrs),
            ];
            for (prefix, target) in targets {
                if let Some(value) = item.strip_prefix(prefix) {
                    let value = value.trim();
                    if !value.is_empty() {
                        target.push(value.to_owned());
                    }
                    break;
                }
            }
        }
        s
    }

    pub fn has_inline_domains(&self) -> bool {
        !self.domains.is_empty()
            || !self.suffixes.is_empty()
            || !self.keywords.is_empty()
            || !self.regexes.is_empty()
    }
}

/// `buildRuleSetArray`'s part for the rule-sets the rules name: `.srs` URLs as they are, built-in names
/// through the rule-set list and the jsDelivr mirror.
pub fn rule_set_entries(needed: &[String], mirror: i64) -> Vec<Value> {
    needed
        .iter()
        .filter_map(|item| {
            if matches!(classify_rule_set(item), RuleSetItem::Url { .. }) {
                return Some(json!({"type": "remote", "tag": rule_set_name(item), "format": "binary", "url": item}));
            }
            let url = rule_set_url(item)?;
            Some(json!({"type": "remote", "tag": item, "format": "binary", "url": crate::jsdelivr_link(url, mirror)}))
        })
        .collect()
}

/// Rule-set items whose `QUrl` reading throne-rs does not reproduce.
pub fn check_rule_sets(rules: &[RouteRule]) -> Result<(), BuildError> {
    for item in rules
        .iter()
        .filter(|r| !r.disabled)
        .flat_map(|r| &r.rule_set)
    {
        // The rule names the trimmed item, the rule-set list the raw one.
        if classify_rule_set(item) == RuleSetItem::Unsupported
            || classify_rule_set(item.trim()) == RuleSetItem::Unsupported
        {
            return Err(BuildError::NotPorted(
                "rule-set URLs Qt re-encodes (escapes, user info, IP literals, other characters)"
                    .into(),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qhash_is_qt_6_12() {
        // Values from the 1.4.5 release's libQt6Core: qHashBits(data, size, 0).
        for (data, want) in [
            ("", 0),
            ("abc", 9637834872446588922),
            ("a.srs", 16476347856579601699),
            ("12345678", 8471103573108904450),
            ("x.srs?q=1", 4098249029478467525),
            ("0123456789abcdef", 861572045863862504),
            ("https://example.com/sets/my.srs", 7735241392144865404),
        ] {
            assert_eq!(qt_qhash(data.as_bytes()), want, "{data}");
        }
    }

    #[test]
    fn url_rule_sets() {
        assert_eq!(
            rule_set_name("https://example.com/sets/my.srs"),
            "my-srs-7735241392144865404"
        );
        assert_eq!(rule_set_name("geosite-cn"), "geosite-cn");
        // The authority is not the file name.
        assert_eq!(classify_rule_set("https://rules.srs"), RuleSetItem::Name);
        assert_eq!(
            classify_rule_set("HTTPS://Example.COM:8443/A.srs?x=1#y"),
            RuleSetItem::Url {
                encoded: "https://example.com:8443/A.srs?x=1#y".into(),
                file_name: "A.srs".into()
            }
        );
        assert_eq!(
            classify_rule_set("https://e.com:99999/a.srs"),
            RuleSetItem::Name
        );
        assert_eq!(
            classify_rule_set("  https://e.com/a.srs"),
            RuleSetItem::Name
        );
        for odd in [
            "https://e.com/a b.srs",
            "https://e.com/a.srs ",
            "  a.srs",
            "https://u@e.com/a.srs",
            "https://e.com/%61.srs",
            "https://010.1.1.1/a.srs",
        ] {
            assert_eq!(classify_rule_set(odd), RuleSetItem::Unsupported, "{odd}");
        }
    }

    #[test]
    fn srslist_is_the_release_one() {
        assert_eq!(SRSLIST.lines().count(), 2325);
        assert_eq!(
            rule_set_url("geosite-cn"),
            Some(
                "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/cn.srs"
            )
        );
        assert_eq!(
            rule_set_url("geosite-transtelecom"),
            Some(
                "https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geosite-transtelecom.srs"
            )
        );
        assert_eq!(rule_set_url("geosite-nonexistent"), None);
    }

    #[test]
    fn endpoint_rules_gate_on_their_tag() {
        let r = RouteRule {
            kind: rule_type::ENDPOINT_PREFERRED_BY,
            outbound_id: 7,
            domain_suffix: vec!["ignored".into()],
            ..RouteRule::default()
        };
        let mut map = BTreeMap::new();
        map.insert(7, "aux-0".to_owned());
        assert_eq!(
            route_rules(std::slice::from_ref(&r), &map, false),
            [json!({"preferred_by": ["aux-0"], "action": "route", "outbound": "aux-0"})]
        );
        assert!(route_rules(&[r], &BTreeMap::new(), false).is_empty());
    }

    #[test]
    fn rule_json_shapes() {
        let mut map = BTreeMap::new();
        map.insert(-2, "direct".to_owned());
        let r = RouteRule {
            ip_version: "4".into(),
            port: vec![" 443 ".into(), "".into(), "x".into()],
            domain_suffix: vec!["cn".into()],
            override_port: "0".into(),
            tls_fragment_fallback_delay: "10ms".into(),
            tls_spoof_method: "wrong-ack".into(),
            ..RouteRule::default()
        };
        assert_eq!(
            Value::Object(rule_json(&r, "direct")),
            json!({"action": "route", "ip_version": 4, "port": [443, 0], "domain_suffix": ["cn"], "outbound": "direct"})
        );
        let block = RouteRule {
            outbound_id: -3,
            reject_method: "DROP".into(),
            no_drop: true,
            override_address: "1.1.1.1".into(),
            ..RouteRule::default()
        };
        assert_eq!(
            Value::Object(rule_json(&block, "")),
            json!({"action": "reject", "method": "drop"})
        );
        let unknown = RouteRule {
            outbound_id: 42,
            ..RouteRule::default()
        };
        assert_eq!(
            Value::Object(rule_json(&unknown, "")),
            json!({"action": "route", "outbound": 42})
        );
    }

    #[test]
    fn adblock_goes_before_the_first_route_rule() {
        let map: BTreeMap<i64, String> = [(-2, "direct".to_owned())].into();
        let rules = vec![
            RouteRule {
                action: "sniff".into(),
                ..RouteRule::default()
            },
            RouteRule {
                domain: vec!["a".into()],
                ..RouteRule::default()
            },
        ];
        let out = route_rules(&rules, &map, true);
        assert_eq!(out[0]["action"], "sniff");
        assert_eq!(
            out[1],
            json!({"action": "reject", "rule_set": ["throne-adblocksingbox"]})
        );
        assert_eq!(with_l3_bridge_twins(out)[2]["outbound"], "l3-direct");
    }
}
