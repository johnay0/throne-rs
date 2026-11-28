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

/// `get_rule_set_name` names a `.srs` URL with Qt's `qHash`, which depends on the CPU; not reproduced.
pub fn is_url_rule_set(item: &str) -> bool {
    let path = item.split(['?', '#']).next().unwrap_or_default();
    path.rsplit('/').next().unwrap_or_default().contains(".srs")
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
                    // Rule-set names pass through `get_rule_set_name`, which leaves built-in names as they are.
                    obj.insert(
                        attr.name.into(),
                        as_array(list, attr.json == AttrJson::Numbers),
                    );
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
    let adblock_rule = || json!({"action": "reject", "rule_set": [tags::ADBLOCK_RULE_SET]});
    let mut res = Vec::new();
    let mut added_adblock = false;
    for rule in rules {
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
            added_adblock = true;
        }
        res.push(Value::Object(obj));
    }
    if !added_adblock && adblock {
        res.push(adblock_rule());
    }
    res
}

/// `withL3BridgeTwins`: a pre-match twin ahead of each plain rule to the direct outbound.
pub fn with_l3_bridge_twins(rules: Vec<Value>) -> Vec<Value> {
    let mut res = Vec::with_capacity(rules.len());
    for rule in rules {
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
        }
        res.push(rule);
    }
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

/// `buildRuleSetArray`'s part for the rule-sets the rules name (URL rule-sets are refused earlier).
pub fn rule_set_entries(needed: &[String], mirror: i64) -> Vec<Value> {
    needed
        .iter()
        .filter_map(|name| {
            let url = rule_set_url(name)?;
            Some(json!({"type": "remote", "tag": name, "format": "binary", "url": crate::jsdelivr_link(url, mirror)}))
        })
        .collect()
}

/// Rules whose rule-sets throne-rs cannot name like Throne does.
pub fn check_rule_sets(rules: &[RouteRule]) -> Result<(), BuildError> {
    if rules
        .iter()
        .filter(|r| !r.disabled)
        .flat_map(|r| &r.rule_set)
        .any(|s| is_url_rule_set(s))
    {
        return Err(BuildError::NotPorted("rule-sets given as .srs URLs".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
