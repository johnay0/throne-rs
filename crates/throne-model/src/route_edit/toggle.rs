//! The Connections tab's "Modify rules" on a routing profile (`RouteProfile::AppendSimpleRule` with a server
//! target, `HasSimpleRule`, `RemoveSimpleRule`, `ServersHoldingSimpleRule`, `CoveringSimpleRule` and
//! `is_server_rule_for`): one "prefix:value" line in a simple list (Direct, Proxy, Block, Proxy without exit),
//! or in a rule of its own that routes through one profile.

use super::{
    RouteDraft, RouteEnv, SimpleAction, add_simple_rule, at_default, attributes,
    has_match_conditions, new_simple_rule, outbound_problem, rt, rule_is_empty, simple_rule_type,
};
use crate::RouteRule;

/// `SimpleTarget`: a simple list, or with `server` that profile's own rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleTarget {
    pub action: SimpleAction,
    pub server: Option<i64>,
}

impl RuleTarget {
    pub fn list(action: SimpleAction) -> Self {
        RuleTarget {
            action,
            server: None,
        }
    }

    pub fn server(id: i64) -> Self {
        RuleTarget {
            action: SimpleAction::Proxy,
            server: Some(id),
        }
    }
}

/// `UnroutableProfile` and the chain checks of `RoutableServers`: a profile a rule may route through.
pub fn routable(env: &dyn RouteEnv, id: i64) -> bool {
    id >= 0 && outbound_problem(env, id).is_none()
}

/// `simple_rule_values`: the value, lowercased where it is stored so, and the list holding it.
fn values_mut<'a>(raw: &str, rule: &'a mut RouteRule) -> Option<(String, &'a mut Vec<String>)> {
    let (prefix, value) = raw.split_once(':')?;
    let prefix = prefix.trim();
    let mut value = value.trim().to_owned();
    if value.is_empty() {
        return None;
    }
    if matches!(prefix, "domain" | "suffix" | "keyword") {
        value = value.to_lowercase();
    }
    let list = match prefix {
        "domain" => &mut rule.domain,
        "suffix" => &mut rule.domain_suffix,
        "keyword" => &mut rule.domain_keyword,
        "regex" => &mut rule.domain_regex,
        "ruleset" => &mut rule.rule_set,
        "ip" => &mut rule.ip_cidr,
        "processName" => &mut rule.process_name,
        "processPath" => &mut rule.process_path,
        _ => return None,
    };
    Some((value, list))
}

fn holds(raw: &str, rule: &RouteRule) -> bool {
    let mut copy = rule.clone();
    values_mut(raw, &mut copy).is_some_and(|(v, list)| list.contains(&v))
}

/// `is_server_rule_for`: an enabled route rule to a profile with only the line's kind of conditions.
fn is_server_rule_for(rule: &RouteRule, raw: &str) -> bool {
    if rule.kind != rt::CUSTOM
        || rule.disabled
        || rule.action != "route"
        || rule.outbound_id < 0
        || !has_match_conditions(rule)
    {
        return false;
    }
    let kind = simple_rule_type(raw, SimpleAction::Proxy);
    let own: &[&str] = match kind {
        rt::SIMPLE_ADDRESS_PROXY => &[
            "domain",
            "domain_suffix",
            "domain_keyword",
            "domain_regex",
            "rule_set",
            "ip_cidr",
        ],
        rt::SIMPLE_PROCESS_NAME_PROXY => &["process_name"],
        rt::SIMPLE_PROCESS_PATH_PROXY => &["process_path"],
        _ => return false,
    };
    attributes()
        .into_iter()
        .all(|attr| attr == "outbound" || own.contains(&attr) || at_default(rule, attr))
}

/// `rules_for`: the indexes of the target's rules for the line's kind.
fn rules_for(route: &RouteDraft, raw: &str, t: RuleTarget) -> Vec<usize> {
    let kind = simple_rule_type(raw, t.action);
    if kind == rt::CUSTOM {
        return Vec::new();
    }
    route
        .rules
        .iter()
        .enumerate()
        .filter(|(_, r)| match t.server {
            Some(id) => r.rule.outbound_id == id && is_server_rule_for(&r.rule, raw),
            None => r.rule.kind == kind,
        })
        .map(|(i, _)| i)
        .collect()
}

/// `HasSimpleRule`.
pub fn has_simple_rule(route: &RouteDraft, raw: &str, t: RuleTarget) -> bool {
    let raw = raw.trim();
    rules_for(route, raw, t)
        .into_iter()
        .any(|i| holds(raw, &route.rules[i].rule))
}

/// `RemoveSimpleRule`: from every rule of the target, dropping a rule it leaves empty.
pub fn remove_simple_rule(route: &mut RouteDraft, raw: &str, t: RuleTarget) -> bool {
    let raw = raw.trim();
    let mut removed = false;
    let mut emptied = Vec::new();
    for i in rules_for(route, raw, t) {
        let rule = &mut route.rules[i].rule;
        let Some((value, list)) = values_mut(raw, rule) else {
            continue;
        };
        let before = list.len();
        list.retain(|v| *v != value);
        if list.len() == before {
            continue;
        }
        removed = true;
        // A server rule's outbound counts as set, but with no condition left it would catch all traffic.
        let empty = if t.server.is_some() {
            !has_match_conditions(rule)
        } else {
            rule_is_empty(rule)
        };
        if empty {
            emptied.push(i);
        }
    }
    for i in emptied.into_iter().rev() {
        route.rules.remove(i);
    }
    removed
}

/// `ServersHoldingSimpleRule`: the profiles whose own rules hold the line.
pub fn servers_holding_simple_rule(route: &RouteDraft, raw: &str) -> Vec<i64> {
    let raw = raw.trim();
    let mut servers = Vec::new();
    for r in &route.rules {
        if servers.contains(&r.rule.outbound_id) || !is_server_rule_for(&r.rule, raw) {
            continue;
        }
        if holds(raw, &r.rule) {
            servers.push(r.rule.outbound_id);
        }
    }
    servers
}

/// `AppendSimpleRule`: into the target's rule for the line's kind, a new one when there is none (a server's
/// named after it, kept unique); the reason when the line is refused.
pub fn append_simple_rule_to(
    env: &dyn RouteEnv,
    route: &mut RouteDraft,
    raw: &str,
    t: RuleTarget,
) -> Result<(), String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(String::new());
    }
    let kind = simple_rule_type(raw, t.action);
    if kind == rt::CUSTOM {
        return Err(super::check_simple_rule(env, raw)
            .map(|(_, m)| m)
            .unwrap_or_default());
    }
    if let Some(&i) = rules_for(route, raw, t).first() {
        let reason = add_simple_rule(env, raw, &mut route.rules[i].rule, kind);
        return if reason.is_empty() {
            Ok(())
        } else {
            Err(reason)
        };
    }
    let mut rule = match t.server {
        Some(id) => {
            let Some(server) = env.profile(id) else {
                return Err(String::new());
            };
            let name = if server.name().trim().is_empty() {
                crate::endpoint::display_type_and_name(&server)
            } else {
                server.name().to_owned()
            };
            let base = match simple_rule_type(raw, SimpleAction::Proxy) {
                rt::SIMPLE_ADDRESS_PROXY => format!("{name} (address)"),
                rt::SIMPLE_PROCESS_NAME_PROXY => format!("{name} (process)"),
                _ => format!("{name} (process path)"),
            };
            let mut unique = base.clone();
            let mut n = 2;
            while route.rules.iter().any(|r| r.rule.name == unique) {
                unique = format!("{base} {n}");
                n += 1;
            }
            RouteRule {
                name: unique,
                outbound_id: id,
                ..RouteRule::default()
            }
        }
        None => new_simple_rule(kind).ok_or_else(String::new)?,
    };
    let reason = add_simple_rule(env, raw, &mut rule, kind);
    if !reason.is_empty() {
        return Err(reason);
    }
    route.rules.push(super::DraftRule::new(rule));
    Ok(())
}

/// `CoveringSimpleRule`: an earlier rule of another target whose keyword or suffix already catches every
/// host a suffix or keyword line would, so the line would never apply; the covering line and its target.
pub fn covering_simple_rule(
    route: &RouteDraft,
    raw: &str,
    t: RuleTarget,
) -> Option<(String, RuleTarget)> {
    let raw = raw.trim();
    let (prefix, value) = raw.split_once(':')?;
    let (prefix, value) = (prefix.trim(), value.trim().to_lowercase());
    if value.is_empty() || (prefix != "suffix" && prefix != "keyword") {
        return None;
    }
    let address_target = |rule: &RouteRule| -> Option<RuleTarget> {
        let action = match rule.kind {
            rt::SIMPLE_ADDRESS_PROXY => SimpleAction::Proxy,
            rt::SIMPLE_ADDRESS_BYPASS => SimpleAction::Bypass,
            rt::SIMPLE_ADDRESS_BLOCK => SimpleAction::Block,
            rt::SIMPLE_ADDRESS_WARP_BYPASS => SimpleAction::WarpBypass,
            _ if is_server_rule_for(rule, raw) => {
                return Some(RuleTarget::server(rule.outbound_id));
            }
            _ => return None,
        };
        Some(RuleTarget::list(action))
    };
    // Rules match in order, and a rule the target does not have yet is appended at the end.
    let own = rules_for(route, raw, t).first().copied();
    for (i, r) in route.rules.iter().enumerate() {
        if Some(i) == own {
            break;
        }
        let rule = &r.rule;
        let Some(other) = address_target(rule) else {
            continue;
        };
        if other == t || rule.disabled {
            continue;
        }
        for keyword in &rule.domain_keyword {
            let k = keyword.to_lowercase();
            if !k.is_empty() && value.contains(&k) && !(prefix == "keyword" && k == value) {
                return Some((format!("keyword:{keyword}"), other));
            }
        }
        // Only whole labels count: github.com covers api.github.com, not mygithub.com.
        if prefix != "suffix" {
            continue;
        }
        for suffix in &rule.domain_suffix {
            let s = suffix.to_lowercase();
            if !s.is_empty() && value.ends_with(&format!(".{s}")) {
                return Some((format!("suffix:{suffix}"), other));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Profile;
    use crate::route_share::tests::Env;

    fn env() -> Env {
        let env = Env::default();
        let mut o = crate::Outbound::new("socks");
        o.set_name("Server A");
        let mut p = Profile::new(1, o);
        p.id = 7;
        env.profiles.borrow_mut().push(p);
        env
    }

    #[test]
    fn lists_toggle() {
        let env = env();
        let mut route = RouteDraft::default();
        let proxy = RuleTarget::list(SimpleAction::Proxy);
        let direct = RuleTarget::list(SimpleAction::Bypass);
        assert!(!has_simple_rule(&route, "suffix:a.com", proxy));
        append_simple_rule_to(&env, &mut route, "suffix:A.com", proxy).unwrap();
        assert!(has_simple_rule(&route, "suffix:a.com", proxy));
        assert!(!has_simple_rule(&route, "suffix:a.com", direct));
        append_simple_rule_to(&env, &mut route, "processName:curl", direct).unwrap();
        assert_eq!(route.rules.len(), 2);
        assert!(remove_simple_rule(&mut route, "suffix:a.com", proxy));
        // The emptied simple rule goes.
        assert_eq!(route.rules.len(), 1);
        assert!(!remove_simple_rule(&mut route, "suffix:a.com", proxy));
        assert!(append_simple_rule_to(&env, &mut route, "bogus", proxy).is_err());
    }

    #[test]
    fn server_rules() {
        let env = env();
        let mut route = RouteDraft::default();
        let server = RuleTarget::server(7);
        append_simple_rule_to(&env, &mut route, "suffix:a.com", server).unwrap();
        append_simple_rule_to(&env, &mut route, "keyword:google", server).unwrap();
        append_simple_rule_to(&env, &mut route, "processName:curl", server).unwrap();
        let names: Vec<&str> = route.rules.iter().map(|r| r.rule.name.as_str()).collect();
        assert_eq!(names, ["Server A (address)", "Server A (process)"]);
        assert_eq!(route.rules[0].rule.outbound_id, 7);
        assert_eq!(route.rules[0].rule.domain_keyword, ["google"]);
        assert!(has_simple_rule(&route, "keyword:google", server));
        assert!(!has_simple_rule(
            &route,
            "keyword:google",
            RuleTarget::list(SimpleAction::Proxy)
        ));
        assert_eq!(servers_holding_simple_rule(&route, "suffix:a.com"), [7]);
        assert!(servers_holding_simple_rule(&route, "suffix:b.com").is_empty());
        // A rule with other conditions is not the server's simple rule.
        route.rules[1].rule.port = vec!["443".into()];
        assert!(servers_holding_simple_rule(&route, "processName:curl").is_empty());
        route.rules[1].rule.port.clear();
        assert!(remove_simple_rule(&mut route, "processName:curl", server));
        assert_eq!(route.rules.len(), 1);
        assert!(remove_simple_rule(&mut route, "suffix:a.com", server));
        assert_eq!(route.rules.len(), 1);
        assert!(remove_simple_rule(&mut route, "keyword:google", server));
        assert!(route.rules.is_empty());
        // A taken name gets a number.
        append_simple_rule_to(&env, &mut route, "suffix:a.com", server).unwrap();
        route.rules[0].rule.disabled = true;
        append_simple_rule_to(&env, &mut route, "suffix:b.com", server).unwrap();
        assert_eq!(route.rules[1].rule.name, "Server A (address) 2");
        assert!(
            append_simple_rule_to(&env, &mut route, "suffix:c.com", RuleTarget::server(99))
                .is_err()
        );
    }

    #[test]
    fn covering() {
        let env = env();
        let mut route = RouteDraft::default();
        let block = RuleTarget::list(SimpleAction::Block);
        let proxy = RuleTarget::list(SimpleAction::Proxy);
        append_simple_rule_to(&env, &mut route, "keyword:github", block).unwrap();
        append_simple_rule_to(&env, &mut route, "suffix:example.com", block).unwrap();
        assert_eq!(
            covering_simple_rule(&route, "suffix:api.github.com", proxy),
            Some(("keyword:github".into(), block))
        );
        assert_eq!(
            covering_simple_rule(&route, "suffix:www.example.com", proxy),
            Some(("suffix:example.com".into(), block))
        );
        assert_eq!(
            covering_simple_rule(&route, "suffix:myexample.com", proxy),
            None
        );
        // The same line in another list is moved, not covering.
        assert_eq!(covering_simple_rule(&route, "keyword:github", proxy), None);
        // Its own list never covers it.
        assert_eq!(
            covering_simple_rule(&route, "suffix:api.github.com", block),
            None
        );
        assert_eq!(covering_simple_rule(&route, "ip:1.1.1.1", proxy), None);
        // A proxy rule already ahead of the block list is matched before it.
        let mut ordered = RouteDraft::default();
        append_simple_rule_to(&env, &mut ordered, "suffix:x.com", proxy).unwrap();
        append_simple_rule_to(&env, &mut ordered, "keyword:github", block).unwrap();
        assert_eq!(
            covering_simple_rule(&ordered, "suffix:api.github.com", proxy),
            None
        );
        assert!(routable(&env, 7));
        assert!(!routable(&env, 99));
    }
}
