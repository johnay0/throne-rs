//! Each test drives the editor the way 1.4.5's dialog would and checks the rules `RouteItem::accept` hands to
//! `RoutesRepo::Save`, member by member: those members are the stored columns.

use serde_json::{Value, json};

use super::*;
use crate::Outbound;
use crate::route_share::tests::Env;

fn profile(id: i64, json: Value) -> Profile {
    let mut p = Profile::new(1, Outbound::from_json(json.as_object().unwrap().clone()));
    p.id = id;
    p
}

fn env() -> Env {
    let env = Env::default();
    env.profiles.borrow_mut().extend([
        profile(
            7,
            json!({"type": "socks", "tag": "Home", "server": "1.2.3.4", "server_port": 1080}),
        ),
        profile(
            9,
            json!({"type": "openvpn", "tag": "Office", "server": "vpn.example.com", "server_port": 1194}),
        ),
    ]);
    env
}

fn rule(name: &str, f: impl FnOnce(&mut RouteRule)) -> DraftRule {
    let mut rule = RouteRule {
        name: name.into(),
        ..RouteRule::default()
    };
    f(&mut rule);
    DraftRule {
        rule,
        remote: false,
    }
}

fn saved(e: &mut Editor, env: &Env) -> Vec<RouteRule> {
    e.accept(env).0.rules.into_iter().map(|r| r.rule).collect()
}

fn share(env: &Env, rule: &RouteRule) -> Value {
    Value::Object(crate::route_share::rule_share_json(env, rule).unwrap())
}

#[test]
fn open_names_rules_and_adds_the_quick_lists() {
    let env = env();
    let draft = RouteDraft {
        rules: vec![
            rule("", |_| {}),
            rule("Ads", |r| r.domain = vec!["ads.com".into()]),
            rule("Ads", |r| r.domain = vec!["more.com".into()]),
        ],
        ..RouteDraft::default()
    };
    let e = Editor::open(&env, &draft);
    let names: Vec<&str> = e.rules.iter().map(|r| r.rule.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "Rule 1",
            "Ads",
            "Ads (2)",
            "Simple Address Bypass",
            "Simple Address Proxy",
            "Simple Address Block",
            "Simple Address Warp-bypass"
        ]
    );
    let rows = e.rows();
    assert_eq!(rows.len(), 7);
    assert_eq!(rows[3].kind, RowKind::QuickList);
    assert_eq!(rows[3].list, SimpleAction::Bypass);
    assert!(!e.changed(&env), "naming and empty lists are no change");
}

#[test]
fn a_new_rule_saves_as_1_4_5_writes_it() {
    let env = env();
    let mut e = Editor::open(&env, &RouteDraft::default());
    let key = e.add_rule(None);
    assert!(e.changed(&env));
    let r = e.rule_mut(key).unwrap();
    let done = commit_values(
        &env,
        r,
        "domain_suffix",
        "example.com\nexample.org\nexample.org",
        None,
    );
    assert!(done.edited);
    assert!(done.failed.is_empty());
    assert!(
        !e.pick_then(key, Then::Direct, -1),
        "a new rule goes direct"
    );
    assert!(e.pick_then(key, Then::Proxy, -1));
    let rules = saved(&mut e, &env);
    assert_eq!(
        rules,
        [RouteRule {
            name: "Rule 1".into(),
            action: "route".into(),
            outbound_id: PROXY_ID,
            domain_suffix: vec!["example.com".into(), "example.org".into()],
            ..RouteRule::default()
        }]
    );
    assert_eq!(
        share(&env, &rules[0]),
        json!({"action": "route", "domain_suffix": ["example.com", "example.org"], "name": "Rule 1", "outbound": "proxy", "type": "custom"})
    );
}

#[test]
fn failed_values_stay_in_the_field() {
    let env = env();
    let mut r = RouteRule::default();
    let done = commit_values(&env, &mut r, "ip_cidr", "10.0.0.0/8\nnope\n1.1.1.1", None);
    assert_eq!(r.ip_cidr, ["10.0.0.0/8", "1.1.1.1"]);
    assert_eq!(done.failed, ["nope"]);
    assert_eq!(done.error, "\"nope\": Not a valid IP address.");
    // Replacing a value with one already there drops the replaced one.
    let done = commit_values(&env, &mut r, "ip_cidr", "1.1.1.1", Some("10.0.0.0/8"));
    assert!(done.edited && done.replaced);
    assert_eq!(r.ip_cidr, ["1.1.1.1"]);
    remove_value(&mut r, "ip_cidr", "1.1.1.1");
    assert!(r.ip_cidr.is_empty());
    // A warning is no failure: the value goes in.
    let done = commit_values(&env, &mut r, "domain", "Example.com", None);
    assert!(done.failed.is_empty());
    assert_eq!(r.domain, ["Example.com"]);
}

#[test]
fn then_changes_stash_the_settings_the_action_ignores() {
    let env = env();
    let mut e = Editor::open(&env, &RouteDraft::default());
    let key = e.add_rule(None);
    {
        let r = e.rule_mut(key).unwrap();
        r.port = vec!["443".into()];
        set_value(r, "override_address", "1.2.3.4");
    }
    e.set_fragment(key, true, false);
    e.rule_mut(key).unwrap().tls_fragment_fallback_delay = "500ms".into();
    e.set_fragment(key, false, true);
    assert_eq!(e.rule(key).unwrap().tls_fragment_fallback_delay, "");
    e.set_fragment(key, true, true);
    assert_eq!(e.rule(key).unwrap().tls_fragment_fallback_delay, "500ms");

    assert!(e.pick_then(key, Then::Block, -1));
    let r = e.rule(key).unwrap();
    assert_eq!((r.action.as_str(), r.outbound_id), ("reject", DIRECT_ID));
    assert_eq!(r.override_address, "");
    assert!(!r.tls_fragment && !r.tls_record_fragment);
    set_value(e.rule_mut(key).unwrap(), "method", "drop");

    assert!(e.pick_then(key, Then::Profile, 7));
    let r = e.rule(key).unwrap();
    assert_eq!((r.action.as_str(), r.outbound_id), ("route", 7));
    assert_eq!(r.override_address, "1.2.3.4");
    assert!(r.tls_fragment && r.tls_record_fragment);
    assert_eq!(r.reject_method, "", "a route rule has no reject method");
    assert!(
        !e.pick_then(key, Then::Profile, 7),
        "the same choice is no change"
    );

    let rules = saved(&mut e, &env);
    assert_eq!(
        share(&env, &rules[0]),
        json!({"action": "route", "name": "Rule 1", "outbound": "Home", "override_address": "1.2.3.4",
               "port": [443], "tls_fragment": true, "tls_fragment_fallback_delay": "500ms",
               "tls_record_fragment": true, "type": "custom"})
    );
}

#[test]
fn bypass_keeps_proxy_and_profile_outbounds() {
    let mut r = RouteRule {
        outbound_id: PROXY_ID,
        ..RouteRule::default()
    };
    set_then(&mut r, Then::Bypass, -1);
    assert_eq!((r.action.as_str(), r.outbound_id), ("bypass", PROXY_ID));
    r.outbound_id = BLOCK_ID;
    set_then(&mut r, Then::Bypass, -1);
    assert_eq!(r.outbound_id, DIRECT_ID);
}

#[test]
fn quick_lists_take_lines_as_1_4_5_reads_them() {
    let env = env();
    let mut e = Editor::open(&env, &RouteDraft::default());
    let first = e.rules[0].key;
    assert_eq!(e.rows()[0].list, SimpleAction::Bypass);
    for line in [
        "Example.COM",
        "*.lan",
        "10.0.0.0/8",
        "geosite-google",
        "app.exe",
        "/usr/bin/curl",
    ] {
        e.quick_add(&env, first, line).unwrap();
    }
    assert_eq!(
        e.quick_add(&env, first, "suffix:example.com"),
        Err("Already in this list.".into())
    );
    assert_eq!(
        e.quick_add(&env, first, "https://example.com"),
        Err(
            "Write only the domain, without a scheme such as https://; as written, this never matches."
                .into()
        )
    );
    assert_eq!(
        e.quick_add(&env, first, "localhost"),
        Err("Add a prefix such as keyword: or processName: to say what this is.".into())
    );
    let rows = e.rows();
    assert_eq!((rows[0].kind, rows[0].count), (RowKind::QuickList, 3));
    let entries = e.quick_entries(&env, 0);
    let lines: Vec<String> = entries
        .iter()
        .map(|x| format!("{}:{}", x.prefix, x.value))
        .collect();
    assert_eq!(
        lines,
        [
            "suffix:example.com",
            "suffix:.lan",
            "ruleset:geosite-google",
            "ip:10.0.0.0/8",
            "processName:app.exe",
            "processPath:/usr/bin/curl"
        ]
    );
    assert_eq!(
        summary(&entries),
        "6 entries · suffix, rule-set, ip, process, path"
    );
    e.quick_remove(&entries[1]);
    let rules = saved(&mut e, &env);
    assert_eq!(rules.len(), 3, "the empty lists are dropped");
    assert_eq!(
        rules[0],
        RouteRule {
            name: "Simple Address Bypass".into(),
            kind: rt::SIMPLE_ADDRESS_BYPASS,
            outbound_id: DIRECT_ID,
            domain_suffix: vec!["example.com".into()],
            rule_set: vec!["geosite-google".into()],
            ip_cidr: vec!["10.0.0.0/8".into()],
            ..RouteRule::default()
        }
    );
    assert_eq!(rules[1].kind, rt::SIMPLE_PROCESS_NAME_BYPASS);
    assert_eq!(rules[1].name, "Simple Process Name Bypass");
    assert_eq!(rules[2].process_path, ["/usr/bin/curl"]);
}

#[test]
fn a_turned_off_list_grows_turned_off() {
    let env = env();
    let mut e = Editor::open(&env, &RouteDraft::default());
    let first = e.rules[2].key;
    let row = e.row_of(first).unwrap();
    e.set_row_disabled(row, true);
    assert!(e.row_disabled(row));
    e.quick_add(&env, first, "processName:x.exe").unwrap();
    assert!(e.row_disabled(row));
    assert!(
        e.rules
            .iter()
            .any(|r| r.rule.kind == rt::SIMPLE_PROCESS_NAME_BLOCK && r.rule.disabled)
    );
}

#[test]
fn rows_move_whole_and_rules_duplicate_and_delete() {
    let env = env();
    let draft = RouteDraft {
        rules: vec![
            rule("A", |r| r.port = vec!["1".into()]),
            rule("B", |r| r.port = vec!["2".into()]),
        ],
        ..RouteDraft::default()
    };
    let mut e = Editor::open(&env, &draft);
    let copy = e.duplicate_row(0).unwrap();
    assert_eq!(e.rule(copy).unwrap().name, "A copy");
    assert_eq!(e.row_of(copy), Some(1));
    let again = e.duplicate_row(0).unwrap();
    assert_eq!(e.rule(again).unwrap().name, "A copy (2)");
    e.delete_rule(again);
    // The Direct list (row 3) goes to the top.
    e.move_row(3, 0);
    let names: Vec<&str> = e.rules.iter().map(|r| r.rule.name.as_str()).collect();
    assert_eq!(names[..4], ["Simple Address Bypass", "A", "A copy", "B"]);
    let key = e.add_rule(Some(1));
    assert_eq!(e.row_of(key), Some(2));
    assert_eq!(e.rule(key).unwrap().name, "Rule 1");
}

#[test]
fn accept_keeps_turned_off_empty_rules_and_drops_empty_ones() {
    let env = env();
    let draft = RouteDraft {
        rules: vec![
            rule("Off", |r| r.disabled = true),
            rule("Catch-all", |_| {}),
            rule("Empty", |r| r.action = "route-options".into()),
            rule("Blocked", |r| {
                r.outbound_id = BLOCK_ID;
                r.port = vec!["25".into()];
            }),
        ],
        ..RouteDraft::default()
    };
    let mut e = Editor::open(&env, &draft);
    let rules = saved(&mut e, &env);
    let names: Vec<&str> = rules.iter().map(|r| r.name.as_str()).collect();
    // A route rule always writes its outbound, so only the action-only one is empty.
    assert_eq!(names, ["Off", "Catch-all", "Blocked"]);
    // `isEmpty` rewrites a route rule to block into the reject it is, as 1.4.5 saves it.
    assert_eq!(
        (rules[2].action.as_str(), rules[2].outbound_id),
        ("reject", BLOCK_ID)
    );
}

#[test]
fn endpoint_rules_follow_the_endpoints_tab() {
    let env = env();
    let mut e = Editor::open(&env, &RouteDraft::default());
    e.add_endpoint(&env, 9);
    let ep = e.rules.last().unwrap();
    assert_eq!(ep.rule.kind, rt::ENDPOINT_PREFERRED_BY);
    assert_eq!(ep.rule.name, "Office route prefer");
    assert_eq!(e.rows().last().unwrap().kind, RowKind::Endpoint);
    let (route, missing) = e.clone().accept(&env);
    assert_eq!(missing, 0);
    assert_eq!(route.endpoint_profile_ids, [9]);
    assert_eq!(route.rules.len(), 1);
    assert_eq!(
        route.rules[0].rule,
        RouteRule {
            name: "Office route prefer".into(),
            kind: rt::ENDPOINT_PREFERRED_BY,
            outbound_id: 9,
            ..RouteRule::default()
        }
    );
    // A deleted endpoint profile drops out with its rule.
    e.add_endpoint(&env, 42);
    let (route, missing) = e.accept(&env);
    assert_eq!(missing, 1);
    assert_eq!(route.endpoint_profile_ids, [9]);
    e = Editor::open(&env, &route);
    e.remove_endpoint(&env, 9);
    assert!(
        e.rules
            .iter()
            .all(|r| r.rule.kind != rt::ENDPOINT_PREFERRED_BY)
    );
}

#[test]
fn problems_name_the_rule_and_the_condition() {
    let env = env();
    let draft = RouteDraft {
        name: "P".into(),
        rules: vec![
            rule("All", |_| {}),
            rule("Bad", |r| {
                r.ip_cidr = vec!["x".into()];
                r.outbound_id = 404;
            }),
            rule("Off", |r| {
                r.disabled = true;
                r.ip_cidr = vec!["y".into()];
            }),
        ],
        ..RouteDraft::default()
    };
    let e = Editor::open(&env, &draft);
    let issues = e.issues(&env);
    let lines: Vec<String> = issues
        .iter()
        .map(|i| {
            format!(
                "{} {}: {}",
                if i.error { "E" } else { "W" },
                i.label,
                i.message
            )
        })
        .collect();
    assert_eq!(
        lines,
        [
            "E Rule 1 \"All\" › Then: This rule has no conditions, so it would catch all traffic. Add a condition, or turn the rule off.",
            "E Rule 2 \"Bad\" › IP range: \"x\": Not a valid IP address.",
            "E Rule 2 \"Bad\" › Then: The outbound profile no longer exists; pick another one.",
            "W Rule 3 \"Off\" › IP range: \"y\": Not a valid IP address.",
        ]
    );
    assert_eq!(rule_summary(&e.rules[1].rule), "IP range x");
}

#[test]
fn the_dns_tab_stores_only_what_was_changed() {
    let env = env();
    let mut e = Editor::open(&env, &RouteDraft::default());
    assert!(e.clone().accept(&env).0.dns.is_none());
    e.set_dns_custom(&env, true);
    e.dns.remote_dns = "tls://1.1.1.1".into();
    let (route, _) = e.clone().accept(&env);
    assert!(route.custom_dns);
    assert_eq!(route.dns.as_ref().unwrap().remote_dns, "tls://1.1.1.1");
    // Back to global: the custom values are kept for later, unused.
    e.set_dns_custom(&env, false);
    let (route, _) = e.accept(&env);
    assert!(!route.custom_dns);
    assert_eq!(route.dns.unwrap().remote_dns, "tls://1.1.1.1");
}

#[test]
fn the_then_picker_lists_sections_and_profiles() {
    let names = Names::new(
        [(7, "Home".to_owned()), (8, "Work".to_owned())].into(),
        &[("Default".into(), vec![7, 8])],
    );
    let r = RouteRule::default();
    let items = picker_items(&names, &r, "");
    assert_eq!(items[0], PickerItem::Section("Send through".into()));
    assert!(items.contains(&PickerItem::Option {
        label: "Direct".into(),
        then: Then::Direct,
        profile: -1,
        current: true
    }));
    assert!(items.contains(&PickerItem::Option {
        label: "[Default] Work".into(),
        then: Then::Profile,
        profile: 8,
        current: false
    }));
    assert_eq!(
        picker_items(&names, &r, "zzz"),
        [PickerItem::Note("Nothing matches.".into())]
    );
    assert_eq!(
        rule_then_label(
            &names,
            &RouteRule {
                outbound_id: 9,
                ..r
            }
        ),
        "Missing profile (id 9)"
    );
}
