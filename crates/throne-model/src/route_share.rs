//! Sharing routing profiles, as Throne 1.4.5 does (`src/database/entities/RouteProfile.cpp`,
//! `RouteRule.cpp`): `RouteRule::to_share_json` and `get_rule_json(forView = true)`, `parse_rule_object`,
//! `RouteProfile::parseJsonArray`, `ToShareObject`/`ToShareLink` (`throne://route/…`) with the endpoints
//! travelling credential-free, `FromShareInput` (the link, the share object or the old rule array, with or
//! without creating the endpoint profiles), `FromRemoteRoutesLink` (`throne://remoteroute/…`) and
//! `AppendSimpleRule`.
//!
//! The warnings are 1.4.5's: lines ending in "\n", appended in the order 1.4.5 appends them.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde_json::{Map, Value, json};

use crate::route::{
    ATTRIBUTES, AttrJson, AttrValue, BLOCK_ID, DIRECT_ID, PROXY_ID, WARP_BYPASS_ID,
};
use crate::route_edit::{
    self as re, DraftRule, RouteDraft, RouteEnv, SimpleAction, rule_type as rt,
};
use crate::{Outbound, Profile, RouteRule};

type Obj = Map<String, Value>;

/// `INVALID_ID`.
pub const INVALID_ID: i64 = -99999;

/// What sharing reads and writes besides the routing profile: the profiles by id (through [`RouteEnv`]),
/// by name and by type, and the new endpoint profiles an import creates.
pub trait ShareEnv: RouteEnv {
    /// `ProfilesRepo::GetProfileByName`: the profile stored under that name, if any.
    fn profile_id_by_name(&self, name: &str) -> Option<i64>;
    /// `GetProfileIdsByType`, as profiles.
    fn profiles_of_type(&self, kind: &str) -> Vec<Profile>;
    /// `ProfilesRepo::AddProfile`, which files it under the group the window shows; the new id.
    fn add_profile(&self, profile: Profile) -> Option<i64>;
}

fn append_warning(warnings: &mut String, msg: &str) {
    warnings.push_str(msg);
    warnings.push('\n');
}

/// `QJsonValue::toInt(default)`: a number that is a whole `int`, else the default.
fn json_int(v: Option<&Value>, default: i64) -> i64 {
    match v.and_then(Value::as_f64) {
        Some(f) if f.trunc() == f && f >= f64::from(i32::MIN) && f <= f64::from(i32::MAX) => {
            f as i64
        }
        _ => default,
    }
}

fn json_str<'a>(o: &'a Obj, key: &str) -> &'a str {
    o.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn json_bool(o: &Obj, key: &str) -> bool {
    o.get(key).and_then(Value::as_bool).unwrap_or(false)
}

/// `QString::number(double)`: `%g` with six significant digits.
pub(crate) fn qt_number(v: f64) -> String {
    if v == 0.0 {
        return "0".into();
    }
    if !v.is_finite() {
        return if v.is_nan() {
            "nan".into()
        } else if v > 0.0 {
            "inf".into()
        } else {
            "-inf".into()
        };
    }
    let sci = format!("{v:.5e}");
    let (mantissa, exp) = sci.split_once('e').expect("an exponent");
    let exp: i32 = exp.parse().unwrap_or(0);
    let trim = |s: &str| -> String {
        if s.contains('.') {
            s.trim_end_matches('0').trim_end_matches('.').to_owned()
        } else {
            s.to_owned()
        }
    };
    if !(-4..6).contains(&exp) {
        let sign = if exp < 0 { '-' } else { '+' };
        format!("{}e{sign}{:02}", trim(mantissa), exp.abs())
    } else {
        trim(&format!("{v:.*}", (5 - exp) as usize))
    }
}

/// `jsonScalarText`: the writer emits ports, ip_version and override_port as numbers.
fn json_scalar_text(v: &Value) -> String {
    match v {
        Value::Number(n) => {
            let f = n.as_f64().unwrap_or(0.0);
            let whole = if f.trunc() == f && f.abs() < 9.2e18 {
                f as i64
            } else {
                0
            };
            if whole as f64 == f {
                whole.to_string()
            } else {
                qt_number(f)
            }
        }
        Value::String(s) => s.clone(),
        _ => String::new(),
    }
}

/// `routeProfileScalarText`: objects and null carry no value a rule field can hold.
fn scalar_text(v: &Value) -> Option<String> {
    match v {
        Value::Bool(b) => Some(if *b { "true" } else { "false" }.into()),
        Value::String(_) | Value::Number(_) => Some(json_scalar_text(v)),
        _ => None,
    }
}

/// `isStorableRuleKey`: name, type, outbound and disabled, plus exactly the keys `set_field_value` stores.
fn storable_rule_key(key: &str) -> bool {
    const KEYS: &[&str] = &[
        "name",
        "type",
        "outbound",
        "disabled",
        "ip_version",
        "network",
        "protocol",
        "inbound",
        "domain",
        "domain_suffix",
        "domain_keyword",
        "domain_regex",
        "source_ip_cidr",
        "source_ip_is_private",
        "ip_cidr",
        "ip_is_private",
        "source_port",
        "source_port_range",
        "port",
        "port_range",
        "process_name",
        "process_path",
        "process_path_regex",
        "package_name",
        "wifi_ssid",
        "wifi_bssid",
        "rule_set",
        "invert",
        "action",
        "method",
        "reject_method",
        "no_drop",
        "override_address",
        "override_port",
        "tls_fragment",
        "tls_fragment_fallback_delay",
        "tls_record_fragment",
        "tls_spoof",
        "tls_spoof_method",
        "override_destination",
        "strategy",
        "sniffers",
    ];
    KEYS.contains(&key)
}

/// `isOutboundIDValid`: proxy and direct, or a stored profile.
fn outbound_id_valid(env: &dyn ShareEnv, id: i64) -> bool {
    id == PROXY_ID || id == DIRECT_ID || env.profile(id).is_some()
}

/// `getOutboundID`.
fn outbound_id_by_name(env: &dyn ShareEnv, name: &str) -> i64 {
    match name {
        "proxy" => PROXY_ID,
        "direct" => DIRECT_ID,
        "block" => BLOCK_ID,
        "warp-bypass" => WARP_BYPASS_ID,
        _ => env.profile_id_by_name(name).unwrap_or(INVALID_ID),
    }
}

/// `stringToOutboundID`.
fn string_to_outbound_id(out: &str) -> i64 {
    match out {
        "direct" => DIRECT_ID,
        "block" => BLOCK_ID,
        "warp-bypass" => WARP_BYPASS_ID,
        _ => PROXY_ID,
    }
}

/// `outbound::DisplayName`.
fn display_name(o: &Outbound) -> String {
    crate::autoselector::display_name(o)
}

/// `outbound::DisplayTypeAndName`.
fn display_type_and_name(p: &Profile) -> String {
    format!(
        "[{}] {}",
        crate::group_order::display_type(p),
        display_name(&p.outbound)
    )
}

// ---- rules --------------------------------------------------------------------------------------------

/// `RouteRule::get_rule_json(forView = true)`: the outbound by name, rule-sets as written. `None` when the
/// rule names a profile that no longer exists.
pub fn view_rule_json(env: &dyn RouteEnv, rule: &RouteRule) -> Option<Obj> {
    let mut obj = Obj::new();
    if rule.kind == rt::ENDPOINT_PREFERRED_BY {
        let tag = display_name(&env.profile(rule.outbound_id)?.outbound);
        if tag.is_empty() {
            return None;
        }
        obj.insert("preferred_by".into(), json!([tag]));
        obj.insert("action".into(), "route".into());
        obj.insert("outbound".into(), tag.into());
        return Some(obj);
    }
    let action = rule.effective_action().to_owned();
    obj.insert("action".into(), action.clone().into());
    let to_int = |t: &str| t.trim().parse::<i32>().map_or(0, i64::from);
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
                    let numbers = attr.json == AttrJson::Numbers;
                    let items: Vec<Value> = list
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
                        .collect();
                    obj.insert(attr.name.into(), items.into());
                }
            }
        }
    }
    if action == "reject" {
        let method = rule.reject_method.trim().to_lowercase();
        if matches!(method.as_str(), "default" | "drop" | "reply") {
            obj.insert("method".into(), method.clone().into());
        }
        if rule.no_drop && method != "drop" {
            obj.insert("no_drop".into(), true.into());
        }
    }
    if action == "route" || action == "bypass" {
        let name = match rule.outbound_id {
            PROXY_ID => "proxy".to_owned(),
            DIRECT_ID => "direct".to_owned(),
            WARP_BYPASS_ID => "warp-bypass".to_owned(),
            id => display_name(&env.profile(id)?.outbound),
        };
        obj.insert("outbound".into(), name.into());
    }
    Some(obj)
}

/// `RouteRule::to_share_json`: `None` when the rule's outbound profile is missing.
pub fn rule_share_json(env: &dyn RouteEnv, rule: &RouteRule) -> Option<Obj> {
    // Same key space as the endpoints list, so a rule and its endpoint drop or survive together.
    if rule.kind == rt::ENDPOINT_PREFERRED_BY {
        let Value::Object(o) = json!({
            "name": rule.name,
            "type": re::rule_type_token(rule.kind),
            "outbound": rule.outbound_id,
        }) else {
            unreachable!("an object")
        };
        return Some(o);
    }
    let mut obj = view_rule_json(env, rule)?;
    if obj.is_empty() {
        return None;
    }
    obj.insert("name".into(), rule.name.clone().into());
    obj.insert("type".into(), re::rule_type_token(rule.kind).into());
    if rule.disabled {
        obj.insert("disabled".into(), true.into());
    }
    Some(obj)
}

/// `routeProfileIssueText`.
fn issue_text(issue: &re::Issue) -> String {
    if issue.value.is_empty() {
        return format!("{}: {}", issue.attr, issue.message);
    }
    let value = if issue.value.chars().count() > 60 {
        issue.value.chars().take(59).collect::<String>() + "\u{2026}"
    } else {
        issue.value.clone()
    };
    format!("{} (\"{value}\"): {}", issue.attr, issue.message)
}

/// `routeProfileCheckImportedRule`: a bad condition drops the rule, which would otherwise match more; a bad
/// option is cleared to the core's default.
fn check_imported_rule(
    env: &dyn RouteEnv,
    rule: &mut RouteRule,
    label: &str,
    warnings: &mut String,
) -> bool {
    // Each pass repairs one error, and every repair removes it.
    for _ in 0..64 {
        let issues = re::validate_rule(env, rule);
        let Some(error) = issues.iter().find(|i| i.error) else {
            for issue in &issues {
                append_warning(
                    warnings,
                    &format!("Rule \"{label}\": {}", issue_text(issue)),
                );
            }
            return true;
        };
        // Without invert one item less only narrows the rule; a custom rule whose condition loses every item would match more.
        if !rule.invert && re::is_list(&error.attr) && !error.value.is_empty() {
            let mut kept = Vec::new();
            let mut removed = Vec::new();
            for item in re::current_strings(rule, &error.attr) {
                match re::check_value(env, &error.attr, &item) {
                    Some(issue) if issue.error => removed.push(issue),
                    _ => kept.push(item),
                }
            }
            if kept.is_empty() && rule.kind == rt::CUSTOM && re::is_match_attribute(&error.attr) {
                append_warning(
                    warnings,
                    &format!("Rule \"{label}\" was dropped: {}", issue_text(error)),
                );
                return false;
            }
            for issue in &removed {
                append_warning(
                    warnings,
                    &format!("Rule \"{label}\": removed the item {}", issue_text(issue)),
                );
            }
            let attr = error.attr.clone();
            re::set_field_value(rule, &attr, &kept);
            continue;
        }
        if error.attr == "action" || re::is_match_attribute(&error.attr) {
            append_warning(
                warnings,
                &format!("Rule \"{label}\" was dropped: {}", issue_text(error)),
            );
            return false;
        }
        if error.attr == "outbound" {
            rule.outbound_id = PROXY_ID;
            append_warning(
                warnings,
                &format!(
                    "Rule \"{label}\" now uses the proxy outbound: {}",
                    error.message
                ),
            );
        } else {
            let (attr, message) = (error.attr.clone(), error.message.clone());
            re::clear_attribute_value(rule, &attr);
            append_warning(
                warnings,
                &format!("Rule \"{label}\": {attr} was cleared: {message}"),
            );
        }
    }
    false
}

/// `parse_rule_object`: `None` drops the rule. name and type are applied by the caller (the type is read
/// here too, since simple rules have fixed actions); `position` is the rule's 1-based place in its array.
fn parse_rule_object(
    env: &dyn ShareEnv,
    obj: &Obj,
    position: usize,
    warnings: &mut String,
) -> Option<RouteRule> {
    let name = json_str(obj, "name");
    let label = if name.is_empty() {
        format!("#{position}")
    } else {
        name.to_owned()
    };
    // A key that cannot be stored drops the whole rule: without that condition it would match more.
    if let Some(key) = obj.keys().find(|k| !storable_rule_key(k)) {
        append_warning(
            warnings,
            &format!("rule \"{label}\" dropped: unsupported field \"{key}\""),
        );
        return None;
    }
    let mut rule = RouteRule {
        kind: re::token_rule_type(json_str(obj, "type")),
        ..RouteRule::default()
    };
    for (key, val) in obj {
        match key.as_str() {
            "name" | "type" => continue,
            "disabled" => {
                rule.disabled = val.as_bool().unwrap_or(false);
                continue;
            }
            "outbound" => {
                match val {
                    Value::Number(_) => {
                        let id = json_int(Some(val), 0);
                        if outbound_id_valid(env, id) {
                            rule.outbound_id = id;
                        } else {
                            append_warning(
                                warnings,
                                &format!("outbound id {id} not found, using proxy"),
                            );
                            rule.outbound_id = PROXY_ID;
                        }
                    }
                    Value::String(s) => {
                        let id = outbound_id_by_name(env, s);
                        if id != INVALID_ID {
                            rule.outbound_id = id;
                        } else {
                            append_warning(
                                warnings,
                                &format!("outbound \"{s}\" not found, using proxy"),
                            );
                            rule.outbound_id = PROXY_ID;
                        }
                    }
                    _ => {
                        append_warning(
                            warnings,
                            &format!(
                                "Rule \"{label}\": the outbound is neither a profile name nor an id, so it uses proxy."
                            ),
                        );
                        rule.outbound_id = PROXY_ID;
                    }
                }
                continue;
            }
            _ => {}
        }
        let items: Option<Vec<String>> = match val {
            Value::Array(list) => list.iter().map(scalar_text).collect(),
            other => scalar_text(other).map(|t| vec![t]),
        };
        let Some(items) = items else {
            if re::is_match_attribute(key) {
                append_warning(
                    warnings,
                    &format!(
                        "Rule \"{label}\" was dropped: {key} holds something other than text, numbers or booleans."
                    ),
                );
                return None;
            }
            append_warning(
                warnings,
                &format!(
                    "Rule \"{label}\": {key} holds something other than text, numbers or booleans, so it was ignored."
                ),
            );
            continue;
        };
        if items.len() > 1 && !re::is_list(key) {
            append_warning(
                warnings,
                &format!(
                    "Rule \"{label}\": {key} takes one value, so only \"{}\" was kept.",
                    items[0]
                ),
            );
        }
        re::set_field_value(&mut rule, key, &items);
    }
    if rule.kind == rt::ENDPOINT_PREFERRED_BY {
        return Some(rule);
    }
    check_imported_rule(env, &mut rule, &label, warnings).then_some(rule)
}

/// `QJsonValue::type()`, as `parseJsonArray`'s error names it.
fn qt_json_type(v: &Value) -> i32 {
    match v {
        Value::Null => 0,
        Value::Bool(_) => 1,
        Value::Number(_) => 2,
        Value::String(_) => 3,
        Value::Array(_) => 4,
        Value::Object(_) => 5,
    }
}

/// `RouteProfile::parseJsonArray`: the rules and their warnings, or the error. A rule with a key the desktop
/// cannot store is dropped into the warnings; an array left with no rule fails.
pub fn parse_json_array(
    env: &dyn ShareEnv,
    arr: &[Value],
) -> Result<(Vec<RouteRule>, String), String> {
    if arr.is_empty() {
        return Err("Input is not a valid json array".into());
    }
    let mut rules = Vec::new();
    let mut warnings = String::new();
    let mut rule_id = 1;
    for (i, item) in arr.iter().enumerate() {
        let Value::Object(ro) = item else {
            return Err(format!(
                "expected array of json objects but have member of type '{}'",
                qt_json_type(item)
            ));
        };
        let Some(mut rule) = parse_rule_object(env, ro, i + 1, &mut warnings) else {
            continue;
        };
        let name = json_str(ro, "name");
        rule.name = if name.is_empty() {
            let n = format!("imported rule #{rule_id}");
            rule_id += 1;
            n
        } else {
            name.to_owned()
        };
        rules.push(rule);
    }
    // An array is nothing but its rules, so losing them all fails like an empty one.
    if rules.is_empty() {
        return Err(format!(
            "No rule in the array can be imported:\n{}",
            warnings.trim()
        ));
    }
    Ok((rules, warnings))
}

// ---- raw routes ----------------------------------------------------------------------------------------

/// `RouteProfile::CollectRawOutboundIds`: every numeric `outbound`/`final`, first seen first.
pub fn collect_raw_outbound_ids(route: &Value) -> Vec<i64> {
    fn walk(node: &Value, out: &mut Vec<i64>) {
        match node {
            Value::Object(o) => {
                for (k, v) in o {
                    if (k == "outbound" || k == "final") && v.is_number() {
                        let id = json_int(Some(v), 0);
                        if !out.contains(&id) {
                            out.push(id);
                        }
                    } else {
                        walk(v, out);
                    }
                }
            }
            Value::Array(a) => a.iter().for_each(|e| walk(e, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(route, &mut out);
    out
}

/// `RouteProfile::TranslateRawOutbounds`: every numeric `outbound`/`final` becomes the tag the build gave that
/// id, "proxy" for an id it has no tag for.
pub fn translate_raw_outbounds(node: &Value, tags: &BTreeMap<i64, String>) -> Value {
    match node {
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, v)| {
                    let v = if (k == "outbound" || k == "final") && v.is_number() {
                        let id = json_int(Some(v), 0);
                        tags.get(&id).map_or("proxy", String::as_str).into()
                    } else {
                        translate_raw_outbounds(v, tags)
                    };
                    (k.clone(), v)
                })
                .collect(),
        ),
        Value::Array(a) => {
            Value::Array(a.iter().map(|e| translate_raw_outbounds(e, tags)).collect())
        }
        other => other.clone(),
    }
}

/// `remapRawOutboundsByName`: the sharer's profile ids onto the profiles of the same name here.
fn remap_raw_outbounds_by_name(
    env: &dyn ShareEnv,
    node: &Value,
    names: &Obj,
    warnings: &mut String,
) -> Value {
    match node {
        Value::Object(o) => {
            let mut res = Obj::new();
            for (k, v) in o {
                if (k == "outbound" || k == "final") && v.is_number() {
                    let id = json_int(Some(v), 0);
                    if id < 0 {
                        res.insert(k.clone(), id.into());
                        continue;
                    }
                    let name = json_str(names, &id.to_string());
                    let local = (!name.is_empty())
                        .then(|| env.profile_id_by_name(name))
                        .flatten();
                    match local {
                        Some(local) => {
                            res.insert(k.clone(), local.into());
                        }
                        None => {
                            res.insert(k.clone(), PROXY_ID.into());
                            let shown = if name.is_empty() {
                                id.to_string()
                            } else {
                                name.to_owned()
                            };
                            warnings.push_str(&format!(
                                "outbound \"{shown}\" not found, using proxy\n"
                            ));
                        }
                    }
                } else {
                    res.insert(
                        k.clone(),
                        remap_raw_outbounds_by_name(env, v, names, warnings),
                    );
                }
            }
            Value::Object(res)
        }
        Value::Array(a) => Value::Array(
            a.iter()
                .map(|e| remap_raw_outbounds_by_name(env, e, names, warnings))
                .collect(),
        ),
        other => other.clone(),
    }
}

// ---- endpoints -----------------------------------------------------------------------------------------

/// `SupportsCredentialStrip`: only these types can travel with their secrets cleared.
fn supports_credential_strip(kind: &str) -> bool {
    matches!(kind, "openvpn" | "openconnect" | "chain")
}

/// `routeProfileStrippedConfig`: a round-tripped clone with `StripCredentials` applied.
fn stripped_config(p: &Profile) -> Obj {
    let bean = p.outbound.json();
    match p.kind() {
        "openvpn" => crate::vpn::OpenVpn::from_json(bean, false)
            .map(|mut b| {
                b.strip_credentials();
                b.to_json()
            })
            .unwrap_or_default(),
        "openconnect" => crate::vpn::OpenConnect::from_json(bean, false)
            .map(|mut b| {
                b.strip_credentials();
                b.to_json()
            })
            .unwrap_or_default(),
        _ => bean.clone(),
    }
}

/// `routeProfileEndpointToJson`: a chain also carries its hops in `list` order.
fn endpoint_to_json(
    env: &dyn ShareEnv,
    id: i64,
    inner_hops: bool,
    warnings: &mut String,
) -> Option<Obj> {
    let Some(ent) = env.profile(id) else {
        append_warning(
            warnings,
            &format!("endpoint profile id {id} no longer exists, not shared"),
        );
        return None;
    };
    let label = display_type_and_name(&ent);
    let mut hops = Vec::new();
    if ent.kind() == "chain" {
        let list = chain_list(&ent);
        hops = list.iter().filter_map(|h| env.profile(*h)).collect();
        if hops.is_empty() || hops.len() != list.len() {
            append_warning(
                warnings,
                &format!("endpoint {label} has missing hops, not shared"),
            );
            return None;
        }
    }
    if !supports_credential_strip(ent.kind())
        || !hops.iter().all(|h| supports_credential_strip(h.kind()))
    {
        append_warning(
            warnings,
            &format!(
                "endpoint {label} uses a protocol whose credentials cannot be cleared, not shared"
            ),
        );
        return None;
    }
    let mut entry = Obj::new();
    entry.insert("id".into(), id.into());
    entry.insert("config".into(), Value::Object(stripped_config(&ent)));
    if !hops.is_empty() {
        let arr: Vec<Value> = hops
            .iter()
            .map(|h| json!({"id": h.id, "config": Value::Object(stripped_config(h))}))
            .collect();
        entry.insert("hops".into(), arr.into());
        if inner_hops {
            entry.insert("inner_hops".into(), true.into());
        }
    }
    Some(entry)
}

fn chain_list(p: &Profile) -> Vec<i64> {
    p.outbound
        .json()
        .get("list")
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .filter_map(|v| v.as_f64().map(|f| f as i64))
                .collect()
        })
        .unwrap_or_default()
}

/// `routeProfileIdentityKey`.
fn identity_key(p: &Profile) -> String {
    format!(
        "{}|{}",
        p.kind(),
        serde_json::to_string(&crate::subscription::export_identity(&p.outbound))
            .unwrap_or_default()
    )
}

/// `RouteProfileAdoption`: a dry run creates none; a config it would create gets a placeholder id above any
/// real one, and a repeat the same id, as materializing would match it to the first.
#[derive(Default)]
struct Adoption {
    dry_run: bool,
    created: i64,
    placeholders: HashMap<String, i64>,
}

impl Adoption {
    fn placeholder_for(&mut self, key: String) -> i64 {
        if let Some(id) = self.placeholders.get(&key) {
            return *id;
        }
        let id = i64::from(i32::MAX) - self.created;
        self.placeholders.insert(key, id);
        self.created += 1;
        id
    }

    fn is_placeholder(&self, id: i64) -> bool {
        self.dry_run && id > i64::from(i32::MAX) - self.created
    }
}

/// `RefusedForeignType`.
pub(crate) fn refused_foreign_type(kind: &str) -> Option<&'static str> {
    match kind {
        "autoselector" => Some(
            "Refused to import an Auto Selector profile: the group it tracks belongs to another installation.",
        ),
        "extracore" => Some(
            "Refused to import an Extra Core profile: it would run a program on this computer.",
        ),
        "chain" => Some(
            "Refused to import a Proxy Chain profile: its hops are profiles of another installation.",
        ),
        _ => None,
    }
}

/// `routeProfileStrippedSecret`: errors `StripCredentials` causes on the sharer's side.
fn stripped_secret(kind: &str, issue: &crate::diag::Issue) -> bool {
    match kind {
        "openvpn" => {
            if issue.field == "tls.control_wrap.type" {
                return matches!(
                    issue.value.as_str(),
                    "tls_auth" | "tls_crypt" | "tls_crypt_v2"
                );
            }
            matches!(
                issue.field.as_str(),
                "static_key" | "tls.certificate" | "tls.client_certificate"
            )
        }
        "openconnect" => matches!(
            issue.field.as_str(),
            "tls.client_certificate" | "tls.mca_certificate"
        ),
        _ => false,
    }
}

/// `ParseFromJson` with its diagnostics, then `StripForeignState` and `Validate`.
fn parse_endpoint_config(kind: &str, config: &Obj) -> (Option<Obj>, Vec<crate::diag::Issue>) {
    use crate::diag::{Issue, Scope, has_error};
    let scope = Scope::new();
    let (bean, mut strip) = match kind {
        "openvpn" => match crate::vpn::OpenVpn::from_json(config, true) {
            Some(mut b) => {
                let strip = b.strip_issues();
                (Some(b.to_json()), strip)
            }
            None => (None, Vec::new()),
        },
        "openconnect" => match crate::vpn::OpenConnect::from_json(config, true) {
            Some(mut b) => {
                let strip = b.strip_issues();
                (Some(b.to_json()), strip)
            }
            None => (None, Vec::new()),
        },
        // These keep their own shape, so `Validate` runs on the parsed profile.
        "xrayvless" => match crate::xray::XrayVless::parse_import(config) {
            Some(mut v) => {
                let mut strip = v.strip_reported();
                strip.extend(v.validate());
                return finish_own(scope, Some(v.export()), strip);
            }
            None => return finish_own(scope, None, Vec::new()),
        },
        "custom" => match crate::custom::Custom::from_json(config) {
            Some(mut c) => {
                let mut issues = Vec::new();
                let bean = c.strip_and_validate(&mut issues);
                return finish_own(scope, Some(bean), issues);
            }
            None => return finish_own(scope, None, Vec::new()),
        },
        _ => (Some(config.clone()), Vec::new()),
    };
    let mut issues = scope.take();
    drop(scope);
    let Some(bean) = bean else {
        if !has_error(&issues) {
            issues.push(Issue::error("", "Could not be parsed."));
        }
        return (None, issues);
    };
    issues.append(&mut strip);
    for mut issue in crate::diag::validate::issues(kind, &bean) {
        if issue.is_error() && stripped_secret(kind, &issue) {
            issue.severity = crate::diag::Severity::Warning;
            issue.message = format!(
                "{} Shared endpoints arrive without their keys and passwords.",
                issue.message
            );
        }
        issues.push(issue);
    }
    (Some(bean), issues)
}

/// `parse_endpoint_config` for a type `Validate` checks on the parsed profile: the parse diagnostics, then
/// `StripForeignState` and `Validate` (`checked`); "Could not be parsed." when the parse failed silently.
fn finish_own(
    scope: crate::diag::Scope,
    bean: Option<Obj>,
    mut checked: Vec<crate::diag::Issue>,
) -> (Option<Obj>, Vec<crate::diag::Issue>) {
    let mut issues = scope.take();
    drop(scope);
    if bean.is_none() && !crate::diag::has_error(&issues) {
        issues.push(crate::diag::Issue::error("", "Could not be parsed."));
    }
    issues.append(&mut checked);
    (bean, issues)
}

/// The profile types a shared endpoint config can be read as (`Protocols::Find`).
fn known_type(kind: &str) -> bool {
    crate::diag::validate::ported(kind)
        || matches!(kind, "direct" | "tailscale" | "autoselector" | "extracore")
}

/// `routeProfileAdoptConfig`: `hop_map` rewrites a chain's machine-local hop ids onto the ones created here.
fn adopt_config(
    env: &dyn ShareEnv,
    config: &Obj,
    warnings: &mut String,
    hop_map: Option<&BTreeMap<i64, i64>>,
    adoption: &mut Adoption,
) -> i64 {
    let kind = json_str(config, "type").to_owned();
    // Only a top-level chain gets its hop ids remapped onto profiles created here.
    if let Some(refusal) = refused_foreign_type(&kind)
        && (kind != "chain" || hop_map.is_none())
    {
        append_warning(warnings, refusal);
        return -1;
    }
    if !known_type(&kind) {
        append_warning(
            warnings,
            &format!("shared endpoint uses unknown protocol \"{kind}\", dropped"),
        );
        return -1;
    }
    let (bean, issues) = parse_endpoint_config(&kind, config);
    let mut ent = Profile::new(
        -1,
        Outbound::from_json(bean.unwrap_or_else(|| config.clone())),
    );
    for issue in &issues {
        let text = if issue.field.is_empty() {
            issue.message.clone()
        } else {
            format!("{}: {}", issue.field, issue.message)
        };
        let what = if issue.is_error() {
            "was not imported"
        } else {
            "was imported with a warning"
        };
        append_warning(
            warnings,
            &format!(
                "The shared endpoint {} {what}: {text}",
                display_type_and_name(&ent)
            ),
        );
    }
    if crate::diag::has_error(&issues) {
        return -1;
    }
    if kind == "chain" {
        let mut mapped = Vec::new();
        for hop in chain_list(&ent) {
            match hop_map.and_then(|m| m.get(&hop)) {
                Some(local) => mapped.push(Value::from(*local)),
                None => return -1,
            }
        }
        ent.outbound.json_mut().insert("list".into(), mapped.into());
    }
    let key = identity_key(&ent);
    if let Some(existing) = env
        .profiles_of_type(ent.kind())
        .iter()
        .find(|p| identity_key(p) == key)
    {
        return existing.id;
    }
    if adoption.dry_run {
        return adoption.placeholder_for(key);
    }
    let label = display_type_and_name(&ent);
    let name = display_name(&ent.outbound);
    match env.add_profile(ent) {
        Some(id) => {
            adoption.created += 1;
            append_warning(warnings, &format!("created endpoint profile {label}"));
            id
        }
        None => {
            append_warning(
                warnings,
                &format!("could not create endpoint profile \"{name}\""),
            );
            -1
        }
    }
}

/// `routeProfileAdoptEndpoint`.
fn adopt_endpoint(
    env: &dyn ShareEnv,
    entry: &Obj,
    warnings: &mut String,
    adoption: &mut Adoption,
    out_hop_map: &mut BTreeMap<i64, i64>,
) -> i64 {
    let mut hop_map = BTreeMap::new();
    for item in entry
        .get("hops")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let hop = item.as_object().cloned().unwrap_or_default();
        let original = json_int(hop.get("id"), INVALID_ID);
        let local = if original == INVALID_ID {
            -1
        } else {
            let config = hop
                .get("config")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            adopt_config(env, &config, warnings, None, adoption)
        };
        if local < 0 {
            append_warning(
                warnings,
                "a shared endpoint chain has an unusable hop, dropped",
            );
            return -1;
        }
        hop_map.insert(original, local);
    }
    *out_hop_map = hop_map.clone();
    let config = entry
        .get("config")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    adopt_config(env, &config, warnings, Some(&hop_map), adoption)
}

/// `routeProfileEndpointsFromJson`: `id_map` is original id -> local id, hops included, so the paired rules
/// can be remapped. Without an adoption, shared endpoints are left out.
fn endpoints_from_json(
    env: &dyn ShareEnv,
    arr: &[Value],
    warnings: &mut String,
    mut adoption: Option<&mut Adoption>,
    id_map: &mut BTreeMap<i64, i64>,
    inner_hop_ids: &mut Vec<i64>,
) -> Vec<i64> {
    let mut ids = Vec::new();
    for item in arr {
        let (original, local, inner_hops, hop_map) = match item {
            Value::Number(_) => {
                let id = json_int(Some(item), INVALID_ID);
                (id, id, false, BTreeMap::new())
            }
            Value::Object(entry) => {
                let original = json_int(entry.get("id"), INVALID_ID);
                let inner = json_bool(entry, "inner_hops");
                let Some(adoption) = adoption.as_deref_mut() else {
                    continue;
                };
                let mut hop_map = BTreeMap::new();
                let local = if original == INVALID_ID {
                    -1
                } else {
                    adopt_endpoint(env, entry, warnings, adoption, &mut hop_map)
                };
                if adoption.is_placeholder(local) {
                    continue;
                }
                (original, local, inner, hop_map)
            }
            _ => (INVALID_ID, -1, false, BTreeMap::new()),
        };
        if original == INVALID_ID || local < 0 || ids.contains(&local) {
            continue;
        }
        let usable = env
            .profile(local)
            .is_some_and(|p| re::can_be_aux_endpoint(env, &p));
        if !usable {
            append_warning(
                warnings,
                &format!("endpoint profile id {original} not usable here, dropped"),
            );
            continue;
        }
        ids.push(local);
        if inner_hops {
            inner_hop_ids.push(local);
        }
        id_map.insert(original, local);
        id_map.extend(hop_map);
    }
    ids
}

// ---- the share object ----------------------------------------------------------------------------------

/// `RouteProfile::ToShareObject`: endpoints travel as whole configs with credentials cleared; one that cannot
/// is skipped into the warnings.
pub fn to_share_object(env: &dyn ShareEnv, route: &RouteDraft) -> (Obj, String) {
    let mut warnings = String::new();
    let mut root = Obj::new();
    root.insert("kind".into(), "throne-route-profile".into());
    root.insert("v".into(), 1.into());
    root.insert("name".into(), route.name.clone().into());
    if route.custom_dns
        && let Some(dns) = &route.dns
    {
        root.insert("dns".into(), re::route_dns_json(dns));
    }
    let mut endpoints = Vec::new();
    if !route.endpoint_profile_ids.is_empty() {
        for id in &route.endpoint_profile_ids {
            let inner = route.inner_hop_endpoint_ids.contains(id);
            if let Some(entry) = endpoint_to_json(env, *id, inner, &mut warnings) {
                endpoints.push(Value::Object(entry));
            }
        }
        if !endpoints.is_empty() {
            root.insert("endpoints".into(), endpoints.clone().into());
        }
    }
    if route.is_raw {
        root.insert("raw".into(), true.into());
        root.insert(
            "prevent_modifications".into(),
            route.prevent_modifications.into(),
        );
        let route_obj = match crate::qtjson::parse(&route.raw_route) {
            Ok(Value::Object(o)) => o,
            _ => Obj::new(),
        };
        // id -> name of the referenced server profiles, so the importer can re-resolve them on another machine.
        let mut names = Obj::new();
        for id in collect_raw_outbound_ids(&Value::Object(route_obj.clone())) {
            if id < 0 {
                continue;
            }
            if let Some(p) = env.profile(id) {
                names.insert(id.to_string(), p.name().into());
            }
        }
        root.insert("route".into(), Value::Object(route_obj));
        root.insert("outbound_names".into(), Value::Object(names));
        return (root, warnings);
    }
    root.insert(
        "default_outbound".into(),
        crate::route::outbound_id_to_string(route.default_outbound_id).into(),
    );
    let mut shared: HashSet<i64> = HashSet::new();
    for entry in endpoints.iter().filter_map(Value::as_object) {
        shared.insert(json_int(entry.get("id"), INVALID_ID));
        // The inner hops travel with the entry, so their rules may travel too.
        if !json_bool(entry, "inner_hops") {
            continue;
        }
        for hop in entry
            .get("hops")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            shared.insert(json_int(hop.get("id"), INVALID_ID));
        }
    }
    let mut rules = Vec::new();
    for r in &route.rules {
        let rule = &r.rule;
        if rule.kind != rt::CUSTOM && rule.simple_is_empty() {
            continue;
        }
        // A rule and its endpoint drop or survive together.
        if rule.kind == rt::ENDPOINT_PREFERRED_BY && !shared.contains(&rule.outbound_id) {
            continue;
        }
        if let Some(obj) = rule_share_json(env, rule) {
            rules.push(Value::Object(obj));
        }
    }
    root.insert("rules".into(), rules.into());
    (root, warnings)
}

/// `QJsonDocument(obj).toJson(Compact)`.
fn compact(o: &Obj) -> String {
    crate::xray::json::qt_compact(o)
}

/// `RouteProfile::ToShareLink`: the share object compacted, base64url-encoded, as `throne://route/<…>`.
pub fn to_share_link(env: &dyn ShareEnv, route: &RouteDraft) -> (String, String) {
    use base64::Engine;
    let (obj, warnings) = to_share_object(env, route);
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(compact(&obj));
    (format!("throne://route/{b64}"), warnings)
}

/// `QByteArray::fromBase64` (not strict): characters outside the alphabet are skipped, '=' ends the data.
fn lenient_base64(s: &str, url: bool) -> Vec<u8> {
    let mut bits: u32 = 0;
    let mut nbits = 0;
    let mut out = Vec::new();
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' if url => 62,
            b'_' if url => 63,
            b'+' if !url => 62,
            b'/' if !url => 63,
            b'=' => break,
            _ => continue,
        };
        bits = (bits << 6) | u32::from(v);
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push((bits >> nbits) as u8);
            bits &= (1 << nbits) - 1;
        }
    }
    out
}

/// What `RouteProfile::FromShareInput` gives back.
#[derive(Debug, Default)]
pub struct ShareImport {
    pub profile: Option<RouteDraft>,
    pub fatal: String,
    pub warnings: String,
    /// The old bare rule array: no name or default outbound.
    pub was_old_array: bool,
    /// The endpoint profiles a materializing import creates (or created).
    pub new_endpoints: i64,
}

/// The data of a `throne://<host>/<data>` link (`QUrl::path().mid(1)`), or why it has none.
fn link_data(text: &str, host_len: usize) -> Result<String, &'static str> {
    let rest = &text[host_len..];
    let rest = rest.split(['?', '#']).next().unwrap_or_default();
    let path = percent_encoding::percent_decode_str(rest)
        .decode_utf8_lossy()
        .into_owned();
    // QUrl in tolerant mode takes any text; a space it cannot hold makes the link invalid.
    if path.contains(['\n', '\r']) {
        return Err("Deep link is invalid");
    }
    Ok(path.chars().skip(1).collect())
}

/// `RouteProfile::FromShareInput`: the share link, the share object or the old rule array. Without
/// `materialize` no profile is created and shared endpoints are skipped, unless `count_new` asks how many
/// endpoint profiles a materializing import would create.
pub fn from_share_input(
    env: &dyn ShareEnv,
    input: &str,
    materialize: bool,
    count_new: bool,
) -> ShareImport {
    let mut out = ShareImport::default();
    let mut text = input.trim().to_owned();
    if text.is_empty() {
        out.fatal = "Empty input".into();
        return out;
    }
    const PREFIX: &str = "throne://route/";
    if text.len() >= PREFIX.len() && text[..PREFIX.len()].eq_ignore_ascii_case(PREFIX) {
        match link_data(&text, PREFIX.len() - 1) {
            Err(e) => {
                out.fatal = e.into();
                return out;
            }
            Ok(data) if data.is_empty() => {
                out.fatal = "Deep link has no data".into();
                return out;
            }
            Ok(data) => text = data,
        }
    }
    let doc = crate::qtjson::parse(&text)
        .or_else(|_| crate::qtjson::parse(&String::from_utf8_lossy(&lenient_base64(&text, true))))
        .or_else(|_| crate::qtjson::parse(&String::from_utf8_lossy(&lenient_base64(&text, false))));
    let Ok(doc) = doc else {
        out.fatal = "Input is not valid JSON, base64, or a Throne route link".into();
        return out;
    };
    let mut warnings = String::new();
    match doc {
        Value::Object(root) => {
            if json_str(&root, "kind") != "throne-route-profile" {
                out.fatal = "Unrecognized route object".into();
                return out;
            }
            let mut adoption = Adoption {
                dry_run: !materialize,
                ..Adoption::default()
            };
            let endpoint_adoption = (materialize || count_new).then_some(&mut adoption);
            let endpoints: Vec<Value> = root
                .get("endpoints")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut profile = RouteDraft {
                id: -1,
                name: json_str(&root, "name").to_owned(),
                ..RouteDraft::default()
            };
            let mut id_map = BTreeMap::new();
            if json_bool(&root, "raw") {
                profile.is_raw = true;
                profile.prevent_modifications = json_bool(&root, "prevent_modifications");
                profile.endpoint_profile_ids = endpoints_from_json(
                    env,
                    &endpoints,
                    &mut warnings,
                    endpoint_adoption,
                    &mut id_map,
                    &mut profile.inner_hop_endpoint_ids,
                );
                out.new_endpoints = adoption.created;
                let route_obj = root
                    .get("route")
                    .filter(|v| v.is_object())
                    .cloned()
                    .unwrap_or_else(|| Value::Object(Obj::new()));
                let names = root
                    .get("outbound_names")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                let remapped = remap_raw_outbounds_by_name(env, &route_obj, &names, &mut warnings);
                profile.raw_route =
                    crate::xray::json::qt_indented(remapped.as_object().expect("an object"));
                adopt_dns(env, &mut profile, &root, &mut warnings);
                out.profile = Some(profile);
                out.warnings = warnings;
                return out;
            }
            let default_outbound = json_str(&root, "default_outbound");
            profile.default_outbound_id = string_to_outbound_id(default_outbound);
            if !default_outbound.is_empty()
                && crate::route::outbound_id_to_string(profile.default_outbound_id)
                    != default_outbound
            {
                append_warning(
                    &mut warnings,
                    &format!(
                        "The default outbound \"{default_outbound}\" is unknown, so proxy is used."
                    ),
                );
            }
            profile.endpoint_profile_ids = endpoints_from_json(
                env,
                &endpoints,
                &mut warnings,
                endpoint_adoption,
                &mut id_map,
                &mut profile.inner_hop_endpoint_ids,
            );
            out.new_endpoints = adoption.created;
            let mut fallback = 1;
            let rules = root
                .get("rules")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            for (i, v) in rules.iter().enumerate() {
                let position = i + 1;
                let Value::Object(ro) = v else {
                    append_warning(
                        &mut warnings,
                        &format!("Rule #{position} is not a JSON object and was skipped."),
                    );
                    continue;
                };
                let kind = re::token_rule_type(json_str(ro, "type"));
                // An endpoint rule's outbound is the sharer's profile id; it must survive the proxy fallback.
                // Shared as {name, type, outbound} it is never dropped, and SyncEndpointRules re-pairs one that is.
                let mut sink = String::new();
                let target = if kind == rt::ENDPOINT_PREFERRED_BY {
                    &mut sink
                } else {
                    &mut warnings
                };
                let Some(mut rule) = parse_rule_object(env, ro, position, target) else {
                    continue;
                };
                rule.kind = kind;
                if kind == rt::ENDPOINT_PREFERRED_BY {
                    let original = json_int(ro.get("outbound"), INVALID_ID);
                    rule.outbound_id = id_map.get(&original).copied().unwrap_or(INVALID_ID);
                }
                rule.name = json_str(ro, "name").to_owned();
                if rule.name.is_empty() {
                    rule.name = format!("rule_{fallback}");
                    fallback += 1;
                }
                profile.rules.push(DraftRule {
                    rule,
                    remote: false,
                });
            }
            re::sync_endpoint_rules(env, &mut profile);
            adopt_dns(env, &mut profile, &root, &mut warnings);
            out.profile = Some(profile);
            out.warnings = warnings;
            out
        }
        Value::Array(arr) => match parse_json_array(env, &arr) {
            Err(e) => {
                out.fatal = e;
                out
            }
            Ok((rules, w)) => {
                out.profile = Some(RouteDraft {
                    id: -1,
                    rules: rules
                        .into_iter()
                        .map(|rule| DraftRule {
                            rule,
                            remote: false,
                        })
                        .collect(),
                    ..RouteDraft::default()
                });
                out.warnings = w;
                out.was_old_array = true;
                out
            }
        },
        _ => {
            out.fatal = "Unsupported input".into();
            out
        }
    }
}

/// `routeProfileAdoptDns`.
fn adopt_dns(env: &dyn ShareEnv, profile: &mut RouteDraft, root: &Obj, warnings: &mut String) {
    let Some(Value::Object(dns)) = root.get("dns") else {
        return;
    };
    let dns = crate::RouteDns::from_json(dns);
    if let Some(problem) = re::dns_problem(env, &dns) {
        append_warning(
            warnings,
            &format!(
                "The profile's own DNS settings were dropped, so it uses the global ones: {problem}"
            ),
        );
        return;
    }
    profile.custom_dns = true;
    profile.dns = Some(dns);
}

// ---- remote routing profile links --------------------------------------------------------------------

/// What `RouteProfile::FromRemoteRoutesLink` gives back.
#[derive(Debug, Default)]
pub struct RemoteRoutesLink {
    /// Whether the input was a `throne://remoteroute/` link at all, even an invalid one.
    pub was_link: bool,
    pub profiles: Vec<RouteDraft>,
    pub error: String,
}

/// `QUrl::toString(QUrl::RemoveFragment)` and `fragment()` of an http(s) URL, or `None` when it is invalid.
fn split_url(text: &str) -> Option<(String, String, String)> {
    let parsed = url::Url::parse(text).ok()?;
    let (base, fragment) = match text.split_once('#') {
        Some((b, f)) => (b, f),
        None => (text, ""),
    };
    // QUrl lowercases the scheme and the host; the rest stays as written.
    let scheme_end = base.find("://")? + 3;
    let after = &base[scheme_end..];
    let authority_end = after.find(['/', '?']).unwrap_or(after.len());
    let authority = &after[..authority_end];
    let host_start = authority.rfind('@').map_or(0, |i| i + 1);
    let normalized = format!(
        "{}{}{}{}",
        base[..scheme_end].to_ascii_lowercase(),
        &authority[..host_start],
        authority[host_start..].to_lowercase(),
        &after[authority_end..]
    );
    let fragment = percent_encoding::percent_decode_str(fragment)
        .decode_utf8_lossy()
        .into_owned();
    Some((
        normalized,
        fragment,
        parsed.host_str().unwrap_or_default().to_owned(),
    ))
}

/// `RouteProfile::FromRemoteRoutesLink`: `throne://remoteroute/<base64 of http(s) URL lines>`, each line a
/// remote routing profile named by its URL's fragment, else its host.
pub fn from_remote_routes_link(input: &str) -> RemoteRoutesLink {
    let mut out = RemoteRoutesLink::default();
    let text = input.trim();
    const PREFIX: &str = "throne://remoteroute/";
    if text.len() < PREFIX.len() || !text[..PREFIX.len()].eq_ignore_ascii_case(PREFIX) {
        return out;
    }
    out.was_link = true;
    let base64 = match link_data(text, PREFIX.len() - 1) {
        Err(e) => {
            out.error = e.into();
            return out;
        }
        Ok(d) => d,
    };
    if base64.is_empty() {
        out.error = "Deep link has no data".into();
        return out;
    }
    let data = crate::diag::rules::decode_base64(&base64, false)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    if data.is_empty() {
        out.error = "Base64 is invalid.".into();
        return out;
    }
    for line in data.split('\n').filter(|l| !l.is_empty()) {
        let eurl = line.trim();
        let lower = eurl.to_ascii_lowercase();
        if !lower.starts_with("http://") && !lower.starts_with("https://") {
            continue;
        }
        let Some((remote_url, fragment, host)) = split_url(eurl) else {
            continue;
        };
        out.profiles.push(RouteDraft {
            id: -1,
            is_remote: true,
            remote_url,
            name: if fragment.is_empty() { host } else { fragment },
            ..RouteDraft::default()
        });
    }
    if out.profiles.is_empty() {
        out.error = "The link did not contain any valid http(s) routing profile URLs.".into();
    }
    out
}

// ---- simple rules --------------------------------------------------------------------------------------

/// `simpleAction`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimpleTarget {
    Bypass,
    Block,
    Proxy,
    WarpBypass,
}

impl SimpleTarget {
    fn action(self) -> SimpleAction {
        match self {
            Self::Bypass => SimpleAction::Bypass,
            Self::Block => SimpleAction::Block,
            Self::Proxy => SimpleAction::Proxy,
            Self::WarpBypass => SimpleAction::WarpBypass,
        }
    }
}

/// `RouteProfile::AppendSimpleRule` for a simple list: adds one "prefix:value" line to the matching simple
/// rule, creating it when the profile has none yet; the reason when the line is refused.
pub fn append_simple_rule(
    env: &dyn RouteEnv,
    route: &mut RouteDraft,
    raw_rule: &str,
    target: SimpleTarget,
) -> Result<(), String> {
    let raw = raw_rule.trim();
    if raw.is_empty() {
        return Err(String::new());
    }
    let kind = re::simple_rule_type(raw, target.action());
    if kind == rt::CUSTOM {
        return Err(re::check_simple_rule(env, raw)
            .map(|(_, m)| m)
            .unwrap_or_default());
    }
    if let Some(existing) = route.rules.iter_mut().find(|r| r.rule.kind == kind) {
        let reason = re::add_simple_rule(env, raw, &mut existing.rule, kind);
        return if reason.is_empty() {
            Ok(())
        } else {
            Err(reason)
        };
    }
    let Some(mut rule) = re::new_simple_rule(kind) else {
        return Err(String::new());
    };
    let reason = re::add_simple_rule(env, raw, &mut rule, kind);
    if !reason.is_empty() {
        return Err(reason);
    }
    // Published only once the value stuck.
    route.rules.push(DraftRule {
        rule,
        remote: false,
    });
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::RefCell;

    use super::*;
    use crate::RouteDns;

    /// Profiles in memory.
    #[derive(Default)]
    pub(crate) struct Env {
        pub(crate) profiles: RefCell<Vec<Profile>>,
    }

    impl RouteEnv for Env {
        fn profile(&self, id: i64) -> Option<Profile> {
            self.profiles.borrow().iter().find(|p| p.id == id).cloned()
        }
        fn known_rule_set(&self, name: &str) -> bool {
            name.starts_with("geosite-") || name.starts_with("geoip-")
        }
        fn known_spelling(&self, _: &str, _: &str) -> String {
            String::new()
        }
        fn global_dns(&self) -> RouteDns {
            RouteDns::default()
        }
        fn dns_list_problem(&self, text: &str) -> String {
            if text.trim().is_empty() {
                "The DNS address is empty.".into()
            } else {
                String::new()
            }
        }
    }

    impl ShareEnv for Env {
        fn profile_id_by_name(&self, name: &str) -> Option<i64> {
            self.profiles
                .borrow()
                .iter()
                .find(|p| p.name() == name)
                .map(|p| p.id)
        }
        fn profiles_of_type(&self, kind: &str) -> Vec<Profile> {
            self.profiles
                .borrow()
                .iter()
                .filter(|p| p.kind() == kind)
                .cloned()
                .collect()
        }
        fn add_profile(&self, mut profile: Profile) -> Option<i64> {
            let id = self
                .profiles
                .borrow()
                .iter()
                .map(|p| p.id)
                .max()
                .unwrap_or(0)
                + 1;
            profile.id = id;
            profile.gid = 1;
            self.profiles.borrow_mut().push(profile);
            Some(id)
        }
    }

    fn profile(id: i64, json: Value) -> Profile {
        let mut p = Profile::new(1, Outbound::from_json(json.as_object().unwrap().clone()));
        p.id = id;
        p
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

    #[test]
    fn share_round_trip() {
        let env = Env::default();
        env.profiles.borrow_mut().push(profile(
            3,
            json!({"type": "socks", "tag": "s", "server": "1.2.3.4", "server_port": 1080}),
        ));
        let route = RouteDraft {
            name: "Mine".into(),
            default_outbound_id: DIRECT_ID,
            rules: vec![
                rule("a", |r| {
                    r.domain_suffix = vec!["a.com".into()];
                    r.outbound_id = 3;
                    r.port = vec!["443".into()];
                }),
                rule("b", |r| {
                    r.ip_is_private = true;
                    r.outbound_id = BLOCK_ID;
                    r.disabled = true;
                }),
                rule("c", |r| {
                    r.rule_set = vec!["geosite-ru".into()];
                    r.outbound_id = PROXY_ID;
                }),
            ],
            ..RouteDraft::default()
        };
        let (obj, warnings) = to_share_object(&env, &route);
        assert!(warnings.is_empty());
        assert_eq!(
            Value::Object(obj.clone()),
            json!({
                "kind": "throne-route-profile", "v": 1, "name": "Mine", "default_outbound": "direct",
                "rules": [
                    {"action": "route", "domain_suffix": ["a.com"], "port": [443], "outbound": "s", "name": "a", "type": "custom"},
                    {"action": "reject", "ip_is_private": true, "name": "b", "type": "custom", "disabled": true},
                    {"action": "route", "rule_set": ["geosite-ru"], "outbound": "proxy", "name": "c", "type": "custom"},
                ],
            })
        );
        let (link, _) = to_share_link(&env, &route);
        assert!(link.starts_with("throne://route/"));
        let back = from_share_input(&env, &link, false, false);
        assert!(back.fatal.is_empty(), "{}", back.fatal);
        assert_eq!(back.warnings, "");
        let p = back.profile.unwrap();
        assert_eq!(p.name, "Mine");
        assert_eq!(p.default_outbound_id, DIRECT_ID);
        assert_eq!(p.rules.len(), 3);
        assert_eq!(p.rules[0].rule.outbound_id, 3);
        assert_eq!(p.rules[0].rule.port, ["443"]);
        assert_eq!(p.rules[1].rule.action, "reject");
        assert!(p.rules[1].rule.disabled);
        assert_eq!(p.rules[2].rule.outbound_id, PROXY_ID);
    }

    #[test]
    fn old_array_and_errors() {
        let env = Env::default();
        let r = from_share_input(
            &env,
            r#"[{"domain": ["x.com"], "outbound": "nope"}, {"name": "bad", "foo": 1}]"#,
            false,
            false,
        );
        assert!(r.was_old_array);
        let p = r.profile.unwrap();
        assert_eq!(p.rules[0].rule.name, "imported rule #1");
        assert_eq!(p.rules[0].rule.outbound_id, PROXY_ID);
        assert_eq!(
            r.warnings,
            "outbound \"nope\" not found, using proxy\nrule \"bad\" dropped: unsupported field \"foo\"\n"
        );
        assert_eq!(
            from_share_input(&env, " ", false, false).fatal,
            "Empty input"
        );
        assert_eq!(
            from_share_input(&env, "%%%", false, false).fatal,
            "Input is not valid JSON, base64, or a Throne route link"
        );
        assert_eq!(
            from_share_input(&env, "{\"kind\": 1}", false, false).fatal,
            "Unrecognized route object"
        );
        assert_eq!(
            from_share_input(&env, "throne://route/", false, false).fatal,
            "Deep link has no data"
        );
        assert_eq!(
            from_share_input(&env, "[1]", false, false).fatal,
            "expected array of json objects but have member of type '2'"
        );
        assert_eq!(
            from_share_input(&env, "[{\"foo\": 1}]", false, false).fatal,
            "No rule in the array can be imported:\nrule \"#1\" dropped: unsupported field \"foo\""
        );
    }

    #[test]
    fn endpoints_travel_without_credentials() {
        let env = Env::default();
        env.profiles.borrow_mut().push(profile(
            1,
            json!({"type": "openvpn", "tag": "vpn", "server": "vpn.example.com", "server_port": 1194,
                   "username": "me", "password": "secret"}),
        ));
        let route = RouteDraft {
            name: "E".into(),
            endpoint_profile_ids: vec![1],
            rules: vec![DraftRule {
                rule: RouteRule {
                    kind: rt::ENDPOINT_PREFERRED_BY,
                    outbound_id: 1,
                    name: "vpn route prefer".into(),
                    ..RouteRule::default()
                },
                remote: false,
            }],
            ..RouteDraft::default()
        };
        let (obj, warnings) = to_share_object(&env, &route);
        assert_eq!(warnings, "");
        let config = &obj["endpoints"][0]["config"];
        assert_eq!(config["server"], "vpn.example.com");
        assert!(config.get("password").is_none() && config.get("username").is_none());
        assert_eq!(
            obj["rules"][0],
            json!({"name": "vpn route prefer", "type": "endpoint_preferred_by", "outbound": 1})
        );

        // Another installation: counted, then created.
        let other = Env::default();
        let text = serde_json::to_string(&obj).unwrap();
        let dry = from_share_input(&other, &text, false, true);
        assert_eq!(dry.new_endpoints, 1);
        assert!(dry.profile.unwrap().endpoint_profile_ids.is_empty());
        assert!(other.profiles.borrow().is_empty());
        let real = from_share_input(&other, &text, true, false);
        assert_eq!(real.new_endpoints, 1);
        let p = real.profile.unwrap();
        assert_eq!(p.endpoint_profile_ids, [1]);
        assert_eq!(p.rules.len(), 1);
        assert_eq!(p.rules[0].rule.outbound_id, 1);
        assert!(
            real.warnings
                .contains("created endpoint profile [OpenVPN] vpn")
        );
        // This installation: matched to the stored profile.
        let same = from_share_input(&env, &text, true, false);
        assert_eq!(same.new_endpoints, 0);
        assert_eq!(env.profiles.borrow().len(), 1);
    }

    #[test]
    fn shared_custom_and_xray_endpoints_are_stripped() {
        let custom = json!({"type": "custom", "name": "box", "subtype": "outbound",
            "config": r#"{"type": "tailscale", "ssh_server": true, "taildrop_directory": "/home/x/drop", "auth_key": "k"}"#});
        let xray = json!({"type": "xrayvless", "tag": "xv", "protocol": "vless",
            "settings": {"address": "v.example.com", "port": 443, "id": "11111111-2222-3333-4444-555555555555", "encryption": "none"},
            "streamSettings": {"network": "xhttp", "security": "tls", "tlsSettings": {"serverName": "v.example.com"},
                "xhttpSettings": {"path": "/x", "extra": {"downloadSettings": {"address": "d.example.com", "port": 443,
                    "network": "xhttp", "security": "tls", "tlsSettings": {"serverName": "d.example.com"},
                    "sockopt": {"dialerProxy": "other"}}}}}});
        let text = json!({"kind": "throne-route-profile", "name": "E",
            "endpoints": [{"id": 5, "config": custom}, {"id": 6, "config": xray}, {"id": 7, "config": {"type": "xrayvless"}}]})
        .to_string();
        let env = Env::default();
        let out = from_share_input(&env, &text, true, false);
        assert_eq!(env.profiles.borrow().len(), 2, "{}", out.warnings);
        assert!(out.warnings.contains("The shared endpoint [Custom Tailscale Outbound] box was imported with a warning: ssh_server: Removed the Tailscale SSH server"), "{}", out.warnings);
        assert!(
            out.warnings
                .contains("taildrop_directory: Removed the Taildrop folder")
        );
        assert!(
            out.warnings.contains(": Could not be parsed."),
            "{}",
            out.warnings
        );
        let profiles = env.profiles.borrow();
        let config = profiles[0].outbound.json()["config"].as_str().unwrap();
        assert!(
            !config.contains("ssh_server")
                && !config.contains("taildrop")
                && config.contains("auth_key")
        );
        assert_eq!(profiles[1].kind(), "xrayvless");
        assert!(
            !serde_json::to_string(profiles[1].outbound.json())
                .unwrap()
                .contains("dialerProxy")
        );
    }

    #[test]
    fn remote_routes_link() {
        use base64::Engine;
        let data = "https://Example.com/a/Profile_Iran#Iran\nftp://x\nhttp://b.org/r.json\n";
        let link = format!(
            "throne://remoteroute/{}",
            base64::engine::general_purpose::STANDARD.encode(data)
        );
        let r = from_remote_routes_link(&link);
        assert!(r.was_link && r.error.is_empty());
        let got: Vec<(&str, &str, bool)> = r
            .profiles
            .iter()
            .map(|p| (p.name.as_str(), p.remote_url.as_str(), p.is_remote))
            .collect();
        assert_eq!(
            got,
            [
                ("Iran", "https://example.com/a/Profile_Iran", true),
                ("b.org", "http://b.org/r.json", true)
            ]
        );
        assert!(!from_remote_routes_link("throne://route/x").was_link);
        assert_eq!(
            from_remote_routes_link("throne://remoteroute/!!").error,
            "Base64 is invalid."
        );
    }

    #[test]
    fn qt_numbers() {
        assert_eq!(qt_number(1.5), "1.5");
        assert_eq!(qt_number(1234567.5), "1.23457e+06");
        assert_eq!(qt_number(0.0001), "0.0001");
        assert_eq!(qt_number(0.00001), "1e-05");
    }

    #[test]
    fn append_simple() {
        let env = Env::default();
        let mut route = RouteDraft::default();
        append_simple_rule(&env, &mut route, "suffix:A.com", SimpleTarget::Proxy).unwrap();
        append_simple_rule(&env, &mut route, "domain:b.com", SimpleTarget::Proxy).unwrap();
        assert_eq!(route.rules.len(), 1);
        assert_eq!(route.rules[0].rule.domain_suffix, ["a.com"]);
        assert!(append_simple_rule(&env, &mut route, "bogus", SimpleTarget::Proxy).is_err());
    }
}
