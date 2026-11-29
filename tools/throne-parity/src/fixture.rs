//! Fixture files describe a data dir; both implementations then read the very same `throne.db`.
//!
//! ```json
//! {
//!   "description": "what this fixture covers",
//!   "settings": { "inbound_socks_port": "2081" },
//!   "routes": [ { "name": "Own DNS", "default_outbound_id": -2, "dns": { "direct_dns": "1.1.1.1" } } ],
//!   "groups": [ { "name": "Default", "route_id": 2, "profiles": [ { "type": "trojan", "tag": "name", … } ] } ]
//! }
//! ```
//! Routes get ids from 2 on (1 is the default "Default" profile every database starts with); a route may list
//! `endpoint_profile_ids` and `inner_hop_endpoint_ids`, and endpoint rules are `"type": 13`; a raw routing profile
//! gives `raw_route` (an object, or the stored text as a string) and `prevent_modifications`.
//! A group may also set `front_proxy_id` / `landing_proxy_id`.
//! `"sql": ["statement", …]` runs on the finished database, for state the format has no key for (test results
//! and their times, pins, a group's custom order).
//! Profiles are given as stored `outbound_json` (sing-box outbound shape, `tag` = profile name; Xray outbound
//! shape with `protocol` for xrayvless), not
//! as links, so config parity is measured independently of link-import parity.

use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde_json::Value;
use throne_db::Database;
use throne_model::route::{ATTRIBUTES, AttrValue};
use throne_model::{Outbound, Profile, RouteDns, RouteProfile, RouteRule};

pub fn build(fixture: &Path, appdata: &Path) -> Result<()> {
    let text =
        std::fs::read_to_string(fixture).with_context(|| format!("read {}", fixture.display()))?;
    let spec: Value =
        serde_json::from_str(&text).with_context(|| format!("parse {}", fixture.display()))?;
    let config_dir = appdata.join("config");
    if config_dir.exists() {
        std::fs::remove_dir_all(&config_dir)?;
    }
    std::fs::create_dir_all(&config_dir)?;
    let mut db = Database::open(&config_dir.join("throne.db"))?;

    if let Some(settings) = spec.get("settings").and_then(Value::as_object) {
        for (k, v) in settings {
            let v = match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            db.set_setting(k, &v)?;
        }
    }
    for route in spec
        .get("routes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let mut r = RouteProfile::default_chain();
        if let Some(name) = route.get("name").and_then(Value::as_str) {
            r.name = name.to_owned();
        }
        if let Some(out) = route.get("default_outbound_id").and_then(Value::as_i64) {
            r.default_outbound_id = out;
        }
        if let Some(Value::Object(dns)) = route.get("dns") {
            r.dns = Some(RouteDns::from_json(dns));
        }
        let ids = |key: &str| -> Vec<i64> {
            route
                .get(key)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_i64)
                .collect()
        };
        // A raw routing profile: its route as JSON (an object, or the stored text as a string).
        match route.get("raw_route") {
            Some(Value::String(text)) => {
                r.is_raw = true;
                r.raw_route = text.clone();
            }
            Some(other @ Value::Object(_)) => {
                r.is_raw = true;
                r.raw_route = other.to_string();
            }
            _ => {}
        }
        r.prevent_modifications = route
            .get("prevent_modifications")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        r.endpoint_profile_ids = ids("endpoint_profile_ids");
        r.inner_hop_endpoint_ids = ids("inner_hop_endpoint_ids");
        for rule in route
            .get("rules")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            r.rules.push(parse_rule(rule)?);
        }
        db.add_route_profile(&r)?;
    }
    let groups = spec
        .get("groups")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for (i, group) in groups.iter().enumerate() {
        let name = group
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("Default");
        let url = group.get("url").and_then(Value::as_str).unwrap_or("");
        // The first fixture group is the default group every database starts with.
        let gid = if i == 0 {
            let gid = db.groups()?[0].id;
            db.rename_group(gid, name)?;
            gid
        } else {
            db.add_group(name, url)?
        };
        let int = |k: &str| group.get(k).and_then(Value::as_i64).unwrap_or(-1);
        if int("route_id") >= 0 || int("front_proxy_id") >= 0 || int("landing_proxy_id") >= 0 {
            db.set_group_routing(
                gid,
                int("route_id"),
                int("front_proxy_id"),
                int("landing_proxy_id"),
            )?;
        }
        for p in group
            .get("profiles")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let obj = p
                .as_object()
                .with_context(|| format!("{}: profile is not an object", fixture.display()))?;
            // Xray-format beans (xrayvless) carry "protocol" instead.
            ensure!(
                obj.get("type").and_then(Value::as_str).is_some()
                    || obj.get("protocol").and_then(Value::as_str).is_some(),
                "{}: profile without type",
                fixture.display()
            );
            db.add_profile(&mut Profile::new(gid, Outbound::from_json(obj.clone())))?;
        }
    }
    drop(db);
    let sql: Vec<&str> = spec
        .get("sql")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if !sql.is_empty() {
        let conn = rusqlite::Connection::open(config_dir.join("throne.db"))?;
        for statement in sql {
            conn.execute_batch(statement)
                .with_context(|| format!("{}: sql: {statement}", fixture.display()))?;
        }
    }
    Ok(())
}

/// A rule as `{"name", "type", "outbound_id", "action", "disabled", <attribute>: value…}`, attribute names as
/// in `RouteRule::attribute_table()` (lists as arrays, flags as bools, the rest as strings).
fn parse_rule(v: &Value) -> Result<RouteRule> {
    let obj = v.as_object().context("rule is not an object")?;
    let mut rule = RouteRule::default();
    for (key, value) in obj {
        let text = || {
            value
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| value.to_string())
        };
        match key.as_str() {
            "name" => rule.name = text(),
            "type" => rule.kind = value.as_i64().context("type is a number")?,
            "outbound_id" => {
                rule.outbound_id = value.as_i64().context("outbound_id is a number")?
            }
            "action" => rule.action = text(),
            "disabled" => rule.disabled = value.as_bool().unwrap_or(false),
            "comment" => {}
            other => {
                // Older builds wrote "reject_method"; set_field_value still reads it as method.
                let other = if other == "reject_method" {
                    "method"
                } else {
                    other
                };
                let attr = ATTRIBUTES
                    .iter()
                    .find(|a| a.name == other)
                    .with_context(|| format!("unknown rule attribute {other}"))?;
                match attr.value {
                    AttrValue::Text(_, set) => *set(&mut rule) = text(),
                    AttrValue::Flag(_, set) => *set(&mut rule) = value.as_bool().unwrap_or(false),
                    AttrValue::List(_, set) => {
                        *set(&mut rule) = value
                            .as_array()
                            .context("list attribute")?
                            .iter()
                            .map(|i| i.as_str().unwrap_or_default().to_owned())
                            .collect()
                    }
                }
            }
        }
    }
    Ok(rule)
}
