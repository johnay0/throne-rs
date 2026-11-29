//! `Configs::IsValid`: whether the core would accept a profile, asked with `CheckConfig`.

use serde_json::{Map, Value, json};
use std::collections::HashMap;

use throne_db::Database;
use throne_ipc::CoreClient;
use throne_model::{Group, Profile, Settings};

/// The rows `is_valid` reads, loaded up front: the database cannot be held across the core calls.
pub struct Rows {
    pub profiles: HashMap<i64, Profile>,
    pub groups: HashMap<i64, Group>,
}

impl Rows {
    pub fn load(db: &Database) -> Self {
        Self {
            profiles: db
                .all_profiles()
                .unwrap_or_default()
                .into_iter()
                .map(|p| (p.id, p))
                .collect(),
            groups: db
                .groups()
                .unwrap_or_default()
                .into_iter()
                .map(|g| (g.id, g))
                .collect(),
        }
    }
}

fn log(line: &str) {
    crate::logbuf::push(line);
}

fn object(text: &str) -> Map<String, Value> {
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(o)) => o,
        _ => Map::new(),
    }
}

/// `CheckConfig`: the core's complaint, empty when it accepts; `Err` when the core did not answer.
async fn check(client: &CoreClient, config: &Value, xray: bool) -> Result<String, String> {
    let text = serde_json::to_string_pretty(config).unwrap_or_default();
    let req = if xray {
        throne_proto::LoadConfigReq {
            need_xray: Some(true),
            xray_config: Some(text),
            ..Default::default()
        }
    } else {
        throne_proto::LoadConfigReq {
            core_config: Some(text),
            ..Default::default()
        }
    };
    client
        .check_config(&req)
        .await
        .map(|r| r.error().to_owned())
        .map_err(|_| "IPC error".to_owned())
}

/// `IsValid`. `unreachable` is set when the core could not be asked (the profile then counts as invalid,
/// as 1.4.5 counts it, and the caller says why).
pub async fn is_valid(
    rows: &Rows,
    settings: &Settings,
    client: &CoreClient,
    profile: &Profile,
    unreachable: &mut bool,
) -> bool {
    let o = &profile.outbound;
    let name = o.name().to_owned();
    let core_failed = |resp: &str, unreachable: &mut bool| {
        log(&format!("Failed to Call the Core: {resp}"));
        *unreachable = true;
        false
    };
    if profile.profile_type == "autoselector" {
        let group = |gid: i64| rows.groups.get(&gid).cloned();
        let row = |id: i64| rows.profiles.get(&id).cloned();
        let src = throne_model::autoselector::Source {
            group: &group,
            profile: &row,
            now: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs() as i64),
        };
        let plan = throne_model::autoselector::plan(profile, &src);
        if !plan.error.is_empty() {
            log(&format!("Invalid auto selector: {}", plan.error));
            return false;
        }
        return !plan.build.is_empty();
    }
    if profile.profile_type == "chain" {
        let ids: Vec<i64> = o
            .json()
            .get("list")
            .and_then(Value::as_array)
            .map(|l| l.iter().filter_map(Value::as_i64).collect())
            .unwrap_or_default();
        for id in ids {
            let Some(hop) = rows.profiles.get(&id) else {
                log("Null ent in validator");
                return false;
            };
            if !Box::pin(is_valid(rows, settings, client, hop, unreachable)).await {
                log(&format!("Invalid ent in chain: ID={id}"));
                return false;
            }
        }
        return true;
    }
    let subtype = o.str("subtype").trim().to_owned();
    let mut conf = Map::new();
    let mut full = false;
    if o.kind() == "custom" {
        if subtype == "fullconfig" {
            conf = object(o.str("config"));
            full = true;
        }
        if subtype == "xrayfullconfig" {
            let mut xray = object(o.str("config"));
            if xray.is_empty() {
                log("Custom Xray full config is not valid JSON");
                return false;
            }
            // Throne never runs these; it prepends its own bridge inbound instead.
            xray.remove("inbounds");
            return match check(client, &Value::Object(xray), true).await {
                Err(e) => core_failed(&e, unreachable),
                Ok(r) if r.is_empty() => true,
                // Left to fail at test time, where the missing category is named.
                Ok(r) if r.contains("geoip.dat") || r.contains("geosite.dat") => true,
                Ok(r) => {
                    log(&format!("Invalid Xray ent {name}: {r}"));
                    false
                }
            };
        }
    }
    // Xray outbounds are checked by the Xray core.
    if !full && throne_model::autoselector::is_xray(o) {
        let out = if throne_model::xray::is_xray_bean(o.json()) {
            throne_model::xray::XrayVless::load(o.json()).build_xray(settings)
        } else {
            Ok(object(o.str("config")))
        };
        let out = match out {
            Ok(out) => out,
            Err(e) => {
                log(&format!("Invalid Xray ent {name}: {e}"));
                return false;
            }
        };
        return match check(client, &json!({"outbounds": [out]}), true).await {
            Err(e) => core_failed(&e, unreachable),
            Ok(r) if r.is_empty() => true,
            Ok(r) => {
                log(&format!("Invalid Xray ent {name}: {r}"));
                false
            }
        };
    }
    if !full {
        let out = match throne_config::build_outbound(o, settings) {
            Ok(out) => out,
            Err(throne_config::BuildError::Refused(e)) => {
                log(&format!("Invalid ent {name}: {e}"));
                return false;
            }
            // A type throne-rs cannot build yet is not the profile's fault: it stays.
            Err(e) => {
                log(&format!("Could not check ent {name}: {e}"));
                return true;
            }
        };
        let key = if throne_config::outbound_is_endpoint(o) {
            "endpoints"
        } else {
            "outbounds"
        };
        conf.insert(key.into(), json!([out]));
    }
    conf.insert("log".into(), json!({"level": settings.log_level}));
    match check(client, &Value::Object(conf), false).await {
        Err(e) => core_failed(&e, unreachable),
        Ok(r) if r.is_empty() => true,
        Ok(r) => {
            log(&format!("Invalid ent {name}: {r}"));
            false
        }
    }
}
