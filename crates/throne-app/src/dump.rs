//! `-dump-configs OUT -appdata DIR`: the same offline dump as Throne's `src/engine/app/ConfigDump.cpp`,
//! so `throne-parity` can diff the two file by file.
//!
//! Layout (format 1): `manifest.json`, and per profile `profile-<id>.json` (full config),
//! `profile-<id>.tun.json` (full config in Tun mode), `profile-<id>.test.json` (test config);
//! per routing profile `route-<id>.json`. Each file holds `{"singbox": …}` or `{"error": "…"}`.
//! Volatile values are masked exactly as Throne masks them.

use std::path::Path;

use anyhow::{Context, Result};
use serde_json::{Value, json};
use throne_db::Database;

/// Prefix of every error for a feature throne-rs has not ported, so reports can tell gaps from bugs.
pub const NOT_PORTED: &str = "throne-rs: not ported yet:";

const VOLATILE: &str = "<volatile>";

pub fn run(out_dir: &Path, appdata: &Path) -> Result<()> {
    let db_path = appdata.join("config").join("throne.db");
    anyhow::ensure!(
        db_path.is_file(),
        "-dump-configs: no database at {}",
        db_path.display()
    );
    eprintln!(
        "-dump-configs: run this on a COPY of the data directory, opening the database may migrate it."
    );
    std::fs::create_dir_all(out_dir).with_context(|| format!("create {}", out_dir.display()))?;
    let db = Database::open(&db_path).context("open throne.db")?;
    let settings = crate::assemble::settings(&db);

    let profiles = db.all_profiles()?;
    let mut entries = Vec::new();
    for profile in &profiles {
        let base = format!("profile-{}", profile.id);
        let full = |route: Option<i64>, tun: bool| {
            full_document(
                crate::assemble::build_profile(&db, &settings, profile, route, tun),
                &settings,
            )
        };
        let config = write(out_dir, &format!("{base}.json"), full(None, false))?;
        let tun = write(out_dir, &format!("{base}.tun.json"), full(None, true))?;
        let test_doc =
            match crate::assemble::build_test(&db, &settings, std::slice::from_ref(profile)) {
                Ok(out) => {
                    let mut doc = json!({
                        "singbox": mask_volatile(out.config),
                        "outbound_tags": out.outbound_tags,
                        "tag_profiles": out.tag_profiles,
                    });
                    if let Some(xray) = out.xray {
                        doc["xray"] = mask_volatile(xray);
                    }
                    if !out.xray_full_configs.is_empty() {
                        doc["xray_full_configs"] = mask_volatile(out.xray_full_configs.into());
                    }
                    if !out.xray_dns_strategy.is_empty() {
                        doc["xray_dns_strategy"] = out.xray_dns_strategy.into();
                    }
                    if !out.full_configs.is_empty() {
                        let full: serde_json::Map<String, Value> = out
                            .full_configs
                            .into_iter()
                            .map(|(id, c)| (id.to_string(), mask_volatile(c)))
                            .collect();
                        doc["custom_full_configs"] = Value::Object(full);
                    }
                    doc
                }
                Err(throne_config::BuildError::NotPorted(what)) => not_ported(&what),
                Err(e) => json!({ "error": e.to_string() }),
            };
        let test = write(out_dir, &format!("{base}.test.json"), test_doc)?;
        entries.push(json!({
            "id": profile.id,
            "name": profile.name(),
            "type": profile.kind(),
            "group": profile.gid,
            "config": config,
            "tun": tun,
            "test": test,
        }));
    }

    // Routes are built with the remembered profile when it builds, else the first one that does.
    // `canBuildRoutes`: a custom full config is the whole config, so it cannot carry the routes.
    let full_configs: Vec<i64> = db
        .all_profiles()?
        .iter()
        .filter(|p| p.profile_type == "custom" && p.outbound.str("subtype").trim() == "fullconfig")
        .map(|p| p.id)
        .collect();
    // An entry Throne could pick but throne-rs cannot build leaves the choice unknown: a gap.
    let not_ported = |e: &Value| {
        e["config"]["error"]
            .as_str()
            .is_some_and(|m| m.starts_with(NOT_PORTED))
    };
    let eligible = |e: &Value| {
        e["type"] != "autoselector"
            && !e["id"]
                .as_i64()
                .is_some_and(|id| full_configs.contains(&id))
    };
    let can_build_routes = |e: &Value| e["config"].get("error").is_none() && eligible(e);
    let pick = |e: &Value| eligible(e) && (can_build_routes(e) || not_ported(e));
    let chosen = entries
        .iter()
        .find(|e| e["id"] == settings.remember_id && pick(e))
        .or_else(|| entries.iter().find(|e| pick(e)));
    let route_choice_unknown = chosen.is_some_and(not_ported);
    let route_profile_id = chosen
        .filter(|e| can_build_routes(e))
        .and_then(|e| e["id"].as_i64())
        .unwrap_or(-1);
    let mut routes = Vec::new();
    for route_id in db.route_profile_ids()? {
        let Some(route) = db.route_profile(route_id)? else {
            continue;
        };
        let mut entry = json!({"id": route_id, "name": route.name});
        match profiles.iter().find(|p| p.id == route_profile_id) {
            // Throne would have used a profile throne-rs cannot build yet.
            None if route_choice_unknown => {
                entry["error"] = format!(
                    "{NOT_PORTED} route dumps built with a profile throne-rs cannot build yet"
                )
                .into();
            }
            None => entry["error"] = "no profile to build the route with".into(),
            Some(profile) => {
                let doc = full_document(
                    crate::assemble::build_profile(&db, &settings, profile, Some(route_id), false),
                    &settings,
                );
                let written = write(out_dir, &format!("route-{route_id}.json"), doc)?;
                for (k, v) in written.as_object().into_iter().flatten() {
                    entry[k] = v.clone();
                }
            }
        }
        routes.push(entry);
    }

    let mut manifest = json!({
        "format": 1,
        "platform": platform(),
        "implementation": "throne-rs",
        "current_route_id": settings.current_route_id,
        "route_dump_profile_id": route_profile_id,
        "profiles": entries,
        "routes": routes,
        "placeholders": {
            "<port>": "a port picked at build time (sing-box <-> Xray bridges; the mixed inbound when random_inbound_port is set)",
            "<volatile>": "a per-build or per-data-dir random value (bridge credentials, the api service secret, auto-selector warm entries)",
        },
        "notes": [
            format!("{NOT_PORTED} errors mark features throne-rs does not have yet."),
            "OTP codes are not resolved; {otp} placeholders stay in the credentials.".to_owned(),
        ],
    });
    if cfg!(target_os = "linux") {
        manifest["systemd_resolved"] = throne_config::Host::detect().systemd_resolved.into();
    }
    write(out_dir, "manifest.json", manifest)?;
    eprintln!(
        "-dump-configs: {} profiles written to {}",
        profiles.len(),
        out_dir.display()
    );
    Ok(())
}

/// `FullConfigDocument`.
fn full_document(
    built: Result<throne_config::BuildOutput, throne_config::BuildError>,
    settings: &throne_model::Settings,
) -> Value {
    match built {
        Ok(out) => {
            let mut doc = json!({ "singbox": mask_singbox(out.config, settings) });
            if !out.tun_ipv4_cidr.is_empty() {
                doc["tun_ipv4_cidr"] = out.tun_ipv4_cidr.into();
            }
            let has_xray = out.xray.is_some() || !out.xray_full_configs.is_empty();
            if let Some(xray) = out.xray {
                doc["xray"] = mask_volatile(xray);
            }
            if !out.xray_full_configs.is_empty() {
                doc["xray_full_configs"] = mask_volatile(out.xray_full_configs.into());
            }
            if has_xray {
                doc["xray_outbound_dns_strategy"] = out.xray_dns_strategy.into();
            }
            if let Some(extra) = out.extra_core {
                doc["extra_core"] = json!({
                    "path": extra.path,
                    "args": extra.args,
                    "config": extra.config,
                    "no_log": extra.no_log,
                });
            }
            doc
        }
        Err(throne_config::BuildError::NotPorted(what)) => not_ported(&what),
        Err(e) => json!({ "error": e.to_string() }),
    }
}

fn not_ported(what: &str) -> Value {
    json!({ "error": format!("{NOT_PORTED} {what}") })
}

/// `IsBridgeSecret`: bridge credentials are `GetRandomString(32)`, used as both user and password.
fn is_bridge_secret(user: Option<&Value>, pass: Option<&Value>) -> bool {
    let Some(Value::String(u)) = user else {
        return false;
    };
    pass == user && u.len() == 32 && u.bytes().all(|c| c.is_ascii_alphanumeric())
}

/// `IsSingleBridgeAccount`.
fn is_single_bridge_account(accounts: Option<&Value>, user: &str, pass: &str) -> bool {
    match accounts {
        Some(Value::Array(list)) if list.len() == 1 => {
            is_bridge_secret(list[0].get(user), list[0].get(pass))
        }
        _ => false,
    }
}

/// `MaskVolatile`: bridge ports and credentials are fresh on every build.
fn mask_volatile(value: Value) -> Value {
    const PORT: &str = "<port>";
    match value {
        Value::Array(items) => Value::Array(items.into_iter().map(mask_volatile).collect()),
        Value::Object(mut o) => {
            // sing-box socks outbound into a bridge.
            if is_bridge_secret(o.get("username"), o.get("password")) {
                o.insert("username".into(), VOLATILE.into());
                o.insert("password".into(), VOLATILE.into());
                if o.contains_key("server_port") {
                    o.insert("server_port".into(), PORT.into());
                }
            }
            // Settings of an Xray socks outbound into a sing-box bridge.
            if is_bridge_secret(o.get("user"), o.get("pass")) {
                o.insert("user".into(), VOLATILE.into());
                o.insert("pass".into(), VOLATILE.into());
                if o.contains_key("port") {
                    o.insert("port".into(), PORT.into());
                }
            }
            // sing-box socks bridge inbound; the test box names it after its port.
            if is_single_bridge_account(o.get("users"), "username", "password") {
                o.insert(
                    "users".into(),
                    json!([{"username": VOLATILE, "password": VOLATILE}]),
                );
                if o.contains_key("listen_port") {
                    o.insert("listen_port".into(), PORT.into());
                }
                let tag = o.get("tag").and_then(Value::as_str).unwrap_or_default();
                if tag
                    .strip_prefix("bridge-")
                    .is_some_and(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()))
                {
                    o.insert("tag".into(), format!("bridge-{PORT}").into());
                }
            }
            // Xray socks bridge inbound.
            if let Some(Value::Object(settings)) = o.get("settings")
                && is_single_bridge_account(settings.get("accounts"), "user", "pass")
            {
                let mut settings = settings.clone();
                settings.insert(
                    "accounts".into(),
                    json!([{"user": VOLATILE, "pass": VOLATILE}]),
                );
                o.insert("settings".into(), settings.into());
                if o.contains_key("port") {
                    o.insert("port".into(), PORT.into());
                }
            }
            // Warm entries are aged against the build time.
            if o.get("type").and_then(Value::as_str) == Some("auto-selector")
                && o.contains_key("warm")
            {
                o.insert("warm".into(), VOLATILE.into());
            }
            Value::Object(o.into_iter().map(|(k, v)| (k, mask_volatile(v))).collect())
        }
        other => other,
    }
}

/// `MaskSingBoxConfig`: bridges, the api service secret per data dir, and a random mixed port per start.
fn mask_singbox(config: Value, settings: &throne_model::Settings) -> Value {
    let mut config = mask_volatile(config);
    if let Some(services) = config.get_mut("services").and_then(Value::as_array_mut) {
        for service in services {
            if service.get("type").and_then(Value::as_str) == Some("api")
                && service.get("secret").is_some()
            {
                service["secret"] = VOLATILE.into();
            }
        }
    }
    if settings.random_inbound_port
        && let Some(inbounds) = config.get_mut("inbounds").and_then(Value::as_array_mut)
    {
        for inbound in inbounds {
            if inbound.get("tag").and_then(Value::as_str) == Some("mixed-in")
                && inbound.get("listen_port").is_some()
            {
                inbound["listen_port"] = "<port>".into();
            }
        }
    }
    config
}

/// Writes one dump file and returns its manifest entry (`file`, plus `error` when the build failed).
fn write(out_dir: &Path, name: &str, doc: Value) -> Result<Value> {
    let mut entry = json!({ "file": name });
    if let Some(error) = doc.get("error") {
        entry["error"] = error.clone();
    }
    let text = serde_json::to_string_pretty(&doc)?;
    std::fs::write(out_dir.join(name), text + "\n").with_context(|| format!("write {name}"))?;
    Ok(entry)
}

fn platform() -> &'static str {
    if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else {
        "unix"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use throne_model::Profile;

    #[test]
    fn dumps_supported_and_unported_profiles() {
        let dir = std::env::temp_dir().join(format!("throne-dump-test-{}", std::process::id()));
        let appdata = dir.join("appdata");
        let out = dir.join("out");
        std::fs::create_dir_all(appdata.join("config")).unwrap();
        {
            let mut db = Database::open(&appdata.join("config/throne.db")).unwrap();
            let gid = db.groups().unwrap()[0].id;
            let ss =
                throne_model::parse_link("ss://YWVzLTEyOC1nY206dGVzdA@1.2.3.4:8388#A").unwrap();
            db.add_profile(&mut Profile::new(gid, ss)).unwrap();
            let mut wg = throne_model::Outbound::new("bogus");
            wg.set_name("W");
            db.add_profile(&mut Profile::new(gid, wg)).unwrap();
        }
        run(&out, &appdata).unwrap();

        let read = |name: &str| -> Value {
            serde_json::from_str(&std::fs::read_to_string(out.join(name)).unwrap()).unwrap()
        };
        let manifest = read("manifest.json");
        assert_eq!(manifest["profiles"].as_array().unwrap().len(), 2);
        assert_eq!(
            manifest["profiles"][0]["config"],
            json!({"file": "profile-1.json"})
        );
        assert!(
            manifest["profiles"][1]["config"]["error"]
                .as_str()
                .unwrap()
                .starts_with(NOT_PORTED)
        );

        let full = read("profile-1.json");
        assert_eq!(full["singbox"]["services"][0]["secret"], json!(VOLATILE));
        assert_eq!(
            full["singbox"]["outbounds"][0]["type"],
            json!("shadowsocks")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
