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
use throne_model::Profile;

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
    let opts = crate::controller::build_options(&db);

    let mut entries = Vec::new();
    for profile in db.all_profiles()? {
        let base = format!("profile-{}", profile.id);
        let config = write(
            out_dir,
            &format!("{base}.json"),
            full_config(&profile, &opts),
        )?;
        let tun = write(
            out_dir,
            &format!("{base}.tun.json"),
            not_ported("Tun mode configs"),
        )?;
        let test = write(
            out_dir,
            &format!("{base}.test.json"),
            not_ported("test configs"),
        )?;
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

    let manifest = json!({
        "format": 1,
        "platform": platform(),
        "implementation": "throne-rs",
        // Routing profiles are not ported, so there are none to build.
        "current_route_id": -1,
        "route_dump_profile_id": -1,
        "profiles": entries,
        "routes": [],
        "placeholders": {
            "<port>": "a port picked at build time (sing-box <-> Xray bridges; the mixed inbound when random_inbound_port is set)",
            "<volatile>": "a per-build or per-data-dir random value (bridge credentials, the api service secret, auto-selector warm entries)",
        },
        "notes": [format!("{NOT_PORTED} errors mark features throne-rs does not have yet.")],
    });
    write(out_dir, "manifest.json", manifest)?;
    eprintln!(
        "-dump-configs: {} profiles written to {}",
        db.all_profiles()?.len(),
        out_dir.display()
    );
    Ok(())
}

fn full_config(profile: &Profile, opts: &throne_config::BuildOptions) -> Value {
    match throne_config::build(&profile.outbound, opts) {
        Ok(config) => json!({ "singbox": mask_singbox(config) }),
        Err(throne_config::BuildError::Unsupported(kind)) => {
            not_ported(&format!("{kind} profiles"))
        }
        Err(e) => json!({ "error": e.to_string() }),
    }
}

fn not_ported(what: &str) -> Value {
    json!({ "error": format!("{NOT_PORTED} {what}") })
}

/// `MaskSingBoxConfig`: the api service secret is per data dir.
fn mask_singbox(mut config: Value) -> Value {
    if let Some(services) = config.get_mut("services").and_then(Value::as_array_mut) {
        for service in services {
            if service.get("type").and_then(Value::as_str) == Some("api")
                && service.get("secret").is_some()
            {
                service["secret"] = VOLATILE.into();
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
            let mut wg = throne_model::Outbound::new("wireguard");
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
