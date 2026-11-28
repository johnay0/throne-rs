//! Fixture files describe a data dir; both implementations then read the very same `throne.db`.
//!
//! ```json
//! {
//!   "description": "what this fixture covers",
//!   "settings": { "inbound_socks_port": "2081" },
//!   "groups": [ { "name": "Default", "profiles": [ { "type": "trojan", "tag": "name", … } ] } ]
//! }
//! ```
//! Profiles are given as stored `outbound_json` (sing-box outbound shape, `tag` = profile name), not
//! as links, so config parity is measured independently of link-import parity.

use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde_json::Value;
use throne_db::Database;
use throne_model::{Outbound, Profile};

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
        for p in group
            .get("profiles")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let obj = p
                .as_object()
                .with_context(|| format!("{}: profile is not an object", fixture.display()))?;
            ensure!(
                obj.get("type").and_then(Value::as_str).is_some(),
                "{}: profile without type",
                fixture.display()
            );
            db.add_profile(&mut Profile::new(gid, Outbound::from_json(obj.clone())))?;
        }
    }
    Ok(())
}
