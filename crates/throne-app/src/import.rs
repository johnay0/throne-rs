//! `--import FILE`: import share links / a subscription body into the current group, headless,
//! reporting like the Throne API's `POST /v1/import` (`importJson` in `src/api/remote/RouterManage.cpp`).

use std::path::Path;

use anyhow::{Context, Result};
use serde_json::json;
use throne_db::Database;
use throne_model::Profile;

/// The group an import without an explicit one goes to: `current_group` when it exists, else the first tab.
fn target_group(db: &Database) -> Result<i64> {
    let groups = db.groups()?;
    let current = db
        .setting("current_group")?
        .and_then(|v| v.trim().parse::<i64>().ok());
    Ok(match current {
        Some(id) if groups.iter().any(|g| g.id == id) => id,
        _ => groups
            .first()
            .map(|g| g.id)
            .context("no group to import into")?,
    })
}

pub fn run(db: &mut Database, file: &Path) -> Result<()> {
    let text = std::fs::read_to_string(file).with_context(|| format!("read {}", file.display()))?;
    let report = import_text(db, &text, None)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

/// Imports `text` into `group` (or the current group), answering like `importJson`.
pub fn import_text(db: &mut Database, text: &str, group: Option<i64>) -> Result<serde_json::Value> {
    let gid = match group {
        Some(g) => g,
        None => target_group(db)?,
    };
    let outcome = throne_model::parse_subscription(text);
    let mut ids = Vec::new();
    for outbound in outcome.outbounds {
        ids.push(db.add_profile(&mut Profile::new(gid, outbound))?);
    }
    let unported: Vec<_> = outcome
        .unported
        .iter()
        .map(|(kind, name, what)| json!({"type": kind, "name": name, "what": what}))
        .collect();
    let report = if ids.is_empty() && unported.is_empty() {
        // `ImportReport::summary`, with the fatal reason `GroupUpdater` adds when nothing else went wrong.
        let failed = outcome.failed.len();
        let mut summary = "Imported 0 profile(s).".to_owned();
        if failed > 0 {
            summary += &format!(" {failed} could not be imported.");
        } else {
            summary += "\nNo profiles were found.";
        }
        json!({"error": "nothing_imported", "failed": failed, "message": summary})
    } else {
        let mut r = json!({
            "group": gid,
            "imported": ids.len(),
            "profile_ids": ids,
            "failed": outcome.failed.len(),
            "warned": 0,
            "issues": [],
            "errors": [],
        });
        // throne-rs only, when non-empty: entries 1.4.5 imports that throne-rs cannot yet.
        if !unported.is_empty() {
            r["unported"] = unported.into();
        }
        r
    };
    Ok(report)
}
