//! `--sub-add` / `--sub-update`: subscription groups, headless, answering like the Throne API's
//! `POST /v1/groups` and `POST /v1/groups/{id}/update` (`src/api/remote/RouterManage.cpp`).

use std::path::Path;

use anyhow::{Context as _, Result, bail};
use serde_json::{Value, json};
use throne_db::Database;
use throne_sub::{Context, UpdateOutcome};

use crate::paths::Args;

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// `updateResultJson`.
fn update_json(o: &UpdateOutcome) -> Value {
    if !o.ok() {
        return json!({"ok": false, "error": o.error});
    }
    json!({"ok": true, "added": o.added, "updated": o.updated, "removed": o.removed, "kept": o.kept})
}

fn group_json(db: &Database, gid: i64) -> Result<Value> {
    Ok(match db.group(gid)? {
        Some(g) => {
            json!({"id": g.id, "name": g.name, "url": g.url, "profiles": g.profile_order.len()})
        }
        None => Value::Null,
    })
}

fn log(o: &UpdateOutcome) {
    for line in &o.log {
        eprintln!("{line}");
    }
    for (source, reason) in &o.failed {
        eprintln!("[error] {reason} ({source})");
    }
}

pub fn add(db: &mut Database, data_dir: &Path, url: &str, args: &Args) -> Result<()> {
    let settings = db.settings()?;
    let ctx = Context {
        settings: &settings,
        config_dir: data_dir,
        request: Default::default(),
        running_profile: None,
        now: now(),
    };
    let name = match &args.sub_name {
        Some(n) => n.clone(),
        None => throne_sub::url_host(url),
    };
    let (gid, outcome) = throne_sub::subscribe(
        db,
        &ctx,
        &name,
        url,
        !args.sub_no_auto_update,
        !args.sub_no_update,
    )
    .map_err(anyhow::Error::msg)?;
    let mut outcome = outcome;
    if let Some(o) = &mut outcome {
        crate::routes_remote::import_subscription_route(db, &data_dir.join("throne.db"), o, None);
        log(o);
    }
    let report = json!({
        "group": group_json(db, gid)?,
        "update": outcome.as_ref().map_or(Value::Null, update_json),
    });
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

pub fn update(db: &mut Database, data_dir: &Path, which: &str) -> Result<()> {
    let settings = db.settings()?;
    let ctx = Context {
        settings: &settings,
        config_dir: data_dir,
        request: Default::default(),
        running_profile: None,
        now: now(),
    };
    let ids: Vec<i64> = if which == "all" {
        db.groups()?
            .into_iter()
            .filter(|g| !g.url.is_empty() && !g.archive)
            .map(|g| g.id)
            .collect()
    } else {
        which
            .split(',')
            .map(|s| s.trim().parse::<i64>())
            .collect::<std::result::Result<_, _>>()
            .context("--sub-update takes group ids or all")?
    };
    let mut results = Vec::new();
    let mut failed = false;
    for gid in ids {
        let before = crate::autoselector::snapshot_group(db, gid);
        let mut outcome = throne_sub::refresh(db, &ctx, gid);
        crate::routes_remote::import_subscription_route(
            db,
            &data_dir.join("throne.db"),
            &mut outcome,
            None,
        );
        if outcome.ok() {
            crate::autoselector::after_refresh(db, gid, &before, None);
        }
        log(&outcome);
        failed |= !outcome.ok();
        let mut row = json!({"id": gid});
        if let (Value::Object(r), Value::Object(u)) = (&mut row, update_json(&outcome)) {
            r.extend(u);
        }
        results.push(row);
    }
    // `POST /v1/groups/update`'s answer, as `thronectl --json sub update` prints it.
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({"results": results}))?
    );
    if failed {
        bail!("an update failed");
    }
    Ok(())
}
