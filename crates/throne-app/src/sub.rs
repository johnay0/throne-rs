//! `--sub-add` / `--sub-update`: subscription groups, headless, answering like the Throne API's
//! `POST /v1/groups` and `POST /v1/groups/{id}/update` (`src/api/remote/RouterManage.cpp`).

use std::path::Path;

use anyhow::{Context as _, Result, bail};
use serde_json::{Value, json};
use throne_db::Database;
use throne_sub::{Context, UpdateOutcome};

use crate::paths::Args;

/// A core started on first need, for `IsValid` ("remove invalid"); the tests after a refresh need the running
/// app and are not run here.
struct Checks {
    core: throne_ipc::CoreLaunch,
    db_path: std::path::PathBuf,
    started: std::cell::OnceCell<Option<(tokio::runtime::Runtime, throne_engine::Engine)>>,
}

impl Checks {
    fn new(core: &throne_ipc::CoreLaunch, data_dir: &Path) -> Self {
        Self {
            core: core.clone(),
            db_path: data_dir.join("throne.db"),
            started: std::cell::OnceCell::new(),
        }
    }

    fn invalid(
        &self,
        profiles: &[throne_model::Profile],
    ) -> Option<std::collections::HashSet<i64>> {
        let (rt, engine) = self
            .started
            .get_or_init(|| {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .worker_threads(2)
                    .build()
                    .ok()?;
                let engine = {
                    let _entered = rt.enter();
                    throne_engine::Engine::new(
                        self.core.clone(),
                        std::sync::Arc::new(crate::run::DbBuilder::new(self.db_path.clone())),
                        None,
                    )
                };
                Some((rt, engine))
            })
            .as_ref()?;
        rt.block_on(crate::subpost::invalid_profiles(
            engine,
            &self.db_path,
            profiles,
        ))
    }

    fn stop(self) {
        if let Some(Some((rt, engine))) = self.started.into_inner() {
            rt.block_on(engine.shutdown());
        }
    }
}

/// The tests a refresh asks for, which `--sub-update` leaves to the running app.
fn note_post(o: &UpdateOutcome) {
    if o.ok() && !o.post.is_empty() {
        eprintln!("The tests after the update need the running app; they were not run.");
    }
}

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

pub fn add(
    db: &mut Database,
    data_dir: &Path,
    core: &throne_ipc::CoreLaunch,
    url: &str,
    args: &Args,
) -> Result<()> {
    let settings = db.settings()?;
    let checks = Checks::new(core, data_dir);
    let validator = |p: &[throne_model::Profile]| checks.invalid(p);
    let ctx = Context {
        settings: &settings,
        config_dir: data_dir,
        request: Default::default(),
        running_profile: None,
        allow_stopping_active_profile: false,
        now: now(),
        validator: Some(&validator),
        country_tester: true,
        log: None,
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
        crate::routes_remote::import_subscription_route(
            db,
            &data_dir.join("throne.db"),
            o,
            None,
            false,
        );
        log(o);
        note_post(o);
    }
    checks.stop();
    let report = json!({
        "group": group_json(db, gid)?,
        "update": outcome.as_ref().map_or(Value::Null, update_json),
    });
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

pub fn update(
    db: &mut Database,
    data_dir: &Path,
    core: &throne_ipc::CoreLaunch,
    which: &str,
) -> Result<()> {
    let settings = db.settings()?;
    let checks = Checks::new(core, data_dir);
    let validator = |p: &[throne_model::Profile]| checks.invalid(p);
    let ctx = Context {
        settings: &settings,
        config_dir: data_dir,
        request: Default::default(),
        running_profile: None,
        allow_stopping_active_profile: false,
        now: now(),
        validator: Some(&validator),
        country_tester: true,
        log: None,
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
            false,
        );
        if outcome.ok() {
            crate::autoselector::after_refresh(db, gid, &before, None);
        }
        log(&outcome);
        note_post(&outcome);
        failed |= !outcome.ok();
        let mut row = json!({"id": gid});
        if let (Value::Object(r), Value::Object(u)) = (&mut row, update_json(&outcome)) {
            r.extend(u);
        }
        results.push(row);
    }
    checks.stop();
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
