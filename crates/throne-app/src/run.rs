//! `--run PROFILE_ID`: runs a saved profile through the engine until interrupted, headless: the core is
//! supervised (restarted with backoff, the profile resumed) as in Throne 1.4.5.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Result, bail};
use throne_engine::{Builder, Built, Engine, Notice, StartOutcome};
use throne_ipc::CoreLaunch;
use throne_proto as pb;

/// Builds from the database at `db_path`, opened per build (the engine calls from any thread).
pub struct DbBuilder {
    pub db_path: PathBuf,
}

impl Builder for DbBuilder {
    fn build(&self, profile_id: i64) -> Built {
        let db = match throne_db::Database::open(&self.db_path) {
            Ok(db) => db,
            Err(e) => return Built::Refused(StartOutcome::BuildFailed(e.to_string())),
        };
        let settings = crate::assemble::settings(&db);
        let profile = match db.profile(profile_id) {
            Ok(Some(p)) => p,
            _ => return Built::Refused(StartOutcome::NotFound),
        };
        if db
            .group(profile.gid)
            .ok()
            .flatten()
            .is_none_or(|g| g.archive)
        {
            return Built::Refused(StartOutcome::GroupUnavailable);
        }
        match crate::assemble::build_profile(&db, &settings, &profile, None, false) {
            Ok(built) => Built::Request(Box::new(pb::LoadConfigReq {
                core_config: Some(built.config.to_string()),
                ..Default::default()
            })),
            Err(e) => Built::Refused(StartOutcome::BuildFailed(e.to_string())),
        }
    }
}

pub async fn run(core: CoreLaunch, db_path: PathBuf, profile_id: i64) -> Result<()> {
    let engine = Engine::new(core, Arc::new(DbBuilder { db_path }), None);
    let mut notices = engine.subscribe();
    tokio::spawn(async move {
        while let Ok(n) = notices.recv().await {
            match n {
                Notice::CoreLog(line) => println!("core: {line}"),
                other => println!("engine: {other:?}"),
            }
        }
    });
    let outcome = engine.start(profile_id).await;
    println!("start: {outcome:?}");
    if outcome != StartOutcome::Started {
        engine.shutdown().await;
        bail!("profile {profile_id} did not start: {outcome:?}");
    }
    tokio::signal::ctrl_c().await?;
    println!("stopping");
    engine.shutdown().await;
    Ok(())
}
