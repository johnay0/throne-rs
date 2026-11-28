//! `--run PROFILE_ID`: runs a saved profile through the engine until interrupted, headless: the core is
//! supervised (restarted with backoff, the profile resumed) as in Throne 1.4.5.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Result, bail};
use throne_engine::{Builder, Built, Engine, Notice, ProxyTarget, StartOutcome};
use throne_ipc::CoreLaunch;

/// Builds from the database at `db_path`, opened per build (the engine calls from any thread).
pub struct DbBuilder {
    pub db_path: PathBuf,
}

impl Builder for DbBuilder {
    fn build(&self, profile_id: i64, tun: bool) -> Built {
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
        match crate::assemble::build_profile(&db, &settings, &profile, None, tun) {
            Ok(built) => {
                // The sing-box config, plus the Xray sidecar's when a hop runs on Xray.
                let mut req = crate::assemble::load_request(&built);
                req.tun_ipv4_cidr = Some(built.tun_ipv4_cidr);
                Built::Request(Box::new(req))
            }
            Err(e) => Built::Refused(StartOutcome::BuildFailed(e.to_string())),
        }
    }

    fn proxy_target(&self) -> Option<ProxyTarget> {
        let db = throne_db::Database::open(&self.db_path).ok()?;
        let s = crate::assemble::settings(&db);
        if s.disable_mixed_inbound {
            return None;
        }
        // InboundConnectHost: the wildcard addresses are reached through loopback.
        let host = match s.inbound_address.trim() {
            "" | "0.0.0.0" | "::" => "127.0.0.1".to_owned(),
            a => a.to_owned(),
        };
        let format = db
            .setting("proxy_scheme")
            .ok()
            .flatten()
            .unwrap_or_else(|| "{ip}:{port}".into());
        Some(ProxyTarget {
            host,
            port: u16::try_from(s.inbound_socks_port).unwrap_or(2080),
            windows_format: format,
        })
    }
}

pub async fn run(
    core: CoreLaunch,
    db_path: PathBuf,
    profile_id: i64,
    system_proxy: bool,
    tun: bool,
) -> Result<()> {
    let engine = Engine::new(core, Arc::new(DbBuilder { db_path }), None);
    if system_proxy && !engine.set_system_proxy(true).await {
        bail!("the system proxy needs the mixed inbound");
    }
    let mut notices = engine.subscribe();
    tokio::spawn(async move {
        while let Ok(n) = notices.recv().await {
            match n {
                Notice::CoreLog(line) => println!("core: {line}"),
                other => println!("engine: {other:?}"),
            }
        }
    });
    if tun {
        // The privilege probe answers once the core connects.
        let _ = engine
            .client(throne_engine::supervisor::CONNECT_TIMEOUT)
            .await;
        if engine.set_tun(true).await.is_err() {
            engine.shutdown().await;
            bail!("Tun mode needs the core to have privileges: run Throne --grant-core once");
        }
    }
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
