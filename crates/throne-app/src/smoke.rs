//! `--smoke LINK`: a headless end-to-end check of link import → config → core.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use throne_ipc::CoreLaunch;
use throne_proto as pb;

pub async fn run(core: CoreLaunch, db: throne_db::Database, link: &str) -> Result<()> {
    let outbound = throne_model::parse_link(link).context("parse link")?;
    let settings = crate::assemble::settings(&db);
    // The link is not saved: build it as a profile of a plain group under the active routing profile.
    let route = db.route_profile(settings.current_route_id)?;
    let built = throne_config::build(&throne_config::BuildInput {
        settings: &settings,
        outbound: &outbound,
        group: &throne_model::Group::default(),
        route: route.as_ref(),
        tun: false,
        host: throne_config::Host::detect(),
        lookup: &|id| {
            let target = db.profile(id).ok().flatten()?;
            Some((
                target.outbound,
                db.group(target.gid).ok().flatten().unwrap_or_default(),
            ))
        },
    })
    .context("build config")?;
    let config = built.config;
    println!("config: {config}");

    let mut running = throne_ipc::launch(&core)
        .await
        .with_context(|| format!("launch {}", core.core_path.display()))?;
    tokio::spawn({
        let mut logs =
            std::mem::replace(&mut running.logs, tokio::sync::mpsc::unbounded_channel().1);
        async move {
            while let Some(line) = logs.recv().await {
                println!("core: {}", line.text);
            }
        }
    });
    let client = &running.client;
    let privileged = client.is_privileged(&pb::EmptyReq {}).await?;
    println!(
        "core pid {} privileged={} detail={:?}",
        privileged.core_pid(),
        privileged.has_privilege(),
        privileged.detail()
    );

    let req = pb::LoadConfigReq {
        core_config: Some(config.to_string()),
        ..Default::default()
    };
    let check = client.check_config(&req).await?;
    if !check.error().is_empty() {
        bail!("CheckConfig: {}", check.error());
    }
    println!("CheckConfig: ok");
    let started = client.start(&req).await?;
    if !started.error().is_empty() {
        bail!("Start: {}", started.error());
    }
    println!(
        "Start: ok, listening on {}:{}",
        settings.inbound_address, settings.inbound_socks_port
    );
    // THRONE_SMOKE_HOLD=N keeps the proxy up for N seconds so traffic can be pushed through it.
    let hold = std::env::var("THRONE_SMOKE_HOLD")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    tokio::time::sleep(Duration::from_secs(hold)).await;
    let count = client.query_connection_count(&pb::EmptyReq {}).await?;
    println!("connections tcp={} udp={}", count.tcp(), count.udp());
    let stopped = client.stop(&pb::EmptyReq {}).await?;
    if !stopped.error().is_empty() {
        bail!("Stop: {}", stopped.error());
    }
    println!("Stop: ok");
    running.process.kill().await.ok();
    Ok(())
}
