//! `--smoke LINK|profile:<id>`: a headless end-to-end check of link import → config → core.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use throne_ipc::CoreLaunch;
use throne_proto as pb;

/// `LINK` is built as an unsaved profile; `profile:<id>` starts a saved one (chains, group proxies…).
pub async fn run(core: CoreLaunch, db: throne_db::Database, link: &str) -> Result<()> {
    let settings = crate::assemble::settings(&db);
    let built = if let Some(id) = link.strip_prefix("profile:") {
        let id: i64 = id.parse().context("profile id")?;
        let profile = db
            .profile(id)?
            .with_context(|| format!("no profile {id}"))?;
        crate::assemble::build_profile(&db, &settings, &profile, None, false)
            .context("build config")?
    } else {
        let outbound = throne_model::parse_link(link).context("parse link")?;
        // The link is not saved: build it as a profile of a plain group under the active routing profile.
        let route = db.route_profile(settings.current_route_id)?;
        throne_config::build(&throne_config::BuildInput {
            settings: &settings,
            profile_id: -1,
            profile_name: outbound.name(),
            outbound: &outbound,
            group: &throne_model::Group::default(),
            groups: &[],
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
        .context("build config")?
    };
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

/// `--url-test ID[,ID…]`: one test box for the batch and the core's `Test` RPC, as `TestRunner::runUrlProbe` does.
pub async fn url_test(core: CoreLaunch, db: throne_db::Database, ids: &[i64]) -> Result<()> {
    let settings = crate::assemble::settings(&db);
    let mut profiles = Vec::new();
    for &id in ids {
        profiles.push(
            db.profile(id)?
                .with_context(|| format!("no profile {id}"))?,
        );
    }
    let built =
        crate::assemble::build_test(&db, &settings, &profiles).context("build test config")?;
    for (id, why) in &built.skipped {
        println!("profile {id}: skipped: {why}");
    }
    let running = throne_ipc::launch(&core)
        .await
        .with_context(|| format!("launch {}", core.core_path.display()))?;
    let req = pb::TestReq {
        config: Some(built.config.to_string()),
        outbound_tags: built.outbound_tags.clone(),
        url: Some(settings.test_latency_url.clone()),
        max_concurrency: Some(settings.test_concurrent as i32),
        test_timeout_ms: Some(settings.url_test_timeout_ms as i32),
        ..Default::default()
    };
    let resp = running.client.test(&req).await?;
    for r in &resp.results {
        let id = built
            .tag_profiles
            .get(r.outbound_tag())
            .copied()
            .unwrap_or(-1);
        if r.error().is_empty() {
            println!("profile {id} ({}): {} ms", r.outbound_tag(), r.latency_ms());
        } else {
            println!(
                "profile {id} ({}): failed: {}{}",
                r.outbound_tag(),
                r.error(),
                if r.inconclusive() {
                    " (inconclusive)"
                } else {
                    ""
                }
            );
        }
    }
    Ok(())
}
