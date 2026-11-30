//! `Engine::TestRunner`'s URL test (`src/engine/tests/TestRunner.cpp`): profiles are tested 100 at a time in a
//! test box of the running core, partial results are polled every 200 ms, and every result is saved with its
//! time. A failure the core puts down to the local network keeps the earlier result.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use throne_engine::Engine;
use throne_proto as pb;

const BATCH_SIZE: usize = 100;

/// `TestRunner::session_`: one URL or exit-IP test at a time, as the core's partial results are shared. The
/// tests after a subscription refresh wait here for the one running (`waitForSession`).
static SESSION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// What a running test shares with whoever started it: the stop request (`stopRequested_`), the profiles done
/// so far (`testProgressed`) and the speed test's live result (`speedTestProgress`). Clones share all three.
#[derive(Default, Clone)]
pub struct Control {
    pub stop: Arc<std::sync::atomic::AtomicBool>,
    pub done: Arc<std::sync::atomic::AtomicUsize>,
    /// The profile under a speed test and the core's latest reading for it.
    pub speed: Arc<Mutex<Option<(i64, pb::SpeedTestResult)>>>,
}

impl Control {
    pub fn stopped(&self) -> bool {
        self.stop.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn request_stop(&self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn progressed(&self) {
        self.done.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn done(&self) -> usize {
        self.done.load(std::sync::atomic::Ordering::SeqCst)
    }
}
const POLL_INTERVAL: Duration = Duration::from_millis(200);
const CORE_DEFAULT_TIMEOUT_MS: i64 = 3000;
const TUNNEL_STARTUP_MS: i64 = 5000;
const TUNNEL_HANDSHAKE_MS: i64 = 10000;
const CORE_MAX_CONCURRENCY: i64 = 100;
const RPC_SLACK_MS: i64 = 30000;

/// `RepositionLater` once a run is over (so rows do not jump while results stream in): groups sorted by a
/// test result, or by traffic after a speed test, place the tested profiles.
fn reposition_tested(
    db: &throne_db::Database,
    tested: &[(i64, Vec<i64>)],
    inputs: &[throne_model::group_order::SortInput],
) {
    for input in inputs {
        if let Err(e) = throne_db::health::notify("reposition", db.reposition(tested, *input)) {
            crate::logbuf::push(&e.to_string());
        }
    }
}

/// Notes a profile in its group's list of tested ones.
fn note_tested(tested: &mut Vec<(i64, Vec<i64>)>, p: &throne_model::Profile) {
    match tested.iter_mut().find(|(gid, _)| *gid == p.gid) {
        Some((_, ids)) => ids.push(p.id),
        None => tested.push((p.gid, vec![p.id])),
    }
}

/// A profile's URL test result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UrlResult {
    Latency(i64),
    Failed(String),
    /// The local network failed; the earlier result was kept.
    Inconclusive,
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// `testRunnerBatchRpcTimeoutMs`.
fn batch_timeout(settings: &throne_model::Settings, tags: usize) -> Duration {
    batch_timeout_with(settings, tags, 0)
}

/// `testRunnerBatchRpcTimeoutMs` with two requests per tag and a DNS tunnel's startup allowance.
pub fn batch_timeout_with(
    settings: &throne_model::Settings,
    tags: usize,
    startup_allowance_ms: i64,
) -> Duration {
    let mut concurrency = settings.test_concurrent;
    if concurrency <= 0 || concurrency >= 500 {
        concurrency = CORE_MAX_CONCURRENCY;
    }
    let timeout = if settings.url_test_timeout_ms > 0 {
        settings.url_test_timeout_ms
    } else {
        CORE_DEFAULT_TIMEOUT_MS
    };
    let rounds = (tags.max(1) as i64 + concurrency - 1) / concurrency;
    let total = rounds
        * (TUNNEL_HANDSHAKE_MS + 2 * timeout + TUNNEL_STARTUP_MS + startup_allowance_ms)
        + RPC_SLACK_MS;
    Duration::from_millis(total.max(0) as u64)
}

/// `runUrlTests`: tests `ids` through the engine's core and saves the results in `db_path`.
pub async fn url_test(
    engine: &Engine,
    db_path: &Path,
    ids: &[i64],
) -> Result<Vec<(i64, UrlResult)>> {
    url_test_cancellable(engine, db_path, ids, &Control::default()).await
}

/// `url_test` that stops before the next batch once `stop` is set (`stopRequested_`).
pub async fn url_test_cancellable(
    engine: &Engine,
    db_path: &Path,
    ids: &[i64],
    ctl: &Control,
) -> Result<Vec<(i64, UrlResult)>> {
    let _session = SESSION.lock().await;
    let db = throne_db::Database::open(db_path)?;
    let settings = crate::assemble::settings(&db);
    let client = engine
        .client(throne_engine::supervisor::CONNECT_TIMEOUT)
        .await
        .context("the core is not running")?;
    let mut profiles = Vec::new();
    for &id in ids {
        if let Some(p) = db.profile(id)? {
            // Auto selectors rank their members; they are never tested themselves.
            if p.profile_type != "autoselector" {
                profiles.push(p);
            }
        }
    }
    let mut out = Vec::new();
    let mut tested = Vec::new();
    for batch in profiles.chunks(BATCH_SIZE) {
        if ctl.stopped() {
            break;
        }
        batch.iter().for_each(|p| note_tested(&mut tested, p));
        let built = match crate::vpn_auth::with_otp(db_path, || {
            crate::assemble::build_test(&db, &settings, batch)
        }) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!("Failed to build test config for batch: {e}");
                continue;
            }
        };
        // Untestable profiles (auto selectors, chains holding one, extra cores) keep their results.
        for (_, why) in &built.untestable {
            crate::logbuf::push(why);
        }
        for (id, why) in &built.skipped {
            db.set_latency(*id, -1, now())?;
            ctl.progressed();
            out.push((*id, UrlResult::Failed(why.clone())));
        }
        // Each custom full config is tested on its own through its default outbound (`fullConfigs`).
        let mut targets: Vec<(pb::TestReq, HashMap<String, i64>, Option<i64>)> = Vec::new();
        for (id, config) in &built.full_configs {
            let req = pb::TestReq {
                config: Some(config.to_string()),
                use_default_outbound: Some(true),
                url: Some(settings.test_latency_url.clone()),
                max_concurrency: Some(settings.test_concurrent as i32),
                test_timeout_ms: Some(settings.url_test_timeout_ms as i32),
                ..Default::default()
            };
            targets.push((req, HashMap::new(), Some(*id)));
        }
        if !built.outbound_tags.is_empty() {
            let mut req = pb::TestReq {
                config: Some(built.config.to_string()),
                outbound_tags: built.outbound_tags.clone(),
                url: Some(settings.test_latency_url.clone()),
                max_concurrency: Some(settings.test_concurrent as i32),
                test_timeout_ms: Some(settings.url_test_timeout_ms as i32),
                ..Default::default()
            };
            // `TestRunner`: the Xray sidecar for tested hops that run on Xray.
            if let Some(xray) = &built.xray {
                req.need_xray = Some(true);
                req.xray_config = Some(xray.to_string());
            }
            req.xray_full_configs = built
                .xray_full_configs
                .iter()
                .map(|c| c.to_string())
                .collect();
            if !built.xray_dns_strategy.is_empty() {
                req.xray_outbound_dns_strategy = Some(built.xray_dns_strategy.clone());
            }
            targets.push((req, built.tag_profiles.clone().into_iter().collect(), None));
        }
        for target in targets {
            run_url_target(&client, db_path, &settings, target, ctl, &mut out).await?;
        }
    }
    reposition_tested(
        &db,
        &tested,
        &[throne_model::group_order::SortInput::TestResult],
    );
    Ok(out)
}

/// `runUrlProbe`: one Test request; results resolve by tag, else to `fallback` (`testRunnerResolveEntID`).
async fn run_url_target(
    client: &throne_ipc::CoreClient,
    db_path: &Path,
    settings: &throne_model::Settings,
    (req, tags, fallback): (pb::TestReq, HashMap<String, i64>, Option<i64>),
    ctl: &Control,
    out: &mut Vec<(i64, UrlResult)>,
) -> Result<()> {
    {
        // Partial results while the test runs; each tag is claimed once.
        let claimed: Arc<Mutex<HashSet<String>>> = Arc::default();
        let counted: Arc<Mutex<HashSet<String>>> = Arc::default();
        let tags: Arc<HashMap<String, i64>> = Arc::new(tags);
        let poller = {
            let (client, claimed, counted, tags, path, ctl) = (
                client.clone(),
                claimed.clone(),
                counted.clone(),
                tags.clone(),
                db_path.to_owned(),
                ctl.clone(),
            );
            tokio::spawn(async move {
                let Ok(db) = throne_db::Database::open(&path) else {
                    return;
                };
                loop {
                    tokio::time::sleep(POLL_INTERVAL).await;
                    let Ok(resp) = client.query_url_test(&pb::EmptyReq {}).await else {
                        continue;
                    };
                    for r in &resp.results {
                        count(&ctl, &counted, r.outbound_tag());
                        // Only the final reply tells a failed profile from a failed local network.
                        if !r.error().is_empty() {
                            continue;
                        }
                        let Some(id) = tags.get(r.outbound_tag()).copied().or(fallback) else {
                            continue;
                        };
                        if claimed
                            .lock()
                            .map(|mut c| c.insert(r.outbound_tag().to_owned()))
                            .unwrap_or(false)
                        {
                            let _ = db.set_latency(id, i64::from(r.latency_ms()), now());
                        }
                    }
                }
            })
        };
        let result = client
            .call::<_, pb::TestResp>(
                "Test",
                &req,
                batch_timeout(settings, req.outbound_tags.len()),
            )
            .await;
        poller.abort();
        let resp = match result {
            Ok(r) => r,
            Err(e) => {
                let context = crate::geo_assets::context_name(db_path, fallback.unwrap_or(-1));
                if !crate::geo_assets::report_probe_failure(&e.to_string(), &context) {
                    tracing::warn!("URL test failed: {e}");
                }
                return Ok(());
            }
        };
        let db = throne_db::Database::open(db_path)?;
        for r in &resp.results {
            let Some(id) = tags.get(r.outbound_tag()).copied().or(fallback) else {
                tracing::warn!("Something is very wrong, the subject ent cannot be found!");
                continue;
            };
            let error = r.error();
            if error.contains("test aborted") || error.contains("context canceled") {
                continue;
            }
            count(ctl, &counted, r.outbound_tag());
            let fresh = claimed
                .lock()
                .map(|mut c| c.insert(r.outbound_tag().to_owned()))
                .unwrap_or(false);
            let result = if error.is_empty() {
                UrlResult::Latency(i64::from(r.latency_ms()))
            } else if r.inconclusive() {
                UrlResult::Inconclusive
            } else {
                UrlResult::Failed(error.to_owned())
            };
            if fresh {
                match &result {
                    UrlResult::Latency(ms) => db.set_latency(id, *ms, now())?,
                    UrlResult::Failed(_) => db.set_latency(id, -1, now())?,
                    UrlResult::Inconclusive => {}
                }
            }
            out.push((id, result));
        }
    }
    Ok(())
}

/// `runIpProbe`: each profile's exit IP and country through the exit lookup provider; an error clears them.
pub async fn ip_test_cancellable(
    engine: &Engine,
    db_path: &Path,
    ids: &[i64],
    ctl: &Control,
) -> Result<usize> {
    let _session = SESSION.lock().await;
    let db = throne_db::Database::open(db_path)?;
    let settings = crate::assemble::settings(&db);
    let provider = db
        .setting("exit_lookup_provider")?
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| "auto".into());
    let client = engine
        .client(throne_engine::supervisor::CONNECT_TIMEOUT)
        .await
        .context("the core is not running")?;
    let mut profiles = Vec::new();
    for &id in ids {
        if let Some(p) = db.profile(id)?
            && p.profile_type != "autoselector"
        {
            profiles.push(p);
        }
    }
    let mut tested = 0;
    let mut tested_ids = Vec::new();
    for batch in profiles.chunks(BATCH_SIZE) {
        if ctl.stopped() {
            break;
        }
        batch.iter().for_each(|p| note_tested(&mut tested_ids, p));
        let built = match crate::vpn_auth::with_otp(db_path, || {
            crate::assemble::build_test(&db, &settings, batch)
        }) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!("Failed to build test config for batch: {e}");
                continue;
            }
        };
        // Each custom full config on its own, through its default outbound.
        for (id, config) in &built.full_configs {
            let req = pb::IpTestRequest {
                config: Some(config.to_string()),
                use_default_outbound: Some(true),
                max_concurrency: Some(settings.test_concurrent as i32),
                test_timeout_ms: Some(settings.url_test_timeout_ms as i32),
                provider: Some(provider.clone()),
                ..Default::default()
            };
            match client
                .call::<_, pb::IpTestResp>("IPTest", &req, batch_timeout(&settings, 1))
                .await
            {
                Ok(resp) => {
                    for r in resp.results.iter().filter(|r| !is_aborted(r.error())) {
                        if r.error().is_empty() {
                            db.set_exit_ip(*id, r.ip(), r.country_code())?;
                        } else {
                            db.set_exit_ip(*id, "", "")?;
                        }
                        tested += 1;
                        ctl.progressed();
                    }
                }
                Err(e) => tracing::warn!("Exit IP test failed: {e}"),
            }
        }
        if built.outbound_tags.is_empty() {
            continue;
        }
        let mut req = pb::IpTestRequest {
            config: Some(built.config.to_string()),
            outbound_tags: built.outbound_tags.clone(),
            max_concurrency: Some(settings.test_concurrent as i32),
            test_timeout_ms: Some(settings.url_test_timeout_ms as i32),
            provider: Some(provider.clone()),
            ..Default::default()
        };
        if let Some(xray) = &built.xray {
            req.need_xray = Some(true);
            req.xray_config = Some(xray.to_string());
        }
        req.xray_full_configs = built
            .xray_full_configs
            .iter()
            .map(|c| c.to_string())
            .collect();
        if !built.xray_dns_strategy.is_empty() {
            req.xray_outbound_dns_strategy = Some(built.xray_dns_strategy.clone());
        }
        let claimed: Arc<Mutex<HashSet<String>>> = Arc::default();
        let counted: Arc<Mutex<HashSet<String>>> = Arc::default();
        let tags: Arc<HashMap<String, i64>> =
            Arc::new(built.tag_profiles.clone().into_iter().collect());
        let apply = |db: &throne_db::Database, r: &pb::IpTestRes, id: i64| {
            if r.error().is_empty() {
                let _ = db.set_exit_ip(id, r.ip(), r.country_code());
            } else {
                tracing::info!("Exit IP test error: {}", r.error());
                let _ = db.set_exit_ip(id, "", "");
            }
        };
        let poller = {
            let (client, claimed, counted, tags, path, ctl) = (
                client.clone(),
                claimed.clone(),
                counted.clone(),
                tags.clone(),
                db_path.to_owned(),
                ctl.clone(),
            );
            tokio::spawn(async move {
                let Ok(db) = throne_db::Database::open(&path) else {
                    return;
                };
                loop {
                    tokio::time::sleep(POLL_INTERVAL).await;
                    let Ok(resp) = client.query_ip_test(&pb::EmptyReq {}).await else {
                        continue;
                    };
                    for r in &resp.results {
                        count(&ctl, &counted, r.outbound_tag());
                        if is_aborted(r.error()) {
                            continue;
                        }
                        let Some(&id) = tags.get(r.outbound_tag()) else {
                            continue;
                        };
                        if claimed
                            .lock()
                            .map(|mut c| c.insert(r.outbound_tag().to_owned()))
                            .unwrap_or(false)
                        {
                            apply(&db, r, id);
                        }
                    }
                }
            })
        };
        let result = client
            .call::<_, pb::IpTestResp>(
                "IPTest",
                &req,
                batch_timeout(&settings, built.outbound_tags.len()),
            )
            .await;
        poller.abort();
        let resp = match result {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("Exit IP test failed: {e}");
                continue;
            }
        };
        for r in &resp.results {
            let Some(&id) = tags.get(r.outbound_tag()) else {
                tracing::warn!("Something is very wrong, the subject ent cannot be found!");
                continue;
            };
            if is_aborted(r.error()) {
                continue;
            }
            count(ctl, &counted, r.outbound_tag());
            if claimed
                .lock()
                .map(|mut c| c.insert(r.outbound_tag().to_owned()))
                .unwrap_or(false)
            {
                apply(&db, r, id);
                tested += 1;
            }
        }
    }
    reposition_tested(
        &db,
        &tested_ids,
        &[throne_model::group_order::SortInput::TestResult],
    );
    Ok(tested)
}

/// `testProgressed`, once per tag of a batch: a polled failure counts as soon as it shows.
fn count(ctl: &Control, counted: &Mutex<HashSet<String>>, tag: &str) {
    if counted
        .lock()
        .map(|mut c| c.insert(tag.to_owned()))
        .unwrap_or(false)
    {
        ctl.progressed();
    }
}

/// `testRunnerIsTestAborted`.
fn is_aborted(error: &str) -> bool {
    error.contains("test aborted") || error.contains("context canceled")
}

/// `testRunnerSpeedRpcTimeoutMs`.
fn speed_timeout(req: &pb::SpeedTestRequest) -> Duration {
    let simple = req.simple_download();
    let phase = if req.timeout_ms() > 0 {
        i64::from(req.timeout_ms())
    } else if simple {
        CORE_DEFAULT_TIMEOUT_MS
    } else {
        5000
    };
    let mut total = 20000;
    if simple {
        total += phase;
    } else {
        total += 8000 + 4000;
        if req.test_download() {
            total += phase;
        }
        if req.test_upload() {
            total += phase;
        }
    }
    Duration::from_millis(total as u64)
}

/// `runSpeedTests`: one profile at a time; a failure stores N/A, and the bytes the test moved are credited
/// to the profile (and to the "Speedtest" app in the statistics).
pub async fn speed_test_cancellable(
    engine: &Engine,
    db_path: &Path,
    ids: &[i64],
    ctl: &Control,
) -> Result<usize> {
    let mut db = throne_db::Database::open(db_path)?;
    let settings = crate::assemble::settings(&db);
    let (mode, timeout_ms, simple_url) = speed_settings(&db)?;
    let client = engine
        .client(throne_engine::supervisor::CONNECT_TIMEOUT)
        .await
        .context("the core is not running")?;
    let stats_path = db_path.with_file_name("throne_stats.db");
    let mut tested = 0;
    let mut tested_ids = Vec::new();
    for &id in ids {
        if ctl.stopped() {
            break;
        }
        let Some(profile) = db.profile(id)? else {
            continue;
        };
        if profile.profile_type == "autoselector" {
            continue;
        }
        note_tested(&mut tested_ids, &profile);
        ctl.progressed();
        let built = match crate::vpn_auth::with_otp(db_path, || {
            crate::assemble::build_test(&db, &settings, std::slice::from_ref(&profile))
        }) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!("Failed to build batch test config: {e}");
                continue;
            }
        };
        // A custom full config is tested through its own default outbound.
        let (config, outbound_tags, use_default) = match built.full_configs.first() {
            Some((_, full)) => (full.to_string(), Vec::new(), true),
            None if built.outbound_tags.is_empty() => continue,
            None => (built.config.to_string(), built.outbound_tags.clone(), false),
        };
        let mut req = pb::SpeedTestRequest {
            config: Some(config),
            outbound_tags,
            use_default_outbound: Some(use_default),
            ..speed_request(mode, timeout_ms, &simple_url)
        };
        if let Some(xray) = &built.xray {
            req.need_xray = Some(true);
            req.xray_config = Some(xray.to_string());
        }
        req.xray_full_configs = built
            .xray_full_configs
            .iter()
            .map(|c| c.to_string())
            .collect();
        if !built.xray_dns_strategy.is_empty() {
            req.xray_outbound_dns_strategy = Some(built.xray_dns_strategy.clone());
        }
        tested += run_speed_probe(&client, &mut db, &stats_path, &req, id, ctl).await?;
    }
    // A speed test also credits the traffic it moved.
    reposition_tested(
        &db,
        &tested_ids,
        &[
            throne_model::group_order::SortInput::TestResult,
            throne_model::group_order::SortInput::Traffic,
        ],
    );
    Ok(tested)
}

/// `speed_test_mode` (FULL, DL, UL, SIMPLEDL; anything else, the removed "only country", is FULL),
/// `speed_test_timeout_ms` and `simple_dl_url`.
fn speed_settings(db: &throne_db::Database) -> Result<(i64, i64, String)> {
    let raw_int = |k: &str, d: i64| -> i64 {
        db.setting(k)
            .ok()
            .flatten()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .unwrap_or(d)
    };
    let mode = match raw_int("speed_test_mode", 0) {
        m @ 0..=3 => m,
        _ => 0,
    };
    let simple_url = db
        .setting("simple_dl_url")?
        .unwrap_or_else(|| "http://cachefly.cachefly.net/5mb.test".into());
    Ok((mode, raw_int("speed_test_timeout_ms", 5000), simple_url))
}

/// `runSpeedProbe` and `pollSpeedTest` for one request: the reading polled for the data view, the traffic
/// credited to `id` (and the "Speedtest" app), the speeds stored; the number of profiles measured.
async fn run_speed_probe(
    client: &throne_ipc::CoreClient,
    db: &mut throne_db::Database,
    stats_path: &Path,
    req: &pb::SpeedTestRequest,
    id: i64,
    ctl: &Control,
) -> Result<usize> {
    let mut tested = 0;
    let timeout = speed_timeout(req);
    // `pollSpeedTest`: the reading so far, for the data view.
    let poller = {
        let (client, ctl) = (client.clone(), ctl.clone());
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(POLL_INTERVAL).await;
                if let Ok(r) = client.query_speed_test(&pb::EmptyReq {}).await
                    && r.is_running()
                    && let Some(result) = r.result
                    && let Ok(mut s) = ctl.speed.lock()
                {
                    *s = Some((id, result));
                }
            }
        })
    };
    let result = client
        .call::<_, pb::SpeedTestResponse>("SpeedTest", req, timeout)
        .await;
    poller.abort();
    let resp = match result {
        Ok(r) => r,
        Err(e) => {
            let _ = client.stop_test(&pb::EmptyReq {}).await;
            tracing::warn!("Speed test failed: {e}");
            return Ok(0);
        }
    };
    for r in &resp.results {
        // `creditTraffic`.
        let (up, down) = (r.ul_bytes(), r.dl_bytes());
        if up > 0 || down > 0 {
            let _ = db.add_profile_traffic(&[(id, up, down)]);
            if let Ok(mut stats) = throne_db::stats::StatsDb::open(stats_path) {
                let bucket = throne_db::stats::align_minute(now());
                let _ = stats.add_config_minute(bucket, &[(id, up, down)]);
                let _ = stats.add_app_minute(bucket, "Speedtest", up, down);
            }
        }
        let error = r.error();
        // A stop during the server lookup comes back with neither an error nor a speed.
        let measured = !error.is_empty() || !r.dl_speed().is_empty() || !r.ul_speed().is_empty();
        if r.cancelled() || is_aborted(error) || !measured {
            continue;
        }
        let (dl, ul) = if error.is_empty() {
            (r.dl_speed(), r.ul_speed())
        } else {
            tracing::info!("speed test error: {error}");
            ("N/A", "N/A")
        };
        db.set_speed(id, dl, ul)?;
        tested += 1;
    }
    Ok(tested)
}

/// The speed test request fields every probe shares.
fn speed_request(mode: i64, timeout_ms: i64, simple_url: &str) -> pb::SpeedTestRequest {
    pb::SpeedTestRequest {
        test_download: Some(mode == 0 || mode == 1),
        test_upload: Some(mode == 0 || mode == 2),
        simple_download: Some(mode == 3),
        simple_download_addr: Some(simple_url.to_owned()),
        timeout_ms: Some(timeout_ms as i32),
        ..Default::default()
    }
}

/// `runSpeedTests` on the running connection (`testCurrent`): no config, the running profile credited.
pub async fn speed_test_current(engine: &Engine, db_path: &Path, ctl: &Control) -> Result<usize> {
    let mut db = throne_db::Database::open(db_path)?;
    let (mode, timeout_ms, simple_url) = speed_settings(&db)?;
    let Some(id) = engine.running_profile().await else {
        anyhow::bail!("no profile is running");
    };
    let client = engine
        .client(throne_engine::supervisor::CONNECT_TIMEOUT)
        .await
        .context("the core is not running")?;
    let req = pb::SpeedTestRequest {
        test_current: Some(true),
        ..speed_request(mode, timeout_ms, &simple_url)
    };
    ctl.progressed();
    let stats_path = db_path.with_file_name("throne_stats.db");
    // `testingCurrent_`: a stop meanwhile ends the test first.
    engine.set_testing_current(true);
    let tested = run_speed_probe(&client, &mut db, &stats_path, &req, id, ctl).await;
    engine.set_testing_current(false);
    let tested = tested?;
    if let Ok(Some(p)) = db.profile(id) {
        let mut ids = Vec::new();
        note_tested(&mut ids, &p);
        reposition_tested(
            &db,
            &ids,
            &[
                throne_model::group_order::SortInput::TestResult,
                throne_model::group_order::SortInput::Traffic,
            ],
        );
    }
    Ok(tested)
}
