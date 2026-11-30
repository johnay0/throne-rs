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

/// `testRunnerBatchRpcTimeoutMs` with two requests per tag (a URL test) and a DNS tunnel's startup allowance.
pub fn batch_timeout_with(
    settings: &throne_model::Settings,
    tags: usize,
    startup_allowance_ms: i64,
) -> Duration {
    rpc_timeout(settings, tags, 2, startup_allowance_ms)
}

/// `testRunnerBatchRpcTimeoutMs`.
fn rpc_timeout(
    settings: &throne_model::Settings,
    tags: usize,
    requests_per_tag: i64,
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
        * (TUNNEL_HANDSHAKE_MS
            + requests_per_tag * timeout
            + TUNNEL_STARTUP_MS
            + startup_allowance_ms)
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
                crate::logbuf::show(&format!(
                    "{}{e}",
                    crate::i18n::tr("Failed to build test config for batch: ")
                ));
                continue;
            }
        };
        let by_id: HashMap<i64, &throne_model::Profile> = batch.iter().map(|p| (p.id, p)).collect();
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
        let mut targets: Vec<UrlTarget> = Vec::new();
        for (id, config) in &built.full_configs {
            let req = pb::TestReq {
                config: Some(config.to_string()),
                use_default_outbound: Some(true),
                url: Some(settings.test_latency_url.clone()),
                max_concurrency: Some(settings.test_concurrent as i32),
                test_timeout_ms: Some(settings.url_test_timeout_ms as i32),
                ..Default::default()
            };
            targets.push(UrlTarget {
                req,
                tags: HashMap::new(),
                fallback: Some(*id),
                vpn: HashSet::new(),
                allowance_ms: startup_allowance_ms(&db, by_id.get(id).copied()),
            });
        }
        if !built.outbound_tags.is_empty() {
            let tags: HashMap<String, i64> = built.tag_profiles.clone().into_iter().collect();
            // The test box dies with the request, so the tunnels' verdict is asked for up front.
            let vpn: HashSet<i64> = tags
                .values()
                .filter(|id| by_id.get(id).is_some_and(|p| is_vpn_profile(p)))
                .copied()
                .collect();
            let mut vpn_endpoint_tags: Vec<String> = tags
                .iter()
                .filter(|(_, id)| vpn.contains(id))
                .map(|(tag, _)| tag.clone())
                .collect();
            vpn_endpoint_tags.sort();
            let mut req = pb::TestReq {
                config: Some(built.config.to_string()),
                outbound_tags: built.outbound_tags.clone(),
                url: Some(settings.test_latency_url.clone()),
                max_concurrency: Some(settings.test_concurrent as i32),
                test_timeout_ms: Some(settings.url_test_timeout_ms as i32),
                vpn_endpoint_tags,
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
            let allowance_ms =
                startup_allowance_ms(&db, tags.values().filter_map(|id| by_id.get(id).copied()));
            targets.push(UrlTarget {
                req,
                tags,
                fallback: None,
                vpn,
                allowance_ms,
            });
        }
        if targets.is_empty() {
            continue;
        }
        for target in targets {
            if ctl.stopped() {
                crate::logbuf::show(&crate::i18n::tr("Profile test aborted"));
                continue;
            }
            run_url_target(&client, db_path, &settings, target, ctl, &mut out).await?;
        }
        crate::logbuf::show("URL test for batch done.");
    }
    reposition_tested(
        &db,
        &tested,
        &[throne_model::group_order::SortInput::TestResult],
    );
    Ok(out)
}

/// One Test request of a URL test batch (`Target`).
struct UrlTarget {
    req: pb::TestReq,
    /// Tag → profile id (`tag2entID`).
    tags: HashMap<String, i64>,
    /// The profile a full config tests (`entID`).
    fallback: Option<i64>,
    /// The OpenVPN/OpenConnect profiles among `tags`, whose connected tunnel counts when the probe fails.
    vpn: HashSet<i64>,
    /// `testRunnerStartupAllowanceMs`.
    allowance_ms: i64,
}

/// `runUrlProbe`: one Test request; results resolve by tag, else to `fallback` (`testRunnerResolveEntID`).
async fn run_url_target(
    client: &throne_ipc::CoreClient,
    db_path: &Path,
    settings: &throne_model::Settings,
    target: UrlTarget,
    ctl: &Control,
    out: &mut Vec<(i64, UrlResult)>,
) -> Result<()> {
    let UrlTarget {
        req,
        tags,
        fallback,
        vpn,
        allowance_ms,
    } = target;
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
                batch_timeout_with(settings, req.outbound_tags.len(), allowance_ms),
            )
            .await;
        poller.abort();
        let resp = match result {
            Ok(r) => r,
            Err(e) => {
                probe_failure(
                    db_path,
                    fallback.unwrap_or(-1),
                    "URL test failed: %1",
                    &e.to_string(),
                );
                return Ok(());
            }
        };
        let connected: HashMap<&str, bool> = resp
            .vpn_status
            .iter()
            .map(|s| (s.tag(), s.connected()))
            .collect();
        let db = throne_db::Database::open(db_path)?;
        for r in &resp.results {
            let Some(id) = tags.get(r.outbound_tag()).copied().or(fallback) else {
                crate::logbuf::show(&crate::i18n::tr(
                    "Something is very wrong, the subject ent cannot be found!",
                ));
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
            } else if vpn.contains(&id) && connected.get(r.outbound_tag()).copied().unwrap_or(false)
            {
                // The tunnel came up, though the probe through it failed.
                UrlResult::Latency(crate::chain_hops::LATENCY_CONNECT_ONLY)
            } else if r.inconclusive() {
                UrlResult::Inconclusive
            } else {
                if fresh {
                    profile_error(
                        db.profile(id).ok().flatten().as_ref(),
                        "[%1] test error: %2",
                        error,
                    );
                }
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

/// `%n profile(s) could not be tested because the network was unavailable. …`.
fn inconclusive_text(n: usize) -> String {
    crate::i18n::tr("%n profile(s) could not be tested because the network was unavailable. Their earlier results were kept.")
        .replace("%n", &n.to_string())
}

type InconclusiveHook = Box<dyn Fn(&[i64]) + Send + Sync>;

fn inconclusive_hook() -> &'static std::sync::OnceLock<InconclusiveHook> {
    static HOOK: std::sync::OnceLock<InconclusiveHook> = std::sync::OnceLock::new();
    &HOOK
}

/// `TestPolicy::testsInconclusive` in the window: `f` gets the profiles a URL test could not judge, whoever
/// started the test.
pub fn set_inconclusive_hook(f: impl Fn(&[i64]) + Send + Sync + 'static) {
    let _ = inconclusive_hook().set(Box::new(f));
}

/// `runLatencyGroup`'s tail for a URL test of `ids` that ended with `results` (`stopped` when it was stopped),
/// whoever started it: groups with "Auto clear unavailable profiles" lose the tested profiles found unavailable
/// (`RemoveUnavailable`, the running profile kept), the profiles the network kept from a verdict are reported,
/// and the end is logged; the window asks about the inconclusive ones (`testsInconclusive`).
pub async fn end_url_session(
    engine: &Engine,
    db_path: &Path,
    ids: &[i64],
    results: &[(i64, UrlResult)],
    stopped: bool,
) {
    let mut inconclusive: Vec<i64> = Vec::new();
    for (id, r) in results {
        if *r == UrlResult::Inconclusive && !inconclusive.contains(id) {
            inconclusive.push(*id);
        }
    }
    let running = engine.running_profile().await;
    if !stopped && let Ok(mut db) = throne_db::Database::open(db_path) {
        let clearing: HashSet<i64> = db
            .groups()
            .unwrap_or_default()
            .into_iter()
            .filter(|g| g.auto_clear_unavailable)
            .map(|g| g.id)
            .collect();
        let clearable: Vec<throne_model::Profile> = ids
            .iter()
            .filter(|id| !inconclusive.contains(id))
            .filter_map(|id| db.profile(*id).ok().flatten())
            .filter(|p| p.profile_type != "autoselector" && clearing.contains(&p.gid))
            .collect();
        if !clearable.is_empty() {
            crate::logbuf::show("URL test finished, clearing unavailable profiles...");
            // `IsUnavailable`.
            let doomed: Vec<i64> = clearable
                .iter()
                .filter(|p| {
                    p.latency < 0
                        && p.latency != crate::chain_hops::LATENCY_CONNECT_ONLY
                        && Some(p.id) != running
                })
                .map(|p| p.id)
                .collect();
            if !doomed.is_empty() {
                if let Err(e) =
                    throne_db::health::notify("delete_profiles", db.delete_profiles(&doomed))
                {
                    crate::logbuf::show(&e.to_string());
                }
                for line in db.take_hop_log() {
                    crate::logbuf::show(&line);
                }
            }
        }
    }
    if !inconclusive.is_empty() {
        crate::logbuf::show(&inconclusive_text(inconclusive.len()));
        if let Some(hook) = inconclusive_hook().get() {
            hook(&inconclusive);
        }
    }
    crate::logbuf::show(&crate::i18n::tr("URL test finished!"));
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
                crate::logbuf::show(&format!(
                    "{}{e}",
                    crate::i18n::tr("Failed to build test config for batch: ")
                ));
                continue;
            }
        };
        let by_id: HashMap<i64, &throne_model::Profile> = batch.iter().map(|p| (p.id, p)).collect();
        let name_of = |id: i64| by_id.get(&id).copied();
        // Each custom full config on its own, through its default outbound.
        for (id, config) in &built.full_configs {
            if ctl.stopped() {
                crate::logbuf::show(&crate::i18n::tr("Profile test aborted"));
                continue;
            }
            let req = pb::IpTestRequest {
                config: Some(config.to_string()),
                use_default_outbound: Some(true),
                max_concurrency: Some(settings.test_concurrent as i32),
                test_timeout_ms: Some(settings.url_test_timeout_ms as i32),
                provider: Some(provider.clone()),
                ..Default::default()
            };
            let allowance = startup_allowance_ms(&db, name_of(*id));
            match client
                .call::<_, pb::IpTestResp>("IPTest", &req, rpc_timeout(&settings, 1, 1, allowance))
                .await
            {
                Ok(resp) => {
                    for r in resp.results.iter().filter(|r| !is_aborted(r.error())) {
                        if r.error().is_empty() {
                            db.set_exit_ip(*id, r.ip(), r.country_code())?;
                        } else {
                            profile_error(name_of(*id), "[%1] Exit IP test error: %2", r.error());
                            db.set_exit_ip(*id, "", "")?;
                        }
                        tested += 1;
                        ctl.progressed();
                    }
                }
                Err(e) => probe_failure(db_path, *id, "Exit IP test failed: %1", &e.to_string()),
            }
        }
        if built.outbound_tags.is_empty() {
            if !built.full_configs.is_empty() {
                crate::logbuf::show("Exit IP test for batch done.");
            }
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
        let names: Arc<HashMap<i64, throne_model::Profile>> = Arc::new(
            tags.values()
                .filter_map(|id| by_id.get(id).map(|p| (*id, (*p).clone())))
                .collect(),
        );
        let apply = move |db: &throne_db::Database, r: &pb::IpTestRes, id: i64| {
            if r.error().is_empty() {
                let _ = db.set_exit_ip(id, r.ip(), r.country_code());
            } else {
                profile_error(names.get(&id), "[%1] Exit IP test error: %2", r.error());
                let _ = db.set_exit_ip(id, "", "");
            }
        };
        let poller = {
            let (client, claimed, counted, tags, path, ctl, apply) = (
                client.clone(),
                claimed.clone(),
                counted.clone(),
                tags.clone(),
                db_path.to_owned(),
                ctl.clone(),
                apply.clone(),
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
        let allowance = startup_allowance_ms(&db, tags.values().filter_map(|id| name_of(*id)));
        let result = if ctl.stopped() {
            crate::logbuf::show(&crate::i18n::tr("Profile test aborted"));
            Err(None)
        } else {
            client
                .call::<_, pb::IpTestResp>(
                    "IPTest",
                    &req,
                    rpc_timeout(&settings, built.outbound_tags.len(), 1, allowance),
                )
                .await
                .map_err(Some)
        };
        poller.abort();
        let resp = match result {
            Ok(r) => r,
            Err(e) => {
                if let Some(e) = e {
                    probe_failure(db_path, -1, "Exit IP test failed: %1", &e.to_string());
                }
                crate::logbuf::show("Exit IP test for batch done.");
                continue;
            }
        };
        for r in &resp.results {
            let Some(&id) = tags.get(r.outbound_tag()) else {
                crate::logbuf::show(&crate::i18n::tr(
                    "Something is very wrong, the subject ent cannot be found!",
                ));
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
        crate::logbuf::show("Exit IP test for batch done.");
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

/// `testRunnerIsVpnProfile`: an OpenVPN or OpenConnect profile (`Protocols::VpnEndpoint`).
fn is_vpn_profile(p: &throne_model::Profile) -> bool {
    matches!(p.profile_type.as_str(), "openvpn" | "openconnect")
}

/// `testRunnerStartupAllowanceMs`: the longest DNS tunnel startup among the profiles a request tests.
fn startup_allowance_ms<'a>(
    db: &throne_db::Database,
    profiles: impl IntoIterator<Item = &'a throne_model::Profile>,
) -> i64 {
    profiles
        .into_iter()
        .map(|p| crate::scanner::dns_tunnel_allowance_ms(db, p))
        .max()
        .unwrap_or(0)
        .max(0)
}

/// `[%1] … error: %2`: a profile's test error in the user log.
pub(crate) fn profile_error(p: Option<&throne_model::Profile>, template: &str, error: &str) {
    let name = p.map(throne_model::subscription::display_type_and_name);
    crate::logbuf::show(
        &crate::i18n::tr(template)
            .replace("%1", name.as_deref().unwrap_or_default())
            .replace("%2", error),
    );
}

/// `reportProbeFailure`: a failed test request in the user log, unless it was stopped or asked about missing
/// geo assets.
pub(crate) fn probe_failure(db_path: &Path, context_id: i64, template: &str, error: &str) {
    if is_aborted(error) {
        return;
    }
    let context = crate::geo_assets::context_name(db_path, context_id);
    if crate::geo_assets::report_probe_failure(error, &context) {
        return;
    }
    let error = if error.is_empty() {
        crate::i18n::tr("The core did not answer the test")
    } else {
        error.to_owned()
    };
    crate::logbuf::show(&crate::i18n::tr(template).replace("%1", &error));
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
                crate::logbuf::show(&format!(
                    "{}{e}",
                    crate::i18n::tr("Failed to build batch test config: ")
                ));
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
        tested += run_speed_probe(&client, db_path, &mut db, &stats_path, &req, id, ctl).await?;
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
    db_path: &Path,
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
            probe_failure(db_path, id, "Speed test failed: %1", &e.to_string());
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
            profile_error(
                db.profile(id).ok().flatten().as_ref(),
                "[%1] speed test error: %2",
                error,
            );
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
    let tested = run_speed_probe(&client, db_path, &mut db, &stats_path, &req, id, ctl).await;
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
