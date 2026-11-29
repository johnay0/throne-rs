//! `WarpWorker` (`src/scanner/WarpWorker.cpp`): a WARP finder run for one profile, with no database writes:
//! port discovery over the seeds, sampled rounds, then a data check that confirms handshake winners. It counts
//! seconds of its time budget as tested/total; hits stay in the live state.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use throne_model::Profile;
use throne_model::scanner::presets::{MASQUE_PORTS, WIREGUARD_ALL_PORTS, WIREGUARD_PORTS};
use throne_model::scanner::warp::{
    self, ATTEMPTS, BUDGET_SECONDS, Candidate, DATA_BATCH, DATA_TIMEOUT_MS, DISCOVERY_ADDRESSES,
    DISCOVERY_ATTEMPTS, DefaultRng, FALLBACK_ADDRESSES, HANDSHAKE_TIMEOUT_MS, MASQUE_DEFAULT_PORT,
    NETWORK_CHECK_TARGETS, NETWORK_CHECK_TARGETS_V6, NETWORK_CHECK_TIMEOUT_MS, NETWORK_REUSE_MS,
    Pool, SPAWN_INTERVAL_MS, TICK_MS, Target,
};
use throne_model::scanner::{IpListEntry, format_target, profiles};
use throne_proto as pb;

use super::{
    RunHooks, ScanBuilds, ScanCore, ScanLiveState, ScanRun, is_stopped_error, push_line, t, tn,
};

static SESSION_COUNTER: AtomicU32 = AtomicU32::new(0);

/// `warpWorkerIsAborted`.
fn is_aborted(error: &str) -> bool {
    error.contains("test aborted") || error.contains("context canceled")
}

/// What the manager holds of a finder run.
pub(crate) struct WarpShared {
    session_id: String,
    live: Mutex<ScanLiveState>,
    stop: AtomicBool,
    finalized: AtomicBool,
    tick_stop: AtomicBool,
    searching: AtomicBool,
    /// Milliseconds since `epoch` when the budget started.
    clock_start_ms: AtomicI64,
    epoch: Instant,
    hooks: RunHooks,
}

impl WarpShared {
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    fn elapsed_ms(&self) -> i64 {
        self.epoch.elapsed().as_millis() as i64 - self.clock_start_ms.load(Ordering::SeqCst)
    }

    fn restart_clock(&self) {
        self.clock_start_ms
            .store(self.epoch.elapsed().as_millis() as i64, Ordering::SeqCst);
    }

    fn budget_cursor(&self) -> u64 {
        warp::budget_cursor(self.elapsed_ms())
    }

    fn notify_progress(&self) {
        (self.hooks.progress)();
    }

    fn push_log(&self, line: String) {
        push_line(&mut self.live.lock().expect("live").log, line);
        self.notify_progress();
    }

    fn set_tested(&self, tested: u64, total: u64) {
        {
            let mut live = self.live.lock().expect("live");
            live.tested = tested;
            live.total = total;
        }
        self.notify_progress();
    }
}

impl ScanRun for WarpShared {
    fn request_stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        self.live.lock().expect("live").stopping = true;
    }

    fn disable_persist(&self) {}

    fn is_stopping(&self) -> bool {
        self.stopped()
    }

    fn is_finalized(&self) -> bool {
        self.finalized.load(Ordering::SeqCst)
    }

    fn live_state(&self) -> ScanLiveState {
        let mut state = self.live.lock().expect("live").clone();
        state.stopping = self.stopped();
        if self.searching.load(Ordering::SeqCst) {
            state.tested = self.budget_cursor();
        }
        state
    }

    fn session_id(&self) -> String {
        self.session_id.clone()
    }
}

#[derive(Default)]
struct ProbeBatch {
    winners: Vec<Candidate>,
    failures: Vec<Target>,
    answered: usize,
    v4_local_failure: bool,
    v6_local_failure: bool,
    aborted: bool,
    error: String,
}

pub(crate) struct WarpWorker {
    shared: Arc<WarpShared>,
    core: Arc<dyn ScanCore>,
    builds: Arc<dyn ScanBuilds>,
    seeds: Vec<IpListEntry>,
    /// A deep copy; junk and HTTP/2 mode swap in a copy with junk or the HTTP/2 fallback on.
    base: Profile,
    stage: String,
    carrier: &'static str,
    probe_json: String,
    test_url: String,
    pools: Vec<Pool>,
    ports: Vec<i32>,
    port_cursor: usize,
    pending: Vec<Candidate>,
    /// The best confirmation of each address, best first.
    hits: Vec<Candidate>,
    confirmed: HashSet<String>,
    last_confirm_ms: i64,
    network_up_at_ms: i64,
    /// Budget spent when the search ended.
    search_ms: i64,
    answered_any: bool,
    junk_mode: bool,
    ipv6_allowed: bool,
    rng: DefaultRng,
}

impl WarpWorker {
    pub fn new(
        finder_id: i64,
        base: Profile,
        seeds: Vec<IpListEntry>,
        core: Arc<dyn ScanCore>,
        builds: Arc<dyn ScanBuilds>,
        hooks: RunHooks,
    ) -> Self {
        let session_id = format!(
            "warp-{}-{}-{}",
            finder_id,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis()),
            SESSION_COUNTER.fetch_add(1, Ordering::SeqCst)
        );
        let live = ScanLiveState {
            running: true,
            stage: t("Preparing", &[]),
            total: BUDGET_SECONDS,
            ..ScanLiveState::default()
        };
        Self {
            shared: Arc::new(WarpShared {
                session_id,
                live: Mutex::new(live),
                stop: AtomicBool::new(false),
                finalized: AtomicBool::new(false),
                tick_stop: AtomicBool::new(false),
                searching: AtomicBool::new(false),
                clock_start_ms: AtomicI64::new(0),
                epoch: Instant::now(),
                hooks,
            }),
            core,
            builds,
            seeds,
            base,
            stage: String::new(),
            carrier: "",
            probe_json: String::new(),
            test_url: String::new(),
            pools: Vec::new(),
            ports: Vec::new(),
            port_cursor: 0,
            pending: Vec::new(),
            hits: Vec::new(),
            confirmed: HashSet::new(),
            last_confirm_ms: -1,
            network_up_at_ms: -1,
            search_ms: 0,
            answered_any: false,
            junk_mode: false,
            ipv6_allowed: true,
            rng: DefaultRng::new(),
        }
    }

    pub fn shared(&self) -> Arc<WarpShared> {
        self.shared.clone()
    }

    pub fn start(self, handle: &tokio::runtime::Handle) {
        handle.spawn(tick_loop(self.shared.clone()));
        handle.spawn(self.run());
    }

    fn stopped(&self) -> bool {
        self.shared.stopped()
    }

    fn is_masque(&self) -> bool {
        self.carrier == "masque"
    }

    async fn run(mut self) {
        let mut completed = false;
        let mut error = self.execute(&mut completed).await;
        // A pause cuts RPCs short, so their errors are artifacts.
        if self.stopped() && !completed {
            error.clear();
        }
        self.finish_run(completed, &error);
        self.shared.tick_stop.store(true, Ordering::SeqCst);
        (self.shared.hooks.finished)();
        self.core.stop_scan(self.shared.session_id.clone()).await;
    }

    async fn execute(&mut self, completed: &mut bool) -> String {
        self.shared.restart_clock();
        let error = self.prepare();
        if !error.is_empty() || self.stopped() {
            return error;
        }
        let error = self.load_pools().await;
        if !error.is_empty() || self.stopped() {
            return error;
        }
        // The budget starts here, so the IPv6 check costs none of it.
        self.shared.restart_clock();
        self.shared.searching.store(true, Ordering::SeqCst);
        self.shared
            .set_tested(self.shared.budget_cursor(), BUDGET_SECONDS);
        let error = self.search().await;
        self.search_ms = self.shared.elapsed_ms();
        self.shared.searching.store(false, Ordering::SeqCst);
        if !error.is_empty() || self.stopped() {
            return error;
        }
        self.log_outcome();
        *completed = true;
        String::new()
    }

    fn set_stage(&mut self, stage: String) {
        self.stage = stage.clone();
        {
            let mut live = self.shared.live.lock().expect("live");
            if live.stage == stage {
                return;
            }
            live.stage = stage;
        }
        self.shared.notify_progress();
    }

    /// `prepare`.
    fn prepare(&mut self) -> String {
        self.set_stage(t("Preparing", &[]));
        self.shared.push_log(t("Checking the WARP profile", &[]));
        self.carrier = profiles::warp_carrier(&self.base);
        match self.builds.warp_probe_json(&self.base) {
            Ok(json) => self.probe_json = json,
            Err(e) if e.is_empty() => return t("The WARP profile could not be built", &[]),
            Err(e) => return e,
        }
        let invalid = self.builds.validate_warp_base(&self.base);
        if !invalid.is_empty() {
            return invalid;
        }
        self.test_url = self.builds.test_url();
        String::new()
    }

    /// `loadPools`.
    async fn load_pools(&mut self) -> String {
        if self.seeds.is_empty() {
            return t("The base IP list is empty", &[]);
        }
        self.pools = warp::build_pools(&self.seeds, self.is_masque(), &mut self.rng);
        if self.pools.is_empty() {
            return t("The base IP list holds no valid range", &[]);
        }
        let has_v4 = self.pools.iter().any(|p| !p.v6);
        let has_v6 = self.pools.iter().any(|p| p.v6);
        if has_v6 && !self.network_up(true).await {
            if self.stopped() {
                return String::new();
            }
            if !has_v4 {
                return t(
                    "The base IP list holds only IPv6 ranges, and this network has no IPv6",
                    &[],
                );
            }
            self.drop_ipv6(t("This network has no IPv6; skipping the IPv6 ranges", &[]));
        }
        String::new()
    }

    /// `search`: the profile's own endpoint joins round 1, checked with the settings discovery settled.
    async fn search(&mut self) -> String {
        let mut seeds = Vec::new();
        let error = self.discover_ports(&mut seeds).await;
        if !error.is_empty() || self.stopped() {
            return error;
        }
        let (address, mut port) = profiles::warp_endpoint(&self.base);
        let own = warp::host(&address).unwrap_or_default();
        if port <= 0 && self.is_masque() {
            port = MASQUE_DEFAULT_PORT;
        }
        let seeded = seeds.iter().any(|s: &Target| s.address == own);
        if !own.is_empty() && port > 0 && !seeded {
            seeds.insert(0, Target::new(&own, port));
        }
        self.sample_rounds(seeds).await
    }

    /// `discoverPorts`.
    async fn discover_ports(&mut self, seeds: &mut Vec<Target>) -> String {
        let masque = self.is_masque();
        let primary: &[i32] = if masque {
            MASQUE_PORTS
        } else {
            WIREGUARD_PORTS
        };
        // .1 of each /24 answers WireGuard; for MASQUE it is a plain CDN edge.
        let addresses =
            warp::discovery_addresses(&mut self.pools, DISCOVERY_ADDRESSES, !masque, &mut self.rng);
        if addresses.is_empty() {
            return String::new();
        }
        self.set_stage(t("Finding ports", &[]));
        self.shared.push_log(tn(
            "Finding open ports on %n address(es)",
            addresses.len(),
            &[],
        ));
        let usual = warp::cross(&addresses, primary);
        let mut found = Vec::new();
        let error = self
            .probe_targets(&usual, DISCOVERY_ATTEMPTS, false, Some(&mut found))
            .await;
        if !error.is_empty() || self.stopped() {
            return error;
        }
        if masque {
            self.try_http2(&usual, &mut found).await;
            if self.stopped() {
                return String::new();
            }
        } else {
            // Junk on the usual ports comes before the rarer ports: where plain WireGuard is blocked, it
            // answers within seconds.
            let error = self.try_junk(&usual, &mut found).await;
            if !error.is_empty() || self.stopped() {
                return error;
            }
            if found.is_empty() && !self.stop_rule_met() {
                let extra: Vec<i32> = WIREGUARD_ALL_PORTS
                    .iter()
                    .copied()
                    .filter(|p| !primary.contains(p))
                    .collect();
                let fallback: Vec<String> =
                    addresses.iter().take(FALLBACK_ADDRESSES).cloned().collect();
                let rest = warp::cross(&fallback, &extra);
                self.shared.push_log(tn(
                    "None of the usual ports answered; trying %n more",
                    extra.len(),
                    &[],
                ));
                let error = self
                    .probe_targets(&rest, DISCOVERY_ATTEMPTS, false, Some(&mut found))
                    .await;
                if !error.is_empty() || self.stopped() {
                    return error;
                }
                let error = self.try_junk(&rest, &mut found).await;
                if !error.is_empty() || self.stopped() {
                    return error;
                }
            }
        }
        if found.is_empty() {
            return String::new();
        }
        self.ports = warp::rank_ports(&found, primary);
        let texts: Vec<String> = self.ports.iter().map(i32::to_string).collect();
        self.shared
            .push_log(t("Ports answering: %1", &[&texts.join(", ")]));
        // Each address that answered opens round 1, on its best port.
        seeds.extend(warp::seeds_from_found(&found, &self.ports));
        String::new()
    }

    /// `tryJunk`: only for a profile without AmneziaWG of its own; an answer to Throne's junk switches the
    /// run to it.
    async fn try_junk(&mut self, targets: &[Target], found: &mut Vec<Candidate>) -> String {
        if !found.is_empty()
            || self.base.outbound.kind() != "wireguard"
            || profiles::has_amnezia(&self.base.outbound)
            || self.stop_rule_met()
        {
            return String::new();
        }
        let Some(junk) = profiles::warp_junk_copy(&self.base) else {
            return String::new();
        };
        let Ok(json) = self.builds.warp_probe_json(&junk) else {
            return String::new();
        };
        self.shared.push_log(t("Trying AmneziaWG junk", &[]));
        let plain = std::mem::replace(&mut self.probe_json, json);
        let error = self
            .probe_targets(targets, DISCOVERY_ATTEMPTS, false, Some(found))
            .await;
        if !error.is_empty() || self.stopped() {
            return error;
        }
        if found.is_empty() {
            self.probe_json = plain;
            return String::new();
        }
        self.base = junk;
        self.junk_mode = true;
        self.shared.live.lock().expect("live").warp_junk = true;
        self.shared.push_log(t(
            "Endpoints answer only with AmneziaWG junk; continuing with junk packets",
            &[],
        ));
        String::new()
    }

    /// `tryHttp2`: an HTTP/3-only profile nothing answered; with the fallback on, HTTP/2 over TCP may get
    /// through where QUIC is blocked.
    async fn try_http2(&mut self, targets: &[Target], found: &mut Vec<Candidate>) {
        if !found.is_empty()
            || !profiles::masque_http3_only(&self.base.outbound)
            || self.stop_rule_met()
        {
            return;
        }
        let Some(copy) = profiles::warp_http_copy(&self.base, 0) else {
            return;
        };
        let Ok(json) = self.builds.warp_probe_json(&copy) else {
            return;
        };
        self.shared.push_log(t("Trying HTTP/2", &[]));
        let http3 = std::mem::replace(&mut self.probe_json, json.clone());
        let error = self
            .probe_targets(targets, DISCOVERY_ATTEMPTS, false, Some(found))
            .await;
        if self.stopped() {
            return;
        }
        // A copy that cannot probe here leaves the profile's own outcome.
        if !error.is_empty() || found.is_empty() {
            self.probe_json = http3;
            found.clear();
            return;
        }
        // The copy turns the HTTP/2 fallback on rather than forcing HTTP/2, so HTTP/3 stays in use wherever
        // it works.
        self.base = copy;
        self.probe_json = json;
        self.shared.live.lock().expect("live").warp_http2 = true;
        self.shared
            .push_log(t("HTTP/3 gets no answer here; continuing over HTTP/2", &[]));
    }

    /// `sampleRounds`.
    async fn sample_rounds(&mut self, seeds: Vec<Target>) -> String {
        let mut round = 1;
        loop {
            if self.stopped() || self.stop_rule_met() {
                return String::new();
            }
            let mut targets = if round == 1 {
                seeds.clone()
            } else {
                Vec::new()
            };
            targets.extend(warp::round_targets(
                &mut self.pools,
                &self.ports,
                &mut self.port_cursor,
                &mut self.rng,
            ));
            if targets.is_empty() {
                return String::new();
            }
            self.set_stage(t("Searching ranges", &[]));
            self.shared.push_log(tn(
                "Round %1: probing %n address(es)",
                targets.len(),
                &[&round.to_string()],
            ));
            let error = self.probe_targets(&targets, ATTEMPTS, true, None).await;
            if !error.is_empty() {
                return error;
            }
            round += 1;
        }
    }

    /// `probeTargets`.
    async fn probe_targets(
        &mut self,
        targets: &[Target],
        attempts: i32,
        confirm: bool,
        mut winners: Option<&mut Vec<Candidate>>,
    ) -> String {
        let chunk_size = warp::chunk_for(self.is_masque(), attempts);
        for chunk in targets.chunks(chunk_size) {
            if self.stopped() || self.stop_rule_met() {
                return String::new();
            }
            let chunk: Vec<Target> = chunk
                .iter()
                .filter(|t| self.ipv6_allowed || !warp::is_ipv6(&t.address))
                .cloned()
                .collect();
            if chunk.is_empty() {
                continue;
            }
            let batch = self.probe(&chunk, attempts).await;
            if !batch.error.is_empty() {
                return batch.error;
            }
            if batch.aborted {
                return String::new();
            }
            let error = self.guard(&batch).await;
            if !error.is_empty() {
                return error;
            }
            if batch.answered > 0 {
                self.answered_any = true;
            }
            if let Some(w) = winners.as_deref_mut() {
                w.extend(batch.winners.iter().cloned());
            }
            if confirm {
                self.add_pending(&batch.winners);
                let error = self.drain_pending().await;
                if !error.is_empty() {
                    return error;
                }
            }
        }
        String::new()
    }

    /// `probe`.
    async fn probe(&mut self, targets: &[Target], attempts: i32) -> ProbeBatch {
        let mut batch = ProbeBatch::default();
        let concurrency = warp::concurrency_for(self.is_masque(), attempts);
        let request = pb::ScanProbeRequest {
            session_id: Some(self.shared.session_id.clone()),
            spec: Some(pb::ScanTargetSpec {
                entries: targets
                    .iter()
                    .map(|t| pb::ScanEntry {
                        cidr: Some(t.address.clone()),
                        port: Some(t.port),
                    })
                    .collect(),
                port_mode: Some("list".to_owned()),
                shuffle: Some(false),
                ..Default::default()
            }),
            cursor: Some(0),
            max_targets: Some(targets.len() as i32),
            concurrency: Some(concurrency),
            spawn_interval_ms: Some(SPAWN_INTERVAL_MS),
            dns: None,
            warp: Some(pb::ScanWarpOptions {
                enabled: Some(true),
                config_json: Some(self.probe_json.clone()),
                attempts: Some(attempts),
                timeout_ms: Some(HANDSHAKE_TIMEOUT_MS),
            }),
        };
        let timeout = warp::probe_timeout_ms(targets.len(), attempts, concurrency);
        let response = self
            .core
            .scan_probe(request, Duration::from_millis(timeout))
            .await;
        let response = match response {
            Ok(r) if r.error().is_empty() => r,
            other => {
                let error = match other {
                    Ok(r) => r.error().to_owned(),
                    Err(e) => e,
                };
                if is_stopped_error(&error) {
                    self.shared.stop.store(true, Ordering::SeqCst);
                }
                if self.stopped() {
                    batch.aborted = true;
                } else {
                    batch.error = if error.is_empty() {
                        t("The core did not answer the probe request", &[])
                    } else {
                        error
                    };
                }
                return batch;
            }
        };
        for item in &response.results {
            let address = warp::host(item.address()).unwrap_or_else(|| item.address().to_owned());
            let entry_port = item.port();
            let port = if item.probe_port() > 0 {
                item.probe_port()
            } else {
                entry_port
            };
            if item.answered() > 0 || item.passed() {
                batch.answered += 1;
            }
            if item.passed() {
                batch.winners.push(Candidate {
                    address,
                    port,
                    entry_port,
                    sent: item.sent(),
                    answered: item.answered(),
                    handshake_ms: item.handshake_ms(),
                });
            } else if item.local_failure() {
                if warp::is_ipv6(&address) {
                    batch.v6_local_failure = true;
                } else {
                    batch.v4_local_failure = true;
                }
            } else {
                batch.failures.push(Target::new(&address, entry_port));
            }
        }
        if response.aborted() {
            if self.stopped() {
                batch.aborted = true;
            } else {
                batch.error = t("The core ended the scan session early", &[]);
            }
        }
        batch
    }

    /// `guard`: nothing answered means either nothing is here, or the network is gone.
    async fn guard(&mut self, batch: &ProbeBatch) -> String {
        // Without a default route every target fails locally, with no lost egress to report.
        if batch.answered == 0 && batch.v4_local_failure {
            return if self.stopped() {
                String::new()
            } else {
                network_down_error()
            };
        }
        if batch.v6_local_failure && self.ipv6_allowed {
            self.drop_ipv6(t(
                "This host has no IPv6 route; skipping the IPv6 ranges",
                &[],
            ));
        }
        if batch.answered > 0 || batch.failures.is_empty() {
            return String::new();
        }
        let v6_only = batch.failures.iter().all(|t| warp::is_ipv6(&t.address));
        if v6_only {
            if self.ipv6_allowed && !self.network_up(true).await && !self.stopped() {
                self.drop_ipv6(t(
                    "IPv6 is unreachable from this network; skipping the IPv6 ranges",
                    &[],
                ));
            }
        } else if self.network_up_at_ms < 0
            || self.shared.elapsed_ms() - self.network_up_at_ms >= NETWORK_REUSE_MS
        {
            if !self.network_up(false).await {
                return if self.stopped() {
                    String::new()
                } else {
                    network_down_error()
                };
            }
            self.network_up_at_ms = self.shared.elapsed_ms();
        }
        String::new()
    }

    fn add_pending(&mut self, winners: &[Candidate]) {
        for winner in winners {
            if self.confirmed.contains(&winner.address) {
                continue;
            }
            warp::upsert_best(&mut self.pending, winner);
        }
    }

    /// `drainPending`: data checks, best first, four at a time.
    async fn drain_pending(&mut self) -> String {
        while !self.pending.is_empty() {
            if self.stopped() || self.stop_rule_met() {
                return String::new();
            }
            self.pending.sort_by(warp::best_first);
            let take = self.pending.len().min(DATA_BATCH);
            let batch: Vec<Candidate> = self.pending.drain(..take).collect();
            let mut confirmed = Vec::new();
            // A check cut short by a pause or an error still keeps what passed before it ended.
            let error = self.data_check(&batch, &mut confirmed).await;
            self.store_confirmed(&confirmed);
            if !error.is_empty() {
                return error;
            }
            if self.stopped() {
                return String::new();
            }
        }
        String::new()
    }

    /// `dataCheck`.
    async fn data_check(&mut self, batch: &[Candidate], confirmed: &mut Vec<Candidate>) -> String {
        if batch.is_empty() {
            return String::new();
        }
        let previous = self.stage.clone();
        self.set_stage(t("Checking data", &[]));
        let error = self.data_check_inner(batch, confirmed).await;
        self.set_stage(previous);
        error
    }

    async fn data_check_inner(
        &mut self,
        batch: &[Candidate],
        confirmed: &mut Vec<Candidate>,
    ) -> String {
        self.shared
            .push_log(tn("Checking data through %n endpoint(s)", batch.len(), &[]));
        let targets: Vec<Target> = batch
            .iter()
            .map(|c| Target::new(&c.address, c.port))
            .collect();
        let build = match self.builds.scan_test(&self.base, &targets) {
            Ok(b) => b,
            Err(e) => return e,
        };
        if build.outbound_tags.is_empty() {
            return String::new();
        }
        let labels: Vec<String> = build
            .outbound_tags
            .iter()
            .map(|tag| match build.tag2target.get(tag) {
                Some(&i) if i < batch.len() => format_target(&batch[i].address, batch[i].port),
                _ => tag.clone(),
            })
            .collect();
        let mut test = pb::TestReq {
            config: Some(build.config.to_string()),
            outbound_tags: build.outbound_tags.clone(),
            use_default_outbound: Some(false),
            url: Some(self.test_url.clone()),
            max_concurrency: Some(batch.len() as i32),
            test_timeout_ms: Some(DATA_TIMEOUT_MS),
            xray_full_configs: build
                .xray_full_configs
                .iter()
                .map(|c| c.to_string())
                .collect(),
            xray_outbound_dns_strategy: Some(build.xray_dns_strategy.clone()),
            ..Default::default()
        };
        if let Some(xray) = &build.xray {
            test.xray_config = Some(xray.to_string());
        }
        test.need_xray = Some(test.xray_config.as_deref().is_some_and(|c| !c.is_empty()));
        let request = pb::ScanUrlTestRequest {
            session_id: Some(self.shared.session_id.clone()),
            test: Some(test),
            target_labels: labels,
            // One cold request: the latency stored is the handshake's, so a warm-up only costs time.
            warm_latency: Some(false),
        };
        let timeout = warp::data_check_timeout_ms(self.builds.dns_tunnel_allowance_ms(&self.base));
        let response = match self
            .core
            .scan_url_test(request, Duration::from_millis(timeout))
            .await
        {
            Ok(r) => r,
            Err(e) => {
                if is_stopped_error(&e) {
                    self.shared.stop.store(true, Ordering::SeqCst);
                }
                if self.stopped() {
                    return String::new();
                }
                return if e.is_empty() {
                    t("The core did not answer the data check", &[])
                } else {
                    e
                };
            }
        };
        let mut reported = HashSet::new();
        let mut aborted = false;
        for item in &response.results {
            let Some(&index) = build.tag2target.get(item.outbound_tag()) else {
                continue;
            };
            if index >= batch.len() || !reported.insert(index) {
                continue;
            }
            if item.error().is_empty() {
                confirmed.push(batch[index].clone());
            } else if is_aborted(item.error()) {
                aborted = true;
            }
        }
        if build.tag2target.values().any(|i| !reported.contains(i)) {
            aborted = true;
        }
        if aborted && !self.stopped() {
            return t("The core ended the data check early", &[]);
        }
        String::new()
    }

    fn store_confirmed(&mut self, confirmed: &[Candidate]) {
        if confirmed.is_empty() {
            return;
        }
        for candidate in confirmed {
            if self.confirmed.insert(candidate.address.clone()) {
                self.last_confirm_ms = self.shared.elapsed_ms();
            }
        }
        self.shared
            .push_log(tn("Confirmed %n endpoint(s)", confirmed.len(), &[]));
        self.add_hits(confirmed);
    }

    fn add_hits(&mut self, confirmed: &[Candidate]) {
        for candidate in confirmed {
            warp::upsert_best(&mut self.hits, candidate);
        }
        self.hits.sort_by(warp::best_first);
        let entries: Vec<IpListEntry> = self.hits.iter().map(Candidate::entry).collect();
        {
            let mut live = self.shared.live.lock().expect("live");
            live.found = entries.len() as i64;
            live.hits = entries;
        }
        (self.shared.hooks.results)();
    }

    fn stop_rule_met(&self) -> bool {
        warp::stop_rule_met(
            self.confirmed.len(),
            self.shared.elapsed_ms(),
            self.last_confirm_ms,
            self.pending.is_empty(),
        )
    }

    /// `networkUp` through `ScanCheckNetwork` on the well-known targets.
    async fn network_up(&mut self, ipv6: bool) -> bool {
        let previous = self.stage.clone();
        self.set_stage(t("Checking network", &[]));
        self.shared.push_log(t("Checking the network", &[]));
        let targets = if ipv6 {
            NETWORK_CHECK_TARGETS_V6
        } else {
            NETWORK_CHECK_TARGETS
        };
        let request = pb::ScanCheckNetworkRequest {
            targets: targets.iter().map(|s| (*s).to_owned()).collect(),
            timeout_ms: Some(NETWORK_CHECK_TIMEOUT_MS),
            dns: None,
        };
        let up = self
            .core
            .scan_check_network(request)
            .await
            .is_ok_and(|r| r.up());
        self.set_stage(previous);
        up
    }

    fn drop_ipv6(&mut self, why: String) {
        if !self.ipv6_allowed {
            return;
        }
        self.ipv6_allowed = false;
        self.pools.retain(|p| !p.v6);
        self.shared.push_log(why);
    }

    /// `logOutcome`: the caller applies junk or HTTP/2 itself from the live state.
    fn log_outcome(&self) {
        if !self.confirmed.is_empty() {
            self.shared
                .push_log(tn("Found %n endpoint(s)", self.confirmed.len(), &[]));
            return;
        }
        let line = if !self.answered_any {
            t(
                "No endpoint answered the WARP handshake; this network may block it",
                &[],
            )
        } else if self.junk_mode {
            t(
                "Endpoints answered only with AmneziaWG junk, and no data flowed through them",
                &[],
            )
        } else {
            t(
                "Endpoints answered the handshake, but no data flowed through them",
                &[],
            )
        };
        self.shared.push_log(line);
    }

    /// `finishRun`.
    fn finish_run(&self, completed: bool, error: &str) {
        // A stop ends on what was found too; an error speaks for itself.
        if !completed && error.is_empty() {
            self.shared
                .push_log(tn("Found %n endpoint(s)", self.hits.len(), &[]));
        }
        self.shared.finalized.store(true, Ordering::SeqCst);
        let mut live = self.shared.live.lock().expect("live");
        live.running = false;
        live.error = error.to_owned();
        // The seconds the search took, not the whole budget.
        live.tested = BUDGET_SECONDS.min(((self.search_ms + 500) / 1000).max(0) as u64);
        live.total = BUDGET_SECONDS;
    }
}

/// `networkDownError`.
fn network_down_error() -> String {
    t("Network appears to be down", &[])
}

/// `tickLoop`: the budget runs down inside long probe calls too, so a ticker keeps the progress moving.
async fn tick_loop(shared: Arc<WarpShared>) {
    let mut shown = u64::MAX;
    while !shared.tick_stop.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(TICK_MS)).await;
        if shared.tick_stop.load(Ordering::SeqCst) || !shared.searching.load(Ordering::SeqCst) {
            continue;
        }
        let cursor = shared.budget_cursor();
        if cursor != shown {
            shown = cursor;
            shared.notify_progress();
        }
    }
}
