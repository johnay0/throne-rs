//! `ScanWorker` (`src/scanner/ScanWorker.cpp`): a DNS resolver scan, where each target is tried as the DNS
//! tunnel profile's only resolver. One task runs the pass and one polls the core's counters and events.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use throne_db::Database;
use throne_model::Profile;
use throne_model::scanner::rescan::RescanRemovals;
use throne_model::scanner::resolver::{
    COUNT_TIMEOUT_MS, FailureTally, INTERCEPTION_PROBE, NETWORK_CHECK_TIMEOUT_MS, POLL_INTERVAL_MS,
    PREFLIGHT_CAP, RESCAN_RETRIES, RETRY_DELAY_MS, chunk_size, host_entries, probe_timeout_ms,
    unique_targets,
};
use throne_model::scanner::warp::DefaultRng;
use throne_model::scanner::{
    IpList, IpListEntry, IpScan, ListRole, ScanMode, ScanStatus, loss_pct, normalize_cidr,
};
use throne_proto as pb;

use super::manager::StartMode;
use super::{
    RunHooks, ScanBuilds, ScanCore, ScanLiveState, ScanRun, is_stopped_error, now_secs, push_line,
    show_log, t, tn,
};

static SESSION_COUNTER: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Preparing,
    Probing,
    CheckingNetwork,
}

/// The live state and what the poller needs of the chunk in flight.
#[derive(Default)]
struct Live {
    state: ScanLiveState,
    chunk_active: bool,
    chunk_start: u64,
    chunk_size: u64,
    base_probed: i64,
    last_probed: i64,
}

/// What the manager holds of a running resolver scan.
pub(crate) struct ResolverShared {
    session_id: String,
    live: Mutex<Live>,
    stop: AtomicBool,
    persist: AtomicBool,
    poll_stop: AtomicBool,
    finalized: AtomicBool,
    hooks: RunHooks,
}

impl ResolverShared {
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    fn persist(&self) -> bool {
        self.persist.load(Ordering::SeqCst)
    }

    fn notify_progress(&self) {
        (self.hooks.progress)();
    }

    fn push_log(&self, line: String) {
        push_line(&mut self.live.lock().expect("live").state.log, line);
        self.notify_progress();
    }

    fn set_stage(&self, stage: Stage) {
        let text = match stage {
            Stage::Preparing => t("Preparing", &[]),
            Stage::Probing => t("Probing", &[]),
            Stage::CheckingNetwork => t("Checking network", &[]),
        };
        {
            let mut live = self.live.lock().expect("live");
            if live.state.stage == text {
                return;
            }
            live.state.stage = text;
        }
        self.notify_progress();
    }

    fn set_tested(&self, tested: u64, total: u64) {
        {
            let mut live = self.live.lock().expect("live");
            live.state.tested = tested;
            live.state.total = total;
        }
        self.notify_progress();
    }
}

impl ScanRun for ResolverShared {
    fn request_stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        self.live.lock().expect("live").state.stopping = true;
    }

    fn disable_persist(&self) {
        self.persist.store(false, Ordering::SeqCst);
    }

    fn is_stopping(&self) -> bool {
        self.stopped()
    }

    fn is_finalized(&self) -> bool {
        self.finalized.load(Ordering::SeqCst)
    }

    fn live_state(&self) -> ScanLiveState {
        let mut state = self.live.lock().expect("live").state.clone();
        state.stopping = self.stopped();
        state
    }

    fn session_id(&self) -> String {
        self.session_id.clone()
    }
}

#[derive(Default)]
struct ChunkResult {
    hits: Vec<IpListEntry>,
    failures: Vec<IpListEntry>,
    local_failures: Vec<IpListEntry>,
    replaced: Vec<IpListEntry>,
    /// Failure key -> the core's dns_reason; `short_names_only` holds the keys that passed only a short name.
    reasons: HashMap<String, String>,
    short_names_only: HashSet<String>,
    /// A reply of any kind, even an error, proves the network up.
    replied: bool,
    aborted: bool,
    error: String,
}

fn any_of(entries: &[IpListEntry], v6: bool) -> bool {
    entries.iter().any(|e| e.is_v6() == v6)
}

/// `scanWorkerEntry`.
fn entry(address: &str, port: i32, latency_ms: i32) -> IpListEntry {
    IpListEntry {
        cidr: normalize_cidr(address).unwrap_or_else(|| address.to_owned()),
        port,
        latency_ms,
        loss_pct: -1,
    }
}

/// `scanWorkerBuildSpec`.
fn build_spec(
    entries: &[IpListEntry],
    ports: &[i32],
    port_mode: &str,
    shuffle: bool,
    seed: u64,
) -> pb::ScanTargetSpec {
    pb::ScanTargetSpec {
        entries: entries
            .iter()
            .map(|e| pb::ScanEntry {
                cidr: Some(e.cidr.clone()),
                port: Some(e.port),
            })
            .collect(),
        default_ports: ports.to_vec(),
        port_mode: Some(port_mode.to_owned()),
        shuffle: Some(shuffle),
        seed: Some(seed),
        ..Default::default()
    }
}

/// `scanWorkerPhaseName`.
fn phase_name(phase: &str) -> String {
    match phase {
        "dns" => "DNS".to_owned(),
        "warp" => "WARP".to_owned(),
        "url" => t("data check", &[]),
        other => other.to_owned(),
    }
}

/// `scanWorkerFormatEvent`.
fn format_event(event: &pb::ScanEvent) -> Option<String> {
    let target = event.target();
    match event.kind() {
        "start" => Some(t("Testing %1 (%2)", &[target, &phase_name(event.phase())])),
        "fail" => Some(t(
            "%1 failed %2: %3",
            &[target, &phase_name(event.phase()), event.error()],
        )),
        "ok" if event.phase() == "dns" => Some(t(
            "%1 relays the DNS tunnel (%2 ms)",
            &[target, &event.latency_ms().to_string()],
        )),
        _ => None,
    }
}

/// The pass itself: run-task state only.
pub(crate) struct ResolverWorker {
    shared: Arc<ResolverShared>,
    core: Arc<dyn ScanCore>,
    builds: Arc<dyn ScanBuilds>,
    /// The run's own connection (1.4.5 shares one; SQLite's WAL lets each run have its own).
    db: Database,
    scan_id: i64,
    start_mode: StartMode,
    base: Profile,
    initial_status: ScanStatus,
    scan: IpScan,
    spec: Option<pb::ScanTargetSpec>,
    dns: pb::ScanDnsOptions,
    vaydns: bool,
    system_resolvers: Vec<IpListEntry>,
    profile_resolvers: Vec<IpListEntry>,
    tally: FailureTally,
    /// "Scan from the beginning": the pass's first hit replaces the old results.
    replace_pending: bool,
    /// Rows this run added; the stop-after limit counts these, so Resume finds that many more.
    run_found: i64,
    stopped_by_limit: bool,
    removals: RescanRemovals,
    lists_touched: bool,
}

impl ResolverWorker {
    /// `ScanWorker::ScanWorker`; the manager stores the Running status first.
    pub fn new(
        scan: IpScan,
        mode: StartMode,
        base: Profile,
        core: Arc<dyn ScanCore>,
        builds: Arc<dyn ScanBuilds>,
        db_path: PathBuf,
        hooks: RunHooks,
    ) -> Result<Self, String> {
        let db = Database::open(&db_path).map_err(|e| e.to_string())?;
        let session_id = format!(
            "scan-{}-{}-{}",
            scan.id,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis()),
            SESSION_COUNTER.fetch_add(1, Ordering::SeqCst)
        );
        let mut live = Live::default();
        live.state.running = true;
        live.state.stage = t("Preparing", &[]);
        live.state.found = scan.found;
        if mode == StartMode::Resume {
            live.state.tested = scan.active_cursor();
            live.state.total = scan.active_total();
            live.state.removed = scan.removed;
        }
        let initial_status = scan.status;
        let mut own = scan.clone();
        own.status = ScanStatus::Running;
        own.last_error.clear();
        Ok(Self {
            shared: Arc::new(ResolverShared {
                session_id,
                live: Mutex::new(live),
                stop: AtomicBool::new(false),
                persist: AtomicBool::new(true),
                poll_stop: AtomicBool::new(false),
                finalized: AtomicBool::new(false),
                hooks,
            }),
            core,
            builds,
            scan_id: scan.id,
            start_mode: mode,
            base,
            initial_status,
            scan: own,
            spec: None,
            dns: pb::ScanDnsOptions::default(),
            vaydns: false,
            system_resolvers: Vec::new(),
            profile_resolvers: Vec::new(),
            tally: FailureTally::default(),
            replace_pending: false,
            run_found: 0,
            stopped_by_limit: false,
            removals: RescanRemovals::default(),
            lists_touched: false,
            db,
        })
    }

    pub fn shared(&self) -> Arc<ResolverShared> {
        self.shared.clone()
    }

    /// `Start`: the pass and the poller on tasks of their own.
    pub fn start(self, handle: &tokio::runtime::Handle) {
        let poller = Poller {
            shared: self.shared.clone(),
            core: self.core.clone(),
            last_seq: 0,
        };
        handle.spawn(poller.run());
        handle.spawn(self.run());
    }

    fn stopped(&self) -> bool {
        self.shared.stopped()
    }

    fn persist(&self) -> bool {
        self.shared.persist()
    }

    fn rescan_pass(&self) -> bool {
        self.scan.mode == ScanMode::RescanResult
    }

    async fn run(mut self) {
        let mut completed = false;
        let mut error = self.execute(&mut completed).await;
        // A pause cuts RPCs short, so their errors are artifacts.
        if self.stopped() && !completed {
            error.clear();
        }
        self.finish_pass(completed, &error);
        self.shared.poll_stop.store(true, Ordering::SeqCst);
        self.shared.live.lock().expect("live").chunk_active = false;
        (self.shared.hooks.finished)();
        self.core.stop_scan(self.shared.session_id.clone()).await;
    }

    async fn execute(&mut self, completed: &mut bool) -> String {
        self.shared.set_stage(Stage::Preparing);
        self.shared.push_log(t("Preparing targets…", &[]));
        if let Err(e) = self.prepare_resolver_probe() {
            return e;
        }
        if self.stopped() {
            return String::new();
        }
        // Before the pass changes anything, so a dead network leaves the scan as it was.
        let (up, detail, system) = self.network_up().await;
        if !up {
            if self.stopped() {
                return String::new();
            }
            if !detail.is_empty() {
                show_log(&t(
                    "Scan %1: network check failed: %2",
                    &[&self.scan.name, &detail],
                ));
            }
            return t("Network appears to be down", &[]);
        }
        self.system_resolvers = host_entries(&system);
        if self.stopped() {
            return String::new();
        }
        if let Err(e) = self.prepare_pass().await {
            return e;
        }
        if std::mem::take(&mut self.lists_touched) {
            (self.shared.hooks.lists_changed)();
        }
        if self.stopped() {
            return String::new();
        }
        if let Err(e) = self.load_spec() {
            return e;
        }
        if !self.rescan_pass() {
            let error = self.preflight(completed).await;
            if !error.is_empty() || *completed || self.stopped() {
                return error;
            }
        }
        self.run_chunks(completed).await
    }

    /// `prepareResolverProbe`.
    fn prepare_resolver_probe(&mut self) -> Result<(), String> {
        let probe = self.builds.resolver_probe(&self.base)?;
        self.profile_resolvers = probe.profile_resolvers;
        self.vaydns = probe.vaydns;
        self.dns = pb::ScanDnsOptions {
            enabled: Some(true),
            protocol: Some(probe.protocol),
            config_json: Some(probe.config_json),
        };
        Ok(())
    }

    /// `preparePass`.
    async fn prepare_pass(&mut self) -> Result<(), String> {
        match self.start_mode {
            StartMode::FromInitial => return self.prepare_initial().await,
            StartMode::RescanResults => return self.prepare_rescan().await,
            StartMode::Resume => {}
        }
        let rescan_resumable = self.scan.rescan_resumable();
        if !rescan_resumable && !self.scan.can_resume_initial() {
            return self.prepare_initial().await;
        }
        if !rescan_resumable {
            self.scan.mode = ScanMode::Initial;
            self.replace_pending = self.db.scan_replace_pending(&self.scan).unwrap_or(false);
        }
        if !self.persist() || self.stopped() {
            return Ok(());
        }
        let previous = self.scan.result_list_id;
        if self.db.ensure_scan_result_list(&mut self.scan).is_err() {
            return Err(t("The result list could not be created", &[]));
        }
        if self.scan.result_list_id != previous {
            self.lists_touched = true;
            self.persist_pass_state();
        }
        Ok(())
    }

    /// `prepareInitial`.
    async fn prepare_initial(&mut self) -> Result<(), String> {
        let base = self
            .db
            .ip_list(self.scan.base_list_id)
            .ok()
            .flatten()
            .ok_or_else(|| t("The base IP list no longer exists", &[]))?;
        if base.entries.is_empty() {
            return Err(t("The base IP list is empty", &[]));
        }
        if !self.persist() || self.stopped() {
            return Ok(());
        }
        let previous = self.scan.result_list_id;
        let result_id = self
            .db
            .ensure_scan_result_list(&mut self.scan)
            .map_err(|_| t("The result list could not be created", &[]))?;
        if result_id != previous {
            self.lists_touched = true;
        }
        // The old results stay until the pass's first hit replaces them.
        self.replace_pending = true;
        self.delete_list(self.scan.snapshot_list_id);
        self.delete_list(self.scan.rescan_snapshot_list_id);
        self.scan.snapshot_list_id = -1;
        self.scan.rescan_snapshot_list_id = -1;
        self.scan.rescan_cursor = 0;
        self.scan.rescan_total = 0;
        self.scan.mode = ScanMode::Initial;
        self.scan.cursor = 0;
        self.scan.total = 0;
        self.scan.found = self.db.ip_list_entry_count(result_id).unwrap_or(0);
        self.scan.removed = 0;
        self.scan.started_at = now_secs();
        self.scan.finished_at = 0;
        self.scan.last_error.clear();
        {
            let mut live = self.shared.live.lock().expect("live");
            live.state.found = self.scan.found;
            live.state.removed = 0;
        }
        let mut snapshot = IpList {
            name: t("%1 snapshot", &[&self.scan.name]),
            role: ListRole::ScanSnapshot,
            related_test_id: self.scan.id,
            last_update: now_secs(),
            entries: base.entries.clone(),
            ..IpList::default()
        };
        if !self.persist() {
            return Ok(());
        }
        self.db
            .add_ip_list(&mut snapshot)
            .map_err(|_| t("The base IP list could not be copied", &[]))?;
        self.lists_touched = true;
        self.scan.snapshot_list_id = snapshot.id;
        self.scan.seed = DefaultRng::new().next_u64();
        self.scan.spec_hash = self.scan.config.target_spec_hash(self.scan.base_list_id);
        let spec = build_spec(
            &base.entries,
            &self.scan.config.ports,
            self.scan.config.port_mode.key(),
            self.scan.config.shuffle,
            self.scan.seed,
        );
        self.spec = Some(spec.clone());
        let total = self.count_targets(spec).await?;
        self.scan.total = total;
        self.persist_pass_state();
        if self.scan.total == 0 {
            return Err(t("The base IP list holds no valid target", &[]));
        }
        self.shared.set_tested(0, self.scan.total);
        Ok(())
    }

    /// `prepareRescan`.
    async fn prepare_rescan(&mut self) -> Result<(), String> {
        if !self.persist() || self.stopped() {
            return Ok(());
        }
        self.delete_list(self.scan.rescan_snapshot_list_id);
        self.scan.rescan_snapshot_list_id = -1;
        self.scan.rescan_cursor = 0;
        self.scan.rescan_total = 0;
        let previous = self.scan.result_list_id;
        let result_id = self
            .db
            .ensure_scan_result_list(&mut self.scan)
            .map_err(|_| t("The result list could not be created", &[]))?;
        if result_id != previous {
            self.lists_touched = true;
        }
        let entries = self
            .db
            .ip_list_entries(result_id, 0, None)
            .unwrap_or_default();
        if entries.is_empty() {
            self.persist_pass_state();
            return Err(t("The result list is empty", &[]));
        }
        let mut snapshot = IpList {
            name: t("%1 rescan snapshot", &[&self.scan.name]),
            role: ListRole::ScanSnapshot,
            related_test_id: self.scan.id,
            entries: entries.clone(),
            ..IpList::default()
        };
        if !self.persist() {
            return Ok(());
        }
        self.db
            .add_ip_list(&mut snapshot)
            .map_err(|_| t("The result list could not be copied", &[]))?;
        self.lists_touched = true;
        self.scan.rescan_snapshot_list_id = snapshot.id;
        self.scan.mode = ScanMode::RescanResult;
        self.scan.removed = 0;
        self.scan.last_error.clear();
        self.shared.live.lock().expect("live").state.removed = 0;
        let spec = build_spec(&entries, &[], "list", false, 0);
        self.spec = Some(spec.clone());
        let total = self.count_targets(spec).await?;
        self.scan.rescan_total = total;
        self.persist_pass_state();
        if self.scan.rescan_total == 0 {
            return Err(t("The result list holds no valid target", &[]));
        }
        self.shared.set_tested(0, self.scan.rescan_total);
        Ok(())
    }

    /// `loadSpec`: a resumed pass reads its snapshot back.
    fn load_spec(&mut self) -> Result<(), String> {
        if self.spec.as_ref().is_some_and(|s| !s.entries.is_empty()) {
            return Ok(());
        }
        if self.rescan_pass() {
            let entries = self
                .db
                .ip_list_entries(self.scan.rescan_snapshot_list_id, 0, None)
                .unwrap_or_default();
            if entries.is_empty() {
                self.scan.rescan_snapshot_list_id = -1;
                return Err(t(
                    "The copy of the result list is gone; rescan the results again",
                    &[],
                ));
            }
            self.spec = Some(build_spec(&entries, &[], "list", false, 0));
            return Ok(());
        }
        let entries = self
            .db
            .ip_list_entries(self.scan.snapshot_list_id, 0, None)
            .unwrap_or_default();
        if entries.is_empty() {
            self.scan.snapshot_list_id = -1;
            return Err(t(
                "The copy of the base IP list is gone; restart the scan",
                &[],
            ));
        }
        self.spec = Some(build_spec(
            &entries,
            &self.scan.config.ports,
            self.scan.config.port_mode.key(),
            self.scan.config.shuffle,
            self.scan.seed,
        ));
        Ok(())
    }

    /// `preflight`: the interception check, then the system and profile resolvers.
    async fn preflight(&mut self, completed: &mut bool) -> String {
        self.shared.set_stage(Stage::Probing);
        self.shared
            .push_log(t("Checking for DNS interception", &[]));
        let interception = self
            .run_targets(&[IpListEntry::new(INTERCEPTION_PROBE, 53)])
            .await;
        if self.stopped() {
            return String::new();
        }
        let intercepted = interception.error.is_empty() && !interception.hits.is_empty();
        let mut targets = self.system_resolvers.clone();
        if intercepted {
            let line = t(
                "This network answers DNS for any address; probing only the system resolvers",
                &[],
            );
            self.shared.push_log(line.clone());
            show_log(&t("Scan %1: %2", &[&self.scan.name, &line]));
        } else {
            targets.extend(self.profile_resolvers.iter().cloned());
        }
        let targets = unique_targets(&targets, PREFLIGHT_CAP);
        if !targets.is_empty() {
            self.shared.push_log(tn(
                "Probing %n system or profile resolver(s)",
                targets.len(),
                &[],
            ));
            let result = self.run_targets(&targets).await;
            if self.stopped() {
                return String::new();
            }
            if !result.error.is_empty() {
                return result.error;
            }
            if !result.replied && any_of(&result.local_failures, false) {
                return t("Network appears to be down; scan paused", &[]);
            }
            self.add_tally(&result);
            if self.store_hits(&result) {
                self.scan.found = self
                    .db
                    .ip_list_entry_count(self.scan.result_list_id)
                    .unwrap_or(0);
                self.shared.live.lock().expect("live").state.found = self.scan.found;
                self.save_progress();
                (self.shared.hooks.results)();
            }
            if result.hits.is_empty() && !intercepted {
                self.shared.push_log(t(
                    "The tunnel answered through none of the system or profile resolvers; check the profile or the server",
                    &[],
                ));
            }
        }
        if intercepted {
            *completed = true;
        }
        String::new()
    }

    fn stop_after_reached(&self) -> bool {
        self.scan.config.stop_after > 0 && self.run_found >= i64::from(self.scan.config.stop_after)
    }

    /// `runChunks`.
    async fn run_chunks(&mut self, completed: &mut bool) -> String {
        let result_id = self.scan.result_list_id;
        let chunk = chunk_size(self.scan.config.concurrency);
        if self.persist() && result_id >= 0 {
            self.scan.found = self.db.ip_list_entry_count(result_id).unwrap_or(0);
            self.shared.live.lock().expect("live").state.found = self.scan.found;
        }
        self.shared
            .set_tested(self.scan.active_cursor(), self.scan.active_total());
        let spec = self.spec.clone().unwrap_or_default();

        loop {
            let rescan = self.rescan_pass();
            let total = self.scan.active_total();
            let cursor = self.scan.active_cursor();
            if !rescan && self.stop_after_reached() {
                self.shared.push_log(tn(
                    "Found %n new result(s); stopping as configured",
                    self.run_found,
                    &[],
                ));
                self.stopped_by_limit = true;
                *completed = true;
                return String::new();
            }
            if cursor >= total {
                *completed = true;
                return String::new();
            }
            if self.stopped() {
                return String::new();
            }

            let chunk_start = cursor;
            self.begin_chunk(chunk_start, (total - chunk_start).min(chunk as u64))
                .await;
            let mut next = chunk_start;
            let mut result = self.run_chunk(&spec, chunk_start, chunk, &mut next).await;
            if rescan && result.error.is_empty() && !result.aborted && !result.failures.is_empty() {
                self.confirm_failures(&mut result, chunk_start, &mut next)
                    .await;
            }

            let mut unverified = false;
            let mut network_error = String::new();
            if result.error.is_empty() {
                // Any reply proves the network up; a silent chunk asks the system resolvers.
                let silent = !result.replied && !result.failures.is_empty();
                // An outage can begin mid-chunk or during the retries, so a removal needs a fresh check.
                let removes = rescan
                    && (self
                        .removals
                        .would_remove(&result.hits, &result.failures, false)
                        || self
                            .removals
                            .would_remove(&result.hits, &result.failures, true));
                if !result.replied && any_of(&result.local_failures, false) {
                    // Without a default route every target fails locally.
                    unverified = true;
                    network_error = t("Network appears to be down; scan paused", &[]);
                } else if rescan && result.aborted && !result.failures.is_empty() {
                    // Cut short before its failures were retried, so they prove nothing.
                    unverified = true;
                } else if silent || removes {
                    if self.stopped() {
                        unverified = true;
                    } else {
                        let (up, detail, _) = self.network_up().await;
                        if !up {
                            unverified = true;
                            network_error = t("Network appears to be down; scan paused", &[]);
                            if !detail.is_empty() {
                                show_log(&t(
                                    "Scan %1: network check failed: %2",
                                    &[&self.scan.name, &detail],
                                ));
                            }
                        }
                    }
                }
            }
            let settled = result.error.is_empty() && !unverified;
            if settled {
                self.add_tally(&result);
            }

            let mut results_changed = false;
            if self.persist() && result_id >= 0 {
                results_changed = self.store_hits(&result);
                if rescan && settled {
                    self.removals
                        .add(&result.hits, &result.failures, chunk_start);
                    let dead = self.removals.take_removable();
                    if !dead.is_empty() {
                        let removed = self
                            .db
                            .remove_ip_list_entries(result_id, &dead)
                            .unwrap_or(0);
                        if removed > 0 {
                            self.scan.removed += removed as i64;
                            results_changed = true;
                        }
                    }
                }
                self.scan.found = self.db.ip_list_entry_count(result_id).unwrap_or(0);
            }

            let new_cursor = if !result.error.is_empty() || unverified {
                chunk_start
            } else {
                next
            }
            .min(total);
            if rescan {
                self.scan.rescan_cursor = new_cursor;
            } else {
                self.scan.cursor = new_cursor;
            }
            {
                let mut live = self.shared.live.lock().expect("live");
                live.chunk_active = false;
                live.state.found = self.scan.found;
                live.state.removed = self.scan.removed;
            }
            self.save_progress();
            self.shared.set_tested(new_cursor, total);
            if results_changed {
                (self.shared.hooks.results)();
            }

            if !result.error.is_empty() {
                return result.error;
            }
            if !network_error.is_empty() {
                return network_error;
            }
            if unverified {
                return if self.stopped() {
                    String::new()
                } else {
                    t("The core ended the scan session early", &[])
                };
            }
            // The loop top completes a finished pass, even when a stop landed after its last chunk.
            if new_cursor >= total || (!rescan && self.stop_after_reached()) {
                continue;
            }
            if self.stopped() {
                return String::new();
            }
            if result.aborted {
                return t("The core ended the scan session early", &[]);
            }
            if new_cursor == chunk_start {
                return t("The core made no progress on the scan", &[]);
            }
        }
    }

    /// `confirmFailures`: a rescan deletes what fails, so one lost exchange must not count.
    async fn confirm_failures(
        &mut self,
        result: &mut ChunkResult,
        chunk_start: u64,
        next: &mut u64,
    ) {
        let hits_before = result.hits.len();
        for _ in 0..RESCAN_RETRIES {
            if result.failures.is_empty() {
                break;
            }
            let mut waited = 0;
            while waited < RETRY_DELAY_MS && !self.stopped() {
                tokio::time::sleep(Duration::from_millis(100)).await;
                waited += 100;
            }
            if self.stopped() {
                result.failures.clear();
                result.aborted = true;
                *next = chunk_start;
                break;
            }
            self.shared.push_log(tn(
                "Re-testing %n failed result(s)…",
                result.failures.len(),
                &[],
            ));
            let failures = result.failures.clone();
            let retry = self.run_targets(&failures).await;
            if !retry.error.is_empty() || retry.aborted {
                // Unconfirmed, so nothing is removed; a pause re-runs the whole chunk instead.
                result.failures.clear();
                if self.stopped() {
                    result.aborted = true;
                    *next = chunk_start;
                }
                break;
            }
            result.hits.extend(retry.hits);
            result.replaced.extend(retry.replaced);
            result.local_failures.extend(retry.local_failures);
            result.failures = retry.failures;
            result.reasons.extend(retry.reasons);
            result.short_names_only.extend(retry.short_names_only);
            result.replied = result.replied || retry.replied;
        }
        let rescued = result.hits.len() - hits_before;
        if rescued > 0 {
            self.shared.push_log(tn(
                "%n result(s) passed only on a retry; the network fails some attempts at random",
                rescued,
                &[],
            ));
        }
    }

    /// `runChunk`.
    async fn run_chunk(
        &mut self,
        spec: &pb::ScanTargetSpec,
        chunk_start: u64,
        max_targets: i32,
        next_cursor: &mut u64,
    ) -> ChunkResult {
        let mut result = ChunkResult::default();
        self.shared.set_stage(Stage::Probing);
        let request = pb::ScanProbeRequest {
            session_id: Some(self.shared.session_id.clone()),
            spec: Some(spec.clone()),
            cursor: Some(chunk_start),
            max_targets: Some(max_targets),
            concurrency: Some(self.scan.config.concurrency),
            spawn_interval_ms: Some(self.scan.config.spawn_interval_ms),
            dns: Some(self.dns.clone()),
            warp: None,
        };
        let timeout = probe_timeout_ms(
            self.scan.config.concurrency,
            self.scan.config.spawn_interval_ms,
            max_targets,
        );
        let response = self
            .core
            .scan_probe(request, Duration::from_millis(timeout))
            .await;
        let (ok, response, core_error) = match response {
            Ok(r) => (true, r, String::new()),
            Err(e) => (false, pb::ScanProbeResponse::default(), e),
        };
        for item in &response.results {
            let address = item.address();
            let port = item.port();
            if item.dns_ms() > 0 || item.passed() {
                result.replied = true;
            }
            if item.passed() {
                let probe_port = if item.probe_port() > 0 {
                    item.probe_port()
                } else {
                    port
                };
                let mut hit = entry(address, probe_port, item.dns_ms());
                hit.loss_pct = loss_pct(item.sent(), item.answered());
                result.hits.push(hit);
                // A hit under another port must replace the stored rescan row, not add a sibling.
                if self.rescan_pass() && probe_port != port {
                    result.replaced.push(entry(address, port, 0));
                }
            } else if item.local_failure() {
                result.local_failures.push(entry(address, port, 0));
            } else {
                let failure = entry(address, port, 0);
                let mut reason = item.dns_reason().to_owned();
                if reason.is_empty() && item.dns_ms() <= 0 {
                    reason = "timeout".to_owned();
                }
                result.reasons.insert(failure.key(), reason);
                if item.short_names_only() {
                    result.short_names_only.insert(failure.key());
                }
                result.failures.push(failure);
            }
        }
        if !ok || !response.error().is_empty() {
            // The positions of a call cut short stay unfinished, so its failures prove nothing.
            result.failures.clear();
            result.local_failures.clear();
            result.reasons.clear();
            result.short_names_only.clear();
            let error = if ok {
                response.error().to_owned()
            } else {
                core_error
            };
            if is_stopped_error(&error) {
                self.shared.stop.store(true, Ordering::SeqCst);
            }
            if self.stopped() {
                result.aborted = true;
                return result;
            }
            result.error = if error.is_empty() {
                t("The core did not answer the probe request", &[])
            } else {
                error
            };
            return result;
        }
        *next_cursor = chunk_start.max(response.next_cursor());
        result.aborted = response.aborted();
        result
    }

    /// `runTargets`: a list spec of exactly these targets.
    async fn run_targets(&mut self, targets: &[IpListEntry]) -> ChunkResult {
        let mut next = 0;
        let spec = build_spec(targets, &[], "list", false, 0);
        self.run_chunk(&spec, 0, targets.len() as i32, &mut next)
            .await
    }

    /// `storeHits`: the pass's first hit replaces the old results when a start-over asked for it.
    fn store_hits(&mut self, result: &ChunkResult) -> bool {
        if !self.persist() || self.scan.result_list_id < 0 || result.hits.is_empty() {
            return false;
        }
        let result_id = self.scan.result_list_id;
        if std::mem::take(&mut self.replace_pending) {
            let _ = self.db.replace_ip_list_entries(result_id, &result.hits);
            let _ = self.db.clear_scan_replace_pending(&self.scan);
            self.run_found = self.db.ip_list_entry_count(result_id).unwrap_or(0);
            return true;
        }
        self.run_found += self
            .db
            .upsert_ip_list_entries(result_id, &result.hits)
            .unwrap_or(0) as i64;
        if self.rescan_pass() && !result.replaced.is_empty() {
            let _ = self.db.remove_ip_list_entries(result_id, &result.replaced);
        }
        true
    }

    fn add_tally(&mut self, result: &ChunkResult) {
        self.tally.add(
            &result.failures,
            &result.reasons,
            &result.short_names_only,
            &result.hits,
        );
    }

    /// `logSummary`.
    fn log_summary(&self) {
        let parts: Vec<String> = self
            .tally
            .parts()
            .into_iter()
            .map(|(template, n)| t(template, &[&n.to_string()]))
            .collect();
        let mut lines = Vec::new();
        if !parts.is_empty() {
            lines.push(t("Failures: %1", &[&parts.join(", ")]));
        }
        if self.tally.heavy_loss > 0 {
            lines.push(tn("%n passed with heavy loss", self.tally.heavy_loss, &[]));
        }
        if self.tally.short_names_only > 0 && self.vaydns {
            lines.push(t(
                "Lower Max QNAME Length in the profile to use the resolvers that pass only short names",
                &[],
            ));
        }
        for line in lines {
            self.shared.push_log(line.clone());
            show_log(&t("Scan %1: %2", &[&self.scan.name, &line]));
        }
    }

    /// `networkUp` through `ScanCheckNetworkDns`: up, the core's detail and the system resolvers it asked.
    async fn network_up(&mut self) -> (bool, String, Vec<String>) {
        self.shared.set_stage(Stage::CheckingNetwork);
        self.shared.push_log(t("Checking the network", &[]));
        let request = pb::ScanCheckNetworkRequest {
            targets: Vec::new(),
            timeout_ms: Some(NETWORK_CHECK_TIMEOUT_MS),
            dns: Some(true),
        };
        match self.core.scan_check_network(request).await {
            Ok(reply) => (
                reply.up(),
                reply.error().to_owned(),
                reply.system_resolvers.clone(),
            ),
            Err(e) => (
                false,
                if e.is_empty() {
                    "IPC error".to_owned()
                } else {
                    e
                },
                Vec::new(),
            ),
        }
    }

    /// `finishPass`.
    fn finish_pass(&mut self, completed: bool, error: &str) {
        if completed {
            if self.rescan_pass() {
                let mut lines: Vec<String> = self
                    .removals
                    .kept()
                    .into_iter()
                    .map(|(name, n)| {
                        tn(
                            "No %1 result answered, so %n failed %1 result(s) were kept",
                            n,
                            &[name],
                        )
                    })
                    .collect();
                if !self.removals.any_passed() && self.removals.pending_count() > 0 {
                    lines.push(tn(
                        "The tunnel answered through none of the %n result(s), so none was removed",
                        self.removals.pending_count(),
                        &[],
                    ));
                }
                for line in lines {
                    self.shared.push_log(line.clone());
                    show_log(&t("Scan %1: %2", &[&self.scan.name, &line]));
                }
                self.delete_list(self.scan.rescan_snapshot_list_id);
                self.scan.rescan_snapshot_list_id = -1;
                if self.scan.can_resume_initial() {
                    self.scan.mode = ScanMode::Initial;
                    // A pass that stopped at its limit stays Completed; Resume still finds more.
                    self.scan.status = if self.initial_status == ScanStatus::Completed {
                        ScanStatus::Completed
                    } else {
                        ScanStatus::Paused
                    };
                } else {
                    self.scan.status = ScanStatus::Completed;
                }
            } else {
                // A pass that stopped at its limit keeps its snapshot, so Resume finds more.
                if !self.stopped_by_limit || !self.scan.can_resume_initial() {
                    self.delete_list(self.scan.snapshot_list_id);
                    self.scan.snapshot_list_id = -1;
                }
                self.scan.status = ScanStatus::Completed;
            }
            if self.scan.status == ScanStatus::Completed {
                self.scan.finished_at = now_secs();
            }
            self.scan.last_error.clear();
            self.log_summary();
        } else {
            if self.rescan_pass() {
                self.scan.rescan_cursor =
                    self.scan.rescan_cursor.min(self.removals.unresolved_from());
            }
            let rescan_resumable = self.rescan_pass()
                && self.scan.rescan_snapshot_list_id >= 0
                && self.scan.rescan_cursor < self.scan.rescan_total;
            if self.rescan_pass() && !rescan_resumable && self.scan.can_resume_initial() {
                self.scan.mode = ScanMode::Initial;
            }
            self.scan.last_error = error.to_owned();
            self.scan.status = if rescan_resumable || self.scan.can_resume_initial() {
                ScanStatus::Paused
            } else if !error.is_empty() {
                ScanStatus::Failed
            } else if self.initial_status == ScanStatus::Completed {
                ScanStatus::Completed
            } else {
                ScanStatus::Idle
            };
        }
        self.persist_pass_state();
        self.shared.finalized.store(true, Ordering::SeqCst);
        if self.persist() {
            (self.shared.hooks.lists_changed)();
        }
        if !error.is_empty() {
            show_log(&t("Scan %1 stopped: %2", &[&self.scan.name, error]));
        }
        let mut live = self.shared.live.lock().expect("live");
        live.state.error = self.scan.last_error.clone();
        live.state.tested = self.scan.active_cursor();
        live.state.total = self.scan.active_total();
        live.state.found = self.scan.found;
        live.state.removed = self.scan.removed;
    }

    /// `persistPassState`: re-read so a rename made while running survives; the run owns only the pass
    /// columns.
    fn persist_pass_state(&self) {
        if !self.persist() {
            return;
        }
        let Ok(Some(mut row)) = self.db.ip_scan(self.scan_id) else {
            return;
        };
        let s = &self.scan;
        row.result_list_id = s.result_list_id;
        row.status = s.status;
        row.mode = s.mode;
        row.snapshot_list_id = s.snapshot_list_id;
        row.seed = s.seed;
        row.cursor = s.cursor;
        row.total = s.total;
        row.spec_hash = s.spec_hash.clone();
        row.rescan_snapshot_list_id = s.rescan_snapshot_list_id;
        row.rescan_cursor = s.rescan_cursor;
        row.rescan_total = s.rescan_total;
        row.found = s.found;
        row.removed = s.removed;
        row.last_error = s.last_error.clone();
        row.started_at = s.started_at;
        row.finished_at = s.finished_at;
        let _ = self.db.save_ip_scan(&row);
    }

    /// `saveProgress`: a rescan's cursor never passes the rows still waiting for their family to pass.
    fn save_progress(&self) {
        if !self.persist() {
            return;
        }
        let cursor = if self.rescan_pass() {
            self.scan.rescan_cursor.min(self.removals.unresolved_from())
        } else {
            self.scan.cursor
        };
        let _ = self.db.save_ip_scan_progress(
            self.scan_id,
            self.scan.mode,
            cursor,
            self.scan.active_total(),
            self.scan.found,
            self.scan.removed,
        );
    }

    fn delete_list(&mut self, list_id: i64) {
        if list_id < 0 || !self.persist() {
            return;
        }
        let _ = self.db.delete_ip_list(list_id, false);
        self.lists_touched = true;
    }

    /// `countTargets`: a count-only probe; `Err("")` when stopped.
    async fn count_targets(&mut self, spec: pb::ScanTargetSpec) -> Result<u64, String> {
        let request = pb::ScanProbeRequest {
            session_id: Some(self.shared.session_id.clone()),
            spec: Some(spec),
            cursor: Some(0),
            max_targets: Some(0),
            ..Default::default()
        };
        let response = self
            .core
            .scan_probe(request, Duration::from_millis(COUNT_TIMEOUT_MS))
            .await;
        let (ok, response, error) = match response {
            Ok(r) => {
                let e = r.error().to_owned();
                (true, r, e)
            }
            Err(e) => (false, pb::ScanProbeResponse::default(), e),
        };
        if !ok || !error.is_empty() {
            if is_stopped_error(&error) {
                self.shared.stop.store(true, Ordering::SeqCst);
            }
            if self.stopped() {
                return Err(String::new());
            }
            return Err(if error.is_empty() {
                t("The core did not answer the probe request", &[])
            } else {
                error
            });
        }
        let invalid = response.invalid_entries();
        if invalid > 0 {
            self.shared
                .push_log(tn("Skipped %n invalid entry(ies)", invalid, &[]));
        }
        Ok(response.total())
    }

    /// `beginChunk`: counters are idle between chunks, and a restarted core counts from zero again.
    async fn begin_chunk(&mut self, chunk_start: u64, chunk_size: u64) {
        // The core computes after_seq + 1, so max() would wrap and return the newest events.
        let counters = self
            .core
            .query_scan(self.shared.session_id.clone(), i64::MAX - 1)
            .await;
        let mut live = self.shared.live.lock().expect("live");
        if let Ok(c) = counters {
            live.last_probed = c.probed();
        }
        live.base_probed = live.last_probed;
        live.chunk_start = chunk_start;
        live.chunk_size = chunk_size;
        live.chunk_active = true;
        live.state.tested = chunk_start;
    }
}

/// `pollLoop`/`pollOnce`: the core's events as log lines, and progress inside the chunk in flight.
struct Poller {
    shared: Arc<ResolverShared>,
    core: Arc<dyn ScanCore>,
    last_seq: i64,
}

impl Poller {
    async fn run(mut self) {
        while !self.shared.poll_stop.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(POLL_INTERVAL_MS)).await;
            if self.shared.poll_stop.load(Ordering::SeqCst) {
                break;
            }
            self.poll_once().await;
        }
    }

    async fn poll_once(&mut self) {
        let Ok(response) = self
            .core
            .query_scan(self.shared.session_id.clone(), self.last_seq)
            .await
        else {
            return;
        };
        if self.shared.poll_stop.load(Ordering::SeqCst) {
            return;
        }
        // A lower sequence means the core restarted and the session began anew from 1.
        let seq = response.last_seq();
        self.last_seq = if seq < self.last_seq { 0 } else { seq };
        let keep = throne_model::scanner::resolver::LOG_LINES;
        let events = &response.events;
        let lines: Vec<String> = events[events.len().saturating_sub(keep)..]
            .iter()
            .filter_map(format_event)
            .collect();
        let mut changed = !lines.is_empty();
        {
            let mut live = self.shared.live.lock().expect("live");
            live.last_probed = live.last_probed.max(response.probed());
            for line in lines {
                push_line(&mut live.state.log, line);
            }
            if live.chunk_active {
                let in_chunk =
                    (live.last_probed - live.base_probed).clamp(0, live.chunk_size as i64) as u64;
                if live.chunk_start + in_chunk > live.state.tested {
                    live.state.tested = live.chunk_start + in_chunk;
                    changed = true;
                }
            }
        }
        if changed {
            self.shared.notify_progress();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events() {
        let ev = |kind: &str, phase: &str| pb::ScanEvent {
            kind: Some(kind.into()),
            phase: Some(phase.into()),
            target: Some("1.1.1.1:53".into()),
            latency_ms: Some(12),
            error: Some("timeout".into()),
            seq: Some(1),
        };
        assert_eq!(
            format_event(&ev("start", "dns")).as_deref(),
            Some("Testing 1.1.1.1:53 (DNS)")
        );
        assert_eq!(
            format_event(&ev("fail", "url")).as_deref(),
            Some("1.1.1.1:53 failed data check: timeout")
        );
        assert_eq!(
            format_event(&ev("ok", "dns")).as_deref(),
            Some("1.1.1.1:53 relays the DNS tunnel (12 ms)")
        );
        assert_eq!(format_event(&ev("ok", "warp")), None);
    }

    #[test]
    fn entries_are_canonical() {
        assert_eq!(entry("1.1.1.1", 53, 4).cidr, "1.1.1.1");
        assert_eq!(entry("2606:4700:0::1", 53, 4).cidr, "2606:4700::1");
        assert_eq!(entry("junk", 53, 4).cidr, "junk");
        let spec = build_spec(
            &[IpListEntry::new("1.1.1.0/24", 0)],
            &[53],
            "merge",
            true,
            9,
        );
        assert_eq!(spec.entries[0].cidr(), "1.1.1.0/24");
        assert_eq!(spec.port_mode(), "merge");
        assert_eq!(spec.seed(), 9);
    }
}
