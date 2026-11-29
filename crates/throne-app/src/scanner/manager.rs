//! `ScanManager` (`src/scanner/ScanManager.cpp`) and the GUI-free half of `ScannerUi.cpp`: it owns every run,
//! so scans outlive their windows, and is the API the IP Lists, Scan Instance and WARP Finder views call.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use throne_db::Database;
use throne_model::Profile;
use throne_model::scanner::presets::{
    MASQUE_ENDPOINTS, WARP_MASQUE_LIST, WARP_WIREGUARD_LIST, WIREGUARD_RANGES,
};
use throne_model::scanner::scan::result_list_name;
use throne_model::scanner::{
    IpList, IpListEntry, IpScan, ListRole, ScanKind, ScanStatus, entries_from_cidrs, profiles,
};

use super::resolver_worker::ResolverWorker;
use super::warp_worker::WarpWorker;
use super::{RunHooks, ScanBuilds, ScanCore, ScanLiveState, ScanRun, t, tn};

/// `kScanManagerProgressIntervalMs`: progress signals are coalesced.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(250);

/// `StartMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartMode {
    /// Falls back to the initial pass when there is nothing to continue.
    Resume,
    FromInitial,
    RescanResults,
}

/// `StartResult`: `targets_changed` means a paused scan cannot resume; the view asks "The targets changed
/// since this scan was paused, so it cannot resume. Start over from the beginning?" and starts again with
/// [`StartMode::FromInitial`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StartResult {
    pub error: String,
    pub targets_changed: bool,
}

impl StartResult {
    pub fn ok(&self) -> bool {
        self.error.is_empty() && !self.targets_changed
    }

    fn error(text: String) -> Self {
        Self {
            error: text,
            targets_changed: false,
        }
    }
}

/// `ScanManager`'s signals plus `IpListUpdater::listsChanged`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanEvent {
    /// Live state changed (coalesced to one per 250 ms per scan).
    Progress(i64),
    /// Started, pausing or ended.
    Status(i64),
    /// The result list (or a finder's hits) changed.
    Results(i64),
    /// Scans were added, renamed or deleted.
    ScansChanged,
    /// IP lists were added, changed or deleted.
    ListsChanged,
}

/// Called from any thread; must not block.
pub type ScanListener = Arc<dyn Fn(ScanEvent) + Send + Sync>;

#[derive(Default)]
struct State {
    /// Finder runs share it under negative ids.
    workers: HashMap<i64, Arc<dyn ScanRun>>,
    watched: HashSet<i64>,
    persist_disabled: bool,
    /// Ended finder runs keep their final state until forgotten.
    finders: HashMap<i64, ScanLiveState>,
    next_finder_id: i64,
    pending_progress: HashSet<i64>,
    timer_armed: bool,
}

struct Inner {
    db_path: PathBuf,
    core: Arc<dyn ScanCore>,
    builds: Arc<dyn ScanBuilds>,
    handle: tokio::runtime::Handle,
    listener: ScanListener,
    state: Mutex<State>,
}

/// Clones share one manager.
#[derive(Clone)]
pub struct ScanManager {
    inner: Arc<Inner>,
}

impl ScanManager {
    /// `ScanManager::ScanManager`, once at startup: rows still Running after a crash become Paused
    /// (`NormalizeInterrupted`), orphaned snapshot lists are deleted, and scans whose DNS tunnel profile is
    /// gone are deleted with their result lists kept as user lists.
    pub fn new(
        db_path: PathBuf,
        core: Arc<dyn ScanCore>,
        builds: Arc<dyn ScanBuilds>,
        handle: tokio::runtime::Handle,
        listener: ScanListener,
    ) -> Result<Self, String> {
        let manager = Self {
            inner: Arc::new(Inner {
                db_path,
                core,
                builds,
                handle,
                listener,
                state: Mutex::new(State {
                    next_finder_id: -1,
                    ..State::default()
                }),
            }),
        };
        let db = manager.db()?;
        db.normalize_interrupted_scans()
            .map_err(|e| e.to_string())?;
        for id in db.orphaned_ip_lists().unwrap_or_default() {
            let _ = db.detach_ip_list(id);
            let _ = db.delete_ip_list(id, true);
        }
        for id in profileless_scans(&db) {
            manager.delete_scan(id, false);
        }
        Ok(manager)
    }

    fn db(&self) -> Result<Database, String> {
        Database::open(&self.inner.db_path).map_err(|e| e.to_string())
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.inner.state.lock().expect("scan manager state")
    }

    fn emit(&self, event: ScanEvent) {
        (self.inner.listener)(event);
    }

    /// `Start`.
    pub fn start(&self, scan_id: i64, mode: StartMode) -> StartResult {
        if self.state().workers.contains_key(&scan_id) {
            return StartResult::error(t("The scan is already running", &[]));
        }
        let db = match self.db() {
            Ok(db) => db,
            Err(e) => return StartResult::error(e),
        };
        let Some(scan) = db
            .ip_scan(scan_id)
            .ok()
            .flatten()
            .filter(|s| s.kind == ScanKind::Resolver)
        else {
            return StartResult::error(t("The scan no longer exists", &[]));
        };
        let base = match resolve_scan_base(&db, &scan) {
            Ok(base) => base,
            Err(e) if e.is_empty() => {
                return StartResult::error(t("The scan's profile cannot be used", &[]));
            }
            Err(e) => return StartResult::error(e),
        };
        let mut effective = mode;
        if mode == StartMode::Resume && !scan.rescan_resumable() {
            if !scan.can_resume_initial() {
                effective = StartMode::FromInitial;
            } else if scan.spec_hash != scan.config.target_spec_hash(scan.base_list_id) {
                return StartResult {
                    error: String::new(),
                    targets_changed: true,
                };
            }
        }
        let header = |id: i64| -> Option<IpList> {
            if id < 0 {
                return None;
            }
            db.ip_lists(true).ok()?.into_iter().find(|l| l.id == id)
        };
        match effective {
            StartMode::FromInitial => match header(scan.base_list_id) {
                None => return StartResult::error(t("Choose the IP list to scan", &[])),
                Some(list) if list.entry_count <= 0 => {
                    return StartResult::error(t("The IP list to scan is empty", &[]));
                }
                Some(_) => {}
            },
            StartMode::RescanResults => match header(scan.result_list_id) {
                Some(list) if list.related_test_id == scan_id && list.entry_count > 0 => {}
                _ => return StartResult::error(t("The result list is empty", &[])),
            },
            StartMode::Resume => {}
        }
        let worker = match ResolverWorker::new(
            scan,
            effective,
            base,
            self.inner.core.clone(),
            self.inner.builds.clone(),
            self.inner.db_path.clone(),
            self.hooks_for(scan_id),
        ) {
            Ok(w) => w,
            Err(e) => return StartResult::error(e),
        };
        let _ = db.save_ip_scan_status(scan_id, ScanStatus::Running, "");
        {
            let mut state = self.state();
            state.persist_disabled = false;
            state.workers.insert(scan_id, worker.shared());
        }
        self.emit(ScanEvent::Status(scan_id));
        worker.start(&self.inner.handle);
        StartResult::default()
    }

    fn hooks_for(&self, scan_id: i64) -> RunHooks {
        let weak: Weak<Inner> = Arc::downgrade(&self.inner);
        let upgrade = move || weak.upgrade().map(|inner| ScanManager { inner });
        let (p, r, f, l) = (upgrade.clone(), upgrade.clone(), upgrade.clone(), upgrade);
        RunHooks {
            progress: Arc::new(move || {
                if let Some(m) = p()
                    && m.tracked(scan_id)
                {
                    m.queue_progress(scan_id);
                }
            }),
            results: Arc::new(move || {
                if let Some(m) = r()
                    && m.tracked(scan_id)
                {
                    m.emit(ScanEvent::Results(scan_id));
                }
            }),
            finished: Arc::new(move || {
                if let Some(m) = f() {
                    m.on_worker_finished(scan_id);
                }
            }),
            lists_changed: Arc::new(move || {
                if let Some(m) = l() {
                    m.emit(ScanEvent::ListsChanged);
                }
            }),
        }
    }

    /// `scanManagerQueueProgress`: one Progress per scan per 250 ms.
    fn queue_progress(&self, scan_id: i64) {
        let arm = {
            let mut state = self.state();
            state.pending_progress.insert(scan_id);
            !std::mem::replace(&mut state.timer_armed, true)
        };
        if !arm {
            return;
        }
        let weak = Arc::downgrade(&self.inner);
        self.inner.handle.spawn(async move {
            tokio::time::sleep(PROGRESS_INTERVAL).await;
            let Some(inner) = weak.upgrade() else {
                return;
            };
            let manager = ScanManager { inner };
            let pending = {
                let mut state = manager.state();
                state.timer_armed = false;
                std::mem::take(&mut state.pending_progress)
            };
            for id in pending {
                manager.emit(ScanEvent::Progress(id));
            }
        });
    }

    fn send_stop(&self, session_id: String) {
        let core = self.inner.core.clone();
        self.inner
            .handle
            .spawn(async move { core.stop_scan(session_id).await });
    }

    /// `Pause`: asynchronous; the run persists its position and a Status event follows when it has stopped.
    /// Stops a finder run too.
    pub fn pause(&self, scan_id: i64) {
        let worker = self.state().workers.get(&scan_id).cloned();
        let Some(worker) = worker else {
            return;
        };
        if worker.is_stopping() {
            return;
        }
        worker.request_stop();
        self.send_stop(worker.session_id());
        self.emit(ScanEvent::Status(scan_id));
    }

    /// `StopAll`: `persist = false` (a backup restore) means no database write from any run after this call.
    /// Finder runs stop too.
    pub fn stop_all(&self, persist: bool) {
        let (workers, write) = {
            let mut state = self.state();
            if !persist {
                state.persist_disabled = true;
            }
            // After a restore, a stopped run still in the map must not touch the restored rows.
            let write = persist && !state.persist_disabled;
            let workers: Vec<(i64, Arc<dyn ScanRun>)> =
                state.workers.iter().map(|(k, v)| (*k, v.clone())).collect();
            (workers, write)
        };
        let db = self.db().ok();
        for (id, worker) in workers {
            if !persist {
                worker.disable_persist();
            }
            worker.request_stop();
            self.send_stop(worker.session_id());
            if write
                && id >= 0
                && !worker.is_finalized()
                && let Some(db) = &db
            {
                let _ = db.save_ip_scan_status(id, ScanStatus::Paused, "");
            }
        }
    }

    pub fn is_running(&self, scan_id: i64) -> bool {
        self.state().workers.contains_key(&scan_id)
    }

    /// `RunningScans`: saved scans only, never finder runs.
    pub fn running_scans(&self) -> Vec<i64> {
        let mut ids: Vec<i64> = self
            .state()
            .workers
            .keys()
            .copied()
            .filter(|&id| id >= 0)
            .collect();
        ids.sort_unstable();
        ids
    }

    /// `LiveState`: a running scan's, an ended finder's, or a saved scan's stored counts.
    pub fn live_state(&self, scan_id: i64) -> ScanLiveState {
        {
            let state = self.state();
            if let Some(worker) = state.workers.get(&scan_id) {
                return worker.live_state();
            }
            if scan_id < 0 {
                return state.finders.get(&scan_id).cloned().unwrap_or_default();
            }
        }
        let Some(scan) = self
            .db()
            .ok()
            .and_then(|db| db.ip_scan(scan_id).ok().flatten())
        else {
            return ScanLiveState::default();
        };
        row_state(&scan)
    }

    /// `SetWatched`: a visible window showing the scan keeps it out of the data view.
    pub fn set_watched(&self, scan_id: i64, watched: bool) {
        if scan_id < 0 {
            return;
        }
        let mut state = self.state();
        if watched {
            state.watched.insert(scan_id);
        } else {
            state.watched.remove(&scan_id);
        }
    }

    pub fn is_watched(&self, scan_id: i64) -> bool {
        self.state().watched.contains(&scan_id)
    }

    /// The data view's scanner panel (`MainWindow::refreshScannerDataView`): every running saved scan no
    /// window is showing, with its name, tested, total and found.
    pub fn scanner_panel(&self) -> Vec<crate::data_view::Scan> {
        let ids: Vec<i64> = self
            .running_scans()
            .into_iter()
            .filter(|id| !self.is_watched(*id))
            .collect();
        if ids.is_empty() {
            return Vec::new();
        }
        let db = self.db().ok();
        ids.into_iter()
            .map(|id| {
                let name = db
                    .as_ref()
                    .and_then(|db| db.ip_scan(id).ok().flatten())
                    .map(|s| s.name)
                    .unwrap_or_default();
                let live = self.live_state(id);
                crate::data_view::Scan {
                    name,
                    tested: live.tested,
                    total: live.total,
                    found: live.found,
                }
            })
            .collect()
    }

    /// `DeleteScan`: refuses while running; `delete_result_list = false` keeps the result list as a user list.
    pub fn delete_scan(&self, scan_id: i64, delete_result_list: bool) -> String {
        if scan_id < 0 {
            return String::new();
        }
        if self.is_running(scan_id) {
            return t("Pause the scan first", &[]);
        }
        let Ok(db) = self.db() else {
            return String::new();
        };
        let scan = db.ip_scan(scan_id).ok().flatten();
        let snapshot_id = scan.as_ref().map_or(-1, |s| s.snapshot_list_id);
        let rescan_snapshot_id = scan.as_ref().map_or(-1, |s| s.rescan_snapshot_list_id);
        let mut doomed = Vec::new();
        for mut header in db.ip_lists(true).unwrap_or_default() {
            if header.role == ListRole::ScanSnapshot
                && (header.related_test_id == scan_id
                    || header.id == snapshot_id
                    || header.id == rescan_snapshot_id)
            {
                doomed.push(header.id);
            } else if header.role == ListRole::ScanResult && header.related_test_id == scan_id {
                if delete_result_list {
                    doomed.push(header.id);
                } else {
                    header.role = ListRole::User;
                    header.related_test_id = -1;
                    let _ = db.save_ip_list_header(&header);
                }
            }
        }
        for &id in &doomed {
            let _ = db.detach_ip_list(id);
        }
        let _ = db.delete_ip_scan(scan_id);
        self.state().watched.remove(&scan_id);
        self.emit(ScanEvent::ScansChanged);
        for id in doomed {
            let _ = db.delete_ip_list(id, true);
        }
        self.emit(ScanEvent::ListsChanged);
        String::new()
    }

    /// `RenameScan`: the scan and its own result list.
    pub fn rename_scan(&self, scan_id: i64, name: &str) {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return;
        }
        let Ok(db) = self.db() else {
            return;
        };
        let Some(mut scan) = db.ip_scan(scan_id).ok().flatten() else {
            return;
        };
        if scan.name != trimmed {
            scan.name = trimmed.to_owned();
            let _ = db.save_ip_scan(&scan);
        }
        if scan.result_list_id >= 0
            && let Some(mut result) = db.ip_list_header(scan.result_list_id).ok().flatten()
            && result.role == ListRole::ScanResult
            && result.related_test_id == scan_id
        {
            let name = result_list_name(trimmed);
            if result.name != name {
                result.name = name;
                let _ = db.save_ip_list_header(&result);
            }
        }
        self.emit(ScanEvent::ScansChanged);
        self.emit(ScanEvent::ListsChanged);
    }

    /// `EnsureResultList`: a running scan's worker owns its row and creates the list itself.
    pub fn ensure_result_list(&self, scan_id: i64) -> i64 {
        let Ok(db) = self.db() else {
            return -1;
        };
        let Some(mut scan) = db.ip_scan(scan_id).ok().flatten() else {
            return -1;
        };
        if self.is_running(scan_id) {
            return scan.result_list_id;
        }
        let previous = scan.result_list_id;
        let Ok(id) = db.ensure_scan_result_list(&mut scan) else {
            return -1;
        };
        if id != previous {
            let _ = db.save_ip_scan(&scan);
            self.emit(ScanEvent::ListsChanged);
        }
        id
    }

    pub fn notify_scans_changed(&self) {
        self.emit(ScanEvent::ScansChanged);
    }

    /// `StartWarpFinder`: a one-off WARP search on a deep copy of `base` (an editor's unsaved draft works).
    /// The run writes nothing to the database, except putting back a deleted default WARP list for its
    /// seeds; hits arrive in `live_state(id).hits`. Returns the run id (< 0).
    pub fn start_warp_finder(&self, base: &Profile) -> Result<i64, String> {
        let copy = profiles::clone_warp_scan_base(base).map_err(|e| t(e, &[]))?;
        let seeds = self.warp_seeds(profiles::warp_carrier(&copy) == "masque");
        let id = {
            let mut state = self.state();
            let id = state.next_finder_id;
            state.next_finder_id -= 1;
            id
        };
        let worker = WarpWorker::new(
            id,
            copy,
            seeds,
            self.inner.core.clone(),
            self.inner.builds.clone(),
            self.hooks_for(id),
        );
        self.state().workers.insert(id, worker.shared());
        self.emit(ScanEvent::Status(id));
        worker.start(&self.inner.handle);
        Ok(id)
    }

    /// `scanManagerWarpSeeds`: the carrier's default list, put back if it was deleted; the presets when it
    /// cannot be or holds nothing.
    fn warp_seeds(&self, masque: bool) -> Vec<IpListEntry> {
        let name = if masque {
            WARP_MASQUE_LIST
        } else {
            WARP_WIREGUARD_LIST
        };
        let mut entries = Vec::new();
        if let Ok(db) = self.db() {
            let existed = db.default_ip_list_id(name).ok().flatten().is_some();
            if let Ok(Some(id)) = db.ensure_default_ip_list(name) {
                if !existed {
                    self.emit(ScanEvent::ListsChanged);
                }
                entries = db.ip_list_entries(id, 0, None).unwrap_or_default();
            }
        }
        if entries.is_empty() {
            entries = entries_from_cidrs(
                if masque {
                    MASQUE_ENDPOINTS
                } else {
                    WIREGUARD_RANGES
                },
                0,
            );
        }
        entries
    }

    /// `ForgetWarpFinder`: stops a finder run if it is still running and drops its state.
    pub fn forget_warp_finder(&self, id: i64) {
        if id >= 0 {
            return;
        }
        let worker = {
            let mut state = self.state();
            state.finders.remove(&id);
            state.pending_progress.remove(&id);
            state.workers.remove(&id)
        };
        // The run winds down on its own tasks; nothing it reports reaches views any more.
        if let Some(worker) = worker
            && !worker.is_stopping()
        {
            worker.request_stop();
            self.send_stop(worker.session_id());
        }
    }

    /// False for a finder run already forgotten, whose late signals nobody wants.
    fn tracked(&self, scan_id: i64) -> bool {
        let state = self.state();
        scan_id >= 0 || state.workers.contains_key(&scan_id) || state.finders.contains_key(&scan_id)
    }

    fn on_worker_finished(&self, scan_id: i64) {
        {
            let mut state = self.state();
            state.pending_progress.remove(&scan_id);
            if scan_id < 0 {
                let Some(worker) = state.workers.get(&scan_id).cloned() else {
                    return;
                };
                let mut live = worker.live_state();
                live.running = false;
                live.stopping = false;
                state.finders.insert(scan_id, live);
            }
        }
        // Still registered, so views read the worker's final log and stage.
        self.emit(ScanEvent::Progress(scan_id));
        self.state().workers.remove(&scan_id);
        self.emit(ScanEvent::Status(scan_id));
    }

    /// `ScannerUi::FindResolvers` without its dialogs: the newest resolver scan of the profile, renamed to
    /// "Resolvers for <profile>", or a new one. The view then opens the Scan Instance dialog on the id.
    pub fn find_resolvers_scan(&self, profile_id: i64) -> Result<i64, String> {
        let db = self.db()?;
        let profile = if profile_id >= 0 {
            db.profile(profile_id).ok().flatten()
        } else {
            None
        };
        let Some(profile) = profile.filter(profiles::is_dns_tunnel_base) else {
            return Err(t(
                "Only a saved DNSTT, MasterDNS or XDNS profile can be used to find resolvers; save the profile first.",
                &[],
            ));
        };
        let name = t("Resolvers for %1", &[profile.name()]).trim().to_owned();
        let newest = db
            .ip_scans()
            .unwrap_or_default()
            .into_iter()
            .filter(|s| s.kind == ScanKind::Resolver && s.config.resolver_profile_id == profile_id)
            .max_by_key(|s| s.id);
        let Some(newest) = newest else {
            let mut scan = IpScan::new(ScanKind::Resolver);
            scan.name = name;
            scan.config.resolver_profile_id = profile_id;
            if !db.add_ip_scan(&mut scan).unwrap_or(false) {
                return Err(t("Failed to store the scan.", &[]));
            }
            self.notify_scans_changed();
            return Ok(scan.id);
        };
        let result = if newest.result_list_id >= 0 {
            db.ip_list_header(newest.result_list_id).ok().flatten()
        } else {
            None
        };
        let stale =
            newest.name != name || result.is_some_and(|r| r.name != result_list_name(&name));
        // Renaming saves the whole row, which would race a running scan's progress writes.
        if stale && !self.is_running(newest.id) {
            self.rename_scan(newest.id, &name);
        }
        Ok(newest.id)
    }

    /// `ScannerUi::ConfirmStartOver`'s question, `None` when starting over loses nothing.
    pub fn start_over_question(&self, scan: &IpScan) -> Option<String> {
        if scan.is_resumable() {
            return Some(t(
                "This scan stopped partway. Starting over discards its progress. Continue?",
                &[],
            ));
        }
        let results = self.result_count(scan);
        (results > 0).then(|| {
            tn(
                "Starting over keeps the %n current result(s) until the first new one replaces them. Continue?",
                results,
                &[],
            )
        })
    }

    /// `ScannerUi::ResultCount`.
    pub fn result_count(&self, scan: &IpScan) -> i64 {
        if scan.result_list_id < 0 {
            return 0;
        }
        self.db()
            .ok()
            .and_then(|db| db.ip_list_entry_count(scan.result_list_id).ok())
            .unwrap_or(0)
    }
}

/// `ScannerUi::RowState`.
pub fn row_state(scan: &IpScan) -> ScanLiveState {
    ScanLiveState {
        tested: scan.active_cursor(),
        total: scan.active_total(),
        found: scan.found,
        removed: scan.removed,
        error: scan.last_error.clone(),
        ..ScanLiveState::default()
    }
}

/// `ScannerUi::StatusLine`: "Running · Probing · 40 / 100 (40%) · 3 found", and whether it ends on an error.
pub fn status_line(scan: &IpScan, live: &ScanLiveState, with_stage: bool) -> (String, bool) {
    let mut parts = Vec::new();
    let mut show_counts = true;
    if live.running {
        parts.push(if live.stopping {
            t("Pausing…", &[])
        } else {
            t("Running", &[])
        });
        if with_stage && !live.stopping && !live.stage.is_empty() {
            parts.push(live.stage.clone());
        }
    } else {
        match scan.status {
            ScanStatus::Idle => {
                parts.push(t("Idle", &[]));
                show_counts = false;
            }
            ScanStatus::Running | ScanStatus::Paused => parts.push(t("Paused", &[])),
            ScanStatus::Completed => parts.push(t("Completed", &[])),
            ScanStatus::Failed => parts.push(t("Failed", &[])),
        }
    }
    if show_counts {
        let finished = !live.running && scan.status == ScanStatus::Completed;
        if live.total > 0 && !finished {
            let permille = (live.tested.saturating_mul(1000) / live.total).min(1000);
            parts.push(t(
                "%1 / %2 (%3%)",
                &[
                    &live.tested.to_string(),
                    &live.total.to_string(),
                    &(permille / 10).to_string(),
                ],
            ));
        }
        if live.found > 0 || finished {
            parts.push(tn("%n found", live.found, &[]));
        }
        if live.removed > 0 {
            parts.push(tn("%n removed", live.removed, &[]));
        }
    }
    let error = !live.error.is_empty();
    if error {
        parts.push(live.error.clone());
    }
    (parts.join(" · "), error)
}

/// `ResolveScanBase`: a resolver scan's DNS tunnel profile, always a copy.
fn resolve_scan_base(db: &Database, scan: &IpScan) -> Result<Profile, String> {
    let id = scan.config.resolver_profile_id;
    let live = if id >= 0 {
        db.profile(id).ok().flatten()
    } else {
        None
    };
    let Some(live) = live else {
        return Err(t(profiles::CHOOSE_DNS_TUNNEL, &[]));
    };
    if !profiles::is_dns_tunnel_base(&live) {
        return Err(t(profiles::ONLY_DNS_TUNNELS, &[]));
    }
    let mut copy = live;
    copy.id = -1;
    Ok(copy)
}

/// `scanManagerProfilelessScans`: a resolver scan is reached only through its DNS tunnel profile, so once
/// that is gone nothing can open it.
fn profileless_scans(db: &Database) -> Vec<i64> {
    db.ip_scans()
        .unwrap_or_default()
        .into_iter()
        .filter(|s| {
            s.config.resolver_profile_id < 0
                || db
                    .profile(s.config.resolver_profile_id)
                    .ok()
                    .flatten()
                    .is_none()
        })
        .map(|s| s.id)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_lines() {
        let mut scan = IpScan::new(ScanKind::Resolver);
        let mut live = ScanLiveState::default();
        assert_eq!(status_line(&scan, &live, true), ("Idle".to_owned(), false));
        live.running = true;
        live.stage = "Probing".into();
        live.tested = 40;
        live.total = 120;
        live.found = 3;
        assert_eq!(
            status_line(&scan, &live, true).0,
            "Running · Probing · 40 / 120 (33%) · 3 found"
        );
        live.stopping = true;
        assert_eq!(
            status_line(&scan, &live, true).0,
            "Pausing… · 40 / 120 (33%) · 3 found"
        );
        live = ScanLiveState {
            total: 10,
            tested: 10,
            error: String::new(),
            ..ScanLiveState::default()
        };
        scan.status = ScanStatus::Completed;
        assert_eq!(status_line(&scan, &live, false).0, "Completed · 0 found");
        scan.status = ScanStatus::Failed;
        live.error = "Network appears to be down".into();
        live.removed = 2;
        assert_eq!(
            status_line(&scan, &live, false),
            (
                "Failed · 10 / 10 (100%) · 2 removed · Network appears to be down".to_owned(),
                true
            )
        );
    }
}
