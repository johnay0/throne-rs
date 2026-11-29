//! Throne 1.4.5's scanner engine without its windows (`src/scanner/{ScanManager,ScanWorker,WarpWorker,
//! IpListUpdater}.cpp`, the GUI-free half of `src/ui/scanner/ScannerUi.cpp`): saved DNS resolver scans, the
//! one-off WARP endpoint finder, and IP lists fetched from a URL. The pure logic lives in
//! `throne_model::scanner`, storage in throne-db.
//!
//! The runs talk to the core through [`ScanCore`] and build profiles through [`ScanBuilds`], so tests drive
//! them with fakes; [`EngineCore`] and [`DbBuilds`] are the real ones.

// Not wired into the GUI or the API yet; the re-exports below are its API.
#![allow(dead_code)] // the IP Lists and Scan Instance dialogs are not wired yet

mod builds;
mod core;
mod manager;
mod resolver_worker;
mod updater;
mod warp_worker;

#[cfg(test)]
mod fakes;

#[allow(unused_imports)]
pub use builds::{DbBuilds, ResolverProbe, ScanBuilds, ScanTestBuild};
#[allow(unused_imports)]
pub use core::{BoxFut, CoreResult, EngineCore, ScanCore};
#[allow(unused_imports)]
pub use manager::{ScanEvent, ScanListener, ScanManager, StartMode, StartResult, status_line};
#[allow(unused_imports)]
pub use updater::{
    Fetcher, HttpFetcher, ImportOutcome, IpListUpdater, fetch_entries, parse_import_bytes,
};

use std::sync::Arc;

use throne_model::scanner::IpListEntry;

/// `ScanLiveState`: what a view shows of a run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanLiveState {
    pub running: bool,
    pub stopping: bool,
    pub tested: u64,
    pub total: u64,
    pub found: i64,
    pub removed: i64,
    pub stage: String,
    /// The last `LOG_LINES` lines.
    pub log: Vec<String>,
    pub error: String,
    /// WARP runs: plain WireGuard got no answer, AmneziaWG junk did.
    pub warp_junk: bool,
    /// WARP runs: MASQUE over HTTP/3 got no answer, HTTP/2 did.
    pub warp_http2: bool,
    /// Finder runs only: confirmed endpoints, best first.
    pub hits: Vec<IpListEntry>,
}

/// `ScanRunHooks`: called from the run's tasks.
#[derive(Clone)]
pub(crate) struct RunHooks {
    pub progress: Arc<dyn Fn() + Send + Sync>,
    pub results: Arc<dyn Fn() + Send + Sync>,
    /// Once, after the last database write.
    pub finished: Arc<dyn Fn() + Send + Sync>,
    /// `IpListUpdater::NotifyListsChanged`.
    pub lists_changed: Arc<dyn Fn() + Send + Sync>,
}

impl RunHooks {
    #[cfg(test)]
    pub fn none() -> Self {
        Self {
            progress: Arc::new(|| {}),
            results: Arc::new(|| {}),
            finished: Arc::new(|| {}),
            lists_changed: Arc::new(|| {}),
        }
    }
}

/// `ScanRun`: one running scan; the manager owns it while it works on tasks of its own.
pub(crate) trait ScanRun: Send + Sync {
    /// The caller also sends StopScan, which ends the RPC in flight.
    fn request_stop(&self);
    fn disable_persist(&self);
    fn is_stopping(&self) -> bool;
    /// The final status is stored; a later status write would overwrite it.
    fn is_finalized(&self) -> bool;
    fn live_state(&self) -> ScanLiveState;
    fn session_id(&self) -> String;
}

/// `tr` with Qt's `%1`.. arguments (`QString::arg` replaces every occurrence).
pub(crate) fn t(template: &str, args: &[&str]) -> String {
    let mut out = crate::i18n::tr(template);
    for (i, v) in args.iter().enumerate() {
        out = out.replace(&format!("%{}", i + 1), v);
    }
    out
}

/// `tr(text, nullptr, n)` then `.arg(...)`: `%n` is the count.
pub(crate) fn tn(template: &str, n: impl std::fmt::Display, args: &[&str]) -> String {
    let mut out = crate::i18n::tr(template).replace("%n", &n.to_string());
    for (i, v) in args.iter().enumerate() {
        out = out.replace(&format!("%{}", i + 1), v);
    }
    out
}

/// `MW_show_log`.
pub(crate) fn show_log(line: &str) {
    crate::logbuf::push(line);
}

pub(crate) fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// `scanWorkerIsStopped` / `warpWorkerIsStopped`.
pub(crate) fn is_stopped_error(error: &str) -> bool {
    error.contains("scan stopped")
}

/// Keeps the last `LOG_LINES` lines.
pub(crate) fn push_line(log: &mut Vec<String>, line: String) {
    log.push(line);
    let keep = throne_model::scanner::resolver::LOG_LINES;
    if log.len() > keep {
        log.drain(..log.len() - keep);
    }
}
