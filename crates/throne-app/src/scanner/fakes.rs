//! A scripted core and builds for the scan runs' tests; nothing leaves the process.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use throne_model::Profile;
use throne_model::scanner::warp::Target;
use throne_proto as pb;

use super::builds::{ResolverProbe, ScanBuilds, ScanTestBuild};
use super::core::{BoxFut, CoreResult, ScanCore};

/// Probes pass for the addresses (and, for WARP, `address:port` keys) in `good`; data checks pass for the
/// addresses in `data_ok`.
#[derive(Default)]
pub struct FakeCore {
    pub good: Mutex<HashSet<String>>,
    pub data_ok: Mutex<HashSet<String>>,
    pub system_resolvers: Vec<String>,
    pub network_up: bool,
    pub probed: AtomicI64,
    pub stops: Mutex<Vec<String>>,
    pub probe_calls: AtomicI64,
    /// WARP probes pass only with AmneziaWG junk in the probed endpoint.
    pub require_junk: bool,
    /// Each probe call (not a count) takes this long, so a test can pause mid-pass.
    pub delay_ms: u64,
}

impl FakeCore {
    pub fn new(good: &[&str]) -> Self {
        Self {
            good: Mutex::new(good.iter().map(|s| (*s).to_owned()).collect()),
            network_up: true,
            system_resolvers: vec!["127.0.0.53".into()],
            ..Self::default()
        }
    }

    pub fn set_good(&self, good: &[&str]) {
        *self.good.lock().unwrap() = good.iter().map(|s| (*s).to_owned()).collect();
    }
}

impl ScanCore for FakeCore {
    fn scan_probe(
        &self,
        req: pb::ScanProbeRequest,
        _timeout: Duration,
    ) -> BoxFut<'_, CoreResult<pb::ScanProbeResponse>> {
        Box::pin(async move {
            let spec = req.spec.clone().unwrap_or_default();
            let total = spec.entries.len() as u64;
            if req.max_targets() == 0 {
                return Ok(pb::ScanProbeResponse {
                    total: Some(total),
                    ..Default::default()
                });
            }
            self.probe_calls.fetch_add(1, Ordering::SeqCst);
            if self.delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
            }
            let junk = req
                .warp
                .as_ref()
                .is_some_and(|w| w.config_json().contains("amnezia_wg"));
            let start = req.cursor() as usize;
            let end = (start + req.max_targets() as usize).min(spec.entries.len());
            let good = self.good.lock().unwrap().clone();
            let warp = req.warp.is_some();
            let mut results = Vec::new();
            for e in &spec.entries[start.min(end)..end] {
                let address = e.cidr().to_owned();
                let probe_port = if e.port() > 0 {
                    e.port()
                } else if warp {
                    2408
                } else {
                    53
                };
                let passed = if warp {
                    good.contains(&format!("{address}:{probe_port}"))
                        && (junk || !self.require_junk)
                } else {
                    good.contains(&address)
                };
                results.push(pb::ScanProbeResult {
                    address: Some(address),
                    port: Some(e.port()),
                    probe_port: Some(probe_port),
                    passed: Some(passed),
                    dns_ms: Some(if passed { 20 } else { 0 }),
                    sent: Some(3),
                    answered: Some(if passed { 3 } else { 0 }),
                    handshake_ms: Some(if passed { 30 } else { 0 }),
                    dns_reason: Some(String::new()),
                    ..Default::default()
                });
            }
            self.probed
                .fetch_add((end - start.min(end)) as i64, Ordering::SeqCst);
            Ok(pb::ScanProbeResponse {
                total: Some(total),
                next_cursor: Some(end as u64),
                results,
                ..Default::default()
            })
        })
    }

    fn query_scan(
        &self,
        _session_id: String,
        _after_seq: i64,
    ) -> BoxFut<'_, CoreResult<pb::QueryScanResponse>> {
        Box::pin(async move {
            Ok(pb::QueryScanResponse {
                probed: Some(self.probed.load(Ordering::SeqCst)),
                last_seq: Some(1),
                events: vec![pb::ScanEvent {
                    seq: Some(1),
                    kind: Some("start".into()),
                    phase: Some("dns".into()),
                    target: Some("1.1.1.1:53".into()),
                    ..Default::default()
                }],
                ..Default::default()
            })
        })
    }

    fn stop_scan(&self, session_id: String) -> BoxFut<'_, ()> {
        Box::pin(async move {
            self.stops.lock().unwrap().push(session_id);
        })
    }

    fn scan_url_test(
        &self,
        req: pb::ScanUrlTestRequest,
        _timeout: Duration,
    ) -> BoxFut<'_, CoreResult<pb::TestResp>> {
        Box::pin(async move {
            let test = req.test.clone().unwrap_or_default();
            let ok = self.data_ok.lock().unwrap().clone();
            let results = test
                .outbound_tags
                .iter()
                .zip(&req.target_labels)
                .map(|(tag, label)| {
                    let address = label.rsplit_once(':').map_or(label.as_str(), |(a, _)| a);
                    let address = address.trim_start_matches('[').trim_end_matches(']');
                    pb::UrlTestResp {
                        outbound_tag: Some(tag.clone()),
                        latency_ms: Some(50),
                        error: Some(if ok.contains(address) {
                            String::new()
                        } else {
                            "timeout".into()
                        }),
                        ..Default::default()
                    }
                })
                .collect();
            Ok(pb::TestResp {
                results,
                ..Default::default()
            })
        })
    }

    fn scan_check_network(
        &self,
        req: pb::ScanCheckNetworkRequest,
    ) -> BoxFut<'_, CoreResult<pb::ScanCheckNetworkResponse>> {
        Box::pin(async move {
            Ok(pb::ScanCheckNetworkResponse {
                up: Some(self.network_up),
                error: Some(String::new()),
                system_resolvers: if req.dns() {
                    self.system_resolvers.clone()
                } else {
                    Vec::new()
                },
            })
        })
    }
}

pub struct FakeBuilds;

impl ScanBuilds for FakeBuilds {
    fn resolver_probe(&self, base: &Profile) -> Result<ResolverProbe, String> {
        Ok(ResolverProbe {
            protocol: throne_model::scanner::profiles::dns_tunnel_protocol(base).to_owned(),
            config_json: "{\"type\":\"dnstt\"}".into(),
            profile_resolvers: Vec::new(),
            vaydns: false,
        })
    }

    fn warp_probe_json(&self, profile: &Profile) -> Result<String, String> {
        Ok(serde_json::Value::Object(profile.outbound.json().clone()).to_string())
    }

    fn validate_warp_base(&self, _profile: &Profile) -> String {
        String::new()
    }

    fn scan_test(&self, _base: &Profile, targets: &[Target]) -> Result<ScanTestBuild, String> {
        Ok(ScanTestBuild {
            config: serde_json::json!({}),
            outbound_tags: (0..targets.len()).map(|i| format!("scan-{i}")).collect(),
            tag2target: (0..targets.len())
                .map(|i| (format!("scan-{i}"), i))
                .collect(),
            ..ScanTestBuild::default()
        })
    }

    fn dns_tunnel_allowance_ms(&self, _profile: &Profile) -> i64 {
        0
    }

    fn test_url(&self) -> String {
        "http://127.0.0.1/".into()
    }
}

/// A fresh database file of its own.
pub fn temp_db(tag: &str) -> (PathBuf, PathBuf) {
    static COUNTER: AtomicI64 = AtomicI64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "throne-scan-{tag}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("throne.db");
    throne_db::Database::open(&path).unwrap();
    (path, dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::{ScanEvent, ScanManager, StartMode};
    use serde_json::json;
    use throne_db::Database;
    use throne_model::Outbound;
    use throne_model::scanner::{IpList, IpListEntry, IpScan, ListRole, ScanKind, ScanStatus};

    fn manager(
        path: &std::path::Path,
        core: Arc<FakeCore>,
    ) -> (ScanManager, Arc<Mutex<Vec<ScanEvent>>>) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let seen = events.clone();
        let m = ScanManager::new(
            path.to_path_buf(),
            core,
            Arc::new(FakeBuilds),
            tokio::runtime::Handle::current(),
            Arc::new(move |e| seen.lock().unwrap().push(e)),
        )
        .unwrap();
        (m, events)
    }

    async fn wait_idle(m: &ScanManager, id: i64) {
        for _ in 0..400 {
            if !m.is_running(id) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("scan {id} did not finish: {:?}", m.live_state(id));
    }

    /// A dnstt profile, a base list of 40 addresses and a resolver scan over it.
    fn resolver_setup(path: &std::path::Path) -> (i64, i64) {
        let mut db = Database::open(path).unwrap();
        let mut profile = Profile::new(
            1,
            Outbound::from_json(
                json!({"type": "dnstt", "tag": "tunnel", "domain": "t.example.com"})
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        );
        let profile_id = db.add_profile(&mut profile).unwrap();
        let mut base = IpList {
            name: "base".into(),
            entries: (1..=40)
                .map(|i| IpListEntry::new(&format!("10.0.0.{i}"), 0))
                .collect(),
            ..IpList::default()
        };
        let base_id = db.add_ip_list(&mut base).unwrap();
        let mut scan = IpScan::new(ScanKind::Resolver);
        scan.name = "Resolvers for tunnel".into();
        scan.base_list_id = base_id;
        scan.config.resolver_profile_id = profile_id;
        db.add_ip_scan(&mut scan).unwrap();
        (scan.id, profile_id)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resolver_scan_passes() {
        let (path, dir) = temp_db("resolver");
        let (scan_id, profile_id) = resolver_setup(&path);
        // Slow enough that the scan still runs when the second start comes.
        let mut fake = FakeCore::new(&["10.0.0.3", "10.0.0.7"]);
        fake.delay_ms = 200;
        let core = Arc::new(fake);
        let (m, events) = manager(&path, core.clone());
        assert_eq!(m.find_resolvers_scan(profile_id).unwrap(), scan_id);

        let started = m.start(scan_id, StartMode::Resume);
        assert!(started.ok(), "{started:?}");
        assert!(
            m.start(scan_id, StartMode::Resume)
                .error
                .contains("already running")
        );
        wait_idle(&m, scan_id).await;

        let db = Database::open(&path).unwrap();
        let scan = db.ip_scan(scan_id).unwrap().unwrap();
        assert_eq!(scan.status, ScanStatus::Completed, "{scan:?}");
        assert_eq!((scan.cursor, scan.total, scan.found), (40, 40, 2));
        assert_eq!(scan.snapshot_list_id, -1);
        let results: Vec<String> = db
            .ip_list_entries(scan.result_list_id, 0, None)
            .unwrap()
            .into_iter()
            .map(|e| e.cidr)
            .collect();
        assert_eq!(results, ["10.0.0.3", "10.0.0.7"]);
        let header = db.ip_list_header(scan.result_list_id).unwrap().unwrap();
        assert_eq!(header.role, ListRole::ScanResult);
        assert!(db.orphaned_ip_lists().unwrap().is_empty());
        let live = m.live_state(scan_id);
        assert_eq!((live.tested, live.total, live.found), (40, 40, 2));
        assert!(
            core.stops
                .lock()
                .unwrap()
                .iter()
                .any(|s| s.starts_with("scan-"))
        );
        let events = events.lock().unwrap().clone();
        assert!(events.contains(&ScanEvent::Status(scan_id)));
        assert!(events.contains(&ScanEvent::Results(scan_id)));
        assert!(m.scanner_panel().is_empty());

        // A rescan drops the row that no longer answers, after its retries.
        core.set_good(&["10.0.0.3"]);
        let started = m.start(scan_id, StartMode::RescanResults);
        assert!(started.ok(), "{started:?}");
        wait_idle(&m, scan_id).await;
        let scan = db.ip_scan(scan_id).unwrap().unwrap();
        assert_eq!((scan.found, scan.removed), (1, 1), "{scan:?}");
        assert_eq!(scan.status, ScanStatus::Completed);
        assert_eq!(scan.rescan_snapshot_list_id, -1);

        // Deleting keeps the results as a user list.
        assert!(m.delete_scan(scan_id, false).is_empty());
        let header = db.ip_list_header(scan.result_list_id).unwrap().unwrap();
        assert_eq!((header.role, header.related_test_id), (ListRole::User, -1));
        assert!(db.ip_scan(scan_id).unwrap().is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resolver_scan_stops_at_its_limit_and_resumes() {
        let (path, dir) = temp_db("limit");
        let (scan_id, _) = resolver_setup(&path);
        {
            let db = Database::open(&path).unwrap();
            let mut scan = db.ip_scan(scan_id).unwrap().unwrap();
            scan.config.stop_after = 1;
            // 32 targets per chunk at the lowest concurrency.
            scan.config.concurrency = 1;
            db.save_ip_scan(&scan).unwrap();
        }
        let core = Arc::new(FakeCore::new(&["10.0.0.3", "10.0.0.38"]));
        let (m, _) = manager(&path, core);
        assert!(m.start(scan_id, StartMode::FromInitial).ok());
        wait_idle(&m, scan_id).await;
        let db = Database::open(&path).unwrap();
        let scan = db.ip_scan(scan_id).unwrap().unwrap();
        assert_eq!(scan.status, ScanStatus::Completed);
        assert_eq!((scan.cursor, scan.found), (32, 1), "{scan:?}");
        // The snapshot stays, so Resume finds more.
        assert!(scan.can_resume_initial());
        assert!(m.start_over_question(&scan).is_some());
        assert!(m.start(scan_id, StartMode::Resume).ok());
        wait_idle(&m, scan_id).await;
        let scan = db.ip_scan(scan_id).unwrap().unwrap();
        assert_eq!((scan.cursor, scan.found), (40, 2), "{scan:?}");

        // A changed target spec cannot resume.
        let mut changed = scan.clone();
        changed.snapshot_list_id = scan.result_list_id;
        changed.cursor = 1;
        changed.config.ports = vec![5353];
        db.save_ip_scan(&changed).unwrap();
        assert!(m.start(scan_id, StartMode::Resume).targets_changed);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn network_down_fails_the_scan() {
        let (path, dir) = temp_db("down");
        let (scan_id, _) = resolver_setup(&path);
        let mut fake = FakeCore::new(&[]);
        fake.network_up = false;
        let (m, _) = manager(&path, Arc::new(fake));
        assert!(m.start(scan_id, StartMode::FromInitial).ok());
        wait_idle(&m, scan_id).await;
        let db = Database::open(&path).unwrap();
        let scan = db.ip_scan(scan_id).unwrap().unwrap();
        assert_eq!(scan.status, ScanStatus::Failed);
        assert_eq!(scan.last_error, "Network appears to be down");
        assert_eq!(m.live_state(scan_id).error, "Network appears to be down");
        // Nothing was changed: no result list yet.
        assert_eq!(scan.result_list_id, -1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn start_refusals() {
        let (path, dir) = temp_db("refuse");
        let core = Arc::new(FakeCore::new(&[]));
        let (m, _) = manager(&path, core);
        assert_eq!(
            m.start(77, StartMode::Resume).error,
            "The scan no longer exists"
        );
        let (scan_id, _) = resolver_setup(&path);
        assert_eq!(
            m.start(scan_id, StartMode::RescanResults).error,
            "The result list is empty"
        );
        let db = Database::open(&path).unwrap();
        let mut scan = db.ip_scan(scan_id).unwrap().unwrap();
        scan.base_list_id = -1;
        db.save_ip_scan(&scan).unwrap();
        assert_eq!(
            m.start(scan_id, StartMode::FromInitial).error,
            "Choose the IP list to scan"
        );
        scan.config.resolver_profile_id = 999;
        db.save_ip_scan(&scan).unwrap();
        assert_eq!(
            m.start(scan_id, StartMode::FromInitial).error,
            "Choose the DNS tunnel profile to find resolvers for"
        );
        assert!(m.find_resolvers_scan(999).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn warp_finder_confirms_endpoints() {
        let (path, dir) = temp_db("warp");
        let anchors = [
            "162.159.192.1",
            "162.159.193.1",
            "162.159.195.1",
            "188.114.96.1",
            "188.114.97.1",
            "188.114.98.1",
            "188.114.99.1",
        ];
        let good: Vec<String> = anchors.iter().map(|a| format!("{a}:2408")).collect();
        let core = Arc::new(FakeCore::new(
            &good.iter().map(String::as_str).collect::<Vec<_>>(),
        ));
        *core.data_ok.lock().unwrap() = anchors.iter().map(|a| (*a).to_owned()).collect();
        let (m, events) = manager(&path, core);
        let base = Profile::new(
            1,
            Outbound::from_json(
                json!({"type": "wireguard", "tag": "warp", "private_key": "k",
                       "peers": [{"address": "engage.cloudflareclient.com", "port": 2408,
                                  "public_key": throne_model::scanner::profiles::WARP_PEER_KEY}]})
                .as_object()
                .unwrap()
                .clone(),
            ),
        );
        assert!(
            m.start_warp_finder(&Profile::new(1, Outbound::new("vless")))
                .is_err()
        );
        let id = m.start_warp_finder(&base).unwrap();
        assert!(id < 0);
        assert!(m.running_scans().is_empty());
        wait_idle(&m, id).await;
        let live = m.live_state(id);
        assert!(!live.running);
        assert!(live.error.is_empty(), "{live:?}");
        assert!(live.found >= 5, "{live:?}");
        assert_eq!(live.found as usize, live.hits.len());
        assert!(
            live.hits
                .iter()
                .all(|h| h.port == 2408 && h.latency_ms == 30 && h.loss_pct == 0)
        );
        assert!(!live.warp_junk);
        assert_eq!(live.total, 90);
        assert!(events.lock().unwrap().contains(&ScanEvent::Results(id)));
        m.forget_warp_finder(id);
        assert_eq!(m.live_state(id), Default::default());
        let _ = std::fs::remove_dir_all(dir);
    }

    fn warp_base(address: &str) -> Profile {
        Profile::new(
            1,
            Outbound::from_json(
                json!({"type": "wireguard", "tag": "warp", "private_key": "k",
                       "peers": [{"address": address, "port": 2408,
                                  "public_key": throne_model::scanner::profiles::WARP_PEER_KEY}]})
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn warp_finder_switches_to_junk() {
        let (path, dir) = temp_db("junk");
        // Only AmneziaWG junk gets an answer, from the .1 of two ranges.
        let mut fake = FakeCore::new(&["162.159.192.1:2408", "162.159.193.1:2408"]);
        fake.require_junk = true;
        *fake.data_ok.lock().unwrap() = ["162.159.192.1".to_owned()].into();
        let (m, _) = manager(&path, Arc::new(fake));
        let id = m
            .start_warp_finder(&warp_base("engage.cloudflareclient.com"))
            .unwrap();
        // Two answers, one confirmed: the run goes quiet 10 s after the confirmation; stop it sooner.
        for _ in 0..200 {
            if !m.live_state(id).hits.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        m.pause(id);
        wait_idle(&m, id).await;
        let live = m.live_state(id);
        assert!(live.warp_junk, "{live:?}");
        assert!(live.error.is_empty(), "{live:?}");
        assert_eq!(live.hits.len(), 1);
        assert_eq!(live.hits[0].cidr, "162.159.192.1");
        assert!(
            live.log.iter().any(|l| l == "Found 1 endpoint(s)"),
            "{live:?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resolver_scan_pauses_and_resumes() {
        let (path, dir) = temp_db("pause");
        let (scan_id, _) = resolver_setup(&path);
        {
            let db = Database::open(&path).unwrap();
            let mut scan = db.ip_scan(scan_id).unwrap().unwrap();
            scan.config.concurrency = 1;
            db.save_ip_scan(&scan).unwrap();
        }
        let mut fake = FakeCore::new(&["10.0.0.39"]);
        fake.delay_ms = 300;
        let core = Arc::new(fake);
        let (m, _) = manager(&path, core.clone());
        assert!(m.start(scan_id, StartMode::FromInitial).ok());
        // Past the preflight, inside the first chunk.
        for _ in 0..200 {
            if core.probe_calls.load(Ordering::SeqCst) >= 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        m.pause(scan_id);
        assert!(m.live_state(scan_id).stopping);
        wait_idle(&m, scan_id).await;
        let db = Database::open(&path).unwrap();
        let scan = db.ip_scan(scan_id).unwrap().unwrap();
        assert_eq!(scan.status, ScanStatus::Paused, "{scan:?}");
        assert!(scan.last_error.is_empty());
        assert!(scan.cursor < scan.total);
        assert!(scan.is_resumable());
        assert!(m.start(scan_id, StartMode::Resume).ok());
        wait_idle(&m, scan_id).await;
        let scan = db.ip_scan(scan_id).unwrap().unwrap();
        assert_eq!(scan.status, ScanStatus::Completed, "{scan:?}");
        assert_eq!((scan.cursor, scan.found), (40, 1));
        let _ = std::fs::remove_dir_all(dir);
    }
}
