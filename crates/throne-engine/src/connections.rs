//! `ConnectionLister` (`src/stats/connectionLister/connectionLister.cpp`): the running core's connections,
//! polled every second while someone watches (every 5 s otherwise, for the per-app statistics), with
//! per-connection speeds and the recently closed ones.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use throne_ipc::CoreClient;
use throne_proto as pb;

const SPEED_SAMPLE_MIN_MS: i64 = 500;
const ACTIVE_POLL: Duration = Duration::from_millis(1000);
const RELAXED_POLL: Duration = Duration::from_millis(5000);
/// A watch lapses this long after the last look.
const WATCH_HOLD: Duration = Duration::from_secs(10);
pub const SNAPSHOT_MAX_ROWS: usize = 2000;

/// `ConnectionMetadata`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Connection {
    pub id: String,
    pub created_at_ms: i64,
    pub closed_at_ms: i64,
    pub network: String,
    pub protocol: String,
    pub source: String,
    /// The client is this machine.
    pub source_local: bool,
    pub source_host: String,
    pub destination: String,
    pub domain: String,
    pub process: String,
    pub process_path: String,
    pub outbound_name: String,
    pub outbound_tag: String,
    pub rule: String,
    pub rule_item: String,
    pub upload: i64,
    pub download: i64,
    pub upload_speed: i64,
    pub download_speed: i64,
}

#[derive(Default, Clone, Copy)]
struct Sample {
    upload: i64,
    download: i64,
    at_ms: i64,
    up_speed: i64,
    down_speed: i64,
}

/// Bytes a process moved since the last poll: (process name, path, up, down).
pub type AppDelta = (String, String, i64, i64);

#[derive(Default)]
pub(crate) struct State {
    names: HashMap<String, String>,
    samples: HashMap<String, Sample>,
    last_bytes: HashMap<String, (i64, i64)>,
    accounted_closed: HashSet<String>,
    snapshot: Vec<Connection>,
    updated_at_ms: i64,
    watched_at: Option<Instant>,
    /// Wakes a relaxed poll when someone starts watching (`SetApiWatch`).
    wake: Arc<tokio::sync::Notify>,
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// `EndpointHost`.
fn endpoint_host(endpoint: &str) -> &str {
    if let Some(rest) = endpoint.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    endpoint.rsplit_once(':').map_or(endpoint, |(h, _)| h)
}

/// `LocalNetwork::IsOwnAddress`, for loopback and unspecified addresses.
fn own_address(host: &str) -> bool {
    host.is_empty()
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|a| a.is_loopback() || a.is_unspecified())
}

impl State {
    pub(crate) fn reset(&mut self, names: HashMap<String, String>) {
        let (watched, wake) = (self.watched_at, self.wake.clone());
        *self = State {
            names,
            watched_at: watched,
            wake,
            ..State::default()
        };
    }

    pub(crate) fn watch(&mut self) {
        if !self.watched() {
            self.wake.notify_one();
        }
        self.watched_at = Some(Instant::now());
    }

    fn watched(&self) -> bool {
        self.watched_at.is_some_and(|t| t.elapsed() < WATCH_HOLD)
    }

    pub(crate) fn snapshot(&self) -> (i64, Vec<Connection>) {
        (self.updated_at_ms, self.snapshot.clone())
    }

    fn row(&self, c: &pb::ConnectionMetaData) -> Connection {
        let tag = c.outbound().to_owned();
        let name = self
            .names
            .get(&tag)
            .cloned()
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| tag.clone());
        let source = c.source().to_owned();
        let host = endpoint_host(&source).to_owned();
        Connection {
            id: c.id().to_owned(),
            created_at_ms: c.created_at(),
            closed_at_ms: c.closed_at(),
            network: c.network().to_owned(),
            protocol: c.protocol().to_owned(),
            source_local: own_address(&host),
            source_host: host,
            source,
            destination: c.dest().to_owned(),
            domain: c.domain().to_owned(),
            process: c.process().to_owned(),
            process_path: c.process_path().to_owned(),
            outbound_name: name,
            outbound_tag: tag,
            rule: c.rule().to_owned(),
            rule_item: c.rule_item().to_owned(),
            upload: c.upload(),
            download: c.download(),
            upload_speed: 0,
            download_speed: 0,
        }
    }

    /// `update`: rows with speeds, the snapshot, and the bytes each process moved.
    fn update(&mut self, resp: &pb::QueryConnectionsResp, now: i64) -> Vec<AppDelta> {
        let mut rows = Vec::with_capacity(resp.active.len());
        let mut samples = HashMap::new();
        for conn in &resp.active {
            let mut c = self.row(conn);
            let s = match self.samples.get(&c.id) {
                Some(prev) if now - prev.at_ms >= SPEED_SAMPLE_MIN_MS => {
                    let dt = now - prev.at_ms;
                    Sample {
                        upload: c.upload,
                        download: c.download,
                        at_ms: now,
                        up_speed: (c.upload - prev.upload).max(0) * 1000 / dt,
                        down_speed: (c.download - prev.download).max(0) * 1000 / dt,
                    }
                }
                Some(prev) => *prev,
                None => Sample {
                    upload: c.upload,
                    download: c.download,
                    at_ms: now,
                    ..Sample::default()
                },
            };
            samples.insert(c.id.clone(), s);
            c.upload_speed = s.up_speed;
            c.download_speed = s.down_speed;
            rows.push(c);
        }
        self.samples = samples;

        // The live set plus the closed ring, deduplicated, so a connection between polls still counts.
        let mut deltas: HashMap<String, AppDelta> = HashMap::new();
        let mut credit = |conn: &pb::ConnectionMetaData, base: (i64, i64)| {
            let up = (conn.upload() - base.0).max(0);
            let down = (conn.download() - base.1).max(0);
            if up == 0 && down == 0 {
                return;
            }
            let name = if conn.process().is_empty() {
                "Unknown".to_owned()
            } else {
                conn.process().to_owned()
            };
            let e = deltas
                .entry(name.clone())
                .or_insert_with(|| (name, conn.process_path().to_owned(), 0, 0));
            e.2 += up;
            e.3 += down;
        };
        let mut last = HashMap::new();
        for conn in &resp.active {
            let base = self.last_bytes.get(conn.id()).copied().unwrap_or((0, 0));
            credit(conn, base);
            last.insert(conn.id().to_owned(), (conn.upload(), conn.download()));
        }
        let mut closed_now = HashSet::new();
        for conn in &resp.closed {
            closed_now.insert(conn.id().to_owned());
            if self.accounted_closed.contains(conn.id()) {
                continue;
            }
            let base = self.last_bytes.get(conn.id()).copied().unwrap_or((0, 0));
            credit(conn, base);
        }
        self.last_bytes = last;
        self.accounted_closed = closed_now;

        // Open rows first, then the recently closed ones, each newest first.
        let open: HashSet<String> = rows.iter().map(|r| r.id.clone()).collect();
        let mut snapshot = rows;
        for conn in &resp.closed {
            if !open.contains(conn.id()) {
                snapshot.push(self.row(conn));
            }
        }
        snapshot.sort_by(|a, b| {
            (a.closed_at_ms != 0)
                .cmp(&(b.closed_at_ms != 0))
                .then(b.created_at_ms.cmp(&a.created_at_ms))
                .then(a.id.cmp(&b.id))
        });
        snapshot.truncate(SNAPSHOT_MAX_ROWS);
        self.snapshot = snapshot;
        self.updated_at_ms = now;
        deltas.into_values().collect()
    }
}

/// Polls until `alive` turns false; `enabled` reads `enable_stats` before every poll.
pub(crate) async fn run(
    client: CoreClient,
    state: Arc<Mutex<State>>,
    enabled: Arc<dyn Fn() -> bool + Send + Sync>,
    on_apps: Arc<dyn Fn(Vec<AppDelta>) + Send + Sync>,
    alive: tokio::sync::watch::Receiver<bool>,
) {
    loop {
        let (interval, wake) = {
            let s = state.lock().expect("connections");
            (
                if s.watched() {
                    ACTIVE_POLL
                } else {
                    RELAXED_POLL
                },
                s.wake.clone(),
            )
        };
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            _ = wake.notified() => {}
        }
        if !*alive.borrow() {
            break;
        }
        if !enabled() {
            continue;
        }
        let Ok(resp) = client.query_connections(&pb::EmptyReq {}).await else {
            continue;
        };
        let deltas = state.lock().expect("connections").update(&resp, now_ms());
        if !deltas.is_empty() {
            on_apps(deltas);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(
        id: &str,
        created: i64,
        closed: i64,
        up: i64,
        down: i64,
        process: &str,
    ) -> pb::ConnectionMetaData {
        pb::ConnectionMetaData {
            id: Some(id.into()),
            created_at: Some(created),
            closed_at: Some(closed),
            upload: Some(up),
            download: Some(down),
            outbound: Some("proxy".into()),
            process: Some(process.into()),
            source: Some("127.0.0.1:5000".into()),
            ..Default::default()
        }
    }

    #[test]
    fn speeds_snapshot_and_app_credit() {
        let mut s = State::default();
        s.reset(HashMap::from([("proxy".into(), "My profile".into())]));
        let first = pb::QueryConnectionsResp {
            active: vec![conn("a", 10, 0, 100, 1000, "curl")],
            closed: vec![],
        };
        let d = s.update(&first, 1000);
        assert_eq!(d, vec![("curl".into(), String::new(), 100, 1000)]);
        let second = pb::QueryConnectionsResp {
            active: vec![
                conn("a", 10, 0, 300, 3000, "curl"),
                conn("b", 20, 0, 0, 0, ""),
            ],
            closed: vec![conn("c", 5, 1500, 7, 7, "")],
        };
        let mut d = s.update(&second, 2000);
        d.sort();
        assert_eq!(
            d,
            vec![
                ("Unknown".into(), String::new(), 7, 7),
                ("curl".into(), String::new(), 200, 2000)
            ]
        );
        let (at, rows) = s.snapshot();
        assert_eq!(at, 2000);
        assert_eq!(
            rows.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            ["b", "a", "c"]
        );
        assert_eq!(rows[1].upload_speed, 200);
        assert_eq!(rows[1].download_speed, 2000);
        assert_eq!(rows[1].outbound_name, "My profile");
        assert!(rows[1].source_local);
        // The closed one is credited once.
        assert!(s.update(&second, 3000).iter().all(|d| d.0 != "Unknown"));
    }
}
