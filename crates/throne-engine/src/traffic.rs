//! `TrafficLooper` (`src/stats/traffic/TrafficLooper.cpp`): every 500 ms the core's counters per watched
//! tag; each group's bytes are credited to its profiles, rates come from the last three probes, and the
//! accumulated totals are handed to the builder every 10 s (and when the profile stops).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use throne_ipc::CoreClient;
use throne_proto as pb;

pub const PROBE_INTERVAL: Duration = Duration::from_millis(500);
const EMIT_INTERVAL: Duration = Duration::from_millis(1000);
const SAVE_INTERVAL: Duration = Duration::from_secs(10);
/// A longer pause between probes restarts the rate window.
const GAP: Duration = Duration::from_millis(2000);
const RATE_WINDOW_PROBES: usize = 3;
/// `kLiveRatesFreshMs`: older rates read as zero.
const FRESH: Duration = Duration::from_secs(3);

/// The profile id the direct outbound's traffic is recorded under (`DIRECT_STAT_PROFILE_ID`).
pub const DIRECT_STAT_PROFILE_ID: i64 = -101;

/// `TrafficChainGroup`: the profiles credited with the bytes counted on `watch_tag`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrafficGroup {
    pub watch_tag: String,
    pub profile_ids: Vec<i64>,
    /// The graph line its bytes go to (`TrafficLooperGroup::line`): 0 for the proxy line, then the other
    /// outbounds' lines in order.
    pub line: usize,
}

/// Bytes per second.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LiveRates {
    /// Every outbound but direct.
    pub proxy_up: f64,
    pub proxy_down: f64,
    pub direct_up: f64,
    pub direct_down: f64,
    /// (down, up) of each graph line but direct, by [`TrafficGroup::line`] (`WindowRates`).
    pub lines: Vec<[f64; 2]>,
}

/// Bytes moved since the last hand-over: per profile (and `DIRECT_STAT_PROFILE_ID`), (up, down).
pub type Deltas = HashMap<i64, (i64, i64)>;

struct Probe {
    duration: Duration,
    /// proxy (up, down), direct (up, down).
    bytes: [i64; 4],
    /// (down, up) per line.
    lines: Vec<[i64; 2]>,
}

#[derive(Default)]
pub(crate) struct State {
    groups: Vec<TrafficGroup>,
    window: VecDeque<Probe>,
    last_probe: Option<Instant>,
    rates: Option<(Instant, LiveRates)>,
    pending: Deltas,
}

impl State {
    pub(crate) fn set_groups(&mut self, groups: Vec<TrafficGroup>) {
        self.groups = groups;
        self.window.clear();
        self.last_probe = Some(Instant::now());
        self.rates = None;
    }

    pub(crate) fn clear(&mut self) {
        self.groups.clear();
        self.window.clear();
        self.last_probe = None;
        self.rates = None;
    }

    pub(crate) fn take_pending(&mut self) -> Deltas {
        std::mem::take(&mut self.pending)
    }

    /// `freshLiveRates`.
    pub(crate) fn live(&self) -> Option<LiveRates> {
        self.rates
            .as_ref()
            .filter(|(at, _)| at.elapsed() <= FRESH)
            .map(|(_, r)| r.clone())
    }

    /// `UpdateAll` with one QueryStats reply (the counters reset on every read).
    fn update(&mut self, resp: &pb::QueryStatsResp, now: Instant) {
        let duration = self.last_probe.map_or(Duration::ZERO, |l| now - l);
        self.last_probe = Some(now);
        if duration > GAP {
            self.window.clear();
        }
        let lines = self.groups.iter().map(|g| g.line + 1).max().unwrap_or(1);
        let mut probe = Probe {
            duration,
            bytes: [0; 4],
            lines: vec![[0; 2]; lines],
        };
        for group in &self.groups {
            let (Some(&up), Some(&down)) = (
                resp.ups.get(&group.watch_tag),
                resp.downs.get(&group.watch_tag),
            ) else {
                continue;
            };
            if up != 0 || down != 0 {
                for id in &group.profile_ids {
                    let e = self.pending.entry(*id).or_default();
                    e.0 += up;
                    e.1 += down;
                }
            }
            probe.bytes[0] += up;
            probe.bytes[1] += down;
            probe.lines[group.line][0] += down;
            probe.lines[group.line][1] += up;
        }
        if let (Some(&up), Some(&down)) = (resp.ups.get("direct"), resp.downs.get("direct")) {
            if up != 0 || down != 0 {
                let e = self.pending.entry(DIRECT_STAT_PROFILE_ID).or_default();
                e.0 += up;
                e.1 += down;
            }
            probe.bytes[2] += up;
            probe.bytes[3] += down;
        }
        if duration.is_zero() || duration > GAP {
            return;
        }
        self.window.push_back(probe);
        while self.window.len() > RATE_WINDOW_PROBES {
            self.window.pop_front();
        }
    }

    /// `WindowRates`.
    fn window_rates(&self) -> Option<LiveRates> {
        let ms: u128 = self.window.iter().map(|p| p.duration.as_millis()).sum();
        if ms == 0 {
            return None;
        }
        let mut sums = [0f64; 4];
        let n = self.window.iter().map(|p| p.lines.len()).max().unwrap_or(0);
        let mut lines = vec![[0f64; 2]; n];
        for p in &self.window {
            for (s, b) in sums.iter_mut().zip(p.bytes) {
                *s += b as f64;
            }
            for (l, b) in lines.iter_mut().zip(&p.lines) {
                l[0] += b[0] as f64;
                l[1] += b[1] as f64;
            }
        }
        let per_second = |b: f64| b * 1000.0 / ms as f64;
        Some(LiveRates {
            proxy_up: per_second(sums[0]),
            proxy_down: per_second(sums[1]),
            direct_up: per_second(sums[2]),
            direct_down: per_second(sums[3]),
            lines: lines
                .into_iter()
                .map(|l| [per_second(l[0]), per_second(l[1])])
                .collect(),
        })
    }
}

/// What the looper does with its results.
pub(crate) trait Sink: Send + Sync + 'static {
    fn rates(&self, rates: LiveRates);
    fn persist(&self, deltas: Deltas);
}

/// Probes until the client stops answering or `alive` turns false.
pub(crate) async fn run(
    client: CoreClient,
    state: Arc<Mutex<State>>,
    sink: Arc<dyn Sink>,
    alive: tokio::sync::watch::Receiver<bool>,
) {
    let mut last_emit = Instant::now();
    let mut last_save = Instant::now();
    loop {
        tokio::time::sleep(PROBE_INTERVAL).await;
        if !*alive.borrow() {
            break;
        }
        let resp = match client.query_stats(&pb::EmptyReq {}).await {
            Ok(r) => r,
            Err(_) => continue,
        };
        let now = Instant::now();
        let emit = {
            let mut s = state.lock().expect("traffic state");
            s.update(&resp, now);
            // Half a probe of slack, so sleep jitter cannot push an emission to the third probe.
            if now - last_emit >= EMIT_INTERVAL - PROBE_INTERVAL / 2 {
                last_emit = now;
                let rates = s.window_rates().unwrap_or_default();
                s.rates = Some((now, rates.clone()));
                Some(rates)
            } else {
                None
            }
        };
        if let Some(rates) = emit {
            sink.rates(rates);
        }
        if now - last_save >= SAVE_INTERVAL {
            last_save = now;
            let deltas = state.lock().expect("traffic state").take_pending();
            if !deltas.is_empty() {
                sink.persist(deltas);
            }
        }
    }
    let deltas = state.lock().expect("traffic state").take_pending();
    if !deltas.is_empty() {
        sink.persist(deltas);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(pairs: &[(&str, i64, i64)]) -> pb::QueryStatsResp {
        let mut r = pb::QueryStatsResp::default();
        for (tag, up, down) in pairs {
            r.ups.insert((*tag).into(), *up);
            r.downs.insert((*tag).into(), *down);
        }
        r
    }

    #[test]
    fn credits_and_rates() {
        let mut s = State::default();
        s.set_groups(vec![
            TrafficGroup {
                watch_tag: "proxy".into(),
                profile_ids: vec![3, 7],
                line: 0,
            },
            TrafficGroup {
                watch_tag: "route-0".into(),
                profile_ids: vec![9],
                line: 1,
            },
        ]);
        let t0 = s.last_probe.unwrap();
        s.update(
            &resp(&[("proxy", 100, 1000), ("route-0", 5, 50), ("direct", 1, 2)]),
            t0 + Duration::from_millis(500),
        );
        s.update(
            &resp(&[("proxy", 100, 1000)]),
            t0 + Duration::from_millis(1000),
        );
        let p = s.take_pending();
        assert_eq!(p[&3], (200, 2000));
        assert_eq!(p[&7], (200, 2000));
        assert_eq!(p[&9], (5, 50));
        assert_eq!(p[&DIRECT_STAT_PROFILE_ID], (1, 2));
        let r = s.window_rates().unwrap();
        assert_eq!(r.proxy_up, 205.0);
        assert_eq!(r.proxy_down, 2050.0);
        assert_eq!(r.direct_down, 2.0);
        assert_eq!(r.lines, [[2000.0, 200.0], [50.0, 5.0]]);
        // A long pause restarts the window.
        s.update(&resp(&[]), t0 + Duration::from_secs(10));
        assert!(s.window_rates().is_none());
    }
}
