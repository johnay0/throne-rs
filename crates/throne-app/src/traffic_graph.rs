//! The Traffic Graph tab (`setupTrafficGraph`, `set_traffic_lines`, `add_traffic_point`,
//! `LiveChartOptions::trafficGraph`): proxy, direct and, with "Show other outbounds", the route-rule and VPN
//! outbounds' lines (`TrafficLooper::SetChainGroups`), down and up, one point a second, on 1.4.5's rate axis,
//! with lines hidden from the legend, smoothing and the crosshair (`crate::live_chart`).

use std::sync::Mutex;

use crate::i18n::tr;
use crate::live_chart::{Chart, Options, Row, State};

/// `kTrafficLooperMaxExtraLines`.
const MAX_EXTRA_LINES: usize = 4;
/// `chartSeries` (the proxy and the other outbounds) and `chartContext` (direct).
pub const SERIES_COLORS: [u32; 5] = [0x2a78d6, 0xeb6834, 0x1baf7a, 0xe0699a, 0x5b4bc4];
pub const CONTEXT_COLOR: u32 = 0x7d8796;

/// `TrafficLineKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Proxy,
    Route,
    Aux,
    Other,
    Direct,
}

/// `TrafficLine`: key is "proxy", "direct", "other", "route:<profile id>" or "aux:<profile id>".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub key: String,
    pub name: String,
    pub kind: Kind,
}

/// One traffic group of a build, as `SetChainGroups` reads it.
pub struct Group<'a> {
    pub watch_tag: &'a str,
    /// The routing-rule target or the VPN endpoint behind it; `None` for the started profile.
    pub profile: Option<i64>,
    pub name: String,
}

/// `SetChainGroups`: each group's line, and the lines (proxy, up to four others, direct); past four the
/// fourth on is folded into "Other outbounds".
pub fn assign_lines(groups: &[Group]) -> (Vec<usize>, Vec<Line>) {
    let key = |g: &Group| {
        g.profile.map(|id| {
            if g.watch_tag.starts_with("aux-") {
                (format!("aux:{id}"), Kind::Aux)
            } else {
                (format!("route:{id}"), Kind::Route)
            }
        })
    };
    let mut extras: Vec<Line> = Vec::new();
    for g in groups {
        if let Some((k, kind)) = key(g)
            && !extras.iter().any(|l| l.key == k)
        {
            extras.push(Line {
                key: k,
                name: g.name.clone(),
                kind,
            });
        }
    }
    let mut lines = vec![Line {
        key: "proxy".into(),
        name: tr("Proxy"),
        kind: Kind::Proxy,
    }];
    let own = if extras.len() <= MAX_EXTRA_LINES {
        extras.len()
    } else {
        MAX_EXTRA_LINES - 1
    };
    let mut line_of = std::collections::HashMap::new();
    for (i, e) in extras.into_iter().enumerate() {
        if i < own {
            line_of.insert(e.key.clone(), lines.len());
            lines.push(e);
        } else {
            if i == own {
                lines.push(Line {
                    key: "other".into(),
                    name: tr("Other outbounds"),
                    kind: Kind::Other,
                });
            }
            line_of.insert(e.key, lines.len() - 1);
        }
    }
    lines.push(Line {
        key: "direct".into(),
        name: tr("Direct"),
        kind: Kind::Direct,
    });
    let of = groups
        .iter()
        .map(|g| {
            key(g)
                .and_then(|(k, _)| line_of.get(&k).copied())
                .unwrap_or(0)
        })
        .collect();
    (of, lines)
}

/// The running config's lines, as the last start set them.
static LINES: Mutex<Vec<Line>> = Mutex::new(Vec::new());

pub fn set_lines(lines: Vec<Line>) {
    *LINES.lock().expect("traffic lines") = lines;
}

pub fn lines() -> Vec<Line> {
    LINES.lock().expect("traffic lines").clone()
}

/// The keys `setupTrafficGraph` keeps: route and aux lines of profiles that still exist.
pub fn existing(keys: Vec<String>, exists: impl Fn(i64) -> bool) -> Vec<String> {
    keys.into_iter()
        .filter(|k| match k.split_once(':') {
            Some(("route" | "aux", id)) => id.parse().is_ok_and(&exists),
            _ => true,
        })
        .collect()
}

/// One sample: (down, up) of each line but direct, then direct's.
pub struct Sample {
    pub t: i64,
    pub lines: Vec<[f64; 2]>,
    pub direct: [f64; 2],
    /// Proxy down/up (every outbound but direct), direct down/up.
    pub totals: [f64; 4],
}

pub struct Graph {
    pub chart: Chart,
    lines: Vec<Line>,
    extras: bool,
    /// `m_trafficFolded`: other outbounds summed into the proxy line.
    folded: bool,
    latest: Option<[f64; 4]>,
}

impl Default for Graph {
    fn default() -> Self {
        let mut g = Self {
            chart: Chart::new(Options::traffic_graph()),
            lines: Vec::new(),
            extras: false,
            folded: false,
            latest: None,
        };
        g.set_lines(vec![
            Line {
                key: "proxy".into(),
                name: tr("Proxy"),
                kind: Kind::Proxy,
            },
            Line {
                key: "direct".into(),
                name: tr("Direct"),
                kind: Kind::Direct,
            },
        ]);
        g
    }
}

impl Graph {
    /// `set_traffic_lines`.
    pub fn set_lines(&mut self, lines: Vec<Line>) {
        self.folded = false;
        let mut rows = Vec::new();
        let mut slot = 1;
        for line in &lines {
            let row = match line.kind {
                Kind::Proxy => Row {
                    key: line.key.clone(),
                    label: tr("Proxy"),
                    kind: String::new(),
                    color: SERIES_COLORS[0],
                    wash: true,
                    minor: false,
                },
                Kind::Direct => Row {
                    key: line.key.clone(),
                    label: tr("Direct"),
                    kind: String::new(),
                    color: CONTEXT_COLOR,
                    wash: false,
                    minor: false,
                },
                _ if !self.extras => {
                    self.folded = true;
                    continue;
                }
                kind => {
                    let row = Row {
                        key: line.key.clone(),
                        label: line.name.clone(),
                        kind: match kind {
                            Kind::Route => tr("route"),
                            Kind::Aux => tr("aux"),
                            _ => String::new(),
                        },
                        color: SERIES_COLORS[slot.min(4)],
                        wash: false,
                        minor: true,
                    };
                    slot += 1;
                    row
                }
            };
            rows.push(row);
        }
        self.lines = lines;
        self.chart.set_rows(rows);
    }

    /// The running config's lines changed (a start) or "Show other outbounds" did.
    pub fn sync(&mut self, lines: Vec<Line>, extras: bool) {
        if (!lines.is_empty() && lines != self.lines) || extras != self.extras {
            self.extras = extras;
            let lines = if lines.is_empty() {
                self.lines.clone()
            } else {
                lines
            };
            self.set_lines(lines);
        }
    }

    pub fn extras(&self) -> bool {
        self.extras
    }

    /// `add_traffic_point`: a running sample, folded when the other outbounds are not shown.
    pub fn push(&mut self, s: &Sample) {
        self.latest = Some(s.totals);
        let n = self.lines.len();
        // Lines of another config than the one shown: wait for its lines.
        if n < 2 || s.lines.len() > n - 1 {
            return;
        }
        let mut values = Vec::with_capacity(n * 2);
        for i in 0..n - 1 {
            let v = s.lines.get(i).copied().unwrap_or([0.0, 0.0]);
            values.extend(v);
        }
        values.extend(s.direct);
        if self.folded {
            let mut folded = [f64::NAN; 4];
            for (i, line) in self.lines.iter().enumerate() {
                let at = if line.kind == Kind::Direct { 2 } else { 0 };
                for k in 0..2 {
                    let v = values[i * 2 + k];
                    if v.is_nan() {
                        continue;
                    }
                    let sum = &mut folded[at + k];
                    *sum = if sum.is_nan() { v } else { *sum + v };
                }
            }
            self.chart.add_point(s.t, true, &folded);
        } else {
            self.chart.add_point(s.t, true, &values);
        }
    }

    /// A second without a running core: the lines break there.
    pub fn push_stopped(&mut self, t: i64) {
        self.latest = None;
        if self.chart.latest_time().is_none_or(|last| t - last >= 900) {
            self.chart.add_point(t, false, &[]);
        }
    }

    /// The newest rates: proxy down, proxy up, direct down, direct up.
    pub fn latest(&self) -> Option<[f64; 4]> {
        self.latest
    }

    pub fn state(&self) -> &State {
        &self.chart.state
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(tag: &str, profile: Option<i64>) -> Group<'_> {
        Group {
            watch_tag: tag,
            profile,
            name: format!("n{}", profile.unwrap_or(-1)),
        }
    }

    #[test]
    fn lines_fold_past_four() {
        let (of, lines) =
            assign_lines(&[g("proxy", None), g("route-0", Some(5)), g("aux-0", Some(8))]);
        assert_eq!(of, [0, 1, 2]);
        let keys: Vec<_> = lines.iter().map(|l| l.key.as_str()).collect();
        assert_eq!(keys, ["proxy", "route:5", "aux:8", "direct"]);
        assert_eq!(lines[2].kind, Kind::Aux);
        let tags = [
            "route-0", "route-1", "route-2", "route-3", "route-4", "route-5",
        ];
        let groups: Vec<Group> = (0..6)
            .map(|i| g(tags[i], Some(i as i64)))
            .chain([g("proxy", None), g("route-9", Some(0))])
            .collect();
        let (of, lines) = assign_lines(&groups);
        let keys: Vec<_> = lines.iter().map(|l| l.key.as_str()).collect();
        assert_eq!(
            keys,
            ["proxy", "route:0", "route:1", "route:2", "other", "direct"]
        );
        assert_eq!(of, [1, 2, 3, 4, 4, 4, 0, 1]);
    }

    #[test]
    fn kept_keys() {
        let keys = vec![
            "proxy".into(),
            "route:3".into(),
            "aux:4".into(),
            "route:x".into(),
        ];
        assert_eq!(existing(keys, |id| id == 3), ["proxy", "route:3"]);
    }

    #[test]
    fn folds_without_extras() {
        let mut graph = Graph::default();
        let (_, lines) = assign_lines(&[g("proxy", None), g("route-0", Some(5))]);
        graph.sync(lines.clone(), false);
        let s = Sample {
            t: 1000,
            lines: vec![[100.0, 10.0], [50.0, 5.0]],
            direct: [7.0, 1.0],
            totals: [150.0, 15.0, 7.0, 1.0],
        };
        graph.push(&s);
        let h = graph.chart.hover(2000, 100.0, 100.0, 100.0, 0.0).unwrap();
        assert_eq!(h.lines[0].label, "Proxy");
        assert_eq!(h.lines[0].values, ["150 B/s", "15 B/s"]);
        assert_eq!(h.lines.len(), 3);
        // With the other outbounds the route line is its own (a minor row, off until turned on).
        graph.sync(lines, true);
        graph.push(&Sample { t: 2000, ..s });
        graph.chart.toggle_row("route:5");
        let h = graph.chart.hover(2000, 100.0, 100.0, 100.0, 0.0).unwrap();
        let labels: Vec<_> = h
            .lines
            .iter()
            .map(|l| (l.label.as_str(), l.kind.as_str()))
            .collect();
        assert_eq!(
            labels,
            [
                ("Proxy", ""),
                ("n5", "route"),
                ("Direct", ""),
                ("Total", "")
            ]
        );
        assert_eq!(h.lines[0].values[0], "100 B/s");
        assert_eq!(graph.latest(), Some([150.0, 15.0, 7.0, 1.0]));
        graph.push_stopped(3000);
        assert_eq!(graph.latest(), None);
    }
}
