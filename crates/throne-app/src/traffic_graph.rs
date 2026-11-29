//! The Traffic Graph tab (`setupTrafficGraph`, `LiveChartOptions::trafficGraph`): proxy and direct rates,
//! down and up, one point a second, over the last `traffic_graph_seconds`, on 1.4.5's rate axis
//! (`LiveChartAxis::rateBytes`).

use std::collections::VecDeque;

/// `LiveChartOptions::capacity`.
const CAPACITY: usize = 600;
const UNITS: [&str; 4] = ["B/s", "KiB/s", "MiB/s", "GiB/s"];

/// One sample: proxy down, proxy up, direct down, direct up (bytes per second).
pub type Sample = [f64; 4];

#[derive(Default)]
pub struct Graph {
    samples: VecDeque<Sample>,
}

/// What the tab draws.
pub struct View {
    /// SVG path commands per series in a `width`×`height` box, y down.
    pub paths: [String; 4],
    /// Grid lines: (fraction from the top, label).
    pub grid: Vec<(f32, String)>,
    /// The latest rate of each series, formatted.
    pub current: [String; 4],
    pub empty: bool,
}

/// `liveChartNiceStep`.
fn nice_step(x: f64) -> f64 {
    if x.partial_cmp(&0.0) != Some(std::cmp::Ordering::Greater) {
        return 1.0;
    }
    let m = 10f64.powf(x.log10().floor());
    let n = x / m;
    (if n <= 1.0 {
        1.0
    } else if n <= 2.0 {
        2.0
    } else if n <= 2.5 {
        2.5
    } else if n <= 5.0 {
        5.0
    } else {
        10.0
    }) * m
}

/// `liveChartTrimmed`.
fn trimmed(v: f64, decimals: usize) -> String {
    let s = format!("{v:.decimals$}");
    if s.contains('.') {
        s.trim_end_matches('0').trim_end_matches('.').to_owned()
    } else {
        s
    }
}

/// `axis.format` of `rateBytes`.
pub fn format_rate(v: f64) -> String {
    let (mut x, mut u) = (v, 0);
    while x >= 1024.0 && u < UNITS.len() - 1 {
        x /= 1024.0;
        u += 1;
    }
    let decimals = if u == 0 || x >= 100.0 {
        0
    } else if x >= 10.0 {
        1
    } else {
        2
    };
    format!("{x:.decimals$} {}", UNITS[u])
}

/// `axis.scale` of `rateBytes`: the axis top, the grid step, and the step's label maker.
fn scale(max: f64) -> (f64, f64, f64, &'static str) {
    let mut v = max.max(1024.0);
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    loop {
        let step = nice_step(v / 4.0);
        let top = (v / step - 1e-9).ceil() * step;
        if top >= 1000.0 && u < UNITS.len() - 1 {
            v /= 1024.0;
            u += 1;
            continue;
        }
        let f = 1024f64.powi(u as i32);
        return (top * f, step * f, f, UNITS[u]);
    }
}

impl Graph {
    pub fn push(&mut self, s: Sample) {
        if self.samples.len() == CAPACITY {
            self.samples.pop_front();
        }
        self.samples.push_back(s);
    }

    /// The newest sample.
    pub fn latest(&self) -> Option<Sample> {
        self.samples.back().copied()
    }

    /// The last `window` seconds, right-aligned so the newest point sits at the right edge.
    pub fn view(&self, window: usize, width: f64, height: f64) -> View {
        let window = window.clamp(2, CAPACITY);
        let shown: Vec<&Sample> = self
            .samples
            .iter()
            .skip(self.samples.len().saturating_sub(window))
            .collect();
        let max = shown
            .iter()
            .flat_map(|s| s.iter())
            .copied()
            .fold(0.0, f64::max);
        let (top, step, f, unit) = scale(max);
        let mut grid = Vec::new();
        let mut g = 0.0;
        while g <= top + step / 2.0 {
            grid.push((
                (1.0 - g / top) as f32,
                format!("{} {unit}", trimmed(g / f, 2)),
            ));
            g += step;
        }
        let offset = window - shown.len();
        let (width, height) = (width.max(1.0), height.max(1.0));
        let x = |i: usize| (offset + i) as f64 * width / (window - 1) as f64;
        let y = |v: f64| height - v / top * height;
        let paths = std::array::from_fn(|k| {
            shown
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    format!(
                        "{} {:.1} {:.1}",
                        if i == 0 { "M" } else { "L" },
                        x(i),
                        y(s[k])
                    )
                })
                .collect::<Vec<_>>()
                .join(" ")
        });
        let last = shown.last().copied().copied().unwrap_or_default();
        View {
            paths,
            grid,
            current: last.map(format_rate),
            empty: shown.is_empty(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn axis() {
        // A floor of 1 KiB/s; tops land on nice steps below 1000 of a unit.
        assert_eq!(scale(0.0), (1024.0, 256.0, 1024.0, "KiB/s"));
        let (top, step, f, unit) = scale(724.0 * 1024.0);
        assert_eq!((top / f, step / f, unit), (800.0, 200.0, "KiB/s"));
        let (top, _, f, unit) = scale(990.0 * 1024.0);
        assert_eq!((top / f, unit), (1.0, "MiB/s"));
        assert_eq!(format_rate(512.0), "512 B/s");
        assert_eq!(format_rate(1536.0), "1.50 KiB/s");
        assert_eq!(format_rate(150.0 * 1024.0 * 1024.0), "150 MiB/s");
    }

    #[test]
    fn right_aligned_paths() {
        let mut g = Graph::default();
        g.push([1024.0, 0.0, 0.0, 0.0]);
        g.push([2048.0, 0.0, 0.0, 0.0]);
        let v = g.view(3, 1000.0, 1000.0);
        assert_eq!(v.paths[0], "M 500.0 500.0 L 1000.0 0.0");
        assert_eq!(v.current[0], "2.00 KiB/s");
        assert!(!v.empty);
    }
}
