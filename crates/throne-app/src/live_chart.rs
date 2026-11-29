//! `LiveChart` (`src/ui/widget/LiveChart.cpp`): a rolling chart of rows (an outbound, a process) by columns
//! (down/up, one value), one point a second. It keeps the points, buckets them to the plot's width (each
//! bucket the peak of its points), traces each line (straight, or the monotone cubic of "Smooth lines"),
//! scales the axis, hides rows and columns as the legend toggles them, and builds the crosshair's card.
//! The window draws what [`Chart::layout`] and [`Chart::hover`] return.

use std::collections::VecDeque;

/// `liveChartNiceStep`.
pub fn nice_step(x: f64) -> f64 {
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
pub fn trimmed(v: f64, decimals: usize) -> String {
    let s = format!("{v:.decimals$}");
    if s.contains('.') {
        s.trim_end_matches('0').trim_end_matches('.').to_owned()
    } else {
        s
    }
}

/// `LiveChartAxis`: how values read and how the axis top is chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Axis {
    /// `rateBytes`: B/s … GiB/s, at least 1 KiB/s.
    RateBytes,
    /// `bytes`: B … GiB, at least 1 MiB.
    Bytes,
    /// `percent`: at least 5 %, at most 100 %.
    Percent,
}

/// `LiveChartScale`: the axis top, the grid step and how a grid line reads.
#[derive(Debug, Clone, PartialEq)]
pub struct Scale {
    pub top: f64,
    pub step: f64,
    factor: f64,
    unit: &'static str,
}

impl Scale {
    pub fn label(&self, g: f64) -> String {
        if self.unit == "%" {
            return format!("{}%", trimmed(g, 1));
        }
        format!("{} {}", trimmed(g / self.factor, 2), self.unit)
    }
}

const RATE_UNITS: [&str; 4] = ["B/s", "KiB/s", "MiB/s", "GiB/s"];
const BYTE_UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];

impl Axis {
    fn units(self) -> (&'static [&'static str; 4], f64) {
        match self {
            Axis::RateBytes => (&RATE_UNITS, 1024.0),
            _ => (&BYTE_UNITS, 1024.0 * 1024.0),
        }
    }

    /// `axis.format`.
    pub fn format(self, v: f64) -> String {
        if self == Axis::Percent {
            return format!("{v:.prec$}%", prec = if v < 10.0 { 1 } else { 0 });
        }
        let (units, _) = self.units();
        let (mut x, mut u) = (v, 0);
        while x >= 1024.0 && u < units.len() - 1 {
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
        format!("{x:.decimals$} {}", units[u])
    }

    /// `axis.scale`.
    pub fn scale(self, max: f64) -> Scale {
        if self == Axis::Percent {
            let v = max.max(5.0);
            let step = nice_step(v / 4.0);
            return Scale {
                top: 100f64.min((v / step - 1e-9).ceil() * step),
                step,
                factor: 1.0,
                unit: "%",
            };
        }
        let (units, floor) = self.units();
        let mut v = max.max(floor);
        let mut u = 0;
        while v >= 1024.0 && u < units.len() - 1 {
            v /= 1024.0;
            u += 1;
        }
        loop {
            let step = nice_step(v / 4.0);
            let top = (v / step - 1e-9).ceil() * step;
            if top >= 1000.0 && u < units.len() - 1 {
                v /= 1024.0;
                u += 1;
                continue;
            }
            let factor = 1024f64.powi(u as i32);
            return Scale {
                top: top * factor,
                step: step * factor,
                factor,
                unit: units[u],
            };
        }
    }
}

/// `LiveChartRow`.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub key: String,
    pub label: String,
    /// "route", "aux" or empty, shown after the label.
    pub kind: String,
    /// 0xRRGGBB.
    pub color: u32,
    /// Washed under its washed columns.
    pub wash: bool,
    /// Hidden until the user turns it on.
    pub minor: bool,
}

/// `LiveChartColumn`.
#[derive(Debug, Clone, PartialEq)]
pub struct Column {
    pub key: &'static str,
    pub arrow: &'static str,
    /// Drawn thinner and paler (1.4.5 dashes it).
    pub dashed: bool,
    pub wash: bool,
}

/// `LiveChartState`.
#[derive(Debug, Clone, PartialEq)]
pub struct State {
    pub hidden_rows: Vec<String>,
    /// Minor rows the user turned on.
    pub shown_rows: Vec<String>,
    pub hidden_columns: Vec<String>,
    pub smooth: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            hidden_rows: Vec::new(),
            shown_rows: Vec::new(),
            hidden_columns: Vec::new(),
            smooth: true,
        }
    }
}

/// `LiveChartOptions`, the parts that are not drawing.
#[derive(Debug, Clone)]
pub struct Options {
    pub columns: Vec<Column>,
    pub capacity: usize,
    pub interval_ms: i64,
    pub axis: Axis,
    /// A sparkline: values above the top are clamped.
    pub compact: bool,
    /// A Total line in the card under two or more rows.
    pub total_in_card: bool,
}

impl Options {
    /// `LiveChartOptions::trafficGraph`.
    pub fn traffic_graph() -> Self {
        Self {
            columns: vec![
                Column {
                    key: "d",
                    arrow: "↓",
                    dashed: false,
                    wash: true,
                },
                Column {
                    key: "u",
                    arrow: "↑",
                    dashed: true,
                    wash: false,
                },
            ],
            capacity: 600,
            interval_ms: 1000,
            axis: Axis::RateBytes,
            compact: false,
            total_in_card: true,
        }
    }

    /// `LiveChartOptions::sparkline`.
    pub fn sparkline(axis: Axis) -> Self {
        Self {
            columns: vec![Column {
                key: "v",
                arrow: "",
                dashed: false,
                wash: true,
            }],
            capacity: 64,
            interval_ms: 1000,
            axis,
            compact: true,
            total_in_card: false,
        }
    }
}

struct Point {
    /// Wall-clock milliseconds.
    t: i64,
    running: bool,
    /// Value column × chart column, NaN where a line has no value; shorter for rows added later.
    values: Vec<f32>,
}

struct Entry {
    row: Row,
    current: bool,
    /// Its column of values in the points (by key, so a row that comes back finds its history).
    col: usize,
}

/// One drawn line.
#[derive(Debug, Clone, PartialEq)]
pub struct Line {
    pub row: usize,
    pub column: usize,
    pub color: u32,
    pub dashed: bool,
    /// SVG path commands in the plot's pixels, y down; one subpath per unbroken run.
    pub stroke: String,
    /// The wash under the line, closed to the bottom; empty without one.
    pub fill: String,
    /// The newest point, where the line ends in a dot.
    pub end: Option<(f32, f32)>,
}

/// A legend entry: a row that is current or has data in the window.
#[derive(Debug, Clone, PartialEq)]
pub struct LegendRow {
    pub slot: usize,
    pub key: String,
    pub label: String,
    pub kind: String,
    pub color: u32,
    pub minor: bool,
    pub on: bool,
    /// The newest value per column, formatted; "—" without one.
    pub values: Vec<String>,
}

/// What [`Chart::layout`] returns.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Layout {
    pub lines: Vec<Line>,
    pub legend: Vec<LegendRow>,
    /// Grid lines: (fraction from the top, label).
    pub grid: Vec<(f32, String)>,
    /// The top's label (a sparkline's ceiling).
    pub ceiling: String,
    /// Nothing in the window.
    pub empty: bool,
    /// Every line is turned off.
    pub all_hidden: bool,
}

/// A crosshair card line.
#[derive(Debug, Clone, PartialEq)]
pub struct CardLine {
    /// A row's label, "Total" or a note.
    pub label: String,
    pub kind: String,
    /// 0xRRGGBB; 0 for Total and notes.
    pub color: u32,
    pub focus: bool,
    pub values: Vec<String>,
}

/// `Overlay`: the crosshair at the hovered bucket.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Hover {
    pub x: f32,
    /// The focused line's value as a horizontal line, if any.
    pub y: Option<f32>,
    /// The value pill at the focused line, empty without one.
    pub value: String,
    /// The time ("HH:mm:ss", or "from – to" over a bucket of several points) and "peak of N s".
    pub head: String,
    pub sub: String,
    /// The arrows of the shown columns, over the values (only with two or more columns).
    pub arrows: Vec<String>,
    pub lines: Vec<CardLine>,
    /// (x, y, color, focused) for each line at the bucket.
    pub dots: Vec<(f32, f32, u32, bool)>,
}

#[derive(Debug, Clone)]
struct Bucket {
    from: i64,
    to: i64,
    x: f64,
    n: usize,
    run: bool,
    brk: bool,
}

struct Prepared {
    series: Vec<(usize, usize, bool)>,
    legend: Vec<usize>,
    buckets: Vec<Bucket>,
    /// Bucket × series peak.
    max: Vec<f32>,
    /// Bucket × column sum of the rows (the card's Total).
    total: Vec<f32>,
    top: f64,
}

pub struct Chart {
    pub options: Options,
    pub state: State,
    registry: Vec<Entry>,
    /// The key behind each column of values.
    cols: Vec<String>,
    points: VecDeque<Point>,
}

/// `liveChartClock`.
fn clock(ms: i64) -> String {
    use chrono::TimeZone;
    chrono::Local
        .timestamp_millis_opt(ms)
        .single()
        .map_or_else(String::new, |t| t.format("%H:%M:%S").to_string())
}

/// `liveChartTracePath`: Fritsch–Carlson monotone cubic, whose clamped tangents never overshoot a point.
pub fn trace(out: &mut String, xs: &[f64], ys: &[f64], smooth: bool) {
    use std::fmt::Write;
    let n = xs.len();
    if n == 0 {
        return;
    }
    let _ = write!(out, "M {:.1} {:.1}", xs[0], ys[0]);
    if n < 3 || !smooth {
        for i in 1..n {
            let _ = write!(out, " L {:.1} {:.1}", xs[i], ys[i]);
        }
        return;
    }
    let d: Vec<f64> = (0..n - 1)
        .map(|i| {
            let dx = xs[i + 1] - xs[i];
            (ys[i + 1] - ys[i]) / if dx != 0.0 { dx } else { 1.0 }
        })
        .collect();
    let mut m = vec![0.0; n];
    m[0] = d[0];
    m[n - 1] = d[n - 2];
    for i in 1..n - 1 {
        m[i] = if d[i - 1] * d[i] <= 0.0 {
            0.0
        } else {
            (d[i - 1] + d[i]) / 2.0
        };
    }
    for i in 0..n - 1 {
        if d[i] == 0.0 {
            m[i] = 0.0;
            m[i + 1] = 0.0;
            continue;
        }
        let (a, b) = (m[i] / d[i], m[i + 1] / d[i]);
        let s = a * a + b * b;
        if s > 9.0 {
            let t = 3.0 / s.sqrt();
            m[i] = t * a * d[i];
            m[i + 1] = t * b * d[i];
        }
    }
    for i in 0..n - 1 {
        let h = (xs[i + 1] - xs[i]) / 3.0;
        let _ = write!(
            out,
            " C {:.1} {:.1} {:.1} {:.1} {:.1} {:.1}",
            xs[i] + h,
            ys[i] + m[i] * h,
            xs[i + 1] - h,
            ys[i + 1] - m[i + 1] * h,
            xs[i + 1],
            ys[i + 1]
        );
    }
}

impl Chart {
    pub fn new(options: Options) -> Self {
        Self {
            options,
            state: State::default(),
            registry: Vec::new(),
            cols: Vec::new(),
            points: VecDeque::new(),
        }
    }

    fn columns(&self) -> usize {
        self.options.columns.len()
    }

    /// `setRows`: the rows of the current source first, then earlier non-minor rows, which stay in the legend
    /// while they have data in the window. A key keeps its column of values across calls.
    pub fn set_rows(&mut self, rows: Vec<Row>) {
        let mut next: Vec<Entry> = Vec::with_capacity(rows.len() + self.registry.len());
        for row in rows {
            let col = match self.cols.iter().position(|k| *k == row.key) {
                Some(c) => c,
                None => {
                    self.cols.push(row.key.clone());
                    self.cols.len() - 1
                }
            };
            next.push(Entry {
                row,
                current: true,
                col,
            });
        }
        for mut old in std::mem::take(&mut self.registry) {
            if old.row.minor || next.iter().any(|e| e.row.key == old.row.key) {
                continue;
            }
            old.current = false;
            next.push(old);
        }
        // `releaseDeadColumns`: rows with no value left in the buffer go.
        let nc = self.columns();
        next.retain(|e| {
            e.current
                || self.points.iter().any(|p| {
                    (0..nc).any(|k| p.values.get(e.col * nc + k).is_some_and(|v| !v.is_nan()))
                })
        });
        self.registry = next;
    }

    /// The current rows' keys, in order.
    #[cfg(test)]
    pub fn current_keys(&self) -> Vec<String> {
        self.registry
            .iter()
            .filter(|e| e.current)
            .map(|e| e.row.key.clone())
            .collect()
    }

    /// `addPoint`: one value per current row × column, row-major; NaN where a line has no value.
    /// `running` false breaks the lines.
    pub fn add_point(&mut self, t: i64, running: bool, values: &[f64]) {
        let nc = self.columns();
        let mut out = vec![f32::NAN; self.cols.len() * nc];
        if running {
            let current = self.registry.iter().filter(|e| e.current);
            for (i, e) in current.enumerate() {
                for k in 0..nc {
                    if let Some(v) = values.get(i * nc + k) {
                        out[e.col * nc + k] = *v as f32;
                    }
                }
            }
        }
        if self.points.len() >= self.options.capacity {
            self.points.pop_front();
        }
        self.points.push_back(Point {
            t,
            running,
            values: out,
        });
    }

    /// `clearHistory`.
    pub fn clear(&mut self) {
        self.points.clear();
        self.registry.retain(|e| e.current);
    }

    pub fn latest_time(&self) -> Option<i64> {
        self.points.back().map(|p| p.t)
    }

    /// `rowOn`.
    pub fn row_on(&self, slot: usize) -> bool {
        let row = &self.registry[slot].row;
        if row.minor {
            self.state.shown_rows.contains(&row.key)
        } else {
            !self.state.hidden_rows.contains(&row.key)
        }
    }

    /// `setRowOn`, as a legend click toggles it.
    pub fn toggle_row(&mut self, key: &str) {
        let Some(slot) = self.registry.iter().position(|e| e.row.key == key) else {
            return;
        };
        let on = !self.row_on(slot);
        let minor = self.registry[slot].row.minor;
        let list = if minor {
            &mut self.state.shown_rows
        } else {
            &mut self.state.hidden_rows
        };
        list.retain(|k| k != key);
        if on == minor {
            list.push(key.to_owned());
        }
    }

    pub fn column_on(&self, k: usize) -> bool {
        !self
            .state
            .hidden_columns
            .iter()
            .any(|c| c == self.options.columns[k].key)
    }

    /// A column header click.
    pub fn toggle_column(&mut self, k: usize) {
        let key = self.options.columns[k].key;
        let before = self.state.hidden_columns.len();
        self.state.hidden_columns.retain(|c| c != key);
        if self.state.hidden_columns.len() == before {
            self.state.hidden_columns.push(key.to_owned());
        }
    }

    /// "Show all lines".
    pub fn show_all(&mut self) {
        self.state.hidden_rows.clear();
        self.state.hidden_columns.clear();
    }

    fn value(&self, i: usize, slot: usize, k: usize) -> f32 {
        self.points[i]
            .values
            .get(self.registry[slot].col * self.columns() + k)
            .copied()
            .unwrap_or(f32::NAN)
    }

    fn row_has_data(&self, slot: usize, from: usize) -> bool {
        (from..self.points.len())
            .any(|i| (0..self.columns()).any(|k| !self.value(i, slot, k).is_nan()))
    }

    fn prepare(&self, window_ms: i64, width: f64) -> Prepared {
        let nc = self.columns();
        let interval = self.options.interval_ms.max(1);
        let end = self.latest_time().unwrap_or(0);
        let span = window_ms.max(interval);
        let start = end - span;
        let from = self
            .points
            .partition_point(|p| p.t < start)
            .saturating_sub(1);
        let legend: Vec<usize> = (0..self.registry.len())
            .filter(|&s| self.registry[s].current || self.row_has_data(s, from))
            .collect();
        let mut series = Vec::new();
        for &slot in &legend {
            let shown = self.row_on(slot);
            for k in 0..nc {
                series.push((slot, k, shown && self.column_on(k)));
            }
        }
        let per_bucket =
            (((span as f64 / interval as f64) / (width / 2.0).max(1.0)).ceil() as i64).max(1);
        let kms = per_bucket * interval;
        let gap = interval * 5 / 2;
        let ns = series.len();
        let mut buckets: Vec<Bucket> = Vec::new();
        let mut keys: Vec<i64> = Vec::new();
        let (mut max, mut total) = (Vec::new(), Vec::new());
        let first = self
            .points
            .partition_point(|p| p.t < start - kms)
            .saturating_sub(1);
        let mut prev = 0;
        for i in first..self.points.len() {
            let p = &self.points[i];
            let key = if per_bucket == 1 {
                p.t
            } else {
                p.t.div_euclid(kms)
            };
            let brk = !buckets.is_empty() && p.t - prev > gap;
            if buckets.is_empty() || brk || *keys.last().expect("key") != key {
                buckets.push(Bucket {
                    from: p.t,
                    to: p.t,
                    x: 0.0,
                    n: 0,
                    run: false,
                    brk,
                });
                keys.push(key);
                max.resize(max.len() + ns, f32::NAN);
                total.resize(total.len() + nc, f32::NAN);
            }
            let b = buckets.len() - 1;
            let bucket = &mut buckets[b];
            bucket.to = p.t;
            bucket.n += 1;
            bucket.run |= p.running;
            let mut sums = vec![f64::NAN; nc];
            for (j, &(slot, k, _)) in series.iter().enumerate() {
                let v = self.value(i, slot, k);
                if v.is_nan() {
                    continue;
                }
                let m = &mut max[b * ns + j];
                if m.is_nan() || *m < v {
                    *m = v;
                }
                let s = &mut sums[k];
                *s = if s.is_nan() { v as f64 } else { *s + v as f64 };
            }
            for (k, s) in sums.into_iter().enumerate() {
                let t = &mut total[b * nc + k];
                if !s.is_nan() && (t.is_nan() || (*t as f64) < s) {
                    *t = s as f32;
                }
            }
            prev = p.t;
        }
        for b in &mut buckets {
            let tx = b.from + (b.to - b.from) / 2;
            b.x = width - (end - tx) as f64 / span as f64 * width;
        }
        let mut peak = 0f64;
        for (j, s) in series.iter().enumerate() {
            if !s.2 {
                continue;
            }
            for b in 0..buckets.len() {
                let v = max[b * ns + j];
                if v as f64 > peak {
                    peak = v as f64;
                }
            }
        }
        Prepared {
            series,
            legend,
            buckets,
            max,
            total,
            top: peak,
        }
    }

    /// The lines, legend and grid for a plot of `width`×`height` pixels showing the last `window_ms`.
    pub fn layout(&self, window_ms: i64, width: f64, height: f64) -> Layout {
        let (width, height) = (width.max(1.0), height.max(1.0));
        let nc = self.columns();
        let p = self.prepare(window_ms, width);
        let scale = self.options.axis.scale(p.top);
        let top = if scale.top > 0.0 { scale.top } else { 1.0 };
        let y = |v: f32| {
            let mut f = v as f64 / top;
            if self.options.compact {
                f = f.clamp(0.0, 1.0);
            }
            height - f * height
        };
        let mut grid = Vec::new();
        let mut g = 0.0;
        while g <= top + scale.step / 2.0 {
            grid.push(((1.0 - g / top) as f32, scale.label(g)));
            g += scale.step;
        }
        let ns = p.series.len();
        let nb = p.buckets.len();
        let mut lines = Vec::new();
        // `drawOrder`: later rows under earlier ones, the dashed column under the solid one.
        let mut order: Vec<usize> = (0..ns).filter(|&j| p.series[j].2).collect();
        order.sort_by(|&a, &b| {
            let (sa, sb) = (&p.series[a], &p.series[b]);
            let (pa, pb) = (
                p.legend.iter().position(|&s| s == sa.0),
                p.legend.iter().position(|&s| s == sb.0),
            );
            pb.cmp(&pa)
                .then(
                    self.options.columns[sb.1]
                        .dashed
                        .cmp(&self.options.columns[sa.1].dashed),
                )
                .then(a.cmp(&b))
        });
        for j in order {
            let (slot, k, _) = p.series[j];
            let row = &self.registry[slot].row;
            let column = &self.options.columns[k];
            let wash = row.wash && column.wash;
            let (mut stroke, mut fill) = (String::new(), String::new());
            let mut run_start: Option<usize> = None;
            let flush = |a: usize, b: usize, stroke: &mut String, fill: &mut String| {
                let xs: Vec<f64> = (a..=b).map(|i| p.buckets[i].x).collect();
                let ys: Vec<f64> = (a..=b).map(|i| y(p.max[i * ns + j])).collect();
                if a == b {
                    // A lone point: a short tick, so it shows.
                    use std::fmt::Write;
                    let _ = write!(
                        stroke,
                        "{}M {:.1} {:.1} L {:.1} {:.1}",
                        if stroke.is_empty() { "" } else { " " },
                        xs[0] - 0.75,
                        ys[0],
                        xs[0] + 0.75,
                        ys[0]
                    );
                    return;
                }
                if !stroke.is_empty() {
                    stroke.push(' ');
                }
                trace(stroke, &xs, &ys, self.state.smooth);
                if wash {
                    if !fill.is_empty() {
                        fill.push(' ');
                    }
                    trace(fill, &xs, &ys, self.state.smooth);
                    use std::fmt::Write;
                    let _ = write!(
                        fill,
                        " L {:.1} {height:.1} L {:.1} {height:.1} Z",
                        xs[xs.len() - 1],
                        xs[0]
                    );
                }
            };
            for i in 0..=nb {
                let valid = i < nb && p.buckets[i].run && !p.max[i * ns + j].is_nan();
                if let Some(a) = run_start
                    && (!valid || p.buckets[i].brk)
                {
                    flush(a, i - 1, &mut stroke, &mut fill);
                    run_start = None;
                }
                if valid && run_start.is_none() {
                    run_start = Some(i);
                }
            }
            let end = (nb > 0)
                .then(|| {
                    let v = p.max[(nb - 1) * ns + j];
                    (p.buckets[nb - 1].run && !v.is_nan())
                        .then(|| (p.buckets[nb - 1].x as f32, y(v) as f32))
                })
                .flatten();
            lines.push(Line {
                row: slot,
                column: k,
                color: row.color,
                dashed: column.dashed,
                stroke,
                fill,
                end,
            });
        }
        let last = self.points.back();
        let legend = p
            .legend
            .iter()
            .map(|&slot| {
                let row = &self.registry[slot].row;
                LegendRow {
                    slot,
                    key: row.key.clone(),
                    label: row.label.clone(),
                    kind: row.kind.clone(),
                    color: row.color,
                    minor: row.minor,
                    on: self.row_on(slot),
                    values: (0..nc)
                        .map(|k| {
                            let v = last
                                .and_then(|pt| pt.values.get(slot * nc + k).copied())
                                .unwrap_or(f32::NAN);
                            if v.is_nan() {
                                "—".to_owned()
                            } else {
                                self.options.axis.format(v as f64)
                            }
                        })
                        .collect(),
                }
            })
            .collect();
        Layout {
            all_hidden: !p.series.iter().any(|s| s.2),
            empty: nb == 0,
            lines,
            legend,
            grid,
            ceiling: scale.label(scale.top),
        }
    }

    /// `computeOverlay` + `computeCard`: the crosshair at `mx`, `my` in the plot's pixels.
    pub fn hover(
        &self,
        window_ms: i64,
        width: f64,
        height: f64,
        mx: f64,
        my: f64,
    ) -> Option<Hover> {
        let (width, height) = (width.max(1.0), height.max(1.0));
        let nc = self.columns();
        let p = self.prepare(window_ms, width);
        if p.buckets.is_empty() || !p.series.iter().any(|s| s.2) || mx < 0.0 || mx > width {
            return None;
        }
        let top = {
            let t = self.options.axis.scale(p.top).top;
            if t > 0.0 { t } else { 1.0 }
        };
        let y = |v: f32| {
            let mut f = v as f64 / top;
            if self.options.compact {
                f = f.clamp(0.0, 1.0);
            }
            height - f * height
        };
        let ns = p.series.len();
        let ap = (0..p.buckets.len())
            .min_by(|&a, &b| {
                (p.buckets[a].x - mx)
                    .abs()
                    .total_cmp(&(p.buckets[b].x - mx).abs())
            })
            .expect("a bucket");
        let b = &p.buckets[ap];
        let at = |j: usize| p.max[ap * ns + j];
        let focus = b
            .run
            .then(|| {
                (0..ns)
                    .filter(|&j| p.series[j].2 && !at(j).is_nan())
                    .min_by(|&a, &c| (y(at(a)) - my).abs().total_cmp(&(y(at(c)) - my).abs()))
            })
            .flatten();
        let mut hover = Hover {
            x: b.x as f32,
            ..Hover::default()
        };
        if let Some(f) = focus {
            hover.y = Some(y(at(f)) as f32);
            hover.value = self.options.axis.format(at(f) as f64);
        }
        if b.run {
            for j in 0..ns {
                if p.series[j].2 && !at(j).is_nan() {
                    let color = self.registry[p.series[j].0].row.color;
                    hover
                        .dots
                        .push((b.x as f32, y(at(j)) as f32, color, Some(j) == focus));
                }
            }
        }
        hover.head = if b.n > 1 {
            format!("{} – {}", clock(b.from), clock(b.to))
        } else {
            clock(b.to)
        };
        if b.n > 1 {
            hover.sub = crate::i18n::tr("peak of %1 s").replace(
                "%1",
                &((b.n as f64 * self.options.interval_ms as f64 / 1000.0).round() as i64)
                    .to_string(),
            );
        }
        let shown: Vec<usize> = (0..nc).filter(|&k| self.column_on(k)).collect();
        if nc > 1 {
            hover.arrows = shown
                .iter()
                .map(|&k| self.options.columns[k].arrow.to_owned())
                .collect();
        }
        if !b.run {
            hover.lines.push(CardLine {
                label: crate::i18n::tr("Not running"),
                kind: String::new(),
                color: 0,
                focus: false,
                values: Vec::new(),
            });
            return Some(hover);
        }
        let mut rows = 0;
        for (pos, &slot) in p.legend.iter().enumerate() {
            if !self.row_on(slot) {
                continue;
            }
            let vals: Vec<f32> = shown
                .iter()
                .map(|&k| p.max[ap * ns + pos * nc + k])
                .collect();
            if vals.iter().all(|v| v.is_nan()) {
                continue;
            }
            let row = &self.registry[slot].row;
            hover.lines.push(CardLine {
                label: row.label.clone(),
                kind: row.kind.clone(),
                color: row.color,
                focus: focus.is_some_and(|f| p.series[f].0 == slot),
                values: vals
                    .iter()
                    .map(|v| {
                        if v.is_nan() {
                            "—".to_owned()
                        } else {
                            self.options.axis.format(*v as f64)
                        }
                    })
                    .collect(),
            });
            rows += 1;
        }
        if self.options.total_in_card && rows > 1 {
            hover.lines.push(CardLine {
                label: crate::i18n::tr("Total"),
                kind: String::new(),
                color: 0,
                focus: false,
                values: shown
                    .iter()
                    .map(|&k| {
                        let t = p.total[ap * nc + k];
                        self.options
                            .axis
                            .format(if t.is_nan() { 0.0 } else { t as f64 })
                    })
                    .collect(),
            });
        }
        Some(hover)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(key: &str, minor: bool) -> Row {
        Row {
            key: key.into(),
            label: key.into(),
            kind: String::new(),
            color: 0x123456,
            wash: true,
            minor,
        }
    }

    #[test]
    fn axes() {
        let s = Axis::RateBytes.scale(0.0);
        assert_eq!((s.top, s.step), (1024.0, 256.0));
        assert_eq!(s.label(512.0), "0.5 KiB/s");
        let s = Axis::RateBytes.scale(724.0 * 1024.0);
        assert_eq!(s.label(s.top), "800 KiB/s");
        assert_eq!(
            Axis::RateBytes.scale(990.0 * 1024.0).label(1024.0 * 1024.0),
            "1 MiB/s"
        );
        assert_eq!(Axis::RateBytes.format(1536.0), "1.50 KiB/s");
        let s = Axis::Bytes.scale(80.0 * 1024.0 * 1024.0);
        assert_eq!(s.label(s.top), "80 MiB");
        assert_eq!(
            Axis::Bytes.scale(0.0).label(Axis::Bytes.scale(0.0).top),
            "1 MiB"
        );
        let s = Axis::Percent.scale(0.3);
        assert_eq!((s.top, s.label(s.top)), (6.0, "6%".to_owned()));
        assert_eq!(Axis::Percent.scale(250.0).top, 100.0);
        assert_eq!(Axis::Percent.format(3.26), "3.3%");
        assert_eq!(Axis::Percent.format(42.0), "42%");
    }

    #[test]
    fn monotone_trace_stays_within_points() {
        let mut s = String::new();
        trace(&mut s, &[0.0, 10.0], &[5.0, 6.0], true);
        assert_eq!(s, "M 0.0 5.0 L 10.0 6.0");
        let mut s = String::new();
        trace(&mut s, &[0.0, 10.0, 20.0], &[0.0, 10.0, 10.0], true);
        // A flat pair has flat tangents: the curve does not rise above 10.
        assert!(s.ends_with("C 13.3 10.0 16.7 10.0 20.0 10.0"), "{s}");
        let mut s = String::new();
        trace(&mut s, &[0.0, 10.0, 20.0], &[0.0, 10.0, 10.0], false);
        assert_eq!(s, "M 0.0 0.0 L 10.0 10.0 L 20.0 10.0");
    }

    #[test]
    fn rows_columns_and_breaks() {
        let mut c = Chart::new(Options::traffic_graph());
        c.state.smooth = false;
        c.set_rows(vec![
            row("proxy", false),
            row("route:3", true),
            row("direct", false),
        ]);
        for t in 0..3 {
            c.add_point(t * 1000, true, &[1024.0, 512.0, 9.0, 9.0, 2048.0, 0.0]);
        }
        // A stopped core breaks the lines.
        c.add_point(3000, false, &[]);
        c.add_point(4000, true, &[1024.0, 512.0, 9.0, 9.0, 2048.0, 0.0]);
        let l = c.layout(4000, 400.0, 100.0);
        // The minor row is off until turned on: proxy and direct, down and up each.
        assert_eq!(l.lines.len(), 4);
        assert_eq!(l.legend.len(), 3);
        assert!(!l.legend[1].on);
        let proxy_down = l
            .lines
            .iter()
            .find(|x| x.row == 0 && x.column == 0)
            .unwrap();
        assert_eq!(
            proxy_down.stroke.matches('M').count(),
            2,
            "{}",
            proxy_down.stroke
        );
        assert!(!proxy_down.fill.is_empty());
        assert!(
            l.lines
                .iter()
                .find(|x| x.row == 0 && x.column == 1)
                .unwrap()
                .fill
                .is_empty()
        );
        c.toggle_row("route:3");
        c.toggle_row("proxy");
        c.toggle_column(1);
        assert_eq!(c.state.shown_rows, ["route:3"]);
        assert_eq!(c.state.hidden_rows, ["proxy"]);
        assert_eq!(c.state.hidden_columns, ["u"]);
        let l = c.layout(4000, 400.0, 100.0);
        assert_eq!(l.lines.iter().map(|x| x.row).collect::<Vec<_>>(), [2, 1]);
        c.show_all();
        c.toggle_row("proxy");
        c.toggle_row("route:3");
        c.toggle_row("direct");
        assert!(c.layout(4000, 400.0, 100.0).all_hidden);
    }

    #[test]
    fn rows_that_leave_keep_their_history() {
        let mut c = Chart::new(Options::sparkline(Axis::Percent));
        c.set_rows(vec![row("a", false), row("m", true)]);
        c.add_point(0, true, &[10.0, 3.0]);
        c.set_rows(vec![row("b", false)]);
        c.add_point(1000, true, &[20.0]);
        // The current row first; "a" keeps its data in the window; the minor "m" goes at once.
        let keys: Vec<_> = c
            .layout(60_000, 200.0, 50.0)
            .legend
            .into_iter()
            .map(|r| r.key)
            .collect();
        assert_eq!(keys, ["b", "a"]);
        assert_eq!(c.current_keys(), ["b"]);
    }

    #[test]
    fn crosshair_card() {
        let mut c = Chart::new(Options::traffic_graph());
        c.set_rows(vec![row("proxy", false), row("direct", false)]);
        c.add_point(0, true, &[1024.0, 0.0, 2048.0, 0.0]);
        c.add_point(1000, true, &[3072.0, 0.0, 1024.0, 0.0]);
        let h = c.hover(2000, 300.0, 100.0, 299.0, 0.0).unwrap();
        assert_eq!(h.x, 300.0);
        assert_eq!(h.arrows, ["↓", "↑"]);
        assert_eq!(h.lines.len(), 3);
        assert_eq!(h.lines[0].values, ["3.00 KiB/s", "0 B/s"]);
        assert!(h.lines[0].focus);
        assert_eq!(h.lines[2].label, "Total");
        assert_eq!(h.lines[2].values[0], "4.00 KiB/s");
        assert_eq!(h.value, "3.00 KiB/s");
        // Stopped: the card says so.
        c.add_point(2000, false, &[]);
        let h = c.hover(2000, 300.0, 100.0, 299.0, 0.0).unwrap();
        assert_eq!(h.lines[0].label, "Not running");
        assert!(h.dots.is_empty());
    }

    #[test]
    fn buckets_take_the_peak() {
        let mut c = Chart::new(Options::traffic_graph());
        c.set_rows(vec![row("proxy", false)]);
        for t in 0..600 {
            let v = if t == 300 { 9000.0 } else { 100.0 };
            c.add_point(t * 1000, true, &[v, 0.0]);
        }
        // 600 points into a 100 px plot: 12 points a bucket, still peaking at 9000.
        let h = c.hover(600_000, 100.0, 100.0, 50.0, 0.0).unwrap();
        assert!(h.sub.contains("12"), "{}", h.sub);
        let l = c.layout(600_000, 100.0, 100.0);
        assert_eq!(l.grid.last().unwrap().1, "10 KiB/s");
    }
}
