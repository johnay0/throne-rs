//! `DialogTrafficStats` and `TrafficChartWidget` (src/ui/stats/): the period's breakdown tables, cut to the
//! largest nine with the rest in "Other", and the chart's bars per hour or day on the local calendar.

use crate::data_view::readable_size;

/// `kMaxBreakdownRows`.
pub const MAX_BREAKDOWN_ROWS: usize = 9;
/// `kChartGridLines`: intervals between 0 and the top.
pub const GRID_LINES: i64 = 4;

/// `selectedWindowSecs`.
pub fn window_secs(period: i32) -> i64 {
    match period {
        1 => 7 * 86400,
        2 => 30 * 86400,
        3 => 90 * 86400,
        _ => 24 * 3600,
    }
}

/// `selectedBucketSecs`: hours for the last day, days otherwise.
pub fn bucket_secs(period: i32) -> i64 {
    if period == 0 { 3600 } else { 86400 }
}

/// One breakdown row: its name cells and (down, up).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub cells: Vec<String>,
    pub down: i64,
    pub up: i64,
}

impl Row {
    /// The shown cells: the names, then download, upload and total.
    pub fn texts(&self) -> Vec<String> {
        let mut out = self.cells.clone();
        out.push(readable_size(self.down));
        out.push(readable_size(self.up));
        out.push(readable_size(self.down + self.up));
        out
    }
}

/// `populateProfileTable` / `populateAppTable`: largest total first, the ones past nine folded into "Other"
/// (`name_cells` empty cells after its name).
pub fn breakdown(mut rows: Vec<Row>, name_cells: usize) -> Vec<Row> {
    rows.sort_by_key(|r| std::cmp::Reverse(r.down + r.up));
    if rows.len() <= MAX_BREAKDOWN_ROWS {
        return rows;
    }
    let rest = rows.split_off(MAX_BREAKDOWN_ROWS);
    let mut cells = vec![crate::i18n::tr("Other")];
    cells.resize(name_cells, String::new());
    rows.push(Row {
        cells,
        down: rest.iter().map(|r| r.down).sum(),
        up: rest.iter().map(|r| r.up).sum(),
    });
    rows
}

/// A table's sort: its column and whether ascending. `sortItems(total, Qt::DescendingOrder)` after each fill.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sort {
    pub column: usize,
    pub ascending: bool,
}

impl Sort {
    /// Total, largest first.
    pub fn initial(name_cells: usize) -> Self {
        Self {
            column: name_cells + 2,
            ascending: false,
        }
    }
}

/// A header click's sort: names by text, ignoring case; sizes by their bytes (`TrafficStatsSizeItem`), not
/// the formatted text, which would rank "900 MiB" above "1.00 GiB". Ties keep their order.
pub fn sort(rows: &mut [Row], name_cells: usize, sort: Sort) {
    let key = |r: &Row| -> Option<i64> {
        match sort.column.checked_sub(name_cells) {
            Some(0) => Some(r.down),
            Some(1) => Some(r.up),
            Some(_) => Some(r.down + r.up),
            None => None,
        }
    };
    rows.sort_by(|a, b| {
        let order = match (key(a), key(b)) {
            (Some(x), Some(y)) => x.cmp(&y),
            _ => {
                let text = |r: &Row| r.cells.get(sort.column).map(|c| c.to_lowercase());
                text(a).cmp(&text(b))
            }
        };
        if sort.ascending {
            order
        } else {
            order.reverse()
        }
    });
}

/// A chart bar: its bucket's start (epoch seconds) and bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bar {
    pub start: i64,
    pub down: i64,
    pub up: i64,
}

/// `refresh`'s bars: one per bucket from the aligned start to now, empty ones included.
pub fn bars(
    series: &[(i64, i64, i64)],
    from: i64,
    now: i64,
    bucket: i64,
    tz_offset: i64,
) -> Vec<Bar> {
    // The same alignment as the query's, or a bar's start would not match a series point.
    let aligned = ((from + tz_offset) / bucket) * bucket - tz_offset;
    let mut out = Vec::new();
    let mut b = aligned;
    while b < now {
        let (up, down) = series
            .iter()
            .find(|(s, _, _)| *s == b)
            .map_or((0, 0), |(_, up, down)| (*up, *down));
        out.push(Bar { start: b, down, up });
        b += bucket;
    }
    out
}

/// Every `stride`-th bar is labelled, about eight labels in all.
pub fn label_stride(bars: usize) -> usize {
    bars.div_ceil(8).max(1)
}

fn local(secs: i64) -> chrono::DateTime<chrono::Local> {
    chrono::DateTime::from_timestamp(secs, 0)
        .unwrap_or_default()
        .with_timezone(&chrono::Local)
}

/// A bar's label: "MM/dd" for days, "HH:mm" for hours.
pub fn bar_label(start: i64, bucket: i64) -> String {
    let t = local(start);
    if bucket >= 86400 {
        t.format("%m/%d").to_string()
    } else {
        t.format("%H:%M").to_string()
    }
}

/// `bucketRangeText` and the tool tip: the bucket's time, then ↓ ↑ and Σ.
pub fn bar_tip(bar: &Bar, bucket: i64) -> String {
    let start = local(bar.start);
    let when = if bucket >= 86400 {
        start.format("%a, %Y-%m-%d").to_string()
    } else {
        let end = local(bar.start + bucket);
        format!(
            "{}  {} – {}",
            start.format("%Y-%m-%d"),
            start.format("%H:%M"),
            end.format("%H:%M")
        )
    };
    format!(
        "{when}\n↓ {}   ↑ {}\nΣ {}",
        readable_size(bar.down),
        readable_size(bar.up),
        readable_size(bar.down + bar.up)
    )
}

/// The grid's labels from the top down: the largest bar's total and its quarters, to 0.
pub fn grid_labels(bars: &[Bar]) -> Vec<String> {
    let max = bars.iter().map(|b| b.down + b.up).max().unwrap_or(0);
    (0..=GRID_LINES)
        .rev()
        .map(|i| readable_size(max * i / GRID_LINES))
        .collect()
}

/// The summary under the chart.
pub fn summary(series: &[(i64, i64, i64)]) -> String {
    let up: i64 = series.iter().map(|(_, u, _)| u).sum();
    let down: i64 = series.iter().map(|(_, _, d)| d).sum();
    format!(
        "Download: {}     Upload: {}     Total: {}",
        readable_size(down),
        readable_size(up),
        readable_size(down + up)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breakdown_and_bars() {
        let rows: Vec<Row> = (0..12)
            .map(|i| Row {
                cells: vec![format!("p{i}"), "g".into()],
                down: i,
                up: 0,
            })
            .collect();
        let shown = breakdown(rows, 2);
        assert_eq!(shown.len(), 10);
        assert_eq!(shown[0].cells[0], "p11");
        assert_eq!(shown[9].cells, ["Other", ""]);
        assert_eq!(shown[9].down, 2 + 1);
        let mut by = vec![
            Row {
                cells: vec!["b".into()],
                down: 900 * 1024 * 1024,
                up: 0,
            },
            Row {
                cells: vec!["A".into()],
                down: 1024 * 1024 * 1024,
                up: 1,
            },
        ];
        sort(&mut by, 1, Sort::initial(1));
        assert_eq!(by[0].cells[0], "A");
        sort(
            &mut by,
            1,
            Sort {
                column: 0,
                ascending: false,
            },
        );
        assert_eq!(by[0].cells[0], "b");
        sort(
            &mut by,
            1,
            Sort {
                column: 1,
                ascending: true,
            },
        );
        assert_eq!(by[0].cells[0], "b");
        // UTC+1, hourly: the last day from 10:30 UTC is 24 bars, the first starting at 10:00 UTC.
        let from = 10 * 3600 + 1800;
        let now = from + 86400;
        let b = bars(&[(11 * 3600, 5, 7)], from, now, 3600, 3600);
        assert_eq!(b.len(), 25);
        assert_eq!(b[0].start, 10 * 3600);
        assert_eq!(
            b[1],
            Bar {
                start: 11 * 3600,
                down: 7,
                up: 5
            }
        );
        assert_eq!(label_stride(25), 4);
        assert_eq!(label_stride(7), 1);
        assert_eq!(grid_labels(&b)[0], readable_size(12));
        assert_eq!(grid_labels(&b)[4], readable_size(0));
        assert_eq!(
            summary(&[(0, 1024, 2048)]),
            format!(
                "Download: {}     Upload: {}     Total: {}",
                readable_size(2048),
                readable_size(1024),
                readable_size(3072)
            )
        );
        assert_eq!(window_secs(2), 30 * 86400);
        assert_eq!(bucket_secs(0), 3600);
    }
}
