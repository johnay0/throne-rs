//! The window's side of the Traffic Graph (`setupTrafficGraph`, `show_traffic_graph_options`,
//! `LiveChart::contextMenuEvent`): the chart's state read from and saved to `traffic_graph_hidden`,
//! `traffic_graph_shown`, `traffic_graph_hidden_dirs`, `traffic_graph_smooth` and `traffic_graph_extras`, the
//! legend and menu actions, the crosshair, and the drawing each second while the tab shows.

use std::cell::Cell;

use crate::ui::{ModelRc, SharedString, VecModel};
use throne_db::Database;

use super::Ctx;
use super::runtime_extras::{chart_hover, chart_lines};
use crate::traffic_graph::{Graph, existing};
use crate::{GraphLegendRow, MainWindow};

thread_local! {
    /// The pointer over the plot, in plot pixels.
    static HOVER: Cell<Option<(f64, f64)>> = const { Cell::new(None) };
}

fn list(db: &Database, key: &str) -> Vec<String> {
    db.setting(key)
        .ok()
        .flatten()
        .and_then(|v| serde_json::from_str(&v).ok())
        .unwrap_or_default()
}

fn color(rgb: u32) -> crate::ui::Color {
    crate::ui::Color::from_rgb_u8((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8)
}

/// `setupTrafficGraph`: the saved state, route and aux keys of deleted profiles dropped.
pub(super) fn load_state(db: &Database, graph: &mut Graph) {
    let exists = |id: i64| db.profile(id).ok().flatten().is_some();
    let hidden = existing(list(db, "traffic_graph_hidden"), exists);
    let shown = existing(list(db, "traffic_graph_shown"), exists);
    let dirs: i64 = db
        .setting("traffic_graph_hidden_dirs")
        .ok()
        .flatten()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    let flag = |key: &str, default: bool| {
        db.setting(key)
            .ok()
            .flatten()
            .map_or(default, |v| v.trim() == "true")
    };
    let state = &mut graph.chart.state;
    state.hidden_rows = hidden;
    state.shown_rows = shown;
    state.hidden_columns.clear();
    if dirs & 1 != 0 {
        state.hidden_columns.push("d".into());
    }
    if dirs & 2 != 0 {
        state.hidden_columns.push("u".into());
    }
    state.smooth = flag("traffic_graph_smooth", true);
    let extras = flag("traffic_graph_extras", false);
    graph.sync(crate::traffic_graph::lines(), extras);
}

/// The `stateChanged` handler.
fn save_state(db: &Database, graph: &Graph) {
    let s = graph.state();
    let dirs = i32::from(s.hidden_columns.iter().any(|c| c == "d"))
        | (i32::from(s.hidden_columns.iter().any(|c| c == "u")) << 1);
    for (key, value) in [
        (
            "traffic_graph_hidden",
            serde_json::to_string(&s.hidden_rows).unwrap_or_default(),
        ),
        (
            "traffic_graph_shown",
            serde_json::to_string(&s.shown_rows).unwrap_or_default(),
        ),
        ("traffic_graph_hidden_dirs", dirs.to_string()),
        ("traffic_graph_smooth", s.smooth.to_string()),
        ("traffic_graph_extras", graph.extras().to_string()),
    ] {
        if let Err(e) = throne_db::health::notify("set_setting", db.set_setting(key, &value)) {
            tracing::warn!("saving {key}: {e}");
        }
    }
}

impl Ctx {
    /// The chart, the legend, the crosshair and the menu's state, while the tab shows.
    pub(super) fn draw_graph(&self, ui: &MainWindow) {
        let (w, h) = (
            f64::from(ui.get_graph_plot_width()),
            f64::from(ui.get_graph_plot_height()),
        );
        let window = self.graph_seconds.get() as i64 * 1000;
        let Ok(graph) = self.graph.lock() else { return };
        let chart = &graph.chart;
        let layout = chart.layout(window, w, h);
        let hover = HOVER
            .get()
            .and_then(|(x, y)| chart.hover(window, w, h, x, y));
        ui.set_graph_lines(chart_lines(&layout));
        ui.set_graph_hover(chart_hover(hover));
        ui.set_graph_grid(ModelRc::new(VecModel::from(
            layout
                .grid
                .iter()
                .map(|(y, text)| crate::GraphLine {
                    y: *y,
                    text: text.into(),
                })
                .collect::<Vec<_>>(),
        )));
        ui.set_graph_legend(ModelRc::new(VecModel::from(
            layout
                .legend
                .iter()
                .map(|r| GraphLegendRow {
                    key: r.key.clone().into(),
                    label: r.label.clone().into(),
                    kind: r.kind.clone().into(),
                    color: color(r.color),
                    minor: r.minor,
                    on: r.on,
                    values: ModelRc::new(VecModel::from(
                        r.values.iter().map(SharedString::from).collect::<Vec<_>>(),
                    )),
                })
                .collect::<Vec<_>>(),
        )));
        ui.set_graph_columns_on(ModelRc::new(VecModel::from(vec![
            chart.column_on(0),
            chart.column_on(1),
        ])));
        ui.set_graph_empty(layout.empty);
        ui.set_graph_all_hidden(!layout.empty && layout.all_hidden);
        ui.set_graph_smooth(chart.state.smooth);
        ui.set_graph_extras(graph.extras());
    }

    /// The pointer over the plot.
    pub(super) fn graph_hovered(&self, x: f32, y: f32) {
        HOVER.set((x >= 0.0).then_some((f64::from(x), f64::from(y))));
        if let Some(ui) = self.ui.upgrade() {
            self.draw_graph(&ui);
        }
    }

    /// `graph:` actions: the legend's clicks, the context menu and the options.
    pub(super) fn graph_action(&self, cmd: &str) {
        let Some(ui) = self.ui.upgrade() else { return };
        if cmd == "stats" {
            return self.action("actionTraffic_Stats");
        }
        {
            let Ok(mut graph) = self.graph.lock() else {
                return;
            };
            match cmd.split_once(':') {
                Some(("row", key)) => graph.chart.toggle_row(key),
                Some(("column", k)) => {
                    if let Ok(k) = k.parse::<usize>()
                        && k < 2
                    {
                        graph.chart.toggle_column(k);
                    }
                }
                Some(("extras", on)) => graph.sync(crate::traffic_graph::lines(), on == "1"),
                // Screenshots: `graph:hover:<x>:<y>`.
                Some(("hover", xy)) if cfg!(debug_assertions) => {
                    let mut it = xy.split(':').filter_map(|v| v.parse::<f64>().ok());
                    if let (Some(x), Some(y)) = (it.next(), it.next()) {
                        HOVER.set(Some((x, y)));
                    }
                }
                _ => match cmd {
                    "smooth" => graph.chart.state.smooth = !graph.chart.state.smooth,
                    "show_all" => graph.chart.show_all(),
                    "clear" => graph.chart.clear(),
                    // Screenshots: two minutes of made-up traffic over a route outbound and a VPN endpoint.
                    "demo" if cfg!(debug_assertions) => demo(&mut graph),
                    _ => return,
                },
            }
            if let Some(db) = self.db() {
                save_state(&db, &graph);
            }
        }
        self.draw_graph(&ui);
    }
}

/// `THRONE_GUI_ACTION`'s `graph:demo`.
fn demo(graph: &mut Graph) {
    use crate::traffic_graph::{Group, Sample, assign_lines};
    let (_, lines) = assign_lines(&[
        Group {
            watch_tag: "proxy",
            profile: None,
            name: String::new(),
        },
        Group {
            watch_tag: "route-0",
            profile: Some(2),
            name: "alpha".into(),
        },
        Group {
            watch_tag: "aux-0",
            profile: Some(3),
            name: "Office VPN".into(),
        },
    ]);
    crate::traffic_graph::set_lines(lines.clone());
    graph.sync(lines, graph.extras());
    let now = super::now_ms();
    for i in 0..120i64 {
        let f = i as f64;
        let wave = |p: f64, a: f64| (a * (1.2 + (f / p).sin())).max(0.0);
        let proxy = [wave(9.0, 400_000.0), wave(13.0, 40_000.0)];
        let route = [wave(5.0, 120_000.0), wave(7.0, 9_000.0)];
        let aux = [wave(11.0, 60_000.0), wave(4.0, 5_000.0)];
        let direct = [wave(17.0, 150_000.0), wave(6.0, 20_000.0)];
        let t = now - (119 - i) * 1000;
        if (60..64).contains(&i) {
            graph.push_stopped(t);
            continue;
        }
        graph.push(&Sample {
            t,
            lines: vec![proxy, route, aux],
            direct,
            totals: [
                proxy[0] + route[0] + aux[0],
                proxy[1] + route[1] + aux[1],
                direct[0],
                direct[1],
            ],
        });
    }
}
