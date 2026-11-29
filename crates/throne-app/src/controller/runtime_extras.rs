//! Runtime Stats' CPU and RAM sparklines and its VPN endpoint table with the details dialog
//! (`RuntimeStatsWidget`: `cpuChart_`/`ramChart_`, `applyEndpoints`, `openEndpointDetails`). The sparklines take
//! a point each refresh while the tab shows; the endpoints are the core's `QueryVPNStatus` of every live
//! endpoint, named by their profiles. Pure parts are in `crate::live_chart` and `crate::endpoint_details`.

use std::cell::RefCell;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use slint::{ModelRc, SharedString, VecModel};

use super::Ctx;
use crate::endpoint_details::{self as ed, View};
use crate::live_chart::{Axis, Chart, Hover, Layout, Options, Row};
use crate::runtime_stats::Sample;
use crate::{
    ChartCardLine, ChartDot, ChartHover, ChartLine, EndpointDetailRow, EndpointRow, MainWindow,
    Spark,
};

/// `kRuntimeThroneColor` (`kStatsAccentColor`) and `kRuntimeCoreColor` (`kStatsHealthyColor`).
const THRONE_COLOR: u32 = 0x4f8af7;
const CORE_COLOR: u32 = 0x34c98a;
const SPARK_WINDOW_MS: i64 = 60_000;

struct Sparks {
    cpu: Chart,
    ram: Chart,
    /// The pointer over each, in plot pixels.
    hover: [Option<(f64, f64)>; 2],
}

/// The details dialog: the endpoint it shows and its rows.
struct Details {
    tag: String,
    rows: Vec<ed::Row>,
}

#[derive(Default)]
struct Endpoints {
    views: Vec<View>,
    details: Option<Details>,
    /// `THRONE_GUI_ACTION`'s demo rows stand in for the core's.
    demo: bool,
}

thread_local! {
    static SPARKS: RefCell<Sparks> = RefCell::new(Sparks::new());
    static ENDPOINTS: RefCell<Endpoints> = RefCell::new(Endpoints::default());
}

/// `vpnBusy_`, and the poll's answer waiting for the window.
static BUSY: AtomicBool = AtomicBool::new(false);
static ANSWER: Mutex<Option<Vec<View>>> = Mutex::new(None);

impl Sparks {
    fn new() -> Self {
        // `processRows`: Throne is a minor row, which a sparkline (no legend) never turns on; Core is drawn.
        let rows = vec![
            Row {
                key: "throne".into(),
                label: "Throne".into(),
                kind: String::new(),
                color: THRONE_COLOR,
                wash: true,
                minor: true,
            },
            Row {
                key: "core".into(),
                label: crate::i18n::tr("Core"),
                kind: String::new(),
                color: CORE_COLOR,
                wash: true,
                minor: false,
            },
        ];
        let mut cpu = Chart::new(Options::sparkline(Axis::Percent));
        let mut ram = Chart::new(Options::sparkline(Axis::Bytes));
        cpu.set_rows(rows.clone());
        ram.set_rows(rows);
        Self {
            cpu,
            ram,
            hover: [None, None],
        }
    }
}

fn color(rgb: u32) -> slint::Color {
    slint::Color::from_rgb_u8((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8)
}

fn strings(v: &[String]) -> ModelRc<SharedString> {
    ModelRc::new(VecModel::from(
        v.iter().map(SharedString::from).collect::<Vec<_>>(),
    ))
}

/// The plot's lines as the window draws them.
pub(super) fn chart_lines(layout: &Layout) -> ModelRc<ChartLine> {
    ModelRc::new(VecModel::from(
        layout
            .lines
            .iter()
            .map(|l| ChartLine {
                stroke: l.stroke.clone().into(),
                fill: l.fill.clone().into(),
                color: color(l.color),
                dashed: l.dashed,
                has_end: l.end.is_some(),
                end_x: l.end.map_or(0.0, |e| e.0),
                end_y: l.end.map_or(0.0, |e| e.1),
            })
            .collect::<Vec<_>>(),
    ))
}

/// The crosshair as the window draws it; inactive for `None`.
pub(super) fn chart_hover(h: Option<Hover>) -> ChartHover {
    let Some(h) = h else {
        return ChartHover::default();
    };
    ChartHover {
        active: true,
        x: h.x,
        has_y: h.y.is_some(),
        y: h.y.unwrap_or_default(),
        value: h.value.into(),
        head: h.head.into(),
        sub: h.sub.into(),
        arrows: strings(&h.arrows),
        lines: ModelRc::new(VecModel::from(
            h.lines
                .iter()
                .map(|l| ChartCardLine {
                    label: l.label.clone().into(),
                    kind: l.kind.clone().into(),
                    color: color(l.color),
                    dot: l.color != 0,
                    focus: l.focus,
                    values: strings(&l.values),
                })
                .collect::<Vec<_>>(),
        )),
        dots: ModelRc::new(VecModel::from(
            h.dots
                .iter()
                .map(|d| ChartDot {
                    x: d.0,
                    y: d.1,
                    color: color(d.2),
                    focus: d.3,
                })
                .collect::<Vec<_>>(),
        )),
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

fn render_sparks(ui: &MainWindow) {
    let (w, h) = (
        f64::from(ui.get_stat_spark_width()),
        f64::from(ui.get_stat_spark_height()),
    );
    SPARKS.with_borrow(|s| {
        for (i, chart) in [&s.cpu, &s.ram].into_iter().enumerate() {
            let layout = chart.layout(SPARK_WINDOW_MS, w, h);
            let hover = s.hover[i].and_then(|(x, y)| chart.hover(SPARK_WINDOW_MS, w, h, x, y));
            let spark = Spark {
                lines: chart_lines(&layout),
                ceiling: layout.ceiling.into(),
                caption: crate::i18n::tr(if i == 0 { "CPU" } else { "RAM" }).into(),
                hover: chart_hover(hover),
            };
            if i == 0 {
                ui.set_stat_cpu(spark);
            } else {
                ui.set_stat_ram(spark);
            }
        }
    });
}

fn endpoint_rows(views: &[View]) -> Vec<EndpointRow> {
    views
        .iter()
        .map(|v| EndpointRow {
            tag: v.tag.clone().into(),
            name: v.display_name.clone().into(),
            state: crate::vpn_auth::state_text(&v.state).into(),
            tone: ed::state_tone(&v.state).into(),
            hint: ed::hint(v).into(),
        })
        .collect()
}

fn render_details(ui: &MainWindow, title: Option<String>) {
    ENDPOINTS.with_borrow(|e| {
        let Some(d) = &e.details else {
            ui.set_ed_title(SharedString::new());
            return;
        };
        if let Some(title) = title {
            ui.set_ed_title(title.into());
        }
        let rows: Vec<EndpointDetailRow> = d
            .rows
            .iter()
            .map(|r| match r {
                ed::Row::Field {
                    label, value, tone, ..
                } => EndpointDetailRow {
                    kind: "field".into(),
                    label: label.clone().into(),
                    value: value.clone().into(),
                    tone: (*tone).into(),
                },
                ed::Row::Section(t) => EndpointDetailRow {
                    kind: "section".into(),
                    label: t.clone().into(),
                    ..Default::default()
                },
                ed::Row::Value(v) => EndpointDetailRow {
                    kind: "value".into(),
                    value: v.clone().into(),
                    ..Default::default()
                },
            })
            .collect();
        ui.set_ed_rows(ModelRc::new(VecModel::from(rows)));
    });
}

/// `applyEndpoints`: the table, and the open dialog follows its endpoint or marks it gone.
fn apply_endpoints(ui: &MainWindow, views: Vec<View>) {
    let mut title = None;
    ENDPOINTS.with_borrow_mut(|e| {
        if let Some(d) = &mut e.details {
            match views.iter().find(|v| v.tag == d.tag) {
                Some(v) => {
                    let (t, rows) = ed::details(v, super::now());
                    title = Some(t);
                    d.rows = rows;
                }
                None => ed::mark_gone(&mut d.rows),
            }
        }
        e.views = views;
    });
    let rows = ENDPOINTS.with_borrow(|e| endpoint_rows(&e.views));
    if !rows
        .iter()
        .any(|r| r.tag == ui.get_stat_endpoint_selected())
    {
        ui.set_stat_endpoint_selected(SharedString::new());
    }
    ui.set_stat_endpoints(ModelRc::new(VecModel::from(rows)));
    render_details(ui, title);
}

impl Ctx {
    /// Each `refreshLive`: the samples into the sparklines, and the endpoints asked for (one poll at a time).
    /// Whether the endpoint table shows.
    pub(super) fn runtime_extras(&self, ui: &MainWindow, own: &Sample, core: &Sample) -> bool {
        let cpu = |s: &Sample| s.cpu_percent.unwrap_or(f64::NAN);
        let ram = |s: &Sample| s.rss_bytes.map_or(f64::NAN, |b| b as f64);
        let t = now_ms();
        SPARKS.with_borrow_mut(|s| {
            s.cpu.add_point(t, true, &[cpu(own), cpu(core)]);
            s.ram.add_point(t, true, &[ram(own), ram(core)]);
        });
        render_sparks(ui);
        if let Some(views) = ANSWER.lock().expect("endpoints").take() {
            apply_endpoints(ui, views);
        }
        if !ENDPOINTS.with_borrow(|e| e.demo) && !BUSY.swap(true, Ordering::SeqCst) {
            let (engine, db_path, weak) =
                (self.engine.clone(), self.db_path.clone(), self.ui.clone());
            self.rt.spawn(async move {
                let resp = match engine.client(std::time::Duration::ZERO).await {
                    // Every live endpoint, its current state without waiting.
                    Some(client) => client
                        .query_vpn_status(&throne_proto::VpnStatusRequest {
                            endpoint_tags: Vec::new(),
                            timeout_ms: Some(0),
                        })
                        .await
                        .ok(),
                    None => None,
                };
                let views: Vec<View> = resp
                    .map(|r| {
                        r.results
                            .iter()
                            .map(|s| {
                                let name =
                                    crate::vpn_auth::endpoint_display_name(&db_path, s.tag());
                                ed::make_view(s, name)
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                *ANSWER.lock().expect("endpoints") = Some(views);
                BUSY.store(false, Ordering::SeqCst);
                let _ = weak.upgrade_in_event_loop(|ui| ui.invoke_action("rts:endpoints".into()));
            });
        }
        ENDPOINTS.with_borrow(|e| !e.views.is_empty())
    }

    /// The tab left: `hideEvent` closes the details, which nothing would refresh.
    pub(super) fn runtime_extras_hidden(&self, ui: &MainWindow) {
        ENDPOINTS.with_borrow_mut(|e| e.details = None);
        ui.set_ed_title(SharedString::new());
    }

    /// `rts:` actions.
    pub(super) fn runtime_extras_action(&self, cmd: &str) {
        let Some(ui) = self.ui.upgrade() else { return };
        match cmd {
            "endpoints" => {
                if let Some(views) = ANSWER.lock().expect("endpoints").take()
                    && !ENDPOINTS.with_borrow(|e| e.demo)
                {
                    apply_endpoints(&ui, views);
                }
            }
            // `openEndpointDetails`.
            details if details.starts_with("details:") => {
                let tag = &details["details:".len()..];
                let found =
                    ENDPOINTS.with_borrow(|e| e.views.iter().find(|v| v.tag == tag).cloned());
                let Some(view) = found else { return };
                let (title, rows) = ed::details(&view, super::now());
                ENDPOINTS.with_borrow_mut(|e| {
                    e.details = Some(Details {
                        tag: tag.to_owned(),
                        rows,
                    })
                });
                render_details(&ui, Some(title));
            }
            "copy" => {
                let text = ENDPOINTS
                    .with_borrow(|e| e.details.as_ref().map(|d| ed::copy_text(&d.rows)))
                    .unwrap_or_default();
                if !text.is_empty() {
                    self.copy_text(&text);
                }
            }
            "close" => self.runtime_extras_hidden(&ui),
            // Screenshots: the demo endpoints, and `rts:demo_gone` drops the first one.
            "demo" if cfg!(debug_assertions) => {
                ENDPOINTS.with_borrow_mut(|e| e.demo = true);
                apply_endpoints(&ui, ed::demo(super::now()));
            }
            "demo_gone" if cfg!(debug_assertions) => {
                apply_endpoints(&ui, ed::demo(super::now()).split_off(1));
            }
            scroll if cfg!(debug_assertions) && scroll.starts_with("scroll:") => {
                let y: f32 = scroll["scroll:".len()..].parse().unwrap_or(0.0);
                ui.set_stat_scroll(-y);
            }
            hover if cfg!(debug_assertions) && hover.starts_with("hover:") => {
                // `rts:hover:<chart>:<x>:<y>`.
                let parts: Vec<f32> = hover["hover:".len()..]
                    .split(':')
                    .filter_map(|p| p.parse().ok())
                    .collect();
                if let [i, x, y] = parts[..] {
                    self.spark_hovered(i as i32, x, y);
                }
            }
            _ => {}
        }
    }

    /// The pointer over a sparkline.
    pub(super) fn spark_hovered(&self, chart: i32, x: f32, y: f32) {
        let Some(ui) = self.ui.upgrade() else { return };
        SPARKS.with_borrow_mut(|s| {
            if let Some(slot) = s.hover.get_mut(chart as usize) {
                *slot = (x >= 0.0).then_some((f64::from(x), f64::from(y)));
            }
        });
        render_sparks(&ui);
    }
}
