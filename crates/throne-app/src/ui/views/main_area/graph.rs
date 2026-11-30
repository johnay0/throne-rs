//! The Traffic Graph tab (ui/traffic_graph.slint, `LiveChartOptions::trafficGraph`): proxy, direct and the other
//! outbounds, down (solid, washed) and up (paler), on a rate axis, with the side legend (a click on a row or a
//! direction hides or shows it), the crosshair, the context menu (Smooth lines, Show all lines, Clear history, Open
//! Traffic Statistics) and the graph options (time range, Show other outbounds). "Waiting for traffic" until the
//! first sample.

use egui::{FontId, Id, Rect, Sense, Stroke, Ui, pos2, vec2};

use super::chart;
use crate::ui::core::*;
use crate::ui::views::Pending;
use crate::ui::views::kit::{self, item, item_checked, menu_at, transparentize};
use crate::ui::views::widgets::{palette, tr};

#[derive(Default)]
pub struct GraphLocal {}

fn graph_action(q: &mut Pending, a: impl Into<String>) {
    q.action(format!("graph:{}", a.into()));
}

/// What the graph draws, copied out of the window's state.
struct View {
    lines: Vec<crate::ChartLine>,
    hover: crate::ChartHover,
    grid: Vec<crate::GraphLine>,
    legend: Vec<crate::GraphLegendRow>,
    columns_on: Vec<bool>,
    empty: bool,
    all_hidden: bool,
    smooth: bool,
    extras: bool,
    stats_action: bool,
    range: i32,
}

impl View {
    fn read(p: &crate::MainWindowProps) -> Self {
        Self {
            lines: p.graph_lines.rows().clone(),
            hover: p.graph_hover.clone(),
            grid: p.graph_grid.rows().clone(),
            legend: p.graph_legend.rows().clone(),
            columns_on: p.graph_columns_on.rows().clone(),
            empty: p.graph_empty,
            all_hidden: p.graph_all_hidden,
            smooth: p.graph_smooth,
            extras: p.graph_extras,
            stats_action: p.graph_stats_action,
            range: p.graph_range,
        }
    }
}

/// The plot's rectangle in the tab's `content` (the legend takes up to 300 px on the right).
fn chart_rect(content: Rect) -> Rect {
    let legend_w = 300.0_f32.min(content.width() * 0.5);
    Rect::from_min_max(
        content.min,
        pos2(content.right() - legend_w - 6.0, content.bottom()),
    )
}

/// `graph-plot-width` / `graph-plot-height` for the tab's content rectangle, whether it shows or not.
pub fn plot_size(content: Rect) -> (f32, f32) {
    let r = chart_rect(content.shrink(6.0));
    (r.width().max(0.0), r.height().max(0.0))
}

/// Bold text as Slint's `font-weight: 700`: drawn twice, half a pixel apart.
fn bold(ui: &Ui, pos: egui::Pos2, galley: std::sync::Arc<egui::Galley>, color: egui::Color32) {
    ui.painter().galley(pos, galley.clone(), color);
    ui.painter().galley(pos + vec2(0.5, 0.0), galley, color);
}

pub fn draw(ui: &mut Ui, w: &MainWindow, q: &mut Pending, _l: &mut GraphLocal) {
    let pal = palette();
    let rect = ui.available_rect_before_wrap().shrink(6.0);
    let id = Id::unique("traffic-graph");
    let p = View::read(&w.state.props.borrow());
    let chart_rect = chart_rect(rect);
    let side = Rect::from_min_max(pos2(chart_rect.right() + 6.0, rect.top()), rect.max);

    // The chart: the grid with its labels, the plot or the empty state.
    let painter = ui
        .painter()
        .with_clip_rect(chart_rect.intersect(ui.clip_rect()));
    let small = FontId::proportional(10.0);
    for g in &p.grid {
        let y = chart_rect.top() + g.y * (chart_rect.height() - 1.0);
        painter.hline(chart_rect.x_range(), y + 0.5, Stroke::new(1.0, pal.border));
        let galley = painter.layout_no_wrap(
            g.text.clone(),
            small.clone(),
            transparentize(pal.foreground, 0.45),
        );
        let ty = (chart_rect.top() + g.y * chart_rect.height() - galley.size().y)
            .clamp(chart_rect.top(), chart_rect.bottom() - galley.size().y);
        painter.galley(pos2(chart_rect.left() + 4.0, ty), galley, pal.foreground);
    }
    let mut open_menu = None;
    if !p.empty && !p.all_hidden {
        let ev = chart::plot(ui, chart_rect, id.with("plot"), &p.lines, &p.hover, false);
        if let Some((x, y)) = ev.hovered {
            q.push(move |w| w.invoke_graph_hovered(x, y));
        }
        open_menu = ev.context;
    } else {
        let (head, body) = if p.empty {
            (
                tr("Waiting for traffic"),
                tr("The graph fills in once a second while a profile is running."),
            )
        } else {
            (
                tr("All lines are hidden"),
                tr("Click an outbound or a direction in the legend to show it."),
            )
        };
        let font = egui::TextStyle::Body.resolve(ui.style());
        let c = chart_rect.center();
        let hg = painter.layout_no_wrap(head, font.clone(), pal.foreground);
        let bg = painter.layout_no_wrap(body, font, transparentize(pal.foreground, 0.4));
        let top = c.y - (hg.size().y + bg.size().y) / 2.0;
        bold(
            ui,
            pos2(c.x - hg.size().x / 2.0, top),
            hg.clone(),
            pal.foreground,
        );
        painter.galley(
            pos2(c.x - bg.size().x / 2.0, top + hg.size().y),
            bg,
            pal.foreground,
        );
    }
    menu_at(ui, id.with("menu"), open_menu, |ui| {
        if item_checked(ui, p.smooth, &tr("Smooth lines")) {
            graph_action(q, "smooth");
        }
        ui.separator();
        if item(ui, &tr("Show all lines")) {
            graph_action(q, "show_all");
        }
        if item(ui, &tr("Clear history")) {
            graph_action(q, "clear");
        }
        if p.stats_action {
            ui.separator();
            if item(ui, &tr("Open Traffic Statistics")) {
                graph_action(q, "stats");
            }
        }
    });

    // The side: the direction toggles, the legend, the time range and Show other outbounds.
    let mut sui = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(side)
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    sui.set_clip_rect(side.intersect(ui.clip_rect()));
    let ui = &mut sui;
    ui.spacing_mut().item_spacing.y = 4.0;
    let col_on = |k: usize| p.columns_on.get(k).copied().unwrap_or(true);
    let body = egui::TextStyle::Body.resolve(ui.style());
    {
        let (row, _) = ui.allocate_exact_size(vec2(side.width(), 20.0), Sense::hover());
        let mut x = row.right() - 4.0;
        for k in (0..2).rev() {
            let cell = Rect::from_min_max(pos2(x - 78.0, row.top()), pos2(x, row.bottom()));
            x -= 78.0 + 6.0;
            let name = if k == 0 { tr("Download") } else { tr("Upload") };
            let r = kit::a11y::Item::new(egui::accesskit::Role::Button, name)
                .checked(col_on(k))
                .interact(ui, cell, id.with(("arrow", k)), Sense::click());
            if r.hovered() {
                ui.painter()
                    .rect_filled(cell, 4.0, pal.alternate_background);
            }
            let color = if col_on(k) {
                pal.foreground
            } else {
                transparentize(pal.foreground, 0.6)
            };
            let g = ui.painter().layout_no_wrap(
                if k == 0 { "↓" } else { "↑" }.into(),
                body.clone(),
                color,
            );
            bold(
                ui,
                pos2(
                    cell.right() - 4.0 - g.size().x,
                    cell.center().y - g.size().y / 2.0,
                ),
                g,
                color,
            );
            if r.clicked() {
                graph_action(q, format!("column:{k}"));
            }
        }
    }
    for e in &p.legend {
        let h = if e.minor { 18.0 } else { 22.0 };
        let (row, r) = ui.allocate_exact_size(vec2(side.width(), h), Sense::click());
        // A legend row shows or hides its line: a check box to screen readers, named by what it shows.
        let values = e.values.rows().clone();
        let shown = std::iter::once(e.label.as_str())
            .chain(std::iter::once(e.kind.as_str()))
            .chain(values.iter().map(String::as_str));
        kit::a11y::Item::new(egui::accesskit::Role::CheckBox, kit::a11y::join(shown))
            .checked(e.on)
            .apply(&r);
        if r.hovered() {
            ui.painter().rect_filled(row, 4.0, pal.alternate_background);
        }
        let inner = row.shrink2(vec2(4.0, 0.0));
        let d = if e.minor { 7.0 } else { 9.0 };
        let c = pos2(inner.left() + 6.0, inner.center().y);
        let color = e.color.to_egui();
        if e.on {
            ui.painter().circle_filled(c, d / 2.0, color);
        } else {
            ui.painter()
                .circle_stroke(c, d / 2.0 - 0.75, Stroke::new(1.5, color));
        }
        let big = FontId::proportional(if e.minor { 11.0 } else { 13.0 });
        let smallf = FontId::proportional(if e.minor { 10.0 } else { 11.0 });
        let dim = transparentize(pal.foreground, 0.5);
        let mut vx = inner.right();
        for (k, v) in values.iter().enumerate().rev() {
            let on = e.on && col_on(k);
            ui.painter().text(
                pos2(vx, inner.center().y),
                egui::Align2::RIGHT_CENTER,
                v,
                big.clone(),
                if on { pal.foreground } else { dim },
            );
            vx -= 78.0 + 6.0;
        }
        let mut label_right = vx;
        if !e.kind.is_empty() {
            let kw = kit::text_width(ui, &e.kind, &smallf);
            ui.painter().text(
                pos2(label_right - kw, inner.center().y),
                egui::Align2::LEFT_CENTER,
                &e.kind,
                smallf.clone(),
                dim,
            );
            label_right -= kw + 6.0;
        }
        let label_rect = Rect::from_min_max(
            pos2(inner.left() + 18.0, inner.top()),
            pos2(label_right, inner.bottom()),
        );
        kit::paint_elided(
            ui,
            label_rect,
            &e.label,
            &big,
            if e.on { pal.foreground } else { dim },
            egui::Align::Min,
        );
        if r.clicked() {
            graph_action(q, format!("row:{}", e.key));
        }
    }
    ui.add_space(6.0);
    let label = ui.label(tr("Time range")).id;
    let ranges = [tr("1 min"), tr("2 min"), tr("5 min"), tr("10 min")];
    let mut idx = p.range.clamp(0, 3) as usize;
    let before = idx;
    egui::ComboBox::from_id_salt(id.with("range"))
        .width(side.width() - 8.0)
        .selected_text(ranges[idx].clone())
        .show_ui(ui, |ui| {
            for (i, r) in ranges.iter().enumerate() {
                ui.selectable_value(&mut idx, i, r);
            }
        })
        .response
        .labelled_by(label);
    if idx != before {
        w.state.props.borrow_mut().graph_range = idx as i32;
        q.action(format!("graph_range:{idx}"));
    }
    let mut extras = p.extras;
    let r = ui
        .checkbox(&mut extras, tr("Show other outbounds"))
        .on_hover_text(tr(
            "Lists route-rule and VPN outbounds; click one to draw its line.",
        ));
    if r.clicked() {
        graph_action(q, if p.extras { "extras:0" } else { "extras:1" });
    }
}
