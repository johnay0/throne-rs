//! TrafficStats (ui/traffic_stats.slint): `DialogTrafficStats`, usage over a period by profile (with its group)
//! or by app, in sortable tables over the chart of the shown tab's traffic per hour or day
//! (`TrafficChartWidget`: download and upload bars stacked, the grid, a legend, the hovered bar's tip).

use egui::{Align2, Color32, FontId, Sense, pos2, vec2};

use super::Pending;
use super::kit::{
    Btn, Col, Height, bar, body, combo_mut, combo_width, faded, footer, item_rows, opened, overlay,
    set_state, state, std_table, text_width, title, wrapped,
};
use super::widgets::{palette, tr};
use crate::ui::core::*;

const DOWN: Color32 = Color32::from_rgb(0x4f, 0x8a, 0xf7);
const UP: Color32 = Color32::from_rgb(0x34, 0xc9, 0x8a);

/// The tables' column orders (Slint's `sort-order`): by Total, largest first, after every refresh.
#[derive(Clone)]
struct Sorts([Vec<i32>; 2]);

impl Default for Sorts {
    fn default() -> Self {
        Self([vec![0, 0, 0, 0, -1], vec![0, 0, 0, -1]])
    }
}

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    if opened(ctx, "traffic-stats") {
        set_state(ctx, "traffic-stats", Sorts::default());
    }
    let mut sorts: Sorts = state(ctx, "traffic-stats");
    let mut p = w.state.props.borrow_mut();
    let bars: Vec<crate::TrafficBar> = p.stats_bars.rows().clone();
    let grid: Vec<String> = p.stats_grid.rows().clone();
    let profiles = item_rows(&p.stats_profiles);
    let apps = item_rows(&p.stats_apps);
    let mut refresh = false;
    let mut sort = None;
    let (clicked, close) = overlay(ctx, "traffic-stats", 760.0, Height::Full, |ui| {
        let clicked = footer(ui, "traffic-stats", |ui| {
            bar(ui, &[], &[Btn::new(tr("Close"), "close").primary()])
        });
        body(ui, |ui| {
            title(ui, &tr("Traffic Statistics"));
            ui.horizontal(|ui| {
                let label = ui.label(tr("Period:")).id;
                let periods = [
                    tr("Last 24 hours"),
                    tr("Last 7 days"),
                    tr("Last 30 days"),
                    tr("Last 90 days"),
                ];
                let w = combo_width(ui, &periods);
                if combo_mut(
                    ui,
                    "stats-period",
                    label,
                    &periods,
                    &mut p.stats_period,
                    w,
                    true,
                ) {
                    refresh = true;
                }
                if ui.button(tr("Refresh")).clicked() {
                    refresh = true;
                }
            });
            if !p.stats_note.is_empty() {
                wrapped(ui, &p.stats_note);
            }
            // The chart takes two parts of the room, the tables three (at least 190px for the chart).
            let line = ui.text_style_height(&egui::TextStyle::Body);
            let rest = ui.available_height()
                - line
                - ui.spacing().interact_size.y
                - 3.0 * ui.spacing().item_spacing.y;
            let chart_h = (rest * 2.0 / 5.0).max(190.0);
            chart(ui, chart_h, &bars, &grid);
            ui.label(p.stats_summary.as_str());
            // The TabWidget.
            ui.horizontal(|ui| {
                for (i, t) in [tr("By Profile"), tr("By App")].iter().enumerate() {
                    if ui
                        .selectable_label(p.stats_tab == i as i32, t.as_str())
                        .clicked()
                        && p.stats_tab != i as i32
                    {
                        p.stats_tab = i as i32;
                        refresh = true;
                    }
                }
            });
            let tab = p.stats_tab.clamp(0, 1) as usize;
            let (cols, rows) = if tab == 0 {
                (
                    vec![
                        Col::new(tr("Profile"), 220.0),
                        Col::new(tr("Group"), 120.0),
                        Col::new(tr("Download"), 90.0),
                        Col::new(tr("Upload"), 90.0),
                        Col::new(tr("Total"), 90.0),
                    ],
                    &profiles,
                )
            } else {
                (
                    vec![
                        Col::new(tr("App"), 320.0),
                        Col::new(tr("Download"), 90.0),
                        Col::new(tr("Upload"), 90.0),
                        Col::new(tr("Total"), 90.0),
                    ],
                    &apps,
                )
            };
            let id = if tab == 0 {
                "stats-profiles"
            } else {
                "stats-apps"
            };
            let name = if tab == 0 {
                tr("By Profile")
            } else {
                tr("By App")
            };
            let ev = std_table(ui, id, &name, &cols, rows, None, Some(&sorts.0[tab]));
            if let Some((column, ascending)) = ev.sort {
                for (i, o) in sorts.0[tab].iter_mut().enumerate() {
                    *o = if i != column {
                        0
                    } else if ascending {
                        1
                    } else {
                        -1
                    };
                }
                sort = Some((tab, column, ascending));
            }
        });
        clicked
    });
    // `refresh-sorted`: both tables by Total again, then the refresh.
    if refresh {
        sorts = Sorts::default();
        q.action("traffic_stats_refresh");
    }
    set_state(ctx, "traffic-stats", sorts);
    if let Some((table, column, ascending)) = sort {
        q.action(format!(
            "traffic_stats_sort:{table}:{column}:{}",
            if ascending { "1" } else { "0" }
        ));
    }
    if clicked.is_some() || close.escape {
        p.stats_open = false;
    }
}

/// `TrafficChart`: the bars over the grid, the legend top right, the hovered bar's tip top left.
fn chart(ui: &mut egui::Ui, height: f32, bars: &[crate::TrafficBar], grid: &[String]) {
    let pal = palette();
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover());
    // Not clipped to the chart: long grid labels run into the margin, as Slint's did.
    let painter = ui.painter().clone();
    let muted = faded(0.41);
    let small =
        FontId::proportional(11.0 * ui.style().text_styles[&egui::TextStyle::Body].size / 13.0);
    // The left margin fits the widest grid label, so the dialog's clip does not cut it.
    let widest = grid
        .iter()
        .map(|g| text_width(ui, g, &small))
        .fold(0.0_f32, f32::max);
    let (ml, mr, mt, mb) = ((widest + 10.0).max(66.0), 14.0, 24.0, 30.0);
    let plot = egui::Rect::from_min_max(
        pos2(rect.left() + ml, rect.top() + mt),
        pos2(rect.right() - mr, rect.bottom() - mb),
    );
    if bars.is_empty() {
        painter.text(
            rect.center(),
            Align2::CENTER_CENTER,
            tr("No traffic recorded for this period"),
            egui::TextStyle::Body.resolve(ui.style()),
            muted,
        );
        return;
    }
    let steps = grid.len().saturating_sub(1).max(1) as f32;
    for (i, g) in grid.iter().enumerate() {
        let y = plot.top() + plot.height() * i as f32 / steps;
        painter.rect_filled(
            egui::Rect::from_min_size(pos2(plot.left(), y), vec2(plot.width(), 1.0)),
            0.0,
            pal.foreground.gamma_multiply(0.15),
        );
        painter.text(
            pos2(plot.left() - 6.0, y),
            Align2::RIGHT_CENTER,
            g,
            small.clone(),
            muted,
        );
    }
    let slot = plot.width() / bars.len() as f32;
    let bar_w = (slot * 0.66).min(44.0);
    let hovered = resp
        .hover_pos()
        .filter(|p| plot.contains(*p))
        .map(|p| (((p.x - plot.left()) / slot) as usize).min(bars.len() - 1));
    for (i, b) in bars.iter().enumerate() {
        let x = plot.left() + slot * i as f32;
        if hovered == Some(i) {
            painter.rect_filled(
                egui::Rect::from_min_size(pos2(x, plot.top()), vec2(slot, plot.height())),
                0.0,
                pal.accent_background.gamma_multiply(0.11),
            );
        }
        let bx = x + (slot - bar_w) / 2.0;
        let down_h = plot.height() * b.down;
        let up_h = plot.height() * b.up;
        painter.rect_filled(
            egui::Rect::from_min_size(pos2(bx, plot.bottom() - down_h), vec2(bar_w, down_h)),
            0.0,
            DOWN,
        );
        painter.rect_filled(
            egui::Rect::from_min_size(pos2(bx, plot.bottom() - down_h - up_h), vec2(bar_w, up_h)),
            0.0,
            UP,
        );
        if !b.label.is_empty() {
            painter.text(
                pos2(x + slot / 2.0, plot.bottom() + 4.0),
                Align2::CENTER_TOP,
                b.label.as_str(),
                small.clone(),
                muted,
            );
        }
    }
    // The legend.
    let legend =
        FontId::proportional(12.0 * ui.style().text_styles[&egui::TextStyle::Body].size / 13.0);
    let fg = pal.foreground;
    let mut x = rect.right() - mr;
    let cy = rect.top() + mt / 2.0;
    for (label, color) in [(tr("Upload"), UP), (tr("Download"), DOWN)] {
        let r = painter.text(pos2(x, cy), Align2::RIGHT_CENTER, label, legend.clone(), fg);
        x = r.left() - 4.0;
        painter.rect_filled(
            egui::Rect::from_min_size(pos2(x - 10.0, cy - 5.0), vec2(10.0, 10.0)),
            0.0,
            color,
        );
        x -= 10.0 + 12.0 + 4.0;
    }
    // The hovered bar's tool tip.
    if let Some(i) = hovered {
        let galley = painter.layout_no_wrap(bars[i].tip.clone(), legend, fg);
        let tip = egui::Rect::from_min_size(
            pos2(plot.left() + 4.0, plot.top() + 4.0),
            galley.size() + vec2(12.0, 8.0),
        );
        painter.rect(
            tip,
            4.0,
            pal.alternate_background,
            egui::Stroke::new(1.0, pal.border),
            egui::StrokeKind::Inside,
        );
        painter.galley(tip.min + vec2(6.0, 4.0), galley, fg);
    }
}
