//! AutoSelectorDialog (ui/auto_selector.slint): `DialogAutoSelector`, the running auto selector's members in a
//! table sortable by any column (a header click is `as_sort:<column>`), each cell with its tool tip, a click
//! selecting the row and a double click using its profile (`as_pin`); the "only problems" filter, Use this
//! profile / Back to automatic / Check all now, and the footer on what it is doing.

use egui::{Align, RichText, Sense, vec2};

use super::Pending;
use super::kit::{
    Btn, Height, bar, body, faded, footer, framed, header_cell, overlay, paint_rich_elided, title,
};
use super::widgets::{palette, tr};
use crate::ui::core::*;

const ROW: f32 = 26.0;
/// The list's scroll bar (`padding-right: 12px`).
const SCROLL_BAR: f32 = 12.0;

/// The columns' widths: each its own, those with a stretch sharing what is left by their stretch.
fn widths(cols: &[crate::AsColumn], total: f32) -> Vec<f32> {
    let fixed: f32 = cols.iter().map(|c| c.width).sum();
    let stretch: f32 = cols.iter().map(|c| c.stretch.max(0.0)).sum();
    let extra = (total - fixed).max(0.0);
    cols.iter()
        .map(|c| {
            if stretch > 0.0 && c.stretch > 0.0 {
                c.width + extra * c.stretch / stretch
            } else {
                c.width
            }
        })
        .collect()
}

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let mut p = w.state.props.borrow_mut();
    let v = p.as_view.clone();
    let cols: Vec<crate::AsColumn> = v.columns.rows().clone();
    let rows = v.rows.clone();
    let mut actions: Vec<String> = Vec::new();
    let (clicked, close) = overlay(ctx, "auto-selector", 1100.0, Height::Full, |ui| {
        let clicked = footer(ui, "auto-selector", |ui| {
            if !v.footer.is_empty() {
                ui.add(egui::Label::new(v.footer.as_str()).wrap());
            }
            bar(ui, &[], &[Btn::new(tr("Close"), "close").primary()])
        });
        body(ui, |ui| {
            title(ui, &tr("Auto Selector Stats"));
            ui.add(
                egui::Label::new(
                    RichText::new(v.headline.as_str())
                        .strong()
                        .family(crate::ui::views::widgets::bold()),
                )
                .wrap(),
            );
            if !v.detail.is_empty() {
                ui.add(
                    egui::Label::new(RichText::new(v.detail.as_str()).color(faded(0.35))).wrap(),
                );
            }
            let highlighted = p.as_row >= 0 && (p.as_row as usize) < rows.len();
            let pinned = highlighted && rows.rows()[p.as_row as usize].pinned;
            let left_clicked = ui
                .horizontal(|ui| {
                    let r = ui.checkbox(&mut p.as_only_problems, tr("Only show profiles with problems"));
                    let b = bar(
                        ui,
                        &[],
                        &[
                            Btn::new(tr("Use this profile"), "pin")
                                .enabled(highlighted && !pinned)
                                .tip(tr("Prefer the selected profile over the ranking while it works.")),
                            Btn::new(tr("Back to automatic"), "release")
                                .enabled(v.has_pin)
                                .tip(tr("Stop preferring a particular profile and let the ranking decide again.")),
                            Btn::new(tr("Check all now"), "recheck")
                                .enabled(v.running)
                                .tip(tr("Re-measure every running profile now.")),
                        ],
                    );
                    (r.changed(), b)
                })
                .inner;
            if left_clicked.0 {
                actions.push("filter".into());
            }
            if let Some(b) = left_clicked.1 {
                actions.push(b.into());
            }
            ui.add_space(4.0);
            let size = ui.available_size();
            framed(ui, size, None, |ui| {
                let pal = palette();
                let full = ui.max_rect();
                let ws = widths(&cols, full.width() - SCROLL_BAR);
                // The header.
                let mut x = full.left();
                for (c, wdt) in cols.iter().zip(&ws) {
                    let rect =
                        egui::Rect::from_min_size(egui::pos2(x, full.top()), vec2(*wdt, ROW));
                    let sorted = (c.column == v.sort_column).then_some(v.sort_ascending);
                    if header_cell(ui, rect, &c.title, sorted, Align::Min) {
                        actions.push(format!("sort:{}", c.column));
                    }
                    x += wdt;
                }
                let head = egui::Rect::from_min_size(full.left_top(), vec2(full.width(), ROW));
                ui.painter().rect_filled(
                    egui::Rect::from_min_max(egui::pos2(x, head.top()), head.right_bottom()),
                    0.0,
                    pal.alternate_background,
                );
                ui.allocate_rect(head, Sense::hover());
                // The rows.
                let n = rows.len();
                egui::ScrollArea::vertical()
                    .id_salt("as-rows")
                    .auto_shrink([false, false])
                    .show_rows(ui, ROW, n, |ui, range| {
                        super::kit::a11y::list(ui, egui::accesskit::Role::Table, &tr("Profiles"));
                        ui.spacing_mut().item_spacing.y = 0.0;
                        let all = rows.rows();
                        for idx in range {
                            let r = &all[idx];
                            let (rect, row) =
                                ui.allocate_exact_size(vec2(full.width(), ROW), Sense::hover());
                            let current = idx as i32 == p.as_row;
                            let cells = r.cells.rows();
                            super::kit::a11y::Item::row(cells.iter().map(|c| c.text.as_str()))
                                .selected(current)
                                .apply(&row);
                            // The cells' nodes are the row's children.
                            let cells_ui = ui.new_child(
                                egui::UiBuilder::new()
                                    .max_rect(rect)
                                    .accessibility_parent(row.id),
                            );
                            let bg = if current {
                                Some(pal.selection_background)
                            } else if idx % 2 == 1 {
                                Some(pal.alternate_background)
                            } else {
                                None
                            };
                            if let Some(bg) = bg {
                                ui.painter().rect_filled(rect, 0.0, bg);
                            }
                            let mut x = rect.left();
                            for (col, (c, wdt)) in cols.iter().zip(&ws).enumerate() {
                                let cell = egui::Rect::from_min_size(
                                    egui::pos2(x, rect.top()),
                                    vec2(*wdt, ROW),
                                );
                                x += wdt;
                                let (text, tip) = cells
                                    .get(col)
                                    .map(|c| (c.text.as_str(), c.tip.as_str()))
                                    .unwrap_or(("", ""));
                                let mut rich = RichText::new(text).color(if current {
                                    pal.selection_foreground
                                } else {
                                    pal.foreground
                                });
                                if c.column == 2 && r.selected {
                                    rich = rich.strong().family(crate::ui::views::widgets::bold());
                                }
                                if c.column == 2 && r.pinned {
                                    rich = rich.italics();
                                }
                                paint_rich_elided(
                                    ui,
                                    cell.shrink2(vec2(6.0, 0.0)),
                                    rich,
                                    Align::Min,
                                );
                                // The cell's tool tip; a press selects the row, a double click uses its profile.
                                let resp =
                                    super::kit::a11y::Item::new(egui::accesskit::Role::Cell, text)
                                        .interact(
                                            &cells_ui,
                                            cell,
                                            ui.scope_id().with(("as-cell", idx, col)),
                                            Sense::click(),
                                        );
                                let resp = if tip.is_empty() {
                                    resp
                                } else {
                                    resp.on_hover_text(tip)
                                };
                                if resp.double_clicked() {
                                    p.as_row = idx as i32;
                                    actions.push("pin".into());
                                } else if resp.clicked() {
                                    p.as_row = idx as i32;
                                }
                            }
                        }
                    });
            });
        });
        clicked
    });
    for a in actions {
        q.action(format!("as_{a}"));
    }
    if clicked.is_some() || close.escape {
        p.as_open = false;
    }
}
