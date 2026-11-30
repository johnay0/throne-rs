//! WarpFinderDialog (ui/warp_finder.slint): Find WARP endpoint (`DialogWarpFinder`), the search's status and
//! progress, what the network let through, and the working endpoints best first; a double click on one uses it.

use egui::{RichText, vec2};

use super::Pending;
use super::kit::{
    self, Btn, Col, DANGER, Height, SUCCESS, bar, body, faded, footer, item_rows, overlay,
    progress_bar, small, std_table, title, wrapped,
};
use super::widgets::{palette, tr};
use crate::ui::core::*;

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let mut p = w.state.props.borrow_mut();
    let rows = item_rows(&p.wf_rows);
    let mut used = false;
    let (clicked, close) = overlay(ctx, "warp-finder", 560.0, Height::Max(520.0), |ui| {
        let clicked = footer(ui, "warp-finder", |ui| {
            bar(
                ui,
                &[Btn::new(p.wf_run_text.as_str(), "run").enabled(p.wf_run_enabled)],
                &[
                    Btn::new(tr("Close"), "close"),
                    Btn::new(tr("Use endpoint"), "use")
                        .primary()
                        .enabled(p.wf_row >= 0),
                ],
            )
        });
        body(ui, |ui| {
            title(ui, &tr("Find WARP endpoint"));
            let status_color = match p.wf_status_role.as_str() {
                "danger" => DANGER,
                "success" => SUCCESS,
                _ => palette().foreground,
            };
            kit::text(ui, &p.wf_status, status_color, 0.0);
            if !p.wf_detail.is_empty() && p.wf_detail != p.wf_status {
                ui.add(
                    egui::Label::new(RichText::new(p.wf_detail.as_str()).color(faded(0.4)))
                        .truncate(),
                );
            }
            if p.wf_running {
                ui.horizontal(|ui| {
                    let found = p.wf_found_text.clone();
                    let font = egui::TextStyle::Body.resolve(ui.style());
                    let fw = ui.ctx().fonts_mut(|f| {
                        f.layout_no_wrap(found.clone(), font, egui::Color32::WHITE)
                            .size()
                            .x
                    });
                    ui.vertical(|ui| {
                        ui.set_width((ui.available_width() - fw - 12.0).max(40.0));
                        ui.add_space(4.0);
                        progress_bar(ui, p.wf_progress, ui.available_width(), 6.0);
                        if !p.wf_progress_text.is_empty() {
                            ui.vertical_centered(|ui| {
                                ui.label(small(ui, p.wf_progress_text.as_str()))
                            });
                        }
                    });
                    ui.label(found);
                });
            }
            if !p.wf_notices.is_empty() {
                wrapped(ui, &p.wf_notices);
            }
            let cols = [
                Col::new(tr("Endpoint"), 260.0),
                Col::new(tr("Latency"), 80.0),
                Col::new(tr("Loss"), 70.0),
            ];
            let rect = ui.available_rect_before_wrap();
            let ev = std_table(
                ui,
                "wf-table",
                &tr("Results"),
                &cols,
                &rows,
                Some(p.wf_row),
                None,
            );
            if let Some(i) = ev.double_clicked {
                p.wf_row = i as i32;
                used = true;
            } else if let Some(i) = ev.clicked {
                p.wf_row = i as i32;
            }
            if p.wf_running && rows.is_empty() {
                ui.put(
                    egui::Rect::from_center_size(rect.center(), vec2(rect.width(), 20.0)),
                    egui::Label::new(
                        RichText::new(tr("Working endpoints appear here")).color(faded(0.4)),
                    ),
                );
            }
        });
        clicked
    });
    match clicked {
        Some("run") => q.action("wf_run"),
        Some("use") => q.action("wf_use"),
        Some(_) => q.action("wf_close"),
        None if used => q.action("wf_use"),
        None if close.escape => q.action("wf_close"),
        None => {}
    }
}
