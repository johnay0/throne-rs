//! EndpointDetailsDialog (ui/runtime_stats.slint, `DialogEndpointDetails`): the endpoint's fields, then its routes,
//! excluded routes, DNS servers and domains; Copy and Close.

use egui::{RichText, Sense, vec2};

use super::Pending;
use super::kit::{self, Height, transparentize};
use super::main_area::tone;
use super::widgets::{palette, tr};
use crate::ui::core::*;

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let pal = palette();
    let (title, rows) = {
        let p = w.state.props.borrow();
        (p.ed_title.clone(), p.ed_rows.rows().clone())
    };
    let height = 560.0_f32.min(ctx.content_rect().height() - 40.0);
    let (clicked, closing) =
        kit::overlay(ctx, "endpoint-details", 620.0, Height::Max(height), |ui| {
            ui.spacing_mut().item_spacing.y = 8.0;
            kit::title(ui, &title);
            let list_h = ui.available_height() - 36.0;
            egui::ScrollArea::vertical()
                .id_salt("ed-rows")
                .max_height(list_h)
                .min_scrolled_height(list_h)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    let width = ui.available_width();
                    for (i, r) in rows.iter().enumerate() {
                        let fill = if i % 2 == 1 {
                            pal.alternate_background
                        } else {
                            egui::Color32::TRANSPARENT
                        };
                        egui::Frame::NONE
                            .fill(fill)
                            .inner_margin(egui::Margin::same(4))
                            .show(ui, |ui| {
                                ui.set_width(width - 8.0);
                                ui.horizontal_top(|ui| {
                                    ui.spacing_mut().item_spacing.x = 12.0;
                                    if r.kind == "section" {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(r.label.as_str())
                                                    .strong()
                                                    .family(crate::ui::views::widgets::bold()),
                                            )
                                            .wrap(),
                                        );
                                    } else {
                                        ui.allocate_ui_with_layout(
                                            vec2(150.0, 0.0),
                                            egui::Layout::top_down(egui::Align::Min),
                                            |ui| {
                                                ui.set_min_width(150.0);
                                                ui.label(
                                                    RichText::new(r.label.as_str()).color(
                                                        transparentize(pal.foreground, 0.35),
                                                    ),
                                                );
                                            },
                                        );
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(r.value.as_str())
                                                    .color(tone(&r.tone)),
                                            )
                                            .wrap()
                                            .sense(Sense::hover()),
                                        );
                                    }
                                });
                            });
                    }
                });
            let mut clicked = None;
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                if kit::button(ui, &tr("Close"), true, true).clicked() {
                    clicked = Some("rts:close");
                }
                if ui.button(tr("Copy")).clicked() {
                    clicked = Some("rts:copy");
                }
            });
            clicked
        });
    if let Some(a) = clicked.or(closing.escape.then_some("rts:close")) {
        q.action(a);
    }
}
