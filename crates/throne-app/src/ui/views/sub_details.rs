//! SubscriptionDetails (ui/sub_card.slint): the subscription's details as label and text rows (a danger row in red),
//! its announcement, and Website, Support and Close.

use egui::{RichText, vec2};

use super::Pending;
use super::main_area::kit::{self, rgb, transparentize};
use super::widgets::{palette, tr};
use crate::ui::core::*;

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let pal = palette();
    let mut p = w.state.props.borrow_mut();
    let title = p.sub_details_title.clone();
    let rows = p.sub_details_rows.rows().clone();
    let announcement = p.sub_details_announcement.clone();
    let (website, support) = (p.sub_details_website, p.sub_details_support);
    let height =
        (!announcement.is_empty()).then(|| 480.0_f32.min(ctx.content_rect().height() - 40.0));
    let (clicked, closing) = kit::overlay(ctx, "sub-details", 560.0, height, None, |ui| {
        kit::title(ui, &title);
        for r in &rows {
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = 12.0;
                ui.allocate_ui_with_layout(
                    vec2(120.0, 0.0),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.set_min_width(120.0);
                        ui.label(
                            RichText::new(r.label.as_str())
                                .color(transparentize(pal.foreground, 0.35)),
                        );
                    },
                );
                let color = if r.danger {
                    rgb(0xe5484d)
                } else {
                    pal.foreground
                };
                ui.add(egui::Label::new(RichText::new(r.text.as_str()).color(color)).wrap());
            });
        }
        if !announcement.is_empty() {
            let label = ui.label(tr("Announcement")).id;
            let h = ui.available_height() - 36.0;
            egui::ScrollArea::vertical()
                .id_salt("sub-announcement")
                .max_height(h)
                .min_scrolled_height(h)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let mut text = announcement.as_str();
                    ui.add(
                        egui::TextEdit::multiline(&mut text)
                            .desired_width(f32::INFINITY)
                            .desired_rows(4),
                    )
                    .labelled_by(label);
                });
        }
        let mut clicked = None;
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if kit::primary(ui, &tr("Close")).clicked() {
                clicked = Some("close");
            }
            if support && ui.button(tr("Support")).clicked() {
                clicked = Some("support");
            }
            if website && ui.button(tr("Website")).clicked() {
                clicked = Some("website");
            }
        });
        clicked
    });
    if let Some(what) = clicked.or(closing.escape.then_some("close")) {
        if what == "close" {
            p.sub_details_title.clear();
        }
        q.action(format!("sub_details_{what}"));
    }
}
