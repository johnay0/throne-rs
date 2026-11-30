//! ChainEditor (ui/chain_editor.slint): 1.4.5's chain editor (`DialogEditProfile` with `EditChain`): the name,
//! the hops read top to bottom, each a `ProxyItem` (name with ↑ ↓ Change Remove; effective address and the test
//! result with its explanation on hover; type and traffic), the list's checks, the hop-by-hop test's status,
//! Select profile / Test hops, a refusal on save, and Edit JSON / Cancel / OK. Every control is a `chain:` action.

use egui::{Align, RichText, Sense, TextEdit};

use super::Pending;
use super::kit::{
    self, Btn, ERROR, Height, WARNING, bar, body, button, footer, framed, label_cell, overlay,
    role_color, title,
};
use super::widgets::{palette, tr};
use crate::ui::core::*;

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let mut p = w.state.props.borrow_mut();
    let rows: Vec<crate::ChainHopRow> = p.chain_view.rows.rows().clone();
    let v = &mut p.chain_view;
    let mut actions: Vec<String> = Vec::new();
    let (clicked, close) = overlay(ctx, "chain-editor", 640.0, Height::Full, |ui| {
        let clicked = footer(ui, "chain-editor", |ui| {
            if !v.error.is_empty() {
                kit::text(ui, &v.error, ERROR, 0.0);
            }
            if !v.warning.is_empty() {
                kit::text(ui, &v.warning, WARNING, 0.0);
            }
            if !v.status.is_empty() {
                kit::text(ui, &v.status, role_color(&v.status_role), 0.0);
            }
            let top = bar(
                ui,
                &[
                    Btn::new(tr("Select profile"), "select"),
                    Btn::new(tr("Test hops"), "test").enabled(!v.testing),
                ],
                &[],
            );
            if !v.save_error.is_empty() {
                kit::text(ui, &v.save_error, ERROR, 0.0);
            }
            let bottom = bar(
                ui,
                &[Btn::new(tr("Edit JSON"), "json")],
                &[
                    Btn::new(tr("Cancel"), "cancel"),
                    Btn::new(tr("OK"), "ok").primary(),
                ],
            );
            top.or(bottom)
        });
        body(ui, |ui| {
            title(ui, &v.title);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let label = label_cell(ui, 80.0, tr("Name"));
                if ui
                    .add(TextEdit::singleline(&mut v.name).desired_width(f32::INFINITY))
                    .labelled_by(label)
                    .changed()
                {
                    actions.push(format!("name:{}", v.name));
                }
            });
            ui.label(tr("Traffic order is from top to bottom"));
            let size = ui.available_size();
            framed(ui, size, None, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("chain-hops")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        let n = rows.len();
                        for (i, hop) in rows.iter().enumerate() {
                            ui.push_id(("hop", i), |ui| hop_row(ui, i, n, hop, &mut actions));
                        }
                    });
            });
        });
        clicked
    });
    if let Some(c) = clicked {
        actions.push(c.into());
    } else if close.escape {
        actions.push("cancel".into());
    }
    drop(p);
    for a in actions {
        q.action(format!("chain:{a}"));
    }
}

/// A `ProxyItem`: three lines on the row's stripe.
fn hop_row(
    ui: &mut egui::Ui,
    i: usize,
    n: usize,
    hop: &crate::ChainHopRow,
    actions: &mut Vec<String>,
) {
    let pal = palette();
    let bg = if i % 2 == 1 {
        pal.alternate_background
    } else {
        egui::Color32::TRANSPARENT
    };
    egui::Frame::NONE.fill(bg).inner_margin(6).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = 2.0;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                if ui.button(tr("Remove")).clicked() {
                    actions.push(format!("remove:{i}"));
                }
                if ui.button(tr("Change")).clicked() {
                    actions.push(format!("change:{i}"));
                }
                if button(ui, "↓", false, i + 1 < n)
                    .accessible_name(tr("Move down"))
                    .clicked()
                {
                    actions.push(format!("down:{i}"));
                }
                if button(ui, "↑", false, i > 0)
                    .accessible_name(tr("Move up"))
                    .clicked()
                {
                    actions.push(format!("up:{i}"));
                }
                ui.with_layout(egui::Layout::left_to_right(Align::Center), |ui| {
                    ui.add(egui::Label::new(super::widgets::deflag(&hop.name)).truncate());
                });
            });
        });
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                // `TipLabel`: the result, its explanation below it while hovered.
                let r = ui.add(
                    egui::Label::new(
                        RichText::new(hop.result.as_str()).color(role_color(&hop.result_role)),
                    )
                    .truncate()
                    .sense(Sense::hover()),
                );
                if !hop.result_tip.is_empty() {
                    r.on_hover_ui(|ui| {
                        ui.set_max_width(320.0);
                        ui.add(egui::Label::new(hop.result_tip.as_str()).wrap());
                    });
                }
                ui.with_layout(egui::Layout::left_to_right(Align::Center), |ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(hop.address.as_str()).color(role_color("muted")),
                        )
                        .truncate(),
                    );
                });
            });
        });
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                ui.label(hop.traffic.as_str());
                ui.with_layout(egui::Layout::left_to_right(Align::Center), |ui| {
                    ui.add(
                        egui::Label::new(RichText::new(hop.kind.as_str()).color(role_color("tag")))
                            .truncate(),
                    );
                });
            });
        });
    });
}
