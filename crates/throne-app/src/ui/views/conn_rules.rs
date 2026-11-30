//! ConnRulesDialog (ui/connections_pane.slint, `showTargetsDialog`): the targets of "Modify rules", a box per target,
//! checked where the target already sits in the chosen action's rules (or the chosen profile's), with where else it
//! sits and what covers it; for Specific profile a search over the profiles and the one chosen.

use egui::{Sense, vec2};

use super::Pending;
use super::kit::{self, Height, alpha};
use super::widgets::{palette, tr};
use crate::ui::core::*;

fn act(q: &mut Pending, a: impl Into<String>) {
    let a = a.into();
    q.push(move |w| w.invoke_conn_action(a));
}

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let pal = palette();
    let mut p = w.state.props.borrow_mut();
    let state = p.conn_rules.clone();
    let (clicked, closing) = kit::overlay(ctx, "conn-rules", 620.0, Height::Content, |ui| {
        let max_h = ctx.content_rect().height() - 120.0;
        egui::ScrollArea::vertical()
            .id_salt("conn-rules-body")
            .max_height(max_h)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                kit::title(ui, &state.title);
                ui.add(egui::Label::new(state.hint.as_str()).wrap());
                if state.server_mode {
                    let label = ui
                        .label(tr("Profile (type part of its name to search):"))
                        .id;
                    let r = ui
                        .add(
                            egui::TextEdit::singleline(&mut p.conn_rules_search)
                                .hint_text(tr("Search profiles"))
                                .desired_width(f32::INFINITY),
                        )
                        .labelled_by(label);
                    if r.changed() {
                        act(q, "rules_search");
                    }
                    let servers = state.servers.rows().clone();
                    let tips = state.server_tips.rows().clone();
                    egui::Frame::NONE
                        .stroke(egui::Stroke::new(1.0, pal.border))
                        .show(ui, |ui| {
                            egui::ScrollArea::vertical()
                                .id_salt("conn-rules-servers")
                                .max_height(140.0)
                                .min_scrolled_height(140.0)
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    kit::a11y::list(
                                        ui,
                                        egui::accesskit::Role::ListBox,
                                        &tr("Profiles"),
                                    );
                                    ui.spacing_mut().item_spacing.y = 0.0;
                                    for (i, s) in servers.iter().enumerate() {
                                        let (rect, r) = ui.allocate_exact_size(
                                            vec2(ui.available_width(), 24.0),
                                            Sense::click(),
                                        );
                                        kit::a11y::Item::option(s.as_str())
                                            .selected(i as i32 == state.server_index)
                                            .apply(&r);
                                        if i as i32 == state.server_index {
                                            ui.painter().rect_filled(
                                                rect,
                                                0.0,
                                                alpha(pal.selection_background, 0.45),
                                            );
                                        }
                                        kit::paint_elided(
                                            ui,
                                            rect.shrink2(vec2(6.0, 0.0)),
                                            s,
                                            &egui::TextStyle::Body.resolve(ui.style()),
                                            pal.foreground,
                                            egui::Align::Min,
                                        );
                                        let r = kit::tip(r, tips.get(i).map_or("", |t| t.as_str()));
                                        if r.clicked() {
                                            act(q, format!("rules_server:{i}"));
                                        }
                                    }
                                });
                        });
                }
                for (i, b) in state.boxes.rows().iter().enumerate() {
                    if b.separator {
                        ui.separator();
                    }
                    let mut checked = b.checked;
                    let r = ui.checkbox(&mut checked, b.label.as_str());
                    let r = kit::tip(r, &b.tip);
                    if r.clicked() {
                        act(q, format!("rules_box:{i}"));
                    }
                }
            });
        let mut clicked = None;
        ui.add_space(4.0);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button(tr("Cancel")).clicked() {
                clicked = Some("rules_cancel");
            }
            if kit::button(ui, &tr("OK"), true, true).clicked() {
                clicked = Some("rules_ok");
            }
        });
        clicked
    });
    if let Some(a) = clicked.or(closing.escape.then_some("rules_cancel")) {
        act(q, a);
    }
}
