//! ManageGroups (ui/manage_groups.slint): `DialogManageGroups` with a `GroupItem` per group (name, type and
//! size, URL, subscription info; Update subscription / Edit / Remove, a double click edits), and New group /
//! Update all subscriptions / Close below.

use egui::RichText;

use super::Pending;
use super::kit::{Btn, Height, bar, body, faded, footer, overlay, small, title};
use super::widgets::{palette, tr};
use crate::ui::core::*;

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let mut p = w.state.props.borrow_mut();
    let groups = p.managed_groups.clone();
    let mut chosen: Option<(&'static str, i32)> = None;
    let (clicked, close) = overlay(ctx, "manage-groups", 640.0, Height::Full, |ui| {
        let clicked = footer(ui, "manage-groups", |ui| {
            bar(
                ui,
                &[
                    Btn::new(tr("New group"), "new"),
                    Btn::new(tr("Update all subscriptions"), "update_all"),
                ],
                &[Btn::new(tr("Close"), "close").primary()],
            )
        });
        body(ui, |ui| {
            title(ui, &tr("Manage Groups"));
            ui.add_space(4.0);
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.set_width(ui.available_width() - 4.0);
                    let pal = palette();
                    for g in groups.rows().iter() {
                        // Sensed before its contents, so the buttons on it still take their clicks.
                        let builder = egui::UiBuilder::new()
                            .id_salt(("managed-group", g.id))
                            .sense(egui::Sense::click());
                        let r = ui.scope_builder(builder, |ui| {
                            egui::Frame::NONE
                                .stroke(egui::Stroke::new(1.0, pal.border))
                                .corner_radius(4.0)
                                .inner_margin(8)
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        // The buttons first, from the right, so the texts take what is left.
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                if ui.button(tr("Remove")).clicked() {
                                                    chosen = Some(("remove", g.id));
                                                }
                                                if ui.button(tr("Edit")).clicked() {
                                                    chosen = Some(("edit", g.id));
                                                }
                                                if g.subscription
                                                    && ui
                                                        .button(tr("Update subscription"))
                                                        .clicked()
                                                {
                                                    chosen = Some(("update", g.id));
                                                }
                                                ui.with_layout(
                                                    egui::Layout::top_down(egui::Align::Min),
                                                    |ui| {
                                                        ui.spacing_mut().item_spacing.y = 2.0;
                                                        ui.horizontal(|ui| {
                                                            ui.spacing_mut().item_spacing.x = 8.0;
                                                            ui.add(
                                                                egui::Label::new(
                                                                    RichText::new(g.name.as_str())
                                                                        .strong().family(crate::ui::views::widgets::bold()),
                                                                )
                                                                .truncate(),
                                                            );
                                                            ui.label(
                                                                RichText::new(g.r#type.as_str())
                                                                    .color(faded(0.4)),
                                                            );
                                                        });
                                                        if !g.url.is_empty() {
                                                            ui.add(
                                                                egui::Label::new(g.url.as_str())
                                                                    .truncate(),
                                                            );
                                                        }
                                                        if !g.info.is_empty() {
                                                            ui.add(
                                                                egui::Label::new(small(
                                                                    ui,
                                                                    g.info.as_str(),
                                                                ))
                                                                .wrap(),
                                                            );
                                                        }
                                                    },
                                                );
                                            },
                                        );
                                    });
                                });
                        });
                        if r.response.double_clicked() {
                            chosen = Some(("edit", g.id));
                        }
                        ui.add_space(6.0);
                    }
                });
        });
        clicked
    });
    match clicked {
        Some("close") => p.manage_groups_open = false,
        Some(what) => chosen = Some((if what == "new" { "new" } else { "update_all" }, -1)),
        None if close.escape => p.manage_groups_open = false,
        None => {}
    }
    if let Some((what, id)) = chosen {
        q.push(move |w| w.invoke_manage_groups_clicked(what.into(), id));
    }
}
