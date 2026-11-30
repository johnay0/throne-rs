//! EditIpListDialog (ui/ip_lists.slint): Edit IP List (`DialogEditIpList`): the name, the source (manual or a
//! URL with its auto update), the entries with a summary, and Cancel / OK (only Close for a scan's list, whose
//! entries are read-only). Every control is an `ipl_e_` action; the fields are edited in place.

use egui::{Align, RichText, TextEdit};

use super::Pending;
use super::kit::{
    Btn, DANGER, Height, bar, body, button, combo_mut, faded, footer, label_cell, overlay, small,
    title,
};
use super::widgets::tr;
use crate::ui::core::*;

const LABEL: f32 = 90.0;

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let mut p = w.state.props.borrow_mut();
    let v = p.ipe_view.clone();
    let mut actions: Vec<&'static str> = Vec::new();
    let p = &mut *p;
    let (clicked, close) = overlay(ctx, "ip-list-edit", 560.0, Height::Max(520.0), |ui| {
        let clicked = footer(ui, "ip-list-edit", |ui| {
            let color = if v.summary_error { DANGER } else { faded(0.4) };
            ui.add(egui::Label::new(RichText::new(v.summary.as_str()).color(color)).wrap());
            let right = if v.close_only {
                vec![Btn::new(tr("Close"), "ipl_e_cancel")]
            } else {
                vec![
                    Btn::new(tr("Cancel"), "ipl_e_cancel"),
                    Btn::new(tr("OK"), "ipl_e_ok")
                        .primary()
                        .enabled(v.ok_enabled),
                ]
            };
            bar(ui, &[], &right)
        });
        body(ui, |ui| {
            title(ui, &v.title);
            ui.horizontal(|ui| {
                let label = label_cell(ui, LABEL, tr("Name"));
                ui.add(
                    TextEdit::singleline(&mut p.ipe_name)
                        .hint_text(v.name_placeholder.as_str())
                        .interactive(v.editable)
                        .desired_width(f32::INFINITY),
                )
                .labelled_by(label);
            });
            ui.horizontal(|ui| {
                let label = label_cell(ui, LABEL, tr("Source"));
                let kinds = [tr("Manual"), tr("URL")];
                let changed = ui
                    .add_enabled_ui(v.inputs_enabled, |ui| {
                        combo_mut(ui, "ipe-kind", label, &kinds, &mut p.ipe_kind, 0.0, true)
                    })
                    .inner;
                if changed {
                    actions.push("ipl_e_kind");
                }
            });
            if p.ipe_kind == 1 {
                ui.horizontal(|ui| {
                    let label = label_cell(ui, LABEL, tr("URL"));
                    if ui
                        .add(
                            TextEdit::singleline(&mut p.ipe_url)
                                .hint_text(tr("https://example.com/list.txt"))
                                .interactive(v.inputs_enabled)
                                .desired_width(f32::INFINITY),
                        )
                        .labelled_by(label)
                        .changed()
                    {
                        actions.push("ipl_e_url");
                    }
                });
                if !v.url_error.is_empty() {
                    ui.horizontal(|ui| {
                        ui.add_space(LABEL + ui.spacing().item_spacing.x);
                        ui.label(small(ui, v.url_error.as_str()).color(DANGER));
                    });
                }
            }
            if p.ipe_kind == 1 && v.editable {
                ui.horizontal(|ui| {
                    let label = label_cell(ui, LABEL, tr("Auto update"));
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if ui.checkbox(&mut p.ipe_auto_update, tr("Enable")).changed() {
                        actions.push("ipl_e_auto");
                    }
                    ui.label(tr("Every"));
                    let r = ui
                        .add_enabled(
                            p.ipe_auto_update,
                            TextEdit::singleline(&mut p.ipe_interval)
                                .hint_text(v.interval_placeholder.as_str())
                                .desired_width(90.0),
                        )
                        .labelled_by(label);
                    if r.changed() {
                        actions.push("ipl_e_interval");
                    }
                    ui.label(tr("minutes"));
                });
                if !v.interval_error.is_empty() {
                    ui.horizontal(|ui| {
                        ui.add_space(LABEL + ui.spacing().item_spacing.x);
                        ui.label(small(ui, v.interval_error.as_str()).color(DANGER));
                    });
                }
            }
            if !v.managed_note.is_empty() {
                ui.add(
                    egui::Label::new(RichText::new(v.managed_note.as_str()).color(faded(0.4)))
                        .wrap(),
                );
            }
            let entries = ui
                .horizontal(|ui| {
                    let entries = ui.label(tr("Entries")).id;
                    if p.ipe_kind == 1 && v.editable {
                        ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                            if button(ui, &v.fetch_text, false, v.fetch_enabled).clicked() {
                                actions.push("ipl_e_fetch");
                            }
                        });
                    }
                    entries
                })
                .inner;
            let size = ui.available_size();
            egui::ScrollArea::both()
                .id_salt("ipe-entries")
                .auto_shrink([false, false])
                .max_height(size.y)
                .show(ui, |ui| {
                    let r = ui.add(
                        TextEdit::multiline(&mut p.ipe_entries)
                            .code_editor()
                            .interactive(!v.entries_read_only)
                            .hint_text(tr("One entry per line: 1.2.3.4, 1.2.3.0/24, 1.2.3.4:443, [2606:4700::1]:443, 1.2.3.0/24 443 or 1.2.3.1-1.2.3.9"))
                            .min_size(size - egui::vec2(16.0, 4.0)),
                    )
                    .labelled_by(entries);
                    if r.changed() {
                        actions.push("ipl_e_entries");
                    }
                });
        });
        clicked
    });
    if let Some(a) = clicked {
        actions.push(a);
    } else if close.escape {
        actions.push("ipl_e_cancel");
    }
    for a in actions {
        q.action(a);
    }
}
