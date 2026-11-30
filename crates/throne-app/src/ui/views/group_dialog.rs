//! `DialogEditGroup` (ui/group_dialog.slint): Common (name, type, front and landing proxies, routing profile, auto
//! clear, Advanced), Subscription (URL, skip automatic update, the subscription's routing profile) and Share (copy
//! links). The Front and Landing Proxy are editable combo boxes of profile names: typing searches them after a
//! 300 ms pause (the completer's `group_proxies`), ▾ lists them all.

use egui::Id;

use super::Pending;
use super::completer::Completer;
use super::kit::{self, ERROR, Height};
use super::widgets::tr;
use crate::ui::core::*;

fn button(q: &mut Pending, b: String) {
    q.push(move |w| w.invoke_group_dialog_button(b));
}

/// `ProxyField`: the completer (named by `label`) and its ▾, the problem under them; typed or picked text goes
/// to `which`.
#[allow(clippy::too_many_arguments)]
fn proxy_field(
    ui: &mut egui::Ui,
    w: &MainWindow,
    q: &mut Pending,
    label: Id,
    which: &str,
    text: &mut String,
    error: &str,
    width: f32,
) {
    let id = Id::unique(("group_proxy", kit::session(ui.ctx(), "group_dialog"), which));
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 2.0;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            let out = Completer {
                id,
                name: label.into(),
                source: "group_proxies",
                placeholder: "",
                debounce: 0.3,
                width: width - 32.0,
            }
            .show(ui, w, q, text);
            if out.edited || out.picked.is_some() {
                button(q, format!("proxy:{which}:{text}"));
            }
            if ui.button("▾").accessible_name(tr("Suggestions")).clicked() {
                Completer::show_all(ui.ctx(), id);
            }
        });
        if !error.is_empty() {
            kit::text(ui, error, ERROR, 0.0);
        }
    });
}

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let mut p = w.state.props.borrow_mut();
    let mut result = None;
    let (_, closing) = kit::box_overlay(ctx, "group_dialog", 560.0, Height::Bounded, |ui| {
        egui::ScrollArea::vertical()
            .id_salt("group_dialog")
            .max_height(ui.available_height() - 36.0)
            .show(ui, |ui| {
                kit::title(ui, &tr("Edit Group"));
                let d = &mut p.group_dialog;
                kit::group_box(ui, &tr("Common"), |ui| {
                    let field_w = ui.available_width() - 120.0;
                    egui::Grid::new("gd_common")
                        .num_columns(2)
                        .spacing([10.0, 6.0])
                        .min_col_width(100.0)
                        .show(ui, |ui| {
                            let label = ui.label(tr("Name")).id;
                            ui.add(egui::TextEdit::singleline(&mut d.name).desired_width(field_w))
                                .labelled_by(label);
                            ui.end_row();
                            let label = ui.label(tr("Type")).id;
                            let (basic, sub) = (tr("Basic"), tr("Subscription"));
                            kit::combo_mut(
                                ui,
                                "gd_type",
                                label,
                                &[&basic, &sub],
                                &mut d.r#type,
                                field_w,
                                !d.editing,
                            );
                            ui.end_row();
                            let label = ui.label(tr("Front Proxy")).id;
                            let err = d.front_error.clone();
                            proxy_field(ui, w, q, label, "front", &mut d.front, &err, field_w);
                            ui.end_row();
                            let label = ui.label(tr("Landing Proxy")).id;
                            let err = d.landing_error.clone();
                            proxy_field(ui, w, q, label, "landing", &mut d.landing, &err, field_w);
                            ui.end_row();
                            let label = ui.label(tr("Routing Profile")).id;
                            let routes: Vec<String> = d.routes.rows().clone();
                            if let Some(k) =
                                kit::combo(ui, "gd_route", label, &routes, d.route, field_w, true)
                            {
                                d.route = k as i32;
                            }
                            ui.end_row();
                        });
                    ui.checkbox(&mut d.auto_clear, tr("Auto clear unavailable profiles"));
                    if ui.button(tr("Advanced")).clicked() {
                        button(q, "advanced".into());
                    }
                });
                if d.r#type == 1 {
                    ui.add_space(4.0);
                    kit::group_box(ui, &tr("Subscription"), |ui| {
                        ui.horizontal(|ui| {
                            let label = ui.label(tr("URL")).id;
                            let r = kit::line_edit(ui, &mut d.url, "", true).labelled_by(label);
                            if r.changed() {
                                let t = d.url.clone();
                                q.push(move |w| w.invoke_group_dialog_url_edited(t));
                            }
                        });
                        if !d.url_error.is_empty() {
                            kit::text(ui, &d.url_error, ERROR, 0.0);
                        }
                        ui.checkbox(&mut d.skip_update, tr("Skip automatic update"));
                        ui.checkbox(
                            &mut d.import_route,
                            tr("Use the subscription's routing profile"),
                        );
                    });
                }
                if d.show_share {
                    ui.add_space(4.0);
                    kit::group_box(ui, &tr("Share"), |ui| {
                        ui.horizontal_wrapped(|ui| {
                            if ui.button(tr("Copy profile share links")).clicked() {
                                button(q, "copy_links".into());
                            }
                            if ui
                                .button(tr("Copy profile share links (deep links)"))
                                .clicked()
                            {
                                button(q, "copy_links_nkr".into());
                            }
                        });
                    });
                }
            });
        ui.add_space(4.0);
        ui.horizontal(|ui| result = kit::right_buttons(ui, &[&tr("Cancel"), &tr("OK")], 1));
    });
    match result {
        Some(1) => q.push(|w| w.invoke_group_dialog_accepted()),
        Some(_) => p.group_dialog_open = false,
        None if closing.escape => p.group_dialog_open = false,
        None => {}
    }
}
