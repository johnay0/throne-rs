//! ScanInstanceDialog (ui/scan_instance.slint): Find resolvers (`DialogScanInstance`): the scan's base IP list,
//! stop after and concurrency (with its presets); the results, sortable by a header click and selectable with
//! Ctrl and Shift, with Use as resolvers, Save as IP list, Copy, Export and Remove selected; the run's progress,
//! status and last log lines, with Start (asking how when results exist), Pause/Resume and OK.

use egui::{Align, RichText, Sense, TextEdit, vec2};

use super::Pending;
use super::kit::{
    DANGER, Height, body, button, combo_mut, faded, footer, framed, header_cell, label_cell,
    overlay, paint_rich_elided, progress_bar, small, title, wrapped,
};
use super::widgets::{palette, tr};
use crate::ui::core::*;

const PORT_W: f32 = 70.0;
const LOSS_W: f32 = 70.0;
const LATENCY_W: f32 = 90.0;
const ROW: f32 = 24.0;
const LABEL: f32 = 150.0;

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let mut p = w.state.props.borrow_mut();
    let v = p.si_view.clone();
    let lists: Vec<String> = p.si_base_lists.rows().clone();
    let rows = p.si_rows.clone();
    let mut actions: Vec<String> = Vec::new();
    let p = &mut *p;
    let (_, close) = overlay(ctx, "scan-instance", 680.0, Height::Full, |ui| {
        footer(ui, "scan-instance", |ui| {
            progress_bar(ui, v.progress, ui.available_width(), 6.0);
            let color = if v.status_error {
                DANGER
            } else {
                palette().foreground
            };
            ui.add(egui::Label::new(RichText::new(v.status.as_str()).color(color)).wrap());
            for log in [&v.log0, &v.log1, &v.log2] {
                ui.add(egui::Label::new(RichText::new(log.as_str()).monospace()).truncate());
            }
            ui.horizontal(|ui| {
                let start = button(ui, &tr("Start"), false, v.start_enabled);
                if start.clicked() && v.result_count <= 0 {
                    actions.push("scan_start_over".into());
                }
                if v.result_count > 0 {
                    egui::Popup::menu(&start).show(|ui| {
                        if ui.button(tr("Scan from the beginning")).clicked() {
                            actions.push("scan_start_over".into());
                        }
                        if ui.button(tr("Rescan current results")).clicked() {
                            actions.push("scan_rescan".into());
                        }
                    });
                }
                if button(ui, &v.pause_text, false, v.pause_enabled).clicked() {
                    actions.push("scan_pause".into());
                }
                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                    if button(ui, &tr("OK"), true, true).clicked() {
                        actions.push("scan_close".into());
                    }
                });
            });
        });
        body(ui, |ui| {
            title(ui, &v.title);
            wrapped(
                ui,
                &tr(
                    "Each address is tried as the only resolver of this profile; those that relay its tunnel are kept.",
                ),
            );
            // The settings grid.
            ui.add_enabled_ui(v.settings_enabled, |ui| {
                ui.horizontal(|ui| {
                    let label = label_cell(ui, LABEL, tr("Base IP list"));
                    let mw = 80.0;
                    ui.scope(|ui| {
                        ui.set_max_width(ui.available_width() - mw);
                        if combo_mut(
                            ui,
                            "si-base",
                            label,
                            &lists,
                            &mut p.si_base_index,
                            ui.available_width(),
                            true,
                        ) {
                            actions.push("scan_dirty".into());
                        }
                    });
                    if ui.button(tr("Manage")).clicked() {
                        actions.push("scan_manage_lists".into());
                    }
                });
                ui.horizontal(|ui| {
                    let label = label_cell(ui, LABEL, tr("Stop after (results)"));
                    if ui
                        .add(
                            TextEdit::singleline(&mut p.si_stop_after)
                                .hint_text(tr("No limit"))
                                .desired_width(f32::INFINITY),
                        )
                        .labelled_by(label)
                        .changed()
                    {
                        actions.push("scan_dirty".into());
                    }
                });
                if !v.stop_after_error.is_empty() {
                    ui.horizontal(|ui| {
                        ui.add_space(LABEL + ui.spacing().item_spacing.x);
                        ui.label(small(ui, v.stop_after_error.as_str()).color(DANGER));
                    });
                }
                ui.horizontal(|ui| {
                    let label = label_cell(ui, LABEL, tr("Concurrency"));
                    if ui
                        .add(
                            TextEdit::singleline(&mut p.si_concurrency)
                                .hint_text(v.concurrency_placeholder.as_str())
                                .desired_width(ui.available_width() - 36.0),
                        )
                        .labelled_by(label)
                        .changed()
                    {
                        actions.push("scan_dirty".into());
                    }
                    // `kScanInstanceConcurrencyPresets`, offered as the field's completer is.
                    let b = ui
                        .add(egui::Button::new("▾").min_size(vec2(32.0, 0.0)))
                        .accessible_name(tr("Suggestions"));
                    egui::Popup::menu(&b).width(80.0).show(|ui| {
                        for preset in ["8", "16", "32", "64", "128", "256"] {
                            if ui.button(preset).clicked() {
                                p.si_concurrency = preset.into();
                                actions.push("scan_dirty".into());
                            }
                        }
                    });
                });
                if !v.concurrency_error.is_empty() {
                    ui.horizontal(|ui| {
                        ui.add_space(LABEL + ui.spacing().item_spacing.x);
                        ui.label(small(ui, v.concurrency_error.as_str()).color(DANGER));
                    });
                }
            });
            // The Results group box.
            ui.add_space(4.0);
            let pal = palette();
            egui::Frame::group(ui.style())
                .stroke(egui::Stroke::new(1.0, pal.border))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.set_height(ui.available_height() - 8.0);
                    ui.label(
                        RichText::new(tr("Results"))
                            .strong()
                            .family(crate::ui::views::widgets::bold()),
                    );
                    ui.label(v.results_summary.as_str());
                    let buttons_h =
                        ui.spacing().interact_size.y + ui.spacing().item_spacing.y + 2.0;
                    let size = vec2(
                        ui.available_width(),
                        (ui.available_height() - buttons_h).max(120.0),
                    );
                    framed(ui, size, None, |ui| results(ui, &v, &rows, &mut actions));
                    ui.horizontal(|ui| {
                        let b = [
                            (tr("Use as resolvers"), "scan_use_as_resolvers"),
                            (tr("Save as IP list"), "scan_save_as_list"),
                            (tr("Copy"), "scan_copy"),
                            (tr("Export"), "scan_export"),
                        ];
                        for (text, a) in b {
                            if button(ui, &text, false, v.has_results).clicked() {
                                actions.push(a.into());
                            }
                        }
                        ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                            if button(ui, &tr("Remove selected"), false, v.remove_enabled).clicked()
                            {
                                actions.push("scan_remove_selected".into());
                            }
                            ui.add(
                                egui::Label::new(
                                    RichText::new(v.copied.as_str()).color(faded(0.4)),
                                )
                                .truncate(),
                            );
                        });
                    });
                });
        });
    });
    if close.escape {
        actions.push("scan_close".into());
    }
    for a in actions {
        q.action(a);
    }
}

/// The results table: the sortable header and the rows (a press is `scan_click:<row>:<ctrl>:<shift>`).
fn results(
    ui: &mut egui::Ui,
    v: &crate::ScanView,
    rows: &ModelRc<crate::ScanResultRow>,
    actions: &mut Vec<String>,
) {
    let pal = palette();
    let full = ui.max_rect();
    let scroll_bar = 12.0;
    let address_w = (full.width() - scroll_bar - PORT_W - LOSS_W - LATENCY_W).max(60.0);
    let cols = [
        (tr("Address"), address_w, Align::Min),
        (tr("Port"), PORT_W, Align::Max),
        (tr("Loss"), LOSS_W, Align::Max),
        (tr("Latency"), LATENCY_W, Align::Max),
    ];
    let mut x = full.left();
    for (i, (text, w, align)) in cols.iter().enumerate() {
        let rect = egui::Rect::from_min_size(egui::pos2(x, full.top()), vec2(*w, 26.0));
        let sorted = (v.sort_column == i as i32).then_some(v.sort_ascending);
        if header_cell(ui, rect, text, sorted, *align) {
            actions.push(format!("scan_sort:{i}"));
        }
        x += w;
    }
    let head = egui::Rect::from_min_size(full.left_top(), vec2(full.width(), 26.0));
    ui.painter().rect_filled(
        egui::Rect::from_min_max(egui::pos2(x, head.top()), head.right_bottom()),
        0.0,
        pal.alternate_background,
    );
    ui.allocate_rect(head, Sense::hover());
    let n = rows.len();
    egui::ScrollArea::vertical()
        .id_salt("si-rows")
        .auto_shrink([false, false])
        .show_rows(ui, ROW, n, |ui, range| {
            super::kit::a11y::list(ui, egui::accesskit::Role::Table, &v.title);
            ui.spacing_mut().item_spacing.y = 0.0;
            let all = rows.rows();
            for idx in range {
                let r = &all[idx];
                let (rect, resp) = ui.allocate_exact_size(vec2(full.width(), ROW), Sense::click());
                super::kit::a11y::Item::row([&r.address, &r.port, &r.loss, &r.latency])
                    .selected(r.selected)
                    .apply(&resp);
                let bg = if r.selected {
                    Some(pal.selection_background)
                } else if idx % 2 == 1 {
                    Some(pal.alternate_background)
                } else {
                    None
                };
                if let Some(bg) = bg {
                    ui.painter().rect_filled(rect, 0.0, bg);
                }
                let color = if r.selected {
                    pal.selection_foreground
                } else {
                    pal.foreground
                };
                let inner =
                    egui::Rect::from_min_max(rect.min + vec2(6.0, 0.0), rect.max - vec2(18.0, 0.0));
                let mut x = inner.right();
                for (text, w) in [
                    (&r.latency, LATENCY_W),
                    (&r.loss, LOSS_W),
                    (&r.port, PORT_W - 12.0),
                ] {
                    let cell = egui::Rect::from_min_max(
                        egui::pos2(x - w, inner.top()),
                        egui::pos2(x, inner.bottom()),
                    );
                    paint_rich_elided(
                        ui,
                        cell,
                        RichText::new(text.as_str()).color(color),
                        Align::Max,
                    );
                    x -= w;
                }
                let cell = egui::Rect::from_min_max(inner.min, egui::pos2(x, inner.bottom()));
                paint_rich_elided(
                    ui,
                    cell,
                    RichText::new(r.address.as_str()).color(color),
                    Align::Min,
                );
                if resp.is_pointer_button_down_on() && ui.input(|i| i.pointer.primary_pressed()) {
                    let m = ui.input(|i| i.modifiers);
                    actions.push(format!(
                        "scan_click:{idx}:{}:{}",
                        if m.ctrl || m.command || m.mac_cmd {
                            "1"
                        } else {
                            "0"
                        },
                        if m.shift { "1" } else { "0" }
                    ));
                }
            }
        });
}
