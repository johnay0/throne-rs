//! The process picker (ui/process_picker.slint, `ProcessPicker`): programs running now, seen connecting or in the
//! app statistics, with the search, Programs / Everything, Refresh, a typed path in place of Browse, what OK adds
//! and its warnings. Every event is a `pp:` action.

use egui::{Color32, RichText, Sense, vec2};

use super::Pending;
use super::kit::{self, Height, faded, transparentize};
use super::widgets::{palette, tr};
use crate::ui::core::*;

const ROW_HEIGHT: f32 = 26.0;

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let mut p = w.state.props.borrow_mut();
    let pal = palette();
    let act = |q: &mut Pending, a: String| q.action(format!("pp:{a}"));
    let (ok_text, ok_enabled) = (p.pp_ok_text.clone(), p.pp_ok_enabled);
    let (_, closing) = kit::box_overlay(ctx, "process_picker", 860.0, Height::Full, |ui| {
        let (_, footer) = kit::with_footer(
            ui,
            |ui| {
                let mut out = None;
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if kit::button(ui, &ok_text, true, ok_enabled).clicked() {
                        out = Some("ok");
                    }
                    if ui.button(tr("Cancel")).clicked() {
                        out = Some("cancel");
                    }
                });
                out
            },
            |ui| {
                kit::title(ui, &p.pp_title);
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(!p.pp_loading, egui::Button::new(tr("Refresh")))
                            .clicked()
                        {
                            act(q, "refresh".into());
                        }
                        let (programs, everything) = (
                            tr("Programs"),
                            tr("Everything, with services and system programs"),
                        );
                        if kit::combo_mut(
                            ui,
                            "pp_scope",
                            &tr("Filter"),
                            &[&programs, &everything],
                            &mut p.pp_scope,
                            260.0,
                            true,
                        ) {
                            act(q, "scope".into());
                        }
                        let r = kit::line_edit(
                            ui,
                            &mut p.pp_search,
                            &tr("Search by name or path"),
                            true,
                        );
                        if r.changed() {
                            act(q, "search".into());
                        }
                    });
                });
                // The column heads.
                ui.horizontal(|ui| {
                    ui.add_space(6.0);
                    ui.spacing_mut().item_spacing.x = 8.0;
                    for (t, w) in [(tr("Program"), 180.0), (tr("Activity"), 200.0)] {
                        ui.allocate_ui_with_layout(
                            vec2(w, 18.0),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.set_width(w);
                                ui.label(
                                    RichText::new(t)
                                        .strong()
                                        .family(crate::ui::views::widgets::bold()),
                                );
                            },
                        );
                    }
                    ui.label(
                        RichText::new(tr("Path"))
                            .strong()
                            .family(crate::ui::views::widgets::bold()),
                    );
                });
                // The status, the typed path and the summary under the list.
                let below = 3.0 * ui.spacing().interact_size.y
                    + if p.pp_status.is_empty() { 0.0 } else { 24.0 }
                    + 24.0;
                let list_h = (ui.available_height() - below).max(60.0);
                egui::Frame::new()
                    .stroke(egui::Stroke::new(1.0, pal.border))
                    .inner_margin(1)
                    .show(ui, |ui| {
                        ui.set_height(list_h);
                        let rows = p.pp_rows.rows().clone();
                        egui::ScrollArea::vertical()
                            .id_salt("pp_rows")
                            .auto_shrink([false, false])
                            .show_rows(ui, ROW_HEIGHT, rows.len(), |ui, range| {
                                kit::a11y::list(ui, egui::accesskit::Role::List, &p.pp_title);
                                ui.spacing_mut().item_spacing.y = 0.0;
                                for i in range {
                                    let r = &rows[i];
                                    let (rect, resp) = ui.allocate_exact_size(
                                        vec2(ui.available_width(), ROW_HEIGHT),
                                        Sense::click(),
                                    );
                                    kit::a11y::Item::list_item(kit::a11y::join([
                                        &r.name, &r.status, &r.path,
                                    ]))
                                    .selected(r.selected)
                                    .apply(&resp);
                                    let bg = if r.selected {
                                        pal.selection_background
                                    } else if i % 2 == 1 {
                                        pal.alternate_background
                                    } else {
                                        Color32::TRANSPARENT
                                    };
                                    ui.painter().rect_filled(rect, 0, bg);
                                    let fg = if r.selected {
                                        pal.selection_foreground
                                    } else {
                                        pal.foreground
                                    };
                                    let mut x = rect.left() + 6.0;
                                    for (t, w, c) in [
                                        (&r.name, 180.0, fg),
                                        (&r.status, 200.0, transparentize(fg, 0.3)),
                                        (
                                            &r.path,
                                            rect.right() - 6.0 - (x + 388.0),
                                            transparentize(fg, 0.3),
                                        ),
                                    ] {
                                        let galley = egui::WidgetText::from(
                                            RichText::new(t.as_str()).color(c),
                                        )
                                        .into_galley(
                                            ui,
                                            Some(egui::TextWrapMode::Truncate),
                                            w.max(10.0),
                                            egui::TextStyle::Body,
                                        );
                                        let y = rect.center().y - galley.size().y / 2.0;
                                        ui.painter().galley(egui::pos2(x, y), galley, c);
                                        x += w + 8.0;
                                    }
                                    if resp.clicked() {
                                        act(q, format!("toggle:{i}"));
                                    }
                                    if resp.double_clicked() {
                                        act(q, format!("pick:{i}"));
                                    }
                                    kit::tip(resp, &r.tip);
                                }
                            });
                    });
                if !p.pp_status.is_empty() {
                    kit::text(ui, &p.pp_status, faded(0.3), 0.0);
                }
                // `browse`: a program's file, typed.
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let typed = !p.pp_typed.is_empty();
                        if ui
                            .add_enabled(typed, egui::Button::new(tr("Browse")))
                            .clicked()
                        {
                            act(q, "browse".into());
                        }
                        let r = kit::line_edit(
                            ui,
                            &mut p.pp_typed,
                            &tr("Or type a program's path"),
                            true,
                        );
                        if kit::entered(ui, &r) {
                            act(q, "browse".into());
                        }
                    });
                });
                kit::text(ui, &p.pp_summary, pal.foreground, 0.0);
            },
        );
        if let Some(a) = footer {
            act(q, a.into());
        }
    });
    if closing.escape {
        act(q, "cancel".into());
    }
}
