//! `DialogOtpManager` and `DialogEditOtp` (ui/otp_manager.slint): the entries with their current codes (a click
//! copies one, a drag reorders them), Import and Scan QR code, each entry's Export menu, Ctrl+V to import the
//! clipboard; the import box (a text or the paths of QR images); and one entry's fields.

use egui::{Color32, Id, RichText, Sense, vec2};

use super::Pending;
use super::kit::{self, ERROR, Height, faded};
use super::widgets::{palette, tr};
use crate::ui::core::*;

/// `OtpItem`'s height: rows are fixed so a drag maps its offset to a row (`crate::otp_view::ROW_HEIGHT`).
const ROW_HEIGHT: f32 = crate::otp_view::ROW_HEIGHT;

#[derive(Clone, Default)]
struct State {
    show_secret: bool,
    editing: bool,
    /// The row pressed, and where in it.
    drag: Option<(usize, f32)>,
    dragging: bool,
}

fn clicked(q: &mut Pending, what: impl Into<String>, id: i32) {
    let what = what.into();
    q.push(move |w| w.invoke_otp_clicked(what, id));
}

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let mut p = w.state.props.borrow_mut();
    let pal = palette();
    let sid = Id::unique("otp_manager");
    let mut st: State = ctx.data(|d| d.get_temp(sid)).unwrap_or_default();
    // The secret is hidden each time the editor opens.
    if st.editing != p.otp_editing {
        st.editing = p.otp_editing;
        st.show_secret = false;
    }
    let mut close = false;
    let (_, closing) = kit::box_overlay(ctx, "otp_manager", 600.0, Height::Full, |ui| {
        if !p.otp_editing && p.otp_import_mode.is_empty() {
            // `QKeySequence::Paste`: import from the clipboard.
            if kit::clipboard_keys(ui).contains(&'v')
                || ui.input(|i| i.modifiers.command && i.key_pressed(egui::Key::V))
            {
                clicked(q, "paste", -1);
            }
            let rows = p.otp_rows.rows().clone();
            let drop_row = p.otp_drop_row;
            let (_, footer) = kit::with_footer(
                ui,
                |ui| {
                    let mut what = None;
                    ui.menu_button(tr("Import"), |ui| {
                        if ui.button(tr("Add manually")).clicked() {
                            what = Some("add");
                        }
                        ui.separator();
                        if ui.button(tr("From link or text")).clicked() {
                            what = Some("import_text");
                        }
                        if ui.button(tr("From clipboard")).clicked() {
                            what = Some("paste");
                        }
                        if ui.button(tr("From QR image file")).clicked() {
                            what = Some("import_files");
                        }
                    });
                    if ui.button(tr("Scan QR code")).clicked() {
                        what = Some("scan");
                    }
                    if kit::right_buttons(ui, &[&tr("Close")], 0).is_some() {
                        what = Some("close");
                    }
                    what
                },
                |ui| {
                    kit::title(ui, &tr("OTP Manager"));
                    egui::Frame::new()
                        .stroke(egui::Stroke::new(1.0, pal.border))
                        .inner_margin(1)
                        .show(ui, |ui| {
                            ui.set_height(ui.available_height() - 2.0);
                            egui::ScrollArea::vertical()
                                .id_salt("otp_rows")
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    kit::a11y::list(
                                        ui,
                                        egui::accesskit::Role::List,
                                        &tr("OTP Manager"),
                                    );
                                    ui.spacing_mut().item_spacing.y = 0.0;
                                    for (idx, r) in rows.iter().enumerate() {
                                        otp_row(ui, q, &mut st, idx, r, rows.len(), drop_row);
                                    }
                                    if !rows.is_empty() && drop_row == rows.len() as i32 {
                                        let y = ui.cursor().top();
                                        let rect = ui.max_rect();
                                        kit::drop_line(ui, rect.left(), rect.right(), y + 1.0);
                                    }
                                });
                        });
                },
            );
            match footer {
                Some("close") => close = true,
                Some(what) => clicked(q, what, -1),
                None => {}
            }
        } else if !p.otp_editing {
            // `AskForText`, and the paths a file dialog would pick.
            let (_, footer) = kit::with_footer(
                ui,
                |ui| kit::right_buttons(ui, &[&tr("Cancel"), &tr("OK")], 1),
                |ui| {
                    kit::title(ui, &tr("Import OTP"));
                    let text = if p.otp_import_mode == "text" {
                        tr(
                            "Paste otpauth:// links, an otpauth-migration:// link, a JSON export, or just a base32 secret.",
                        )
                    } else {
                        tr(
                            "QR images or exports to read (PNG, JPEG, BMP, GIF, JSON or text), one path a line.",
                        )
                    };
                    kit::text(ui, &text, pal.foreground, 0.0);
                    egui::ScrollArea::vertical()
                        .id_salt("otp_import")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.add_sized(
                                ui.available_size(),
                                egui::TextEdit::multiline(&mut p.otp_import_text),
                            )
                            .accessible_name(tr("Import OTP"));
                        });
                },
            );
            match footer {
                Some(1) => clicked(q, "import_ok", -1),
                Some(_) => p.otp_import_mode.clear(),
                None => {}
            }
        } else {
            let (_, footer) = kit::with_footer(
                ui,
                |ui| kit::right_buttons(ui, &[&tr("Cancel"), &tr("OK")], 1),
                |ui| {
                    kit::title(ui, &tr("OTP Entry"));
                    let mut changed = false;
                    let f = &mut p.otp_form;
                    let field_w = ui.available_width() - 140.0;
                    egui::Grid::new("otp_form")
                        .num_columns(2)
                        .spacing([10.0, 6.0])
                        .min_col_width(120.0)
                        .show(ui, |ui| {
                            let line = |ui: &mut egui::Ui,
                                        label: egui::Id,
                                        text: &mut String,
                                        hint: &str| {
                                ui.add(
                                    egui::TextEdit::singleline(text)
                                        .hint_text(hint)
                                        .desired_width(field_w),
                                )
                                .labelled_by(label)
                                .changed()
                            };
                            let label = ui.label(tr("Name")).id;
                            changed |= line(
                                ui,
                                label,
                                &mut f.name,
                                &tr("How you will refer to this OTP"),
                            );
                            ui.end_row();
                            let secret = ui.label(tr("Secret")).id;
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 4.0;
                                let label = if st.show_secret {
                                    tr("Hide secret")
                                } else {
                                    tr("Show secret")
                                };
                                let bw = 100.0;
                                changed |= ui
                                    .add(
                                        egui::TextEdit::singleline(&mut f.secret)
                                            .hint_text(tr("Base32 secret"))
                                            .password(!st.show_secret)
                                            .desired_width(field_w - bw - 4.0),
                                    )
                                    .labelled_by(secret)
                                    .changed();
                                // `show_secret`: the secret in plain text while it is on.
                                if ui
                                    .add_sized(
                                        [bw, 20.0],
                                        egui::Button::new(label).selected(st.show_secret),
                                    )
                                    .clicked()
                                {
                                    st.show_secret = !st.show_secret;
                                }
                            });
                            ui.end_row();
                            let label = ui.label(tr("Issuer")).id;
                            changed |= line(
                                ui,
                                label,
                                &mut f.issuer,
                                &tr("Optional, kept for import and export"),
                            );
                            ui.end_row();
                            let label = ui.label(tr("Type")).id;
                            let (totp, hotp) =
                                (tr("TOTP (time based)"), tr("HOTP (counter based)"));
                            changed |= kit::combo_mut(
                                ui,
                                "otp_type",
                                label,
                                &[&totp, &hotp],
                                &mut f.r#type,
                                field_w,
                                true,
                            );
                            ui.end_row();
                            let label = ui.label(tr("Algorithm")).id;
                            let (a, b, c) = (tr("SHA1"), tr("SHA256"), tr("SHA512"));
                            changed |= kit::combo_mut(
                                ui,
                                "otp_alg",
                                label,
                                &[&a, &b, &c],
                                &mut f.algorithm,
                                field_w,
                                true,
                            );
                            ui.end_row();
                            let label = ui.label(tr("Digits")).id;
                            changed |= line(ui, label, &mut f.digits, "");
                            ui.end_row();
                            if f.r#type == 0 {
                                let label = ui.label(tr("Period (seconds)")).id;
                                changed |= line(ui, label, &mut f.period, "");
                            } else {
                                let label = ui.label(tr("Counter")).id;
                                changed |= line(ui, label, &mut f.counter, "");
                            }
                            ui.end_row();
                        });
                    ui.label(f.preview.as_str());
                    if !f.error.is_empty() {
                        kit::text(ui, &f.error, ERROR, 0.0);
                    }
                    if changed {
                        q.push(|w| w.invoke_otp_form_changed());
                    }
                },
            );
            match footer {
                Some(1) => q.push(|w| w.invoke_otp_form_accepted()),
                Some(_) => p.otp_editing = false,
                None => {}
            }
        }
    });
    if closing.escape {
        if p.otp_editing {
            p.otp_editing = false;
        } else if !p.otp_import_mode.is_empty() {
            p.otp_import_mode.clear();
        } else {
            close = true;
        }
    }
    if close {
        p.otp_open = false;
    }
    ctx.data_mut(|d| d.insert_temp(sid, st));
}

/// One entry: name, code, timer and its buttons; a click copies the code, a drag moves the entry.
fn otp_row(
    ui: &mut egui::Ui,
    q: &mut Pending,
    st: &mut State,
    idx: usize,
    r: &crate::OtpRow,
    count: usize,
    drop_row: i32,
) {
    let pal = palette();
    let (rect, resp) = ui.allocate_exact_size(
        vec2(ui.available_width(), ROW_HEIGHT),
        Sense::click_and_drag(),
    );
    kit::a11y::Item::list_item(kit::a11y::join([&r.name, &r.code, &r.timer])).apply(&resp);
    let bg = if idx % 2 == 1 {
        pal.alternate_background
    } else {
        Color32::TRANSPARENT
    };
    ui.painter().rect_filled(rect, 0, bg);
    // The pointer's offset in the pressed row, as Slint's `mouse-y`.
    let y_in_row = |resp: &egui::Response| {
        resp.interact_pointer_pos()
            .map_or(0.0, |pos| pos.y - rect.top())
    };
    if resp.drag_started() {
        st.drag = Some((idx, y_in_row(&resp)));
        st.dragging = false;
    }
    if resp.dragged() && count > 1 && st.drag.is_some_and(|(i, _)| i == idx) {
        let y = y_in_row(&resp);
        let moved = st.dragging || st.drag.is_some_and(|(_, y0)| (y - y0).abs() > 8.0);
        if moved && resp.drag_delta() != egui::Vec2::ZERO {
            st.dragging = true;
            clicked(q, format!("drag:{}", y.round() as i32), idx as i32);
        }
        ui.ctx().set_cursor_icon(egui::CursorIcon::Grabbing);
    } else if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if resp.drag_stopped() && st.drag.is_some_and(|(i, _)| i == idx) {
        if st.dragging {
            clicked(
                q,
                format!("drop:{}", y_in_row(&resp).round() as i32),
                idx as i32,
            );
        } else {
            clicked(q, "copy", r.id);
        }
        st.drag = None;
        st.dragging = false;
    } else if resp.clicked() {
        clicked(q, "copy", r.id);
    }
    if drop_row == idx as i32 {
        kit::drop_line(ui, rect.left(), rect.right(), rect.top() + 1.0);
    }
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect.shrink2(vec2(6.0, 0.0)))
            .layout(egui::Layout::right_to_left(egui::Align::Center))
            .accessibility_parent(resp.id),
    );
    child.spacing_mut().item_spacing.x = 4.0;
    if child.button(tr("Delete")).clicked() {
        clicked(q, "delete", r.id);
    }
    child.menu_button(tr("Export"), |ui| {
        if ui
            .button(tr("This one as otpauth:// link and QR"))
            .clicked()
        {
            clicked(q, "export_link", r.id);
        }
        ui.separator();
        if ui
            .button(tr("All as otpauth-migration:// link and QR"))
            .clicked()
        {
            clicked(q, "export_migration", -1);
        }
        if ui.button(tr("All as JSON file")).clicked() {
            clicked(q, "export_json", -1);
        }
    });
    if child.button(tr("Edit")).clicked() {
        clicked(q, "edit", r.id);
    }
    if child.button(tr("Copy")).clicked() {
        clicked(q, "copy", r.id);
    }
    child.spacing_mut().item_spacing.x = 6.0;
    child.add_sized(
        [40.0, 20.0],
        egui::Label::new(RichText::new(&r.timer).color(faded(0.4))).selectable(false),
    );
    child.add(
        egui::Label::new(
            RichText::new(&r.code)
                .size(18.0)
                .strong()
                .family(crate::ui::views::widgets::bold()),
        )
        .selectable(false),
    );
    child.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
        ui.add_space(2.0);
        ui.add(
            egui::Label::new(r.name.as_str())
                .truncate()
                .selectable(false),
        );
    });
}
