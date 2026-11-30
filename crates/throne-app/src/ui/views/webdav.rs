//! WebDAV backup over the Backup dialog (ui/webdav_dialog.slint, `webdav::gui`): the WebDAV Settings dialog, the
//! chooser of the server's backups, and the busy indicator while a request runs. Every button is an action.

use super::Pending;
use super::kit::{self, Height};
use super::route_lookup::table;
use super::widgets::{palette, tr};
use crate::ui::core::*;

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let mut p = w.state.props.borrow_mut();
    if p.webdav_page == "settings" {
        let testing = p.webdav_testing;
        let (clicked, closing) =
            kit::box_overlay(ctx, "webdav_settings", 620.0, Height::Bounded, |ui| {
                kit::title(ui, &tr("WebDAV Settings"));
                let f = &mut p.webdav_form;
                let field_w = ui.available_width() - 110.0;
                egui::Grid::new("webdav_grid")
                    .num_columns(2)
                    .spacing([10.0, 6.0])
                    .min_col_width(96.0)
                    .show(ui, |ui| {
                        let row = |ui: &mut egui::Ui,
                                   label: String,
                                   text: &mut String,
                                   hint: &str,
                                   password: bool| {
                            let label = ui.label(label).id;
                            ui.add(
                                egui::TextEdit::singleline(text)
                                    .hint_text(hint)
                                    .password(password)
                                    .desired_width(field_w),
                            )
                            .labelled_by(label);
                            ui.end_row();
                        };
                        row(
                            ui,
                            tr("Server URL"),
                            &mut f.server,
                            "https://cloud.example.com/remote.php/dav/files/me/",
                            false,
                        );
                        row(ui, tr("Username"), &mut f.user, "", false);
                        row(ui, tr("Password"), &mut f.pass, "", true);
                        row(ui, tr("Folder"), &mut f.folder, "Throne", false);
                        let placeholder = f.device_placeholder.clone();
                        row(ui, tr("Device name"), &mut f.device, &placeholder, false);
                    });
                ui.checkbox(&mut f.use_proxy, tr("Connect through the proxy"));
                let mut clicked = None;
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(!testing, egui::Button::new(tr("Test")))
                        .clicked()
                    {
                        clicked = Some("webdav_test");
                    }
                    match kit::right_buttons(ui, &[&tr("Save"), &tr("Cancel")], 0) {
                        Some(0) => clicked = Some("webdav_save"),
                        Some(_) => clicked = Some("webdav_cancel"),
                        None => {}
                    }
                });
                clicked
            });
        if let Some(a) = clicked {
            q.action(a);
        } else if closing.escape && p.webdav_busy.is_empty() {
            q.action("webdav_cancel");
        }
    }
    if p.webdav_page == "list" {
        let rows: Vec<Vec<String>> = p
            .webdav_rows
            .rows()
            .iter()
            .map(|r| r.rows().iter().map(|c| c.text.clone()).collect())
            .collect();
        let height = (ctx.content_rect().height() - 40.0).min(480.0);
        let (clicked, closing) =
            kit::box_overlay(ctx, "webdav_list", 1040.0, Height::Bounded, |ui| {
                ui.set_min_height(height - 24.0);
                let current = p.webdav_current >= 0;
                let (_, clicked) = kit::with_footer(
                    ui,
                    |ui| {
                        let mut clicked = None;
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button(tr("Close")).clicked() {
                                clicked = Some("webdav_close");
                            }
                            if ui
                                .add_enabled(current, egui::Button::new(tr("Delete")))
                                .clicked()
                            {
                                clicked = Some("webdav_chooser_delete");
                            }
                            if kit::button(ui, &tr("Restore"), true, current).clicked() {
                                clicked = Some("webdav_chooser_restore");
                            }
                        });
                        clicked
                    },
                    |ui| {
                        kit::title(ui, &tr("Restore from WebDAV"));
                        let note = p.webdav_note.clone();
                        let note_h = if note.is_empty() { 0.0 } else { 40.0 };
                        let table_h = ui.available_height() - note_h;
                        ui.allocate_ui(egui::vec2(ui.available_width(), table_h), |ui| {
                            table(
                                ui,
                                "webdav_rows",
                                &[
                                    (tr("Created"), 130.0),
                                    (tr("Device"), 200.0),
                                    (tr("Platform"), 80.0),
                                    (tr("Version"), 70.0),
                                    (tr("Parts"), 300.0),
                                    (tr("Size"), 80.0),
                                ],
                                &rows,
                                Some(&mut p.webdav_current),
                            );
                        });
                        if !note.is_empty() {
                            kit::text(ui, &note, palette().foreground, 0.0);
                        }
                    },
                );
                clicked
            });
        if let Some(a) = clicked {
            q.action(a);
        } else if closing.escape && p.webdav_busy.is_empty() {
            q.action("webdav_close");
        }
    }
    if !p.webdav_busy.is_empty() {
        let busy = p.webdav_busy.clone();
        kit::box_overlay(ctx, "webdav_busy", 360.0, Height::Bounded, |ui| {
            kit::title(ui, "WebDAV");
            kit::text(ui, &busy, palette().foreground, 0.0);
            let width = ui.available_width();
            kit::progress_bar(ui, -1.0, width, 6.0);
        });
    }
}
