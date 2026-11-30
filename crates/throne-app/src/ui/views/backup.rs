//! Basic Settings' Backup dialog (ui/backup_dialog.slint): the parts to include, where the file goes (a path, as
//! throne-rs has no file chooser), the parts to restore from a file, and the WebDAV group (`webdav`).

use super::Pending;
use super::kit::{self, Height};
use super::widgets::{palette, tr};
use crate::BackupParts;
use crate::ui::core::*;

/// `PartChecks`: a check box per part, each enabled when `enabled` has it.
fn part_checks(ui: &mut egui::Ui, parts: &mut BackupParts, enabled: &BackupParts) {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 2.0;
        for (on, label, value) in [
            (
                enabled.profiles,
                tr("Profiles (groups and proxies)"),
                &mut parts.profiles,
            ),
            (enabled.routes, tr("Routing profiles"), &mut parts.routes),
            (enabled.settings, tr("Settings"), &mut parts.settings),
            (enabled.otp, tr("OTP entries"), &mut parts.otp),
            (
                enabled.ip_lists,
                tr("IP lists and scans"),
                &mut parts.ip_lists,
            ),
            (enabled.icons, tr("Custom icons"), &mut parts.icons),
        ] {
            ui.add_enabled(on, egui::Checkbox::new(value, label));
        }
    });
}

const ALL: BackupParts = BackupParts {
    profiles: true,
    routes: true,
    settings: true,
    otp: true,
    ip_lists: true,
    icons: true,
};

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let mut p = w.state.props.borrow_mut();
    let fg = palette().foreground;
    let mut close = false;
    let (_, closing) = kit::box_overlay(ctx, "backup", 620.0, Height::Bounded, |ui| {
        // Scrolls once the Restore part and the WebDAV group no longer fit.
        egui::ScrollArea::vertical().id_salt("backup").show(ui, |ui| {
            kit::title(ui, &tr("Backup"));
            kit::group_box(ui, &tr("Create Backup"), |ui| {
                kit::text(ui, &tr("Create a portable backup file. Choose which parts to include:"), fg, 0.0);
                part_checks(ui, &mut p.backup_create_parts, &ALL);
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button(tr("Create backup")).clicked() {
                            q.action("backup_create");
                        }
                        kit::line_edit(ui, &mut p.backup_create_path, &tr("File path"), true);
                    });
                });
            });
            ui.add_space(4.0);
            kit::group_box(ui, &tr("Restore Backup"), |ui| {
                kit::text(
                    ui,
                    &tr("Restore from a backup file. You can choose which parts to restore; each selected part replaces the current data. The application restarts afterwards."),
                    fg,
                    0.0,
                );
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button(tr("Restore from backup")).clicked() {
                            q.action("backup_inspect");
                        }
                        kit::line_edit(ui, &mut p.backup_restore_path, &tr("File path"), true);
                    });
                });
                if p.backup_restore_ready {
                    kit::text(ui, &p.backup_restore_header, fg, 0.0);
                    let available = p.backup_restore_available.clone();
                    part_checks(ui, &mut p.backup_restore_parts, &available);
                    kit::text(
                        ui,
                        &tr("Each selected part replaces the current data. This cannot be undone.\nThrone will restart to complete the restore."),
                        fg,
                        0.0,
                    );
                    ui.horizontal(|ui| {
                        if kit::right_buttons(ui, &[&tr("Restore")], 0).is_some() {
                            q.action("backup_restore");
                        }
                    });
                }
            });
            ui.add_space(4.0);
            kit::group_box(ui, &tr("WebDAV"), |ui| {
                kit::text(
                    ui,
                    &tr("Keep backups on a WebDAV server such as Nextcloud, a NAS or Yandex Disk. Uploads include the parts checked under Create Backup."),
                    fg,
                    0.0,
                );
                ui.horizontal_wrapped(|ui| {
                    for (label, action) in [
                        (tr("WebDAV Settings"), "webdav_settings"),
                        (tr("Upload to WebDAV"), "webdav_upload"),
                        (tr("Restore from WebDAV"), "webdav_restore"),
                    ] {
                        if ui.button(label).clicked() {
                            q.action(action);
                        }
                    }
                });
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| close = kit::right_buttons(ui, &[&tr("Close")], -1).is_some());
        });
    });
    // Escape belongs to the WebDAV dialogs while they are open over this one.
    let webdav_open = !p.webdav_page.is_empty() || !p.webdav_busy.is_empty();
    if close || (closing.escape && !webdav_open) {
        p.backup_open = false;
        q.action("webdav_closed");
    }
}
