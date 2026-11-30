//! The OTP manager's import and export beyond the clipboard's text (`DialogOtpManager`): the Import menu's
//! "From link or text" and "From QR image file", the clipboard's image, Scan QR code, each entry's Export menu
//! (`exportOtpAsLink`, `exportOtpAsMigration`, `exportOtpAsJson`) with `ShowQrDialog`, and the drag that
//! reorders the entries (`moveOtpProfile`). Pure parts are in `crate::otp_view`.

use crate::ui::{ComponentHandle, Model, SharedString};

use super::{Ctx, qr_image};
use crate::i18n::tr;
use crate::otp_view;

impl Ctx {
    /// `importOtpFromClipboard`: an image is read for QR codes, else the text is imported.
    pub(super) fn otp_paste(&self) {
        let mut clipboard = match arboard::Clipboard::new() {
            Ok(c) => c,
            Err(e) => return self.message(format!("Could not read the clipboard: {e}")),
        };
        if let Ok(img) = clipboard.get_image() {
            let gray = image::RgbaImage::from_raw(
                img.width as u32,
                img.height as u32,
                img.bytes.into_owned(),
            )
            .map(|rgba| image::DynamicImage::ImageRgba8(rgba).to_luma8());
            let texts = gray
                .map(|g| crate::qr_scan::decode_luma(&g))
                .unwrap_or_default();
            if texts.is_empty() {
                return self.message(tr("No QR code found in the clipboard image."));
            }
            return self.import_otp(&texts.join("\n"));
        }
        let text = clipboard.get_text().unwrap_or_default();
        if text.trim().is_empty() {
            return self.message(tr("Clipboard is empty."));
        }
        self.import_otp(&text);
    }

    /// The Import menu's "From link or text" and "From QR image file", the box's OK, Scan QR code, the
    /// Export menu, the drag, and the QR dialog's Copy.
    pub(super) fn otp_extra(&self, what: &str, id: i64) {
        let Some(ui) = self.ui.upgrade() else { return };
        match what {
            "paste" => self.otp_paste(),
            "import_text" | "import_files" => {
                ui.set_otp_import_text(SharedString::new());
                ui.set_otp_import_mode(
                    if what == "import_text" {
                        "text"
                    } else {
                        "files"
                    }
                    .into(),
                );
            }
            "import_ok" => {
                let mode = ui.get_otp_import_mode();
                let text = ui.get_otp_import_text().to_string();
                ui.set_otp_import_mode(SharedString::new());
                if text.trim().is_empty() {
                    return;
                }
                if mode == "text" {
                    return self.import_otp(&text);
                }
                // `importOtpFromFiles`: each file's QR codes, or its text; the files that fail are listed.
                let mut payloads = Vec::new();
                let mut problems = Vec::new();
                for path in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
                    match otp_view::read_import_file(std::path::Path::new(path)) {
                        Ok(texts) => payloads.extend(texts),
                        Err(e) => problems.push(e),
                    }
                }
                self.import_otp_with(&payloads.join("\n"), problems);
            }
            // `importOtpFromScreen`: the window steps aside while the screens are captured.
            "scan" => {
                let visible = ui.window().is_visible();
                if visible {
                    let _ = ui.hide();
                }
                let (rt, weak) = (self.rt.clone(), self.ui.clone());
                crate::ui::Timer::single_shot(std::time::Duration::from_millis(2500), move || {
                    rt.spawn(async move {
                        let shots = crate::qr_scan::capture_screens().await;
                        let mut texts: Vec<String> = Vec::new();
                        for shot in &shots {
                            for t in crate::qr_scan::decode_luma(shot) {
                                if !texts.contains(&t) {
                                    texts.push(t);
                                }
                            }
                        }
                        let captured = !shots.is_empty();
                        let _ = weak.upgrade_in_event_loop(move |ui| {
                            if visible {
                                let _ = ui.show();
                            }
                            if !captured {
                                ui.set_message(tr("Unable to capture screen").into());
                            } else if texts.is_empty() {
                                ui.set_message(tr("QR Code not found").into());
                            } else {
                                ui.set_otp_import_text(texts.join("\n").into());
                                ui.invoke_action("otp_import_scanned".into());
                            }
                        });
                    });
                });
            }
            "export_link" => {
                let Some(p) = self.db().and_then(|db| db.otp_profile(id).ok().flatten()) else {
                    return;
                };
                self.otp_qr(throne_model::otp::export_link(&p.entry));
            }
            "export_migration" => {
                let entries = self.otp_entries();
                let link = throne_model::otp::export_migration_link(&entries);
                if link.is_empty() {
                    return self.message(tr("None of the selected profiles could be exported."));
                }
                self.otp_qr(link);
            }
            // `exportOtpAsJson`, to a file in the home folder (no save dialog here).
            "export_json" => {
                let entries = self.otp_entries();
                let home = std::env::var("HOME")
                    .or_else(|_| std::env::var("USERPROFILE"))
                    .unwrap_or_default();
                let path = std::path::PathBuf::from(home).join("Throne-otp.json");
                match std::fs::write(&path, throne_model::otp::export_json(&entries)) {
                    Ok(()) => self.message(
                        tr("OTP entries exported: %1\n%2")
                            .replace("%1", &entries.len().to_string())
                            .replace("%2", &path.display().to_string()),
                    ),
                    Err(_) => self.message(
                        tr("Cannot write to: %1").replace("%1", &path.display().to_string()),
                    ),
                }
            }
            drag if drag.starts_with("drag:") || drag.starts_with("drop:") => {
                let y: f32 = drag[5..].parse().unwrap_or(0.0);
                let from = id.max(0) as usize;
                let count = ui.get_otp_rows().row_count();
                if drag.starts_with("drag:") {
                    let row = otp_view::drop_target(from, y, count)
                        .map(|_| otp_view::insertion_row(from, y, count) as i32);
                    ui.set_otp_drop_row(row.unwrap_or(-1));
                    return;
                }
                ui.set_otp_drop_row(-1);
                let Some(to) = otp_view::drop_target(from, y, count) else {
                    return;
                };
                let Some(db) = self.db() else { return };
                let ids: Vec<i64> = db
                    .otp_profiles()
                    .unwrap_or_default()
                    .iter()
                    .map(|p| p.id)
                    .collect();
                if let Err(e) = throne_db::health::notify(
                    "update_otp_profiles_order",
                    db.update_otp_profiles_order(&otp_view::moved(&ids, from, to)),
                ) {
                    self.log(format!("[ERROR] {e}"));
                }
                self.render_otp();
            }
            _ => {}
        }
    }

    fn otp_entries(&self) -> Vec<throne_model::otp::Entry> {
        self.db()
            .and_then(|db| db.otp_profiles().ok())
            .unwrap_or_default()
            .into_iter()
            .map(|p| p.entry)
            .collect()
    }

    /// `ShowQrDialog`: the code, or "Too much data to fit in a QR code.", the text and Copy.
    fn otp_qr(&self, text: String) {
        let Some(ui) = self.ui.upgrade() else { return };
        match qr_image(&text) {
            Ok(image) => {
                ui.set_qr_code(image);
                ui.set_qr_error(SharedString::new());
            }
            Err(_) => ui.set_qr_error(tr("Too much data to fit in a QR code.").into()),
        }
        ui.set_qr_plain(true);
        ui.set_qr_deep(false);
        ui.set_qr_link(text.into());
        ui.set_qr_title(tr("Export OTP").into());
    }
}
