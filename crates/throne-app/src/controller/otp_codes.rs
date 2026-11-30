//! The tray's OTP codes (`TrayOtpCodes`): the entries matching the search, a click copying the current code.

use crate::ui::{ComponentHandle, ModelRc, VecModel};

use super::Ctx;
use crate::OtpRow;

impl Ctx {
    /// `openTrayOtpCodes` / `preparePopup`: the window shown with the list, the search cleared.
    pub(super) fn open_otp_codes(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let _ = ui.show();
        ui.set_otp_codes_query(Default::default());
        ui.set_otp_codes_note(Default::default());
        ui.set_otp_codes_open(true);
        self.render_otp_codes();
    }

    /// The matches with their codes now (`rebuild` and the 1 s `refreshCodes`).
    pub(super) fn render_otp_codes(&self) {
        let (Some(ui), Some(db)) = (self.ui.upgrade(), self.db()) else {
            return;
        };
        if !ui.get_otp_codes_open() {
            return;
        }
        let query = ui.get_otp_codes_query().trim().to_lowercase();
        let all = db.otp_profiles().unwrap_or_default();
        let t = super::now();
        let rows: Vec<OtpRow> = all
            .iter()
            .filter(|p| {
                query.is_empty()
                    || p.entry.name.to_lowercase().contains(&query)
                    || p.entry.issuer.to_lowercase().contains(&query)
            })
            .map(|p| {
                let code = throne_model::otp::generate_code(&p.entry, t);
                OtpRow {
                    id: p.id as i32,
                    name: throne_model::otp::display_name(&p.entry).into(),
                    code: code.into(),
                    timer: match p.entry.kind {
                        throne_model::otp::Type::Hotp => format!("#{}", p.entry.counter),
                        throne_model::otp::Type::Totp => {
                            format!("{}s", throne_model::otp::seconds_remaining(&p.entry, t))
                        }
                    }
                    .into(),
                }
            })
            .collect();
        ui.set_otp_codes_empty(
            if all.is_empty() {
                "No OTP entries yet"
            } else {
                "No matches"
            }
            .into(),
        );
        ui.set_otp_codes_rows(ModelRc::new(VecModel::from(rows)));
    }

    /// `copyCurrent`: the entry's code to the clipboard, or "Invalid secret".
    pub(super) fn copy_otp_code(&self, id: Option<i64>) {
        let (Some(ui), Some(db)) = (self.ui.upgrade(), self.db()) else {
            return;
        };
        // Enter copies the first match when no row was picked.
        let id = id.or_else(|| {
            use crate::ui::Model;
            ui.get_otp_codes_rows().row_data(0).map(|r| i64::from(r.id))
        });
        let Some(profile) = id.and_then(|id| {
            db.otp_profiles()
                .unwrap_or_default()
                .into_iter()
                .find(|p| p.id == id)
        }) else {
            return;
        };
        let code = throne_model::otp::generate_code(&profile.entry, super::now());
        if code.is_empty() {
            ui.set_otp_codes_note(crate::i18n::tr("Invalid secret").into());
            return;
        }
        let copied = arboard::Clipboard::new().and_then(|mut c| c.set_text(code));
        ui.set_otp_codes_note(
            match copied {
                Ok(()) => crate::i18n::tr("Copied"),
                Err(e) => format!("Could not set the clipboard: {e}"),
            }
            .into(),
        );
    }
}
