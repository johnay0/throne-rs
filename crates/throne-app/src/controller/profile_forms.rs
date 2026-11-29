//! The per-type profile form's buttons (`pf_*` window actions): what 1.4.5's editors do beside reading and
//! writing their fields.

use super::Ctx;

impl Ctx {
    /// `pf_uuid:KEY` (Generate UUID), and in debug builds `pf_set:KEY:TEXT` (a row's text by key, for tests).
    pub(super) fn form_action(&self, action: &str) {
        let (what, arg) = action.split_once(':').unwrap_or((action, ""));
        match what {
            "pf_uuid" => {
                let uuid = crate::profile_form::new_uuid();
                self.form_changed(|f| {
                    crate::profile_form::set_by_key(&f.form, &mut f.values, arg, &uuid)
                });
            }
            "pf_set" if cfg!(debug_assertions) => {
                if let Some((key, text)) = arg.split_once(':') {
                    self.form_changed(|f| {
                        crate::profile_form::set_by_key(&f.form, &mut f.values, key, text)
                    });
                }
            }
            _ => self.log(format!("Unknown profile form action {action}")),
        }
    }
}
