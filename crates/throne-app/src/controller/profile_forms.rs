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
            // The Auto Selector's tier Add / Remove / Move up / Move down: `pf_as_tier:OP:INDEX`.
            "pf_as_tier" => {
                let Some(db) = self.db() else { return };
                let (op, index) = arg.split_once(':').unwrap_or((arg, "0"));
                let index = index.parse().unwrap_or(0);
                self.form_changed(|f| {
                    crate::profile_form::autoselector::tier_action(
                        &mut f.form,
                        &mut f.values,
                        &mut f.original,
                        op,
                        index,
                        &db,
                    )
                });
            }
            "pf_as_unpin" => self.auto_selector_unpin(),
            _ => self.log(format!("Unknown profile form action {action}")),
        }
    }

    /// What the open form shows from the database beside its fields (the Auto Selector's groups, tiers, pool and
    /// plan summary), brought up to date before each render.
    pub(super) fn form_derived(&self) {
        let Some(db) = self.db() else { return };
        let mut view = self.view.borrow_mut();
        let Some(f) = view.form.as_mut() else { return };
        if f.form.profile_type == "autoselector" {
            crate::profile_form::autoselector::refresh(
                &mut f.form,
                &mut f.values,
                &mut f.original,
                f.profile_id,
                f.gid,
                &db,
            );
        }
    }

    /// "Use automatic" (`pinned_clear`): the pin is released and saved at once, and a running selector chooses
    /// again on its measurements.
    fn auto_selector_unpin(&self) {
        let Some(db) = self.db() else { return };
        let Some(id) = self.view.borrow().form.as_ref().map(|f| f.profile_id) else {
            return;
        };
        if let Some(mut p) = db.profile(id).ok().flatten()
            && let Some(mut settings) = throne_model::autoselector::settings_of(&p)
        {
            settings.pinned_id = -1;
            p.outbound = throne_model::Outbound::from_json(settings.export());
            if let Err(e) = db.save_profile(&p) {
                self.log(format!("[{}] {e}", p.name()));
            }
        }
        self.form_changed(|f| {
            crate::profile_form::autoselector::unpin(&f.form, &mut f.values, &mut f.original)
        });
        self.auto_selector_action("select", String::new());
    }
}
