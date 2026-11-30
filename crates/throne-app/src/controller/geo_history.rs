//! Basic Settings › Core's geo asset URLs as 1.4.5's editable combo boxes (`populateGeoAssetCombo`,
//! `rememberGeoAssetUrl`): the providers' URLs and the ones downloaded before (`xray_geoip_url_history`,
//! `xray_geosite_url_history`) to pick from. The lists are in `crate::settings_dialog`.

use std::path::Path;

use crate::ui::{ModelRc, SharedString, VecModel};

use super::Ctx;
use crate::SettingRow;
use crate::settings_dialog::{geo_url_options, remember_geo_url};

fn history(db: &throne_db::Database, key: &str) -> Vec<String> {
    db.setting(key)
        .ok()
        .flatten()
        .and_then(|v| serde_json::from_str(&v).ok())
        .unwrap_or_default()
}

/// The row's items: each URL and the provider's name beside it.
pub(super) fn fill(db_path: &Path, row: &mut SettingRow, geoip: bool, history_key: &str) {
    let history = throne_db::Database::open(db_path)
        .map(|db| history(&db, history_key))
        .unwrap_or_default();
    let options = geo_url_options(geoip, &history);
    let strings = |v: Vec<SharedString>| ModelRc::new(VecModel::from(v));
    row.options = strings(options.iter().map(|(u, _)| u.into()).collect());
    row.hints = strings(options.iter().map(|(_, h)| h.into()).collect());
}

impl Ctx {
    /// `rememberGeoAssetUrl`: the downloaded URL goes first in its history, saved at once.
    pub(super) fn remember_geo_url(&self, history_key: &str, url: &str) {
        let Some(db) = self.db() else { return };
        if let Some(list) = remember_geo_url(&history(&db, history_key), url)
            && let Err(e) = db.set_setting(
                history_key,
                &serde_json::to_string(&list).unwrap_or_default(),
            )
        {
            self.log(format!("[ERROR] saving {history_key}: {e}"));
        }
        // The open tab's lists follow.
        let tab = self.view.borrow().settings.as_ref().map(|st| st.tab);
        if let Some(tab) = tab {
            self.settings_tab(tab);
        }
    }

    /// An item picked from an editable combo box: the field takes it and the tab shows it.
    pub(super) fn settings_pick(&self, row: usize, text: &str) {
        self.settings_set(row, text.to_owned());
        let tab = self.view.borrow().settings.as_ref().map(|st| st.tab);
        if let Some(tab) = tab {
            self.settings_tab(tab);
        }
    }
}
