//! Imports and deep links (`mainwindow_deeplink.cpp`): `import_or_handle_deeplink` (`throne://add`, `route`,
//! `remoteroute`, `addsub` with "Add this subscription?" and its Auto update box, an unknown command logged),
//! `import_text`'s "URL detected" question for a pasted http(s) URL, `importTargetAccepted` refusing a
//! subscription or archived group, and `importFromFiles` for dropped or chosen files.

use std::cell::RefCell;
use std::path::PathBuf;

use crate::ui::ComponentHandle;

use super::Ctx;
use crate::i18n::tr;

thread_local! {
    /// The URL the "URL detected" question and the subscription the "Add subscription" question are about.
    static PENDING: RefCell<(String, (String, String))> = RefCell::new(Default::default());
}

impl Ctx {
    /// `import_or_handle_deeplink` and `import_text`'s questions; true when `text` was handled here, false
    /// when it is to be imported into the current group as it is.
    pub(super) fn import_intercept(&self, text: &str) -> bool {
        let content = text.trim();
        if let Some(rest) = content.strip_prefix("throne://") {
            match crate::import_files::deep_link_command(content).as_str() {
                "add" => {}
                "route" | "remoteroute" => return self.route_deep_link(content),
                "addsub" => {
                    self.handle_addsub(content);
                    return true;
                }
                cmd => {
                    // `handle_deeplink_impl` ignores a link without a path, else logs the unknown command.
                    if rest.contains('/') {
                        self.log(
                            tr("Ignored deep link with unknown command: %1").replace("%1", cmd),
                        );
                    }
                    return true;
                }
            }
        } else if content.starts_with("http://") || content.starts_with("https://") {
            PENDING.with(|p| p.borrow_mut().0 = content.to_owned());
            self.url_question(content);
            return true;
        }
        !self.import_target_accepted(&tr("Throne"))
    }

    /// `importTargetAccepted`: a subscription or archived group takes no import.
    pub(super) fn import_target_accepted(&self, title: &str) -> bool {
        let Some(db) = self.db() else { return false };
        match crate::routes_remote::import_target_refusal(&db, self.current_gid()) {
            Some(refusal) => {
                self.message(format!("{title}\n\n{}", tr(refusal)));
                false
            }
            None => true,
        }
    }

    /// "URL detected": `%1\nHow to update?` with its three ways.
    fn url_question(&self, url: &str) {
        let Some(ui) = self.ui.upgrade() else { return };
        let b = |text: &str, action: &str, primary: bool| crate::ChoiceButton {
            text: tr(text).into(),
            action: action.into(),
            primary,
        };
        ui.set_choice_title(tr("URL detected").into());
        ui.set_choice_buttons(crate::ui::ModelRc::new(crate::ui::VecModel::from(vec![
            b("Add profiles to this group", "url_import_group", true),
            b(
                "Create new subscription group",
                "url_import_subscribe",
                false,
            ),
            b("Import HTTP proxy profile", "url_import_proxy", false),
            b("Cancel", "", false),
        ])));
        ui.set_choice_text(tr("%1\nHow to update?").replace("%1", url).into());
    }

    /// `handle_addsub`: asks, then adds the group and runs its first update.
    fn handle_addsub(&self, link: &str) {
        let Some((url, name)) = crate::import_files::addsub(link) else {
            return;
        };
        if url.is_empty() {
            return self.message(format!(
                "{}\n\n{}",
                tr("Add subscription"),
                tr("The link did not contain a subscription URL.")
            ));
        }
        if let Some(ui) = self.ui.upgrade() {
            let _ = ui.show();
        }
        let group_name = crate::import_files::subscription_name(&name, &url);
        let prompt = tr("Add this subscription?\n\nName: %1\nURL: %2")
            .replacen("%1", &group_name, 1)
            .replacen("%2", &url, 1);
        PENDING.with(|p| p.borrow_mut().1 = (group_name, url));
        if let Some(ui) = self.ui.upgrade() {
            ui.set_confirm_check(tr("Auto update").into());
            ui.set_confirm_checked(true);
        }
        self.confirm(
            &format!("{}\n\n{prompt}", tr("Add subscription")),
            "addsub_yes",
        );
    }

    /// `GroupService::Add` with the link's URL, then `RefreshGroup` with the import report.
    fn subscribe_to(&self, name: &str, url: &str, auto_update: bool) {
        let Some(db) = self.db() else { return };
        match db.add_subscription_group(name, url, auto_update, -1, false) {
            Ok(gid) => {
                self.reload_groups();
                self.refresh_groups(vec![gid], crate::subpost::Surface::Report);
            }
            Err(e) => self.log(e.to_string()),
        }
    }

    /// `GroupUpdater::ImportUrl`: the URL downloaded and its profiles imported into the current group.
    fn import_url(&self, url: String) {
        let Some(db) = self.db() else { return };
        let settings = crate::assemble::settings(&db);
        let identity = throne_model::subscription::resolve_identity(
            &settings,
            throne_sub::DEFAULT_USER_AGENT,
            throne_sub::device_details(&self.data_dir),
            None,
        );
        let gid = self.current_gid();
        let (db_path, weak) = (self.db_path.clone(), self.ui.clone());
        let state = crate::net::request_state();
        self.rt.spawn_blocking(move || {
            // `ImportUrl`: logged as a subscription named after the URL's host.
            let result = throne_sub::fetch_logged(
                &url,
                &throne_sub::url_host(&url),
                &identity,
                settings.net_insecure,
                throne_sub::request_route(&settings, false, state),
                &|line| crate::logbuf::show(&line),
            );
            let outcome = match result {
                Err(e) => Err(e),
                Ok(f) => throne_db::Database::open(&db_path)
                    .map_err(|e| e.to_string())
                    .and_then(|mut db| {
                        let body = String::from_utf8_lossy(&f.body).into_owned();
                        crate::import::import_text(&mut db, &body, gid).map_err(|e| e.to_string())
                    }),
            };
            let _ = weak.upgrade_in_event_loop(move |ui| {
                let text = match outcome {
                    Err(e) => Some(format!(
                        "{}\n\n{}",
                        tr("Import"),
                        tr("Failed to download: %1").replace("%1", &e)
                    )),
                    Ok(report) => import_summary(&report),
                };
                if let Some(text) = text {
                    ui.set_message(text.into());
                }
                ui.invoke_action("reload_profiles".into());
            });
        });
    }

    /// `importFromFiles`.
    pub(super) fn import_from_files(&self, paths: &[PathBuf]) {
        let read = crate::import_files::read(paths, &crate::qr_scan::decode_image);
        for line in read.logs.iter().chain(&read.problems) {
            self.log(line.clone());
        }
        for url in &read.urls {
            self.import_text(url);
        }
        for link in &read.deep_links {
            self.import_text(link);
        }
        if !read.batch.is_empty() && self.import_target_accepted(&tr("Throne")) {
            let Some(mut db) = self.db() else { return };
            let docs: Vec<(&str, &str)> = read
                .batch
                .iter()
                .map(|f| (f.text.as_str(), f.name.as_str()))
                .collect();
            match crate::import::import_documents(&mut db, &docs, self.current_gid()) {
                Ok(report) => {
                    if let Some(text) = import_summary(&report) {
                        self.message(text);
                    }
                }
                Err(e) => self.message(format!("Import failed: {e}")),
            }
            self.reload_profiles();
        }
        if !read.any && !read.problems.is_empty() {
            self.message(format!(
                "{}\n\n{}\n{}",
                tr("Throne"),
                tr("Nothing could be imported:"),
                read.problems.join("\n")
            ));
        }
    }

    /// The actions of this module; false for any other.
    pub(super) fn import_action(&self, name: &str) -> bool {
        match name {
            "url_import_group" => {
                let url = PENDING.with(|p| p.borrow().0.clone());
                if self.import_target_accepted(&tr("Throne")) {
                    self.import_url(url);
                }
            }
            "url_import_subscribe" => {
                let url = PENDING.with(|p| p.borrow().0.clone());
                let name = throne_sub::url_host(&url);
                self.subscribe_to(&name, &url, true);
            }
            // The URL as a link: an http(s) proxy profile.
            "url_import_proxy" => {
                let url = PENDING.with(|p| p.borrow().0.clone());
                if self.import_target_accepted(&tr("Throne")) {
                    self.import_parsed(&url);
                }
            }
            "addsub_yes" => {
                let (name, url) = PENDING.with(|p| p.borrow().1.clone());
                let auto = self.ui.upgrade().is_some_and(|ui| ui.get_confirm_checked());
                self.subscribe_to(&name, &url, auto);
            }
            // Debug builds: `import_files_debug:PATH|PATH` as Import from file with several files.
            a if cfg!(debug_assertions) && a.starts_with("import_files_debug:") => {
                let paths: Vec<PathBuf> = a["import_files_debug:".len()..]
                    .split('|')
                    .map(PathBuf::from)
                    .collect();
                self.import_from_files(&paths);
            }
            _ => return false,
        }
        true
    }
}

/// The import report's problems as a message, like `ShowImportReport`; `None` when all went well (the log
/// carries the count).
fn import_summary(report: &serde_json::Value) -> Option<String> {
    if let Some(message) = report.get("message").and_then(serde_json::Value::as_str) {
        return Some(format!("{}\n\n{message}", tr("Import")));
    }
    let failed = report["failed"].as_u64().unwrap_or(0);
    let warned = report["warned"].as_u64().unwrap_or(0);
    let imported = report["imported"].as_u64().unwrap_or(0);
    crate::logbuf::push(&format!(
        "[Import] {imported} profile(s) imported, {failed} failed, {warned} with warnings."
    ));
    None
}
