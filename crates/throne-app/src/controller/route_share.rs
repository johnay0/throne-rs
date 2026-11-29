//! The window's side of sharing and remote routing profiles, as Throne 1.4.5 has it: the `throne://route/`
//! and `throne://remoteroute/` deep links (`MainWindow::handle_import_route`, `handle_add_remote_routes`),
//! the Routing menu's "Download routing profile", and the Routing Profiles dialog's Clone, Import, Export
//! and Update (`DialogManageRoutes`). The work itself is in `crate::routes_remote` and
//! `throne_model::route_share`.

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use throne_db::Database;
use throne_model::route_edit::RouteDraft;
use throne_model::route_share::{self, ShareImport};

use super::{Ctx, EditTarget, push_log};
use crate::routes_remote::{self, ShareDb};

/// What a question waits on until it is answered.
#[derive(Default)]
struct Pending {
    /// The share input of an import being confirmed.
    share: String,
    /// The remote routing profiles of a remoteroute link being confirmed.
    remote: Vec<RouteDraft>,
    /// Set while the dialog's update runs; Update again cancels it.
    cancel: Option<Arc<AtomicBool>>,
}

thread_local! {
    static PENDING: RefCell<Pending> = RefCell::new(Pending::default());
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// `manageRoutesDnsNote`.
fn dns_note(route: &RouteDraft) -> Option<String> {
    let dns = route.dns.as_ref().filter(|_| route.custom_dns)?;
    Some(format!(
        "It uses its own DNS servers: remote {}, direct {}.",
        dns.remote_dns, dns.direct_dns
    ))
}

impl Ctx {
    fn share_db<'a>(&self, db: &'a Database) -> ShareDb<'a> {
        ShareDb::new(db, &self.db_path, self.current_gid().unwrap_or(-1))
    }

    /// `manageRoutesEndpointsNote`: `ProfilesRepo::AddProfile` files them under the group the window shows.
    fn endpoints_note(&self, db: &Database, count: i64) -> String {
        let group = self
            .current_gid()
            .and_then(|g| db.group(g).ok().flatten())
            .map(|g| g.name)
            .unwrap_or_default();
        format!("Its endpoints will be added as {count} new profile(s) to the group \"{group}\".")
    }

    /// The share input parsed without creating anything, counting the endpoint profiles it would create.
    fn share_preview(&self, db: &Database, text: &str) -> ShareImport {
        route_share::from_share_input(&self.share_db(db), text, false, true)
    }

    /// The share input parsed for keeps: its endpoint profiles are created when it has new ones.
    fn share_materialized(&self, db: &Database, text: &str, preview: ShareImport) -> ShareImport {
        if preview.new_endpoints <= 0 {
            return preview;
        }
        let out = route_share::from_share_input(&self.share_db(db), text, true, false);
        // FromShareInput adds the endpoint profiles itself, so the profile list is reloaded here.
        self.reload_profiles();
        out
    }

    /// `import_or_handle_deeplink` for routing profiles: `throne://route/…` and `throne://remoteroute/…`.
    /// Whether the text was one of them.
    pub(super) fn route_deep_link(&self, text: &str) -> bool {
        let text = text.trim();
        let lower = text.to_ascii_lowercase();
        if lower.starts_with("throne://remoteroute/") {
            self.add_remote_routes(text);
            return true;
        }
        if !lower.starts_with("throne://route/") {
            return false;
        }
        self.import_route_link(text);
        true
    }

    /// `MainWindow::handle_import_route`.
    fn import_route_link(&self, text: &str) {
        let Some(db) = self.db() else { return };
        let parsed = self.share_preview(&db, text);
        let Some(profile) = &parsed.profile else {
            return self.message(format!("The link could not be parsed:\n{}", parsed.fatal));
        };
        let name = if profile.name.trim().is_empty() {
            "Imported profile".to_owned()
        } else {
            profile.name.clone()
        };
        if parsed.new_endpoints > 0
            && let Some(refusal) = routes_remote::import_target_refusal(&db, self.current_gid())
        {
            return self.message(refusal);
        }
        let mut prompt = format!("Add this routing profile?\n\nName: {name}");
        if parsed.new_endpoints > 0 {
            prompt += &format!("\n\n{}", self.endpoints_note(&db, parsed.new_endpoints));
        }
        if !parsed.warnings.is_empty() {
            prompt += &format!("\n\nNote:\n{}", parsed.warnings.trim());
        }
        PENDING.with(|p| p.borrow_mut().share = text.to_owned());
        self.confirm(&prompt, "rshare:link_yes");
    }

    /// `handle_import_route` after Yes: `RouteService::Add`.
    fn import_route_link_accepted(&self) {
        let text = PENDING.with(|p| std::mem::take(&mut p.borrow_mut().share));
        let Some(db) = self.db() else { return };
        let preview = self.share_preview(&db, &text);
        let parsed = self.share_materialized(&db, &text, preview);
        let Some(mut profile) = parsed.profile else {
            return;
        };
        if profile.name.trim().is_empty() {
            profile.name = "Imported profile".into();
        }
        if db.add_route_draft(&mut profile).is_err() {
            self.log("Could not save the routing profile".into());
        }
        self.render_routes();
        self.refresh_labels();
    }

    /// `MainWindow::handle_add_remote_routes`: the profiles of a remoteroute link, asked about with an
    /// "Auto update" box, then added and fetched in the background.
    fn add_remote_routes(&self, text: &str) {
        let link = route_share::from_remote_routes_link(text);
        if link.profiles.is_empty() {
            return self.message(if link.error.is_empty() {
                "The link did not contain any valid remote routing profiles.".to_owned()
            } else {
                link.error
            });
        }
        let mut prompt = "Add these remote routing profiles?\n".to_owned();
        for (i, p) in link.profiles.iter().enumerate() {
            prompt += &format!("\n{}. {}", i + 1, p.remote_url);
        }
        PENDING.with(|p| p.borrow_mut().remote = link.profiles);
        self.confirm(&prompt, "rshare:remote_yes");
        if let Some(ui) = self.ui.upgrade() {
            ui.set_confirm_check("Auto update".into());
            ui.set_confirm_checked(true);
        }
    }

    /// The remote profiles asked about saved (with `auto_update` when `auto`); their ids.
    fn add_pending_remote(&self, auto: Option<bool>) -> Vec<i64> {
        let profiles = PENDING.with(|p| std::mem::take(&mut p.borrow_mut().remote));
        let Some(db) = self.db() else {
            return Vec::new();
        };
        let mut ids = Vec::new();
        for mut p in profiles {
            if let Some(auto) = auto {
                p.auto_update = auto;
            }
            match db.add_route_draft(&mut p) {
                Ok(id) => ids.push(id),
                Err(e) => self.log(format!(
                    "Remote routing profile {} failed: {e}",
                    p.remote_url
                )),
            }
        }
        self.render_routes();
        ids
    }

    /// `handle_add_remote_routes` after OK.
    fn add_remote_routes_accepted(&self) {
        let auto = self.ui.upgrade().is_none_or(|ui| {
            ui.set_confirm_check("".into());
            ui.get_confirm_checked()
        });
        let ids = self.add_pending_remote(Some(auto));
        if ids.is_empty() {
            return;
        }
        let (db_path, weak) = (self.db_path.clone(), self.ui.clone());
        let running = self.rt.block_on(self.engine.running_profile());
        self.rt.spawn_blocking(move || {
            let batch = routes_remote::fetch_added(&db_path, &ids, running);
            let _ = weak.upgrade_in_event_loop(move |ui| {
                for line in batch.log {
                    push_log(&ui, line);
                }
                ui.invoke_action(
                    if batch.restart {
                        "rshare:restart"
                    } else {
                        "rshare:changed"
                    }
                    .into(),
                );
            });
        });
    }

    /// The Routing menu's "Download routing profile": `Profile_<country>` of throneproj/routeprofiles
    /// through the rule-set mirror, then the remoteroute link it holds.
    fn download_route(&self, country: &str) {
        let (db_path, weak, country) = (self.db_path.clone(), self.ui.clone(), country.to_owned());
        self.rt.spawn_blocking(move || {
            let result = routes_remote::download(&db_path, &country);
            let _ = weak.upgrade_in_event_loop(move |ui| match result {
                Ok(body) => ui.invoke_action(format!("rshare:downloaded:{body}").into()),
                Err(e) => ui.set_message(e.into()),
            });
        });
    }

    /// The Routing Profiles dialog's buttons beyond use, edit, delete and new.
    pub(super) fn routes_share_clicked(&self, what: &str, id: i64) {
        match what {
            "clone" => self.clone_route(id),
            "export" => self.export_route(id),
            "import" => self.import_from_clipboard(),
            "update" => self.update_routes(Some(id)),
            "update_all" => self.update_routes(None),
            _ => {}
        }
    }

    /// `on_clone_route_clicked`: the clone is the user's own, so the subscription keeps updating only the
    /// original. throne-rs saves it at once, as its other list buttons do.
    fn clone_route(&self, id: i64) {
        let Some(db) = self.db() else { return };
        let Some(mut copy) = db.route_draft(id).ok().flatten() else {
            return;
        };
        copy.name += " clone";
        copy.id = -1;
        copy.source_gid = -1;
        if let Err(e) = db.add_route_draft(&mut copy) {
            return self.message(e.to_string());
        }
        self.render_routes();
    }

    /// `on_export_route_clicked`: the share link to the clipboard.
    fn export_route(&self, id: i64) {
        let Some(db) = self.db() else { return };
        let Some(route) = db.route_draft(id).ok().flatten() else {
            return;
        };
        let (link, warnings) = route_share::to_share_link(&self.share_db(&db), &route);
        if let Err(e) = arboard::Clipboard::new().and_then(|mut c| c.set_text(link)) {
            return self.message(format!("Could not set the clipboard: {e}"));
        }
        if warnings.is_empty() {
            self.message("Copied!");
        } else {
            self.message(format!("Exported with warnings\n\n{}", warnings.trim()));
        }
    }

    /// `tryImportRemoteRoutesLink`: whether the text was a remoteroute link (the question then asked).
    fn dialog_remote_link(&self, text: &str) -> bool {
        let link = route_share::from_remote_routes_link(text);
        if !link.was_link {
            return false;
        }
        if link.profiles.is_empty() {
            self.message(if link.error.is_empty() {
                "No valid remote routing profiles in the link.".to_owned()
            } else {
                link.error
            });
            return true;
        }
        let mut prompt = "Add these remote routing profiles?\n".to_owned();
        for (i, p) in link.profiles.iter().enumerate() {
            let auto = if p.auto_update { "On" } else { "Off" };
            prompt += &format!("\n{}. {}  (auto update: {auto})", i + 1, p.remote_url);
        }
        PENDING.with(|p| p.borrow_mut().remote = link.profiles);
        self.confirm(&prompt, "rshare:dialog_remote_yes");
        true
    }

    /// `on_import_route_clicked`: the clipboard first, else the paste box.
    fn import_from_clipboard(&self) {
        let clip = arboard::Clipboard::new()
            .and_then(|mut c| c.get_text())
            .unwrap_or_default()
            .trim()
            .to_owned();
        if self.dialog_remote_link(&clip) {
            return;
        }
        if !clip.is_empty()
            && let Some(db) = self.db()
        {
            let parsed = self.share_preview(&db, &clip);
            if let Some(profile) = &parsed.profile {
                if parsed.new_endpoints > 0
                    && let Some(refusal) =
                        routes_remote::import_target_refusal(&db, self.current_gid())
                {
                    return self.message(refusal);
                }
                let what = if parsed.was_old_array {
                    "a routing rule list".to_owned()
                } else {
                    format!("routing profile \"{}\"", profile.name)
                };
                let mut prompt = format!("Import {what} from the clipboard?");
                if let Some(note) = dns_note(profile) {
                    prompt += &format!("\n\n{note}");
                }
                if parsed.new_endpoints > 0 {
                    prompt += &format!("\n\n{}", self.endpoints_note(&db, parsed.new_endpoints));
                }
                if !parsed.warnings.is_empty() {
                    prompt += &format!("\n\nNote:\n{}", parsed.warnings.trim());
                }
                PENDING.with(|p| p.borrow_mut().share = clip);
                return self.confirm(&prompt, "rshare:clip_yes");
            }
        }
        self.prompt(
            "import_route",
            "Import Routing Profile",
            "Paste a Throne route link, a remoteRoute link, a base64 blob, or a JSON rule array",
            "",
        );
    }

    /// The clipboard import after Yes.
    fn import_clipboard_accepted(&self) {
        let text = PENDING.with(|p| std::mem::take(&mut p.borrow_mut().share));
        let Some(db) = self.db() else { return };
        let preview = self.share_preview(&db, &text);
        let parsed = self.share_materialized(&db, &text, preview);
        if let Some(profile) = parsed.profile {
            self.apply_imported(&db, profile, parsed.was_old_array);
        }
    }

    /// The paste box's OK.
    pub(super) fn import_route_text(&self, text: &str) {
        if self.dialog_remote_link(text) {
            return;
        }
        let Some(db) = self.db() else { return };
        let mut parsed = self.share_preview(&db, text);
        if parsed.profile.is_none() {
            return self.message(format!(
                "Could not import this routing profile:\n{}",
                parsed.fatal
            ));
        }
        if parsed.new_endpoints > 0 {
            if let Some(refusal) = routes_remote::import_target_refusal(&db, self.current_gid()) {
                return self.message(refusal);
            }
            parsed = self.share_materialized(&db, text, parsed);
        }
        let Some(profile) = parsed.profile else {
            return;
        };
        let mut warnings = parsed.warnings;
        if let Some(note) = dns_note(&profile) {
            warnings.insert_str(0, &format!("{note}\n"));
        }
        let was_old_array = parsed.was_old_array;
        self.apply_imported(&db, profile, was_old_array);
        if !warnings.is_empty() {
            self.message(format!("Imported with warnings\n\n{}", warnings.trim()));
        }
    }

    /// `applyImportedProfile`: an old rule array carries no name or default outbound, so it opens in the
    /// editor; a profile is added and chosen.
    fn apply_imported(&self, db: &Database, profile: RouteDraft, was_old_array: bool) {
        if was_old_array {
            let env = crate::headless::RouteEnv::new(db, &self.db_path);
            let detail = throne_model::route_edit::detail_json(&env, &profile);
            let body = serde_json::json!({
                "name": "",
                "kind": "rules",
                "default_outbound": -1,
                "rules": detail.get("rules").cloned().unwrap_or_default(),
            });
            return self.open_json_editor(
                EditTarget::NewRoute,
                "New routing profile".into(),
                &body,
            );
        }
        let mut profile = profile;
        if let Err(e) = db.add_route_draft(&mut profile) {
            return self.message(e.to_string());
        }
        self.action(&format!("tray_route:{}", profile.id));
    }

    /// `on_update_route_clicked`: the one remote profile, or every remote profile with a URL; while an
    /// update runs, Update cancels it.
    fn update_routes(&self, id: Option<i64>) {
        if let Some(cancel) = PENDING.with(|p| p.borrow().cancel.clone()) {
            cancel.store(true, Ordering::SeqCst);
            if let Some(ui) = self.ui.upgrade() {
                ui.set_routes_update_text("Cancelling...".into());
            }
            return;
        }
        let Some(db) = self.db() else { return };
        let ids: Vec<i64> = match id {
            Some(id) => vec![id],
            None => db
                .route_profile_ids_in_order()
                .unwrap_or_default()
                .into_iter()
                .filter(|id| {
                    db.route_draft(*id)
                        .ok()
                        .flatten()
                        .is_some_and(|p| p.is_remote && !p.remote_url.trim().is_empty())
                })
                .collect(),
        };
        if ids.is_empty() {
            return self.message("There are no remote routing profiles to update.");
        }
        self.run_route_updates(ids);
    }

    /// `DialogManageRoutes::updateRemoteProfiles`.
    fn run_route_updates(&self, ids: Vec<i64>) {
        let cancel = Arc::new(AtomicBool::new(false));
        PENDING.with(|p| p.borrow_mut().cancel = Some(cancel.clone()));
        let total = ids.len();
        let progress_text = move |current: usize| {
            if total <= 1 {
                "Updating...".to_owned()
            } else {
                format!("Updating ({current} / {total})")
            }
        };
        if let Some(ui) = self.ui.upgrade() {
            ui.set_routes_update_text(progress_text(1).into());
        }
        let (db_path, weak) = (self.db_path.clone(), self.ui.clone());
        let running = self.rt.block_on(self.engine.running_profile());
        self.rt.spawn_blocking(move || {
            let progress = |n: usize| {
                let (text, cancel) = (progress_text(n), cancel.clone());
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    if !cancel.load(Ordering::SeqCst) {
                        ui.set_routes_update_text(text.into());
                    }
                });
            };
            let batch = routes_remote::update_selected(&db_path, &ids, running, &cancel, progress);
            let cancelled = cancel.load(Ordering::SeqCst);
            let ok = batch.updated;
            let note = if batch.warned.is_empty() {
                String::new()
            } else {
                format!(
                    "\n\n{} profile(s) were updated with warnings; see the details.",
                    batch.warned.len()
                )
            };
            let mut text = if cancelled {
                format!(
                    "Cancelled: updated {ok} of {total}, {} failed.{note}",
                    batch.failures.len()
                )
            } else if batch.failures.is_empty() {
                format!("Updated {ok} remote routing profile(s).{note}")
            } else {
                format!(
                    "Updated {ok}, failed {}:\n{}{note}",
                    batch.failures.len(),
                    batch.failures.join("\n")
                )
            };
            if !batch.warned.is_empty() {
                text += &format!("\n\n{}", batch.warned.join("\n\n"));
            }
            let restart = batch.restart;
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.set_routes_update_text("".into());
                ui.set_message(text.into());
                ui.invoke_action("rshare:update_done".into());
                if restart {
                    ui.invoke_action("rshare:restart".into());
                }
            });
        });
    }

    /// `rshare:` actions: answers to the questions above and the workers' results.
    pub(super) fn route_share_action(&self, what: &str) {
        // An answer closes its question (already closed when it came from the Yes button).
        if what.ends_with("_yes")
            && let Some(ui) = self.ui.upgrade()
        {
            ui.set_confirm_text("".into());
        }
        match what {
            "link_yes" => self.import_route_link_accepted(),
            "remote_yes" => self.add_remote_routes_accepted(),
            "clip_yes" => self.import_clipboard_accepted(),
            "dialog_remote_yes" => {
                let ids = self.add_pending_remote(None);
                if !ids.is_empty() {
                    self.run_route_updates(ids);
                }
            }
            "update_done" => {
                PENDING.with(|p| p.borrow_mut().cancel = None);
                self.render_routes();
                self.refresh_labels();
            }
            // `armRoutingRestart`: a changed routing profile in use.
            "restart" => {
                if self.rt.block_on(self.engine.running_profile()).is_some() {
                    self.set_restart_reasons(vec!["Routing"]);
                }
                self.render_routes();
                self.refresh_labels();
            }
            "changed" => {
                self.render_routes();
                self.refresh_labels();
            }
            // `PeriodicRunner`'s "routing profiles" job.
            "auto_update" => {
                let Some(db) = self.db() else { return };
                if !routes_remote::auto_update_due(&db, now()) {
                    return;
                }
                self.log("Auto-update: running routing profiles".into());
                let (db_path, weak) = (self.db_path.clone(), self.ui.clone());
                let running = self.rt.block_on(self.engine.running_profile());
                self.rt.spawn_blocking(move || {
                    let editing = || crate::subpost::routes_being_edited(&weak);
                    let batch = routes_remote::update_all(&db_path, true, running, &editing);
                    let _ = weak.upgrade_in_event_loop(move |ui| {
                        for line in batch.log {
                            push_log(&ui, line);
                        }
                        ui.invoke_action(
                            if batch.restart {
                                "rshare:restart"
                            } else {
                                "rshare:changed"
                            }
                            .into(),
                        );
                    });
                });
            }
            w if w.starts_with("download:") => self.download_route(&w["download:".len()..]),
            w if w.starts_with("downloaded:") => self.add_remote_routes(&w["downloaded:".len()..]),
            _ => {}
        }
    }
}
