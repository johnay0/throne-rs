//! Remote and shared routing profiles against the database and the network: Throne 1.4.5's
//! `RouteUpdate::UpdateProfile`, `ImportSubscriptionRoute` and `UI_update_all_remote_routes`
//! (`src/configs/sub/RouteUpdater.cpp`), the routing-profile auto update the `PeriodicRunner` schedules
//! (`EngineHost::registerPeriodicJobs`), and the routing-profile download of the Routing menu
//! (`mainwindow_menus.cpp`). The window's dialogs around them live in `controller/route_share.rs`.

use std::path::Path;

use throne_db::Database;
use throne_model::route_edit::{RouteDraft, RouteEnv};
use throne_model::route_remote;
use throne_model::route_share::{self, ShareEnv};
use throne_model::{Profile, RouteDns};

/// The routing-profile code's view of the database, filing new endpoint profiles under group `gid`.
pub(crate) struct ShareDb<'a> {
    env: crate::headless::RouteEnv<'a>,
    db: &'a Database,
    gid: i64,
}

impl<'a> ShareDb<'a> {
    pub(crate) fn new(db: &'a Database, db_path: &Path, gid: i64) -> Self {
        Self {
            env: crate::headless::RouteEnv::new(db, db_path),
            db,
            gid,
        }
    }
}

impl RouteEnv for ShareDb<'_> {
    fn profile(&self, id: i64) -> Option<Profile> {
        self.env.profile(id)
    }
    fn known_rule_set(&self, name: &str) -> bool {
        self.env.known_rule_set(name)
    }
    fn known_spelling(&self, attr: &str, value: &str) -> String {
        self.env.known_spelling(attr, value)
    }
    fn global_dns(&self) -> RouteDns {
        self.env.global_dns()
    }
    fn dns_list_problem(&self, text: &str) -> String {
        self.env.dns_list_problem(text)
    }
}

impl ShareEnv for ShareDb<'_> {
    fn profile_id_by_name(&self, name: &str) -> Option<i64> {
        // `SELECT id FROM profiles WHERE name = ? LIMIT 1`: the first stored row.
        self.db
            .all_profiles()
            .ok()?
            .into_iter()
            .find(|p| p.name() == name)
            .map(|p| p.id)
    }

    fn profiles_of_type(&self, kind: &str) -> Vec<Profile> {
        self.db
            .all_profiles()
            .unwrap_or_default()
            .into_iter()
            .filter(|p| p.kind() == kind)
            .collect()
    }

    fn add_profile(&self, mut profile: Profile) -> Option<i64> {
        profile.gid = self.gid;
        self.db.insert_profile(&mut profile).ok()
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// `ImportService::CheckTarget` with `ImportTargetRefusalText`: why profiles cannot be filed under `gid`.
pub(crate) fn import_target_refusal(db: &Database, gid: Option<i64>) -> Option<&'static str> {
    let group = gid.and_then(|g| db.group(g).ok().flatten());
    match group {
        None => Some("This group no longer exists."),
        Some(g) if g.archive => {
            Some("This group is archived. Select another group, then import again.")
        }
        Some(g) if !g.url.is_empty() => Some(
            "This group is a subscription: its next update removes profiles imported into it. Select another group, then import again.",
        ),
        Some(_) => None,
    }
}

/// `Configs::RunningRouteId()`: the routing profile the running profile was started with, `None` when
/// nothing runs.
pub(crate) fn running_route_id(db: &Database, running: Option<i64>) -> Option<i64> {
    let id = running?;
    let current = crate::assemble::settings(db).current_route_id;
    let group_route = db
        .profile(id)
        .ok()
        .flatten()
        .and_then(|p| db.group(p.gid).ok().flatten())
        .map(|g| g.route_id)
        .filter(|r| *r >= 0 && db.has_route_profile(*r).unwrap_or(false));
    Some(group_route.unwrap_or(current))
}

/// `NetworkRequestHelper::HttpGet` of a remote routing profile, through the rule-set mirror for GitHub.
fn http_get(db: &Database, url: &str) -> Result<Vec<u8>, String> {
    let settings = crate::assemble::settings(db);
    let url = throne_config::jsdelivr_link(url, settings.ruleset_mirror);
    throne_sub::http_get_via(
        &url,
        &[],
        16 * 1024 * 1024,
        &crate::net::user_agent(&settings),
        settings.net_insecure,
        crate::net::route(&settings, false),
    )
    .map(|(_, _, body)| body)
}

/// `RouteUpdate::UpdateProfile`: blocks on the network. The fetched rules replace the remote ones; the
/// warnings on success.
pub(crate) fn update_profile(
    db: &Database,
    db_path: &Path,
    profile: &mut RouteDraft,
) -> Result<String, String> {
    if !profile.is_remote {
        return Err("not a remote routing profile".into());
    }
    let url = profile.remote_url.trim().to_owned();
    if url.is_empty() {
        return Err("remote URL is empty".into());
    }
    let body = http_get(db, &url)?;
    let env = ShareDb::new(db, db_path, -1);
    // Unmaterialized: a remote URL must never create server profiles here.
    let parsed = route_share::from_share_input(&env, &String::from_utf8_lossy(&body), false, false);
    let Some(fetched) = parsed.profile else {
        return Err(if parsed.fatal.is_empty() {
            "could not parse a routing profile from the response".into()
        } else {
            parsed.fatal
        });
    };
    if fetched.is_raw {
        return Err("the remote content is a raw routing profile, which is not supported for remote profiles yet".into());
    }
    route_remote::replace_rules(&env, profile, &fetched);
    if profile.name.trim().is_empty() && !fetched.name.trim().is_empty() {
        profile.name = fetched.name.clone();
    }
    profile.remote_last_update = now();
    Ok(parsed.warnings)
}

/// What a batch of remote updates did.
#[derive(Debug, Default)]
pub(crate) struct UpdateBatch {
    pub log: Vec<String>,
    /// A changed profile is the running one (`armRoutingRestart`).
    pub restart: bool,
    pub updated: usize,
    pub failures: Vec<String>,
    /// "name:\nwarnings" for each profile updated with warnings.
    pub warned: Vec<String>,
}

/// Saves a fetched copy unless the stored profile changed or went away meanwhile (that change wins);
/// whether it was saved and whether its routing changed.
fn commit(
    db: &Database,
    db_path: &Path,
    original: &RouteDraft,
    fetched: &RouteDraft,
) -> (bool, bool) {
    if db.route_draft(original.id).ok().flatten().as_ref() != Some(original) {
        return (false, false);
    }
    let env = ShareDb::new(db, db_path, -1);
    let changed = route_remote::route_fingerprint(&env, fetched)
        != route_remote::route_fingerprint(&env, original);
    (db.save_route_draft(fetched).is_ok(), changed)
}

/// `UI_update_all_remote_routes`: every remote routing profile with a URL (only those set to auto update
/// when `only_allowed`), fetched one after the other and saved; `running` is the running profile. `editing`
/// says whether the window has the routing profiles open for editing (`IsBeingEdited`), which refuses the save.
pub(crate) fn update_all(
    db_path: &Path,
    only_allowed: bool,
    running: Option<i64>,
    editing: &dyn Fn() -> bool,
) -> UpdateBatch {
    let mut batch = UpdateBatch::default();
    let Ok(db) = Database::open(db_path) else {
        return batch;
    };
    let originals: Vec<RouteDraft> = db
        .route_profile_ids_in_order()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|id| db.route_draft(id).ok().flatten())
        .filter(|p| p.is_remote && !p.remote_url.trim().is_empty())
        .filter(|p| !only_allowed || p.auto_update)
        .collect();
    let running_route = running_route_id(&db, running);
    for original in &originals {
        let mut copy = original.clone();
        batch.log.push(format!(
            ">>>>>>>> Updating remote routing profile: {}",
            copy.name
        ));
        let warnings = match update_profile(&db, db_path, &mut copy) {
            Ok(w) => w,
            Err(e) => {
                batch.failures.push(format!("{}: {e}", copy.name));
                batch.log.push(format!(
                    "<<<<<<<< Remote routing profile {} failed: {e}",
                    copy.name
                ));
                continue;
            }
        };
        if db.route_draft(original.id).ok().flatten().as_ref() == Some(original) && editing() {
            let e = "the routing profiles are open for editing";
            batch.failures.push(format!("{}: {e}", copy.name));
            batch.log.push(format!(
                "<<<<<<<< Remote routing profile {} failed: {e}",
                copy.name
            ));
            continue;
        }
        let (saved, changed) = commit(&db, db_path, original, &copy);
        if !saved {
            continue;
        }
        batch.updated += 1;
        batch.restart |= changed && running_route == Some(copy.id);
        let mut line = format!("<<<<<<<< Remote routing profile updated: {}", copy.name);
        if !warnings.is_empty() {
            line += &format!("\n{warnings}");
        }
        batch.log.push(line);
    }
    batch.log.push(format!(
        "Remote routing profiles: {} updated, {} failed",
        batch.updated,
        batch.failures.len()
    ));
    batch
}

/// `DialogManageRoutes::updateRemoteProfiles`' worker: the given profiles, saved as they arrive, stopping
/// early once `cancel` is set; `progress(n)` before the n-th (1-based).
pub(crate) fn update_selected(
    db_path: &Path,
    ids: &[i64],
    running: Option<i64>,
    cancel: &std::sync::atomic::AtomicBool,
    progress: impl Fn(usize),
) -> UpdateBatch {
    let mut batch = UpdateBatch::default();
    let Ok(db) = Database::open(db_path) else {
        return batch;
    };
    let running_route = running_route_id(&db, running);
    for (i, id) in ids.iter().enumerate() {
        if cancel.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }
        progress(i + 1);
        let Some(original) = db.route_draft(*id).ok().flatten() else {
            continue;
        };
        let mut copy = original.clone();
        match update_profile(&db, db_path, &mut copy) {
            Err(e) => batch.failures.push(format!("{}: {e}", copy.name)),
            Ok(warnings) => {
                let (saved, changed) = commit(&db, db_path, &original, &copy);
                if saved {
                    batch.updated += 1;
                    batch.restart |= changed && running_route == Some(copy.id);
                }
                if !warnings.trim().is_empty() {
                    batch
                        .warned
                        .push(format!("{}:\n{}", copy.name, warnings.trim()));
                }
            }
        }
    }
    batch
}

/// `handle_add_remote_routes`' worker: each newly added remote profile fetched and saved
/// (`commitRemoteRouteUpdate`), then "Added remote routing profiles: N of M fetched".
pub(crate) fn fetch_added(db_path: &Path, ids: &[i64], running: Option<i64>) -> UpdateBatch {
    let mut batch = UpdateBatch::default();
    let Ok(db) = Database::open(db_path) else {
        return batch;
    };
    let running_route = running_route_id(&db, running);
    let mut ok = 0;
    for id in ids {
        let Some(mut route) = db.route_draft(*id).ok().flatten() else {
            continue;
        };
        let url = route.remote_url.clone();
        match update_profile(&db, db_path, &mut route) {
            Ok(_) => {
                ok += 1;
                // `RouteService::Save`: an upsert would bring back a route deleted meanwhile.
                if !db.has_route_profile(route.id).unwrap_or(false) {
                    batch.log.push(format!("Remote routing profile {url} failed: The routing profile was deleted meanwhile"));
                } else if let Err(e) =
                    throne_db::health::notify("save_route_draft", db.save_route_draft(&route))
                {
                    batch
                        .log
                        .push(format!("Remote routing profile {url} failed: {e}"));
                } else {
                    batch.updated += 1;
                    batch.restart |= running_route == Some(route.id);
                }
            }
            Err(e) => batch
                .log
                .push(format!("Remote routing profile {url} failed: {e}")),
        }
    }
    batch.log.push(format!(
        "Added remote routing profiles: {ok} of {} fetched",
        ids.len()
    ));
    batch
}

/// The `PeriodicRunner` job "routing profiles": due when `route_auto_update` (minutes, under 30 off) has
/// passed since `route_auto_update_last`, which is then recorded before the run.
pub(crate) fn auto_update_due(db: &Database, now: i64) -> bool {
    let int = |key: &str, default: i64| {
        db.setting(key)
            .ok()
            .flatten()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .unwrap_or(default)
    };
    let minutes = int("route_auto_update", -1440);
    if minutes < 30 {
        return false;
    }
    let last = int("route_auto_update_last", 0);
    if last > 0 && now - last < minutes * 60 {
        return false;
    }
    let _ = db.set_setting("route_auto_update_last", &now.to_string());
    true
}

/// `RouteUpdate::ImportSubscriptionRoute` after a refresh that hands back the subscription's routing
/// profile: creates or refreshes the group's own routing profile, logging into the outcome. Whether the
/// running profile needs a routing restart. `editing`: the window has the routing profiles open for editing
/// (`IsBeingEdited(EditTarget::Routes)`), which leaves them alone.
pub(crate) fn import_subscription_route(
    db: &Database,
    db_path: &Path,
    outcome: &mut throne_sub::UpdateOutcome,
    running: Option<i64>,
    editing: bool,
) -> bool {
    let Some(value) = outcome.routing.take() else {
        return false;
    };
    let gid = outcome.gid;
    let env = ShareDb::new(db, db_path, -1);
    let parsed = route_remote::parse_subscription_route(&env, &value);
    if parsed.profile.is_none() && parsed.error.is_empty() {
        return false;
    }
    let Some(group) = db.group(gid).ok().flatten().filter(|g| g.import_sub_route) else {
        return false;
    };
    let Some(fetched) = parsed.profile else {
        outcome.log.push(format!(
            "[Routing] {}: the routing profile the subscription provides was ignored: {}",
            group.name, parsed.error
        ));
        return false;
    };
    if editing {
        outcome.log.push(format!(
            "[Routing] {}: the routing profile the subscription provides was not applied, the routing profiles are open for editing.",
            group.name
        ));
        return false;
    }
    let counts = if parsed.dropped > 0 {
        format!("{} entries, {} skipped", parsed.imported, parsed.dropped)
    } else {
        format!("{} entries", parsed.imported)
    };
    let running_route = running_route_id(db, running);
    let current = db
        .route_ids_owned_by(gid)
        .unwrap_or_default()
        .first()
        .and_then(|id| db.route_draft(*id).ok().flatten());
    let Some(current) = current else {
        let mut created = fetched;
        created.id = -1;
        created.source_gid = gid;
        for rule in &mut created.rules {
            rule.remote = true;
        }
        if created.name.is_empty() {
            created.name = format!("{} routing", group.name);
        }
        if db.add_route_draft(&mut created).is_err() {
            return false;
        }
        if group.route_id < 0 || !db.has_route_profile(group.route_id).unwrap_or(false) {
            let _ = db.set_group_routing(
                gid,
                created.id,
                group.front_proxy_id,
                group.landing_proxy_id,
            );
        }
        outcome.log.push(format!(
            "[Routing] {}: created the routing profile \"{}\" from the subscription ({counts})",
            group.name, created.name
        ));
        // `startedInGroup(gid) && RouteIdFor(gid) != RunningRouteId()`.
        let started_here = running
            .and_then(|id| db.profile(id).ok().flatten())
            .is_some_and(|p| p.gid == gid);
        return started_here
            && running_route.is_some()
            && running_route != running_route_id(db, running);
    };
    let mut updated = current.clone();
    route_remote::replace_rules(&env, &mut updated, &fetched);
    if route_remote::route_fingerprint(&env, &updated)
        == route_remote::route_fingerprint(&env, &current)
    {
        return false;
    }
    if db.save_route_draft(&updated).is_err() {
        return false;
    }
    outcome.log.push(format!(
        "[Routing] {}: updated the routing profile \"{}\" from the subscription ({counts})",
        group.name, updated.name
    ));
    running_route == Some(updated.id)
}

/// `Profile_<country>` of throneproj/routeprofiles, the Routing menu's "Download routing profile".
pub(crate) fn download_url(country: &str) -> String {
    format!("https://raw.githubusercontent.com/throneproj/routeprofiles/profile/Profile_{country}")
}

/// The download of "Download routing profile": the body, or "Requesting profile error: …".
pub(crate) fn download(db_path: &Path, country: &str) -> Result<String, String> {
    let db = Database::open(db_path).map_err(|e| e.to_string())?;
    http_get(&db, &download_url(country))
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .map_err(|e| format!("Requesting profile error: {e}"))
}
