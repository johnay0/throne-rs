//! Subscription groups: download, parse and reconcile into the group, as Throne 1.4.5's
//! `Subscription::GroupUpdater` (`src/configs/sub/GroupUpdater.cpp`) does for one refresh.
//!
//! Not ported yet, and reported instead of silently skipped: the post-update URL test (and the removal of
//! unavailable profiles and latency sort that follow it), removal of invalid profiles,
//! the exit-country IP test, and keeping a sorted group sorted. The subscription's routing profile is
//! handed back in [`UpdateOutcome::routing`] for the caller to import.

mod device;
mod fetch;

use std::collections::{HashMap, HashSet};
use std::path::Path;

use throne_db::Database;
use throne_model::subscription::{
    ContentIndex, ImportFilter, NewEntry, OldEntry, Verdict, content_key, display_type_and_name,
    identity_key, reconcile, resolve_identity,
};
use throne_model::{Profile, Settings, parse_subscription};

pub use device::device_details;
pub use fetch::{FetchOptions, Fetched, MixedProxy, fetch, http_get, url_host};

/// The User-Agent Throne 1.4.5 sends by default (`SettingsRepo::GetUserAgent`): throne-rs 1.0.0 stands
/// in for 1.4.5, and panels pick their response format by this string.
pub const DEFAULT_USER_AGENT: &str = "Throne/1.4.5";

/// `UpdateOutcome::Failure`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    NoGroup,
    Fetch,
    Empty,
    Database,
    /// throne-rs only: the subscription holds something 1.4.5 imports that throne-rs cannot yet.
    NotPorted,
}

/// A refresh's result (`UpdateOutcome`).
#[derive(Debug, Clone, Default)]
pub struct UpdateOutcome {
    pub gid: i64,
    pub failure: Option<Failure>,
    pub error: String,
    pub added: usize,
    pub updated: usize,
    pub removed: usize,
    pub kept: usize,
    /// The change list and notes, as 1.4.5 logs them.
    pub log: Vec<String>,
    /// Entries refused while parsing: (source, reason).
    pub failed: Vec<(String, String)>,
    /// `ImportReport`: the parse's grouped diagnostics (refused items, warnings).
    pub report: throne_model::diag::report::ImportReport,
    /// Profile types whose import diagnostics throne-rs does not port (the report may lack their issues).
    pub diagnostics_unported: Vec<String>,
    /// `RouteUpdate::ImportSubscriptionRoute`'s input when the group imports the subscription's routing
    /// profile and the refresh succeeded: the `routing` header, else the link shipped in the body.
    pub routing: Option<String>,
}

impl UpdateOutcome {
    pub fn ok(&self) -> bool {
        self.failure.is_none()
    }

    fn fail(gid: i64, failure: Failure, error: impl Into<String>) -> Self {
        Self {
            gid,
            failure: Some(failure),
            error: error.into(),
            ..Default::default()
        }
    }
}

/// What a refresh needs besides the database.
pub struct Context<'a> {
    pub settings: &'a Settings,
    /// Holds the generated device ID where the system has none.
    pub config_dir: &'a Path,
    /// The running profile's mixed inbound, when one runs.
    pub mixed_proxy: Option<MixedProxy>,
    /// The id of the running profile, which a refresh never deletes.
    pub running_profile: Option<i64>,
    /// Epoch seconds.
    pub now: i64,
}

/// `RequestUsesMixedInbound`: whether downloads go through the running profile, or cannot be made.
fn route_download(ctx: &Context<'_>) -> Result<Option<MixedProxy>, String> {
    if !ctx.settings.net_use_proxy {
        return Ok(None);
    }
    match &ctx.mixed_proxy {
        Some(p) => Ok(Some(p.clone())),
        None => Err("Request with proxy but no profile started.".into()),
    }
}

/// `GroupService::Add` with a URL, then (when `update`) the first refresh.
pub fn subscribe(
    db: &mut Database,
    ctx: &Context<'_>,
    name: &str,
    url: &str,
    auto_update: bool,
    update: bool,
) -> Result<(i64, Option<UpdateOutcome>), String> {
    let name = name.trim();
    let url = url.trim();
    if name.is_empty() {
        return Err("The group needs a name".into());
    }
    if !(url.starts_with("http://") || url.starts_with("https://")) || url_host(url).is_empty() {
        return Err("The subscription URL must be an http or https URL".into());
    }
    let gid = db
        .add_subscription_group(name, url, auto_update, -1, false)
        .map_err(|e| e.to_string())?;
    let outcome = update.then(|| refresh(db, ctx, gid));
    Ok((gid, outcome))
}

/// `GroupUpdater::refresh` for one group.
pub fn refresh(db: &mut Database, ctx: &Context<'_>, gid: i64) -> UpdateOutcome {
    let mut outcome = refresh_group(db, ctx, gid);
    // `ClearHopReferences`: groups that chained a removed profile.
    outcome.log.extend(db.take_hop_log());
    outcome
}

fn refresh_group(db: &mut Database, ctx: &Context<'_>, gid: i64) -> UpdateOutcome {
    let group = match db.group(gid) {
        Ok(Some(g)) => g,
        Ok(None) => {
            return UpdateOutcome::fail(
                gid,
                Failure::NoGroup,
                format!("Group {gid} does not exist."),
            );
        }
        Err(e) => return UpdateOutcome::fail(gid, Failure::Database, e.to_string()),
    };
    if group.archive {
        return UpdateOutcome::fail(gid, Failure::NoGroup, "The group is archived.");
    }
    if group.url.trim().is_empty() {
        return UpdateOutcome::fail(gid, Failure::NoGroup, "The group has no subscription");
    }
    let identity = resolve_identity(
        ctx.settings,
        DEFAULT_USER_AGENT,
        device_details(ctx.config_dir),
        Some(&group.sub_options),
    );
    let proxy = match route_download(ctx) {
        Ok(p) => p,
        Err(e) => {
            return UpdateOutcome::fail(
                gid,
                Failure::Fetch,
                format!("Failed to download the subscription: {e}"),
            );
        }
    };
    let options = FetchOptions {
        insecure: ctx.settings.net_insecure,
        proxy,
    };
    let fetched = match fetch(group.url.trim(), &identity, &options) {
        Ok(f) => f,
        Err(e) => {
            return UpdateOutcome::fail(
                gid,
                Failure::Fetch,
                format!("Failed to download the subscription: {e}"),
            );
        }
    };
    let mut outcome = UpdateOutcome {
        gid,
        ..Default::default()
    };
    // "off" means the header carries nothing; the link may then sit in the body instead.
    let import_route = group.import_sub_route;
    let mut routing = fetched.routing.clone();
    if import_route && (routing.is_empty() || routing.eq_ignore_ascii_case("off")) {
        let shipped = throne_model::route_remote::shipped_routing_link(&fetched.body);
        if !shipped.is_empty() {
            routing = shipped;
        }
    }
    if let Err(e) = apply_refresh(db, ctx, group, fetched, &mut outcome) {
        outcome.failure = Some(Failure::Database);
        outcome.error = e.to_string();
    }
    if import_route && outcome.ok() {
        outcome.routing = Some(routing);
    }
    outcome
}

/// `looksLikeWebPage`.
fn looks_like_web_page(body: &[u8]) -> bool {
    let text = String::from_utf8_lossy(&body[..body.len().min(64)]);
    let lower = text.trim_start().to_ascii_lowercase();
    lower.starts_with("<!doctype html") || lower.starts_with("<html")
}

type DbResult<T> = Result<T, throne_db::DbError>;

/// `GroupUpdater::applyRefresh`.
fn apply_refresh(
    db: &mut Database,
    ctx: &Context<'_>,
    mut group: throne_model::Group,
    fetched: Fetched,
    result: &mut UpdateOutcome,
) -> DbResult<()> {
    let gid = group.id;
    let options = group.sub_options.clone();
    let filter = ImportFilter::new(&options);
    for warning in &filter.warnings {
        result
            .log
            .push(format!("Filters of {}: {warning}", group.name));
    }

    let parsed = parse_subscription(&String::from_utf8_lossy(&fetched.body));
    result.failed = parsed.failed.clone();
    for r in &parsed.reports {
        result.report.add(r);
    }
    result.diagnostics_unported = parsed.diagnostics_unported.clone();
    if !parsed.unported.is_empty() {
        // Updating without them would delete profiles 1.4.5 keeps: refuse the whole refresh instead.
        let what: Vec<String> = parsed
            .unported
            .iter()
            .map(|(_, name, what)| {
                if name.is_empty() {
                    what.clone()
                } else {
                    format!("{what} ({name})")
                }
            })
            .collect();
        result.failure = Some(Failure::NotPorted);
        result.error = format!(
            "NOT_PORTED: the subscription holds entries throne-rs cannot import yet: {}",
            what.join(", ")
        );
        return Ok(());
    }

    // A dry run: nothing at all is far likelier a broken response than an emptied subscription.
    let arrivals: Vec<Profile> = parsed
        .outbounds
        .into_iter()
        .map(|o| Profile::new(gid, o))
        .collect();
    let judge = |p: &Profile| filter.judge(&p.profile_type, &p.outbound, "") == Verdict::Keep;
    let kept_count = arrivals
        .iter()
        .filter(|p| !filter.active() || judge(p))
        .count();
    if arrivals.is_empty() || kept_count == 0 {
        let mut reasons = Vec::new();
        if arrivals.is_empty() && looks_like_web_page(&fetched.body) {
            reasons.push("The server returned a web page instead of a subscription. If it is a CAPTCHA or a bot check, try another TLS version, HTTP version or User Agent in the group's Advanced settings.".to_owned());
        }
        if fetched.info.valid {
            if arrivals.is_empty() && !fetched.info.announce.is_empty() {
                reasons.push(format!(
                    "Announcement from {}: {}",
                    group.name, fetched.info.announce
                ));
            }
            group.sub_info = fetched.info.clone();
            group.info.clear();
            db.save_group_subscription(&group)?;
        }
        reasons.push(if arrivals.is_empty() {
            format!(
                "No profiles found in the subscription: {} was left unchanged.",
                group.name
            )
        } else {
            "The filters remove every profile of the subscription, so the group was left unchanged."
                .to_owned()
        });
        result.failure = Some(Failure::Empty);
        result.error = reasons.join("\n");
        return Ok(());
    }

    group.sub_info = fetched.info.clone();
    group.info.clear();
    db.save_group_subscription(&group)?;

    // Auto selectors are local state, not servers the remote sent: they keep their places.
    let members_all = db.profiles_in_group(gid)?;
    let by_id: HashMap<i64, &Profile> = members_all.iter().map(|p| (p.id, p)).collect();
    let mut sticky = Vec::new();
    for (i, id) in group.profile_order.iter().enumerate() {
        if by_id
            .get(id)
            .is_some_and(|p| p.profile_type == "autoselector")
        {
            sticky.push((i, *id));
        }
    }
    let sticky_ids: HashSet<i64> = sticky.iter().map(|(_, id)| *id).collect();
    let members = |order: &[i64]| -> Vec<i64> {
        order
            .iter()
            .copied()
            .filter(|id| !sticky_ids.contains(id))
            .collect()
    };
    let is_working = |p: &Profile| p.latency > 0 || p.latency == -2;
    let keeps =
        |p: &Profile| filter.judge(&p.profile_type, &p.outbound, &p.test_country) == Verdict::Keep;

    let mut kept_ids: HashSet<i64> = HashSet::new();
    let mut cleared = false;
    if ctx.settings.sub_clear {
        result.log.push("Clearing profiles...".into());
        let mut doomed = members(&group.profile_order);
        if options.keep_working {
            doomed.retain(|id| !by_id.get(id).is_some_and(|p| is_working(p) && keeps(p)));
        }
        let (deleted, kept) = delete_profiles(db, ctx, &doomed)?;
        result.removed = deleted.len();
        kept_ids.extend(kept);
        group = db.group(gid)?.unwrap_or(group);
        cleared = members(&group.profile_order).is_empty();
    }

    let mut old = Vec::new();
    let mut working = HashSet::new();
    if !cleared {
        for id in members(&group.profile_order) {
            let Some(p) = by_id.get(&id) else { continue };
            old.push(OldEntry {
                id,
                content: content_key(&p.outbound),
                identity: identity_key(&p.profile_type, &p.outbound),
                display: display_type_and_name(p),
                name: p.name().to_owned(),
            });
            if options.keep_working && is_working(p) && keeps(p) {
                working.insert(id);
            }
        }
    }

    // ImportSink: identical arrivals reuse an old row; the rest are stored, in arrival order.
    let mut index = ContentIndex::new(&old);
    let mut entries: Vec<NewEntry> = Vec::new();
    let mut fresh: Vec<Profile> = Vec::new();
    let mut fresh_entry: Vec<usize> = Vec::new();
    let mut filtered_out = 0;
    for p in arrivals {
        if filter.active() && !judge(&p) {
            filtered_out += 1;
            continue;
        }
        let mut entry = NewEntry {
            id: -1,
            display: display_type_and_name(&p),
            ..Default::default()
        };
        if !cleared {
            entry.content = content_key(&p.outbound);
            index.note_arrival(&entry.content);
            entry.content_known = index.knows(&entry.content);
            if let Some(old_id) = index.claim(&entry.content) {
                entry.id = old_id;
                entry.reused = true;
                entries.push(entry);
                continue;
            }
            if !entry.content_known {
                entry.identity = identity_key(&p.profile_type, &p.outbound);
            }
            entry.name = p.name().to_owned();
        }
        fresh_entry.push(entries.len());
        entries.push(entry);
        fresh.push(p);
    }
    result.report.imported = entries.len();
    let ids = db.add_profiles(gid, &mut fresh)?;
    // `ImportSink::finish`: a sorted group places the arrivals. A sort throne-rs cannot run is reported by
    // the full re-sort below.
    let _ = db.reposition(
        &[(gid, ids.clone())],
        throne_model::group_order::SortInput::Membership,
    );
    for (k, id) in fresh_entry.iter().zip(ids) {
        entries[*k].id = id;
    }
    group = db.group(gid)?.unwrap_or(group);

    let mut change = Vec::new();
    if cleared {
        result.added = entries.iter().filter(|e| e.id >= 0).count();
        if entries.len() >= 1000 {
            change.push(format!("[+] {} profiles", entries.len()));
        } else {
            change.extend(entries.iter().map(|e| format!("[+] {}", e.display)));
        }
    } else {
        let plan = reconcile(&old, &entries, &index);
        result.added = plan.added.len();
        result.updated = plan.updates.len();
        for u in &plan.updates {
            let (Some(mut target), Some(source)) = (db.profile(u.old_id)?, db.profile(u.new_id)?)
            else {
                continue;
            };
            target.outbound = source.outbound.clone();
            // Paired by name alone, so possibly another server: tested like the arrival.
            if u.by_name {
                target.profile_type = source.profile_type.clone();
            }
            db.save_profile(&target)?;
            if u.by_name {
                db.clear_test_results(u.old_id)?;
            }
        }

        let (stale, kept_working): (Vec<i64>, Vec<i64>) =
            plan.stale.iter().partition(|id| !working.contains(id));
        let previous = group.profile_order.clone();
        group.profile_order = plan.order.clone();
        for (position, id) in &sticky {
            let at = (*position).min(group.profile_order.len());
            group.profile_order.insert(at, *id);
        }
        db.save_group_order(&group)?;

        let (deleted, kept) = delete_profiles(db, ctx, &stale)?;
        let deleted_set: HashSet<i64> = deleted.iter().copied().collect();
        result.removed += old.iter().filter(|e| deleted_set.contains(&e.id)).count();
        group = db.group(gid)?.unwrap_or(group);
        // Nothing rebuilds the order from the rows: a survivor left out here is orphaned.
        for id in kept.iter().chain(kept_working.iter()) {
            kept_ids.insert(*id);
            if group.profile_order.contains(id) {
                continue;
            }
            let at = previous
                .iter()
                .position(|p| p == id)
                .map_or(group.profile_order.len(), |p| {
                    p.min(group.profile_order.len())
                });
            group.profile_order.insert(at, *id);
        }
        throne_model::group_order::normalize_pins(&mut group);
        db.save_group_order(&group)?;

        let mut deleted_names = plan.deleted.clone();
        if !kept_working.is_empty() {
            let doomed: HashSet<i64> = stale.iter().copied().collect();
            deleted_names = old
                .iter()
                .filter(|e| doomed.contains(&e.id))
                .map(|e| e.display.clone())
                .collect();
        }
        change.push(format!("Added {} profiles:", plan.added.len()));
        change.extend(plan.added.iter().map(|n| format!("[+] {n}")));
        change.push(format!("Updated {} profiles:", plan.updates.len()));
        change.extend(plan.updated.iter().map(|n| format!("[~] {n}")));
        change.push(format!("Deleted {} Profiles:", deleted_names.len()));
        change.extend(deleted_names.iter().map(|n| format!("[-] {n}")));
        if plan.added.is_empty()
            && plan.updates.is_empty()
            && deleted_names.is_empty()
            && kept_working.is_empty()
        {
            change = vec!["Nothing".into()];
        }
    }
    if filtered_out > 0 {
        change.push(format!("Filtered out {filtered_out} profiles."));
    }

    // removeFlagged: each profile is listed under the first enabled action that claims it.
    let mut flagged: HashSet<i64> = HashSet::new();
    // Duplicates (the bean without its name), first one kept.
    if options.remove_duplicates {
        let current = db.profiles_in_group(gid)?;
        let mut seen = HashSet::new();
        let mut doomed = Vec::new();
        for p in current.iter().filter(|p| !sticky_ids.contains(&p.id)) {
            let mut bean = p.outbound.json().clone();
            bean.remove("tag");
            let key = serde_json::to_string(&serde_json::Value::Object(bean)).unwrap_or_default();
            if !seen.insert(key) {
                doomed.push(p.id);
            }
        }
        flagged.extend(doomed.iter().copied());
        if !doomed.is_empty() {
            let (deleted, kept) = delete_profiles(db, ctx, &doomed)?;
            change.push(format!("Removed {} duplicate profiles.", deleted.len()));
            result.removed += deleted.len();
            kept_ids.extend(kept);
        }
    }
    // Insecure: `EffectiveSecurity().isInsecure()`, which skip_cert alone never makes true.
    if options.remove_insecure {
        let current = db.profiles_in_group(gid)?;
        let mut doomed = Vec::new();
        let mut names = Vec::new();
        for p in current
            .iter()
            .filter(|p| !sticky_ids.contains(&p.id) && !flagged.contains(&p.id))
        {
            if throne_model::security::effective_security(&p.outbound, ctx.settings).is_insecure() {
                doomed.push(p.id);
                names.push(display_type_and_name(p));
            }
        }
        if !doomed.is_empty() {
            let (deleted, kept) = delete_profiles(db, ctx, &doomed)?;
            change.push(format!("Removed {} insecure profiles:", names.len()));
            // `notice`: a thousand names or more are counted instead.
            if names.len() >= 1000 {
                change.push(format!("[-] removed {}", names.len()));
            } else {
                change.extend(names.iter().map(|n| format!("[-] {n}")));
            }
            if !kept.is_empty() {
                change.push("The running profile was kept.".into());
            }
            result.removed += deleted.len();
            kept_ids.extend(kept);
        }
    }
    for (on, what) in [
        (options.remove_invalid, "Removing invalid profiles"),
        (options.url_test, "The URL test after an update"),
    ] {
        if on {
            change.push(format!("{what} is not supported by throne-rs yet."));
        }
    }
    // Country rules: members whose earlier IP test found a refused country (the test itself is not ported).
    if filter.countries().active() {
        let current = db.profiles_in_group(gid)?;
        let mut accepted = 0;
        let mut refused = Vec::new();
        for p in current.iter().filter(|p| !sticky_ids.contains(&p.id)) {
            let country = p.test_country.trim().to_uppercase();
            if country.is_empty() {
                continue;
            }
            if filter.countries().accepts(&country) {
                accepted += 1;
            } else {
                refused.push(p.id);
            }
        }
        if !refused.is_empty() && accepted == 0 {
            change.push(format!(
                "The country rules accept none of the {} tested profiles, so none were removed.",
                refused.len()
            ));
        } else if !refused.is_empty() {
            let (deleted, kept) = delete_profiles(db, ctx, &refused)?;
            change.push(format!(
                "Removed {} profiles outside the country rules.",
                deleted.len()
            ));
            result.removed += deleted.len();
            kept_ids.extend(kept);
        }
    }
    result.kept = kept_ids.len();

    // The subscription's own order replaced the group's above.
    db.resort_group(gid)?;
    let mut group = db.group(gid)?.unwrap_or(group);
    // `GroupsRepo::Save` writes the whole row: the kept sort as loaded (an unknown method reads as Raw).
    db.save_group_sort(&group)?;
    group.sub_last_update = ctx.now;
    db.save_group_subscription(&group)?;
    result.log.push(format!("Change of {}:", group.name));
    result.log.extend(change);
    // `logImportReport`.
    if result.report.has_problems() {
        let mut text = result.report.summary();
        let details = result.report.details(50);
        if !details.is_empty() {
            text += "\n";
            text += &details;
        }
        result.log.push(text);
    }
    Ok(())
}

/// `deleteProfiles`: the running profile is kept rather than deleted. Returns (deleted, kept).
fn delete_profiles(
    db: &mut Database,
    ctx: &Context<'_>,
    ids: &[i64],
) -> DbResult<(Vec<i64>, Vec<i64>)> {
    let (kept, doomed): (Vec<i64>, Vec<i64>) =
        ids.iter().partition(|id| Some(**id) == ctx.running_profile);
    let deleted = db.delete_profiles(&doomed)?;
    Ok((deleted, kept))
}

/// `ResolveAutoUpdate`: a subscription's automatic update interval in seconds, 0 for none. A group's own
/// choices stand alone; inherited ones follow the global switch (`sub_auto_update` of 30 minutes or more).
pub fn resolve_auto_update(group: &throne_model::Group, settings: &throne_model::Settings) -> i64 {
    resolve_auto_update_plan(group, settings).0
}

/// `AutoUpdatePlan::Source`: where an automatic update interval comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanSource {
    Server,
    Group,
    Global,
}

/// `ResolveAutoUpdate` with its source; `(0, Global)` for none.
pub fn resolve_auto_update_plan(
    group: &throne_model::Group,
    settings: &throne_model::Settings,
) -> (i64, PlanSource) {
    if group.url.is_empty() || group.archive || group.skip_auto_update {
        return (0, PlanSource::Global);
    }
    let options = &group.sub_options;
    let global_on = settings.sub_auto_update >= 30;
    if options
        .respect_server_interval
        .unwrap_or(global_on && settings.sub_respect_server_interval)
        && group.sub_info.server_interval > 0
    {
        return (group.sub_info.server_interval * 3600, PlanSource::Server);
    }
    if options.update_interval > 0 {
        return (options.update_interval.max(30) * 60, PlanSource::Group);
    }
    if !global_on {
        return (0, PlanSource::Global);
    }
    (settings.sub_auto_update * 60, PlanSource::Global)
}

/// `GroupUpdater`'s automatic updates (`CheckAutoUpdate`, `NextAutoUpdate`): a failed attempt waits the
/// interval too, so a dead URL is not fetched on every poll.
#[derive(Default)]
pub struct AutoUpdates {
    attempts: HashMap<i64, i64>,
}

impl AutoUpdates {
    /// `autoUpdateDue`.
    fn due_at(&self, group: &throne_model::Group, interval: i64) -> i64 {
        let last = group
            .sub_last_update
            .max(self.attempts.get(&group.id).copied().unwrap_or(0));
        if last <= 0 { 0 } else { last + interval }
    }

    /// `CheckAutoUpdate`: the groups to update now, in tab order; each counts as attempted.
    pub fn take_due(
        &mut self,
        groups: &[throne_model::Group],
        settings: &throne_model::Settings,
        now: i64,
    ) -> Vec<i64> {
        let mut due = Vec::new();
        for g in groups {
            let interval = resolve_auto_update(g, settings);
            if interval <= 0 || self.due_at(g, interval) > now {
                continue;
            }
            self.attempts.insert(g.id, now);
            due.push(g.id);
        }
        due
    }

    /// `NextAutoUpdate`: when the next one is due, `None` when no group updates by itself.
    pub fn next(
        &self,
        groups: &[throne_model::Group],
        settings: &throne_model::Settings,
    ) -> Option<i64> {
        groups
            .iter()
            .filter_map(|g| {
                let interval = resolve_auto_update(g, settings);
                (interval > 0).then(|| self.due_at(g, interval))
            })
            .min()
    }
}

#[cfg(test)]
mod auto_update_tests {
    use super::*;

    fn sub(id: i64) -> throne_model::Group {
        throne_model::Group {
            id,
            url: "https://example.com/s".into(),
            ..Default::default()
        }
    }

    #[test]
    fn intervals_and_due() {
        let mut settings = throne_model::Settings {
            sub_auto_update: -30,
            ..Default::default()
        };
        let mut g = sub(1);
        assert_eq!(resolve_auto_update(&g, &settings), 0);
        settings.sub_auto_update = 60;
        assert_eq!(resolve_auto_update(&g, &settings), 3600);
        g.sub_options.update_interval = 10;
        assert_eq!(resolve_auto_update(&g, &settings), 1800);
        g.sub_info.server_interval = 12;
        settings.sub_respect_server_interval = true;
        assert_eq!(resolve_auto_update(&g, &settings), 12 * 3600);
        g.skip_auto_update = true;
        assert_eq!(resolve_auto_update(&g, &settings), 0);

        let mut a = AutoUpdates::default();
        let (mut never, mut recent) = (sub(2), sub(3));
        never.sub_last_update = 0;
        recent.sub_last_update = 1_000;
        let groups = [never, recent];
        // Never updated: due at once; then it waits a full interval like the recent one.
        assert_eq!(a.take_due(&groups, &settings, 2_000), vec![2]);
        assert_eq!(a.take_due(&groups, &settings, 2_000), Vec::<i64>::new());
        assert_eq!(a.next(&groups, &settings), Some(1_000 + 3600));
        assert_eq!(a.take_due(&groups, &settings, 4_600), vec![3]);
    }
}
