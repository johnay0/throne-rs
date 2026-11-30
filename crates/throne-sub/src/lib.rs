//! Subscription groups: download, parse and reconcile into the group, as Throne 1.4.5's
//! `Subscription::GroupUpdater` (`src/configs/sub/GroupUpdater.cpp`) does for one refresh.
//!
//! The tests that follow a refresh need the core, so the caller runs them: [`UpdateOutcome::post`] names
//! them, and [`after_country_test`] and [`after_url_test`] are the steps after each. The subscription's
//! routing profile is handed back in [`UpdateOutcome::routing`] for the caller to import.

mod device;
mod fetch;
mod post;

use std::collections::{HashMap, HashSet};
use std::path::Path;

use throne_db::Database;
use throne_model::subscription::{
    ContentIndex, ImportFilter, NewEntry, OldEntry, Verdict, content_key, display_type_and_name,
    identity_key, reconcile, resolve_identity,
};
use throne_model::{Profile, Settings, parse_subscription};

pub use device::device_details;
pub use fetch::{
    FetchError, FetchOptions, Fetched, HttpResponse, MixedProxy, RequestState, fetch, fetch_logged,
    http_get, http_get_progress, http_get_via, request_route, url_host, without_urls,
};
pub use post::{AfterTest, after_country_test, after_url_test};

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
    /// The group's name, for the report's and the change popup's titles.
    pub name: String,
    /// `change_text`: what the refresh changed, as 1.4.5 logs it after "Change of NAME:".
    pub change: String,
    /// The tests that follow the refresh.
    pub post: PostUpdate,
    /// The refresh deleted or replaced the running profile (`allow_stopping_active_profile`): it stops.
    pub stopped_running: bool,
    /// The profile that then starts from idle (`SubscriptionReplacedRunning`).
    pub successor: Option<i64>,
}

/// What follows a successful refresh (`applyRefresh`'s tail): first the exit-country test of the members the
/// country rules wait for, then [`after_country_test`]; or else the group's URL test, then [`after_url_test`].
#[derive(Debug, Clone, Default)]
pub struct PostUpdate {
    /// Members whose exit country the rules need (`countryTest(untested, …)`).
    pub country_test: Vec<i64>,
    /// Members to URL-test (`startUrlTest`) when no country test comes first.
    pub url_test: Option<Vec<i64>>,
}

impl PostUpdate {
    pub fn is_empty(&self) -> bool {
        self.country_test.is_empty() && self.url_test.is_none()
    }
}

/// `IsValid` over the profiles a refresh would remove as invalid: the ids the core refuses, `None` when the
/// core could not be asked.
pub type Validator<'a> = &'a dyn Fn(&[Profile]) -> Option<HashSet<i64>>;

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
    /// Whether downloads go through the running profile.
    pub request: RequestState,
    /// The id of the running profile, which a refresh deletes only with `allow_stopping_active_profile`.
    pub running_profile: Option<i64>,
    /// `allow_stopping_active_profile`: a refresh may delete or change the running profile; it then stops, and
    /// its only same-name successor (or the changed profile itself) starts (`reconnectSuccessor`).
    pub allow_stopping_active_profile: bool,
    /// Epoch seconds.
    pub now: i64,
    /// `IsValid` for "remove invalid"; without one, as with an unreachable core, the profiles stay.
    pub validator: Option<Validator<'a>>,
    /// Whether the caller runs the exit-country test the country rules wait for (`countryTester`): without
    /// one, the rules decide on the countries already known.
    pub country_tester: bool,
    /// `MW_show_log` while the refresh runs, for its first line (">>>>>>>> Requesting subscription"); the lines
    /// after it come in [`UpdateOutcome::log`], in 1.4.5's order. Without one, the first line is there too.
    pub log: Option<&'a dyn Fn(&str)>,
}

/// `RequestUsesMixedInbound`: whether downloads go through the running profile, or cannot be made.
fn route_download(ctx: &Context<'_>) -> Result<Option<MixedProxy>, String> {
    request_route(ctx.settings, false, ctx.request)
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
    // The report a window shows for a failed download (`fetchFailure`).
    let fetch_failed = |e: String| {
        let mut outcome = UpdateOutcome::fail(
            gid,
            Failure::Fetch,
            format!("Failed to download the subscription: {e}"),
        );
        outcome.name = group.name.clone();
        outcome
            .report
            .add_fatal(&format!("Could not download the subscription: {e}"));
        outcome
    };
    let url = group.url.trim().to_owned();
    // The first line shows while the download runs; the rest keep their place among the refresh's lines.
    let lines = std::cell::RefCell::new(Vec::new());
    let log = |line: String| match ctx.log {
        Some(live) if lines.borrow().is_empty() && line.starts_with(">>>>>>>> ") => live(&line),
        _ => lines.borrow_mut().push(line),
    };
    let fetched = fetch_logged(
        &url,
        &group.name,
        &identity,
        ctx.settings.net_insecure,
        route_download(ctx),
        &log,
    );
    let lines = lines.into_inner();
    let fetched = match fetched {
        Ok(f) => f,
        Err(e) => {
            let mut outcome = fetch_failed(e);
            outcome.log = lines;
            return outcome;
        }
    };
    let mut outcome = UpdateOutcome {
        gid,
        name: group.name.clone(),
        log: lines,
        ..Default::default()
    };
    // `applyRefresh` reads the group as it is now: a URL edited during the download discards the result.
    let group = match db.group(gid) {
        Ok(Some(g)) => g,
        Ok(None) => {
            return UpdateOutcome {
                log: outcome.log,
                ..UpdateOutcome::fail(
                    gid,
                    Failure::NoGroup,
                    format!("Group {gid} does not exist."),
                )
            };
        }
        Err(e) => {
            return UpdateOutcome {
                log: outcome.log,
                ..UpdateOutcome::fail(gid, Failure::Database, e.to_string())
            };
        }
    };
    if group.url.trim() != url {
        outcome.log.push(format!(
            "The URL of {} changed during the update, so the result was discarded.",
            group.name
        ));
        outcome.failure = Some(Failure::Fetch);
        outcome.error = "The subscription URL changed during the update.".into();
        return outcome;
    }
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

use post::DbResult;

/// `admitted`: whether the group's filters let `p` in; a country an earlier IP test found for the same
/// content (`key`) counts as known and is stamped on it.
fn admitted(
    filter: &ImportFilter,
    verdicts: &HashMap<Vec<u8>, String>,
    p: &mut Profile,
    key: &[u8],
) -> bool {
    let country = if key.is_empty() {
        None
    } else {
        verdicts.get(key)
    };
    if filter.judge(
        &p.profile_type,
        &p.outbound,
        country.map_or("", String::as_str),
    ) != Verdict::Keep
    {
        return false;
    }
    if let Some(country) = country {
        p.test_country = country.clone();
    }
    true
}

/// `logImportReport`.
fn report_text(report: &throne_model::diag::report::ImportReport) -> String {
    let mut text = report.summary();
    let details = report.details(50);
    if !details.is_empty() {
        text += "\n";
        text += &details;
    }
    text
}

/// `GroupUpdater::applyRefresh`.
fn apply_refresh(
    db: &mut Database,
    ctx: &Context<'_>,
    mut group: throne_model::Group,
    fetched: Fetched,
    result: &mut UpdateOutcome,
) -> DbResult<()> {
    let gid = group.id;
    // The running profile is kept unless the setting lets a refresh stop it (`deleteProfiles`).
    let running = ctx
        .running_profile
        .filter(|_| !ctx.allow_stopping_active_profile);
    let running_before = match ctx.running_profile {
        Some(id) if ctx.allow_stopping_active_profile => db.profile(id)?,
        _ => None,
    };
    let mut updated_running = None;
    let options = group.sub_options.clone();
    let filter = ImportFilter::new(&options);
    for warning in &filter.warnings {
        result
            .log
            .push(format!("Filters of {}: {warning}", group.name));
    }
    let country_rules = filter.countries().active();
    let mut verdicts = if country_rules {
        db.country_verdicts(gid)?
    } else {
        HashMap::new()
    };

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
    let kept_count = arrivals
        .iter()
        .filter(|p| {
            if !filter.active() {
                return true;
            }
            let country = if verdicts.is_empty() {
                None
            } else {
                verdicts.get(&content_key(&p.outbound))
            };
            filter.judge(
                &p.profile_type,
                &p.outbound,
                country.map_or("", String::as_str),
            ) == Verdict::Keep
        })
        .count();
    if arrivals.is_empty() {
        if looks_like_web_page(&fetched.body) {
            result.report.add_fatal("The server returned a web page instead of a subscription. If it is a CAPTCHA or a bot check, try another TLS version, HTTP version or User Agent in the group's Advanced settings.");
        }
        // Panels answer a device or quota limit with an empty list and an announcement saying why.
        if fetched.info.valid {
            if !fetched.info.announce.is_empty() {
                result.report.add_fatal(&format!(
                    "Announcement from {}: {}",
                    group.name, fetched.info.announce
                ));
            }
            group.sub_info = fetched.info.clone();
            group.info.clear();
            db.save_group_subscription(&group)?;
        }
        result.report.add_fatal(&format!(
            "No profiles found in the subscription: {} was left unchanged.",
            group.name
        ));
        result.log.push(report_text(&result.report));
        result.failure = Some(Failure::Empty);
        result.error = result.report.fatal.join("\n");
        return Ok(());
    }
    // Likewise when the filters leave nothing: a provider renaming its servers must not empty the group.
    if kept_count == 0 {
        if fetched.info.valid {
            group.sub_info = fetched.info.clone();
            group.info.clear();
            db.save_group_subscription(&group)?;
        }
        let mut filtered = throne_model::diag::report::ImportReport::default();
        filtered.add_fatal(&format!(
            "The filters of {} remove all {} profiles of the subscription, so the group was left unchanged.",
            group.name,
            arrivals.len()
        ));
        result.log.push(report_text(&filtered));
        result.report = filtered;
        result.failure = Some(Failure::Empty);
        result.error =
            "The filters remove every profile of the subscription, so the group was left unchanged."
                .to_owned();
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
    let keeps =
        |p: &Profile| filter.judge(&p.profile_type, &p.outbound, &p.test_country) == Verdict::Keep;

    let mut kept_ids: HashSet<i64> = HashSet::new();
    let mut cleared_hops = Vec::new();
    let mut cleared = false;
    if ctx.settings.sub_clear {
        result.log.push("Clearing profiles...".into());
        let mut doomed = members(&group.profile_order);
        if options.keep_working {
            // The filters win over keep_working.
            doomed.retain(|id| {
                !by_id
                    .get(id)
                    .is_some_and(|p| post::is_working(p) && keeps(p))
            });
        }
        let removal = post::delete_profiles(db, running, &doomed)?;
        result.removed = removal.deleted.len();
        kept_ids.extend(removal.kept);
        cleared_hops.extend(removal.hops);
        group = db.group(gid)?.unwrap_or(group);
        // A survivor still belongs to the subscription: fall through to the diff.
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
            if options.keep_working && post::is_working(p) && keeps(p) {
                working.insert(id);
            }
        }
    }

    // ImportSink: identical arrivals reuse an old row; the rest are stored, in arrival order. A
    // filtered-out profile never reaches the database; an old one that no longer passes goes stale below.
    let mut index = ContentIndex::new(&old);
    let mut entries: Vec<NewEntry> = Vec::new();
    let mut fresh: Vec<Profile> = Vec::new();
    let mut fresh_entry: Vec<usize> = Vec::new();
    let mut filtered_out = 0;
    let keyed = country_rules || !cleared;
    let mut arrived: HashSet<Vec<u8>> = HashSet::new();
    result
        .log
        .push(">>>>>>>> Processing subscription data...".into());
    for mut p in arrivals {
        let mut key = Vec::new();
        if filter.active() {
            if keyed {
                key = content_key(&p.outbound);
            }
            if country_rules {
                arrived.insert(key.clone());
            }
            if !admitted(&filter, &verdicts, &mut p, &key) {
                filtered_out += 1;
                continue;
            }
        }
        let mut entry = NewEntry {
            id: -1,
            display: display_type_and_name(&p),
            ..Default::default()
        };
        if !cleared {
            entry.content = if key.is_empty() {
                content_key(&p.outbound)
            } else {
                key
            };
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
    // Verdicts for content the subscription no longer sends would only grow the table.
    if country_rules {
        verdicts.retain(|k, _| arrived.contains(k));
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
    result
        .log
        .push(">>>>>>>> Process complete, applying...".into());
    group = db.group(gid)?.unwrap_or(group);

    let mut change = String::new();
    if cleared {
        result.added = entries.iter().filter(|e| e.id >= 0).count();
        if entries.len() >= 1000 {
            change += &format!("[+] {} profiles\n", entries.len());
        } else {
            for e in &entries {
                change += &format!("[+] {}\n", e.display);
            }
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
                if Some(u.old_id) == ctx.running_profile {
                    updated_running = Some(u.old_id);
                }
                db.clear_test_results(u.old_id)?;
                if !source.test_country.is_empty() {
                    db.set_exit_ip(u.old_id, "", &source.test_country)?;
                }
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

        let removal = post::delete_profiles(db, running, &stale)?;
        let deleted_set: HashSet<i64> = removal.deleted.iter().copied().collect();
        // stale also lists the fresh rows that only carried an update into an old id.
        result.removed += old.iter().filter(|e| deleted_set.contains(&e.id)).count();
        cleared_hops.extend(removal.hops);
        group = db.group(gid)?.unwrap_or(group);
        // Nothing rebuilds the order from the rows: a survivor left out here is orphaned.
        let restore = |group: &mut throne_model::Group, id: i64| {
            if group.profile_order.contains(&id) {
                return false;
            }
            let at = previous
                .iter()
                .position(|p| *p == id)
                .map_or(group.profile_order.len(), |p| {
                    p.min(group.profile_order.len())
                });
            group.profile_order.insert(at, id);
            true
        };
        let mut notice_kept = String::new();
        for id in &removal.kept {
            kept_ids.insert(*id);
            if restore(&mut group, *id)
                && let Some(p) = db.profile(*id)?
            {
                notice_kept += &format!("[=] {}\n", display_type_and_name(&p));
            }
        }
        let mut working_names = Vec::new();
        for id in &kept_working {
            kept_ids.insert(*id);
            if restore(&mut group, *id)
                && let Some(p) = db.profile(*id)?
            {
                working_names.push(display_type_and_name(&p));
            }
        }
        // Deleted profiles leave the pins and the custom arrangement; the rest keep their order there.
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
        change = format!(
            "\nAdded {} profiles:\n{}\nUpdated {} profiles:\n{}\nDeleted {} Profiles:\n{}",
            plan.added.len(),
            post::notice(&plan.added, "[+]", "added"),
            plan.updates.len(),
            post::notice(&plan.updated, "[~]", "updated"),
            deleted_names.len(),
            post::notice(&deleted_names, "[-]", "deleted"),
        );
        if !notice_kept.is_empty() {
            change += &format!("\nStill in use, so kept instead of deleted:\n{notice_kept}");
        }
        if !working_names.is_empty() {
            change += &format!(
                "\nWorking, so kept instead of deleted:\n{}",
                post::notice(&working_names, "[=]", "kept")
            );
        }
        if plan.added.is_empty()
            && plan.updates.is_empty()
            && deleted_names.is_empty()
            && kept_working.is_empty()
        {
            change = "Nothing".into();
        }
    }
    change += &post::hop_notice(&cleared_hops);
    if filtered_out > 0 {
        change += &format!("\nFiltered out {filtered_out} profiles.");
    }

    let group_now = db.group(gid)?.unwrap_or(group);
    let flagged = remove_flagged(
        db,
        ctx,
        &members(&group_now.profile_order),
        &options,
        &mut change,
        &mut result.log,
    )?;
    result.removed += flagged.deleted.len();
    kept_ids.extend(flagged.kept);

    // Country rules judge by an IP test: members with a known country are settled here, the rest once
    // tested.
    let mut untested = Vec::new();
    if country_rules {
        let group_now = db.group(gid)?.unwrap_or(group_now.clone());
        let countries = post::apply_country_rules(
            db,
            running,
            &group_now,
            filter.countries(),
            &mut verdicts,
            !ctx.country_tester,
            &mut change,
        )?;
        untested = countries.untested;
        result.removed += countries.removal.deleted.len();
        kept_ids.extend(countries.removal.kept);
    }
    result.kept = kept_ids.len();

    // The subscription's own order replaced the group's above.
    db.resort_group(gid)?;
    let mut group = db.group(gid)?.unwrap_or(group_now);
    // `GroupsRepo::Save` writes the whole row: the kept sort as loaded (an unknown method reads as Raw).
    db.save_group_sort(&group)?;
    group.sub_last_update = ctx.now;
    db.save_group_subscription(&group)?;
    result
        .log
        .push(format!("<<<<<<<< Change of {}:\n{change}", group.name));
    if result.report.has_problems() {
        result.log.push(report_text(&result.report));
    }
    // `reconnectSuccessor` (#2051): only an unambiguous successor takes over; with none or several, the
    // profile stays stopped. Else `reconnectUpdated` for the running profile a name match changed.
    if let Some(stopped) = running_before.filter(|p| matches!(db.profile(p.id), Ok(None))) {
        result.stopped_running = true;
        let display = display_type_and_name(&stopped);
        let name = stopped.name().to_owned();
        let mut matches = Vec::new();
        if !name.is_empty() {
            for id in members(&group.profile_order) {
                if let Some(p) = db.profile(id)?
                    && p.profile_type == stopped.profile_type
                    && p.name() == name
                {
                    matches.push(id);
                }
            }
        }
        if let [successor] = matches[..] {
            result.log.push(format!(
                "{display} was replaced by the update; connecting to the profile with the same name."
            ));
            result.successor = Some(successor);
        } else {
            result.log.push(format!(
                "{display} was removed by the update and stays stopped: no single profile with the same name replaces it."
            ));
        }
    } else if let Some(id) = updated_running
        && let Some(p) = db.profile(id)?
    {
        let display = display_type_and_name(&p);
        if ctx.allow_stopping_active_profile {
            result.log.push(format!(
                "{display} was changed by the update; reconnecting with its new settings."
            ));
            result.stopped_running = true;
            result.successor = Some(id);
        } else {
            result.log.push(format!(
                "{display} was changed by the update while running; the change applies on its next start."
            ));
        }
    }
    result.change = change;

    // The URL test waits for the country test, so it skips the profiles that one removes.
    if !untested.is_empty() && ctx.country_tester {
        result.post.country_test = untested;
    } else if options.url_test {
        result.post.url_test = Some(
            post::members_without_selectors(db, &group)?
                .iter()
                .map(|p| p.id)
                .collect(),
        );
    }
    Ok(())
}

/// `removeFlagged`: duplicates, insecure and invalid profiles, each listed under the first enabled action
/// that claims it, then deleted at once.
fn remove_flagged(
    db: &mut Database,
    ctx: &Context<'_>,
    ids: &[i64],
    options: &throne_model::subscription::SubscriptionOptions,
    report: &mut String,
    log: &mut Vec<String>,
) -> DbResult<post::Removal> {
    if !options.remove_duplicates && !options.remove_insecure && !options.remove_invalid {
        return Ok(post::Removal::default());
    }
    let mut rows = db.profiles_by_ids(ids)?;
    let profiles: Vec<Profile> = ids.iter().filter_map(|id| rows.remove(id)).collect();

    let mut f = Flagging::default();

    // Duplicates (the bean without its name), first one kept.
    if options.remove_duplicates {
        let mut seen = HashSet::new();
        let mut dupes = HashSet::new();
        for p in &profiles {
            let mut bean = p.outbound.json().clone();
            bean.remove("tag");
            let key = serde_json::to_string(&serde_json::Value::Object(bean)).unwrap_or_default();
            if !seen.insert(key) {
                dupes.insert(p.id);
            }
        }
        f.collect(&profiles, "Removed %1 duplicate profiles:", &|p| {
            dupes.contains(&p.id)
        });
    }
    // Insecure: `EffectiveSecurity().isInsecure()`, which skip_cert alone never makes true.
    if options.remove_insecure {
        f.collect(&profiles, "Removed %1 insecure profiles:", &|p| {
            throne_model::security::effective_security(&p.outbound, ctx.settings).is_insecure()
        });
    }
    if options.remove_invalid {
        let unchecked: Vec<Profile> = profiles
            .iter()
            .filter(|p| !f.flagged.contains(&p.id))
            .cloned()
            .collect();
        // Every check fails while the core is down: deleting on that verdict would empty the group.
        match ctx.validator.and_then(|check| check(&unchecked)) {
            None => log.push("Skipped removing invalid profiles: the core is unreachable.".into()),
            Some(invalid) => {
                f.collect(&profiles, "Removed %1 invalid profiles:", &|p| {
                    invalid.contains(&p.id)
                });
            }
        }
    }

    if f.doomed.is_empty() {
        return Ok(post::Removal::default());
    }
    let keep = ctx
        .running_profile
        .filter(|_| !ctx.allow_stopping_active_profile);
    let removal = post::delete_profiles(db, keep, &f.doomed)?;
    *report += &f.sections;
    if !removal.kept.is_empty() {
        *report += "\nThe running profile was kept.";
    }
    *report += &post::hop_notice(&removal.hops);
    Ok(removal)
}

/// `removeFlagged`'s `collect`: what the actions so far claimed.
#[derive(Default)]
struct Flagging {
    flagged: HashSet<i64>,
    doomed: Vec<i64>,
    sections: String,
}

impl Flagging {
    fn collect(&mut self, profiles: &[Profile], heading: &str, matches: &dyn Fn(&Profile) -> bool) {
        let mut names = Vec::new();
        for p in profiles {
            if self.flagged.contains(&p.id) || !matches(p) {
                continue;
            }
            self.flagged.insert(p.id);
            self.doomed.push(p.id);
            names.push(display_type_and_name(p));
        }
        if !names.is_empty() {
            self.sections += &format!(
                "\n{}\n{}",
                heading.replace("%1", &names.len().to_string()),
                post::notice(&names, "[-]", "removed")
            );
        }
    }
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
