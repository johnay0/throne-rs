//! 1.4.5's Auto Selector editor (`EditAutoSelector`, `src/ui/profile/edit_autoselector.cpp`): the groups to pool
//! as check boxes, the name filter, the strategy with its priority tiers, traffic sharing, the preferred profile
//! with "Use automatic", the plan summary, and the Advanced boxes, saved as `onEnd` saves them.
//!
//! The group check boxes and the tier rows depend on the database, so [`refresh`] adds them once the window
//! opens the form, and keeps the plan summary and the pool (`onEnd` keeps only the entries the edited filters
//! still rank) up to date as the rows change.

use std::collections::HashMap;
use std::sync::Mutex;

use serde_json::Value;
use throne_model::Profile;
use throne_model::autoselector::{self as model, AutoSelector, Source};
use throne_model::diag::Issue;

use super::{
    Bind, Cond, Ctx, Form, Kind, Obj, Row, SERVERLESS, Section, assemble_with, button, custom,
    mapped, store,
};

const STRATEGY: &[&str] = &["Fastest", "In priority order"];
const PRIORITY: Cond = Cond::Is("strategy", &["In priority order"]);
const GROUP_PREFIX: &str = "group.";
/// Groups of rows written on every save: the checked groups are `onEnd`'s whole list.
const GROUPS: &[&str] = &["as_groups"];
const TIERS_HINT: &str = "A profile belongs to the first tier it matches, and profiles that match none come last. The selector uses the highest tier that has a working profile and, inside it, the best measured one.";
const NO_GROUP: &str = "Check at least one group for this auto selector to track.";

// Scratch entries in `Form::choices`, which no row reads: what `refresh` keeps across calls.
const BUILT: &str = "as.built";
const POOL: &str = "as.pool";
const MISSING: &str = "as.missing";
const PLAN_KEY: &str = "as.plan";

/// A `&'static str` for a key or label made at run time; each distinct text is leaked once.
fn intern(text: String) -> &'static str {
    static SEEN: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
    let mut seen = SEEN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(s) = seen.iter().find(|s| **s == text) {
        return s;
    }
    let s: &'static str = Box::leak(text.into_boxed_str());
    seen.push(s);
    s
}

fn flag(
    key: &'static str,
    label: &'static str,
    get: fn(&Obj) -> String,
    set: fn(&mut Obj, &str, &Ctx),
) -> Row {
    custom(key, label, Kind::Check, get, set)
}

fn number(key: &'static str, label: &'static str, default: &'static str) -> Row {
    Row::new(key, label, Kind::Number, Bind::Int(key)).default(default)
}

fn text(key: &'static str, label: &'static str) -> Row {
    Row::new(key, label, Kind::Text, Bind::Text(key))
}

fn note(key: &'static str, label: &'static str, text: &'static str) -> Row {
    Row::new(key, label, Kind::Note, Bind::Action(text))
}

fn bool_of(o: &Obj, key: &str, default: bool) -> String {
    o.get(key)
        .and_then(Value::as_bool)
        .unwrap_or(default)
        .to_string()
}

fn put_bool(o: &mut Obj, key: &str, v: &str) {
    o.insert(key.into(), (v == "true").into());
}

/// The editor before the database adds the group and tier rows.
pub fn form() -> Form {
    let mut strategy = mapped("strategy", "Choose", STRATEGY, &["latency", "priority"])
        .tip("Use the fastest profile, or the highest tier that works.");
    strategy.default = STRATEGY[0];
    let balance_mode = mapped(
        "balance_mode",
        "Balance mode",
        &["Rotate every 30 s", "Per connection"],
        &["rotate", "connection"],
    )
    .tip("How traffic is spread over the ready profiles.")
    .show(&Cond::Set("balance"));
    let main = vec![
        note("gids", "Profiles from", "").tip("Profiles from every checked group are pooled."),
        text("name_filter", "Only names matching").tip(
            "Regular expression matched against profile names, ignoring case, e.g. germany|nl.",
        ),
        strategy,
        note("tiers", "Priority tiers", TIERS_HINT).show(&PRIORITY),
        button("tier_add", "Add", "pf_as_tier:add:0").show(&PRIORITY),
        flag(
            "balance",
            "Share traffic between the best profiles",
            |o| bool_of(o, "balance", false),
            |o, v, _| put_bool(o, "balance", v),
        )
        .tip("Spreads traffic over the ready profiles instead of using only the best one."),
        balance_mode,
        note("pinned_id", "Preferred profile", "").show(&Cond::Set("pinned_id")),
        button("pinned_clear", "Use automatic", "pf_as_unpin")
            .tip("Stop preferring this profile and let the selector choose on measurements again.")
            .show(&Cond::Set("pinned_id")),
        note("plan_summary", "", "").show(&Cond::Set("plan_summary")),
    ];
    let mut form = assemble_with(
        "autoselector",
        "Auto Selector",
        SERVERLESS,
        Bind::Str("server"),
        Bind::Pos("server_port"),
        vec![
            Section {
                title: "Auto Selector",
                rows: main,
            },
            Section {
                title: "Which Profiles to Use",
                rows: vec![
                    text("country_filter", "Only countries").tip(
                        "Exit countries from the exit IP test, e.g. DE,NL or !RU; untested profiles are skipped.",
                    ),
                    number("build_limit", "Run the best (profiles)", "300")
                        .tip("How many profiles the running config holds for instant switching."),
                ],
            },
            Section {
                title: "Health Checks",
                rows: vec![
                    number("expected", "Keep ready (profiles)", "3")
                        .tip("How many profiles to keep confirmed working, for failover and sharing."),
                    number("interval_sec", "Check interval (s)", "300")
                        .tip("How often the top-ranked profiles are measured again."),
                ],
            },
            Section {
                title: "Switching",
                rows: vec![
                    number("tolerance_ms", "Switch tolerance (ms)", "300").tip(
                        "Another profile must be this much faster before the selector moves to it.",
                    ),
                    number("max_rtt_ms", "Maximum latency (ms)", "0").tip(
                        "Profiles slower than this are used only when no faster one works. 0: no limit.",
                    ),
                    flag(
                        "interrupt_on_switch",
                        "Drop connections when a profile fails",
                        |o| bool_of(o, "interrupt_on_switch", true),
                        |o, v, _| put_bool(o, "interrupt_on_switch", v),
                    )
                    .tip("Open connections move at once instead of finishing on the failed profile."),
                    flag(
                        "passive",
                        "Learn from real connections",
                        |o| bool_of(o, "passive", false),
                        |o, v, _| put_bool(o, "passive", v),
                    )
                    .tip("Set aside profiles whose real app connections keep failing."),
                ],
            },
            Section {
                title: "Test Endpoints",
                rows: vec![
                    text("test_url", "Test URL")
                        .tip("Fetched through each profile to measure it. Empty: the global latency test URL."),
                    text("connectivity_url", "Connectivity URL").tip(
                        "Fetched without the proxy to tell a dead internet connection from dead servers. Empty: the Direct Test URL.",
                    ),
                ],
            },
        ],
    );
    form.always = GROUPS;
    form.finish = Some(finish);
    form.rules = Some(extra);
    form
}

fn group_rows(form: &Form) -> impl Iterator<Item = &Row> {
    form.rows().filter(|r| r.key.starts_with(GROUP_PREFIX))
}

fn row_gid(r: &Row) -> i64 {
    r.key[GROUP_PREFIX.len()..].parse().unwrap_or(-1)
}

/// `checkedGroupIDs` in the list's order.
fn checked(form: &Form, values: &[String]) -> Vec<i64> {
    form.rows()
        .zip(values)
        .filter(|(r, v)| r.key.starts_with(GROUP_PREFIX) && v.as_str() == "true")
        .map(|(r, _)| row_gid(r))
        .collect()
}

/// `onEnd`'s `gids = checkedGroupIDs()`, once the window has listed the groups.
fn finish(o: &mut Obj, ctx: &Ctx) {
    if group_rows(ctx.form).next().is_none() {
        return;
    }
    let gids = checked(ctx.form, ctx.values);
    o.insert("gid".into(), gids.first().copied().unwrap_or(-1).into());
    o.insert("gids".into(), gids.into());
}

/// `onEnd`'s refusals (an empty name, no group) and what the spin boxes would not let through.
fn extra(form: &Form, values: &[String], bean: &Obj) -> Vec<Issue> {
    let mut out = Vec::new();
    let value = |key: &str| {
        form.index(key)
            .and_then(|i| values.get(i))
            .map_or("", |v| v.trim())
    };
    if value("name").is_empty() {
        out.push(Issue::error("name", "Name cannot be empty."));
    }
    let gids = bean
        .get("gids")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());
    if !gids {
        out.push(Issue::error("gids", NO_GROUP));
    }
    let build_limit = value("build_limit")
        .parse::<i64>()
        .ok()
        .filter(|n| (1..=500).contains(n));
    for (key, min, max) in [
        ("build_limit", 1, model::MAX_BUILD_LIMIT),
        ("expected", 1, build_limit.unwrap_or(model::MAX_BUILD_LIMIT)),
        ("interval_sec", 10, 3600),
        ("tolerance_ms", 10, 10000),
        ("max_rtt_ms", 0, 60000),
    ] {
        let v = value(key);
        let message = if v.is_empty() {
            Some("This field is required.".to_owned())
        } else {
            v.parse::<i64>()
                .ok()
                .filter(|n| !(min..=max).contains(n))
                .map(|_| format!("Must be from {min} to {max}."))
        };
        if let Some(m) = message {
            out.push(Issue::error(key, m));
        }
    }
    out
}

// ---- What the window adds ---------------------------------------------------------------------------------

fn scratch(form: &Form, key: &str) -> Vec<String> {
    form.choices(key)
        .map(|c| c.stored.clone())
        .unwrap_or_default()
}

fn set_scratch(form: &mut Form, key: &'static str, stored: Vec<String>) {
    form.set_choices(key, Vec::new(), stored);
}

fn ints(v: &[String]) -> Vec<i64> {
    v.iter().filter_map(|s| s.parse().ok()).collect()
}

/// Rebuilds the form's rows with `rows` replacing those with keys matching `drop`, after the row `after`; every
/// other row keeps its value, the new ones take `fresh`'s.
fn splice(
    form: &mut Form,
    values: &mut Vec<String>,
    drop: impl Fn(&str) -> bool,
    after: &str,
    rows: Vec<Row>,
    fresh: Vec<String>,
) {
    let mut kept: HashMap<&'static str, String> = form
        .rows()
        .map(|r| r.key)
        .zip(values.iter().cloned())
        .collect();
    for (r, v) in rows.iter().zip(fresh) {
        kept.insert(r.key, v);
    }
    for section in &mut form.sections {
        section.rows.retain(|r| !drop(r.key));
        if let Some(i) = section.rows.iter().position(|r| r.key == after) {
            let tail = section.rows.split_off(i + 1);
            section.rows.extend(rows.iter().cloned());
            section.rows.extend(tail);
        }
    }
    *values = form
        .rows()
        .map(|r| {
            kept.get(r.key)
                .cloned()
                .unwrap_or_else(|| r.default.to_owned())
        })
        .collect();
}

/// The tier rows (`appendTierRow`) for `n` tiers, with their group combo items.
fn tier_rows(form: &mut Form, n: usize, missing: &[(i64, String)]) -> Vec<Row> {
    let listed: Vec<(i64, String)> = group_rows(form)
        .map(|r| (row_gid(r), r.label.to_owned()))
        .collect();
    let mut rows = Vec::new();
    for i in 0..n {
        let gid_key = intern(format!("tiers.{i}.gid"));
        let name_key = intern(format!("tiers.{i}.name_filter"));
        let (mut labels, mut stored) = (vec!["Any group".to_owned()], vec!["-1".to_owned()]);
        for (gid, name) in listed.iter().chain(missing) {
            labels.push(name.clone());
            stored.push(gid.to_string());
        }
        form.set_choices(gid_key, labels, stored);
        let at = intern(format!("tiers[{i}]"));
        let at_name = intern(format!("tiers[{i}].name_filter"));
        let mut group = Row::new(
            gid_key,
            intern(format!("Tier {}: Group", i + 1)),
            Kind::Choice,
            Bind::Int(gid_key),
        )
        .default("-1")
        .show(&PRIORITY);
        group.fields = Box::leak(Box::new([at]));
        let mut names = Row::new(name_key, "Names matching", Kind::Text, Bind::Text(name_key))
            .tip("Optional regular expression over the profile name, e.g. ^DE or germany|nl.")
            .show(&PRIORITY);
        names.fields = Box::leak(Box::new([at_name]));
        rows.push(group);
        rows.push(names);
        let action = |op: &str| intern(format!("pf_as_tier:{op}:{i}"));
        rows.push(
            button(
                intern(format!("tier_remove.{i}")),
                "Remove",
                action("remove"),
            )
            .show(&PRIORITY),
        );
        if i > 0 {
            rows.push(
                button(intern(format!("tier_up.{i}")), "Move up", action("up")).show(&PRIORITY),
            );
        }
        if i + 1 < n {
            rows.push(
                button(
                    intern(format!("tier_down.{i}")),
                    "Move down",
                    action("down"),
                )
                .show(&PRIORITY),
            );
        }
    }
    rows
}

fn is_tier_row(key: &str) -> bool {
    key.starts_with("tiers.")
        || key.starts_with("tier_remove.")
        || key.starts_with("tier_up.")
        || key.starts_with("tier_down.")
}

/// The stored tiers as (gid, name filter).
fn stored_tiers(o: &Obj) -> Vec<Value> {
    o.get("tiers")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

/// What the database gives the form: the groups (`fillGroups`), the tiers, the preferred profile; then, on every
/// call, the pool `onEnd` keeps and the plan summary (`planNow`) for the rows as they stand.
pub fn refresh(
    form: &mut Form,
    values: &mut Vec<String>,
    original: &mut Obj,
    profile_id: i64,
    gid: i64,
    db: &throne_db::Database,
) {
    let groups = db.groups().unwrap_or_default();
    if form.choices(BUILT).is_none() {
        set_scratch(form, BUILT, Vec::new());
        let settings = AutoSelector::parse(original).unwrap_or_default();
        let tracked = if settings.gids.is_empty() {
            vec![gid]
        } else {
            settings.gids.clone()
        };
        let mut order: Vec<i64> = groups.iter().map(|g| g.id).collect();
        for g in &tracked {
            if !order.contains(g) {
                order.push(*g);
            }
        }
        let (mut rows, mut fresh, mut missing) = (Vec::new(), Vec::new(), Vec::new());
        for g in order {
            let Some(group) = groups.iter().find(|x| x.id == g) else {
                if tracked.contains(&g) && !missing.contains(&g) {
                    missing.push(g);
                }
                continue;
            };
            // An archived group is listed only while tracked, so saving never drops it unseen.
            if group.archive && !tracked.contains(&g) {
                continue;
            }
            let key = intern(format!("{GROUP_PREFIX}{g}"));
            rows.push(
                Row::new(
                    key,
                    intern(group.name.clone()),
                    Kind::Check,
                    Bind::Action(""),
                )
                .groups(GROUPS)
                .fields(&["gids"]),
            );
            fresh.push(tracked.contains(&g).to_string());
        }
        splice(
            form,
            values,
            |k| k.starts_with(GROUP_PREFIX),
            "gids",
            rows,
            fresh,
        );
        set_scratch(
            form,
            POOL,
            settings.pool.iter().map(i64::to_string).collect(),
        );
        set_scratch(form, MISSING, missing.iter().map(i64::to_string).collect());
        build_tiers(form, values, &groups, &stored_tiers(original), None);
        if settings.pinned_id >= 0 {
            let name = db
                .profile(settings.pinned_id)
                .ok()
                .flatten()
                .map(|p| model::display_name(&p.outbound))
                .unwrap_or_else(|| "a profile that no longer exists".into());
            let text =
                format!("{name} — chosen by you, so the selector stays on it while it works");
            super::set_by_key(form, values, "pinned_id", &text);
        }
    }
    let edited = store(form, values, original);
    let mut probe = Profile::new(gid, throne_model::Outbound::from_json(edited.clone()));
    probe.id = profile_id;
    probe.profile_type = "autoselector".into();
    let key = [
        "gids",
        "name_filter",
        "country_filter",
        "build_limit",
        "strategy",
        "tiers",
    ]
    .iter()
    .map(|k| edited.get(*k).map(Value::to_string).unwrap_or_default())
    .collect::<Vec<_>>()
    .join("\u{1}");
    if scratch(form, PLAN_KEY).first() == Some(&key) {
        return;
    }
    set_scratch(form, PLAN_KEY, vec![key]);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let group = |g: i64| db.group(g).ok().flatten();
    let profile = |id: i64| db.profile(id).ok().flatten();
    let src = Source {
        group: &group,
        profile: &profile,
        now,
    };
    // `onEnd`: the pool is a ranking, so a filter change can leave entries that no longer qualify.
    let eligible = model::ranking_candidates(&probe, &src);
    let pool: Vec<i64> = ints(&scratch(form, POOL))
        .into_iter()
        .filter(|id| eligible.contains(id))
        .collect();
    original.insert("pool".into(), pool.into());
    // `planNow`: the preview also counts the tracked groups that are gone.
    let gids = checked(form, values);
    let mut preview = edited;
    if !gids.is_empty() && group_rows(form).next().is_some() {
        let mut all = gids;
        all.extend(ints(&scratch(form, MISSING)));
        preview.insert("gids".into(), all.into());
    }
    probe.outbound = throne_model::Outbound::from_json(preview);
    let prioritized = probe
        .outbound
        .json()
        .get("strategy")
        .and_then(Value::as_str)
        == Some("priority");
    let summary = summary(&model::plan(&probe, &src), prioritized);
    super::set_by_key(form, values, "plan_summary", &summary);
}

/// Lays the tier rows out for `tiers` (stored beans), with `current` (the rows' (gid, name) as edited) when given.
fn build_tiers(
    form: &mut Form,
    values: &mut Vec<String>,
    groups: &[throne_model::Group],
    tiers: &[Value],
    current: Option<Vec<(String, String)>>,
) {
    let listed: Vec<i64> = group_rows(form).map(row_gid).collect();
    let mut missing: Vec<(i64, String)> = Vec::new();
    let gids = current
        .as_ref()
        .map(|c| {
            c.iter()
                .filter_map(|(g, _)| g.parse::<i64>().ok())
                .collect::<Vec<_>>()
        })
        .unwrap_or_else(|| {
            tiers
                .iter()
                .filter_map(|t| t.get("gid").and_then(Value::as_i64))
                .collect()
        });
    for g in gids {
        // Kept selectable so saving never turns a tier for an unlisted group into "any group".
        if g >= 0 && !listed.contains(&g) && !missing.iter().any(|(m, _)| *m == g) {
            let name = groups
                .iter()
                .find(|x| x.id == g)
                .map_or_else(|| "Missing group".to_owned(), |x| x.name.clone());
            missing.push((g, name));
        }
    }
    let n = current.as_ref().map_or(tiers.len(), Vec::len);
    let rows = tier_rows(form, n, &missing);
    let fresh: Vec<String> = rows
        .iter()
        .map(|r| {
            let Some((i, field)) = r.key.strip_prefix("tiers.").and_then(|k| k.split_once('.'))
            else {
                return r.default.to_owned();
            };
            let i: usize = i.parse().unwrap_or(0);
            let raw = match &current {
                Some(c) => c
                    .get(i)
                    .map(|(g, n)| if field == "gid" { g.clone() } else { n.clone() }),
                None => tiers.get(i).map(|t| match t.get(field) {
                    Some(Value::String(s)) => s.clone(),
                    Some(v) => v.to_string(),
                    None => String::new(),
                }),
            }
            .unwrap_or_default();
            match form.choices(r.key) {
                Some(c) => c
                    .stored
                    .iter()
                    .position(|s| *s == raw)
                    .map_or(raw.clone(), |p| c.labels[p].clone()),
                None => raw,
            }
        })
        .collect();
    splice(form, values, is_tier_row, "tiers", rows, fresh);
}

/// Add, Remove, Move up and Move down on the tiers: the stored tiers move with the rows, so a row whose value did
/// not change still saves as it was.
pub fn tier_action(
    form: &mut Form,
    values: &mut Vec<String>,
    original: &mut Obj,
    op: &str,
    index: usize,
    db: &throne_db::Database,
) {
    let value = |form: &Form, values: &[String], key: &str| {
        form.index(key)
            .and_then(|i| values.get(i))
            .cloned()
            .unwrap_or_default()
    };
    let n = form
        .rows()
        .filter(|r| r.key.starts_with("tiers.") && r.key.ends_with(".gid"))
        .count();
    let mut current: Vec<(String, String)> = (0..n)
        .map(|i| {
            let gid_key = format!("tiers.{i}.gid");
            let label = value(form, values, &gid_key);
            let gid = form
                .choices(&gid_key)
                .and_then(|c| {
                    c.labels
                        .iter()
                        .position(|l| *l == label)
                        .map(|p| c.stored[p].clone())
                })
                .unwrap_or(label);
            (gid, value(form, values, &format!("tiers.{i}.name_filter")))
        })
        .collect();
    let mut stored = stored_tiers(original);
    stored.resize(n, serde_json::json!({"gid": -1, "name_filter": ""}));
    let blank = serde_json::json!({"gid": -1, "name_filter": ""});
    match op {
        "add" => {
            current.push(("-1".into(), String::new()));
            stored.push(blank);
        }
        "remove" if index < n => {
            current.remove(index);
            stored.remove(index);
        }
        "up" if index > 0 && index < n => {
            current.swap(index, index - 1);
            stored.swap(index, index - 1);
        }
        "down" if index + 1 < n => {
            current.swap(index, index + 1);
            stored.swap(index, index + 1);
        }
        _ => return,
    }
    original.insert("tiers".into(), stored.clone().into());
    let groups = db.groups().unwrap_or_default();
    build_tiers(form, values, &groups, &stored, Some(current));
}

/// "Use automatic": the pin is released at once, not on OK, as 1.4.5 writes it straight away.
pub fn unpin(form: &Form, values: &mut [String], original: &mut Obj) {
    original.insert("pinned_id".into(), (-1).into());
    super::set_by_key(form, values, "pinned_id", "");
}

/// `showPlan`.
pub fn summary(plan: &model::Plan, prioritized: bool) -> String {
    if !plan.error.is_empty() {
        return plan.error.clone();
    }
    let mut lines = vec![format!(
        "{} of {} profiles in the checked groups can be used; {} would run.",
        plan.eligible,
        plan.members_in_groups,
        plan.build.len()
    )];
    if prioritized && !plan.tier_built.is_empty() {
        let rest = plan.tier_built.len() - 1;
        let (mut counts, mut empty, mut crowded) = (Vec::new(), Vec::new(), Vec::new());
        for i in 0..=rest {
            let tier = if i < rest {
                (i + 1).to_string()
            } else {
                "everything else".into()
            };
            counts.push(format!("{tier} → {}", plan.tier_built[i]));
            if i < rest && plan.tier_built[i] == 0 {
                if plan.tier_eligible.get(i).copied().unwrap_or(0) > 0 {
                    crowded.push((i + 1).to_string());
                } else {
                    empty.push((i + 1).to_string());
                }
            }
        }
        lines.push(format!("By tier: {}.", counts.join(", ")));
        match empty.len() {
            0 => {}
            1 => lines.push(format!("No usable profile belongs to tier {}.", empty[0])),
            _ => lines.push(format!(
                "No usable profile belongs to tiers {}.",
                empty.join(", ")
            )),
        }
        match crowded.len() {
            0 => {}
            1 => lines.push(format!(
                "Too few profiles may run to cover every tier, so tier {} runs none.",
                crowded[0]
            )),
            _ => lines.push(format!(
                "Too few profiles may run to cover every tier, so tiers {} run none.",
                crowded.join(", ")
            )),
        }
    }
    if plan.missing_groups > 0 {
        lines.push(format!(
            "{} tracked group(s) no longer exist and are ignored; saving removes them.",
            plan.missing_groups
        ));
    }
    if !plan.skipped.is_empty() {
        let reasons: Vec<String> = plan
            .skipped
            .iter()
            .map(|(s, n)| format!("{n} {}", s.reason()))
            .collect();
        lines.push(format!("Skipped: {}.", reasons.join(", ")));
    }
    if plan.truncated {
        lines.push(if prioritized {
            format!(
                "More than {} profiles match, so only the best-ranked ones of each tier are kept.",
                model::POOL_CAP
            )
        } else {
            format!(
                "More than {} profiles match, so only the best-ranked ones are kept.",
                model::POOL_CAP
            )
        });
    }
    if plan.ranked_by_test > 0 {
        lines.push(format!(
            "{} have a recent test result that will be reused.",
            plan.ranked_by_test
        ));
    }
    if plan.needs_ranking {
        lines.push("The rest will be measured as the selector starts: it runs as soon as enough profiles work, and switches to the full ranking once all are measured.".into());
    }
    lines.join(" ")
}

#[cfg(test)]
mod tests {
    use super::super::{check, load, place_refusal, states};
    use super::*;
    use serde_json::json;
    use throne_model::diag::config::apply_window;

    /// A fresh 1.4.5 bean (`autoSelector`'s defaults through `ExportToJson`), named and tracking `gids`.
    fn fresh(gids: &[i64]) -> Obj {
        AutoSelector {
            name: "Auto".into(),
            gids: gids.to_vec(),
            ..AutoSelector::default()
        }
        .export()
    }

    fn set(f: &Form, v: &mut [String], key: &str, text: &str) {
        let i = f.index(key).unwrap_or_else(|| panic!("no row {key}"));
        v[i] = text.into();
    }

    fn row<'a>(f: &Form, list: &'a [String], key: &str) -> &'a str {
        &list[f.index(key).unwrap_or_else(|| panic!("no row {key}"))]
    }

    fn saved(o: &Obj) -> Result<Obj, String> {
        let mut p = Profile::new(1, throne_model::Outbound::from_json(o.clone()));
        p.id = 7;
        p.profile_type = "autoselector".into();
        apply_window(&p, o.clone(), &|_| None)
            .map(|(out, _)| out.json().clone())
            .map_err(|e| format!("{e:?}"))
    }

    #[test]
    fn fresh_bean_round_trips() {
        let f = form();
        let o = fresh(&[1]);
        let v = load(&f, &o);
        assert_eq!(store(&f, &v, &o), o);
        assert_eq!(row(&f, &v, "strategy"), "Fastest");
        assert_eq!(row(&f, &v, "build_limit"), "300");
        assert_eq!(row(&f, &v, "interrupt_on_switch"), "true");
        assert_eq!(row(&f, &v, "balance_mode"), "Rotate every 30 s");
        assert_eq!(row(&f, &v, "tiers"), TIERS_HINT);
        let c = check(&f, &v, &o);
        assert!(!c.has_error, "{c:?}");
        assert_eq!(
            saved(&o).unwrap(),
            o,
            "apply_window stores the bean as ExportToJson writes it"
        );
        let s = states(&f, &v);
        for hidden in [
            "tiers",
            "tier_add",
            "balance_mode",
            "pinned_id",
            "pinned_clear",
        ] {
            assert!(!s[f.index(hidden).unwrap()].visible, "{hidden}");
        }
    }

    #[test]
    fn edits_store_what_on_end_stores() {
        let f = form();
        let o = fresh(&[1]);
        let mut v = load(&f, &o);
        set(&f, &mut v, "interrupt_on_switch", "false");
        set(&f, &mut v, "balance", "true");
        set(&f, &mut v, "balance_mode", "Per connection");
        set(&f, &mut v, "max_rtt_ms", "800");
        set(&f, &mut v, "name_filter", "de|nl");
        set(&f, &mut v, "test_url", "https://cp.cloudflare.com/");
        assert!(states(&f, &v)[f.index("balance_mode").unwrap()].visible);
        let out = saved(&store(&f, &v, &o)).unwrap();
        assert_eq!(
            out["interrupt_on_switch"], false,
            "unchecked is stored, not dropped"
        );
        assert_eq!(out["balance"], true);
        assert_eq!(out["balance_mode"], "connection");
        assert_eq!(out["max_rtt_ms"], 800);
        assert_eq!(out["name_filter"], "de|nl");
        assert_eq!(out["test_url"], "https://cp.cloudflare.com/");
        // Normalize: Keep ready never exceeds Run the best.
        set(&f, &mut v, "build_limit", "2");
        set(&f, &mut v, "expected", "2");
        assert_eq!(saved(&store(&f, &v, &o)).unwrap()["expected"], 2);
    }

    #[test]
    fn issues_land_under_their_rows() {
        let f = form();
        let o = fresh(&[1]);
        let mut v = load(&f, &o);
        set(&f, &mut v, "name_filter", "(");
        set(&f, &mut v, "country_filter", "DEU");
        set(&f, &mut v, "connectivity_url", "ftp://x");
        set(&f, &mut v, "interval_sec", "5");
        set(&f, &mut v, "build_limit", "");
        set(&f, &mut v, "strategy", "In priority order");
        set(&f, &mut v, "name", "");
        let c = check(&f, &v, &o);
        assert!(c.has_error);
        for key in ["name_filter", "country_filter", "connectivity_url", "tiers"] {
            assert!(!row(&f, &c.errors, key).is_empty(), "{key}: {c:?}");
        }
        assert_eq!(
            row(&f, &c.errors, "interval_sec"),
            "Must be from 10 to 3600."
        );
        assert_eq!(row(&f, &c.errors, "build_limit"), "This field is required.");
        assert_eq!(row(&f, &c.errors, "name"), "Name cannot be empty.");
        assert_eq!(
            row(&f, &c.errors, "tiers"),
            "Add at least one tier to choose in priority order."
        );
        let o = fresh(&[]);
        let c = check(&f, &load(&f, &o), &o);
        assert_eq!(row(&f, &c.errors, "gids"), NO_GROUP);
        let placed = place_refusal(&f, &v, "The profile is not valid\ntest_url: Bad URL.");
        assert_eq!(row(&f, &placed.errors, "test_url"), "Bad URL.");
    }

    fn ss(gid: i64, name: &str) -> Profile {
        let o =
            throne_model::parse_link(&format!("ss://YWVzLTEyOC1nY206dGVzdA@1.2.3.4:8388#{name}"))
                .unwrap();
        Profile::new(gid, o)
    }

    #[test]
    fn groups_tiers_pool_and_plan_from_the_database() {
        let mut db = throne_db::Database::open_in_memory().unwrap();
        let first = db.groups().unwrap()[0].id;
        let second = db.add_group("Second", "").unwrap();
        let a = db.add_profile(&mut ss(first, "de-1")).unwrap();
        let b = db.add_profile(&mut ss(second, "nl-1")).unwrap();
        // An empty group list shows the profile's own group checked, as `onStart` does.
        let mut o = fresh(&[]);
        o.insert("pool".into(), json!([a, b]));
        o.insert("pinned_id".into(), json!(a));
        let mut f = form();
        let mut v = load(&f, &o);
        refresh(&mut f, &mut v, &mut o, 9, first, &db);
        let g1 = format!("{GROUP_PREFIX}{first}");
        let g2 = format!("{GROUP_PREFIX}{second}");
        assert_eq!(row(&f, &v, &g1), "true");
        assert_eq!(row(&f, &v, &g2), "false");
        assert!(row(&f, &v, "pinned_id").starts_with("de-1 — chosen by you"));
        assert!(
            row(&f, &v, "plan_summary")
                .starts_with("1 of 1 profiles in the checked groups can be used"),
            "{}",
            row(&f, &v, "plan_summary")
        );
        // The pool keeps only what the edited filters still rank.
        assert_eq!(o["pool"], json!([a]));
        // Both groups, in the list's order; the pool follows.
        set(&f, &mut v, &g2, "true");
        refresh(&mut f, &mut v, &mut o, 9, first, &db);
        assert_eq!(o["pool"], json!([a, b]), "filtered from the pool as stored");
        let out = saved(&store(&f, &v, &o)).unwrap();
        assert_eq!(out["gids"], json!([first, second]));
        assert_eq!(out["gid"], json!(first));
        // None checked is refused under the group list.
        set(&f, &mut v, &g1, "false");
        set(&f, &mut v, &g2, "false");
        let c = check(&f, &v, &o);
        assert_eq!(row(&f, &c.errors, "gids"), NO_GROUP);
        set(&f, &mut v, &g1, "true");
        // Tiers: add two, pick a group for the second, move it up, remove the other.
        set(&f, &mut v, "strategy", "In priority order");
        tier_action(&mut f, &mut v, &mut o, "add", 0, &db);
        tier_action(&mut f, &mut v, &mut o, "add", 0, &db);
        set(&f, &mut v, "tiers.0.name_filter", "^de");
        set(&f, &mut v, "tiers.1.gid", "Second");
        let c = check(&f, &v, &o);
        assert!(!c.has_error, "{c:?}");
        tier_action(&mut f, &mut v, &mut o, "up", 1, &db);
        assert_eq!(row(&f, &v, "tiers.0.gid"), "Second");
        assert_eq!(row(&f, &v, "tiers.1.name_filter"), "^de");
        assert!(f.index("tier_up.0").is_none() && f.index("tier_down.0").is_some());
        let out = saved(&store(&f, &v, &o)).unwrap();
        assert_eq!(
            out["tiers"],
            json!([{"gid": second, "name_filter": ""}, {"gid": -1, "name_filter": "^de"}])
        );
        tier_action(&mut f, &mut v, &mut o, "remove", 0, &db);
        let out = saved(&store(&f, &v, &o)).unwrap();
        assert_eq!(out["tiers"], json!([{"gid": -1, "name_filter": "^de"}]));
        // A tier matching anything is flagged on its own row.
        set(&f, &mut v, "tiers.0.name_filter", "");
        let c = check(&f, &v, &o);
        assert_eq!(
            row(&f, &c.errors, "tiers.0.gid"),
            "Pick a group or enter a name pattern for this tier."
        );
        set(&f, &mut v, "tiers.0.name_filter", "(");
        let c = check(&f, &v, &o);
        assert!(
            !row(&f, &c.errors, "tiers.0.name_filter").is_empty(),
            "{c:?}"
        );
        // "Use automatic".
        unpin(&f, &mut v, &mut o);
        assert!(!states(&f, &v)[f.index("pinned_clear").unwrap()].visible);
        set(&f, &mut v, "tiers.0.name_filter", "x");
        assert_eq!(saved(&store(&f, &v, &o)).unwrap()["pinned_id"], -1);
    }

    #[test]
    fn a_missing_tracked_group_keeps_its_tier() {
        let mut db = throne_db::Database::open_in_memory().unwrap();
        let first = db.groups().unwrap()[0].id;
        db.add_profile(&mut ss(first, "de-1")).unwrap();
        let mut o = fresh(&[first, 99]);
        o.insert("strategy".into(), json!("priority"));
        o.insert("tiers".into(), json!([{"gid": 99, "name_filter": ""}]));
        let mut f = form();
        let mut v = load(&f, &o);
        refresh(&mut f, &mut v, &mut o, 9, first, &db);
        assert_eq!(row(&f, &v, "tiers.0.gid"), "Missing group");
        assert!(
            row(&f, &v, "plan_summary").contains("1 tracked group(s) no longer exist"),
            "{}",
            row(&f, &v, "plan_summary")
        );
        // Saving drops the missing group from the list, but the tier keeps it.
        let out = saved(&store(&f, &v, &o)).unwrap();
        assert_eq!(out["gids"], json!([first]));
        assert_eq!(out["tiers"], json!([{"gid": 99, "name_filter": ""}]));
    }
}
