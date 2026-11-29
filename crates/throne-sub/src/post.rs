//! What follows the reconcile of a refresh (`GroupUpdater.cpp`): the deletes with their notices, the
//! country rules (`applyCountryRules`), and the steps after the tests the app runs once the refresh is
//! done: `afterCountryTest` and `afterUrlTest` (`removeUnavailableAndSort`).

use std::collections::HashMap;

use throne_db::{Database, HopReference};
use throne_model::subscription::{CountryRules, ImportFilter, content_key, display_type_and_name};
use throne_model::{Group, Profile};

pub(crate) type DbResult<T> = Result<T, throne_db::DbError>;

/// `kLatencyConnectOnly`.
const LATENCY_CONNECT_ONLY: i64 = -2;

/// `Profile::IsWorking`.
pub(crate) fn is_working(p: &Profile) -> bool {
    p.latency > 0 || p.latency == LATENCY_CONNECT_ONLY
}

/// `Profile::IsUnavailable`.
pub(crate) fn is_unavailable(p: &Profile) -> bool {
    p.latency < 0 && p.latency != LATENCY_CONNECT_ONLY
}

/// `DeleteOutcome`: what `deleteProfiles` removed. The running profile is kept rather than deleted.
#[derive(Debug, Default)]
pub(crate) struct Removal {
    pub deleted: Vec<i64>,
    pub kept: Vec<i64>,
    /// The groups that lost one of them as their front or landing proxy (`clearedHops`).
    pub hops: Vec<HopReference>,
}

/// `deleteProfiles`.
pub(crate) fn delete_profiles(
    db: &mut Database,
    running: Option<i64>,
    ids: &[i64],
) -> DbResult<Removal> {
    let (kept, doomed): (Vec<i64>, Vec<i64>) = ids.iter().partition(|id| Some(**id) == running);
    let deleted = db.delete_profiles(&doomed)?;
    Ok(Removal {
        deleted,
        kept,
        hops: db.take_cleared_hops(),
    })
}

/// `notice`: one "prefix name" line per name, or a count from a thousand names on.
pub(crate) fn notice(names: &[String], prefix: &str, action: &str) -> String {
    if names.len() >= 1000 {
        return format!("{prefix} {action} {}\n", names.len());
    }
    names.iter().map(|n| format!("{prefix} {n}\n")).collect()
}

/// `hopNotice`: the groups that now connect without a deleted front or landing proxy.
pub(crate) fn hop_notice(cleared: &[HopReference]) -> String {
    if cleared.is_empty() {
        return String::new();
    }
    let mut text = "\nThese groups used a deleted profile as their front or landing proxy. It was removed from them, so they connect without it:".to_owned();
    for r in cleared {
        text += &if r.front {
            format!("\n{} (front proxy)", r.group_name)
        } else {
            format!("\n{} (landing proxy)", r.group_name)
        };
    }
    text
}

/// The notice of one delete: the heading with the names, the running profile kept, the hops cleared.
pub(crate) fn removal_notice(heading: &str, names: &[String], removal: &Removal) -> String {
    let mut text = format!("\n{heading}\n{}", notice(names, "[-]", "removed"));
    if !removal.kept.is_empty() {
        text += "\nThe running profile was kept.";
    }
    text + &hop_notice(&removal.hops)
}

/// `forEachProfile(withoutSelectors(group->Profiles()))`: the members in the group's order, auto selectors
/// left out (local state, not servers the remote sent).
pub(crate) fn members_without_selectors(db: &Database, group: &Group) -> DbResult<Vec<Profile>> {
    let mut rows: HashMap<i64, Profile> = db
        .profiles_by_ids(&group.profile_order)?
        .into_iter()
        .collect();
    Ok(group
        .profile_order
        .iter()
        .filter_map(|id| rows.remove(id))
        .filter(|p| p.profile_type != "autoselector")
        .collect())
}

/// `CountryOutcome`.
#[derive(Debug, Default)]
pub(crate) struct CountryOutcome {
    /// Members with no known exit country; never removed, as a failed test is no verdict.
    pub untested: Vec<i64>,
    pub removal: Removal,
}

/// `applyCountryRules`: removes the members the country rules refuse, unless some still await their test and
/// this is not the final pass. A refused verdict is remembered only once its profile goes, so a refresh drops
/// that content before it is imported.
pub(crate) fn apply_country_rules(
    db: &mut Database,
    running: Option<i64>,
    group: &Group,
    rules: &CountryRules,
    verdicts: &mut HashMap<Vec<u8>, String>,
    final_pass: bool,
    report: &mut String,
) -> DbResult<CountryOutcome> {
    let mut outcome = CountryOutcome::default();
    let mut refused = Vec::new();
    let mut refused_names = Vec::new();
    let mut refused_verdicts = Vec::new();
    let mut accepted = 0;
    for p in members_without_selectors(db, group)? {
        let country = p.test_country.trim().to_uppercase();
        if country.is_empty() {
            outcome.untested.push(p.id);
            continue;
        }
        if rules.accepts(&country) {
            accepted += 1;
            verdicts.insert(content_key(&p.outbound), country);
            continue;
        }
        refused.push(p.id);
        refused_names.push(display_type_and_name(&p));
        refused_verdicts.push((content_key(&p.outbound), country));
    }

    let decide = !refused.is_empty() && (final_pass || outcome.untested.is_empty());
    // Like a fetch the filters would empty: rules that accept none of the tested profiles are likelier wrong
    // than meant.
    if decide && accepted == 0 {
        *report += &format!(
            "\nThe country rules accept none of the {} tested profiles, so none were removed.",
            refused.len()
        );
    } else if decide {
        let removal = delete_profiles(db, running, &refused)?;
        verdicts.extend(refused_verdicts);
        *report += &removal_notice(
            &format!(
                "Removed {} profiles outside the country rules:",
                refused_names.len()
            ),
            &refused_names,
            &removal,
        );
        outcome.removal = removal;
    }
    db.set_country_verdicts(group.id, verdicts)?;
    Ok(outcome)
}

/// What a step after a post-update test did.
#[derive(Debug, Default)]
pub struct AfterTest {
    /// The lines 1.4.5 logs.
    pub log: Vec<String>,
    /// The profiles the step deleted (`SubscriptionGroupChanged`).
    pub deleted: Vec<i64>,
    /// The members to URL-test next (`startUrlTest`), when the group asks for that test.
    pub url_test: Option<Vec<i64>>,
}

/// `GroupUpdater::afterCountryTest`: the country rules' final pass once the exit-country test of the untested
/// members ended, then the group's URL test.
pub fn after_country_test(
    db: &mut Database,
    running: Option<i64>,
    gid: i64,
) -> DbResult<AfterTest> {
    let mut step = AfterTest::default();
    let Some(group) = db.group(gid)?.filter(|g| !g.archive) else {
        return Ok(step);
    };
    let options = group.sub_options.clone();
    let filter = ImportFilter::new(&options);
    if filter.countries().active() {
        let mut verdicts = db.country_verdicts(gid)?;
        let mut report = String::new();
        let countries = apply_country_rules(
            db,
            running,
            &group,
            filter.countries(),
            &mut verdicts,
            true,
            &mut report,
        )?;
        if !countries.untested.is_empty() {
            report += &format!(
                "\n{} profiles without a test result were kept; the next update tests them again.",
                countries.untested.len()
            );
        }
        if !report.is_empty() {
            step.log.push(format!(
                "<<<<<<<< After the country test of {}:{report}",
                group.name
            ));
        }
        step.deleted = countries.removal.deleted;
    }
    if options.url_test {
        let group = db.group(gid)?.unwrap_or(group);
        step.url_test = Some(
            members_without_selectors(db, &group)?
                .iter()
                .map(|p| p.id)
                .collect(),
        );
    }
    Ok(step)
}

/// `GroupUpdater::afterUrlTest` (`removeUnavailableAndSort`): removes the members this test found unavailable
/// (`tested_since` in epoch seconds: an inconclusive or aborted test leaves the earlier result, which does not
/// count), then sorts the group by latency.
pub fn after_url_test(
    db: &mut Database,
    running: Option<i64>,
    gid: i64,
    tested_since: i64,
) -> DbResult<AfterTest> {
    let mut step = AfterTest::default();
    let Some(group) = db.group(gid)?.filter(|g| !g.archive) else {
        return Ok(step);
    };
    let options = &group.sub_options;
    if !options.url_test || (!options.remove_unavailable && !options.sort_by_latency) {
        return Ok(step);
    }
    let mut report = String::new();
    if options.remove_unavailable {
        let mut doomed = Vec::new();
        let mut names = Vec::new();
        for p in members_without_selectors(db, &group)? {
            if is_unavailable(&p) && p.latency_at >= tested_since {
                doomed.push(p.id);
                names.push(display_type_and_name(&p));
            }
        }
        if !doomed.is_empty() {
            let removal = delete_profiles(db, running, &doomed)?;
            report += &removal_notice(
                &format!("Removed {} unavailable profiles:", names.len()),
                &names,
                &removal,
            );
            step.deleted = removal.deleted;
        }
    }
    if options.sort_by_latency {
        db.sort_group(gid, throne_model::group_order::SortMethod::ByLatency, false)?;
    }
    if !report.is_empty() {
        step.log.push(format!(
            "<<<<<<<< After the URL test of {}:{report}",
            group.name
        ));
    }
    Ok(step)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn socks(name: &str, port: u16) -> Profile {
        let link = format!("socks5://127.0.0.1:{port}#{name}");
        Profile::new(-1, throne_model::parse_link(&link).expect("link"))
    }

    fn group_with(db: &mut Database, names: &[(&str, &str)]) -> (i64, Vec<i64>) {
        let gid = db.add_group("Sub", "").unwrap();
        let mut ps: Vec<Profile> = names
            .iter()
            .enumerate()
            .map(|(i, (n, c))| {
                let mut p = socks(n, 1000 + i as u16);
                p.test_country = (*c).to_owned();
                p
            })
            .collect();
        let ids = db.add_profiles(gid, &mut ps).unwrap();
        (gid, ids)
    }

    fn rules(options: serde_json::Value) -> ImportFilter {
        let options = throne_model::subscription::SubscriptionOptions::from_json(&options);
        ImportFilter::new(&options)
    }

    #[test]
    fn notices() {
        assert_eq!(
            notice(&["a".into(), "b".into()], "[-]", "removed"),
            "[-] a\n[-] b\n"
        );
        let many = vec![String::new(); 1000];
        assert_eq!(notice(&many, "[-]", "removed"), "[-] removed 1000\n");
        let hop = HopReference {
            group_id: 2,
            group_name: "G".into(),
            front: false,
            profile_id: 1,
        };
        assert!(hop_notice(&[hop]).ends_with(":\nG (landing proxy)"));
    }

    #[test]
    fn country_rules_wait_for_the_test_and_refuse_all_or_nothing() {
        let mut db = Database::open_in_memory().unwrap();
        let (gid, ids) = group_with(&mut db, &[("a", "de"), ("b", "US"), ("c", "")]);
        let filter = rules(serde_json::json!({"country_filter": "DE"}));
        let group = db.group(gid).unwrap().unwrap();
        let mut verdicts = HashMap::new();
        let mut report = String::new();
        // One still untested and a test to come: nothing is decided yet.
        let out = apply_country_rules(
            &mut db,
            None,
            &group,
            filter.countries(),
            &mut verdicts,
            false,
            &mut report,
        )
        .unwrap();
        assert_eq!(out.untested, vec![ids[2]]);
        assert!(out.removal.deleted.is_empty() && report.is_empty());
        // Only the accepted verdict is remembered so far.
        assert_eq!(verdicts.values().collect::<Vec<_>>(), vec!["DE"]);
        // The final pass removes the refused one and remembers its verdict.
        let out = apply_country_rules(
            &mut db,
            None,
            &group,
            filter.countries(),
            &mut verdicts,
            true,
            &mut report,
        )
        .unwrap();
        assert_eq!(out.removal.deleted, vec![ids[1]]);
        assert_eq!(
            report,
            "\nRemoved 1 profiles outside the country rules:\n[-] [socks] b\n"
        );
        assert_eq!(db.country_verdicts(gid).unwrap(), verdicts);
        assert_eq!(verdicts.len(), 2);

        // Rules that accept none of the tested profiles remove nothing.
        let (gid, _) = group_with(&mut db, &[("x", "US"), ("y", "FR")]);
        let group = db.group(gid).unwrap().unwrap();
        let mut verdicts = HashMap::new();
        let mut report = String::new();
        let out = apply_country_rules(
            &mut db,
            None,
            &group,
            filter.countries(),
            &mut verdicts,
            true,
            &mut report,
        )
        .unwrap();
        assert!(out.removal.deleted.is_empty());
        assert_eq!(
            report,
            "\nThe country rules accept none of the 2 tested profiles, so none were removed."
        );
        assert!(db.country_verdicts(gid).unwrap().is_empty());
    }

    #[test]
    fn after_url_test_removes_only_this_tests_failures_then_sorts() {
        let mut db = Database::open_in_memory().unwrap();
        let (gid, ids) = group_with(
            &mut db,
            &[("slow", ""), ("old", ""), ("dead", ""), ("fast", "")],
        );
        let mut group = db.group(gid).unwrap().unwrap();
        group.sub_options.url_test = true;
        group.sub_options.remove_unavailable = true;
        group.sub_options.sort_by_latency = true;
        db.save_group_subscription(&group).unwrap();
        db.set_latency(ids[0], 300, 100).unwrap();
        // Failed before this test (an inconclusive result kept it): stays.
        db.set_latency(ids[1], -1, 50).unwrap();
        db.set_latency(ids[2], -1, 100).unwrap();
        db.set_latency(ids[3], 20, 100).unwrap();
        // The running profile is kept even when it failed.
        let step = after_url_test(&mut db, Some(ids[1]), gid, 100).unwrap();
        assert_eq!(step.deleted, vec![ids[2]]);
        assert_eq!(
            step.log,
            vec![
                "<<<<<<<< After the URL test of Sub:\nRemoved 1 unavailable profiles:\n[-] [socks] dead\n"
            ]
        );
        let order = db.group(gid).unwrap().unwrap().profile_order;
        assert_eq!(order, vec![ids[3], ids[0], ids[1]]);
    }

    #[test]
    fn after_country_test_reports_untested_and_hands_on_the_url_test() {
        let mut db = Database::open_in_memory().unwrap();
        let (gid, ids) = group_with(&mut db, &[("a", "DE"), ("b", "US"), ("c", "")]);
        let mut group = db.group(gid).unwrap().unwrap();
        group.sub_options = throne_model::subscription::SubscriptionOptions::from_json(
            &serde_json::json!({"country_filter": "DE", "url_test": true}),
        );
        db.save_group_subscription(&group).unwrap();
        let step = after_country_test(&mut db, None, gid).unwrap();
        assert_eq!(step.deleted, vec![ids[1]]);
        assert_eq!(step.url_test, Some(vec![ids[0], ids[2]]));
        assert_eq!(
            step.log,
            vec![
                "<<<<<<<< After the country test of Sub:\nRemoved 1 profiles outside the country rules:\n[-] [socks] b\n\n1 profiles without a test result were kept; the next update tests them again."
            ]
        );
    }
}
