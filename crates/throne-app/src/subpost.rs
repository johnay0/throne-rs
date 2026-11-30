//! What a subscription refresh hands to the core (`GroupUpdater::SetUrlTester` / `SetCountryTester`, set by
//! `EngineHost`): `IsValid` for "remove invalid" while the refresh runs, then the exit-country test the country
//! rules wait for and the group's URL test, each followed by its step (`afterCountryTest`, `afterUrlTest`).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use throne_db::Database;
use throne_engine::Engine;
use throne_model::Profile;
use throne_sub::{AfterTest, PostUpdate};

/// `kValidityCheckThreads`.
const VALIDITY_CHECKS_AT_ONCE: usize = 10;

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// `invalidProfiles`: the profiles the core refuses, `None` once the core could not be asked.
pub async fn invalid_profiles(
    engine: &Engine,
    db_path: &Path,
    profiles: &[Profile],
) -> Option<HashSet<i64>> {
    let client = engine
        .client(throne_engine::supervisor::CONNECT_TIMEOUT)
        .await?;
    let (rows, settings) = {
        let db = Database::open(db_path).ok()?;
        (
            Arc::new(crate::validity::Rows::load(&db)),
            Arc::new(crate::assemble::settings(&db)),
        )
    };
    let mut invalid = HashSet::new();
    for chunk in profiles.chunks(VALIDITY_CHECKS_AT_ONCE) {
        let mut checks = tokio::task::JoinSet::new();
        for p in chunk {
            let (rows, settings, client, p) =
                (rows.clone(), settings.clone(), client.clone(), p.clone());
            checks.spawn(async move {
                let mut unreachable = false;
                let valid =
                    crate::validity::is_valid(&rows, &settings, &client, &p, &mut unreachable)
                        .await;
                (p.id, valid, unreachable)
            });
        }
        let mut unreachable = false;
        while let Some(done) = checks.join_next().await {
            let Ok((id, valid, failed)) = done else {
                unreachable = true;
                continue;
            };
            unreachable |= failed;
            if !valid {
                invalid.insert(id);
            }
        }
        if unreachable {
            return None;
        }
    }
    Some(invalid)
}

/// [`invalid_profiles`] for a refresh running outside the runtime `handle` belongs to (the updater's worker).
pub fn validator(
    handle: tokio::runtime::Handle,
    engine: Engine,
    db_path: PathBuf,
) -> impl Fn(&[Profile]) -> Option<HashSet<i64>> {
    move |profiles| handle.block_on(invalid_profiles(&engine, &db_path, profiles))
}

/// Runs a step after a test on the database: `SubscriptionGroupChanged` prunes the auto selectors tracking the
/// group, and restarts the running one when it ran on a deleted member.
async fn step(
    engine: &Engine,
    db_path: &Path,
    gid: i64,
    run: impl FnOnce(&mut Database, Option<i64>) -> Result<AfterTest, throne_db::DbError>,
) -> AfterTest {
    let running = engine.running_profile().await;
    let Ok(mut db) = Database::open(db_path) else {
        return AfterTest::default();
    };
    let before = crate::autoselector::snapshot_group(&db, gid);
    let mut done = run(&mut db, running).unwrap_or_else(|e| AfterTest {
        log: vec![e.to_string()],
        ..Default::default()
    });
    done.log.extend(db.take_hop_log());
    if let Some(id) = crate::autoselector::after_refresh(&db, gid, &before, running) {
        let engine = engine.clone();
        tokio::spawn(async move { engine.start(id).await });
    }
    done
}

/// The tests after a refresh of `gid`, one after the other, each waiting for any test already running
/// (`queueUrlTests`, `queueIpTests`). `emit` gets the lines 1.4.5 logs, after each step.
pub async fn run(
    engine: Engine,
    db_path: PathBuf,
    gid: i64,
    post: PostUpdate,
    emit: impl Fn(Vec<String>),
) {
    let mut url_test = post.url_test;
    if !post.country_test.is_empty() {
        let name = Database::open(&db_path)
            .ok()
            .and_then(|db| db.group(gid).ok().flatten())
            .map(|g| g.name)
            .unwrap_or_default();
        emit(vec![format!(
            "Testing the exit country of {} profiles of {name} for its country rules. On a large group this takes a while.",
            post.country_test.len()
        )]);
        let ctl = crate::testrunner::Control::default();
        let tested =
            crate::testrunner::ip_test_cancellable(&engine, &db_path, &post.country_test, &ctl)
                .await;
        let mut lines = vec![match tested {
            Ok(_) => "Exit IP test finished!".to_owned(),
            Err(e) => format!("Exit IP test failed: {e}"),
        }];
        let done = step(&engine, &db_path, gid, |db, running| {
            throne_sub::after_country_test(db, running, gid)
        })
        .await;
        lines.extend(done.log);
        emit(lines);
        url_test = done.url_test;
    }
    let Some(ids) = url_test else { return };
    let since = now();
    let ctl = crate::testrunner::Control::default();
    let tested = crate::testrunner::url_test_cancellable(&engine, &db_path, &ids, &ctl).await;
    let mut lines = match tested {
        // `runUrlTests`' own tail (auto clear unavailable, the inconclusive report) comes first.
        Ok(results) => {
            crate::testrunner::end_url_session(&engine, &db_path, &ids, &results, ctl.stopped())
                .await;
            Vec::new()
        }
        Err(e) => vec![format!("URL test failed: {e}")],
    };
    let done = step(&engine, &db_path, gid, |db, running| {
        throne_sub::after_url_test(db, running, gid, since)
    })
    .await;
    lines.extend(done.log);
    emit(lines);
}

/// `ShowImportReport`'s title (`reportTitle`): a new subscription's first download, or an update.
pub fn report_title(new_subscription: bool, group: &str) -> String {
    if new_subscription {
        crate::i18n::tr("New subscription: %1").replace("%1", group)
    } else {
        crate::i18n::tr("Update of %1").replace("%1", group)
    }
}

/// `ShowImportReport`'s text: the summary, then the grouped issues.
pub fn report_text(report: &throne_model::diag::report::ImportReport) -> String {
    let mut text = report.summary();
    let details = report.details(50);
    if !details.is_empty() {
        text += "\n\n";
        text += &details;
    }
    text
}

/// The change popup (`SubscriptionDiff`): its title and body, the import problems below the change.
pub fn diff_popup(outcome: &throne_sub::UpdateOutcome) -> (String, String) {
    let title = crate::i18n::tr("Change of %1").replace("%1", &outcome.name);
    let mut body = outcome.change.trim().to_owned();
    if body.is_empty() {
        body = crate::i18n::tr("Nothing");
    }
    if outcome.report.has_problems() {
        body += &format!(
            "\n\n{}\n{}",
            crate::i18n::tr("Problems:"),
            outcome.report.summary()
        );
        let details = outcome.report.details(50);
        if !details.is_empty() {
            body += "\n";
            body += &details;
        }
    }
    (title, body)
}

/// Where a refresh shows what it did (`GroupUpdater::Surface`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Surface {
    /// The log only: automatic and batch updates.
    Log,
    /// An update the user asked for: the change popup (with "Show the changes of a subscription update"), or
    /// the import report when something went wrong.
    Diff,
    /// A new subscription's first download: the import report.
    Report,
}

/// What a finished refresh shows on `surface`: a (title, text) popup, if any.
pub fn popup(
    outcome: &throne_sub::UpdateOutcome,
    surface: Surface,
    show_change_popup: bool,
) -> Option<(String, String)> {
    if surface == Surface::Log {
        return None;
    }
    let title = report_title(surface == Surface::Report, &outcome.name);
    if !outcome.ok() {
        let mut report = outcome.report.clone();
        if surface == Surface::Report && outcome.failure == Some(throne_sub::Failure::Fetch) {
            report.add_fatal(&crate::i18n::tr("The group %1 was created, but its first download failed. Update it to try again; if the download keeps failing, try another TLS version, HTTP version or User Agent in the group's Advanced settings.").replace("%1", &outcome.name));
        }
        // A failed download, an empty or filtered-out subscription have their reasons in the report; the
        // other failures only log. throne-rs's own refusal shows too.
        if outcome.failure == Some(throne_sub::Failure::NotPorted) {
            report.add_fatal(&outcome.error);
        }
        return report.has_problems().then(|| (title, report_text(&report)));
    }
    if surface == Surface::Diff && show_change_popup {
        return Some(diff_popup(outcome));
    }
    outcome
        .report
        .has_problems()
        .then(|| (title, report_text(&outcome.report)))
}

/// `IsBeingEdited(EditTarget::Routes)`: whether the window has the routing profiles (or one routing profile's
/// editor) open for editing, asked from a worker thread.
pub fn routes_being_edited(ui: &crate::ui::Weak<crate::MainWindow>) -> bool {
    let (tx, rx) = std::sync::mpsc::channel();
    let asked = ui.upgrade_in_event_loop(move |ui| {
        let _ = tx.send(ui.get_routes_open() || ui.get_route_editor_open());
    });
    asked.is_ok()
        && rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap_or(false)
}

/// `MessageBoxScrollable` / `ShowImportReport`: a popup in the window's text viewer.
pub fn show_popup(ui: &crate::MainWindow, title: &str, text: &str) {
    use crate::ui::{ModelRc, SharedString, VecModel};
    ui.set_viewer_tabs(ModelRc::new(VecModel::from(vec![SharedString::new()])));
    ui.set_viewer_texts(ModelRc::new(VecModel::from(vec![SharedString::from(text)])));
    ui.set_viewer_current(0);
    ui.set_viewer_title(title.into());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn popups_by_surface() {
        let mut o = throne_sub::UpdateOutcome {
            name: "G".into(),
            change: "\nAdded 1 profiles:\n[+] [socks] a\n".into(),
            ..Default::default()
        };
        assert_eq!(popup(&o, Surface::Log, true), None);
        assert_eq!(
            popup(&o, Surface::Diff, true),
            Some((
                "Change of G".into(),
                "Added 1 profiles:\n[+] [socks] a".into()
            ))
        );
        // Without the change popup, a clean update shows nothing.
        assert_eq!(popup(&o, Surface::Diff, false), None);
        o.report.add_fatal("bad");
        assert_eq!(
            popup(&o, Surface::Diff, false),
            Some(("Update of G".into(), "Imported 0 profile(s).\nbad".into()))
        );
        let (_, body) = popup(&o, Surface::Diff, true).unwrap();
        assert!(body.ends_with("\n\nProblems:\nImported 0 profile(s).\nbad"));
        o.change.clear();
        o.report = Default::default();
        assert_eq!(popup(&o, Surface::Diff, true).unwrap().1, "Nothing");

        let mut failed = throne_sub::UpdateOutcome {
            name: "G".into(),
            failure: Some(throne_sub::Failure::NoGroup),
            error: "e".into(),
            ..Default::default()
        };
        // Only the log hears of a group that went away.
        assert_eq!(popup(&failed, Surface::Diff, true), None);
        failed.failure = Some(throne_sub::Failure::Fetch);
        failed
            .report
            .add_fatal("Could not download the subscription: e");
        let (title, text) = popup(&failed, Surface::Report, true).unwrap();
        assert_eq!(title, "New subscription: G");
        assert!(text.contains("The group G was created, but its first download failed."));
    }
}
