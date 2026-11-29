//! `--import FILE`: import share links / a subscription body into the current group, headless,
//! reporting like the Throne API's `POST /v1/import` (`importJson` in `src/api/remote/RouterManage.cpp`).

use std::path::Path;

use anyhow::{Context, Result};
use serde_json::json;
use throne_db::Database;
use throne_model::Profile;

/// The group an import without an explicit one goes to: `current_group` when it exists, else the first tab.
fn target_group(db: &Database) -> Result<i64> {
    let groups = db.groups()?;
    let current = db
        .setting("current_group")?
        .and_then(|v| v.trim().parse::<i64>().ok());
    Ok(match current {
        Some(id) if groups.iter().any(|g| g.id == id) => id,
        _ => groups
            .first()
            .map(|g| g.id)
            .context("no group to import into")?,
    })
}

pub fn run(db: &mut Database, file: &Path) -> Result<()> {
    let text = std::fs::read_to_string(file).with_context(|| format!("read {}", file.display()))?;
    let report = import_text(db, &text, None)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

/// Imports `text` into `group` (or the current group), answering like `importJson`.
pub fn import_text(db: &mut Database, text: &str, group: Option<i64>) -> Result<serde_json::Value> {
    import_documents(db, &[(text, "")], group)
}

/// `importDocuments`: several documents, each with the file it came from (its lone unnamed profile, or its VPN
/// profile, takes that name), imported together and reported once.
pub fn import_documents(
    db: &mut Database,
    documents: &[(&str, &str)],
    group: Option<i64>,
) -> Result<serde_json::Value> {
    let gid = match group {
        Some(g) => g,
        None => target_group(db)?,
    };
    let mut outcome = throne_model::import::ImportOutcome::default();
    for (text, name) in documents {
        let one = throne_model::import::parse_document_named(text, name);
        outcome.outbounds.extend(one.outbounds);
        outcome.failed.extend(one.failed);
        outcome.unported.extend(one.unported);
        outcome.reports.extend(one.reports);
        for kind in one.diagnostics_unported {
            if !outcome.diagnostics_unported.contains(&kind) {
                outcome.diagnostics_unported.push(kind);
            }
        }
    }
    let mut ids = Vec::new();
    for outbound in outcome.outbounds {
        ids.push(db.add_profile(&mut Profile::new(gid, outbound))?);
    }
    // `ImportSink::finish`: a sorted group places the arrivals before the import reports back.
    if let Err(e) = throne_db::health::notify(
        "reposition",
        db.reposition(
            &[(gid, ids.clone())],
            throne_model::group_order::SortInput::Membership,
        ),
    ) {
        crate::logbuf::push(&e.to_string());
    }
    let unported: Vec<_> = outcome
        .unported
        .iter()
        .map(|(kind, name, what)| json!({"type": kind, "name": name, "what": what}))
        .collect();
    let mut diag = throne_model::diag::report::ImportReport::default();
    for r in &outcome.reports {
        diag.add(r);
    }
    diag.imported = ids.len();
    let mut report = if ids.is_empty() && unported.is_empty() {
        // `GroupUpdater::importDocuments` and `importFailure`: the summary with the fatal reason added when
        // nothing else went wrong, then the first grouped issues.
        if diag.failed == 0 && diag.warned == 0 && diag.fatal.is_empty() && diag.lines().is_empty()
        {
            diag.add_fatal("No profiles were found.");
        }
        let mut message = diag.summary().trim().to_owned();
        let details = diag.details(5);
        if !details.trim().is_empty() {
            message += "\n";
            message += details.trim();
        }
        json!({"error": "nothing_imported", "failed": diag.failed, "message": message})
    } else {
        let mut r = json!({
            "group": gid,
            "imported": ids.len(),
            "profile_ids": ids,
            "failed": diag.failed,
            "warned": diag.warned,
            "issues": diag.issues_json(),
            "errors": diag.fatal,
        });
        // throne-rs only, when non-empty: entries 1.4.5 imports that throne-rs cannot yet.
        if !unported.is_empty() {
            r["unported"] = unported.into();
        }
        r
    };
    // throne-rs only, when non-empty: profile types whose import diagnostics are not ported, so `issues`
    // and `warned` may lack what 1.4.5 reports for them.
    if !outcome.diagnostics_unported.is_empty() {
        report["diagnostics_unported"] = outcome.diagnostics_unported.clone().into();
    }
    Ok(report)
}
