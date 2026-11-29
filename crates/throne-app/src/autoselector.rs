//! `Engine::AutoSelectorController` (`src/engine/autoselector/AutoSelectorController.cpp`): ranks a selector's
//! pool before its build (a URL test sweep of the members without a fresh result, starting early once enough
//! work), records what each build ran, rebuilds an exhausted pool, keeps what the core measured, and prunes
//! pools a subscription refresh changed.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use throne_db::Database;
use throne_engine::{ConnectionState, Engine, Prepare, StartInfo};
use throne_model::autoselector::{self as model, AutoSelector, Source};
use throne_model::{Outbound, Profile};

/// Shared by the hooks of one builder, and by the sweeps that outlive a start.
#[derive(Default, Clone)]
pub struct Controller {
    /// Sweeps of ours still running; a start meanwhile builds from the pool as it stands.
    ranking_in_flight: Arc<AtomicUsize>,
    /// Set by a rebuild that ranked already, so that its start skips ranking.
    ranked_for: Arc<Mutex<Option<i64>>>,
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn log(line: &str) {
    crate::logbuf::push(line);
}

/// Runs `f` with a plan source over `db`.
fn with_source<T>(db: &Database, f: impl FnOnce(&Source) -> T) -> T {
    let group = |gid: i64| db.group(gid).ok().flatten();
    let profile = |id: i64| db.profile(id).ok().flatten();
    f(&Source {
        group: &group,
        profile: &profile,
        now: now(),
    })
}

/// Saves a selector's settings the way `ProfilesRepo::Save` does (`ExportToJson`).
fn save_selector(db: &Database, selector: &Profile, settings: &AutoSelector) {
    let mut p = selector.clone();
    p.outbound = Outbound::from_json(settings.export());
    if let Err(e) = db.save_profile(&p) {
        tracing::warn!("saving auto selector {}: {e}", p.id);
    }
}

/// `RerankAutoSelectorPool`: ranks and saves the pool; how many it holds.
fn rerank(db: &Database, selector_id: i64, untrusted: &[i64]) -> usize {
    let Some(selector) = db.profile(selector_id).ok().flatten() else {
        return 0;
    };
    let Some(mut settings) = model::settings_of(&selector) else {
        return 0;
    };
    let Some(pool) = with_source(db, |src| model::rerank_pool(&selector, src, untrusted)) else {
        return 0;
    };
    let ranked = pool.len();
    settings.pool = pool;
    settings.pool_ranked_at = now();
    save_selector(db, &selector, &settings);
    ranked
}

/// `RunningSelectorOf` and `SelectorBehindHops` for a profile id.
fn running_selector(db: &Database, profile_id: i64) -> Option<(Profile, bool)> {
    let profile = db.profile(profile_id).ok().flatten()?;
    let lookup = |id: i64| db.profile(id).ok().flatten();
    let group = |gid: i64| db.group(gid).ok().flatten();
    let selector = model::running_selector_of(&profile, &lookup)?;
    let behind = model::selector_behind_hops(&profile, &lookup, &group);
    Some((selector, behind))
}

impl Controller {
    /// `rankBeforeStart` / `onPoolExhausted`.
    pub async fn prepare(
        &self,
        engine: &Engine,
        db_path: &Path,
        profile_id: i64,
        why: Prepare,
    ) -> bool {
        match why {
            Prepare::Start => {
                self.rank_before_start(engine, db_path, profile_id).await;
                true
            }
            Prepare::Exhausted => self.on_pool_exhausted(engine, db_path, profile_id).await,
        }
    }

    async fn rank_before_start(&self, engine: &Engine, db_path: &Path, profile_id: i64) {
        // Right after a rebuild ranked, ranking again would undo an early start's untrusted order.
        let just_ranked = self.ranked_for.lock().expect("ranked").take() == Some(profile_id);
        if self.ranking_in_flight.load(Ordering::SeqCst) > 0 || just_ranked {
            return;
        }
        let selector_id = {
            let Ok(db) = Database::open(db_path) else {
                return;
            };
            // Behind fixed hops a direct test says nothing about a member, so the core ranks them itself.
            let Some((selector, false)) = running_selector(&db, profile_id) else {
                return;
            };
            let plan = with_source(&db, |src| model::plan(&selector, src));
            if !plan.error.is_empty() {
                return;
            }
            if !plan.needs_ranking {
                // Results stored since the last sweep reorder the pool this build takes.
                rerank(&db, selector.id, &[]);
                return;
            }
            selector.id
        };
        self.rank(engine, db_path, profile_id, selector_id, Vec::new())
            .await;
    }

    async fn on_pool_exhausted(&self, engine: &Engine, db_path: &Path, profile_id: i64) -> bool {
        let (selector, behind, last_built) = {
            let Ok(db) = Database::open(db_path) else {
                return false;
            };
            let Some((selector, behind)) = running_selector(&db, profile_id) else {
                return false;
            };
            let last_built = model::settings_of(&selector)
                .map(|s| s.last_built)
                .unwrap_or_default();
            if behind {
                let plan = with_source(&db, |src| model::plan(&selector, src));
                if !plan.error.is_empty() || plan.pool.len() <= plan.build.len() {
                    return false;
                }
                if let (Some(pool), Some(mut settings)) = (
                    model::demoted_pool(&plan, &last_built),
                    model::settings_of(&selector),
                ) {
                    settings.pool = pool;
                    save_selector(&db, &selector, &settings);
                }
                log(
                    "[Auto selector] Every running profile stopped working through the hops in front of it — rebuilding with the next candidates.",
                );
                *self.ranked_for.lock().expect("ranked") = Some(profile_id);
                return true;
            }
            (selector, behind, last_built)
        };
        debug_assert!(!behind);
        log(
            "[Auto selector] Every running profile stopped working — rebuilding from the next best candidates.",
        );
        self.rank(engine, db_path, profile_id, selector.id, last_built)
            .await;
        *self.ranked_for.lock().expect("ranked") = Some(profile_id);
        true
    }

    /// `rank`: measures the members without a fresh result (and `stale` ones), then reranks. Returns once
    /// the sweep ends, or as soon as enough members work; the sweep then runs on, and a rebuild follows when
    /// the full ranking changes what the running selector holds (`finishEarlySweep`).
    async fn rank(
        &self,
        engine: &Engine,
        db_path: &Path,
        profile_id: i64,
        selector_id: i64,
        stale: Vec<i64>,
    ) {
        let (needed, working_before, quorum) = {
            let Ok(db) = Database::open(db_path) else {
                return;
            };
            let Some(selector) = db.profile(selector_id).ok().flatten() else {
                return;
            };
            let (needed, working) = with_source(&db, |src| {
                model::unmeasured_candidates(&selector, src, &stale)
            });
            if needed.is_empty() {
                let ranked = rerank(&db, selector_id, &[]);
                log(&format!(
                    "[Auto selector] Reusing existing test results; ranked {ranked} profiles."
                ));
                return;
            }
            (needed, working, model::start_quorum(&selector))
        };
        log(&format!(
            "[Auto selector] Measuring {} not-yet-tested profiles...",
            needed.len()
        ));
        self.ranking_in_flight.fetch_add(1, Ordering::SeqCst);
        let started_at = now();
        let (done_tx, mut done) = tokio::sync::watch::channel(false);
        {
            let (engine, path, ids) = (engine.clone(), db_path.to_owned(), needed.clone());
            tokio::spawn(async move {
                if let Err(e) = crate::testrunner::url_test(&engine, &path, &ids).await {
                    log(&e.to_string());
                }
                let _ = done_tx.send(true);
            });
        }
        // The results land in the database as they come; count the members that work.
        let mut early = false;
        loop {
            if *done.borrow() {
                break;
            }
            if quorum > 0
                && let Ok(db) = Database::open(db_path)
                && let Some(selector) = db.profile(selector_id).ok().flatten()
            {
                let t = now();
                let mut measured = 0;
                let mut working = 0;
                for p in needed
                    .iter()
                    .filter_map(|id| db.profile(*id).ok().flatten())
                {
                    if p.latency_at >= started_at && p.latency != 0 {
                        measured += 1;
                        if model::member_works(&selector, &p, t) {
                            working += 1;
                        }
                    }
                }
                if working_before + working >= quorum {
                    // The early build takes the working members first; the core probes the unmeasured rest.
                    let untrusted: Vec<i64> = stale
                        .iter()
                        .copied()
                        .filter(|id| {
                            db.profile(*id)
                                .ok()
                                .flatten()
                                .is_none_or(|p| p.latency_at < started_at || p.latency == 0)
                        })
                        .collect();
                    rerank(&db, selector_id, &untrusted);
                    log(&format!(
                        "[Auto selector] {} working profiles found; starting now while the remaining {} are still being measured.",
                        working_before + working,
                        needed.len().saturating_sub(measured)
                    ));
                    early = true;
                    break;
                }
            }
            tokio::select! {
                _ = done.changed() => {}
                _ = tokio::time::sleep(Duration::from_millis(200)) => {}
            }
        }
        if !early {
            if let Ok(db) = Database::open(db_path) {
                let ranked = rerank(&db, selector_id, &[]);
                log(&format!("[Auto selector] Ranked {ranked} profiles."));
            }
            self.ranking_in_flight.fetch_sub(1, Ordering::SeqCst);
            return;
        }
        // finishEarlySweep, once the sweep ends.
        let (me, engine, path) = (self.clone(), engine.clone(), db_path.to_owned());
        tokio::spawn(async move {
            let _ = done.wait_for(|d| *d).await;
            me.ranking_in_flight.fetch_sub(1, Ordering::SeqCst);
            me.finish_early_sweep(&engine, &path, profile_id, selector_id)
                .await;
        });
    }

    /// `finishEarlySweep`: reranks once the early start has settled, and rebuilds the selector if it still
    /// runs and the full ranking changes its build.
    async fn finish_early_sweep(
        &self,
        engine: &Engine,
        db_path: &Path,
        profile_id: i64,
        selector_id: i64,
    ) {
        while engine.state() == ConnectionState::Connecting {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let changed = {
            let Ok(db) = Database::open(db_path) else {
                return;
            };
            let ranked = rerank(&db, selector_id, &[]);
            log(&format!("[Auto selector] Ranked {ranked} profiles."));
            let Some(selector) = db.profile(selector_id).ok().flatten() else {
                return;
            };
            with_source(&db, |src| model::build_changed(&selector, src))
        };
        if !changed
            || engine.state() != ConnectionState::Running
            || engine.running_profile().await != Some(profile_id)
        {
            return;
        }
        log(
            "[Auto selector] Every profile is measured and the best ones changed — rebuilding with the full ranking.",
        );
        *self.ranked_for.lock().expect("ranked") = Some(profile_id);
        let outcome = engine.start(profile_id).await;
        if outcome != throne_engine::StartOutcome::Started {
            tracing::warn!("rebuilding the auto selector failed: {outcome:?}");
        }
    }
}

/// `noteBuilt`: records what the build runs in the selector (`lastBuilt`, its time, the usage history).
pub fn note_built(db_path: &Path, info: &StartInfo) {
    let Some(built) = &info.auto_selector else {
        return;
    };
    let Ok(db) = Database::open(db_path) else {
        return;
    };
    let Some(selector) = db.profile(built.selector_id).ok().flatten() else {
        return;
    };
    let Some(mut settings) = model::settings_of(&selector) else {
        return;
    };
    let mut ids = Vec::new();
    let mut names = HashMap::new();
    for (_, id) in &built.members {
        let Some(member) = db.profile(*id).ok().flatten() else {
            continue;
        };
        ids.push(*id);
        names.insert(*id, model::display_name(&member.outbound));
    }
    let t = now();
    settings.last_built = ids.clone();
    settings.last_built_at = t;
    settings.record_history(&ids, &names, t);
    save_selector(&db, &selector, &settings);
    log(&format!(
        "[Auto selector] Running the best {} of {} ranked profiles.",
        ids.len(),
        settings.pool.len()
    ));
}

/// `PersistHealth`: the core's measurements become the members' test results.
pub fn persist_health(db_path: &Path, latencies: &[(i64, i64)]) {
    let Ok(db) = Database::open(db_path) else {
        return;
    };
    let t = now();
    for (id, latency) in latencies {
        if db
            .profile(*id)
            .ok()
            .flatten()
            .is_some_and(|p| p.latency != *latency)
            && let Err(e) = db.set_latency(*id, *latency, t)
        {
            tracing::warn!("saving the latency of {id}: {e}");
        }
    }
}

/// A group's members and their stored beans, taken before a subscription refresh.
pub fn snapshot_group(db: &Database, gid: i64) -> HashMap<i64, String> {
    db.profiles_in_group(gid)
        .unwrap_or_default()
        .into_iter()
        .map(|p| {
            (
                p.id,
                serde_json::Value::Object(p.outbound.json().clone()).to_string(),
            )
        })
        .collect()
}

/// `onSubscriptionGroupChanged`: prunes the pools of the selectors tracking `gid` of profiles the refresh
/// deleted, and names the profile to restart when the running selector was running on a deleted or replaced
/// member.
pub fn after_refresh(
    db: &Database,
    gid: i64,
    before: &HashMap<i64, String>,
    running: Option<i64>,
) -> Option<i64> {
    let after = snapshot_group(db, gid);
    // Deleted members, and members whose bean the refresh replaced in place.
    let disturbed: Vec<i64> = before
        .iter()
        .filter(|(id, bean)| after.get(id) != Some(*bean))
        .map(|(id, _)| *id)
        .collect();
    let running_selector = running.and_then(|id| running_selector(db, id).map(|(s, _)| s.id));
    let mut restart = None;
    for selector in db.all_profiles().unwrap_or_default() {
        let Some(mut settings) = model::settings_of(&selector) else {
            continue;
        };
        if !settings.tracks(gid) {
            continue;
        }
        let gone = |id: &i64| db.profile(*id).ok().flatten().is_none();
        let pool_before = settings.pool.len();
        let built_before = settings.last_built.len();
        settings.pool.retain(|id| !gone(id));
        settings.last_built.retain(|id| !gone(id));
        let pruned_built = built_before - settings.last_built.len();
        if pool_before != settings.pool.len() || pruned_built > 0 {
            save_selector(db, &selector, &settings);
        }
        if running_selector != Some(selector.id) {
            continue;
        }
        // A replaced member keeps its id, so only the disturbed set spots it.
        if pruned_built > 0 || settings.last_built.iter().any(|id| disturbed.contains(id)) {
            restart = running;
        }
    }
    if restart.is_some() {
        log("[Auto selector] The subscription replaced profiles it was running on — rebuilding.");
    }
    restart
}
