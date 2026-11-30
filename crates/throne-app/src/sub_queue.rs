//! `Subscription::GroupUpdater`'s queue (`src/configs/sub/GroupUpdater.cpp`): the process's subscription
//! refreshes (the window's, auto-update's and both Throne APIs') run one at a time on one worker thread. A group
//! already queued is not queued twice (`RefreshGroup` logs it), an API caller joins the pending refresh of its
//! group (`RefreshWithOutcome`), Update all is refused while its last batch runs (`RefreshAll`), and a group with a
//! queued or running refresh is busy (`IsBusy`).
//!
//! [`refresh`] is the job itself, the same for every caller: the refresh, its routing profile, the auto selectors
//! and the running profile it disturbed, its log lines and the tests that follow it.

use std::collections::{HashMap, HashSet, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

use throne_db::Database;
use throne_engine::Engine;
use throne_sub::{Failure, UpdateOutcome};

/// A refresh to run on the worker.
pub type Run = Box<dyn FnOnce() -> UpdateOutcome + Send>;
/// `OutcomeFinish`.
type Waiter = Box<dyn FnOnce(&UpdateOutcome) + Send>;

struct Job {
    gid: i64,
    batch: bool,
    run: Run,
}

#[derive(Default)]
struct State {
    queue: VecDeque<Job>,
    pending: HashSet<i64>,
    waiters: HashMap<i64, Vec<Waiter>>,
    pending_batch: usize,
    running: bool,
}

pub struct Updater {
    state: Mutex<State>,
    log: fn(&str),
}

/// `groupUpdaterUnfinished`'s outcome, for a job that ended without one.
fn unfinished(gid: i64) -> UpdateOutcome {
    UpdateOutcome {
        gid,
        failure: Some(Failure::Database),
        error: "The update failed unexpectedly.".into(),
        ..Default::default()
    }
}

fn panic_text(e: &(dyn std::any::Any + Send)) -> Option<String> {
    e.downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| e.downcast_ref::<String>().cloned())
}

impl Updater {
    pub fn new(log: fn(&str)) -> Self {
        Self {
            state: Mutex::new(State::default()),
            log,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `RefreshGroup`: queues `run` unless `gid` is already queued or running, which is logged with `label` (the
    /// group's name). Whether it was queued.
    pub fn refresh_group(&'static self, gid: i64, label: &str, run: Run) -> bool {
        let mut state = self.lock();
        if state.pending.contains(&gid) {
            drop(state);
            (self.log)(
                &crate::i18n::tr("Subscription update already queued: %1").replace("%1", label),
            );
            return false;
        }
        state.pending.insert(gid);
        self.enqueue_locked(
            &mut state,
            Job {
                gid,
                batch: false,
                run,
            },
        );
        true
    }

    /// `RefreshWithOutcome`: `done` gets the outcome of `gid`'s pending refresh, or of a new one `run` makes.
    pub fn refresh_with_outcome(
        &'static self,
        gid: i64,
        run: impl FnOnce() -> Run,
        done: impl FnOnce(&UpdateOutcome) + Send + 'static,
    ) {
        let mut state = self.lock();
        state.waiters.entry(gid).or_default().push(Box::new(done));
        if state.pending.contains(&gid) {
            return;
        }
        state.pending.insert(gid);
        let run = run();
        self.enqueue_locked(
            &mut state,
            Job {
                gid,
                batch: false,
                run,
            },
        );
    }

    /// [`Self::refresh_with_outcome`], awaited.
    pub async fn outcome(&'static self, gid: i64, run: impl FnOnce() -> Run) -> UpdateOutcome {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.refresh_with_outcome(gid, run, move |outcome| {
            let _ = tx.send(outcome.clone());
        });
        rx.await.unwrap_or_else(|_| unfinished(gid))
    }

    /// `RefreshAll`: one batch of `gids` (those not queued already); refused, and logged, while the last batch has
    /// a refresh queued or running. Whether it was queued.
    pub fn refresh_all(&'static self, gids: &[i64], run: impl Fn(i64) -> Run) -> bool {
        let mut state = self.lock();
        if state.pending_batch > 0 {
            drop(state);
            (self.log)("The last subscription update has not exited.");
            return false;
        }
        for &gid in gids {
            if !state.pending.insert(gid) {
                continue;
            }
            state.pending_batch += 1;
            let run = run(gid);
            self.enqueue_locked(
                &mut state,
                Job {
                    gid,
                    batch: true,
                    run,
                },
            );
        }
        true
    }

    /// `IsBusy`: a refresh of `gid` is queued or running.
    pub fn is_busy(&self, gid: i64) -> bool {
        self.lock().pending.contains(&gid)
    }

    fn enqueue_locked(&'static self, state: &mut State, job: Job) {
        state.queue.push_back(job);
        if state.running {
            return;
        }
        state.running = true;
        let spawned = std::thread::Builder::new()
            .name("sub-updater".into())
            .spawn(move || self.drain());
        if spawned.is_err() {
            state.running = false;
            (self.log)("Subscription task failed.");
        }
    }

    fn drain(&self) {
        loop {
            let job = {
                let mut state = self.lock();
                let Some(job) = state.queue.pop_front() else {
                    state.running = false;
                    return;
                };
                job
            };
            let gid = job.gid;
            let outcome = match catch_unwind(AssertUnwindSafe(job.run)) {
                Ok(outcome) => outcome,
                Err(e) => {
                    (self.log)(&match panic_text(e.as_ref()) {
                        Some(text) => format!("Subscription task failed: {text}"),
                        None => "Subscription task failed.".into(),
                    });
                    unfinished(gid)
                }
            };
            let waiting = {
                let mut state = self.lock();
                state.pending.remove(&gid);
                if job.batch {
                    state.pending_batch -= 1;
                }
                // Taken with the pending mark: a later caller queues a new refresh instead of joining this one.
                state.waiters.remove(&gid).unwrap_or_default()
            };
            for done in waiting {
                let _ = catch_unwind(AssertUnwindSafe(|| done(&outcome)));
            }
        }
    }
}

/// The process's updater (`Subscription::updater()`).
pub fn updater() -> &'static Updater {
    static UPDATER: OnceLock<Updater> = OnceLock::new();
    UPDATER.get_or_init(|| Updater::new(crate::logbuf::show))
}

/// What a refresh needs from the process.
#[derive(Clone)]
pub struct Env {
    pub db_path: PathBuf,
    pub data_dir: PathBuf,
    pub engine: Engine,
    pub handle: tokio::runtime::Handle,
}

/// A refresh's outcome and what its caller still shows.
pub struct Refreshed {
    pub outcome: UpdateOutcome,
    /// The subscription's routing profile changed the running one, which restarts.
    pub routing: bool,
    /// `sub_show_change_popup`.
    pub show_change_popup: bool,
}

/// `GroupUpdater::refresh` on the worker, with what follows it in every caller. `editing` says whether Routing
/// Settings or a routing profile editor is open (asked only when the subscription sends a routing profile);
/// `changed` runs after each test step that follows the refresh.
pub fn refresh(
    env: &Env,
    gid: i64,
    editing: &dyn Fn() -> bool,
    changed: impl Fn() + Send + 'static,
) -> Refreshed {
    let Env {
        db_path,
        data_dir,
        engine,
        handle,
    } = env;
    let running = handle.block_on(engine.running_profile());
    let mut db = match Database::open(db_path) {
        Ok(db) => db,
        Err(e) => {
            return Refreshed {
                outcome: UpdateOutcome {
                    gid,
                    failure: Some(Failure::Database),
                    error: e.to_string(),
                    ..Default::default()
                },
                routing: false,
                show_change_popup: false,
            };
        }
    };
    let settings = crate::assemble::settings(&db);
    let validator = crate::subpost::validator(handle.clone(), engine.clone(), db_path.clone());
    let live = |line: &str| crate::logbuf::show(line);
    let ctx = throne_sub::Context {
        settings: &settings,
        config_dir: data_dir,
        request: crate::net::request_state(),
        running_profile: running,
        allow_stopping_active_profile: db
            .setting("allow_stopping_active_profile")
            .ok()
            .flatten()
            .is_some_and(|v| v == "true"),
        now: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64),
        validator: Some(&validator),
        country_tester: true,
        log: Some(&live),
    };
    let before = crate::autoselector::snapshot_group(&db, gid);
    let mut outcome = throne_sub::refresh(&mut db, &ctx, gid);
    let editing = outcome.routing.is_some() && editing();
    let routing = crate::routes_remote::import_subscription_route(
        &db,
        db_path,
        &mut outcome,
        running,
        editing,
    );
    if outcome.ok()
        && let Some(id) = crate::autoselector::after_refresh(&db, gid, &before, running)
    {
        let engine = engine.clone();
        handle.spawn(async move { engine.start(id).await });
    }
    for line in &outcome.log {
        crate::logbuf::show(line);
    }
    // `allow_stopping_active_profile`: the deleted or replaced running profile stops, and its successor starts
    // from idle (`subscriptionReplacedRunning`); whatever was started meanwhile wins.
    if outcome.stopped_running {
        handle.block_on(engine.stop());
        if let Some(id) = outcome.successor {
            let engine = engine.clone();
            handle.spawn(async move {
                if engine.state() == throne_engine::ConnectionState::Idle {
                    let _ = engine.start(id).await;
                }
            });
        }
    }
    if !outcome.ok() {
        crate::logbuf::show(&format!("[ERROR] {}", outcome.error));
    }
    if outcome.ok() && !outcome.post.is_empty() {
        handle.spawn(crate::subpost::run(
            engine.clone(),
            db_path.clone(),
            gid,
            std::mem::take(&mut outcome.post),
            move |lines| {
                for line in &lines {
                    crate::logbuf::show(line);
                }
                changed();
            },
        ));
    }
    Refreshed {
        outcome,
        routing,
        show_change_popup: settings.sub_show_change_popup,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    static LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());

    fn log(line: &str) {
        LOG.lock().unwrap().push(line.to_owned());
    }

    fn logged(needle: &str) -> usize {
        LOG.lock()
            .unwrap()
            .iter()
            .filter(|l| l.contains(needle))
            .count()
    }

    /// A job that waits for `go` and reports it ran.
    fn gated(gid: i64, go: mpsc::Receiver<()>, ran: mpsc::Sender<i64>) -> Run {
        Box::new(move || {
            let _ = go.recv();
            let _ = ran.send(gid);
            UpdateOutcome {
                gid,
                added: gid as usize,
                ..Default::default()
            }
        })
    }

    #[test]
    fn one_at_a_time_without_duplicates_and_callers_joined() {
        let updater: &'static Updater = Box::leak(Box::new(Updater::new(log)));
        let (ran_tx, ran) = mpsc::channel();
        let (go1, gate1) = mpsc::channel();
        let (go2, gate2) = mpsc::channel();
        assert!(updater.refresh_group(1, "One", gated(1, gate1, ran_tx.clone())));
        assert!(updater.refresh_group(2, "Two", gated(2, gate2, ran_tx.clone())));
        assert!(updater.is_busy(1) && updater.is_busy(2) && !updater.is_busy(3));
        // Queued already: logged, not queued again.
        assert!(!updater.refresh_group(2, "Two", Box::new(|| unreachable!())));
        assert_eq!(logged("Subscription update already queued: Two"), 1);
        // An API caller joins the pending refresh of 2.
        let (joined_tx, joined) = mpsc::channel();
        updater.refresh_with_outcome(
            2,
            || -> Run { Box::new(|| unreachable!()) },
            move |o| {
                let _ = joined_tx.send(o.added);
            },
        );
        go1.send(()).unwrap();
        assert_eq!(ran.recv().unwrap(), 1);
        // 2 waits for 1 to end: one worker.
        assert!(joined.try_recv().is_err());
        go2.send(()).unwrap();
        assert_eq!(ran.recv().unwrap(), 2);
        assert_eq!(joined.recv().unwrap(), 2);
        while updater.is_busy(2) {
            std::thread::yield_now();
        }
        // Done: a new caller queues a new refresh.
        let (again_tx, again) = mpsc::channel();
        updater.refresh_with_outcome(
            2,
            || -> Run {
                Box::new(|| UpdateOutcome {
                    added: 7,
                    ..Default::default()
                })
            },
            move |o| {
                let _ = again_tx.send(o.added);
            },
        );
        assert_eq!(again.recv().unwrap(), 7);
    }

    #[test]
    fn update_all_is_refused_while_its_batch_runs() {
        let updater: &'static Updater = Box::leak(Box::new(Updater::new(log)));
        let (ran_tx, ran) = mpsc::channel();
        let (go, gate) = mpsc::channel();
        let gate = Mutex::new(Some(gate));
        assert!(updater.refresh_all(&[10, 11], |gid| {
            match gate.lock().unwrap().take() {
                Some(gate) => gated(gid, gate, ran_tx.clone()),
                None => {
                    let ran = ran_tx.clone();
                    Box::new(move || {
                        let _ = ran.send(gid);
                        UpdateOutcome::default()
                    })
                }
            }
        }));
        assert!(!updater.refresh_all(&[12], |_| unreachable!()));
        assert_eq!(logged("The last subscription update has not exited."), 1);
        go.send(()).unwrap();
        assert_eq!(ran.recv().unwrap(), 10);
        assert_eq!(ran.recv().unwrap(), 11);
        while updater.is_busy(11) {
            std::thread::yield_now();
        }
        let (tx, rx) = mpsc::channel();
        assert!(updater.refresh_all(&[12], |gid| {
            let tx = tx.clone();
            Box::new(move || {
                let _ = tx.send(gid);
                UpdateOutcome::default()
            })
        }));
        assert_eq!(rx.recv().unwrap(), 12);
    }

    #[test]
    fn a_panicking_refresh_still_ends() {
        let updater: &'static Updater = Box::leak(Box::new(Updater::new(log)));
        let (tx, rx) = mpsc::channel();
        updater.refresh_with_outcome(
            20,
            || -> Run { Box::new(|| panic!("boom")) },
            move |o| {
                let _ = tx.send(o.error.clone());
            },
        );
        assert_eq!(rx.recv().unwrap(), "The update failed unexpectedly.");
        assert!(logged("Subscription task failed: boom") >= 1);
        while updater.is_busy(20) {
            std::thread::yield_now();
        }
    }
}
