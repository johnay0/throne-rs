//! The auto selector monitor (`src/stats/autoselector/AutoSelectorMonitor.cpp`): while a config with an
//! auto selector runs, the core's view of it is polled every 2 s. Every member failing for 20 s while the local
//! network is fine counts as an exhausted pool, which the engine answers with a rebuild (backed off from 60 s
//! up to 10 min); what the core measured is handed to the app every minute and when the run ends.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use throne_ipc::CoreClient;
use throne_proto as pb;
use tokio::sync::watch;

use crate::{Engine, Notice};

const POLL_INTERVAL: Duration = Duration::from_millis(2000);
const POOL_EXHAUSTED_GRACE_MS: i64 = 20_000;
const REBUILD_BACKOFF_MIN_SECS: i64 = 60;
const REBUILD_BACKOFF_MAX_SECS: i64 = 600;
const HEALTH_PERSIST_MS: i64 = 60_000;

/// `AutoSelectorBuildInfo`: the selector a started config runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelectorInfo {
    pub group_tag: String,
    /// The auto selector profile.
    pub selector_id: i64,
    /// Each member's tag and profile id.
    pub members: Vec<(String, i64)>,
    /// Members dial through chain hops in front of the selector.
    pub upstream: bool,
}

/// The last view of the running selector (`AutoSelectorMonitor::Snapshot`).
#[derive(Debug, Clone, Default)]
pub struct SelectorView {
    pub info: SelectorInfo,
    /// The core's status of the group; `None` until the first poll answers.
    pub status: Option<pb::AutoSelectorStatus>,
    /// Since when every member has been unusable, epoch ms; 0 = not exhausted.
    pub exhausted_since_ms: i64,
}

/// Why the engine prepares a start ([`crate::Builder::prepare`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prepare {
    /// An ordinary start (`rankBeforeStart`).
    Start,
    /// The running selector's pool is exhausted (`onPoolExhausted`); `false` keeps the running config.
    Exhausted,
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

fn usable(state: &str) -> bool {
    state == "ok" || state == "degraded"
}

/// `PersistHealth`: the latency each probed member's results stand for; inconclusive states keep theirs.
pub fn health(view: &SelectorView) -> Vec<(i64, i64)> {
    let Some(status) = &view.status else {
        return Vec::new();
    };
    // A suspended core believes the local network is down; measured through hops in front, a result says
    // nothing about the profile on its own.
    if status.suspended() || view.info.upstream {
        return Vec::new();
    }
    let mut out = Vec::new();
    for member in &status.members {
        let Some(id) = view
            .info
            .members
            .iter()
            .find(|(tag, _)| tag == member.tag())
            .map(|(_, id)| *id)
        else {
            continue;
        };
        if member.probes() == 0 {
            continue;
        }
        let state = member.state();
        let latency =
            if usable(state) && (member.selected() || member.selected_udp()) && member.min_ms() > 0
            {
                // The member carrying traffic is ranked by its best time, since that traffic inflates its average.
                i64::from(member.min_ms())
            } else if usable(state) && member.average_ms() > 0 {
                i64::from(member.average_ms())
            } else if state == "dead" {
                -1
            } else {
                continue;
            };
        out.push((id, latency));
    }
    out
}

/// Polls the core while `alive` holds.
pub(crate) async fn run(
    engine: Engine,
    client: CoreClient,
    profile_id: i64,
    view: Arc<Mutex<Option<SelectorView>>>,
    mut alive: watch::Receiver<bool>,
) {
    let mut last_persist = now_ms();
    let mut last_rebuild_request = 0;
    let mut backoff_secs = 0;
    loop {
        tokio::select! {
            _ = tokio::time::sleep(POLL_INTERVAL) => {}
            _ = alive.wait_for(|a| !*a) => break,
        }
        if !*alive.borrow() {
            break;
        }
        let Ok(resp) = client.query_auto_selectors(&pb::EmptyReq {}).await else {
            continue;
        };
        let now = now_ms();
        let mut fire = false;
        {
            let mut guard = view.lock().expect("selector view");
            let Some(v) = guard.as_mut() else { break };
            let Some(status) = resp
                .groups
                .iter()
                .find(|g| g.tag() == v.info.group_tag)
                .cloned()
            else {
                continue;
            };
            // "untested" has not failed, only not been reached; "suspect" passes the probes a re-rank would repeat.
            let usable_count = status
                .members
                .iter()
                .filter(|m| usable(m.state()) || m.state() == "untested" || m.state() == "suspect")
                .count();
            // A suspended core (dropped wifi) must never count as an exhausted pool.
            let everything_dead = usable_count == 0
                && status.members_probed() > 0
                && !status.suspended()
                && status.phase() != "starting";
            if !everything_dead {
                v.exhausted_since_ms = 0;
            } else if v.exhausted_since_ms == 0 {
                v.exhausted_since_ms = now;
            }
            if v.exhausted_since_ms != 0 && now - v.exhausted_since_ms >= POOL_EXHAUSTED_GRACE_MS {
                let backoff_ms = backoff_secs * 1000;
                if last_rebuild_request == 0 || now - last_rebuild_request >= backoff_ms {
                    last_rebuild_request = now;
                    backoff_secs = if backoff_secs == 0 {
                        REBUILD_BACKOFF_MIN_SECS
                    } else {
                        (backoff_secs * 2).min(REBUILD_BACKOFF_MAX_SECS)
                    };
                    v.exhausted_since_ms = 0;
                    fire = true;
                }
            }
            if usable_count > 0 {
                backoff_secs = 0;
            }
            v.status = Some(status);
        }
        if now - last_persist >= HEALTH_PERSIST_MS {
            last_persist = now;
            persist(&engine, &view);
        }
        if fire {
            // Second, independent check: with no OS default route the failures say nothing about the profiles.
            if let Ok(iface) = client.get_default_interface(&pb::EmptyReq {}).await
                && iface.name().is_empty()
            {
                let _ = engine.notices.send(Notice::CoreLog(
                    "[Auto selector] Every profile is failing, but this machine has no network connection — keeping the current pool.".into(),
                ));
                continue;
            }
            let e = engine.clone();
            tokio::spawn(async move { e.restart_exhausted(profile_id).await });
        }
    }
}

/// Hands what the core measured to the app.
pub(crate) fn persist(engine: &Engine, view: &Arc<Mutex<Option<SelectorView>>>) {
    let latencies = view
        .lock()
        .expect("selector view")
        .as_ref()
        .map(health)
        .unwrap_or_default();
    if !latencies.is_empty() {
        engine.builder.selector_health(latencies);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(
        tag: &str,
        state: &str,
        probes: i32,
        avg: i32,
        min: i32,
        selected: bool,
    ) -> pb::AutoSelectorMember {
        pb::AutoSelectorMember {
            tag: Some(tag.into()),
            state: Some(state.into()),
            probes: Some(probes),
            average_ms: Some(avg),
            min_ms: Some(min),
            selected: Some(selected),
            ..Default::default()
        }
    }

    #[test]
    fn health_takes_the_best_time_of_the_member_in_use() {
        let view = SelectorView {
            info: SelectorInfo {
                members: vec![
                    ("a".into(), 1),
                    ("b".into(), 2),
                    ("c".into(), 3),
                    ("d".into(), 4),
                    ("e".into(), 5),
                ],
                ..Default::default()
            },
            status: Some(pb::AutoSelectorStatus {
                members: vec![
                    member("a", "ok", 3, 120, 80, true),
                    member("b", "degraded", 3, 200, 90, false),
                    member("c", "dead", 3, 0, 0, false),
                    member("d", "cooldown", 3, 0, 0, false),
                    member("e", "ok", 0, 50, 40, false),
                ],
                ..Default::default()
            }),
            exhausted_since_ms: 0,
        };
        assert_eq!(health(&view), [(1, 80), (2, 200), (3, -1)]);
        let upstream = SelectorView {
            info: SelectorInfo {
                upstream: true,
                ..view.info.clone()
            },
            ..view
        };
        assert!(health(&upstream).is_empty());
    }
}
