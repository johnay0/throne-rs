//! `Engine::AssetUpdates`: the running config's remote rule-sets refreshed by the core, one run at a time.

use throne_engine::Engine;

static RULE_SETS_BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// `RuleSetResult`.
#[derive(Debug, Clone, PartialEq)]
pub enum RuleSets {
    /// Another update is running (`UpdateRuleSets` returned false).
    Busy,
    /// The core did not answer (`coreReachable` false).
    Unreachable(String),
    /// No profile runs, so no rule-set is loaded.
    NotRunning,
    Done {
        updated: i32,
        failures: Vec<String>,
    },
}

/// `kAssetUpdatesNotRunning`.
const NOT_RUNNING: &str = "no instance is running";

/// `UpdateRuleSets` with `assetRuleSetResult`, logging as 1.4.5 logs.
pub async fn update_rule_sets(engine: &Engine) -> RuleSets {
    if RULE_SETS_BUSY.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return RuleSets::Busy;
    }
    // Must outlast the core's 60 s deadline in rulesets.go.
    let reply = match engine.client(std::time::Duration::from_secs(5)).await {
        Some(client) => client
            .call::<_, throne_proto::UpdateRuleSetsResponse>(
                "UpdateRuleSets",
                &throne_proto::EmptyReq {},
                std::time::Duration::from_secs(75),
            )
            .await
            .map_err(|e| e.to_string()),
        None => Err("IPC error".to_owned()),
    };
    RULE_SETS_BUSY.store(false, std::sync::atomic::Ordering::SeqCst);
    let reply = match reply {
        Ok(r) => r,
        Err(e) => return RuleSets::Unreachable(e),
    };
    if reply.error().trim() == NOT_RUNNING {
        crate::logbuf::push("[Rule-sets] Not updated: no profile is running.");
        return RuleSets::NotRunning;
    }
    let failures: Vec<String> = reply
        .error()
        .split('\n')
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    let mut line = format!(
        "[Rule-sets] {} refreshed, {} failed",
        reply.updated(),
        failures.len()
    );
    if !failures.is_empty() {
        line += &format!("\n{}", failures.join("\n"));
    }
    crate::logbuf::push(&line);
    RuleSets::Done {
        updated: reply.updated(),
        failures,
    }
}
