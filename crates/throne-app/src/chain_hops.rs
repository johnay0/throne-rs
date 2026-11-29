//! The chain editor's logic (`src/ui/profile/edit_chain.cpp`): which hop lists 1.4.5 refuses
//! (`editChainSegmentError`, `editChainScanError`, `hopsError`, `acceptChainHop`), the hop-by-hop test
//! (`TestRunner::runChainStepTest` over `Configs::BuildChainStepTestConfig`) and how its results read
//! (`judgeSteps`). The window's side is in `controller/chain.rs`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

use throne_engine::Engine;
use throne_model::Profile;
use throne_proto as pb;

use crate::i18n::tr;

/// `software_core_name`.
const CORE_NAME: &str = "sing-box";

/// `kLatencyConnectOnly`: a VPN endpoint whose tunnel came up although the URL probe failed.
pub const LATENCY_CONNECT_ONLY: i64 = -2;

/// `QString::arg` for `%1`, `%2`, … in one pass, so a value holding `%2` is not substituted again.
pub fn arg(text: &str, args: &[&str]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('%') {
        out.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        let digit = after
            .chars()
            .next()
            .and_then(|c| c.to_digit(10))
            .filter(|d| (1..=args.len() as u32).contains(d));
        match digit {
            Some(d) => {
                out.push_str(args[d as usize - 1]);
                rest = &after[1..];
            }
            None => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// What the chain checks read of a hop's profile.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HopInfo {
    /// The profile type (`hop->type`).
    pub kind: String,
    /// `IsXray()`: runs on the Xray sidecar.
    pub xray: bool,
    /// `IsExtraCore()`.
    pub extra_core: bool,
    /// `IsXrayFullConfig()`.
    pub xray_full_config: bool,
    /// A custom sing-box full config (`Custom::CustomFullConfig`).
    pub custom_full_config: bool,
}

impl HopInfo {
    pub fn of(p: &Profile) -> Self {
        let o = &p.outbound;
        let kind = if p.profile_type.is_empty() {
            o.kind().to_owned()
        } else {
            p.profile_type.clone()
        };
        Self {
            custom_full_config: kind == "custom" && o.str("subtype").trim() == "fullconfig",
            extra_core: kind == "extracore",
            xray: throne_model::autoselector::is_xray(o),
            xray_full_config: throne_model::autoselector::is_xray_full_config(o),
            kind,
        }
    }
}

/// `acceptChainHop`: any existing profile but a chain.
pub fn accept_hop(p: Option<&Profile>) -> bool {
    p.is_some_and(|p| p.profile_type != "chain")
}

/// `editChainSegmentError`: generate.cpp's `chainScanError` over the build order, which reads the list bottom-up.
pub fn segment_error(top_first: &[HopInfo]) -> Option<String> {
    let count = top_first.len();
    let (mut extra_cores, mut extra_core_index) = (0, None);
    let (mut xray_full_configs, mut xray_full_config_index) = (0, None);
    let (mut xray_hops, mut transitions) = (0, 0);
    let (mut custom_full_config, mut in_xray) = (false, false);
    for (k, hop) in top_first.iter().rev().enumerate() {
        if hop.xray != in_xray {
            transitions += 1;
        }
        in_xray = hop.xray;
        if hop.extra_core {
            extra_cores += 1;
            extra_core_index = Some(k);
        }
        if hop.xray_full_config {
            xray_full_configs += 1;
            xray_full_config_index = Some(k);
        }
        if hop.xray {
            xray_hops += 1;
        }
        if hop.custom_full_config {
            custom_full_config = true;
        }
    }
    let last = count.checked_sub(1);
    let message = if custom_full_config {
        arg(
            &tr("A custom %1 config cannot be a hop; only custom outbounds can."),
            &[CORE_NAME],
        )
    } else if extra_cores > 1 {
        tr("Only one Extra Core profile can be in a chain.")
    } else if xray_full_configs > 1 {
        tr("Only one custom Xray config can be in a chain.")
    } else if extra_cores > 0 && xray_full_configs > 0 {
        tr("An Extra Core profile and a custom Xray config cannot be in the same chain.")
    } else if xray_full_configs > 0 && xray_hops > 0 {
        tr("A custom Xray config cannot share a chain with other Xray profiles.")
    // An extra core or a custom Xray config is reached through its local socks port, so nothing can come after it.
    } else if extra_cores == 1 && count > 1 && extra_core_index != last {
        tr("An Extra Core profile can only be the final hop; move it to the top of the list.")
    } else if xray_full_configs == 1 && count > 1 && xray_full_config_index != last {
        tr("A custom Xray config can only be the final hop; move it to the top of the list.")
    } else if transitions > 2 {
        arg(
            &tr(
                "The chain switches between %1 and Xray too often; keep the Xray hops together, between %1 hops.",
            ),
            &[CORE_NAME],
        )
    } else {
        return None;
    };
    Some(message)
}

/// `editChainScanError`: the hops above an auto selector and the ones below it are built as two separate chains.
pub fn scan_error(top_first: &[HopInfo]) -> Option<String> {
    let mut selector_at = None;
    for (i, hop) in top_first.iter().enumerate() {
        if hop.kind != "autoselector" {
            continue;
        }
        if selector_at.is_some() {
            return Some(tr("A chain can hold only one auto selector."));
        }
        selector_at = Some(i);
    }
    let Some(at) = selector_at else {
        return segment_error(top_first);
    };
    if top_first
        .iter()
        .any(|h| h.extra_core || h.xray_full_config || h.custom_full_config)
    {
        return Some(tr(
            "An auto selector cannot share a chain with an Extra Core profile or a custom config.",
        ));
    }
    // The selector stays in the lower part: an Xray hop below it switches back to sing-box to reach it.
    segment_error(&top_first[at..]).or_else(|| segment_error(&top_first[..at]))
}

/// `hopsError`: `None` for each hop whose profile no longer exists.
pub fn hops_error(hops: &[Option<HopInfo>]) -> Option<String> {
    let mut infos = Vec::with_capacity(hops.len());
    for (i, hop) in hops.iter().enumerate() {
        match hop {
            Some(h) => infos.push(h.clone()),
            None => {
                return Some(arg(
                    &tr("Hop %1 no longer exists; replace or remove it."),
                    &[&(i + 1).to_string()],
                ));
            }
        }
    }
    if infos.is_empty() {
        return Some(tr("Add at least one profile to the chain."));
    }
    scan_error(&infos)
}

/// The warning for the stored hops left out on load: deleted profiles and chains.
pub fn dropped_warning(dropped: usize) -> Option<String> {
    (dropped > 0).then(|| {
        tr("%n hop(s) no longer exist or cannot be hops, so they were left out; saving removes them.")
            .replace("%n", &dropped.to_string())
    })
}

// ---- The step test ------------------------------------------------------------------------------------------

/// `ChainStepResult`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StepResult {
    /// Index into the top-to-bottom hops; the hop count stands for the group's landing proxy.
    pub hop: usize,
    pub alone: bool,
    /// `Profile::latency` semantics: ms, -1 failed, or [`LATENCY_CONNECT_ONLY`].
    pub latency: i64,
    pub error: String,
}

/// `ChainStepReport`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StepReport {
    pub error: String,
    pub invalid_hops: BTreeSet<usize>,
    pub has_landing: bool,
    pub aborted: bool,
    pub results: Vec<StepResult>,
}

/// One hop's result cell: text, tool tip and colour role (`muted`, `success`, `danger`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StepRow {
    pub text: String,
    pub tip: String,
    pub role: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StepVerdict {
    pub rows: Vec<StepRow>,
    pub status: String,
    pub status_role: String,
}

fn works(r: &StepResult) -> bool {
    r.latency > 0 || r.latency == LATENCY_CONNECT_ONLY
}

fn latency_text(r: &StepResult) -> String {
    if r.latency == LATENCY_CONNECT_ONLY {
        return tr("Connect OK");
    }
    arg(&tr("%1 ms"), &[&r.latency.to_string()])
}

fn alone_note(alone: &HashMap<usize, &StepResult>, hop: usize) -> String {
    match alone.get(&hop) {
        None => String::new(),
        Some(r) if works(r) => arg(&tr("On its own: %1"), &[&latency_text(r)]),
        Some(_) => tr("On its own: unavailable"),
    }
}

fn join_lines(lines: &[&str]) -> String {
    lines
        .iter()
        .filter(|l| !l.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join("\n")
}

fn row(text: String, tip: String, role: &str) -> StepRow {
    StepRow {
        text,
        tip,
        role: role.to_owned(),
    }
}

/// `judgeSteps`: each hop's cell and the status line under the list.
pub fn judge_steps(report: &StepReport, names: &[String]) -> StepVerdict {
    let mut through: HashMap<usize, &StepResult> = HashMap::new();
    let mut alone: HashMap<usize, &StepResult> = HashMap::new();
    for r in &report.results {
        if r.alone {
            alone.insert(r.hop, r);
        } else {
            through.insert(r.hop, r);
        }
    }
    let mut out = StepVerdict::default();
    let mut break_at: Option<usize> = None;
    for i in 0..names.len() {
        let cell = if report.invalid_hops.contains(&i) {
            break_at.get_or_insert(i);
            row(
                tr("Invalid"),
                tr("This profile is not valid; the log has the details."),
                "danger",
            )
        } else if let Some(r) = through.get(&i) {
            if works(r) {
                let tip = if i == 0 {
                    tr("Works.")
                } else {
                    tr("Works through every hop above it.")
                };
                row(latency_text(r), tip, "success")
            } else if break_at.is_some() {
                row(
                    tr("Not reached"),
                    join_lines(&[
                        &tr("A hop above already fails, so this says nothing about this hop."),
                        &alone_note(&alone, i),
                    ]),
                    "muted",
                )
            } else {
                break_at = Some(i);
                match alone.get(&i) {
                    Some(a) if works(a) => row(
                        tr("Fails through the hops above"),
                        join_lines(&[
                            &arg(
                                &tr("Works on its own (%1) but not through the hops above it."),
                                &[&latency_text(a)],
                            ),
                            &r.error,
                        ]),
                        "danger",
                    ),
                    _ => row(
                        tr("Unavailable"),
                        join_lines(&[&alone_note(&alone, i), &r.error]),
                        "danger",
                    ),
                }
            }
        } else if let Some(r) = alone.get(&i) {
            row(
                if works(r) {
                    latency_text(r)
                } else {
                    tr("Unavailable")
                },
                join_lines(&[
                    &tr("Tested on its own only: a hop above is not valid."),
                    &r.error,
                ]),
                "muted",
            )
        } else {
            row(tr("Not tested"), String::new(), "muted")
        };
        out.rows.push(cell);
    }

    let (status, role) = if !report.error.is_empty() {
        (report.error.clone(), "danger")
    } else if report.aborted {
        (tr("The test was stopped."), "muted")
    } else if let Some(at) = break_at {
        (
            arg(
                &tr("The chain breaks at hop %1, %2."),
                &[&(at + 1).to_string(), &names[at]],
            ),
            "danger",
        )
    } else if report.has_landing {
        let landing = names.len();
        match (through.get(&landing), alone.get(&landing)) {
            (Some(t), _) if works(t) => (
                arg(
                    &tr("Every hop works, and so does the group's landing proxy after them (%1)."),
                    &[&latency_text(t)],
                ),
                "success",
            ),
            (_, Some(a)) if works(a) => (
                tr("Every hop works, but the group's landing proxy fails through them."),
                "danger",
            ),
            _ => (
                tr("Every hop works, but the group's landing proxy is unavailable."),
                "danger",
            ),
        }
    } else {
        (tr("Every hop works through the ones above it."), "success")
    };
    out.status = status;
    out.status_role = role.to_owned();
    out
}

/// `testRunnerIsTestAborted`.
fn is_aborted(error: &str) -> bool {
    error.contains("test aborted") || error.contains("context canceled")
}

/// `TestRunner::runChainStepTest`: builds the probes of `hops` in group `gid`, runs them in one Test request and
/// reads each result back to its hop.
pub async fn run_step_test(engine: &Engine, db_path: &Path, hops: &[i64], gid: i64) -> StepReport {
    use crate::scanner::{DbBuilds, ScanBuilds};

    let mut report = StepReport::default();
    // The refusals that need no core, then the profiles the core would refuse (`invalidProfileIDs`).
    let (rows, settings, involved, allowance) = {
        let db = match throne_db::Database::open(db_path) {
            Ok(db) => db,
            Err(e) => {
                report.error = e.to_string();
                return report;
            }
        };
        let group = db.group(gid).ok().flatten().unwrap_or_default();
        let lookup = |id: i64| {
            db.profile(id)
                .ok()
                .flatten()
                .map(|p| (p.outbound, throne_model::Group::default()))
        };
        if let Err(e) = throne_config::step_precheck(hops, &group, &lookup) {
            report.error = e;
            return report;
        }
        let builds = DbBuilds {
            db_path: db_path.to_owned(),
        };
        let allowance = hops
            .iter()
            .filter_map(|&id| db.profile(id).ok().flatten())
            .map(|p| builds.dns_tunnel_allowance_ms(&p))
            .max()
            .unwrap_or(0);
        let mut involved = throne_config::step_involved(hops, &group);
        involved.sort_unstable();
        involved.dedup();
        (
            crate::validity::Rows::load(&db),
            crate::assemble::settings(&db),
            involved,
            allowance,
        )
    };
    let Some(client) = engine
        .client(throne_engine::supervisor::CONNECT_TIMEOUT)
        .await
    else {
        report.error = tr("The core did not answer the test");
        return report;
    };
    let mut invalid = HashSet::new();
    let mut unreachable = false;
    for id in involved {
        let valid = match rows.profiles.get(&id) {
            Some(p) => {
                crate::validity::is_valid(&rows, &settings, &client, p, &mut unreachable).await
            }
            None => true,
        };
        if !valid {
            invalid.insert(id);
        }
    }

    let build = {
        let db = match throne_db::Database::open(db_path) {
            Ok(db) => db,
            Err(e) => {
                report.error = e.to_string();
                return report;
            }
        };
        match build_step_test(&db, &settings, hops, gid, &invalid) {
            Ok(b) => b,
            Err(e) => {
                report.error = e;
                return report;
            }
        }
    };
    report.invalid_hops = build.invalid_hops.clone();
    report.has_landing = build.has_landing;
    if !build.error.is_empty() {
        report.error = build.error;
        return report;
    }
    let Some(out) = build.build.filter(|b| !b.outbound_tags.is_empty()) else {
        return report;
    };
    let mut req = pb::TestReq {
        config: Some(out.config.to_string()),
        outbound_tags: out.outbound_tags.clone(),
        url: Some(settings.test_latency_url.clone()),
        max_concurrency: Some(settings.test_concurrent as i32),
        test_timeout_ms: Some(settings.url_test_timeout_ms as i32),
        vpn_endpoint_tags: build.vpn_endpoint_tags.clone(),
        ..Default::default()
    };
    if let Some(xray) = &out.xray {
        req.need_xray = Some(true);
        req.xray_config = Some(xray.to_string());
    }
    req.xray_full_configs = out
        .xray_full_configs
        .iter()
        .map(|c| c.to_string())
        .collect();
    if !out.xray_dns_strategy.is_empty() {
        req.xray_outbound_dns_strategy = Some(out.xray_dns_strategy.clone());
    }
    let timeout =
        crate::testrunner::batch_timeout_with(&settings, out.outbound_tags.len(), allowance);
    let result = client.call::<_, pb::TestResp>("Test", &req, timeout).await;
    // Test also queues every result for QueryURLTest; drain them so a later run's poller never sees these tags.
    let _ = client.query_url_test(&pb::EmptyReq {}).await;
    let resp = match result {
        Ok(r) => r,
        Err(e) => {
            let e = e.to_string();
            report.error = if e.is_empty() {
                tr("The core did not answer the test")
            } else {
                e
            };
            return report;
        }
    };
    let connected: HashMap<&str, bool> = resp
        .vpn_status
        .iter()
        .map(|s| (s.tag(), s.connected()))
        .collect();
    for r in &resp.results {
        let tag = r.outbound_tag();
        let Some(probe) = build.tag2probe.get(tag) else {
            continue;
        };
        let mut step = StepResult {
            hop: probe.hop,
            alone: probe.alone,
            ..StepResult::default()
        };
        let error = r.error();
        if error.is_empty() {
            step.latency = i64::from(r.latency_ms());
        } else if is_aborted(error) {
            report.aborted = true;
            continue;
        } else if connected.get(tag).copied().unwrap_or(false) {
            step.latency = LATENCY_CONNECT_ONLY;
        } else {
            step.latency = -1;
            step.error = error.to_owned();
        }
        report.results.push(step);
    }
    report
}

/// `BuildChainStepTestConfig` over the database: the endpoint sources applied to every profile it reads, the
/// global routing profile's DNS, the resolver lists of the profiles involved.
fn build_step_test(
    db: &throne_db::Database,
    settings: &throne_model::Settings,
    hops: &[i64],
    gid: i64,
    invalid: &HashSet<i64>,
) -> Result<throne_config::ChainStepBuild, String> {
    let db_err = |e: throne_db::DbError| e.to_string();
    let mut groups = db.groups().map_err(db_err)?;
    groups.sort_by_key(|g| g.id);
    let group = groups
        .iter()
        .find(|g| g.id == gid)
        .cloned()
        .unwrap_or_default();
    let route_dns = db
        .route_profile(settings.current_route_id)
        .map_err(db_err)?
        .and_then(|r| r.dns);
    let beans: Vec<serde_json::Value> = throne_config::step_involved(hops, &group)
        .into_iter()
        .filter_map(|id| db.profile(id).ok().flatten())
        .map(|p| serde_json::Value::Object(p.outbound.json().clone()))
        .collect();
    let lists = db
        .resolver_lists_for(&beans.iter().collect::<Vec<_>>())
        .map_err(db_err)?;
    Ok(crate::assemble::with_build_endpoints(
        db,
        &groups,
        |endpoints| {
            let lookup = |id: i64| {
                let target = db.profile(id).ok().flatten()?;
                let group = db.group(target.gid).ok().flatten().unwrap_or_default();
                Some((endpoints.apply(&target), group))
            };
            throne_model::dnstunnel::with_resolver_lists(lists, || {
                throne_config::build_chain_step_test(&throne_config::ChainStepInput {
                    settings,
                    hops,
                    group: &group,
                    groups: &groups,
                    route_dns,
                    host: throne_config::Host::detect(),
                    lookup: &lookup,
                    invalid,
                })
            })
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hop(kind: &str) -> HopInfo {
        HopInfo {
            kind: kind.into(),
            ..HopInfo::default()
        }
    }
    fn xray() -> HopInfo {
        HopInfo {
            kind: "xrayvless".into(),
            xray: true,
            ..HopInfo::default()
        }
    }
    fn extra() -> HopInfo {
        HopInfo {
            kind: "extracore".into(),
            extra_core: true,
            ..HopInfo::default()
        }
    }
    fn xray_full() -> HopInfo {
        HopInfo {
            kind: "custom".into(),
            xray_full_config: true,
            ..HopInfo::default()
        }
    }
    fn custom_full() -> HopInfo {
        HopInfo {
            kind: "custom".into(),
            custom_full_config: true,
            ..HopInfo::default()
        }
    }

    #[test]
    fn arg_is_one_pass() {
        assert_eq!(arg("hop %1, %2.", &["2", "a%2b"]), "hop 2, a%2b.");
        assert_eq!(arg("100% of %1", &["x"]), "100% of x");
    }

    #[test]
    fn segment_errors() {
        let s = hop("socks");
        assert_eq!(segment_error(&[s.clone(), s.clone()]), None);
        assert_eq!(
            segment_error(&[s.clone(), custom_full()]).unwrap(),
            "A custom sing-box config cannot be a hop; only custom outbounds can."
        );
        assert_eq!(
            segment_error(&[extra(), extra()]).unwrap(),
            "Only one Extra Core profile can be in a chain."
        );
        assert_eq!(
            segment_error(&[xray_full(), xray_full()]).unwrap(),
            "Only one custom Xray config can be in a chain."
        );
        assert_eq!(
            segment_error(&[extra(), xray_full()]).unwrap(),
            "An Extra Core profile and a custom Xray config cannot be in the same chain."
        );
        assert_eq!(
            segment_error(&[xray_full(), xray()]).unwrap(),
            "A custom Xray config cannot share a chain with other Xray profiles."
        );
        // The final hop is the top of the list.
        assert_eq!(segment_error(&[extra(), s.clone()]), None);
        assert_eq!(
            segment_error(&[s.clone(), extra()]).unwrap(),
            "An Extra Core profile can only be the final hop; move it to the top of the list."
        );
        assert_eq!(segment_error(&[xray_full(), s.clone()]), None);
        assert_eq!(
            segment_error(&[s.clone(), xray_full()]).unwrap(),
            "A custom Xray config can only be the final hop; move it to the top of the list."
        );
        assert_eq!(segment_error(&[extra()]), None);
        // sing-box, Xray, sing-box is two switches; Xray at both ends of a sing-box hop is three.
        assert_eq!(segment_error(&[s.clone(), xray(), s.clone()]), None);
        assert_eq!(segment_error(&[xray(), s.clone()]), None);
        assert_eq!(
            segment_error(&[xray(), s.clone(), xray()]).unwrap(),
            "The chain switches between sing-box and Xray too often; keep the Xray hops together, between sing-box hops."
        );
    }

    #[test]
    fn scan_errors_split_at_the_selector() {
        let s = hop("socks");
        let sel = hop("autoselector");
        assert_eq!(scan_error(&[s.clone(), sel.clone()]), None);
        assert_eq!(
            scan_error(&[sel.clone(), s.clone(), sel.clone()]).unwrap(),
            "A chain can hold only one auto selector."
        );
        assert_eq!(
            scan_error(&[sel.clone(), extra()]).unwrap(),
            "An auto selector cannot share a chain with an Extra Core profile or a custom config."
        );
        assert_eq!(
            scan_error(&[custom_full(), sel.clone()]).unwrap(),
            "An auto selector cannot share a chain with an Extra Core profile or a custom config."
        );
        // Each part is checked on its own: Xray on both sides of the selector is fine.
        assert_eq!(scan_error(&[xray(), sel.clone(), xray()]), None);
        // The lower part (from the selector down) is checked first.
        assert_eq!(
            scan_error(&[
                xray(),
                s.clone(),
                xray(),
                sel.clone(),
                xray(),
                s.clone(),
                xray()
            ])
            .unwrap(),
            "The chain switches between sing-box and Xray too often; keep the Xray hops together, between sing-box hops."
        );
    }

    #[test]
    fn hops_errors() {
        assert_eq!(
            hops_error(&[]).unwrap(),
            "Add at least one profile to the chain."
        );
        assert_eq!(
            hops_error(&[Some(hop("socks")), None]).unwrap(),
            "Hop 2 no longer exists; replace or remove it."
        );
        assert_eq!(hops_error(&[Some(hop("socks"))]), None);
        assert_eq!(
            hops_error(&[Some(extra()), Some(extra())]).unwrap(),
            "Only one Extra Core profile can be in a chain."
        );
        assert_eq!(dropped_warning(0), None);
        assert_eq!(
            dropped_warning(2).unwrap(),
            "2 hop(s) no longer exist or cannot be hops, so they were left out; saving removes them."
        );
    }

    #[test]
    fn accepts_any_profile_but_a_chain() {
        let p = |kind: &str| {
            let mut p = Profile::new(1, throne_model::Outbound::new(kind));
            p.profile_type = kind.into();
            p
        };
        assert!(accept_hop(Some(&p("socks"))));
        assert!(accept_hop(Some(&p("autoselector"))));
        assert!(!accept_hop(Some(&p("chain"))));
        assert!(!accept_hop(None));
    }

    fn res(hop: usize, alone: bool, latency: i64, error: &str) -> StepResult {
        StepResult {
            hop,
            alone,
            latency,
            error: error.into(),
        }
    }

    fn names(n: usize) -> Vec<String> {
        (1..=n).map(|i| format!("h{i}")).collect()
    }

    fn texts(v: &StepVerdict) -> Vec<(&str, &str)> {
        v.rows
            .iter()
            .map(|r| (r.text.as_str(), r.role.as_str()))
            .collect()
    }

    #[test]
    fn every_hop_works() {
        let report = StepReport {
            results: vec![
                res(0, false, 10, ""),
                res(1, true, 20, ""),
                res(1, false, 30, ""),
            ],
            ..StepReport::default()
        };
        let v = judge_steps(&report, &names(2));
        assert_eq!(texts(&v), [("10 ms", "success"), ("30 ms", "success")]);
        assert_eq!(v.rows[0].tip, "Works.");
        assert_eq!(v.rows[1].tip, "Works through every hop above it.");
        assert_eq!(v.status, "Every hop works through the ones above it.");
        assert_eq!(v.status_role, "success");
    }

    #[test]
    fn the_chain_breaks() {
        let report = StepReport {
            results: vec![
                res(0, false, 10, ""),
                res(1, true, 20, ""),
                res(1, false, -1, "dial refused"),
                res(2, true, -1, "timeout"),
                res(2, false, -1, "broken pipe"),
                res(3, true, LATENCY_CONNECT_ONLY, ""),
                res(3, false, -1, "eof"),
            ],
            ..StepReport::default()
        };
        let v = judge_steps(&report, &names(4));
        assert_eq!(
            texts(&v),
            [
                ("10 ms", "success"),
                ("Fails through the hops above", "danger"),
                ("Not reached", "muted"),
                ("Not reached", "muted"),
            ]
        );
        assert_eq!(
            v.rows[1].tip,
            "Works on its own (20 ms) but not through the hops above it.\ndial refused"
        );
        assert_eq!(
            v.rows[2].tip,
            "A hop above already fails, so this says nothing about this hop.\nOn its own: unavailable"
        );
        assert_eq!(
            v.rows[3].tip,
            "A hop above already fails, so this says nothing about this hop.\nOn its own: Connect OK"
        );
        assert_eq!(v.status, "The chain breaks at hop 2, h2.");
        assert_eq!(v.status_role, "danger");

        // The first hop unavailable: no "on its own" note, as it has no separate probe.
        let report = StepReport {
            results: vec![res(0, false, -1, "refused")],
            ..StepReport::default()
        };
        let v = judge_steps(&report, &names(1));
        assert_eq!(texts(&v), [("Unavailable", "danger")]);
        assert_eq!(v.rows[0].tip, "refused");
        assert_eq!(v.status, "The chain breaks at hop 1, h1.");
    }

    #[test]
    fn invalid_hops() {
        let report = StepReport {
            invalid_hops: [1].into_iter().collect(),
            results: vec![
                res(0, false, 10, ""),
                res(2, true, 5, ""),
                res(3, true, -1, "refused"),
            ],
            ..StepReport::default()
        };
        let v = judge_steps(&report, &names(5));
        assert_eq!(
            texts(&v),
            [
                ("10 ms", "success"),
                ("Invalid", "danger"),
                ("5 ms", "muted"),
                ("Unavailable", "muted"),
                ("Not tested", "muted"),
            ]
        );
        assert_eq!(
            v.rows[1].tip,
            "This profile is not valid; the log has the details."
        );
        assert_eq!(
            v.rows[2].tip,
            "Tested on its own only: a hop above is not valid."
        );
        assert_eq!(
            v.rows[3].tip,
            "Tested on its own only: a hop above is not valid.\nrefused"
        );
        assert_eq!(v.rows[4].tip, "");
        assert_eq!(v.status, "The chain breaks at hop 2, h2.");
    }

    #[test]
    fn the_landing_proxy() {
        let ok = [res(0, false, 10, "")];
        let with = |extra: Vec<StepResult>| StepReport {
            has_landing: true,
            results: ok.iter().cloned().chain(extra).collect(),
            ..StepReport::default()
        };
        let v = judge_steps(
            &with(vec![res(1, true, 7, ""), res(1, false, 12, "")]),
            &names(1),
        );
        assert_eq!(
            v.status,
            "Every hop works, and so does the group's landing proxy after them (12 ms)."
        );
        assert_eq!(v.status_role, "success");
        assert_eq!(v.rows.len(), 1);
        let v = judge_steps(
            &with(vec![res(1, true, 7, ""), res(1, false, -1, "x")]),
            &names(1),
        );
        assert_eq!(
            v.status,
            "Every hop works, but the group's landing proxy fails through them."
        );
        assert_eq!(v.status_role, "danger");
        let v = judge_steps(&with(vec![res(1, true, -1, "y")]), &names(1));
        assert_eq!(
            v.status,
            "Every hop works, but the group's landing proxy is unavailable."
        );
    }

    #[test]
    fn errors_and_stops_come_first() {
        let report = StepReport {
            error: "Chains with an extra-core or Xray full config hop cannot be tested".into(),
            ..StepReport::default()
        };
        let v = judge_steps(&report, &names(2));
        assert_eq!(
            texts(&v),
            [("Not tested", "muted"), ("Not tested", "muted")]
        );
        assert_eq!(v.status, report.error);
        assert_eq!(v.status_role, "danger");
        let report = StepReport {
            aborted: true,
            results: vec![res(0, false, -1, "refused")],
            ..StepReport::default()
        };
        let v = judge_steps(&report, &names(1));
        assert_eq!(v.status, "The test was stopped.");
        assert_eq!(v.status_role, "muted");
    }
}
