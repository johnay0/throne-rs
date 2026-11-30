//! `--run PROFILE_ID`: runs a saved profile through the engine until interrupted, headless: the core is
//! supervised (restarted with backoff, the profile resumed) as in Throne 1.4.5.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Result, bail};
use throne_engine::{Builder, Built, Engine, Notice, ProxyTarget, StartOutcome};
use throne_ipc::CoreLaunch;

/// Builds from the database at `db_path`, opened per build (the engine calls from any thread), and keeps
/// the traffic it is handed in the profiles and `throne_stats.db` beside it.
pub struct DbBuilder {
    pub db_path: PathBuf,
    /// When the minute buckets were last rolled up (`runRollupOnce`, every 10 minutes).
    last_rollup: std::sync::Mutex<Option<std::time::Instant>>,
    /// Ranks auto selector pools and records their builds.
    selector: crate::autoselector::Controller,
    /// Headless (`RuntimeOptions::headless`): the Tun conflict is the host's, not a background Throne's.
    headless: bool,
    /// `tunBlockedReason`'s cache: (key, when, reason), for 5 s.
    tun_blocked: std::sync::Mutex<Option<(String, std::time::Instant, Option<String>)>>,
}

impl DbBuilder {
    pub fn new(db_path: PathBuf) -> Self {
        Self {
            db_path,
            last_rollup: std::sync::Mutex::new(None),
            selector: crate::autoselector::Controller::default(),
            headless: false,
            tun_blocked: std::sync::Mutex::new(None),
        }
    }

    /// The headless runtime's builder.
    pub fn headless(mut self) -> Self {
        self.headless = true;
        self
    }

    fn stats_path(&self) -> PathBuf {
        self.db_path.with_file_name("throne_stats.db")
    }

    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64)
    }

    /// `disable_traffic_aggregation`.
    fn aggregation_disabled(db: &throne_db::Database) -> bool {
        db.setting("disable_traffic_aggregation")
            .ok()
            .flatten()
            .is_some_and(|v| v == "true" || v == "1")
    }

    /// `SnapshotConfigMeta` for every credited profile, and `EnsureDirectMeta`.
    fn snapshot_meta(&self, db: &throne_db::Database, ids: &[i64]) {
        if Self::aggregation_disabled(db) {
            return;
        }
        let now = Self::now();
        crate::stats_guard::guarded(&self.stats_path(), "UpsertConfigMeta", |stats| {
            stats.upsert_config_meta(
                throne_engine::traffic::DIRECT_STAT_PROFILE_ID,
                "Direct",
                "",
                "direct",
                "",
                now,
            )?;
            let group_name = |gid: i64| db.group(gid).ok().flatten().map(|g| g.name);
            db.with_endpoints(|endpoints| {
                for id in ids {
                    if let Ok(Some(p)) = db.profile(*id) {
                        let group = group_name(p.gid).unwrap_or_default();
                        stats.upsert_config_meta(
                            p.id,
                            &throne_model::subscription::display_name(&p.outbound),
                            &group,
                            &p.profile_type,
                            &endpoints.display_effective_address(&p, &group_name),
                            now,
                        )?;
                    }
                }
                Ok(())
            })
        });
    }
}

/// `outboundNames`: the profile behind each tag a build made, so lists show profiles, not tags.
/// `profileDisplayName`: the profile's display name, empty when it is gone.
fn profile_name(db: &throne_db::Database, id: i64) -> String {
    db.profile(id)
        .ok()
        .flatten()
        .map(|p| throne_model::subscription::display_name(&p.outbound))
        .unwrap_or_default()
}

pub fn outbound_names(
    db: &throne_db::Database,
    profile_id: i64,
    built: &throne_config::BuildOutput,
) -> std::collections::HashMap<String, String> {
    let display = |id: i64| profile_name(db, id);
    let mut names = std::collections::HashMap::new();
    names.insert("proxy".to_owned(), display(profile_id));
    for g in &built.traffic {
        if let Some(id) = g.route_profile {
            names.insert(g.watch_tag.clone(), display(id));
        }
    }
    // Connections carry the member the selector picked, never the group's own tag.
    for (tag, id) in built.auto_selector.iter().flat_map(|s| &s.members) {
        names.insert(tag.clone(), display(*id));
    }
    names
}

impl Builder for DbBuilder {
    fn build(&self, profile_id: i64, tun: bool) -> Built {
        let db = match throne_db::Database::open(&self.db_path) {
            Ok(db) => db,
            Err(e) => return Built::Refused(StartOutcome::BuildFailed(e.to_string())),
        };
        let settings = crate::assemble::settings(&db);
        let profile = match db.profile(profile_id) {
            Ok(Some(p)) => p,
            _ => return Built::Refused(StartOutcome::NotFound),
        };
        if db
            .group(profile.gid)
            .ok()
            .flatten()
            .is_none_or(|g| g.archive)
        {
            return Built::Refused(StartOutcome::GroupUnavailable);
        }
        let built = crate::vpn_auth::with_otp(&self.db_path, || {
            crate::assemble::build_profile(&db, &settings, &profile, None, tun)
        });
        match built {
            Ok(built) => {
                // The sing-box config, plus the Xray sidecar's when a hop runs on Xray.
                let mut req = crate::assemble::load_request(&built);
                req.tun_ipv4_cidr = Some(built.tun_ipv4_cidr.clone());
                // `SetChainGroups`: the graph's line of each group.
                let graph_groups: Vec<crate::traffic_graph::Group> = built
                    .traffic
                    .iter()
                    .map(|g| crate::traffic_graph::Group {
                        watch_tag: &g.watch_tag,
                        profile: g.route_profile,
                        name: g
                            .route_profile
                            .map(|id| profile_name(&db, id))
                            .unwrap_or_default(),
                    })
                    .collect();
                let (line_of, lines) = crate::traffic_graph::assign_lines(&graph_groups);
                crate::traffic_graph::set_lines(lines);
                let groups: Vec<throne_engine::TrafficGroup> = built
                    .traffic
                    .iter()
                    .zip(line_of)
                    .map(|(g, line)| throne_engine::TrafficGroup {
                        watch_tag: g.watch_tag.clone(),
                        profile_ids: g.profile_ids.clone(),
                        line,
                    })
                    .collect();
                let mut credited: Vec<i64> =
                    groups.iter().flat_map(|g| g.profile_ids.clone()).collect();
                credited.sort_unstable();
                credited.dedup();
                self.snapshot_meta(&db, &credited);
                let outbound_names = outbound_names(&db, profile_id, &built);
                let route_rules = throne_engine::RouteRules {
                    origins: built.rule_origins.clone(),
                    outbound_names: outbound_names.clone(),
                    route_id: db
                        .group(profile.gid)
                        .ok()
                        .flatten()
                        .map_or(settings.current_route_id, |g| {
                            crate::assemble::route_id_for(&db, &settings, &g)
                        }),
                };
                Built::Request(
                    Box::new(req),
                    Box::new(throne_engine::StartInfo {
                        traffic: groups,
                        outbound_names,
                        route_rules,
                        vpn_endpoints: built.vpn_endpoint_profiles.clone(),
                        auto_selector: built.auto_selector.as_ref().map(|s| {
                            throne_engine::SelectorInfo {
                                group_tag: s.group_tag.clone(),
                                selector_id: s.selector_id,
                                members: s.members.clone(),
                                upstream: s.upstream,
                            }
                        }),
                    }),
                )
            }
            Err(e) => Built::Refused(StartOutcome::BuildFailed(e.to_string())),
        }
    }

    /// `PersistTraffic` (profile totals) and `AddConfigDelta` (the minute bucket), with the 10-minute rollup.
    fn persist_traffic(&self, deltas: throne_engine::Deltas) {
        let Ok(mut db) = throne_db::Database::open(&self.db_path) else {
            return;
        };
        let rows: Vec<(i64, i64, i64)> = deltas
            .iter()
            .map(|(id, (up, down))| (*id, *up, *down))
            .collect();
        let profiles: Vec<(i64, i64, i64)> =
            rows.iter().copied().filter(|(id, ..)| *id >= 0).collect();
        if let Err(e) =
            throne_db::health::notify("add_profile_traffic", db.add_profile_traffic(&profiles))
        {
            tracing::warn!("saving traffic: {e}");
        }
        // At the save cadence rather than every tick, so a traffic-sorted list moves at most every few seconds.
        let ids: Vec<i64> = profiles.iter().map(|(id, ..)| *id).collect();
        if let Err(e) = throne_db::health::notify(
            "reposition_profiles",
            db.reposition_profiles(&ids, throne_model::group_order::SortInput::Traffic),
        ) {
            tracing::warn!("sorting by traffic: {e}");
        }
        if Self::aggregation_disabled(&db) {
            return;
        }
        let now = Self::now();
        crate::stats_guard::guarded(&self.stats_path(), "UpsertConfigMinuteBatch", |stats| {
            stats.add_config_minute(throne_db::stats::align_minute(now), &rows)
        });
        let mut last = self.last_rollup.lock().expect("rollup");
        if last.is_none_or(|t| t.elapsed() >= std::time::Duration::from_secs(600)) {
            *last = Some(std::time::Instant::now());
            let days = db
                .setting("traffic_stats_retention_days")
                .ok()
                .flatten()
                .and_then(|v| v.trim().parse::<i64>().ok())
                .unwrap_or(90)
                .max(1);
            crate::stats_guard::guarded(&self.stats_path(), "RollupMinuteToHour", |stats| {
                stats.rollup_minute_to_hour(now - throne_db::stats::MINUTE_WINDOW_SECS)?;
                stats.prune_hour(now - days * 86400)
            });
        }
    }

    /// `AddAppDelta` / `UpsertAppMeta`: per-process traffic in the minute bucket.
    fn persist_app_traffic(&self, deltas: Vec<throne_engine::AppDelta>) {
        let Ok(db) = throne_db::Database::open(&self.db_path) else {
            return;
        };
        if Self::aggregation_disabled(&db) {
            return;
        }
        let now = Self::now();
        let bucket = throne_db::stats::align_minute(now);
        crate::stats_guard::guarded(&self.stats_path(), "UpsertAppMinuteBatch", |stats| {
            for (name, path, up, down) in deltas {
                stats.add_app_minute(bucket, &name, up, down)?;
                if !path.is_empty() {
                    stats.upsert_app_meta(&name, &path, now)?;
                }
            }
            Ok(())
        });
    }

    fn prepare<'a>(
        &'a self,
        engine: &'a Engine,
        profile_id: i64,
        why: throne_engine::Prepare,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        Box::pin(
            self.selector
                .prepare(engine, &self.db_path, profile_id, why),
        )
    }

    fn started(&self, _profile_id: i64, info: &throne_engine::StartInfo) {
        crate::autoselector::note_built(&self.db_path, info);
        crate::vpn_auth::set_endpoint_profiles(info.vpn_endpoints.clone());
    }

    fn max_log_line(&self) -> usize {
        throne_db::Database::open(&self.db_path)
            .ok()
            .and_then(|db| db.setting("max_log_line").ok().flatten())
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|n| *n > 0)
            .unwrap_or(500)
    }

    fn stopping(&self, profile_id: i64, switching: bool) {
        if let Some(vpn) = crate::vpn_auth::get() {
            vpn.note_stopping(profile_id, switching);
        }
    }

    fn selector_health(&self, latencies: Vec<(i64, i64)>) {
        crate::autoselector::persist_health(&self.db_path, &latencies);
    }

    fn guard_inputs(&self) -> throne_engine::GuardInputs {
        let Ok(db) = throne_db::Database::open(&self.db_path) else {
            return throne_engine::GuardInputs::default();
        };
        let s = db.settings().unwrap_or_default();
        throne_engine::GuardInputs {
            kill_switch: s.kill_switch,
            disable_private_range_bypass: s.disable_private_range_bypass,
            vpn_tun_ipv4_cidr: s.vpn_tun_ipv4_cidr,
            vpn_tun_ipv6_cidr: s.vpn_tun_ipv6_cidr,
            vpn_l3_bridge: s.vpn_l3_bridge,
            extra_core_paths: extra_core_paths(&db),
        }
    }

    fn add_extra_core_path(&self, path: &str) -> bool {
        let Ok(db) = throne_db::Database::open(&self.db_path) else {
            return false;
        };
        let mut paths = extra_core_paths(&db);
        if paths.iter().any(|p| p == path) {
            return false;
        }
        paths.push(path.to_owned());
        let stored = serde_json::to_string(&paths).unwrap_or_else(|_| "[]".into());
        if let Err(e) =
            throne_db::health::notify("set_setting", db.set_setting("extra_core_paths", &stored))
        {
            tracing::warn!("saving extra_core_paths: {e}");
        }
        true
    }

    fn available(&self, profile_id: i64) -> Result<(), StartOutcome> {
        let db = throne_db::Database::open(&self.db_path)
            .map_err(|e| StartOutcome::BuildFailed(e.to_string()))?;
        let Ok(Some(profile)) = db.profile(profile_id) else {
            return Err(StartOutcome::NotFound);
        };
        if db
            .group(profile.gid)
            .ok()
            .flatten()
            .is_none_or(|g| g.archive)
        {
            return Err(StartOutcome::GroupUnavailable);
        }
        Ok(())
    }

    fn profile_name(&self, profile_id: i64) -> String {
        throne_db::Database::open(&self.db_path)
            .ok()
            .and_then(|db| db.profile(profile_id).ok().flatten())
            .map_or_else(
                || profile_id.to_string(),
                |p| throne_model::endpoint::display_type_and_name(&p),
            )
    }

    fn privilege_req_disabled(&self) -> bool {
        throne_db::Database::open(&self.db_path)
            .ok()
            .and_then(|db| db.setting("disable_privilege_req").ok().flatten())
            .is_some_and(|v| v == "true")
    }

    fn geo_error(&self, error: &str) -> bool {
        crate::geo_assets::names_geo_file(error)
    }

    /// `tunBlockedReason`: headless asks the host (`HostTun::Conflict`), the window a background Throne
    /// (`HostPresence::OtherHeadless`); cached for 5 s per Tun address and DNS port.
    fn tun_conflict(&self, profile_running: bool) -> Option<String> {
        let settings = throne_db::Database::open(&self.db_path)
            .map(|db| crate::assemble::settings(&db))
            .unwrap_or_default();
        let dns_port = if profile_running {
            0
        } else {
            settings.core_dns_in_port
        };
        let key = format!("{}|{dns_port}", settings.vpn_tun_ipv4_cidr);
        let mut cache = self.tun_blocked.lock().expect("tun cache");
        if let Some((k, at, reason)) = cache.as_ref()
            && *k == key
            && at.elapsed() < std::time::Duration::from_secs(5)
        {
            return reason.clone();
        }
        let reason = if self.headless {
            crate::preflight::host_tun_conflict(&settings.vpn_tun_ipv4_cidr, dns_port)
        } else {
            crate::host_presence::other_headless().map(|h| {
                format!(
                    "A background Throne (PID {}) owns Tun on this computer; stop it or use thronectl.",
                    h.pid
                )
            })
        };
        *cache = Some((key, std::time::Instant::now(), reason.clone()));
        reason
    }

    fn stats_enabled(&self) -> bool {
        throne_db::Database::open(&self.db_path)
            .map(|db| crate::assemble::settings(&db).enable_stats)
            .unwrap_or(true)
    }

    fn proxy_target(&self) -> Option<ProxyTarget> {
        let db = throne_db::Database::open(&self.db_path).ok()?;
        let s = crate::assemble::settings(&db);
        if s.disable_mixed_inbound {
            return None;
        }
        // InboundConnectHost: the wildcard addresses are reached through loopback.
        let host = match s.inbound_address.trim() {
            "" | "0.0.0.0" | "::" => "127.0.0.1".to_owned(),
            a => a.to_owned(),
        };
        let format = db
            .setting("proxy_scheme")
            .ok()
            .flatten()
            .unwrap_or_else(|| "{ip}:{port}".into());
        Some(ProxyTarget {
            host,
            port: u16::try_from(s.inbound_socks_port).unwrap_or(2080),
            windows_format: format,
        })
    }
}

/// `GetExtraCorePaths`: a JSON array of program paths.
fn extra_core_paths(db: &throne_db::Database) -> Vec<String> {
    db.setting("extra_core_paths")
        .ok()
        .flatten()
        .and_then(|v| serde_json::from_str::<Vec<String>>(&v).ok())
        .unwrap_or_default()
}

pub async fn run(
    core: CoreLaunch,
    db_path: PathBuf,
    profile_id: i64,
    system_proxy: bool,
    tun: bool,
) -> Result<()> {
    let engine = Engine::new(core, Arc::new(DbBuilder::new(db_path.clone())), None);
    crate::net::register(&engine);
    crate::logbuf::set_sink(|lines| lines.iter().for_each(|l| println!("log: {l}")));
    {
        let (vpn, events) = crate::vpn_auth::install(&engine, db_path);
        crate::vpn_auth::run_headless_policy(vpn, events);
    }
    if system_proxy && !engine.set_system_proxy(true).await {
        bail!("the system proxy needs the mixed inbound");
    }
    let mut notices = engine.subscribe();
    tokio::spawn(async move {
        while let Ok(n) = notices.recv().await {
            match n {
                Notice::CoreLog(line) => println!("core: {line}"),
                Notice::Log(line) => println!("log: {line}"),
                other => println!("engine: {other:?}"),
            }
        }
    });
    if tun {
        // The privilege probe answers once the core connects.
        let _ = engine
            .client(throne_engine::supervisor::CONNECT_TIMEOUT)
            .await;
        if engine.set_tun(true).await.is_err() {
            engine.shutdown().await;
            bail!("Tun mode needs the core to have privileges: run Throne --grant-core once");
        }
    }
    let outcome = engine.start(profile_id).await;
    println!("start: {outcome:?}");
    if outcome != StartOutcome::Started {
        engine.shutdown().await;
        bail!("profile {profile_id} did not start: {outcome:?}");
    }
    tokio::signal::ctrl_c().await?;
    println!("stopping");
    engine.shutdown().await;
    Ok(())
}
