//! Gathers what one build reads from the database, the way Throne 1.4.5 resolves it.

use serde_json::Value;
use throne_config::{BuildError, BuildInput, BuildOutput, Host};
use throne_db::Database;
use throne_model::{Profile, Settings};

/// The `LoadConfigReq` a start sends for a built config (`StartCoordinator`'s stage 2): the sing-box config,
/// the Xray sidecar's config with its domain strategy when a hop runs on Xray, and the extra core.
pub fn load_request(out: &BuildOutput) -> throne_proto::LoadConfigReq {
    let mut req = throne_proto::LoadConfigReq {
        core_config: Some(out.config.to_string()),
        ..Default::default()
    };
    if let Some(xray) = &out.xray {
        req.need_xray = Some(true);
        req.xray_config = Some(xray.to_string());
    }
    req.xray_full_configs = out.xray_full_configs.iter().map(Value::to_string).collect();
    // The extra core runs beside the core (the kill switch's permit is not ported).
    if let Some(extra) = &out.extra_core {
        req.need_extra_process = Some(true);
        req.extra_process_path = Some(extra.path.clone());
        req.extra_process_args = Some(extra.args.clone());
        req.extra_process_conf = Some(extra.config.clone());
        req.extra_no_out = Some(extra.no_log);
    }
    if out.xray.is_some() || !out.xray_full_configs.is_empty() {
        req.xray_outbound_dns_strategy = Some(out.xray_dns_strategy.clone());
        // An auto selector's pool can hold Xray members probed only once a bench cycle: the core starts
        // the sidecar on the first connection, and the idle window must outlast the probe interval.
        if let Some(selector) = &out.auto_selector {
            req.xray_lazy_start = Some(true);
            req.xray_idle_seconds =
                Some(i32::try_from((selector.interval_sec * 2).max(120)).unwrap_or(i32::MAX));
            req.xray_full_idle_seconds = Some(0);
        }
    }
    req
}

/// Settings for a build; mints the api secret first, as `SettingsRepo`'s constructor does.
pub fn settings(db: &Database) -> Settings {
    if let Err(e) = throne_db::health::notify("ensure_api_secret", db.ensure_api_secret()) {
        tracing::error!("api secret: {e}");
    }
    db.settings().unwrap_or_else(|e| {
        tracing::error!("settings: {e}; using defaults");
        Settings::default()
    })
}

/// `BuildSingBoxConfig(profile, route_override)`; without an override the group's routing
/// profile applies, else the global one (`RouteIdFor` → `ResolveRouteId`).
pub fn build_profile(
    db: &Database,
    settings: &Settings,
    profile: &Profile,
    route_override: Option<i64>,
    tun: bool,
) -> Result<BuildOutput, BuildError> {
    let db_err = |e: throne_db::DbError| BuildError::Refused(e.to_string());
    let group = db
        .group(profile.gid)
        .map_err(db_err)?
        .ok_or_else(|| BuildError::Refused("No group found for ent, data is corrupted".into()))?;
    let route_id = match route_override {
        Some(id) => id,
        None => route_id_for(db, settings, &group),
    };
    let route = db.route_profile(route_id).map_err(db_err)?;
    let mut groups = db.groups().map_err(db_err)?;
    groups.sort_by_key(|g| g.id);
    with_build_endpoints(db, &groups, |endpoints| {
        let lookup = |id: i64| {
            let target = db.profile(id).ok().flatten()?;
            let group = db.group(target.gid).ok().flatten().unwrap_or_default();
            Some((endpoints.apply(&target), group))
        };
        let outbound = endpoints.apply(profile);
        let lists = resolver_lists(db, std::slice::from_ref(profile))?;
        throne_model::dnstunnel::with_resolver_lists(lists, || {
            throne_config::build(&BuildInput {
                settings,
                profile_id: profile.id,
                profile_name: profile.name(),
                outbound: &outbound,
                group: &group,
                groups: &groups,
                route: route.as_ref(),
                tun,
                host: Host::detect(),
                lookup: &lookup,
                rows: &|id| db.profile(id).ok().flatten().map(|p| endpoints.applied(p)),
            })
        })
    })
}

/// `GenerateEndpointScope`: runs one build with the groups' and profiles' endpoint sources applied to every
/// profile it reads, each profile cloned once; an IP list that supplies no address is logged once.
pub fn with_build_endpoints<T>(
    db: &Database,
    groups: &[throne_model::Group],
    f: impl FnOnce(&throne_model::endpoint::BuildEndpoints<'_>) -> T,
) -> T {
    let sources: std::collections::HashMap<i64, throne_model::endpoint::EndpointSource> =
        groups.iter().map(|g| (g.id, g.endpoint.clone())).collect();
    let lists = |id: i64| db.endpoint_list(id);
    let group_source = |gid: i64| sources.get(&gid).cloned();
    let log = |line: &str| crate::logbuf::push(line);
    f(&throne_model::endpoint::BuildEndpoints::new(
        &lists,
        &group_source,
        &log,
    ))
}

/// `RouteIdFor`: the group's routing profile while it exists, else the global one.
pub fn route_id_for(db: &Database, settings: &Settings, group: &throne_model::Group) -> i64 {
    if group.route_id >= 0 && db.route_profile(group.route_id).ok().flatten().is_some() {
        group.route_id
    } else {
        settings.current_route_id
    }
}

/// The resolver IP lists the build may read, from the database (`ResolverSourceScope`).
fn resolver_lists(
    db: &Database,
    profiles: &[Profile],
) -> Result<std::collections::HashMap<i64, throne_model::dnstunnel::ResolverList>, BuildError> {
    let beans: Vec<Value> = profiles
        .iter()
        .map(|p| Value::Object(p.outbound.json().clone()))
        .collect();
    db.resolver_lists_for(&beans.iter().collect::<Vec<_>>())
        .map_err(|e| BuildError::Refused(e.to_string()))
}

/// `BuildTestConfig(profiles)`: one test box for the batch, DNS from the global routing profile. A test box has no
/// sign-in poller, so OTP codes are built in (`BuildingTestConfig`), minted when the caller's build environment
/// resolves them ([`crate::vpn_auth::with_otp`]).
pub fn build_test(
    db: &Database,
    settings: &Settings,
    profiles: &[Profile],
) -> Result<throne_config::TestOutput, BuildError> {
    let env = throne_model::vpn_auth::BuildEnv {
        test: true,
        ..throne_model::vpn_auth::current_env()
    };
    throne_model::vpn_auth::with_build_env(env, || build_test_in_env(db, settings, profiles))
}

fn build_test_in_env(
    db: &Database,
    settings: &Settings,
    profiles: &[Profile],
) -> Result<throne_config::TestOutput, BuildError> {
    let db_err = |e: throne_db::DbError| BuildError::Refused(e.to_string());
    let mut groups = db.groups().map_err(db_err)?;
    groups.sort_by_key(|g| g.id);
    let route_dns = db
        .route_profile(settings.current_route_id)
        .map_err(db_err)?
        .and_then(|r| r.dns);
    let own_groups: Vec<_> = profiles
        .iter()
        .map(|p| {
            groups
                .iter()
                .find(|g| g.id == p.gid)
                .cloned()
                .unwrap_or_default()
        })
        .collect();
    with_build_endpoints(db, &groups, |endpoints| {
        let outbounds: Vec<throne_model::Outbound> =
            profiles.iter().map(|p| endpoints.apply(p)).collect();
        let items: Vec<throne_config::TestProfile> = profiles
            .iter()
            .zip(&own_groups)
            .zip(&outbounds)
            .map(|((p, group), outbound)| throne_config::TestProfile {
                id: p.id,
                name: p.name(),
                outbound,
                group,
            })
            .collect();
        let lookup = |id: i64| {
            let target = db.profile(id).ok().flatten()?;
            let group = db.group(target.gid).ok().flatten().unwrap_or_default();
            Some((endpoints.apply(&target), group))
        };
        let lists = resolver_lists(db, profiles)?;
        throne_model::dnstunnel::with_resolver_lists(lists, || {
            throne_config::build_test(&throne_config::TestInput {
                settings,
                profiles: &items,
                route_dns,
                host: Host::detect(),
                lookup: &lookup,
                groups: &groups,
            })
        })
    })
}
