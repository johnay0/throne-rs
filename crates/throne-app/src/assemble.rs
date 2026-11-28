//! Gathers what one build reads from the database, the way Throne 1.4.5 resolves it.

use throne_config::{BuildError, BuildInput, BuildOutput, Host};
use throne_db::Database;
use throne_model::{Profile, Settings};

/// Settings for a build; mints the api secret first, as `SettingsRepo`'s constructor does.
pub fn settings(db: &Database) -> Settings {
    if let Err(e) = db.ensure_api_secret() {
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
        None if group.route_id >= 0
            && db.route_profile(group.route_id).map_err(db_err)?.is_some() =>
        {
            group.route_id
        }
        None => settings.current_route_id,
    };
    let route = db.route_profile(route_id).map_err(db_err)?;
    let mut groups = db.groups().map_err(db_err)?;
    groups.sort_by_key(|g| g.id);
    let lookup = |id: i64| {
        let target = db.profile(id).ok().flatten()?;
        let group = db.group(target.gid).ok().flatten().unwrap_or_default();
        Some((target.outbound, group))
    };
    throne_config::build(&BuildInput {
        settings,
        profile_id: profile.id,
        profile_name: profile.name(),
        outbound: &profile.outbound,
        group: &group,
        groups: &groups,
        route: route.as_ref(),
        tun,
        host: Host::detect(),
        lookup: &lookup,
    })
}
