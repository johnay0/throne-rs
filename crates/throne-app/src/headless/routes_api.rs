//! Routing-profile editing over the Throne API (`src/api/remote/RouterRoutes.cpp`):
//! `GET /v1/routes/schema`, `GET /v1/routes/{id}`, `POST /v1/routes`, `PUT /v1/routes/{id}`, `DELETE /v1/routes/{id}`.
//!
//! Like 1.4.5, a remote routing profile cannot be created here and its `remote_url` is only stored: nothing
//! is downloaded on create or update.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;

use serde_json::{Value, json};
use throne_api::{Request, Response};
use throne_engine::ConnectionState;
use throne_model::route_edit::{self, RouteDraft, RouteEnv, ServiceError};
use throne_model::{Profile, RouteDns, Settings};

use super::{Router, T_GROUPS, T_STATUS, body_object};

/// What the routing-profile code reads: the database, the settings and the programs the traffic stats saw.
pub(crate) struct Env<'a> {
    db: &'a throne_db::Database,
    settings: Settings,
    /// `ProcessRules`' known spellings: exact names, and by lowercase name.
    names: (HashSet<String>, HashMap<String, String>),
    paths: (HashSet<String>, HashMap<String, String>),
}

impl<'a> Env<'a> {
    pub(crate) fn new(db: &'a throne_db::Database, db_path: &std::path::Path) -> Self {
        let mut names = (HashSet::new(), HashMap::new());
        let mut paths = (HashSet::new(), HashMap::new());
        let stats = db_path.with_file_name("throne_stats.db");
        if stats.is_file()
            && let Ok(stats) = throne_db::stats::StatsDb::open(&stats)
        {
            for (name, path) in stats.app_meta().unwrap_or_default() {
                for (known, value) in [(&mut names, name), (&mut paths, path)] {
                    if value.is_empty() {
                        continue;
                    }
                    known.1.insert(value.to_lowercase(), value.clone());
                    known.0.insert(value);
                }
            }
        }
        Self {
            db,
            settings: crate::assemble::settings(db),
            names,
            paths,
        }
    }
}

impl RouteEnv for Env<'_> {
    fn profile(&self, id: i64) -> Option<Profile> {
        self.db.profile(id).ok().flatten()
    }

    fn known_rule_set(&self, name: &str) -> bool {
        throne_config::rules::rule_set_url(name).is_some()
    }

    fn known_spelling(&self, attr: &str, value: &str) -> String {
        let known = if attr == "process_name" {
            &self.names
        } else {
            &self.paths
        };
        if known.0.contains(value) {
            return String::new();
        }
        known
            .1
            .get(&value.to_lowercase())
            .cloned()
            .unwrap_or_default()
    }

    fn global_dns(&self) -> RouteDns {
        RouteDns::global(&self.settings)
    }

    fn dns_list_problem(&self, text: &str) -> String {
        let addresses = throne_config::split_dns_addresses(text);
        if addresses.is_empty() {
            return "The DNS address is empty.".into();
        }
        for (i, address) in addresses.iter().enumerate() {
            if let Err(why) = throne_config::parse_dns_address(address) {
                if addresses.len() == 1 {
                    return why;
                }
                return format!("Server {} (\"{address}\"): {why}", i + 1);
            }
        }
        String::new()
    }
}

fn service_error(e: ServiceError) -> Response {
    Response::error(e.status, e.code, e.message)
}

fn internal(e: impl std::fmt::Display) -> Response {
    Response::error(500, "internal", e.to_string())
}

/// `RouteService::CheckEdit`.
fn unknown(id: i64) -> Response {
    Response::not_found(format!("Unknown routing profile {id}"))
}

impl Router {
    /// `connectionBusy`.
    fn connection_busy(&self) -> Result<(), Response> {
        if matches!(
            self.engine.state(),
            ConnectionState::Connecting | ConnectionState::Stopping
        ) {
            return Err(Response::error(
                409,
                "busy",
                "A profile is starting or stopping",
            ));
        }
        Ok(())
    }

    /// `ActiveRouteId` with the database open.
    fn active_route_id(db: &throne_db::Database, running: Option<i64>) -> i64 {
        let current = crate::assemble::settings(db).current_route_id;
        Self::route_in_use(db, running, current)
    }

    /// `routeJson` with `DetailJson` laid over it.
    fn route_detail_json(
        &self,
        db: &throne_db::Database,
        route: &RouteDraft,
        running: Option<i64>,
    ) -> Value {
        let current = crate::assemble::settings(db).current_route_id;
        let in_use = Self::active_route_id(db, running);
        let summary = throne_db::RouteSummary {
            id: route.id,
            name: route.name.clone(),
            is_raw: route.is_raw,
            is_remote: route.is_remote,
            source_gid: route.source_gid,
        };
        let mut out = Self::route_json(&summary, current, in_use);
        let env = Env::new(db, &self.db_path);
        if let Value::Object(o) = &mut out {
            o.extend(route_edit::detail_json(&env, route));
        }
        out
    }

    /// `noteRestartNeeded(RestartReason::Routing)`: only a running profile has something to restart.
    fn note_route_restart(&self, route_was_active: bool, running: Option<i64>) {
        if route_was_active && running.is_some() {
            self.restart_pending.store(true, Ordering::SeqCst);
        }
    }

    /// `getRouteSchema`.
    pub(super) fn get_route_schema(&self) -> Result<Response, Response> {
        Ok(Response::ok(route_edit::schema_json()))
    }

    /// `getRoute`.
    pub(super) async fn get_route(&self, id: i64) -> Result<Response, Response> {
        let running = self.engine.running_profile().await;
        let db = self.db()?;
        let route = db
            .route_draft(id)
            .map_err(internal)?
            .ok_or_else(|| unknown(id))?;
        Ok(Response::ok(self.route_detail_json(&db, &route, running)))
    }

    /// `postRoute`: a structured or raw routing profile; a remote one is added in Throne's window.
    pub(super) async fn post_route(&self, r: &Request) -> Result<Response, Response> {
        let body = body_object(r, true)?;
        // The routing dialog writes its whole list back on OK.
        if self
            .edits
            .is_being_edited(crate::edit_locks::Target::Routes, -1)
        {
            return Err(Self::editing("the routing profile list"));
        }
        self.connection_busy()?;
        let running = self.engine.running_profile().await;
        let (id, warnings) = {
            let _guard = self.db_lock.lock().await;
            let db = self.db()?;
            let env = Env::new(&db, &self.db_path);
            let (mut route, warnings) = route_edit::create(&env, &body).map_err(service_error)?;
            let id = db.add_route_draft(&mut route).map_err(|_| {
                Response::error(500, "internal", "Could not save the routing profile")
            })?;
            (id, warnings)
        };
        self.note_changed(T_STATUS);
        let db = self.db()?;
        let Some(route) = db.route_draft(id).map_err(internal)? else {
            return Err(Response::not_found(format!(
                "Routing profile {id} was deleted meanwhile"
            )));
        };
        let route = self.route_detail_json(&db, &route, running);
        Ok(Response::ok_with(
            201,
            json!({
                "route": route,
                "warnings": warnings,
                "restart_needed": self.restart_pending.load(Ordering::SeqCst),
            }),
        ))
    }

    /// `putRoute`.
    pub(super) async fn put_route(&self, id: i64, r: &Request) -> Result<Response, Response> {
        let body = body_object(r, true)?;
        if !self.db()?.has_route_profile(id).map_err(internal)? {
            return Err(unknown(id));
        }
        // `RouteService::CheckEdit`: a single profile's editor locks just its id.
        if self
            .edits
            .is_being_edited(crate::edit_locks::Target::Routes, id)
        {
            return Err(Response::error(
                409,
                "editing",
                "The routing profile is open in an editor in Throne's window; close it and try again",
            ));
        }
        self.connection_busy()?;
        let running = self.engine.running_profile().await;
        let warnings = {
            let _guard = self.db_lock.lock().await;
            let db = self.db()?;
            let stored = db
                .route_draft(id)
                .map_err(internal)?
                .ok_or_else(|| unknown(id))?;
            let env = Env::new(&db, &self.db_path);
            let (route, warnings) =
                route_edit::update(&env, &stored, &body).map_err(service_error)?;
            if !db.has_route_profile(id).map_err(internal)? {
                return Err(Response::not_found(
                    "The routing profile was deleted meanwhile",
                ));
            }
            db.save_route_draft(&route).map_err(|_| {
                Response::error(500, "internal", "Could not save the routing profile")
            })?;
            self.note_route_restart(Self::active_route_id(&db, running) == id, running);
            warnings
        };
        self.note_changed(T_STATUS);
        let db = self.db()?;
        let Some(route) = db.route_draft(id).map_err(internal)? else {
            return Err(Response::not_found(format!(
                "Routing profile {id} was deleted meanwhile"
            )));
        };
        let route = self.route_detail_json(&db, &route, running);
        Ok(Response::ok(json!({
            "route": route,
            "warnings": warnings,
            "restart_needed": self.restart_pending.load(Ordering::SeqCst),
        })))
    }

    /// `deleteRoute`: groups using it fall back to the global choice, which moves on if it was this one.
    pub(super) async fn delete_route(&self, id: i64, r: &Request) -> Result<Response, Response> {
        body_object(r, false)?;
        if !self.db()?.has_route_profile(id).map_err(internal)? {
            return Err(unknown(id));
        }
        // `RouteService::CheckEdit`: a single profile's editor locks just its id.
        if self
            .edits
            .is_being_edited(crate::edit_locks::Target::Routes, id)
        {
            return Err(Response::error(
                409,
                "editing",
                "The routing profile is open in an editor in Throne's window; close it and try again",
            ));
        }
        self.connection_busy()?;
        let running = self.engine.running_profile().await;
        {
            let _guard = self.db_lock.lock().await;
            let db = self.db()?;
            if db.route_profile_ids_in_order().map_err(internal)?.len() <= 1 {
                return Err(Response::error(
                    409,
                    "last_route",
                    "Throne needs at least one routing profile; add another one before deleting this one",
                ));
            }
            // Read before the delete moves current_route_id elsewhere.
            let active = Self::active_route_id(&db, running) == id;
            let current = crate::assemble::settings(&db).current_route_id;
            db.delete_route_draft(id, current).map_err(internal)?;
            self.note_route_restart(active, running);
        }
        self.note_changed(T_STATUS | T_GROUPS);
        Ok(Response::ok(json!({
            "deleted": id,
            "restart_needed": self.restart_pending.load(Ordering::SeqCst),
        })))
    }
}
