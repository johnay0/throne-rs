//! Routing profiles written the way Throne 1.4.5's `RoutesRepo` writes them (`src/database/RoutesRepo.cpp`):
//! the whole profile row upserted, its rules rewritten in order, the remote rules' indexes in `remote_rules`.

use std::collections::HashSet;

use rusqlite::{OptionalExtension, params};
use serde_json::Value;
use throne_model::RouteProfile;
use throne_model::route_edit::{DraftRule, RouteDraft, rule_type};

use super::{Database, Result, route_dns_json};

/// `QJsonDocument(array).toJson(Compact)` of ids.
fn ids_json(ids: &[i64]) -> String {
    serde_json::to_string(ids).expect("ids serialize")
}

/// `endpointProfileIDs`: the array's numbers, as `toInt` reads them.
fn parse_ids(text: &str) -> Vec<i64> {
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_f64)
            .map(|f| f as i64)
            .collect(),
        _ => Vec::new(),
    }
}

impl Database {
    /// `RoutesRepo::HasRouteProfile`.
    pub fn has_route_profile(&self, id: i64) -> Result<bool> {
        if id < 0 {
            return Ok(false);
        }
        Ok(self
            .conn
            .query_row(
                "SELECT 1 FROM route_profiles WHERE id = ?",
                [id],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// `RoutesRepo::OwnedBy`: the routing profiles group `gid`'s subscription updates, by id.
    pub fn route_ids_owned_by(&self, gid: i64) -> Result<Vec<i64>> {
        if gid < 0 {
            return Ok(Vec::new());
        }
        let mut stmt = self
            .conn
            .prepare("SELECT id FROM route_profiles WHERE source_gid = ? ORDER BY id")?;
        Ok(stmt
            .query_map([gid], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?)
    }

    /// `GetAllRouteProfileIds`: display order, then id.
    /// `RouteService::Commit`'s order: each routing profile's place in the list.
    pub fn set_route_order(&self, ids: &[i64]) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        for (i, id) in ids.iter().enumerate() {
            tx.execute(
                "UPDATE route_profiles SET display_order = ? WHERE id = ?",
                params![i as i64, id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn route_profile_ids_in_order(&self) -> Result<Vec<i64>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id FROM route_profiles ORDER BY display_order, id")?;
        Ok(stmt
            .query_map([], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?)
    }

    /// `RoutesRepo::loadFromDatabase`: every stored field of a routing profile, rules included.
    pub fn route_draft(&self, id: i64) -> Result<Option<RouteDraft>> {
        let row = self
            .conn
            .query_row(
                "SELECT id, name, default_outbound_id, is_raw, raw_route, prevent_modifications,
                        is_remote, remote_url, auto_update, remote_last_update, endpoint_profile_ids,
                        inner_hop_endpoint_ids, dns_json, custom_dns, source_gid, remote_rules
                 FROM route_profiles WHERE id = ?",
                [id],
                |r| {
                    let text = |i: usize| -> rusqlite::Result<String> {
                        Ok(r.get::<_, Option<String>>(i)?.unwrap_or_default())
                    };
                    let int = |i: usize| -> rusqlite::Result<i64> {
                        Ok(r.get::<_, Option<i64>>(i)?.unwrap_or(0))
                    };
                    let dns = match serde_json::from_str::<Value>(&text(12)?) {
                        Ok(Value::Object(o)) => Some(throne_model::RouteDns::from_json(&o)),
                        _ => None,
                    };
                    Ok((
                        RouteDraft {
                            id: int(0)?,
                            name: text(1)?,
                            default_outbound_id: int(2)?,
                            is_raw: int(3)? != 0,
                            raw_route: text(4)?,
                            prevent_modifications: int(5)? != 0,
                            is_remote: int(6)? != 0,
                            remote_url: text(7)?,
                            auto_update: int(8)? != 0,
                            remote_last_update: int(9)?,
                            endpoint_profile_ids: parse_ids(&text(10)?),
                            inner_hop_endpoint_ids: parse_ids(&text(11)?),
                            custom_dns: int(13)? != 0 && dns.is_some(),
                            dns,
                            source_gid: int(14)?,
                            rules: Vec::new(),
                        },
                        r.get::<_, Option<String>>(15)?,
                    ))
                },
            )
            .optional()?;
        let Some((mut route, remote_rules)) = row else {
            return Ok(None);
        };
        // NULL: written before rule origins were kept; a remote-sourced profile's rules all came from its source.
        let indexes: Option<HashSet<usize>> =
            remote_rules.map(|text| match serde_json::from_str::<Value>(&text) {
                Ok(Value::Array(items)) => items
                    .iter()
                    .filter_map(Value::as_f64)
                    .map(|f| f as usize)
                    .collect(),
                _ => HashSet::new(),
            });
        let sourced = route.is_remote || route.source_gid >= 0;
        route.rules = self
            .route_rules(id)?
            .into_iter()
            .enumerate()
            .map(|(i, rule)| DraftRule {
                remote: match &indexes {
                    Some(set) => set.contains(&i),
                    None => sourced && rule.kind != rule_type::ENDPOINT_PREFERRED_BY,
                },
                rule,
            })
            .collect();
        Ok(Some(route))
    }

    /// `RoutesRepo::saveToDatabaseInTx`: upserts the profile row and rewrites its rules.
    fn write_route_draft(&self, route: &RouteDraft) -> Result<()> {
        let dns_json = route.dns.as_ref().map(route_dns_json).unwrap_or_default();
        let remote: Vec<i64> = route
            .rules
            .iter()
            .enumerate()
            .filter(|(_, r)| r.remote)
            .map(|(i, _)| i as i64)
            .collect();
        self.conn.execute(
            "INSERT INTO route_profiles (id, name, default_outbound_id, is_raw, raw_route, prevent_modifications,
                is_remote, remote_url, auto_update, remote_last_update, endpoint_profile_ids,
                inner_hop_endpoint_ids, dns_json, custom_dns, source_gid, remote_rules, display_order)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                (SELECT COALESCE(MAX(display_order), -1) + 1 FROM route_profiles))
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name, default_outbound_id = excluded.default_outbound_id,
                is_raw = excluded.is_raw, raw_route = excluded.raw_route,
                prevent_modifications = excluded.prevent_modifications,
                is_remote = excluded.is_remote, remote_url = excluded.remote_url,
                auto_update = excluded.auto_update, remote_last_update = excluded.remote_last_update,
                endpoint_profile_ids = excluded.endpoint_profile_ids,
                inner_hop_endpoint_ids = excluded.inner_hop_endpoint_ids,
                dns_json = excluded.dns_json, custom_dns = excluded.custom_dns,
                source_gid = excluded.source_gid, remote_rules = excluded.remote_rules,
                updated_at = strftime('%s', 'now')",
            params![
                route.id,
                route.name,
                route.default_outbound_id,
                i64::from(route.is_raw),
                route.raw_route,
                i64::from(route.prevent_modifications),
                i64::from(route.is_remote),
                route.remote_url,
                i64::from(route.auto_update),
                route.remote_last_update,
                ids_json(&route.endpoint_profile_ids),
                ids_json(&route.inner_hop_endpoint_ids),
                dns_json,
                i64::from(route.custom_dns),
                route.source_gid,
                ids_json(&remote),
            ],
        )?;
        self.conn.execute(
            "DELETE FROM route_rules WHERE route_profile_id = ?",
            [route.id],
        )?;
        for (order, rule) in route.rules.iter().enumerate() {
            self.insert_route_rule(route.id, order as i64, &rule.rule)?;
        }
        Ok(())
    }

    /// `RoutesRepo::AddRouteProfile`: a new id from `entity_ids`, then the save; returns the id.
    pub fn add_route_draft(&self, route: &mut RouteDraft) -> Result<i64> {
        let tx = self.conn.unchecked_transaction()?;
        route.id = self.next_id("route_profile_last_id")?;
        self.write_route_draft(route)?;
        tx.commit()?;
        Ok(route.id)
    }

    /// `RoutesRepo::Save`.
    pub fn save_route_draft(&self, route: &RouteDraft) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        self.write_route_draft(route)?;
        tx.commit()?;
        Ok(())
    }

    /// `RoutesRepo::DeleteRouteProfiles` with `forgetDeleted`: groups using one fall back to the global choice
    /// (logged), groups whose subscription owned one stop importing it (logged), and the global choice moves to
    /// the first remaining profile (a new default one when none remains) when it was deleted. The lines join
    /// [`Database::take_hop_log`]'s.
    pub fn delete_route_profiles(&mut self, ids: &[i64]) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let doomed: HashSet<i64> = ids.iter().copied().collect();
        let tx = self.conn.unchecked_transaction()?;
        let mut owners = HashSet::new();
        for id in ids {
            let owner: Option<i64> = self
                .conn
                .query_row(
                    "SELECT source_gid FROM route_profiles WHERE id = ?",
                    [id],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(gid) = owner.filter(|g| *g >= 0) {
                owners.insert(gid);
            }
            self.conn
                .execute("DELETE FROM route_profiles WHERE id = ?", [id])?;
            self.conn
                .execute("DELETE FROM route_rules WHERE route_profile_id = ?", [id])?;
        }
        let groups: Vec<(i64, String, i64, bool)> = {
            let mut stmt = self
                .conn
                .prepare("SELECT id, name, route_id, import_sub_route FROM groups ORDER BY id")?;
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<std::result::Result<_, _>>()?
        };
        for (gid, name, route_id, import_sub_route) in groups {
            if doomed.contains(&route_id) {
                self.conn
                    .execute("UPDATE groups SET route_id = -1 WHERE id = ?", [gid])?;
                self.hop_log.push(format!(
                    "[Groups] {name}: routing profile reset to Default (its profile was deleted)"
                ));
            }
            if owners.contains(&gid) && import_sub_route {
                self.conn
                    .execute("UPDATE groups SET import_sub_route = 0 WHERE id = ?", [gid])?;
                self.hop_log.push(format!(
                    "[Groups] {name}: stopped importing the subscription's routing profile (it was deleted)"
                ));
            }
        }
        let current = self
            .setting("current_route_id")?
            .and_then(|v| v.trim().parse::<i64>().ok());
        if current.is_some_and(|c| doomed.contains(&c)) {
            let next = match self.route_profile_ids_in_order()?.first() {
                Some(first) => *first,
                None => self.add_route_profile(&RouteProfile::default_chain())?,
            };
            self.set_setting("current_route_id", &next.to_string())?;
        }
        tx.commit()?;
        Ok(())
    }

    /// `RoutesRepo::DeleteRouteProfile` with `forgetDeleted`: groups using it fall back to the global choice,
    /// a group whose subscription owned it stops importing it, and the global choice moves to the first
    /// remaining profile when it was this one.
    pub fn delete_route_draft(&self, id: i64, current_route_id: i64) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        let owner: Option<i64> = self
            .conn
            .query_row(
                "SELECT source_gid FROM route_profiles WHERE id = ?",
                [id],
                |r| r.get(0),
            )
            .optional()?;
        self.conn
            .execute("DELETE FROM route_profiles WHERE id = ?", [id])?;
        self.conn
            .execute("DELETE FROM route_rules WHERE route_profile_id = ?", [id])?;
        self.conn
            .execute("UPDATE groups SET route_id = -1 WHERE route_id = ?", [id])?;
        if let Some(gid) = owner.filter(|g| *g >= 0) {
            self.conn.execute(
                "UPDATE groups SET import_sub_route = 0 WHERE id = ? AND import_sub_route != 0",
                [gid],
            )?;
        }
        if current_route_id == id {
            let next = match self.route_profile_ids_in_order()?.first() {
                Some(first) => *first,
                None => self.add_route_profile(&RouteProfile::default_chain())?,
            };
            self.set_setting("current_route_id", &next.to_string())?;
        }
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deleting_a_group_deletes_the_routing_profiles_its_subscription_provided() {
        let mut db = Database::open_in_memory().unwrap();
        let sub = db
            .add_subscription_group("Sub", "https://h.example/s", true, -1, false)
            .unwrap();
        let other = db.add_group("Other", "").unwrap();
        let mut owned = RouteDraft {
            name: "Provided".into(),
            source_gid: sub,
            ..RouteDraft::default()
        };
        let owned = db.add_route_draft(&mut owned).unwrap();
        let mut kept = RouteDraft {
            name: "Mine".into(),
            ..RouteDraft::default()
        };
        let kept = db.add_route_draft(&mut kept).unwrap();
        db.set_group_routing(other, owned, -1, -1).unwrap();
        db.set_setting("current_route_id", &owned.to_string())
            .unwrap();
        db.delete_group(sub).unwrap();
        assert!(db.route_draft(owned).unwrap().is_none());
        assert!(db.route_draft(kept).unwrap().is_some());
        assert_eq!(db.group(other).unwrap().unwrap().route_id, -1);
        let first = db.route_profile_ids_in_order().unwrap()[0];
        assert_eq!(
            db.setting("current_route_id").unwrap(),
            Some(first.to_string())
        );
        assert_eq!(
            db.take_hop_log(),
            [
                "[Groups] Other: routing profile reset to Default (its profile was deleted)",
                "[Groups] Sub: deleted the routing profile(s) its subscription provided"
            ]
        );
    }

    #[test]
    fn draft_round_trip_and_delete() {
        let db = Database::open_in_memory().unwrap();
        let mut route = RouteDraft {
            name: "Mine".into(),
            ..RouteDraft::default()
        };
        route.rules.push(DraftRule {
            rule: throne_model::RouteRule {
                name: "r".into(),
                domain: vec!["a.com".into()],
                ..throne_model::RouteRule::default()
            },
            remote: true,
        });
        let id = db.add_route_draft(&mut route).unwrap();
        assert_eq!(id, 2);
        let back = db.route_draft(id).unwrap().unwrap();
        assert_eq!(back, route);
        let groups = db.groups().unwrap();
        db.set_group_routing(groups[0].id, id, -1, -1).unwrap();
        db.delete_route_draft(id, id).unwrap();
        assert!(db.route_draft(id).unwrap().is_none());
        assert_eq!(db.groups().unwrap()[0].route_id, -1);
        assert_eq!(
            db.setting("current_route_id").unwrap().as_deref(),
            Some("1")
        );
    }

    struct NoProfiles;

    impl throne_model::route_edit::RouteEnv for NoProfiles {
        fn profile(&self, _: i64) -> Option<throne_model::Profile> {
            None
        }
        fn known_rule_set(&self, name: &str) -> bool {
            name == "geosite-google"
        }
        fn known_spelling(&self, _: &str, _: &str) -> String {
            String::new()
        }
        fn global_dns(&self) -> throne_model::RouteDns {
            throne_model::RouteDns::default()
        }
        fn dns_list_problem(&self, _: &str) -> String {
            String::new()
        }
    }

    /// name, type, action, outbound_id, domain_suffix_json, rule_set_json, port_json, reject_method, disabled.
    type StoredRule = (
        String,
        i64,
        String,
        i64,
        String,
        String,
        String,
        String,
        i64,
    );

    /// The routing-profile editor's Save writes the columns 1.4.5's `RoutesRepo` writes for the same edits.
    #[test]
    fn editor_save_writes_1_4_5_columns() {
        use throne_model::route_edit::editor::{self as ed, Editor, Then};
        let db = Database::open_in_memory().unwrap();
        let env = NoProfiles;
        let mut e = Editor::open(&env, &RouteDraft::default());
        e.name = " Work ".into();
        let first = e.rules[0].key;
        e.quick_add(&env, first, "Example.com").unwrap();
        e.quick_add(&env, first, "geosite-google").unwrap();
        let key = e.add_rule(None);
        ed::commit_values(&env, e.rule_mut(key).unwrap(), "port", "443\n8443", None);
        e.pick_then(key, Then::Block, -1);
        ed::set_value(e.rule_mut(key).unwrap(), "method", "reply");
        let (mut route, _) = e.accept(&env);
        let id = db.add_route_draft(&mut route).unwrap();
        let rows: Vec<StoredRule> = db
            .conn
            .prepare(
                "SELECT name, type, action, outbound_id, domain_suffix_json, rule_set_json, port_json,
                        reject_method, disabled FROM route_rules WHERE route_profile_id = ? ORDER BY rule_order",
            )
            .unwrap()
            .query_map([id], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                ))
            })
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        assert_eq!(
            rows,
            [
                (
                    "Simple Address Bypass".to_owned(),
                    2,
                    "route".to_owned(),
                    -2,
                    r#"["example.com"]"#.to_owned(),
                    r#"["geosite-google"]"#.to_owned(),
                    "[]".to_owned(),
                    String::new(),
                    0
                ),
                (
                    "Rule 1".to_owned(),
                    0,
                    "reject".to_owned(),
                    -2,
                    "[]".to_owned(),
                    "[]".to_owned(),
                    r#"["443","8443"]"#.to_owned(),
                    "reply".to_owned(),
                    0
                ),
            ]
        );
        let back = db.route_draft(id).unwrap().unwrap();
        assert_eq!(back.name, "Work");
        assert_eq!(back.default_outbound_id, -1);
        assert!(back.dns.is_none() && !back.custom_dns);
    }
}
