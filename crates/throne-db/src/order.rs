//! The display order of a group's profiles, stored: what `GroupsRepo` does around `Group`'s sort, pin and
//! arrangement methods (`ResortLater`, `RepositionLater`, the main window's `sortCurrentGroup`,
//! `restoreOriginalOrder` and pin action). The order logic itself is [`throne_model::group_order`].
//!
//! 1.4.5 runs the queued re-sorts on a worker thread; here every call sorts before it returns.

use std::collections::HashMap;

use rusqlite::params;
use throne_model::group_order::{self as order, SortContext, SortInput, SortMethod};
use throne_model::{Group, Outbound, Profile};

use crate::{Database, DbError, PROFILE_SELECT, Result, id_list_json, profile_row};

impl Database {
    /// The group as `GroupsRepo::GetGroup` hands it out: members listed once, pins and arrangement pruned
    /// (see [`Self::groups`]).
    fn ordered_group(&self, gid: i64) -> Result<Group> {
        self.group(gid)?.ok_or(DbError::NoSuchGroup(gid))
    }

    /// `GroupsRepo::Save` of the order: members, pins, arrangement and the kept sort with its keys.
    pub fn save_group_sort(&self, g: &Group) -> Result<()> {
        let method = g.sort_method();
        let n = self.conn.execute(
            "UPDATE groups SET profiles_json = ?, pinned_json = ?, custom_order_json = ?, sort_method = ?,
                sort_descending = ?, test_sort_by = ?, traffic_sort_by = ?, type_sort_by = ?,
                updated_at = strftime('%s', 'now') WHERE id = ?",
            params![
                id_list_json(&g.profile_order),
                id_list_json(&g.pinned),
                id_list_json(&g.custom_order),
                method.as_i64(),
                i64::from(method != SortMethod::Raw && g.sort_descending),
                g.test_sort_by,
                g.traffic_sort_by,
                g.type_sort_by,
                g.id
            ],
        )?;
        if n == 0 {
            return Err(DbError::NoSuchGroup(g.id));
        }
        Ok(())
    }

    /// `ProfilesRepo::GetProfileBatch`: the stored profiles among `ids`, by id. A row whose `outbound_json`
    /// does not parse still loads, as a blank bean of its type carrying its name (`profileFromRow`).
    pub fn profiles_by_ids(&self, ids: &[i64]) -> Result<HashMap<i64, Profile>> {
        let mut out = HashMap::with_capacity(ids.len());
        // `BATCH_LIMIT_READ`-sized chunks keep the statement under SQLite's variable limit.
        for chunk in ids.chunks(500) {
            let marks = vec!["?"; chunk.len()].join(",");
            let mut stmt = self
                .conn
                .prepare(&format!("{PROFILE_SELECT} WHERE id IN ({marks})"))?;
            let rows = stmt.query_map(rusqlite::params_from_iter(chunk), profile_row)?;
            for row in rows {
                let p = finish_profile_lenient(row?);
                out.insert(p.id, p);
            }
        }
        Ok(out)
    }

    /// `Router::groupProfiles`: the group's profiles as displayed (pins, then the sort or the arrangement),
    /// each once; listed ids without a row are skipped.
    pub fn displayed_profiles(&self, gid: i64) -> Result<Vec<Profile>> {
        let group = self.group(gid)?.ok_or(DbError::NoSuchGroup(gid))?;
        let ids = order::displayed_profiles(&group);
        let mut by_id = self.profiles_by_ids(&ids)?;
        Ok(ids.iter().filter_map(|id| by_id.remove(id)).collect())
    }

    /// Runs `f` with the sort context of `group` (its members' profiles, `show_config_security`, `skip_cert`,
    /// addresses).
    fn with_sort_context<T>(
        &self,
        group: &Group,
        f: impl FnOnce(&SortContext<'_>) -> T,
    ) -> Result<T> {
        let profiles = self.profiles_by_ids(&group.profile_order)?;
        let show_config_security = self
            .setting("show_config_security")?
            .is_some_and(|v| v == "true" || v == "1");
        let skip_cert = self
            .setting("skip_cert")?
            .is_some_and(|v| v == "true" || v == "1");
        let names: HashMap<i64, String> =
            self.groups()?.into_iter().map(|g| (g.id, g.name)).collect();
        let group_name = |gid: i64| names.get(&gid).cloned();
        Ok(self.with_endpoints(|endpoints| {
            let address = |p: &Profile| endpoints.display_effective_address(p, &group_name);
            f(&SortContext {
                profiles: &profiles,
                show_config_security,
                skip_cert,
                address_of: &address,
            })
        }))
    }

    /// `ResortLater` (run now): re-applies the group's kept sort to every member and saves a changed order.
    /// True when the order moved.
    pub fn resort_group(&self, gid: i64) -> Result<bool> {
        let mut group = self.ordered_group(gid)?;
        if !order::keeps_sorted(&group) {
            return Ok(false);
        }
        let moved = self.with_sort_context(&group.clone(), |ctx| order::resort(&mut group, ctx))?;
        if moved {
            self.save_group_sort(&group)?;
        }
        Ok(moved)
    }

    /// `RepositionLater` (run now): moves the changed profiles of each group into place when the group's kept
    /// sort reads `input`. Returns the groups whose order moved.
    pub fn reposition(&self, changed: &[(i64, Vec<i64>)], input: SortInput) -> Result<Vec<i64>> {
        let mut moved = Vec::new();
        for (gid, ids) in changed {
            let Some(mut group) = self.group(*gid)? else {
                continue;
            };
            if !order::group_sort_reads(&group, input) {
                continue;
            }
            let changed = self.with_sort_context(&group.clone(), |ctx| {
                order::reposition(&mut group, ids, ctx)
            })?;
            if changed {
                self.save_group_sort(&group)?;
                moved.push(*gid);
            }
        }
        Ok(moved)
    }

    /// [`Self::reposition`] of stored profiles, grouped by the group each belongs to (`profile->gid`).
    pub fn reposition_profiles(&self, ids: &[i64], input: SortInput) -> Result<Vec<i64>> {
        let profiles = self.profiles_by_ids(ids)?;
        let mut changed: Vec<(i64, Vec<i64>)> = Vec::new();
        for id in ids {
            let Some(p) = profiles.get(id) else { continue };
            match changed.iter_mut().find(|(g, _)| *g == p.gid) {
                Some((_, list)) => list.push(*id),
                None => changed.push((p.gid, vec![*id])),
            }
        }
        self.reposition(&changed, input)
    }

    /// The main window's `sortCurrentGroup`: keeps the group sorted by `method` (`Group::SetSort`: starting a
    /// kept sort saves the arrangement for [`Self::restore_original_order`]), saves, then sorts. Raw or ById
    /// sort nothing. True when the order moved.
    pub fn sort_group(&self, gid: i64, method: SortMethod, descending: bool) -> Result<bool> {
        let mut group = self.ordered_group(gid)?;
        order::set_sort(&mut group, method, descending);
        self.save_group_sort(&group)?;
        self.resort_group(gid)
    }

    /// A click on the profiles table's header `column` (`group_order::COL_*`): sorts by it, the column
    /// already sorted flipping direction (`sectionClicked`). None for a column that does not sort.
    pub fn sort_group_by_column(&self, gid: i64, column: usize) -> Result<Option<bool>> {
        let mut group = self.ordered_group(gid)?;
        let Some((method, descending)) = order::header_click(&mut group, column) else {
            return Ok(None);
        };
        self.save_group_sort(&group)?;
        self.sort_group(gid, method, descending).map(Some)
    }

    /// The header menu's sort key choice for the Type, Speed or Traffic column (see
    /// [`order::header_key_choice`]), then that column's sort. None for another column.
    pub fn sort_group_by_key(&self, gid: i64, column: usize, key: i64) -> Result<Option<bool>> {
        let mut group = self.ordered_group(gid)?;
        let Some((method, descending)) = order::header_key_choice(&mut group, column, key) else {
            return Ok(None);
        };
        self.save_group_sort(&group)?;
        self.sort_group(gid, method, descending).map(Some)
    }

    /// The header menu's "Restore original order" (`Group::RestoreOriginalOrder`): stops the kept sort and
    /// goes back to the arrangement saved when it started.
    pub fn restore_original_order(&self, gid: i64) -> Result<()> {
        let mut group = self.ordered_group(gid)?;
        order::restore_original_order(&mut group);
        self.save_group_sort(&group)
    }

    /// The profile menu's "Pin to top" / "Unpin" (`on_menu_pin_triggered`): when every one of `ids` is
    /// pinned they are unpinned (and a kept sort re-sorts), else the unpinned ones are pinned after the
    /// others. True when the pins changed.
    pub fn toggle_pins(&self, gid: i64, ids: &[i64]) -> Result<bool> {
        let group = self.ordered_group(gid)?;
        if !ids.is_empty() && ids.iter().all(|id| order::is_pinned(&group, *id)) {
            Ok(!self.unpin_profiles(gid, ids)?.is_empty())
        } else {
            self.pin_profiles(gid, ids)
        }
    }

    /// `Group::PinProfiles`, saved. True when any was pinned.
    pub fn pin_profiles(&self, gid: i64, ids: &[i64]) -> Result<bool> {
        let mut group = self.ordered_group(gid)?;
        if !order::pin_profiles(&mut group, ids) {
            return Ok(false);
        }
        self.save_group_sort(&group)?;
        Ok(true)
    }

    /// `Group::UnpinProfiles`, saved; a group keeping a sort is then re-sorted. Returns the unpinned ids.
    pub fn unpin_profiles(&self, gid: i64, ids: &[i64]) -> Result<Vec<i64>> {
        let mut group = self.ordered_group(gid)?;
        let unpinned = order::unpin_profiles(&mut group, ids);
        if unpinned.is_empty() {
            return Ok(unpinned);
        }
        self.save_group_sort(&group)?;
        if order::keeps_sorted(&group) {
            self.resort_group(gid)?;
        }
        Ok(unpinned)
    }

    /// A row dragged in the profiles table (`Group::MoveProfile`), saved: displayed row `from` lands above or
    /// below displayed row `target` (the row count: the end). Returns the new row, None when nothing moved.
    pub fn move_profile(
        &self,
        gid: i64,
        from: usize,
        target: usize,
        below: bool,
    ) -> Result<Option<usize>> {
        let mut group = self.ordered_group(gid)?;
        let row = order::move_profile(&mut group, from, target, below);
        if row.is_some() {
            self.save_group_sort(&group)?;
        }
        Ok(row)
    }
}

/// `finish_profile`, but a row whose bean does not parse loads as a blank bean of its type.
fn finish_profile_lenient(raw: crate::RawProfile) -> Profile {
    let (base, kind) = (raw.0.clone(), raw.2.clone());
    crate::finish_profile(raw).unwrap_or_else(|_| {
        // `profileFromJson`: the name is the bean's, so a bean that does not parse has none.
        let outbound = Outbound::new(&kind);
        Profile {
            profile_type: kind,
            outbound,
            ..base
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use throne_model::group_order::{COL_LATENCY, COL_NAME};

    fn setup(names: &[&str]) -> (Database, i64, Vec<i64>) {
        let mut db = Database::open_in_memory().unwrap();
        let gid = db.add_group("G", "").unwrap();
        let mut ids = Vec::new();
        for (i, name) in names.iter().enumerate() {
            let link = format!("socks5://10.0.0.{}:1080#{name}", i + 1);
            let mut p = Profile::new(gid, throne_model::parse_link(&link).unwrap());
            ids.push(db.add_profile(&mut p).unwrap());
        }
        (db, gid, ids)
    }

    fn shown(db: &Database, gid: i64) -> Vec<String> {
        db.displayed_profiles(gid)
            .unwrap()
            .iter()
            .map(|p| p.name().to_owned())
            .collect()
    }

    #[test]
    fn header_clicks_pins_and_restore() {
        let (db, gid, ids) = setup(&["c", "a", "b"]);
        assert_eq!(db.sort_group_by_column(gid, COL_NAME).unwrap(), Some(true));
        assert_eq!(shown(&db, gid), ["a", "b", "c"]);
        // The same column again flips the direction.
        db.sort_group_by_column(gid, COL_NAME).unwrap();
        assert_eq!(shown(&db, gid), ["c", "b", "a"]);
        let g = db.group(gid).unwrap().unwrap();
        assert_eq!((g.sort_method, g.sort_descending), (3, true));
        assert!(db.toggle_pins(gid, &[ids[1]]).unwrap());
        assert_eq!(shown(&db, gid), ["a", "c", "b"]);
        assert!(db.toggle_pins(gid, &[ids[1]]).unwrap());
        assert_eq!(shown(&db, gid), ["c", "b", "a"]);
        db.restore_original_order(gid).unwrap();
        assert_eq!(shown(&db, gid), ["c", "a", "b"]);
        assert_eq!(db.group(gid).unwrap().unwrap().sort_method, 0);
    }

    #[test]
    fn test_results_reposition_and_broken_rows() {
        let (db, gid, ids) = setup(&["x", "y", "z"]);
        db.sort_group_by_column(gid, COL_LATENCY).unwrap();
        db.set_latency(ids[2], 30, 1).unwrap();
        // Not a sort input of a latency sort.
        assert!(
            db.reposition_profiles(&[ids[2]], SortInput::Config)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            db.reposition_profiles(&[ids[2]], SortInput::TestResult)
                .unwrap(),
            [gid]
        );
        assert_eq!(shown(&db, gid), ["z", "x", "y"]);
        db.conn
            .execute(
                "UPDATE profiles SET outbound_json = 'nope' WHERE id = ?",
                [ids[0]],
            )
            .unwrap();
        assert_eq!(db.displayed_profiles(gid).unwrap().len(), 3);
        assert!(db.move_profile(gid, 2, 0, false).unwrap().is_some());
        assert_eq!(db.group(gid).unwrap().unwrap().sort_method, 0);
    }

    #[test]
    fn security_sort() {
        let (mut db, gid, _) = setup(&["private"]);
        for link in [
            "trojan://pw@t.example.com:443?security=tls#tls",
            "socks5://203.0.113.200:1080#raw-doc",
            "socks5://8.8.8.8:1080#raw",
            "ss://YWVzLTI1Ni1nY206cHc@198.51.100.2:8388#ss",
        ] {
            let mut p = Profile::new(gid, throne_model::parse_link(link).unwrap());
            db.add_profile(&mut p).unwrap();
        }
        // Without show_config_security the Type column sorts by type.
        db.conn
            .execute("UPDATE groups SET type_sort_by = 1 WHERE id = ?", [gid])
            .unwrap();
        db.sort_group(gid, SortMethod::ByType, false).unwrap();
        assert_eq!(shown(&db, gid), ["ss", "private", "raw-doc", "raw", "tls"]);
        db.set_setting("show_config_security", "true").unwrap();
        // Worst first: Raw, then Secure by transport+label ("Encrypted" < "Private" < "TLS").
        db.sort_group(gid, SortMethod::ByType, false).unwrap();
        assert_eq!(shown(&db, gid), ["raw", "ss", "private", "raw-doc", "tls"]);
        // skip_cert makes the CA-verified TLS profile Weak.
        db.set_setting("skip_cert", "true").unwrap();
        db.resort_group(gid).unwrap();
        assert_eq!(shown(&db, gid), ["raw", "tls", "ss", "private", "raw-doc"]);
    }

    #[test]
    fn loading_repairs_listings() {
        let (db, gid, ids) = setup(&["a"]);
        db.conn
            .execute(
                "UPDATE groups SET profiles_json = ?, pinned_json = '[99]' WHERE id = ?",
                params![format!("[{0},{0}]", ids[0]), gid],
            )
            .unwrap();
        let g = db.group(gid).unwrap().unwrap();
        assert_eq!((g.profile_order.len(), g.pinned.len()), (1, 0));
        let stored: String = db
            .conn
            .query_row("SELECT pinned_json FROM groups WHERE id = ?", [gid], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(stored, "[]");
    }
}
