//! IP lists as Throne 1.4.5 keeps them (`src/database/IpListsRepo.cpp`, `src/scanner/DefaultIpLists.cpp`): the
//! tables, the repository calls, the default lists every database is seeded with once, their seed migrations,
//! and the read a resolver IP list makes at build time (`resolverSourceReadList`).
//!
//! 1.4.5 writes big lists in 20000-row chunks under per-list claims so its UI thread never waits long; here
//! each write is one transaction, and readers still only see `entries_generation`.

use rusqlite::{OptionalExtension, params};
use sha2::{Digest, Sha256};
use throne_model::dnstunnel::ResolverList;
use throne_model::scanner::presets::{
    IRAN_RESOLVERS_LIST, MASQUE_ENDPOINTS, RUSSIA_RESOLVERS_LIST, WARP_MASQUE_LIST,
    WARP_WIREGUARD_LIST, WIREGUARD_RANGES,
};
use throne_model::scanner::{IpList, ListRole, SourceKind, entries_from_cidrs};

pub use throne_model::scanner::IpListEntry;

use super::{Database, Result};

const CREATE_LISTS: &str = r"
CREATE TABLE IF NOT EXISTS ip_lists (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL DEFAULT '',
    related_test_id INTEGER NOT NULL DEFAULT -1,
    role INTEGER NOT NULL DEFAULT 0,
    source_kind INTEGER NOT NULL DEFAULT 0,
    source TEXT NOT NULL DEFAULT '',
    auto_update INTEGER NOT NULL DEFAULT 0,
    update_interval INTEGER NOT NULL DEFAULT 1440,
    last_update INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    sort_order INTEGER NOT NULL DEFAULT 0,
    entries_generation INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
)";

/// `kIpListsRepoCreateEntries`: readers only see `entries_generation`.
const CREATE_ENTRIES: &str = r"
CREATE TABLE IF NOT EXISTS ip_list_entries (
    ip_list_id INTEGER NOT NULL,
    generation INTEGER NOT NULL DEFAULT 0,
    entry_order INTEGER NOT NULL,
    cidr TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 0,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    loss_pct INTEGER,
    PRIMARY KEY (ip_list_id, generation, entry_order),
    FOREIGN KEY (ip_list_id) REFERENCES ip_lists(id) ON DELETE CASCADE
) WITHOUT ROWID";

/// `kIpListsRepoHeaderSelect` without the count column.
const HEADER_COLUMNS: &str = "id, name, related_test_id, role, source_kind, source, auto_update, update_interval, \
                              last_update, last_error";

/// `kIpListsRepoBestFirst`: must match [`sort_best_first`].
const BEST_FIRST: &str =
    "latency_ms <= 0, MAX(COALESCE(loss_pct, 0), 0), MAX(latency_ms, 0), entry_order";

const ENTRY_COLUMNS: &str = "cidr, port, latency_ms, loss_pct";

/// `kResolverSourceMaxListEntries`.
const MAX_RESOLVER_LIST_ENTRIES: usize = 65536;

/// `Markers::*` of the default lists.
const MARK_DEFAULT_IP_LISTS: &str = "migration.default_ip_lists";
const MARK_DEFAULT_RESOLVER_LISTS: &str = "migration.default_resolver_lists";
const MARK_WARP_MASQUE_RANGES: &str = "migration.warp_masque_ranges";
const MARK_LIST_SEEDS_NOV_2026: &str = "migration.list_seeds_2026_11";

/// `:/scanner/iran-resolvers.txt` as 1.4.5's `ParseIpListText` reads it (every entry portless).
static IRAN_SEED: &str = include_str!("../data/iran-resolvers-1.4.5.txt");
/// `:/scanner/russia-resolvers.txt`, parsed.
const RUSSIA_SEED: &[&str] = &["77.88.8.8", "77.88.8.1", "195.208.4.1", "195.208.5.1"];

/// `defaultIpListSpecs`, in seeding order.
const DEFAULT_LISTS: [&str; 4] = [
    WARP_WIREGUARD_LIST,
    WARP_MASQUE_LIST,
    IRAN_RESOLVERS_LIST,
    RUSSIA_RESOLVERS_LIST,
];

/// `defaultIpListBuild`'s entries.
fn default_seed(name: &str) -> Vec<IpListEntry> {
    match name {
        WARP_WIREGUARD_LIST => entries_from_cidrs(WIREGUARD_RANGES, 0),
        WARP_MASQUE_LIST => entries_from_cidrs(MASQUE_ENDPOINTS, 0),
        IRAN_RESOLVERS_LIST => IRAN_SEED
            .lines()
            .filter(|l| !l.is_empty())
            .map(|c| IpListEntry::new(c, 0))
            .collect(),
        RUSSIA_RESOLVERS_LIST => RUSSIA_SEED.iter().map(|c| IpListEntry::new(c, 0)).collect(),
        _ => Vec::new(),
    }
}

/// `ipListsRepoUnique`: empty CIDRs dropped, the first of each (cidr, port) kept.
fn unique(entries: &[IpListEntry]) -> Vec<IpListEntry> {
    let mut seen = std::collections::HashSet::new();
    entries
        .iter()
        .filter(|e| !e.cidr.is_empty() && seen.insert(e.key()))
        .cloned()
        .collect()
}

/// `ipListsRepoSortBestFirst`, stable: measured before unmeasured, then lower loss (unknown as 0), then lower
/// latency, then list order.
fn sort_best_first(entries: &mut [IpListEntry]) {
    entries.sort_by_key(|e| (e.latency_ms <= 0, e.loss_pct.max(0), e.latency_ms.max(0)));
}

/// `defaultIpListDigest`: SHA-256 of the sorted "cidr|port" lines, hex.
fn digest(entries: &[IpListEntry]) -> String {
    let mut keys: Vec<String> = entries
        .iter()
        .map(|e| format!("{}|{}", e.cidr, e.port))
        .collect();
    keys.sort();
    Sha256::digest(keys.join("\n").as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn entry_from_row(r: &rusqlite::Row) -> rusqlite::Result<IpListEntry> {
    Ok(IpListEntry {
        cidr: r.get(0)?,
        port: r.get(1)?,
        latency_ms: r.get(2)?,
        loss_pct: r.get::<_, Option<i32>>(3)?.unwrap_or(-1),
    })
}

/// `ipListFromRow` over [`HEADER_COLUMNS`].
fn header_from_row(r: &rusqlite::Row) -> rusqlite::Result<IpList> {
    Ok(IpList {
        id: r.get(0)?,
        name: r.get(1)?,
        related_test_id: r.get(2)?,
        role: ListRole::from_i64(r.get(3)?),
        source_kind: SourceKind::from_i64(r.get(4)?),
        source: r.get(5)?,
        auto_update: r.get::<_, i64>(6)? != 0,
        update_interval: r.get(7)?,
        last_update: r.get(8)?,
        last_error: r.get(9)?,
        ..IpList::default()
    })
}

fn loss_value(loss_pct: i32) -> Option<i32> {
    (loss_pct >= 0).then_some(loss_pct)
}

/// `ipListsRepoInsertEntries`: entry order from 0, `INSERT OR IGNORE`; how many rows were written.
fn insert_entries(
    tx: &rusqlite::Transaction<'_>,
    id: i64,
    generation: i64,
    entries: &[IpListEntry],
) -> Result<usize> {
    let mut stmt = tx.prepare(
        "INSERT OR IGNORE INTO ip_list_entries (ip_list_id, generation, entry_order, cidr, port, latency_ms, loss_pct) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )?;
    let mut written = 0;
    for (order, e) in entries.iter().enumerate() {
        written += stmt.execute(params![
            id,
            generation,
            order as i64,
            e.cidr,
            e.port,
            e.latency_ms,
            loss_value(e.loss_pct)
        ])?;
    }
    Ok(written)
}

/// `ipListsRepoInsertHeader`: the next sort order.
fn insert_header(tx: &rusqlite::Transaction<'_>, id: i64, list: &IpList) -> Result<()> {
    tx.execute(
        "INSERT INTO ip_lists (id, name, related_test_id, role, source_kind, source, auto_update, update_interval, \
         last_update, last_error, sort_order) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, \
         (SELECT COALESCE(MAX(sort_order), 0) + 1 FROM ip_lists))",
        params![
            id,
            list.name,
            list.related_test_id,
            list.role as i64,
            list.source_kind as i64,
            list.source,
            i64::from(list.auto_update),
            list.update_interval,
            list.last_update,
            list.last_error
        ],
    )?;
    Ok(())
}

impl Database {
    /// `IpListsRepo::createTables` (with `ipListsRepoPurgeLeftovers`), the IP scan table and its migrations,
    /// then `Configs::initDB`'s default lists and their migrations.
    pub(crate) fn init_ip_lists(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_LISTS)?;
        if !self.column_exists("ip_lists", "entries_generation")? {
            self.conn.execute_batch(
                "ALTER TABLE ip_lists ADD COLUMN entries_generation INTEGER NOT NULL DEFAULT 0",
            )?;
        }
        self.conn.execute_batch(CREATE_ENTRIES)?;
        if !self.column_exists("ip_list_entries", "generation")? {
            let tx = self.conn.unchecked_transaction()?;
            tx.execute_batch("ALTER TABLE ip_list_entries RENAME TO ip_list_entries_legacy")?;
            tx.execute_batch(CREATE_ENTRIES)?;
            tx.execute_batch(
                "INSERT INTO ip_list_entries (ip_list_id, generation, entry_order, cidr, port, latency_ms) \
                 SELECT ip_list_id, 0, entry_order, cidr, port, latency_ms FROM ip_list_entries_legacy;
                 DROP TABLE ip_list_entries_legacy",
            )?;
            tx.commit()?;
        }
        if !self.column_exists("ip_list_entries", "loss_pct")? {
            self.conn
                .execute_batch("ALTER TABLE ip_list_entries ADD COLUMN loss_pct INTEGER")?;
        }
        self.conn.execute_batch(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_ip_list_entries_target ON ip_list_entries(ip_list_id, generation, cidr, port)",
        )?;
        // ipListsRepoPurgeLeftovers: generations other than the live one are leftovers of cut-short writes.
        self.conn.execute(
            "DELETE FROM ip_list_entries WHERE generation != \
             (SELECT entries_generation FROM ip_lists WHERE ip_lists.id = ip_list_entries.ip_list_id)",
            [],
        )?;
        // IpScansRepo's table, and DatabaseManager::applyMigrations' scan migrations, before the seeds.
        self.init_ip_scans()?;

        // Once only, so lists the user deleted stay deleted.
        if !self.is_marked(MARK_DEFAULT_IP_LISTS)? {
            self.ensure_all_default_ip_lists()?;
            for mark in [
                MARK_DEFAULT_IP_LISTS,
                MARK_DEFAULT_RESOLVER_LISTS,
                MARK_WARP_MASQUE_RANGES,
                MARK_LIST_SEEDS_NOV_2026,
            ] {
                self.mark(mark)?;
            }
        } else {
            if !self.is_marked(MARK_DEFAULT_RESOLVER_LISTS)? {
                for name in [IRAN_RESOLVERS_LIST, RUSSIA_RESOLVERS_LIST] {
                    self.ensure_default_ip_list(name)?;
                }
                self.mark(MARK_DEFAULT_RESOLVER_LISTS)?;
            }
            if !self.is_marked(MARK_WARP_MASQUE_RANGES)? {
                self.migrate_warp_masque_ranges()?;
                self.mark(MARK_WARP_MASQUE_RANGES)?;
            }
            if !self.is_marked(MARK_LIST_SEEDS_NOV_2026)? {
                self.migrate_list_seeds_nov_2026()?;
                self.mark(MARK_LIST_SEEDS_NOV_2026)?;
            }
        }
        Ok(())
    }

    /// `defaultIpListFind`: the first visible user list of that name, in list order.
    pub fn default_ip_list_id(&self, name: &str) -> Result<Option<i64>> {
        Ok(self
            .conn
            .query_row(
                "SELECT id FROM ip_lists WHERE role = ?1 AND name = ?2 ORDER BY sort_order, id LIMIT 1",
                params![ListRole::User as i64, name],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// `DefaultIpLists::Ensure`: the default list of that name, put back with its seed if it is gone; `None`
    /// for a name that is not a default list.
    pub fn ensure_default_ip_list(&self, name: &str) -> Result<Option<i64>> {
        if let Some(id) = self.default_ip_list_id(name)? {
            return Ok(Some(id));
        }
        if !DEFAULT_LISTS.contains(&name) {
            return Ok(None);
        }
        let mut list = IpList {
            name: name.to_owned(),
            entries: default_seed(name),
            ..IpList::default()
        };
        if list.entries.is_empty() {
            return Ok(None);
        }
        Ok(Some(self.add_ip_list(&mut list)?))
    }

    /// `DefaultIpLists::EnsureAll`: how many default lists were put back.
    pub fn ensure_all_default_ip_lists(&self) -> Result<usize> {
        let mut created = 0;
        for name in DEFAULT_LISTS {
            if self.default_ip_list_id(name)?.is_none()
                && self.ensure_default_ip_list(name)?.is_some()
            {
                created += 1;
            }
        }
        Ok(created)
    }

    /// `IpListsRepo::AddIpList`: a new id and the next sort order; the entries are deduplicated, and `list`
    /// gets its id, the entries kept and their count.
    pub fn add_ip_list(&self, list: &mut IpList) -> Result<i64> {
        let entries = unique(&list.entries);
        let tx = self.conn.unchecked_transaction()?;
        let id: i64 = tx.query_row(
            "UPDATE entity_ids SET ip_list_last_id = ip_list_last_id + 1 RETURNING ip_list_last_id",
            [],
            |r| r.get(0),
        )?;
        insert_header(&tx, id, list)?;
        let written = insert_entries(&tx, id, 0, &entries)?;
        tx.commit()?;
        list.id = id;
        list.entries = entries;
        list.entry_count = written as i64;
        list.entries_loaded = true;
        Ok(id)
    }

    /// The live generation and role of a list, `None` when it is gone.
    fn list_state(&self, id: i64) -> Result<Option<(i64, ListRole)>> {
        Ok(self
            .conn
            .query_row(
                "SELECT entries_generation, role FROM ip_lists WHERE id = ?",
                [id],
                |r| Ok((r.get(0)?, ListRole::from_i64(r.get(1)?))),
            )
            .optional()?)
    }

    /// `IpListsRepo::GetIpList`: the header and every entry (best first for a scan result).
    pub fn ip_list(&self, id: i64) -> Result<Option<IpList>> {
        let Some(mut list) = self.ip_list_header(id)? else {
            return Ok(None);
        };
        list.entries = self.ip_list_entries(id, 0, None)?;
        list.entry_count = list.entries.len() as i64;
        list.entries_loaded = true;
        Ok(Some(list))
    }

    /// `IpListsRepo::GetIpListHeader`: no entries and no count.
    pub fn ip_list_header(&self, id: i64) -> Result<Option<IpList>> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {HEADER_COLUMNS} FROM ip_lists WHERE id = ?"),
                [id],
                header_from_row,
            )
            .optional()?)
    }

    /// `IpListsRepo::GetAllIpLists`: headers with their entry counts, in list order; snapshot lists only with
    /// `include_hidden`.
    pub fn ip_lists(&self, include_hidden: bool) -> Result<Vec<IpList>> {
        let filter = if include_hidden {
            String::new()
        } else {
            format!(" WHERE role != {}", ListRole::ScanSnapshot as i64)
        };
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {HEADER_COLUMNS}, (SELECT COUNT(*) FROM ip_list_entries WHERE ip_list_id = ip_lists.id \
             AND generation = ip_lists.entries_generation) FROM ip_lists{filter} ORDER BY sort_order, id"
        ))?;
        let lists = stmt
            .query_map([], |r| {
                let mut list = header_from_row(r)?;
                list.entry_count = r.get(10)?;
                Ok(list)
            })?
            .collect::<std::result::Result<_, _>>()?;
        Ok(lists)
    }

    /// `IpListsRepo::GetEntries(id, offset, limit)`: list order, or best first for a scan result (a best-first
    /// page is cut from the whole list, sorted).
    pub fn ip_list_entries(
        &self,
        id: i64,
        offset: usize,
        limit: Option<usize>,
    ) -> Result<Vec<IpListEntry>> {
        let Some((generation, role)) = self.list_state(id)? else {
            return Ok(Vec::new());
        };
        let best_first = role == ListRole::ScanResult;
        let (sql_limit, sql_offset) = if best_first {
            (-1, 0)
        } else {
            (limit.map_or(-1, |l| l as i64), offset as i64)
        };
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {ENTRY_COLUMNS} FROM ip_list_entries WHERE ip_list_id = ? AND generation = ? \
             ORDER BY entry_order LIMIT ? OFFSET ?"
        ))?;
        let mut rows: Vec<IpListEntry> = stmt
            .query_map(
                params![id, generation, sql_limit, sql_offset],
                entry_from_row,
            )?
            .collect::<std::result::Result<_, _>>()?;
        if best_first {
            sort_best_first(&mut rows);
            rows = rows.into_iter().skip(offset).collect();
            if let Some(limit) = limit {
                rows.truncate(limit);
            }
        }
        Ok(rows)
    }

    /// `IpListsRepo::GetBestEntry`: the first entry [`Database::ip_list_entries`] returns.
    pub fn ip_list_best_entry(&self, id: i64) -> Result<Option<IpListEntry>> {
        let Some((generation, role)) = self.list_state(id)? else {
            return Ok(None);
        };
        let order = if role == ListRole::ScanResult {
            BEST_FIRST
        } else {
            "entry_order"
        };
        Ok(self
            .conn
            .query_row(
                &format!(
                    "SELECT {ENTRY_COLUMNS} FROM ip_list_entries WHERE ip_list_id = ? AND generation = ? \
                     ORDER BY {order} LIMIT 1"
                ),
                params![id, generation],
                entry_from_row,
            )
            .optional()?)
    }

    /// `IpListsRepo::EntryCount`.
    pub fn ip_list_entry_count(&self, id: i64) -> Result<i64> {
        Ok(self.conn.query_row(
            "SELECT COUNT(*) FROM ip_list_entries WHERE ip_list_id = ? \
             AND generation = (SELECT entries_generation FROM ip_lists WHERE id = ?)",
            params![id, id],
            |r| r.get(0),
        )?)
    }

    /// `IpListsRepo::SaveHeader`: an UPDATE, never an upsert, so a refresh finishing after the list was
    /// deleted does not bring it back. False when the list is gone.
    pub fn save_ip_list_header(&self, list: &IpList) -> Result<bool> {
        if list.id < 0 {
            return Ok(false);
        }
        Ok(self.conn.execute(
            "UPDATE ip_lists SET name = ?, related_test_id = ?, role = ?, source_kind = ?, source = ?, auto_update = ?, \
             update_interval = ?, last_update = ?, last_error = ?, updated_at = strftime('%s', 'now') WHERE id = ?",
            params![
                list.name,
                list.related_test_id,
                list.role as i64,
                list.source_kind as i64,
                list.source,
                i64::from(list.auto_update),
                list.update_interval,
                list.last_update,
                list.last_error,
                list.id
            ],
        )? > 0)
    }

    /// `IpListsRepo::ReplaceEntries`: the entries (first of duplicate pairs wins) written as the next
    /// generation, which goes live atomically. False when the list is gone.
    pub fn replace_ip_list_entries(&self, id: i64, entries: &[IpListEntry]) -> Result<bool> {
        if id < 0 {
            return Ok(false);
        }
        let Some((current, _)) = self.list_state(id)? else {
            return Ok(false);
        };
        let entries = unique(entries);
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "DELETE FROM ip_list_entries WHERE ip_list_id = ? AND generation != ?",
            params![id, current],
        )?;
        insert_entries(&tx, id, current + 1, &entries)?;
        tx.execute(
            "UPDATE ip_lists SET entries_generation = ?, updated_at = strftime('%s', 'now') WHERE id = ?",
            params![current + 1, id],
        )?;
        tx.execute(
            "DELETE FROM ip_list_entries WHERE ip_list_id = ? AND generation = ?",
            params![id, current],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// `IpListsRepo::UpsertEntries`: existing (cidr, port) pairs take the new latency and loss, new ones are
    /// appended; how many were appended.
    pub fn upsert_ip_list_entries(&self, id: i64, entries: &[IpListEntry]) -> Result<usize> {
        if id < 0 || entries.is_empty() {
            return Ok(0);
        }
        let Some((generation, _)) = self.list_state(id)? else {
            return Ok(0);
        };
        let tx = self.conn.unchecked_transaction()?;
        let mut order: i64 = tx
            .query_row(
                "SELECT entry_order FROM ip_list_entries WHERE ip_list_id = ? AND generation = ? \
                 ORDER BY entry_order DESC LIMIT 1",
                params![id, generation],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .map_or(0, |o| o + 1);
        let mut appended = 0;
        {
            let mut insert = tx.prepare(
                "INSERT OR IGNORE INTO ip_list_entries (ip_list_id, generation, entry_order, cidr, port, latency_ms, loss_pct) \
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
            )?;
            let mut update = tx.prepare(
                "UPDATE ip_list_entries SET latency_ms = ?, loss_pct = ? \
                 WHERE ip_list_id = ? AND generation = ? AND cidr = ? AND port = ?",
            )?;
            for e in entries {
                if e.cidr.is_empty() {
                    continue;
                }
                let loss = loss_value(e.loss_pct);
                if insert.execute(params![
                    id,
                    generation,
                    order,
                    e.cidr,
                    e.port,
                    e.latency_ms,
                    loss
                ])? > 0
                {
                    order += 1;
                    appended += 1;
                    continue;
                }
                update.execute(params![e.latency_ms, loss, id, generation, e.cidr, e.port])?;
            }
        }
        tx.commit()?;
        Ok(appended)
    }

    /// `IpListsRepo::RemoveEntries`: how many were removed.
    pub fn remove_ip_list_entries(&self, id: i64, entries: &[IpListEntry]) -> Result<usize> {
        if id < 0 || entries.is_empty() {
            return Ok(0);
        }
        let Some((generation, _)) = self.list_state(id)? else {
            return Ok(0);
        };
        let tx = self.conn.unchecked_transaction()?;
        let mut removed = 0;
        {
            let mut remove = tx.prepare(
                "DELETE FROM ip_list_entries WHERE ip_list_id = ? AND generation = ? AND cidr = ? AND port = ?",
            )?;
            for e in entries {
                removed += remove.execute(params![id, generation, e.cidr, e.port])?;
            }
        }
        tx.commit()?;
        Ok(removed)
    }

    /// `IpListsRepo::ClearEntries`: a fresh, empty generation goes live.
    pub fn clear_ip_list_entries(&self, id: i64) -> Result<()> {
        if id < 0 || self.list_state(id)?.is_none() {
            return Ok(());
        }
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "UPDATE ip_lists SET entries_generation = MAX(entries_generation, \
             COALESCE((SELECT MAX(generation) FROM ip_list_entries WHERE ip_list_id = ?1), 0)) + 1, \
             updated_at = strftime('%s', 'now') WHERE id = ?1",
            [id],
        )?;
        tx.execute("DELETE FROM ip_list_entries WHERE ip_list_id = ?", [id])?;
        tx.commit()?;
        Ok(())
    }

    /// `IpListsRepo::DetachIpList`: hidden and unlinked in one write, so nothing adopts the list during a
    /// slow delete.
    pub fn detach_ip_list(&self, id: i64) -> Result<()> {
        if id < 0 {
            return Ok(());
        }
        self.conn.execute(
            "UPDATE ip_lists SET role = ?, related_test_id = -1, updated_at = strftime('%s', 'now') WHERE id = ?",
            params![ListRole::ScanSnapshot as i64, id],
        )?;
        Ok(())
    }

    /// `IpListsRepo::DeleteIpList`; `only_if_detached` skips a list that is no longer detached (a backup
    /// restore brought it back).
    pub fn delete_ip_list(&self, id: i64, only_if_detached: bool) -> Result<()> {
        if id < 0 {
            return Ok(());
        }
        let tx = self.conn.unchecked_transaction()?;
        if only_if_detached {
            let detached = tx
                .query_row(
                    "SELECT 1 FROM ip_lists WHERE id = ? AND role = ? AND related_test_id = -1",
                    params![id, ListRole::ScanSnapshot as i64],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
            if !detached {
                return Ok(());
            }
        }
        tx.execute("DELETE FROM ip_list_entries WHERE ip_list_id = ?", [id])?;
        tx.execute("DELETE FROM ip_lists WHERE id = ?", [id])?;
        tx.commit()?;
        Ok(())
    }

    /// `IpListsRepo::OrphanedIpLists`: snapshot lists whose scan is gone.
    pub fn orphaned_ip_lists(&self) -> Result<Vec<i64>> {
        let mut stmt = self.conn.prepare(
            "SELECT id FROM ip_lists AS l WHERE role = ? AND NOT EXISTS (SELECT 1 FROM ip_scans WHERE id = l.related_test_id)",
        )?;
        let ids = stmt
            .query_map([ListRole::ScanSnapshot as i64], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        Ok(ids)
    }

    /// `IpListsRepo::UpdateIpListsOrder`.
    pub fn update_ip_lists_order(&self, ids_in_order: &[i64]) -> Result<()> {
        if ids_in_order.is_empty() {
            return Ok(());
        }
        let tx = self.conn.unchecked_transaction()?;
        {
            let mut update = tx.prepare("UPDATE ip_lists SET sort_order = ? WHERE id = ?")?;
            for (i, id) in ids_in_order.iter().enumerate() {
                update.execute(params![i as i64 + 1, id])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// `IpListsRepo::CopyAsUserList`: a manual user list holding the source's entries (a scan result's best
    /// first, since a user list reads in list order); `None` when the source is gone.
    pub fn copy_ip_list_as_user_list(&self, source_id: i64, name: &str) -> Result<Option<IpList>> {
        if source_id < 0 {
            return Ok(None);
        }
        let Some((generation, role)) = self.list_state(source_id)? else {
            return Ok(None);
        };
        if role == ListRole::ScanResult {
            let mut copy = IpList {
                name: name.to_owned(),
                entries: self.ip_list_entries(source_id, 0, None)?,
                ..IpList::default()
            };
            self.add_ip_list(&mut copy)?;
            return Ok(Some(copy));
        }
        let tx = self.conn.unchecked_transaction()?;
        let id: i64 = tx.query_row(
            "UPDATE entity_ids SET ip_list_last_id = ip_list_last_id + 1 RETURNING ip_list_last_id",
            [],
            |r| r.get(0),
        )?;
        let header = IpList {
            name: name.to_owned(),
            ..IpList::default()
        };
        insert_header(&tx, id, &header)?;
        tx.execute(
            "INSERT INTO ip_list_entries (ip_list_id, generation, entry_order, cidr, port, latency_ms, loss_pct) \
             SELECT ?, 0, entry_order, cidr, port, latency_ms, loss_pct FROM ip_list_entries \
             WHERE ip_list_id = ? AND generation = ?",
            params![id, source_id, generation],
        )?;
        tx.commit()?;
        self.ip_list(id)
    }

    /// `DefaultIpLists::MigrateWarpMasqueRanges`: the two /24 seeds take the place of the .1/.2 hosts they cover.
    fn migrate_warp_masque_ranges(&self) -> Result<()> {
        let Some(id) = self.default_ip_list_id(WARP_MASQUE_LIST)? else {
            return Ok(());
        };
        const COVERED: [&str; 4] = [
            "162.159.198.1",
            "162.159.198.2",
            "162.159.199.1",
            "162.159.199.2",
        ];
        let entries = self.ip_list_entries(id, 0, None)?;
        let contains =
            |w: &IpListEntry| entries.iter().any(|e| e.cidr == w.cidr && e.port == w.port);
        let ranges: Vec<IpListEntry> =
            entries_from_cidrs(&["162.159.198.0/24", "162.159.199.0/24"], 0)
                .into_iter()
                .filter(|range| !contains(range))
                .collect();
        let mut migrated = Vec::with_capacity(entries.len() + ranges.len());
        let mut placed = false;
        let mut changed = !ranges.is_empty();
        for entry in &entries {
            // Only the seeded portless hosts: an entry with its own port is not covered by a portless range.
            if entry.port == 0 && COVERED.contains(&entry.cidr.as_str()) {
                if !placed {
                    migrated.extend(ranges.iter().cloned());
                }
                placed = true;
                changed = true;
                continue;
            }
            migrated.push(entry.clone());
        }
        if !changed {
            return Ok(());
        }
        if !placed {
            migrated.extend(ranges);
        }
        self.replace_ip_list_entries(id, &migrated)?;
        Ok(())
    }

    /// `DefaultIpLists::MigrateListSeedsNov2026`: lists still holding exactly their pre-2026-11-24 seed get the new one.
    fn migrate_list_seeds_nov_2026(&self) -> Result<()> {
        let old_wireguard = entries_from_cidrs(
            &[
                "162.159.192.0/24",
                "162.159.195.0/24",
                "188.114.96.0/22",
                "2606:4700:d0::/64",
                "2606:4700:d1::/64",
            ],
            0,
        );
        let old_seeds = [
            (
                WARP_WIREGUARD_LIST,
                old_wireguard.len(),
                digest(&old_wireguard),
            ),
            (
                IRAN_RESOLVERS_LIST,
                7864,
                "0ae3da1934296b6e606414afe5414905872e1ec5ff297aa32d464fcc4568ffcb".to_owned(),
            ),
            (
                RUSSIA_RESOLVERS_LIST,
                958,
                "95373b977b4129332184af6666c877e263c7aeae923e80f9e74a5a165885f78c".to_owned(),
            ),
        ];
        for (name, count, old_digest) in old_seeds {
            let Some(id) = self.default_ip_list_id(name)? else {
                continue;
            };
            let entries = self.ip_list_entries(id, 0, None)?;
            if entries.len() != count || digest(&entries) != old_digest {
                continue;
            }
            self.replace_ip_list_entries(id, &default_seed(name))?;
        }
        Ok(())
    }

    /// `resolverSourceReadList`: the list a resolver source names, `None` when it is gone or hidden (a scan
    /// snapshot).
    pub fn resolver_ip_list(&self, id: i64) -> Result<Option<ResolverList>> {
        let Some(header) = self.ip_list_header(id)? else {
            return Ok(None);
        };
        if header.is_hidden() {
            return Ok(None);
        }
        let mut entries = self.ip_list_entries(id, 0, Some(MAX_RESOLVER_LIST_ENTRIES + 1))?;
        let truncated = entries.len() > MAX_RESOLVER_LIST_ENTRIES;
        entries.truncate(MAX_RESOLVER_LIST_ENTRIES);
        Ok(Some(ResolverList {
            name: header.name,
            entries: entries
                .into_iter()
                .map(|e| (e.cidr, i64::from(e.port)))
                .collect(),
            truncated,
        }))
    }

    /// The resolver IP lists a build may read: those named by any stored profile or by `beans`, read once
    /// (1.4.5 reads them lazily through `ResolverSourceScope`; the result is the same).
    pub fn resolver_lists_for(
        &self,
        beans: &[&serde_json::Value],
    ) -> Result<std::collections::HashMap<i64, ResolverList>> {
        let mut ids = Vec::new();
        for bean in beans {
            throne_model::dnstunnel::referenced_resolver_lists(bean, &mut ids);
        }
        let mut stmt = self.conn.prepare(
            "SELECT outbound_json FROM profiles WHERE outbound_json LIKE '%resolver_list%' \
             OR outbound_json LIKE '%xdnsResolverList%'",
        )?;
        for json in stmt.query_map([], |r| r.get::<_, String>(0))? {
            if let Ok(bean) = serde_json::from_str::<serde_json::Value>(&json?) {
                throne_model::dnstunnel::referenced_resolver_lists(&bean, &mut ids);
            }
        }
        let mut lists = std::collections::HashMap::new();
        for id in ids {
            if let Some(list) = self.resolver_ip_list(id)? {
                lists.insert(id, list);
            }
        }
        Ok(lists)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(cidr: &str, port: i32) -> IpListEntry {
        IpListEntry::new(cidr, port)
    }

    fn measured(cidr: &str, latency: i32, loss: i32) -> IpListEntry {
        IpListEntry {
            cidr: cidr.into(),
            port: 53,
            latency_ms: latency,
            loss_pct: loss,
        }
    }

    #[test]
    fn default_lists_seed_once() {
        let db = Database::open_in_memory().unwrap();
        let names: Vec<(i64, String)> = db
            .ip_lists(true)
            .unwrap()
            .into_iter()
            .map(|l| (l.id, l.name))
            .collect();
        assert_eq!(
            names,
            DEFAULT_LISTS
                .iter()
                .enumerate()
                .map(|(i, n)| (i as i64 + 1, (*n).to_owned()))
                .collect::<Vec<_>>()
        );
        let iran = db.resolver_ip_list(3).unwrap().unwrap();
        assert_eq!(iran.entries.len(), 7844);
        assert!(!iran.truncated);
        assert_eq!(db.resolver_ip_list(9).unwrap(), None);
        // A second init adds nothing.
        db.init_ip_lists().unwrap();
        assert_eq!(db.ip_lists(true).unwrap().len(), 4);
        // A deleted default list comes back only on demand.
        db.delete_ip_list(1, false).unwrap();
        db.init_ip_lists().unwrap();
        assert_eq!(db.ip_lists(true).unwrap().len(), 3);
        assert_eq!(db.ensure_all_default_ip_lists().unwrap(), 1);
        let wg = db.default_ip_list_id(WARP_WIREGUARD_LIST).unwrap().unwrap();
        assert_eq!(
            db.ip_list_entries(wg, 0, None).unwrap(),
            default_seed(WARP_WIREGUARD_LIST)
        );
        assert_eq!(db.ensure_default_ip_list("nope").unwrap(), None);
    }

    #[test]
    fn old_seeds_migrate() {
        let db = Database::open_in_memory().unwrap();
        // A list from before the masque range migration and the 2026-11 WireGuard seed.
        let wg = db.default_ip_list_id(WARP_WIREGUARD_LIST).unwrap().unwrap();
        let old_wg = entries_from_cidrs(
            &[
                "162.159.192.0/24",
                "162.159.195.0/24",
                "188.114.96.0/22",
                "2606:4700:d0::/64",
                "2606:4700:d1::/64",
            ],
            0,
        );
        db.replace_ip_list_entries(wg, &old_wg).unwrap();
        let masque = db.default_ip_list_id(WARP_MASQUE_LIST).unwrap().unwrap();
        let old_masque = entries_from_cidrs(
            &[
                "2606:4700:103::1",
                "162.159.198.1",
                "162.159.198.2",
                "162.159.199.1",
                "162.159.199.2",
            ],
            0,
        );
        db.replace_ip_list_entries(masque, &old_masque).unwrap();
        db.conn
            .execute(
                "DELETE FROM markers WHERE key IN (?, ?)",
                params![MARK_WARP_MASQUE_RANGES, MARK_LIST_SEEDS_NOV_2026],
            )
            .unwrap();
        db.init_ip_lists().unwrap();
        assert_eq!(
            db.ip_list_entries(wg, 0, None).unwrap(),
            default_seed(WARP_WIREGUARD_LIST)
        );
        assert_eq!(
            db.ip_list_entries(masque, 0, None).unwrap(),
            entries_from_cidrs(
                &["2606:4700:103::1", "162.159.198.0/24", "162.159.199.0/24"],
                0
            )
        );
        let generations: i64 = db
            .conn
            .query_row(
                "SELECT COUNT(DISTINCT generation) FROM ip_list_entries WHERE ip_list_id = ?",
                [wg],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(generations, 1);
    }

    #[test]
    fn repository_calls() {
        let db = Database::open_in_memory().unwrap();
        let mut list = IpList {
            name: "mine".into(),
            source_kind: SourceKind::Url,
            source: "https://example.com/list.txt".into(),
            entries: vec![e("1.1.1.1", 0), e("1.1.1.1", 0), e("", 0), e("8.8.8.8", 53)],
            ..IpList::default()
        };
        let id = db.add_ip_list(&mut list).unwrap();
        assert_eq!(list.entry_count, 2);
        let header = db.ip_list_header(id).unwrap().unwrap();
        assert!(header.is_remote());
        assert_eq!(header.entry_count, 0);
        let all = db.ip_lists(false).unwrap();
        assert_eq!(all.last().unwrap().entry_count, 2);

        assert_eq!(
            db.upsert_ip_list_entries(id, &[measured("8.8.8.8", 12, 0), e("9.9.9.9", 0)])
                .unwrap(),
            1
        );
        // 8.8.8.8:53 was updated in place, 9.9.9.9 appended.
        let entries = db.ip_list_entries(id, 0, None).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[1].latency_ms, 12);
        assert_eq!(entries[1].loss_pct, 0);
        assert_eq!(entries[2].cidr, "9.9.9.9");
        assert_eq!(
            db.ip_list_entries(id, 1, Some(1)).unwrap()[0].cidr,
            "8.8.8.8"
        );
        assert_eq!(db.ip_list_best_entry(id).unwrap().unwrap().cidr, "1.1.1.1");
        assert_eq!(
            db.remove_ip_list_entries(id, &[e("1.1.1.1", 0), e("7.7.7.7", 0)])
                .unwrap(),
            1
        );
        assert_eq!(db.ip_list_entry_count(id).unwrap(), 2);
        assert!(db.replace_ip_list_entries(id, &[e("4.4.4.4", 0)]).unwrap());
        assert_eq!(
            db.ip_list(id).unwrap().unwrap().entries,
            vec![e("4.4.4.4", 0)]
        );
        db.clear_ip_list_entries(id).unwrap();
        assert_eq!(db.ip_list_entry_count(id).unwrap(), 0);
        assert!(db.replace_ip_list_entries(id, &[e("5.5.5.5", 0)]).unwrap());

        let mut renamed = db.ip_list_header(id).unwrap().unwrap();
        renamed.name = "renamed".into();
        renamed.last_error = "boom".into();
        assert!(db.save_ip_list_header(&renamed).unwrap());
        assert_eq!(db.ip_list_header(id).unwrap().unwrap().last_error, "boom");

        db.update_ip_lists_order(&[id, 1]).unwrap();
        assert_eq!(db.ip_lists(false).unwrap()[0].id, id);

        let copy = db.copy_ip_list_as_user_list(id, "copy").unwrap().unwrap();
        assert_eq!(copy.entries, vec![e("5.5.5.5", 0)]);
        assert_eq!(copy.source_kind, SourceKind::Manual);

        db.detach_ip_list(copy.id).unwrap();
        assert!(db.ip_lists(false).unwrap().iter().all(|l| l.id != copy.id));
        assert_eq!(db.orphaned_ip_lists().unwrap(), vec![copy.id]);
        db.delete_ip_list(id, true).unwrap();
        assert!(db.ip_list_header(id).unwrap().is_some());
        db.delete_ip_list(copy.id, true).unwrap();
        assert!(db.ip_list_header(copy.id).unwrap().is_none());
        db.delete_ip_list(id, false).unwrap();
        assert!(db.ip_list(id).unwrap().is_none());
        assert!(!db.save_ip_list_header(&renamed).unwrap());
        assert!(!db.replace_ip_list_entries(id, &[]).unwrap());
    }

    #[test]
    fn scan_results_read_best_first() {
        let db = Database::open_in_memory().unwrap();
        let mut list = IpList {
            name: "results".into(),
            role: ListRole::ScanResult,
            related_test_id: 1,
            entries: vec![
                measured("1.1.1.1", 0, -1),
                measured("2.2.2.2", 90, 0),
                measured("3.3.3.3", 30, 20),
                measured("4.4.4.4", 40, -1),
            ],
            ..IpList::default()
        };
        let id = db.add_ip_list(&mut list).unwrap();
        let order: Vec<String> = db
            .ip_list_entries(id, 0, None)
            .unwrap()
            .into_iter()
            .map(|e| e.cidr)
            .collect();
        assert_eq!(order, ["4.4.4.4", "2.2.2.2", "3.3.3.3", "1.1.1.1"]);
        assert_eq!(
            db.ip_list_entries(id, 1, Some(2)).unwrap()[0].cidr,
            "2.2.2.2"
        );
        assert_eq!(db.ip_list_best_entry(id).unwrap().unwrap().cidr, "4.4.4.4");
        let copy = db.copy_ip_list_as_user_list(id, "kept").unwrap().unwrap();
        assert_eq!(copy.entries[0].cidr, "4.4.4.4");
        assert_eq!(copy.role, ListRole::User);
    }
}

impl Database {
    /// What an endpoint source finds in IP list `id` (`GetIpListHeader`, then `GetBestEntry`); a hidden scan
    /// snapshot reads as gone.
    pub fn endpoint_list(&self, id: i64) -> throne_model::endpoint::ListState {
        use throne_model::endpoint::ListState;
        match self.ip_list_header(id) {
            Ok(Some(list)) if !list.is_hidden() => ListState::Present {
                best: self
                    .ip_list_best_entry(id)
                    .ok()
                    .flatten()
                    .map(|e| (e.cidr, i64::from(e.port))),
                name: list.name,
            },
            _ => ListState::Missing,
        }
    }

    /// Every group's endpoint source (`groups.endpoint_json`), by id.
    pub fn group_endpoints(
        &self,
    ) -> Result<std::collections::HashMap<i64, throne_model::endpoint::EndpointSource>> {
        let mut stmt = self.conn.prepare("SELECT id, endpoint_json FROM groups")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                throne_model::endpoint::EndpointSource::from_json_text(&r.get::<_, String>(1)?),
            ))
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Runs `f` with a resolver of endpoint sources against this database (`ResolveEndpointSource`,
    /// `EffectiveEndpointSource`, `DisplayEffectiveAddress`), each IP list read once.
    pub fn with_endpoints<T>(
        &self,
        f: impl FnOnce(&throne_model::endpoint::Resolver<'_>) -> T,
    ) -> T {
        let groups = self.group_endpoints().unwrap_or_default();
        let lists = |id: i64| self.endpoint_list(id);
        let group_source = |gid: i64| groups.get(&gid).cloned();
        f(&throne_model::endpoint::Resolver::new(
            &lists,
            &group_source,
        ))
    }
}

#[cfg(test)]
mod endpoint_tests {
    use super::*;
    use throne_model::endpoint::{EndpointSource, ListState};

    #[test]
    fn endpoint_sources_are_stored_and_resolved() {
        let mut db = Database::open_in_memory().unwrap();
        let mut list = IpList {
            name: "Mine".into(),
            ..IpList::default()
        };
        let lid = db.add_ip_list(&mut list).unwrap();
        db.replace_ip_list_entries(lid, &[IpListEntry::new("104.16.0.0/32", 2053)])
            .unwrap();
        let mut g = db.groups().unwrap().remove(0);
        g.endpoint = EndpointSource::ip_list(lid);
        db.save_group_settings(&g).unwrap();
        let mut p = throne_model::Profile::new(
            g.id,
            throne_model::links::parse_link("socks5://s.example:1080#x").unwrap(),
        );
        db.add_profile(&mut p).unwrap();
        assert_eq!(db.group(g.id).unwrap().unwrap().endpoint, g.endpoint);
        let stored = db.profile(p.id).unwrap().unwrap();
        assert_eq!(stored.endpoint, EndpointSource::default());
        let shown = db.with_endpoints(|r| r.display_effective_address(&stored, &|_| None));
        assert_eq!(shown, "104.16.0.0:2053");
        p.endpoint = EndpointSource::own();
        db.save_profile(&p).unwrap();
        assert_eq!(db.profile(p.id).unwrap().unwrap().endpoint, p.endpoint);
        assert_eq!(db.endpoint_list(9999), ListState::Missing);
    }
}
