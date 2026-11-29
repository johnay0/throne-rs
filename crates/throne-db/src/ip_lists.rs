//! IP lists as Throne 1.4.5 keeps them (`src/database/IpListsRepo.cpp`, `src/scanner/DefaultIpLists.cpp`): the
//! tables, the default lists every database is seeded with once, their seed migrations, and the read a
//! resolver IP list makes at build time (`resolverSourceReadList`). Editing lists and scanning are not
//! ported.

use rusqlite::{OptionalExtension, params};
use sha2::{Digest, Sha256};
use throne_model::dnstunnel::ResolverList;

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

/// `IpList::Role`.
const ROLE_USER: i64 = 0;
const ROLE_SCAN_RESULT: i64 = 1;
const ROLE_SCAN_SNAPSHOT: i64 = 2;

/// `kResolverSourceMaxListEntries`.
const MAX_RESOLVER_LIST_ENTRIES: usize = 65536;

/// `Markers::*` of the default lists.
const MARK_DEFAULT_IP_LISTS: &str = "migration.default_ip_lists";
const MARK_DEFAULT_RESOLVER_LISTS: &str = "migration.default_resolver_lists";
const MARK_WARP_MASQUE_RANGES: &str = "migration.warp_masque_ranges";
const MARK_LIST_SEEDS_NOV_2026: &str = "migration.list_seeds_2026_11";

const WARP_WIREGUARD: &str = "Cloudflare WARP (WireGuard)";
const WARP_MASQUE: &str = "Cloudflare WARP (MASQUE)";
const IRAN_RESOLVERS: &str = "Iran DNS resolvers";
const RUSSIA_RESOLVERS: &str = "Russia DNS resolvers";

/// `WarpPresets::kWireGuardRanges`.
const WIREGUARD_SEED: &[&str] = &[
    "162.159.192.0/24",
    "162.159.193.0/24",
    "162.159.195.0/24",
    "188.114.96.0/22",
    "2606:4700:d0::/64",
    "2606:4700:d1::/64",
];
/// `WarpPresets::kMasqueEndpoints`.
const MASQUE_SEED: &[&str] = &[
    "162.159.198.0/24",
    "162.159.199.0/24",
    "2606:4700:103::1",
    "2606:4700:103::2",
    "2606:4700:104::1",
    "2606:4700:104::2",
];
/// `:/scanner/iran-resolvers.txt` as 1.4.5's `ParseIpListText` reads it (every entry portless).
static IRAN_SEED: &str = include_str!("../data/iran-resolvers-1.4.5.txt");
/// `:/scanner/russia-resolvers.txt`, parsed.
const RUSSIA_SEED: &[&str] = &["77.88.8.8", "77.88.8.1", "195.208.4.1", "195.208.5.1"];

/// One `IpListEntry`: the canonical CIDR and the port (0 for none).
pub type IpListEntry = (String, i64);

/// `defaultIpListSpecs`, in seeding order.
fn default_seed(name: &str) -> Vec<IpListEntry> {
    let lines: Vec<&str> = match name {
        WARP_WIREGUARD => WIREGUARD_SEED.to_vec(),
        WARP_MASQUE => MASQUE_SEED.to_vec(),
        IRAN_RESOLVERS => IRAN_SEED.lines().filter(|l| !l.is_empty()).collect(),
        RUSSIA_RESOLVERS => RUSSIA_SEED.to_vec(),
        _ => Vec::new(),
    };
    lines.into_iter().map(|c| (c.to_owned(), 0)).collect()
}

const DEFAULT_LISTS: [&str; 4] = [
    WARP_WIREGUARD,
    WARP_MASQUE,
    IRAN_RESOLVERS,
    RUSSIA_RESOLVERS,
];

/// `ipListsRepoUnique`: empty CIDRs dropped, the first of each (cidr, port) kept.
fn unique(entries: &[IpListEntry]) -> Vec<IpListEntry> {
    let mut seen = std::collections::HashSet::new();
    entries
        .iter()
        .filter(|(cidr, port)| !cidr.is_empty() && seen.insert(format!("{cidr} {port}")))
        .cloned()
        .collect()
}

/// `defaultIpListDigest`: SHA-256 of the sorted "cidr|port" lines, hex.
fn digest(entries: &[IpListEntry]) -> String {
    let mut keys: Vec<String> = entries.iter().map(|(c, p)| format!("{c}|{p}")).collect();
    keys.sort();
    Sha256::digest(keys.join("\n").as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl Database {
    /// `IpListsRepo::createTables`, then `Configs::initDB`'s default lists and their migrations.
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

        // Once only, so lists the user deleted stay deleted.
        if !self.is_marked(MARK_DEFAULT_IP_LISTS)? {
            for name in DEFAULT_LISTS {
                if self.default_list_id(name)?.is_none() {
                    self.add_ip_list(name, &default_seed(name))?;
                }
            }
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
                for name in [IRAN_RESOLVERS, RUSSIA_RESOLVERS] {
                    if self.default_list_id(name)?.is_none() {
                        self.add_ip_list(name, &default_seed(name))?;
                    }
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
    fn default_list_id(&self, name: &str) -> Result<Option<i64>> {
        Ok(self
            .conn
            .query_row(
                "SELECT id FROM ip_lists WHERE role = ?1 AND name = ?2 ORDER BY sort_order, id LIMIT 1",
                params![ROLE_USER, name],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// `IpListsRepo::AddIpList` for a manual user list: a new id, the next sort order, entries in generation 0.
    fn add_ip_list(&self, name: &str, entries: &[IpListEntry]) -> Result<i64> {
        let entries = unique(entries);
        let tx = self.conn.unchecked_transaction()?;
        let id: i64 = tx.query_row(
            "UPDATE entity_ids SET ip_list_last_id = ip_list_last_id + 1 RETURNING ip_list_last_id",
            [],
            |r| r.get(0),
        )?;
        tx.execute(
            "INSERT INTO ip_lists (id, name, related_test_id, role, source_kind, source, auto_update, update_interval, \
             last_update, last_error, sort_order) VALUES (?1, ?2, -1, ?3, 0, '', 0, 1440, 0, '', \
             (SELECT COALESCE(MAX(sort_order), 0) + 1 FROM ip_lists))",
            params![id, name, ROLE_USER],
        )?;
        insert_entries(&tx, id, 0, &entries)?;
        tx.commit()?;
        Ok(id)
    }

    /// The live generation and role of a list, `None` when it is gone.
    fn list_state(&self, id: i64) -> Result<Option<(i64, i64)>> {
        Ok(self
            .conn
            .query_row(
                "SELECT entries_generation, role FROM ip_lists WHERE id = ?",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    /// `IpListsRepo::GetEntries(id, 0, limit)`: list order, or best first for a scan result.
    fn list_entries(&self, id: i64, limit: Option<usize>) -> Result<Vec<IpListEntry>> {
        let Some((generation, role)) = self.list_state(id)? else {
            return Ok(Vec::new());
        };
        let mut stmt = self.conn.prepare(
            "SELECT cidr, port, latency_ms, loss_pct FROM ip_list_entries \
             WHERE ip_list_id = ? AND generation = ? ORDER BY entry_order",
        )?;
        let mut rows: Vec<(String, i64, i64, i64)> = stmt
            .query_map(params![id, generation], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get::<_, Option<i64>>(3)?.unwrap_or(-1),
                ))
            })?
            .collect::<std::result::Result<_, _>>()?;
        if role == ROLE_SCAN_RESULT {
            // ipListsRepoSortBestFirst, stable.
            rows.sort_by_key(|&(_, _, latency, loss)| (latency <= 0, loss.max(0), latency.max(0)));
        }
        if let Some(limit) = limit {
            rows.truncate(limit);
        }
        Ok(rows.into_iter().map(|(c, p, _, _)| (c, p)).collect())
    }

    /// `IpListsRepo::ReplaceEntries`: the entries written as the next generation, which goes live.
    fn replace_entries(&self, id: i64, entries: &[IpListEntry]) -> Result<()> {
        let Some((current, _)) = self.list_state(id)? else {
            return Ok(());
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
        Ok(())
    }

    /// `DefaultIpLists::MigrateWarpMasqueRanges`: the two /24 seeds take the place of the .1/.2 hosts they cover.
    fn migrate_warp_masque_ranges(&self) -> Result<()> {
        let Some(id) = self.default_list_id(WARP_MASQUE)? else {
            return Ok(());
        };
        const COVERED: [&str; 4] = [
            "162.159.198.1",
            "162.159.198.2",
            "162.159.199.1",
            "162.159.199.2",
        ];
        let entries = self.list_entries(id, None)?;
        let ranges: Vec<IpListEntry> = ["162.159.198.0/24", "162.159.199.0/24"]
            .into_iter()
            .map(|c| (c.to_owned(), 0))
            .filter(|range| !entries.contains(range))
            .collect();
        let mut migrated = Vec::with_capacity(entries.len() + ranges.len());
        let mut placed = false;
        let mut changed = !ranges.is_empty();
        for entry in &entries {
            // Only the seeded portless hosts: an entry with its own port is not covered by a portless range.
            if entry.1 == 0 && COVERED.contains(&entry.0.as_str()) {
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
        self.replace_entries(id, &migrated)
    }

    /// `DefaultIpLists::MigrateListSeedsNov2026`: lists still holding exactly their pre-2026-11-24 seed get the new one.
    fn migrate_list_seeds_nov_2026(&self) -> Result<()> {
        let old_wireguard: Vec<IpListEntry> = [
            "162.159.192.0/24",
            "162.159.195.0/24",
            "188.114.96.0/22",
            "2606:4700:d0::/64",
            "2606:4700:d1::/64",
        ]
        .into_iter()
        .map(|c| (c.to_owned(), 0))
        .collect();
        let old_seeds = [
            (WARP_WIREGUARD, old_wireguard.len(), digest(&old_wireguard)),
            (
                IRAN_RESOLVERS,
                7864,
                "0ae3da1934296b6e606414afe5414905872e1ec5ff297aa32d464fcc4568ffcb".to_owned(),
            ),
            (
                RUSSIA_RESOLVERS,
                958,
                "95373b977b4129332184af6666c877e263c7aeae923e80f9e74a5a165885f78c".to_owned(),
            ),
        ];
        for (name, count, old_digest) in old_seeds {
            let Some(id) = self.default_list_id(name)? else {
                continue;
            };
            let entries = self.list_entries(id, None)?;
            if entries.len() != count || digest(&entries) != old_digest {
                continue;
            }
            self.replace_entries(id, &default_seed(name))?;
        }
        Ok(())
    }

    /// `resolverSourceReadList`: the list a resolver source names, `None` when it is gone or hidden (a scan
    /// snapshot).
    pub fn resolver_ip_list(&self, id: i64) -> Result<Option<ResolverList>> {
        let header: Option<(String, i64)> = self
            .conn
            .query_row("SELECT name, role FROM ip_lists WHERE id = ?", [id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        let Some((name, role)) = header else {
            return Ok(None);
        };
        if role == ROLE_SCAN_SNAPSHOT {
            return Ok(None);
        }
        let mut entries = self.list_entries(id, Some(MAX_RESOLVER_LIST_ENTRIES + 1))?;
        let truncated = entries.len() > MAX_RESOLVER_LIST_ENTRIES;
        entries.truncate(MAX_RESOLVER_LIST_ENTRIES);
        Ok(Some(ResolverList {
            name,
            entries,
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

/// `ipListsRepoInsertEntries`: entry order from 0, `INSERT OR IGNORE`.
fn insert_entries(
    tx: &rusqlite::Transaction<'_>,
    id: i64,
    generation: i64,
    entries: &[IpListEntry],
) -> Result<()> {
    let mut stmt = tx.prepare(
        "INSERT OR IGNORE INTO ip_list_entries (ip_list_id, generation, entry_order, cidr, port, latency_ms, loss_pct) \
         VALUES (?, ?, ?, ?, ?, 0, NULL)",
    )?;
    for (order, (cidr, port)) in entries.iter().enumerate() {
        stmt.execute(params![id, generation, order as i64, cidr, port])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_lists_seed_once() {
        let db = Database::open_in_memory().unwrap();
        let names: Vec<(i64, String)> = db
            .conn
            .prepare("SELECT id, name FROM ip_lists ORDER BY id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(|r| r.unwrap())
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
        let count: i64 = db
            .conn
            .query_row("SELECT COUNT(*) FROM ip_lists", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 4);
    }

    #[test]
    fn old_seeds_migrate() {
        let db = Database::open_in_memory().unwrap();
        // A list from before the masque range migration and the 2026-11 WireGuard seed.
        let wg = db.default_list_id(WARP_WIREGUARD).unwrap().unwrap();
        let old_wg: Vec<IpListEntry> = [
            "162.159.192.0/24",
            "162.159.195.0/24",
            "188.114.96.0/22",
            "2606:4700:d0::/64",
            "2606:4700:d1::/64",
        ]
        .into_iter()
        .map(|c| (c.to_owned(), 0))
        .collect();
        db.replace_entries(wg, &old_wg).unwrap();
        let masque = db.default_list_id(WARP_MASQUE).unwrap().unwrap();
        let old_masque: Vec<IpListEntry> = [
            "2606:4700:103::1",
            "162.159.198.1",
            "162.159.198.2",
            "162.159.199.1",
            "162.159.199.2",
        ]
        .into_iter()
        .map(|c| (c.to_owned(), 0))
        .collect();
        db.replace_entries(masque, &old_masque).unwrap();
        db.conn
            .execute(
                "DELETE FROM markers WHERE key IN (?, ?)",
                params![MARK_WARP_MASQUE_RANGES, MARK_LIST_SEEDS_NOV_2026],
            )
            .unwrap();
        db.init_ip_lists().unwrap();
        assert_eq!(
            db.list_entries(wg, None).unwrap(),
            default_seed(WARP_WIREGUARD)
        );
        assert_eq!(
            db.list_entries(masque, None).unwrap(),
            ["2606:4700:103::1", "162.159.198.0/24", "162.159.199.0/24"]
                .into_iter()
                .map(|c| (c.to_owned(), 0))
                .collect::<Vec<_>>()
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
}
