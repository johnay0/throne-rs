//! `OtpProfilesRepo` (`src/database/OtpProfilesRepo.cpp`): the OTP entries, in their own order.

use rusqlite::{Row, params};
use throne_model::otp::{Algorithm, Entry, Type};

use crate::{Database, Result};

/// `OtpProfile`: an entry with its id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtpProfile {
    pub id: i64,
    pub entry: Entry,
}

const COLUMNS: &str = "id, name, issuer, secret, algorithm, type, digits, period, counter";

fn from_row(r: &Row<'_>) -> rusqlite::Result<OtpProfile> {
    Ok(OtpProfile {
        id: r.get(0)?,
        entry: Entry {
            name: r.get(1)?,
            issuer: r.get(2)?,
            secret: r.get(3)?,
            algorithm: Algorithm::from_index(r.get(4)?),
            kind: Type::from_index(r.get(5)?),
            digits: r.get(6)?,
            period: r.get(7)?,
            counter: r.get(8)?,
        },
    })
}

impl Database {
    /// The table and its `sort_order` migration.
    pub(crate) fn init_otp(&self) -> Result<()> {
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS otp_profiles (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL DEFAULT '',
                issuer TEXT NOT NULL DEFAULT '',
                secret TEXT NOT NULL DEFAULT '',
                algorithm INTEGER NOT NULL DEFAULT 0,
                type INTEGER NOT NULL DEFAULT 0,
                digits INTEGER NOT NULL DEFAULT 6,
                period INTEGER NOT NULL DEFAULT 30,
                counter INTEGER NOT NULL DEFAULT 0,
                sort_order INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
                updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
            )",
        )?;
        let has_sort: bool = self
            .conn
            .prepare("PRAGMA table_info(otp_profiles)")?
            .query_map([], |r| r.get::<_, String>(1))?
            .flatten()
            .any(|c| c == "sort_order");
        if !has_sort {
            self.conn.execute(
                "ALTER TABLE otp_profiles ADD COLUMN sort_order INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
        }
        Ok(())
    }

    /// `GetAllOtpProfiles`: by `sort_order`, then id.
    pub fn otp_profiles(&self) -> Result<Vec<OtpProfile>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {COLUMNS} FROM otp_profiles ORDER BY sort_order, id"
        ))?;
        Ok(stmt
            .query_map([], from_row)?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn otp_profile(&self, id: i64) -> Result<Option<OtpProfile>> {
        let mut stmt = self
            .conn
            .prepare(&format!("SELECT {COLUMNS} FROM otp_profiles WHERE id = ?"))?;
        let mut rows = stmt.query_map([id], from_row)?;
        Ok(rows.next().transpose()?)
    }

    /// `saveToDatabase`: `sort_order` and `created_at` are kept on update and set on insert.
    pub fn save_otp_profile(&self, p: &OtpProfile) -> Result<()> {
        let e = &p.entry;
        self.conn.execute(
            "INSERT OR REPLACE INTO otp_profiles
                (id, name, issuer, secret, algorithm, type, digits, period, counter, sort_order, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9,
                COALESCE((SELECT sort_order FROM otp_profiles WHERE id = ?1),
                         (SELECT COALESCE(MAX(sort_order), 0) + 1 FROM otp_profiles)),
                COALESCE((SELECT created_at FROM otp_profiles WHERE id = ?1), strftime('%s', 'now')),
                strftime('%s', 'now'))",
            params![
                p.id,
                e.name,
                e.issuer,
                e.secret,
                e.algorithm as i64,
                e.kind as i64,
                e.digits,
                e.period,
                e.counter
            ],
        )?;
        Ok(())
    }

    /// `AddOtpProfile`: a new id from `otp_profile_last_id`.
    pub fn add_otp_profile(&self, entry: Entry) -> Result<OtpProfile> {
        let id = self.next_id("otp_profile_last_id")?;
        let p = OtpProfile { id, entry };
        self.save_otp_profile(&p)?;
        Ok(p)
    }

    pub fn delete_otp_profile(&self, id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM otp_profiles WHERE id = ?", [id])?;
        Ok(())
    }

    /// `UpdateOtpProfilesOrder`: `sort_order` 1, 2, … in the order given.
    pub fn update_otp_profiles_order(&self, ids: &[i64]) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        for (i, id) in ids.iter().enumerate() {
            tx.execute(
                "UPDATE otp_profiles SET sort_order = ? WHERE id = ?",
                params![i as i64 + 1, id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn otp_rows() {
        let dir = std::env::temp_dir().join(format!("throne-otp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = crate::Database::open(&dir.join("t.db")).unwrap();
        let a = db
            .add_otp_profile(throne_model::otp::Entry {
                name: "a".into(),
                secret: "JBSWY3DPEHPK3PXP".into(),
                ..Default::default()
            })
            .unwrap();
        let mut b = db
            .add_otp_profile(throne_model::otp::Entry {
                name: "b".into(),
                secret: "JBSWY3DPEHPK3PXP".into(),
                kind: throne_model::otp::Type::Hotp,
                ..Default::default()
            })
            .unwrap();
        b.entry.counter = 5;
        db.save_otp_profile(&b).unwrap();
        let all = db.otp_profiles().unwrap();
        assert_eq!(all.iter().map(|p| p.id).collect::<Vec<_>>(), [a.id, b.id]);
        assert_eq!(db.otp_profile(b.id).unwrap().unwrap().entry.counter, 5);
        db.update_otp_profiles_order(&[b.id, a.id]).unwrap();
        let all = db.otp_profiles().unwrap();
        assert_eq!(all.iter().map(|p| p.id).collect::<Vec<_>>(), [b.id, a.id]);
        // An edit keeps the place.
        db.save_otp_profile(&b).unwrap();
        assert_eq!(db.otp_profiles().unwrap()[0].id, b.id);
        db.delete_otp_profile(a.id).unwrap();
        assert_eq!(db.otp_profiles().unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
