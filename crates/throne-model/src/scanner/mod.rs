//! Throne 1.4.5's scanner engine, the parts without I/O (`src/scanner`, `include/scanner`,
//! `include/database/entities/IpList.h`, `IpScan.h`): IP list text, the WARP presets, scan configs, the
//! profiles a scan works on, and the bookkeeping of the resolver and WARP runs. The runs themselves (core
//! RPCs, the database) live in throne-app's `scanner` module and throne-db.

pub mod ip_list;
pub mod presets;
pub mod profiles;
pub mod rescan;
pub mod resolver;
pub mod scan;
pub mod warp;

pub use ip_list::{
    ParseResult, address_count, entries_from_cidrs, format_entry, format_target, is_host_cidr,
    normalize_cidr, parse_ip_list_text,
};
pub use scan::{IpScan, PortMode, ScanConfig, ScanKind, ScanMode, ScanStatus};

/// `IpListEntry`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IpListEntry {
    /// Canonical: masked network, host addresses without a suffix ("1.2.3.4", "1.2.3.0/24", "2606:4700::/32").
    pub cidr: String,
    pub port: i32,
    /// Scan result lists only; 0 = unknown.
    pub latency_ms: i32,
    /// Scan result lists only: the share of handshakes (WARP) or burst queries (resolvers) left unanswered;
    /// -1 = unknown.
    pub loss_pct: i32,
}

impl IpListEntry {
    pub fn new(cidr: &str, port: i32) -> Self {
        Self {
            cidr: cidr.to_owned(),
            port,
            latency_ms: 0,
            loss_pct: -1,
        }
    }

    /// The "cidr port" key lists dedupe by.
    pub fn key(&self) -> String {
        format!("{} {}", self.cidr, self.port)
    }

    pub fn is_v6(&self) -> bool {
        self.cidr.contains(':')
    }
}

impl Default for IpListEntry {
    fn default() -> Self {
        Self::new("", 0)
    }
}

/// `IpList::Role`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ListRole {
    #[default]
    User = 0,
    ScanResult = 1,
    ScanSnapshot = 2,
}

impl ListRole {
    /// Unknown values load as `User`.
    pub fn from_i64(v: i64) -> Self {
        match v {
            1 => Self::ScanResult,
            2 => Self::ScanSnapshot,
            _ => Self::User,
        }
    }
}

/// `IpList::SourceKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SourceKind {
    #[default]
    Manual = 0,
    Url = 1,
}

impl SourceKind {
    /// A retired rule-set source (2) loads as Manual: its entries stay and it never refreshes.
    pub fn from_i64(v: i64) -> Self {
        if v == 1 { Self::Url } else { Self::Manual }
    }
}

/// `IpList`: header fields, and the entries when they were loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpList {
    pub id: i64,
    pub name: String,
    /// The scan that owns this list (result or snapshot); -1 for user lists.
    pub related_test_id: i64,
    pub role: ListRole,
    pub source_kind: SourceKind,
    /// Url: an http(s) URL serving text.
    pub source: String,
    pub auto_update: bool,
    /// Minutes; values below 30 are treated as 30.
    pub update_interval: i64,
    pub last_update: i64,
    pub last_error: String,
    /// Header loads leave entries empty and fill `entry_count`; a full load fills both.
    pub entries: Vec<IpListEntry>,
    pub entry_count: i64,
    pub entries_loaded: bool,
}

impl Default for IpList {
    fn default() -> Self {
        Self {
            id: -1,
            name: String::new(),
            related_test_id: -1,
            role: ListRole::User,
            source_kind: SourceKind::Manual,
            source: String::new(),
            auto_update: false,
            update_interval: 1440,
            last_update: 0,
            last_error: String::new(),
            entries: Vec::new(),
            entry_count: 0,
            entries_loaded: false,
        }
    }
}

impl IpList {
    pub fn is_remote(&self) -> bool {
        self.source_kind != SourceKind::Manual && !self.source.is_empty()
    }

    pub fn is_hidden(&self) -> bool {
        self.role == ListRole::ScanSnapshot
    }
}

/// `scanWorkerLossPct` and `WarpWorker::lossPct`: the share of `sent` left unanswered, rounded; -1 when
/// nothing was sent.
pub fn loss_pct(sent: i32, answered: i32) -> i32 {
    if sent <= 0 {
        return -1;
    }
    (100.0 * f64::from((sent - answered).max(0)) / f64::from(sent)).round() as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loss() {
        assert_eq!(loss_pct(0, 0), -1);
        assert_eq!(loss_pct(3, 2), 33);
        assert_eq!(loss_pct(3, 1), 67);
        assert_eq!(loss_pct(2, 5), 0);
        assert_eq!(loss_pct(8, 7), 13);
    }

    #[test]
    fn list_defaults() {
        let list = IpList::default();
        assert!(!list.is_remote());
        assert_eq!(list.update_interval, 1440);
        assert_eq!(SourceKind::from_i64(2), SourceKind::Manual);
        assert_eq!(ListRole::from_i64(7), ListRole::User);
    }
}
