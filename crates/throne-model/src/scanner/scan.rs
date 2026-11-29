//! `include/database/entities/IpScan.h`, `src/database/entities/IpScan.cpp`: a saved scan and its config.

use serde_json::{Map, Value};
use sha1::{Digest, Sha1};

/// `ScanConfig::PortMode`: Ignore = only `ports`, Merge = the entry's own port plus `ports`, List = only the
/// entry's own port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PortMode {
    Ignore = 0,
    #[default]
    Merge = 1,
    List = 2,
}

impl PortMode {
    /// `PortModeKey`.
    pub fn key(self) -> &'static str {
        match self {
            Self::Ignore => "ignore",
            Self::List => "list",
            Self::Merge => "merge",
        }
    }
}

/// `ScanConfig`. WARP scans use only `warp_profile_id`: their flow fixes ports, concurrency and the stop rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanConfig {
    /// Not editable; stored values stay so the target spec hash keeps paused scans resumable.
    pub ports: Vec<i32>,
    pub port_mode: PortMode,
    pub shuffle: bool,
    pub scan_ipv6: bool,
    /// Completes after this many hits since the run started; 0 = no limit.
    pub stop_after: i32,
    pub concurrency: i32,
    pub spawn_interval_ms: i32,
    /// `warp.profileId`: the WARP profile probed with its own settings.
    pub warp_profile_id: i64,
    /// `resolver.profileId`.
    pub resolver_profile_id: i64,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            ports: Vec::new(),
            port_mode: PortMode::Merge,
            shuffle: true,
            scan_ipv6: false,
            stop_after: 0,
            concurrency: 64,
            spawn_interval_ms: 2,
            warp_profile_id: -1,
            resolver_profile_id: -1,
        }
    }
}

/// `ipScanCleanPorts`: 1..=65535, first of each kept.
fn clean_ports(ports: &[i32]) -> Vec<i32> {
    let mut out = Vec::new();
    for &port in ports {
        if (1..=65535).contains(&port) && !out.contains(&port) {
            out.push(port);
        }
    }
    out
}

/// `ipScanReadInt`: a number, clamped and truncated.
fn read_int(object: &Map<String, Value>, key: &str, value: &mut i64, min: i64, max: i64) {
    if let Some(v) = object.get(key).and_then(Value::as_f64) {
        *value = v.clamp(min as f64, max as f64) as i64;
    }
}

fn read_bool(object: &Map<String, Value>, key: &str, value: &mut bool) {
    if let Some(v) = object.get(key).and_then(Value::as_bool) {
        *value = v;
    }
}

impl ScanConfig {
    /// `ToJson`, keys in the order Qt writes them (sorted).
    pub fn to_json(&self) -> Value {
        let mut o = Map::new();
        o.insert("concurrency".into(), self.concurrency.into());
        o.insert("ipv6".into(), self.scan_ipv6.into());
        o.insert("portMode".into(), self.port_mode.key().into());
        o.insert("ports".into(), self.ports.clone().into());
        let mut resolver = Map::new();
        resolver.insert("profileId".into(), self.resolver_profile_id.into());
        o.insert("resolver".into(), resolver.into());
        o.insert("shuffle".into(), self.shuffle.into());
        o.insert("spawnIntervalMs".into(), self.spawn_interval_ms.into());
        o.insert("stopAfter".into(), self.stop_after.into());
        let mut warp = Map::new();
        warp.insert("profileId".into(), self.warp_profile_id.into());
        o.insert("warp".into(), warp.into());
        Value::Object(o)
    }

    /// `FromJson`: missing keys keep the values already set.
    pub fn read_json(&mut self, object: &Map<String, Value>) {
        if let Some(Value::Array(items)) = object.get("ports") {
            // QJsonValue::toInt: an integral double, else 0 (which clean_ports drops).
            let list: Vec<i32> = items
                .iter()
                .filter_map(Value::as_f64)
                .map(|f| {
                    if f.fract() == 0.0 && f >= f64::from(i32::MIN) && f <= f64::from(i32::MAX) {
                        f as i32
                    } else {
                        0
                    }
                })
                .collect();
            self.ports = clean_ports(&list);
        }
        read_bool(object, "shuffle", &mut self.shuffle);
        if let Some(mode) = object.get("portMode").and_then(Value::as_str)
            && !mode.is_empty()
        {
            self.port_mode = match mode {
                "ignore" => PortMode::Ignore,
                "list" => PortMode::List,
                _ => PortMode::Merge,
            };
        }
        read_bool(object, "ipv6", &mut self.scan_ipv6);
        let mut v = i64::from(self.stop_after);
        read_int(object, "stopAfter", &mut v, 0, 1_000_000_000);
        self.stop_after = v as i32;
        let mut v = i64::from(self.concurrency);
        read_int(object, "concurrency", &mut v, 1, 1000);
        self.concurrency = v as i32;
        let mut v = i64::from(self.spawn_interval_ms);
        read_int(object, "spawnIntervalMs", &mut v, 0, 1000);
        self.spawn_interval_ms = v as i32;
        // A scan from before the redesign may name no profile; Start then asks for one.
        let empty = Map::new();
        let warp = object
            .get("warp")
            .and_then(Value::as_object)
            .unwrap_or(&empty);
        read_int(
            warp,
            "profileId",
            &mut self.warp_profile_id,
            -1,
            i64::from(i32::MAX),
        );
        let resolver = object
            .get("resolver")
            .and_then(Value::as_object)
            .unwrap_or(&empty);
        read_int(
            resolver,
            "profileId",
            &mut self.resolver_profile_id,
            -1,
            i64::from(i32::MAX),
        );
    }

    /// `TargetSpecHash`: SHA-1 of everything that decides the target order; a resume is only valid while it
    /// is unchanged. Ports in stored order: the core maps each position to ports[i % n].
    pub fn target_spec_hash(&self, base_list_id: i64) -> String {
        let ports: Vec<String> = clean_ports(&self.ports)
            .iter()
            .map(i32::to_string)
            .collect();
        let text = format!(
            "{}|{}|{}|{}|{}",
            base_list_id,
            ports.join(","),
            self.port_mode.key(),
            i32::from(self.shuffle),
            i32::from(self.scan_ipv6)
        );
        Sha1::digest(text.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

/// `IpScan::Kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScanKind {
    #[default]
    Warp = 1,
    Resolver = 2,
}

/// `IpScan::Status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScanStatus {
    #[default]
    Idle = 0,
    Running = 1,
    Paused = 2,
    Completed = 3,
    Failed = 4,
}

impl ScanStatus {
    /// Out-of-range values load as Idle.
    pub fn from_i64(v: i64) -> Self {
        match v {
            1 => Self::Running,
            2 => Self::Paused,
            3 => Self::Completed,
            4 => Self::Failed,
            _ => Self::Idle,
        }
    }
}

/// `IpScan::Mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScanMode {
    #[default]
    Initial = 0,
    RescanResult = 1,
}

impl ScanMode {
    pub fn from_i64(v: i64) -> Self {
        if v == 1 {
            Self::RescanResult
        } else {
            Self::Initial
        }
    }
}

/// `IpScan`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpScan {
    pub id: i64,
    pub name: String,
    pub kind: ScanKind,
    pub base_list_id: i64,
    pub result_list_id: i64,
    pub config: ScanConfig,
    pub status: ScanStatus,
    pub mode: ScanMode,
    /// Initial pass: iterates a snapshot of the base list taken when the pass started.
    pub snapshot_list_id: i64,
    pub seed: u64,
    pub cursor: u64,
    pub total: u64,
    pub spec_hash: String,
    /// Rescan pass: iterates a snapshot of the result list; failures are removed from the result list.
    pub rescan_snapshot_list_id: i64,
    pub rescan_cursor: u64,
    pub rescan_total: u64,
    pub found: i64,
    pub removed: i64,
    pub last_error: String,
    pub started_at: i64,
    pub finished_at: i64,
}

impl IpScan {
    /// `IpScansRepo::NewIpScan`.
    pub fn new(kind: ScanKind) -> Self {
        Self {
            id: -1,
            name: String::new(),
            kind,
            base_list_id: -1,
            result_list_id: -1,
            config: Self::default_config(kind),
            status: ScanStatus::Idle,
            mode: ScanMode::Initial,
            snapshot_list_id: -1,
            seed: 0,
            cursor: 0,
            total: 0,
            spec_hash: String::new(),
            rescan_snapshot_list_id: -1,
            rescan_cursor: 0,
            rescan_total: 0,
            found: 0,
            removed: 0,
            last_error: String::new(),
            started_at: 0,
            finished_at: 0,
        }
    }

    /// `IpScan::DefaultConfig`.
    pub fn default_config(kind: ScanKind) -> ScanConfig {
        let mut config = ScanConfig::default();
        if kind == ScanKind::Resolver {
            // A portless entry is probed on 53; ports never multiply resolver targets.
            config.ports.clear();
            config.port_mode = PortMode::List;
            // The seed lists are pre-shuffled below their first tier, which must go first.
            config.shuffle = false;
            config.stop_after = 20;
        }
        config
    }

    pub fn active_cursor(&self) -> u64 {
        if self.mode == ScanMode::RescanResult {
            self.rescan_cursor
        } else {
            self.cursor
        }
    }

    pub fn active_total(&self) -> u64 {
        if self.mode == ScanMode::RescanResult {
            self.rescan_total
        } else {
            self.total
        }
    }

    pub fn can_resume_initial(&self) -> bool {
        self.snapshot_list_id >= 0 && self.total > 0 && self.cursor < self.total
    }

    /// `scanManagerRescanResumable`.
    pub fn rescan_resumable(&self) -> bool {
        self.mode == ScanMode::RescanResult
            && self.rescan_snapshot_list_id >= 0
            && self.rescan_cursor < self.rescan_total
    }

    /// `ScannerUi::IsResumable`.
    pub fn is_resumable(&self) -> bool {
        if self.mode == ScanMode::RescanResult
            && self.rescan_snapshot_list_id >= 0
            && self.rescan_total > 0
            && self.rescan_cursor < self.rescan_total
        {
            return true;
        }
        self.can_resume_initial()
    }
}

/// `ScanManager::ResultListName`.
pub fn result_list_name(scan_name: &str) -> String {
    scan_name.trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults() {
        let warp = IpScan::new(ScanKind::Warp).config;
        assert_eq!(warp.port_mode, PortMode::Merge);
        assert!(warp.shuffle);
        assert_eq!(warp.concurrency, 64);
        let resolver = IpScan::new(ScanKind::Resolver).config;
        assert_eq!(resolver.port_mode, PortMode::List);
        assert!(!resolver.shuffle);
        assert_eq!(resolver.stop_after, 20);
        assert_eq!(resolver.spawn_interval_ms, 2);
    }

    #[test]
    fn json_round_trip() {
        let mut config = IpScan::default_config(ScanKind::Resolver);
        config.resolver_profile_id = 7;
        config.ports = vec![53, 853];
        let json = serde_json::to_string(&config.to_json()).unwrap();
        assert_eq!(
            json,
            r#"{"concurrency":64,"ipv6":false,"portMode":"list","ports":[53,853],"resolver":{"profileId":7},"shuffle":false,"spawnIntervalMs":2,"stopAfter":20,"warp":{"profileId":-1}}"#
        );
        let mut back = IpScan::default_config(ScanKind::Resolver);
        back.read_json(config.to_json().as_object().unwrap());
        assert_eq!(back, config);
    }

    #[test]
    fn json_clamps_and_cleans() {
        let mut config = ScanConfig::default();
        let o = serde_json::json!({
            "ports": [80, 80, 0, 70000, 443.5, "x", 443],
            "concurrency": 5000.7,
            "spawnIntervalMs": -3,
            "stopAfter": 12.9,
            "portMode": "weird",
            "resolver": {"profileId": -9},
        });
        config.port_mode = PortMode::List;
        config.read_json(o.as_object().unwrap());
        assert_eq!(config.ports, vec![80, 443]);
        assert_eq!(config.concurrency, 1000);
        assert_eq!(config.spawn_interval_ms, 0);
        assert_eq!(config.stop_after, 12);
        assert_eq!(config.port_mode, PortMode::Merge);
        assert_eq!(config.resolver_profile_id, -1);
        assert_eq!(config.warp_profile_id, -1);
    }

    #[test]
    fn spec_hash() {
        let config = IpScan::default_config(ScanKind::Resolver);
        // SHA-1 of "3||list|0|0".
        assert_eq!(
            config.target_spec_hash(3),
            "8ca702d1f62d17f793501f09f4923cd334b6746f"
        );
        let mut other = config.clone();
        other.ports = vec![53];
        assert_ne!(other.target_spec_hash(3), config.target_spec_hash(3));
        assert_ne!(config.target_spec_hash(4), config.target_spec_hash(3));
        assert_eq!(config.target_spec_hash(3).len(), 40);
    }

    #[test]
    fn resume_rules() {
        let mut scan = IpScan::new(ScanKind::Resolver);
        assert!(!scan.is_resumable());
        scan.snapshot_list_id = 5;
        scan.total = 10;
        scan.cursor = 3;
        assert!(scan.can_resume_initial());
        assert_eq!(scan.active_cursor(), 3);
        scan.mode = ScanMode::RescanResult;
        scan.rescan_snapshot_list_id = 6;
        scan.rescan_total = 4;
        scan.rescan_cursor = 1;
        assert!(scan.rescan_resumable());
        assert_eq!(scan.active_total(), 4);
        assert_eq!(result_list_name("  Resolvers for x "), "Resolvers for x");
    }
}
