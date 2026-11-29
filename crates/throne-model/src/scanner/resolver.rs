//! The I/O-free parts of 1.4.5's DNS resolver scan (`src/scanner/ScanWorker.cpp`): its limits, the targets it
//! probes before the list, the RPC bound and the failure tally.

use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value};

use super::IpListEntry;
use super::ip_list::{format_target, is_host_cidr, parse_ip_list_text};

/// `kScanWorkerPollIntervalMs`.
pub const POLL_INTERVAL_MS: u64 = 250;
/// `kScanWorkerCountTimeoutMs`.
pub const COUNT_TIMEOUT_MS: u64 = 60_000;
/// `kScanWorkerNetworkCheckTimeoutMs`.
pub const NETWORK_CHECK_TIMEOUT_MS: i32 = 3000;
/// `kScanWorkerTargetBoundMs`: the core bounds each resolver target at 10 s.
pub const TARGET_BOUND_MS: i64 = 10_000;
/// `kScanWorkerRescanRetries`: networks that reset a share of exchanges at random need several tries before
/// a live entry is ruled dead.
pub const RESCAN_RETRIES: usize = 5;
/// `kScanWorkerRetryDelayMs`.
pub const RETRY_DELAY_MS: u64 = 1000;
/// `kScanWorkerRpcSlackMs`.
pub const RPC_SLACK_MS: i64 = 30_000;
/// `kScanWorkerPreflightCap`: system resolvers plus the profile's own, probed before the list.
pub const PREFLIGHT_CAP: usize = 20;
/// `kScanWorkerHeavyLossPct`.
pub const HEAVY_LOSS_PCT: i32 = 50;
/// `kScanWorkerInterceptionProbe`: TEST-NET-1 runs no resolver, so an answer from it means the network
/// answers DNS for any address.
pub const INTERCEPTION_PROBE: &str = "192.0.2.1";
/// `ScanManager::kLogLines`.
pub const LOG_LINES: usize = 3;

/// `scanWorkerHostEntries`: single addresses only, in order; ranges and anything unparsable are dropped.
pub fn host_entries<S: AsRef<str>>(lines: &[S]) -> Vec<IpListEntry> {
    if lines.is_empty() {
        return Vec::new();
    }
    let joined = lines
        .iter()
        .map(AsRef::as_ref)
        .collect::<Vec<_>>()
        .join("\n");
    parse_ip_list_text(joined.as_bytes(), 0)
        .entries
        .into_iter()
        .filter(|e| is_host_cidr(&e.cidr))
        .collect()
}

/// `scanWorkerUniqueTargets`: port 0 is probed on 53, so it dedupes against an explicit 53.
pub fn unique_targets(entries: &[IpListEntry], cap: usize) -> Vec<IpListEntry> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for entry in entries {
        if out.len() >= cap {
            break;
        }
        let port = if entry.port > 0 { entry.port } else { 53 };
        if seen.insert(format!("{} {port}", entry.cidr)) {
            out.push(entry.clone());
        }
    }
    out
}

/// `scanWorkerProfileResolvers` after `BuildResolvers`: the plain UDP resolvers among the built ones;
/// DoT/DoH/TCP lines and "system" are left out.
pub fn plain_udp_resolvers(built: &[Value]) -> Vec<IpListEntry> {
    let mut lines = Vec::new();
    for value in built {
        if let Some(object) = value.as_object() {
            if object.get("type").and_then(Value::as_str) == Some("udp") {
                let server = object
                    .get("server")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let port = object
                    .get("server_port")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                lines.push(format_target(server, port as i32));
            }
            continue;
        }
        let text = value.as_str().unwrap_or_default().trim();
        let text = if text.len() >= 6 && text[..6].eq_ignore_ascii_case("udp://") {
            &text[6..]
        } else if text.contains("://") {
            continue;
        } else {
            text
        };
        lines.push(text.to_owned());
    }
    host_entries(&lines)
}

/// `scanWorkerXdnsSettings`: the settings of the first xdns mask of an upgraded finalmask's `udp` list.
pub fn xdns_settings(finalmask: &Map<String, Value>) -> Map<String, Value> {
    finalmask
        .get("udp")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
        .find(|m| m.get("type").and_then(Value::as_str) == Some("xdns"))
        .and_then(|m| m.get("settings").and_then(Value::as_object).cloned())
        .unwrap_or_default()
}

/// `runChunks`: targets per probe call.
pub fn chunk_size(concurrency: i32) -> i32 {
    (concurrency.saturating_mul(4)).clamp(32, 2048)
}

/// `probeTimeoutMs`: rounds of the target bound, the spawn spacing and slack.
pub fn probe_timeout_ms(concurrency: i32, spawn_interval_ms: i32, chunk_size: i32) -> u64 {
    let concurrency = i64::from(concurrency.max(1));
    let rounds = (i64::from(chunk_size.max(1)) + concurrency - 1) / concurrency;
    let ms = rounds * TARGET_BOUND_MS
        + i64::from(chunk_size) * i64::from(spawn_interval_ms.max(0))
        + RPC_SLACK_MS;
    ms.min(i64::from(i32::MAX)) as u64
}

/// `FailureTally`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FailureTally {
    pub no_answer: usize,
    pub error_reply: usize,
    pub wrong_answer: usize,
    pub name_too_long: usize,
    pub short_names_only: usize,
    pub other: usize,
    pub heavy_loss: usize,
}

impl FailureTally {
    /// `ScanWorker::tally`: failures by the core's `dns_reason` (keyed by "cidr port"), hits by loss.
    pub fn add(
        &mut self,
        failures: &[IpListEntry],
        reasons: &HashMap<String, String>,
        short_names_only: &HashSet<String>,
        hits: &[IpListEntry],
    ) {
        for entry in failures {
            let key = entry.key();
            match reasons.get(&key).map(String::as_str).unwrap_or_default() {
                "timeout" => self.no_answer += 1,
                "rcode" => self.error_reply += 1,
                "answer" => self.wrong_answer += 1,
                "qname" if short_names_only.contains(&key) => self.short_names_only += 1,
                "qname" => self.name_too_long += 1,
                _ => self.other += 1,
            }
        }
        self.heavy_loss += hits.iter().filter(|h| h.loss_pct >= HEAVY_LOSS_PCT).count();
    }

    /// The parts of `logSummary`'s "Failures: %1" line as (template, count): "no answer (%1)", ...
    pub fn parts(&self) -> Vec<(&'static str, usize)> {
        [
            ("no answer (%1)", self.no_answer),
            ("error reply (%1)", self.error_reply),
            ("wrong answer (%1)", self.wrong_answer),
            ("name too long (%1)", self.name_too_long),
            ("short names only (%1)", self.short_names_only),
            ("other (%1)", self.other),
        ]
        .into_iter()
        .filter(|(_, n)| *n > 0)
        .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn targets() {
        let hosts = host_entries(&["1.1.1.1", "10.0.0.0/8", "8.8.8.8:53", "junk", "[::1]:5353"]);
        assert_eq!(
            hosts,
            vec![
                IpListEntry::new("1.1.1.1", 0),
                IpListEntry::new("8.8.8.8", 53),
                IpListEntry::new("::1", 5353)
            ]
        );
        let unique = unique_targets(
            &[
                IpListEntry::new("1.1.1.1", 0),
                IpListEntry::new("1.1.1.1", 53),
                IpListEntry::new("1.1.1.1", 5353),
                IpListEntry::new("9.9.9.9", 0),
            ],
            2,
        );
        assert_eq!(
            unique,
            vec![
                IpListEntry::new("1.1.1.1", 0),
                IpListEntry::new("1.1.1.1", 5353)
            ]
        );
    }

    #[test]
    fn udp_resolvers() {
        let built = vec![
            json!({"type": "udp", "server": "1.1.1.1", "server_port": 53}),
            json!({"type": "tls", "server": "9.9.9.9", "server_port": 853}),
            json!("UDP://8.8.8.8:5353"),
            json!("https://dns.google/dns-query"),
            json!("77.88.8.8"),
            json!("system"),
        ];
        assert_eq!(
            plain_udp_resolvers(&built),
            vec![
                IpListEntry::new("1.1.1.1", 53),
                IpListEntry::new("8.8.8.8", 5353),
                IpListEntry::new("77.88.8.8", 0)
            ]
        );
    }

    #[test]
    fn xdns() {
        let fm = json!({"udp": [{"type": "noise"}, {"type": "xdns", "settings": {"domains": ["t.example"]}}]});
        assert_eq!(
            Value::Object(xdns_settings(fm.as_object().unwrap())),
            json!({"domains": ["t.example"]})
        );
        assert!(xdns_settings(&Map::new()).is_empty());
    }

    #[test]
    fn bounds() {
        assert_eq!(chunk_size(64), 256);
        assert_eq!(chunk_size(1), 32);
        assert_eq!(chunk_size(1000), 2048);
        // 256 targets at 64: 4 rounds of 10 s, 512 ms of spacing, 30 s of slack.
        assert_eq!(probe_timeout_ms(64, 2, 256), 70_512);
    }

    #[test]
    fn tally() {
        let mut t = FailureTally::default();
        let failures: Vec<IpListEntry> = ["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5"]
            .iter()
            .map(|c| IpListEntry::new(c, 53))
            .collect();
        let reasons: HashMap<String, String> = [
            ("1.1.1.1 53", "timeout"),
            ("2.2.2.2 53", "qname"),
            ("3.3.3.3 53", "qname"),
            ("4.4.4.4 53", "weird"),
        ]
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
        let short: HashSet<String> = ["3.3.3.3 53".to_owned()].into();
        let mut hit = IpListEntry::new("9.9.9.9", 53);
        hit.loss_pct = 50;
        t.add(&failures, &reasons, &short, &[hit]);
        assert_eq!(
            t,
            FailureTally {
                no_answer: 1,
                name_too_long: 1,
                short_names_only: 1,
                other: 2,
                heavy_loss: 1,
                ..Default::default()
            }
        );
        assert_eq!(t.parts()[0], ("no answer (%1)", 1));
        assert_eq!(t.parts().len(), 4);
    }
}
