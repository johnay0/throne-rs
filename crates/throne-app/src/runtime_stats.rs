//! The Runtime Stats tab (`RuntimeStatsWidget::refreshLive`): Throne's and the core's CPU and RAM, the
//! running config, connection counts, live rates, database size, uptime and the next automatic updates.

use std::collections::HashMap;
use std::time::Instant;

/// `Sys::ProcessMetrics::Sample`.
#[derive(Default, Clone, Copy)]
pub struct Sample {
    pub rss_bytes: Option<u64>,
    pub cpu_percent: Option<f64>,
}

/// `Sys::ProcessMetrics`: CPU is the share of all cores since the previous sample of the same process.
#[derive(Default)]
pub struct ProcessMetrics {
    prior: HashMap<u32, (u64, Instant)>,
}

impl ProcessMetrics {
    #[cfg(target_os = "linux")]
    fn read(pid: u32) -> Option<(u64, u64)> {
        // utime and stime (fields 14 and 15) in USER_HZ ticks, which Linux fixes at 100 for /proc.
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let rest = &stat[stat.rfind(')')? + 2..];
        let fields: Vec<&str> = rest.split_whitespace().collect();
        let ticks = fields.get(11)?.parse::<u64>().ok()? + fields.get(12)?.parse::<u64>().ok()?;
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let rss_kb = status
            .lines()
            .find_map(|l| l.strip_prefix("VmRSS:"))?
            .split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()?;
        Some((ticks * 10_000_000, rss_kb * 1024))
    }

    #[cfg(not(target_os = "linux"))]
    fn read(_pid: u32) -> Option<(u64, u64)> {
        None
    }

    pub fn sample(&mut self, pid: u32) -> Sample {
        let Some((cpu_ns, rss)) = Self::read(pid) else {
            self.prior.remove(&pid);
            return Sample::default();
        };
        let now = Instant::now();
        let cpus = std::thread::available_parallelism().map_or(1, |n| n.get()) as f64;
        let cpu_percent = self.prior.get(&pid).and_then(|(prev_ns, at)| {
            let wall = now.duration_since(*at).as_nanos() as f64;
            (wall > 0.0 && cpu_ns >= *prev_ns)
                .then(|| (cpu_ns - prev_ns) as f64 / wall * 100.0 / cpus)
        });
        self.prior.insert(pid, (cpu_ns, now));
        Sample {
            rss_bytes: Some(rss),
            cpu_percent,
        }
    }
}

/// `formatCpu`.
pub fn format_cpu(s: &Sample) -> String {
    s.cpu_percent.map_or("—".into(), |c| format!("{c:.1}%"))
}

/// `Stats::HumanizeDuration`: "1d 2h 3m", or "4m 5s" under an hour.
pub fn humanize_duration(seconds: i64) -> String {
    let mut s = seconds.max(0);
    let d = s / 86_400;
    s %= 86_400;
    let h = s / 3600;
    s %= 3600;
    let m = s / 60;
    s %= 60;
    let mut parts = Vec::new();
    if d > 0 {
        parts.push(format!("{d}d"));
    }
    if h > 0 {
        parts.push(format!("{h}h"));
    }
    if m > 0 {
        parts.push(format!("{m}m"));
    }
    if d == 0 && h == 0 {
        parts.push(format!("{s}s"));
    }
    parts.join(" ")
}

/// `nextUpd`: an interval in minutes (off below 30) after the last run.
pub fn next_update(interval_minutes: i64, last: i64, now: i64) -> String {
    if interval_minutes < 30 {
        return "Disabled".into();
    }
    let remaining = if last > 0 {
        last + interval_minutes * 60 - now
    } else {
        0
    };
    if remaining <= 0 {
        "Due now".into()
    } else {
        format!("in {}", humanize_duration(remaining))
    }
}

/// The Running Config rows' probe (`probeEgress` and its scheduling in `refreshLive`): a ping through the
/// running config and the exit lookup, once per config while the tab shows, again every 30 s until it answers.
#[derive(Debug, Clone)]
pub struct Egress {
    /// The provider asked, empty while the lookup is off; `None` before the first look.
    lookup: Option<String>,
    config: String,
    done: bool,
    last_probe: i64,
    probing: bool,
    pub ip: String,
    pub country: String,
    pub ping: String,
}

impl Default for Egress {
    fn default() -> Self {
        Self {
            lookup: None,
            config: String::new(),
            done: false,
            last_probe: 0,
            probing: false,
            ip: "—".into(),
            country: "—".into(),
            ping: "—".into(),
        }
    }
}

/// What a probe asks: the provider (empty: lookup off) and the config it was started for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    pub provider: String,
    pub config: String,
}

impl Egress {
    /// `showEvent`: the snapshot goes stale with each visit; the 30 s limit still holds.
    pub fn shown(&mut self) {
        self.done = false;
    }

    /// One `refreshLive` with the lookup's provider (empty: off) and the running config's name (empty: none);
    /// the probe to start now, if any.
    pub fn tick(&mut self, provider: &str, config: &str, now: i64) -> Option<Probe> {
        if self.lookup.as_deref() != Some(provider) {
            self.lookup = Some(provider.to_owned());
            self.done = false;
            self.last_probe = 0;
            let shown = if provider.is_empty() { "Off" } else { "—" };
            self.ip = shown.into();
            self.country = shown.into();
        }
        if config.is_empty() {
            self.ip = "—".into();
            self.country = "—".into();
            self.ping = "—".into();
            self.config.clear();
            self.done = false;
            return None;
        }
        if config != self.config {
            self.config = config.to_owned();
            self.done = false;
            self.last_probe = 0;
            self.ip = "—".into();
            self.country = "—".into();
            self.ping = "—".into();
        }
        if self.done || (self.last_probe != 0 && now - self.last_probe < 30) || self.probing {
            return None;
        }
        self.last_probe = now;
        self.probing = true;
        self.ping = "…".into();
        for row in [&mut self.ip, &mut self.country] {
            if provider.is_empty() {
                *row = "Off".into();
            } else if row == "—" {
                *row = "…".into();
            }
        }
        Some(Probe {
            provider: provider.to_owned(),
            config: config.to_owned(),
        })
    }

    /// The probe's answer; dropped (and retried at once) when the provider or the config changed meanwhile.
    /// `ok`: the lookup was off or named an IP or a country, so the snapshot is final.
    pub fn finish(&mut self, probe: &Probe, ping: String, ip: String, country: String, ok: bool) {
        self.probing = false;
        if self.lookup.as_deref() != Some(probe.provider.as_str()) || self.config != probe.config {
            self.last_probe = 0;
            return;
        }
        if !self.done {
            self.ping = ping;
            self.ip = ip;
            self.country = country;
            self.done = ok;
        }
    }
}

/// `runtimeProcessName`'s text: the process, with its privilege in brackets when it has one.
pub fn process_name(name: &str, privilege: &str) -> String {
    if privilege.is_empty() {
        name.to_owned()
    } else {
        format!("{name} ({privilege})")
    }
}

/// `runtimeThronePrivilege`: "Admin" for an elevated Throne on Windows, "root" for euid 0 elsewhere.
pub fn throne_privilege() -> String {
    #[cfg(windows)]
    {
        static ELEVATED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        if *ELEVATED.get_or_init(crate::preflight::windows_elevated) {
            crate::i18n::tr("Admin")
        } else {
            String::new()
        }
    }
    #[cfg(unix)]
    {
        if rustix::process::geteuid().is_root() {
            "root".to_owned()
        } else {
            String::new()
        }
    }
    #[cfg(not(any(windows, unix)))]
    {
        String::new()
    }
}

/// `runtimeCorePrivilege`: from the running core's privilege report (`KnownCapabilities`); a Linux core can hold
/// the Tun capabilities as the user, and only a root one may run the kill switch.
pub fn core_privilege(report: Option<&throne_engine::Capabilities>) -> String {
    let Some(report) = report.filter(|r| r.privileged) else {
        return String::new();
    };
    if cfg!(windows) {
        crate::i18n::tr("Admin")
    } else if cfg!(target_os = "linux") && !report.kill_switch.unwrap_or(true) {
        crate::i18n::tr("capabilities")
    } else {
        "root".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privilege_labels() {
        assert_eq!(process_name("Throne", ""), "Throne");
        assert_eq!(process_name("Core", "root"), "Core (root)");
        assert_eq!(core_privilege(None), "");
        let mut report = throne_engine::Capabilities::default();
        assert_eq!(core_privilege(Some(&report)), "");
        report.privileged = true;
        assert_eq!(
            core_privilege(Some(&report)),
            if cfg!(windows) { "Admin" } else { "root" }
        );
        report.kill_switch = Some(false);
        if cfg!(target_os = "linux") {
            assert_eq!(core_privilege(Some(&report)), "capabilities");
        }
    }

    #[test]
    fn durations() {
        assert_eq!(humanize_duration(0), "0s");
        assert_eq!(humanize_duration(125), "2m 5s");
        assert_eq!(humanize_duration(3 * 3600 + 60), "3h 1m");
        assert_eq!(humanize_duration(90_000), "1d 1h");
        assert_eq!(next_update(10, 0, 100), "Disabled");
        assert_eq!(next_update(60, 0, 100), "Due now");
        assert_eq!(next_update(60, 100, 160), "in 59m 0s");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn own_process() {
        let mut m = ProcessMetrics::default();
        let first = m.sample(std::process::id());
        assert!(first.rss_bytes.is_some() && first.cpu_percent.is_none());
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert!(m.sample(std::process::id()).cpu_percent.is_some());
    }

    #[test]
    fn egress_schedule() {
        use super::{Egress, Probe};
        let mut e = Egress::default();
        assert_eq!(e.tick("auto", "", 100), None);
        assert_eq!((e.ip.as_str(), e.ping.as_str()), ("—", "—"));
        let p = e.tick("auto", "[g] a", 100).unwrap();
        assert_eq!((e.ip.as_str(), e.ping.as_str()), ("…", "…"));
        // One probe at a time.
        assert_eq!(e.tick("auto", "[g] a", 101), None);
        e.finish(&p, "N/A".into(), "N/A".into(), "N/A".into(), false);
        assert_eq!(e.tick("auto", "[g] a", 120), None);
        // A failed lookup is asked again after 30 s, keeping what it showed meanwhile.
        let p = e.tick("auto", "[g] a", 130).unwrap();
        assert_eq!(e.ip, "N/A");
        e.finish(&p, "80 ms".into(), "192.0.2.1".into(), "DE".into(), true);
        assert_eq!(e.tick("auto", "[g] a", 200), None);
        assert_eq!((e.ip.as_str(), e.ping.as_str()), ("192.0.2.1", "80 ms"));
        // Each visit probes again, once the 30 s have passed.
        e.shown();
        assert!(e.tick("auto", "[g] a", 201).is_some());
        // An answer for another config is dropped and the new one probed at once.
        let mut e = Egress::default();
        let p = e.tick("", "[g] a", 10).unwrap();
        assert_eq!(e.ip, "Off");
        assert!(e.tick("", "[g] b", 11).is_none());
        e.finish(&p, "5 ms".into(), "Off".into(), "Off".into(), true);
        assert_eq!(e.ping, "—");
        assert_eq!(
            e.tick("", "[g] b", 12),
            Some(Probe {
                provider: String::new(),
                config: "[g] b".into()
            })
        );
    }
}
