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

#[cfg(test)]
mod tests {
    use super::*;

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
}
