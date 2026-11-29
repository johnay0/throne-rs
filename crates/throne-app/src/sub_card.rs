//! The subscription info card above the profiles (`SubscriptionInfoCard`): quota, expiry, the automatic
//! update interval, the provider's announcement and links, and the details dialog.

use throne_model::Group;
use throne_model::subscription::SubUserInfo;

use crate::i18n::tr;

/// `hasSubscription`: a subscription group the panel sent user info for.
pub fn has_subscription(group: &Group) -> bool {
    !group.url.is_empty() && group.sub_info.valid
}

fn used(s: &SubUserInfo) -> i64 {
    s.upload + s.download
}

/// `percentUsed`: 0 without a total.
pub fn percent_used(s: &SubUserInfo) -> f64 {
    if s.total <= 0 {
        return 0.0;
    }
    (used(s) as f64 / s.total as f64 * 100.0).clamp(0.0, 100.0)
}

/// `isExpired`.
pub fn is_expired(s: &SubUserInfo, now: i64) -> bool {
    s.expire > 0 && now > s.expire
}

/// `expiryUrgent`: three days or less.
pub fn expiry_urgent(expire: i64, now: i64) -> bool {
    (expire - now) / 86400 <= 3
}

/// `SubscriptionInfoCard::expiryText`.
pub fn expiry_text(expire: i64, now: i64) -> String {
    if expire <= 0 {
        return String::new();
    }
    let left = expire - now;
    let args = |t: &str, a: &[i64]| {
        let mut out = tr(t);
        for (i, v) in a.iter().enumerate() {
            out = out.replacen(&format!("%{}", i + 1), &v.to_string(), 1);
        }
        out
    };
    if left < 0 {
        tr("Expired")
    } else if left >= 86400 {
        args("%1d %2h left", &[left / 86400, left % 86400 / 3600])
    } else if left >= 3600 {
        args("%1h %2m left", &[left / 3600, left % 3600 / 60])
    } else {
        args("%1m left", &[(left / 60).max(1)])
    }
}

const QUOTA_UNITS: [&str; 7] = ["B", "KB", "MB", "GB", "TB", "PB", "EB"];

/// `quotaParts`: the number as text and its unit index.
fn quota_parts(bytes: i64) -> (String, usize) {
    if bytes < 1024 {
        return (bytes.max(0).to_string(), 0);
    }
    let (mut value, mut unit) = (bytes as f64, 0);
    while value >= 1024.0 && unit < 6 {
        value /= 1024.0;
        unit += 1;
    }
    let mut text;
    loop {
        let decimals = if value < 10.0 {
            2
        } else if value < 100.0 {
            1
        } else {
            0
        };
        text = format!("{value:.decimals$}");
        if unit == 6 || text.parse::<f64>().unwrap_or(0.0) < 1024.0 {
            break;
        }
        value /= 1024.0;
        unit += 1;
    }
    if text.contains('.') {
        text = text.trim_end_matches('0').trim_end_matches('.').to_owned();
    }
    (text, unit)
}

/// `QuotaSize`.
pub fn quota_size(bytes: i64) -> String {
    let (n, u) = quota_parts(bytes);
    format!("{n} {}", QUOTA_UNITS[u])
}

/// `QuotaUsage`: "1.5 / 10 GB", "800 MB / 10 GB", "1.5 GB / ∞".
pub fn quota_usage(used: i64, total: i64) -> String {
    let (un, uu) = quota_parts(used);
    if total <= 0 {
        return format!("{un} {} / ∞", QUOTA_UNITS[uu]);
    }
    let (tn, tu) = quota_parts(total);
    if uu == tu {
        format!("{un} / {tn} {}", QUOTA_UNITS[tu])
    } else {
        format!("{un} {} / {tn} {}", QUOTA_UNITS[uu], QUOTA_UNITS[tu])
    }
}

/// `autoUpdateSource`.
pub fn auto_update_source(source: throne_sub::PlanSource, s: &SubUserInfo) -> Vec<String> {
    let mut lines = vec![tr(match source {
        throne_sub::PlanSource::Server => "Interval provided by the server",
        throne_sub::PlanSource::Group => "Interval set for this group",
        throne_sub::PlanSource::Global => "Global interval from Settings",
    })];
    if source != throne_sub::PlanSource::Server && s.server_interval > 0 {
        lines.push(
            tr("Server suggests every %n hour(s)").replace("%n", &s.server_interval.to_string()),
        );
    }
    lines
}

/// `announcementText`: a bare "base64:" marker is no announcement.
pub fn announcement_text(s: &SubUserInfo) -> String {
    let t = s.announce.trim();
    if t.eq_ignore_ascii_case("base64:") {
        String::new()
    } else {
        t.to_owned()
    }
}

/// `announcementHash`: MD5 hex, as `sub_announce_seen` stores it.
pub fn announcement_hash(text: &str) -> String {
    use md5::Digest;
    if text.is_empty() {
        return String::new();
    }
    md5::Md5::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// `seenAnnouncementHash` from the `gid=hash` entries.
pub fn seen_hash(entries: &[String], gid: i64) -> String {
    let prefix = format!("{gid}=");
    entries
        .iter()
        .find_map(|e| e.strip_prefix(&prefix).map(str::to_owned))
        .unwrap_or_default()
}

/// `storeSeenAnnouncementHash`: this group's entry replaced; entries of deleted groups dropped.
pub fn store_seen(entries: &[String], gid: i64, hash: &str, groups: &[i64]) -> Vec<String> {
    let mut out: Vec<String> = entries
        .iter()
        .filter(|e| {
            e.split('=')
                .next()
                .and_then(|id| id.parse::<i64>().ok())
                .is_some_and(|id| id != gid && groups.contains(&id))
        })
        .cloned()
        .collect();
    out.push(format!("{gid}={hash}"));
    out
}

/// `linkUrl`: http(s) only, and tg: for the support link.
pub fn link_url(raw: &str, allow_tg: bool) -> Option<String> {
    let url = url::Url::parse(raw.trim()).ok()?;
    let scheme = url.scheme().to_lowercase();
    (scheme == "http" || scheme == "https" || (allow_tg && scheme == "tg"))
        .then(|| raw.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts() {
        assert_eq!(expiry_text(0, 100), "");
        assert_eq!(expiry_text(100, 200), "Expired");
        assert_eq!(expiry_text(200 + 2 * 86400 + 3 * 3600, 200), "2d 3h left");
        assert_eq!(expiry_text(200 + 30, 200), "1m left");
        assert_eq!(
            quota_usage(1536 * 1024 * 1024, 10 * 1024 * 1024 * 1024),
            "1.5 / 10 GB"
        );
        assert_eq!(
            quota_usage(800 * 1024 * 1024, 10 * 1024 * 1024 * 1024),
            "800 MB / 10 GB"
        );
        assert_eq!(quota_usage(5, 0), "5 B / ∞");
        assert_eq!(announcement_hash("hi"), "49f68a5c8493ec2c0bf489821c21fc3b");
        let seen = store_seen(&["1=a".into(), "2=b".into(), "9=z".into()], 2, "c", &[1, 2]);
        assert_eq!(seen, ["1=a", "2=c"]);
        assert_eq!(seen_hash(&seen, 2), "c");
        assert_eq!(
            link_url(" tg://resolve?domain=x ", true).as_deref(),
            Some("tg://resolve?domain=x")
        );
        assert!(link_url("tg://x", false).is_none());
        assert!(link_url("javascript:alert(1)", true).is_none());
    }
}
