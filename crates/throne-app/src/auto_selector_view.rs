//! Auto Selector Stats (`DialogAutoSelector`, `AutoSelectorView::summary/detail`): the running selector's
//! members as the core ranks them, with 1.4.5's wording.

use throne_proto as pb;

/// `agoText`.
pub fn ago(ms: i64, now_ms: i64) -> String {
    if ms <= 0 {
        return "never".into();
    }
    let secs = (now_ms - ms) / 1000;
    if secs < 5 {
        "just now".into()
    } else if secs < 60 {
        format!("{secs}s ago")
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else {
        format!("{}h ago", secs / 3600)
    }
}

/// `stateText`.
pub fn state_text(state: &str) -> String {
    match state {
        "ok" => "Working",
        "degraded" => "Unstable",
        "untested" => "Not checked",
        "dead" => "Failing",
        "cooldown" => "Paused",
        "suspect" => "Suspect",
        other => other,
    }
    .into()
}

/// Whether a row counts as a problem ("Only show profiles with problems").
pub fn problem(m: &pb::AutoSelectorMember) -> bool {
    !matches!(m.state(), "ok" | "untested")
}

/// `noteText`, without the priority-tier fail-back cases.
pub fn note(m: &pb::AutoSelectorMember, pinned: bool, now_ms: i64) -> String {
    if pinned {
        return if m.selected() {
            "your choice, carrying traffic now".into()
        } else {
            "your choice, but not usable right now".into()
        };
    }
    if m.selected() {
        return "carrying traffic now".into();
    }
    match m.state() {
        "cooldown" => {
            let secs = (m.cooldown_until_ms() - now_ms) / 1000;
            if secs > 0 {
                format!("failed to connect, retrying in {secs}s")
            } else {
                "failed to connect".into()
            }
        }
        "dead" if m.last_error().is_empty() => "every check failed".into(),
        "dead" => m.last_error().into(),
        _ if m.qualified() => "ready to take over".into(),
        "untested" if m.active() => "check in progress".into(),
        "untested" => "queued for checking".into(),
        _ if m.failures() > 0 => format!("{} of {} checks failed", m.failures(), m.samples()),
        _ => String::new(),
    }
}

/// `AutoSelectorView::summary`.
pub fn summary(
    s: &pb::AutoSelectorStatus,
    upstream: bool,
    selected_name: &str,
    now_ms: i64,
) -> String {
    let total = s.members_total();
    if s.suspended() && upstream {
        return format!(
            "Auto selector paused — no network connection, or the chain hops in front of it are down ({total} profiles held)"
        );
    }
    if s.suspended() {
        return format!("Auto selector paused — no network connection ({total} profiles held)");
    }
    if s.phase() == "starting" || (s.phase() == "probing" && s.members_probed() == 0) {
        return format!("Auto selector starting — checking {total} profiles");
    }
    if s.phase() == "probing" {
        return format!(
            "Auto selector checking profiles ({}/{total} measured)",
            s.members_probed()
        );
    }
    if s.members_alive() == 0 {
        return format!("Auto selector — no working profile out of {total}, still checking");
    }
    let name = if selected_name.is_empty() {
        s.selected()
    } else {
        selected_name
    };
    let tier = s
        .members
        .iter()
        .find(|m| m.selected())
        .map(|m| m.priority());
    let mut base = match tier {
        Some(t) if s.strategy() == "priority" && t >= 0 => format!(
            "Auto selector on {name}, tier {} ({} of {total} working)",
            t + 1,
            s.members_alive()
        ),
        _ => format!(
            "Auto selector on {name} ({} of {total} working)",
            s.members_alive()
        ),
    };
    if s.last_switch_ms() > 0 {
        base += &format!(", switched {}", ago(s.last_switch_ms(), now_ms));
    }
    base
}

/// `AutoSelectorView::detail`.
pub fn detail(s: &pb::AutoSelectorStatus) -> String {
    let mut parts = Vec::new();
    if s.members_probed() > 0 {
        parts.push(format!("{} working", s.members_alive()));
        if s.members_cooldown() > 0 {
            parts.push(format!("{} cooling down", s.members_cooldown()));
        }
        let suspect = s.members.iter().filter(|m| m.state() == "suspect").count();
        if suspect > 0 {
            parts.push(format!("{suspect} suspect"));
        }
        let untested = s.members_total() - s.members_probed();
        if untested > 0 {
            parts.push(format!("{untested} not checked yet"));
        }
    }
    if s.probes_in_flight() > 0 {
        parts.push(format!("{} being checked", s.probes_in_flight()));
    }
    if s.balance() {
        parts.push(format!("balancing over {}", s.members_qualified()));
    }
    if parts.is_empty() {
        return String::new();
    }
    format!("{} profiles: {}", s.members_total(), parts.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wording() {
        assert_eq!(ago(0, 10_000), "never");
        assert_eq!(ago(1_000, 70_000), "1m ago");
        let s = pb::AutoSelectorStatus {
            phase: Some("ready".into()),
            selected: Some("m1".into()),
            members_total: Some(3),
            members_probed: Some(3),
            members_alive: Some(2),
            ..Default::default()
        };
        assert_eq!(
            summary(&s, false, "Tokyo", 0),
            "Auto selector on Tokyo (2 of 3 working)"
        );
        assert_eq!(detail(&s), "3 profiles: 2 working");
    }
}
