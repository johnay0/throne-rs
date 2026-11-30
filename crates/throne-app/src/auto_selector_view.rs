//! Auto Selector Stats (`DialogAutoSelector`, `AutoSelectorView::summary/detail`): the running selector's
//! members as the core ranks them, with 1.4.5's wording.

use throne_proto as pb;

use crate::i18n::tr;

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

/// `AutoSelectorView::prioritized`.
pub fn prioritized(s: &pb::AutoSelectorStatus) -> bool {
    s.strategy() == "priority"
}

/// `AutoSelectorView::selectedPriority`: -1 while no member is selected.
pub fn selected_priority(s: &pb::AutoSelectorStatus) -> i32 {
    s.members
        .iter()
        .find(|m| m.selected())
        .map_or(-1, |m| m.priority())
}

/// `AutoSelectorView::tierLabel`: `labels` holds one per tier, then the one for the members no tier matches.
pub fn tier_label(labels: &[String], priority: i32) -> String {
    usize::try_from(priority)
        .ok()
        .and_then(|p| labels.get(p))
        .cloned()
        .unwrap_or_else(|| tr("tier %1").replacen("%1", &(priority + 1).to_string(), 1))
}

/// `autoSelector::TierLabel` for every tier and "everything else" (`AutoSelectorMonitor::SetBuild`); empty
/// unless the priority strategy is on.
pub fn tier_labels(
    s: &throne_model::autoselector::AutoSelector,
    group_name: impl Fn(i64) -> Option<String>,
) -> Vec<String> {
    if !s.prioritized() {
        return Vec::new();
    }
    let mut labels: Vec<String> = s
        .tiers
        .iter()
        .map(|tier| {
            let mut parts = Vec::new();
            if tier.gid >= 0 {
                parts.push(group_name(tier.gid).unwrap_or_else(|| tr("missing group")));
            }
            let pattern = tier.name_filter.trim();
            if !pattern.is_empty() {
                parts.push(tr("names matching %1").replacen("%1", pattern, 1));
            }
            if parts.is_empty() {
                tr("any profile")
            } else {
                parts.join(", ")
            }
        })
        .collect();
    labels.push(tr("everything else"));
    labels
}

/// `FailbackContext`: -1 unless the priority strategy chose the member in use; a pin holds it whatever the
/// tiers say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Failback {
    pub selected_priority: i32,
    pub checks: i32,
    pub delay_ms: i64,
}

/// `failbackContext`.
pub fn failback(s: &pb::AutoSelectorStatus) -> Failback {
    if !prioritized(s) || (!s.pinned().is_empty() && s.pinned() == s.selected()) {
        return Failback {
            selected_priority: -1,
            checks: 0,
            delay_ms: 0,
        };
    }
    Failback {
        selected_priority: selected_priority(s),
        checks: s.failback_checks(),
        delay_ms: s.failback_delay_ms(),
    }
}

fn usable(m: &pb::AutoSelectorMember) -> bool {
    matches!(m.state(), "ok" | "degraded")
}

/// Whole seconds left until `until_ms`, rounded up; `None` once it passed.
fn seconds_left(until_ms: i64, now_ms: i64) -> Option<i64> {
    let remaining = until_ms - now_ms;
    (remaining > 0).then(|| (remaining + 999) / 1000)
}

/// `noteText`.
pub fn note(m: &pb::AutoSelectorMember, pinned: bool, failback: &Failback, now_ms: i64) -> String {
    if pinned {
        return if m.selected() {
            tr("your choice, carrying traffic now")
        } else {
            tr("your choice, but not usable right now")
        };
    }
    if m.selected() {
        return tr("carrying traffic now");
    }
    if m.priority() < failback.selected_priority && usable(m) {
        if m.streak() < failback.checks {
            return tr("recovering — %1 of %2 checks passed")
                .replacen("%1", &m.streak().to_string(), 1)
                .replacen("%2", &failback.checks.to_string(), 1);
        }
        return match seconds_left(m.last_failure_ms() + failback.delay_ms, now_ms) {
            Some(secs) => {
                tr("recovering — moving back in %1s").replacen("%1", &secs.to_string(), 1)
            }
            None => tr("recovering"),
        };
    }
    if m.state() == "suspect" {
        return match seconds_left(m.suspect_until_ms(), now_ms) {
            Some(secs) => {
                tr("real connections failing — retried in %1s").replacen("%1", &secs.to_string(), 1)
            }
            None => tr("real connections failing — retried soon"),
        };
    }
    match m.state() {
        "cooldown" => {
            let secs = (m.cooldown_until_ms() - now_ms) / 1000;
            if secs > 0 {
                tr("failed to connect, retrying in %1s").replacen("%1", &secs.to_string(), 1)
            } else {
                tr("failed to connect")
            }
        }
        "dead" if m.last_error().is_empty() => tr("every check failed"),
        "dead" => m.last_error().into(),
        _ if m.qualified() => tr("ready to take over"),
        "untested" if m.active() => tr("check in progress"),
        "untested" => tr("queued for checking"),
        _ if m.failures() > 0 => tr("%1 of %2 checks failed")
            .replacen("%1", &m.failures().to_string(), 1)
            .replacen("%2", &m.samples().to_string(), 1),
        _ => String::new(),
    }
}

/// `realTrafficTip`.
pub fn real_traffic_tip(m: &pb::AutoSelectorMember) -> String {
    let first = if m.first_byte_ms() > 0 {
        tr("Time to the first reply: %1 ms on average.").replacen(
            "%1",
            &m.first_byte_ms().to_string(),
            1,
        )
    } else {
        tr("Time to the first reply: none yet.")
    };
    let recent = tr("Recently %1 answered and %2 failed.")
        .replacen("%1", &m.recent_answered().to_string(), 1)
        .replacen("%2", &m.recent_failed().to_string(), 1);
    format!("{first}\n{recent}")
}

/// What the footer says besides the members (`DialogAutoSelector::refresh`).
pub struct FooterInput<'a> {
    pub status: &'a pb::AutoSelectorStatus,
    pub tier_labels: &'a [String],
    /// The pinned member's name, its tag when it has none.
    pub pinned_name: &'a str,
    /// `exhaustedSinceMs`: since when nothing works, 0 = something does.
    pub exhausted_since_ms: i64,
    pub now_ms: i64,
}

/// The footer's sentences, joined by spaces.
pub fn footer(f: &FooterInput) -> String {
    let s = f.status;
    let mut parts = Vec::new();
    if s.suspended() {
        parts.push(tr(
            "Checks are paused because this machine has no network connection. No profile is being blamed for it, and the ranking is frozen until the connection returns.",
        ));
    } else {
        if s.rounds_completed() > 0 {
            parts.push(tr("Last check round %1.").replacen(
                "%1",
                &ago(s.last_round_ms(), f.now_ms),
                1,
            ));
        }
        if s.next_round_ms() > 0 {
            let secs = (s.next_round_ms() - f.now_ms) / 1000;
            if secs > 0 {
                parts.push(tr("Next in %1s.").replacen("%1", &secs.to_string(), 1));
            }
        }
    }
    let tier = selected_priority(s);
    if prioritized(s) && tier >= 0 {
        parts.push(
            tr("Using tier %1: %2.")
                .replacen("%1", &(tier + 1).to_string(), 1)
                .replacen("%2", &tier_label(f.tier_labels, tier), 1),
        );
        if failback(s).selected_priority > 0 {
            parts.push(
                tr("It moves back up once a profile from a higher tier passes %1 checks in a row and goes %2 s without a failure.")
                    .replacen("%1", &s.failback_checks().to_string(), 1)
                    .replacen("%2", &(s.failback_delay_ms() / 1000).to_string(), 1),
            );
        }
    }
    if s.passive() {
        parts.push(
            tr("Learning from real connections: %n site(s) remember a profile.").replacen(
                "%n",
                &s.sites_remembered().to_string(),
                1,
            ),
        );
    }
    if !s.pinned().is_empty() {
        let name = if f.pinned_name.is_empty() {
            s.pinned()
        } else {
            f.pinned_name
        };
        parts.push(if s.pinned() == s.selected() {
            tr("Using %1 because you chose it.").replacen("%1", name, 1)
        } else {
            tr("You chose %1, but it is not working right now, so the selector picked another. It will go back to yours once it recovers.")
                .replacen("%1", name, 1)
        });
    }
    if !s.last_switch_reason().is_empty() && s.last_switch_ms() > 0 {
        parts.push(
            tr("Last switch %1 (%2).")
                .replacen("%1", &ago(s.last_switch_ms(), f.now_ms), 1)
                .replacen("%2", s.last_switch_reason(), 1),
        );
    }
    if f.exhausted_since_ms > 0 {
        parts.push(tr(
            "Nothing is working right now — if this holds, the selector will rebuild from the next best profiles.",
        ));
    }
    parts.join(" ")
}

/// The table's columns (`Column`); Tier shows only for the priority strategy, Real traffic only for passive
/// scoring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Column {
    Rank,
    Tier,
    Name,
    State,
    Latency,
    Checks,
    Dials,
    Traffic,
    LastOk,
    Note,
}

impl Column {
    pub const ALL: [Column; 10] = [
        Column::Rank,
        Column::Tier,
        Column::Name,
        Column::State,
        Column::Latency,
        Column::Checks,
        Column::Dials,
        Column::Traffic,
        Column::LastOk,
        Column::Note,
    ];

    pub fn index(self) -> usize {
        Self::ALL.iter().position(|c| *c == self).unwrap_or(0)
    }

    pub fn from_index(i: usize) -> Option<Self> {
        Self::ALL.get(i).copied()
    }

    pub fn title(self) -> String {
        match self {
            Column::Rank => "#".into(),
            Column::Tier => tr("Tier"),
            Column::Name => tr("Profile"),
            Column::State => tr("Status"),
            Column::Latency => tr("Latency"),
            Column::Checks => tr("Checks"),
            Column::Dials => tr("Connects"),
            Column::Traffic => tr("Real traffic"),
            Column::LastOk => tr("Last OK"),
            Column::Note => tr("Notes"),
        }
    }

    /// `onHeaderClicked`: a newly clicked column sorts best first for the success rates and Last OK.
    pub fn first_ascending(self) -> bool {
        !matches!(self, Column::LastOk | Column::Checks | Column::Dials)
    }
}

/// The columns shown for `s`.
pub fn columns(s: &pb::AutoSelectorStatus) -> Vec<Column> {
    Column::ALL
        .into_iter()
        .filter(|c| match c {
            Column::Tier => prioritized(s),
            Column::Traffic => s.passive(),
            _ => true,
        })
        .collect()
}

/// `onHeaderClicked`: the same column flips its order, another starts at its own.
pub fn header_clicked(current: (Column, bool), clicked: Column) -> (Column, bool) {
    if current.0 == clicked {
        (clicked, !current.1)
    } else {
        (clicked, clicked.first_ascending())
    }
}

fn state_order(m: &pb::AutoSelectorMember) -> u8 {
    match m.state() {
        "ok" => 0,
        "degraded" => 1,
        "untested" => 2,
        "suspect" => 3,
        "cooldown" => 4,
        _ => 5,
    }
}

/// A sort key that may be unknown; unknowns always go last.
fn key(m: &pb::AutoSelectorMember, column: Column) -> Option<f64> {
    let ratio =
        |bad: i32, total: i32| (total > 0).then(|| f64::from(total - bad) / f64::from(total));
    match column {
        Column::Latency => {
            (m.samples() > 0 && m.average_ms() > 0).then(|| f64::from(m.average_ms()))
        }
        Column::Checks => ratio(m.failures(), m.samples()),
        Column::Dials => ratio(m.dial_fail(), m.dial_total()),
        Column::LastOk => (m.last_ok_ms() > 0).then_some(m.last_ok_ms() as f64),
        _ => None,
    }
}

/// `sortRows`: by `column`, rank breaking every tie so equal rows don't shuffle between polls.
pub fn sort_rows(
    members: &mut [pb::AutoSelectorMember],
    (column, ascending): (Column, bool),
    name_of: &dyn Fn(&str) -> String,
    note_of: &dyn Fn(&pb::AutoSelectorMember) -> String,
) {
    use std::cmp::Ordering;
    let directed = |o: Ordering| if ascending { o } else { o.reverse() };
    members.sort_by(|a, b| {
        let order = match column {
            Column::Tier => directed(a.priority().cmp(&b.priority())),
            Column::Name => directed(
                name_of(a.tag())
                    .to_lowercase()
                    .cmp(&name_of(b.tag()).to_lowercase()),
            ),
            Column::State => directed(state_order(a).cmp(&state_order(b))),
            Column::Latency | Column::Checks | Column::Dials | Column::LastOk => {
                match (key(a, column), key(b, column)) {
                    (Some(x), Some(y)) => directed(x.partial_cmp(&y).unwrap_or(Ordering::Equal)),
                    (Some(_), None) => Ordering::Less,
                    (None, Some(_)) => Ordering::Greater,
                    (None, None) => Ordering::Equal,
                }
            }
            Column::Traffic => directed(
                a.recent_failed()
                    .cmp(&b.recent_failed())
                    .then(a.passive_failed().cmp(&b.passive_failed())),
            ),
            Column::Note => directed(note_of(a).to_lowercase().cmp(&note_of(b).to_lowercase())),
            Column::Rank => directed(a.rank().cmp(&b.rank())),
        };
        order.then(a.rank().cmp(&b.rank()))
    });
}

/// A cell's text and tool tip (`buildRows`' `setCell`).
pub fn cell(
    m: &pb::AutoSelectorMember,
    column: Column,
    name: &str,
    tier_labels: &[String],
    note: &str,
    now_ms: i64,
) -> (String, String) {
    let ok = |bad: i32, total: i32| {
        if total > 0 {
            tr("%1 / %2 ok")
                .replacen("%1", &(total - bad).to_string(), 1)
                .replacen("%2", &total.to_string(), 1)
        } else {
            "-".into()
        }
    };
    match column {
        Column::Rank => (m.rank().to_string(), String::new()),
        Column::Tier => (
            (m.priority() + 1).to_string(),
            tier_label(tier_labels, m.priority()),
        ),
        Column::Name => (
            if name.is_empty() { m.tag() } else { name }.to_owned(),
            m.tag().to_owned(),
        ),
        Column::State => (state_text(m.state()), String::new()),
        Column::Latency => (
            if m.average_ms() > 0 {
                tr("%1 ms").replacen("%1", &m.average_ms().to_string(), 1)
            } else {
                "-".into()
            },
            if m.min_ms() > 0 {
                tr("Best %1 ms, worst %2 ms")
                    .replacen("%1", &m.min_ms().to_string(), 1)
                    .replacen("%2", &m.max_ms().to_string(), 1)
            } else {
                String::new()
            },
        ),
        Column::Checks => (ok(m.failures(), m.samples()), String::new()),
        Column::Dials => (
            ok(m.dial_fail(), m.dial_total()),
            tr("Real connection attempts made by apps through this profile."),
        ),
        Column::Traffic => (
            if m.passive_answered() > 0 || m.passive_failed() > 0 {
                tr("%1 ok / %2 failed")
                    .replacen("%1", &m.passive_answered().to_string(), 1)
                    .replacen("%2", &m.passive_failed().to_string(), 1)
            } else {
                String::new()
            },
            real_traffic_tip(m),
        ),
        Column::LastOk => (ago(m.last_ok_ms(), now_ms), String::new()),
        Column::Note => (note.to_owned(), String::new()),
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

/// Debug builds' `THRONE_GUI_ACTION=as_demo`: a priority selector with passive scoring, one member of each kind.
pub fn demo(now_ms: i64) -> throne_engine::SelectorView {
    let member = |tag: &str, rank: i32, state: &str, priority: i32| pb::AutoSelectorMember {
        tag: Some(tag.into()),
        rank: Some(rank),
        state: Some(state.into()),
        priority: Some(priority),
        samples: Some(6),
        dial_total: Some(12),
        dial_fail: Some(1),
        average_ms: Some(80 + rank * 40),
        min_ms: Some(60 + rank * 30),
        max_ms: Some(140 + rank * 60),
        last_ok_ms: Some(now_ms - i64::from(rank) * 20_000),
        passive_answered: Some(40 / rank),
        passive_failed: Some(rank - 1),
        first_byte_ms: Some(120 * rank),
        recent_answered: Some(9 / rank),
        recent_failed: Some(rank - 1),
        ..Default::default()
    };
    let mut selected = member("tokyo", 1, "ok", 1);
    selected.selected = Some(true);
    let mut recovering = member("frankfurt", 2, "ok", 0);
    recovering.streak = Some(2);
    let mut suspect = member("paris", 3, "suspect", 1);
    suspect.suspect_until_ms = Some(now_ms + 42_000);
    let mut dead = member("london", 4, "dead", 1);
    dead.failures = Some(6);
    dead.average_ms = Some(0);
    dead.last_ok_ms = Some(0);
    dead.last_error = Some("i/o timeout".into());
    let mut cooldown = member("oslo", 5, "cooldown", 2);
    cooldown.cooldown_until_ms = Some(now_ms + 30_000);
    let status = pb::AutoSelectorStatus {
        tag: Some("auto".into()),
        phase: Some("ready".into()),
        selected: Some("tokyo".into()),
        strategy: Some("priority".into()),
        failback_checks: Some(3),
        failback_delay_ms: Some(60_000),
        passive: Some(true),
        sites_remembered: Some(7),
        members_total: Some(5),
        members_probed: Some(5),
        members_alive: Some(3),
        members_cooldown: Some(1),
        rounds_completed: Some(4),
        last_round_ms: Some(now_ms - 12_000),
        next_round_ms: Some(now_ms + 48_000),
        last_switch_ms: Some(now_ms - 300_000),
        last_switch_reason: Some("frankfurt failed".into()),
        members: vec![selected, recovering, suspect, dead, cooldown],
        ..Default::default()
    };
    throne_engine::SelectorView {
        info: throne_engine::SelectorInfo {
            group_tag: "auto".into(),
            selector_id: -1,
            members: Vec::new(),
            upstream: false,
        },
        status: Some(status),
        exhausted_since_ms: 0,
    }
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

    fn member(tag: &str, rank: i32, state: &str) -> pb::AutoSelectorMember {
        pb::AutoSelectorMember {
            tag: Some(tag.into()),
            rank: Some(rank),
            state: Some(state.into()),
            ..Default::default()
        }
    }

    #[test]
    fn priority_notes_and_footer() {
        let mut low = member("low", 1, "ok");
        low.selected = Some(true);
        low.priority = Some(1);
        let mut high = member("high", 2, "ok");
        high.priority = Some(0);
        high.streak = Some(1);
        high.last_failure_ms = Some(50_000);
        let mut suspect = member("sus", 3, "suspect");
        suspect.suspect_until_ms = Some(64_500);
        let s = pb::AutoSelectorStatus {
            strategy: Some("priority".into()),
            failback_checks: Some(3),
            failback_delay_ms: Some(30_000),
            rounds_completed: Some(2),
            last_round_ms: Some(40_000),
            next_round_ms: Some(72_000),
            passive: Some(true),
            sites_remembered: Some(4),
            last_switch_ms: Some(1_000),
            last_switch_reason: Some("selected failed".into()),
            members: vec![low, high.clone(), suspect.clone()],
            ..Default::default()
        };
        let fb = failback(&s);
        assert_eq!(fb.selected_priority, 1);
        let now = 60_000;
        assert_eq!(
            note(&high, false, &fb, now),
            "recovering — 1 of 3 checks passed"
        );
        high.streak = Some(3);
        assert_eq!(
            note(&high, false, &fb, now),
            "recovering — moving back in 20s"
        );
        assert_eq!(
            note(&suspect, false, &fb, now),
            "real connections failing — retried in 5s"
        );
        let labels = vec![
            "Fast".to_owned(),
            "Slow".to_owned(),
            "everything else".to_owned(),
        ];
        assert_eq!(
            footer(&FooterInput {
                status: &s,
                tier_labels: &labels,
                pinned_name: "",
                exhausted_since_ms: 0,
                now_ms: now,
            }),
            "Last check round 20s ago. Next in 12s. Using tier 2: Slow. It moves back up once a profile from a \
             higher tier passes 3 checks in a row and goes 30 s without a failure. Learning from real connections: \
             4 site(s) remember a profile. Last switch 59s ago (selected failed)."
        );
        assert_eq!(tier_label(&labels, 7), "tier 8");
        assert_eq!(
            columns(&s),
            Column::ALL.to_vec(),
            "Tier and Real traffic show for the priority strategy with passive scoring"
        );
        let paused = pb::AutoSelectorStatus {
            suspended: Some(true),
            pinned: Some("a".into()),
            selected: Some("b".into()),
            ..Default::default()
        };
        let text = footer(&FooterInput {
            status: &paused,
            tier_labels: &[],
            pinned_name: "Tokyo",
            exhausted_since_ms: 5,
            now_ms: now,
        });
        assert!(text.starts_with("Checks are paused because"));
        assert!(text.contains("You chose Tokyo, but it is not working right now"));
        assert!(text.ends_with("rebuild from the next best profiles."));
        assert_eq!(columns(&paused).len(), 8);
    }

    #[test]
    fn sorting() {
        let mut a = member("a", 1, "ok");
        a.average_ms = Some(300);
        a.samples = Some(4);
        a.last_ok_ms = Some(10);
        let mut b = member("b", 2, "dead");
        b.samples = Some(4);
        b.failures = Some(4);
        let mut c = member("c", 3, "ok");
        c.average_ms = Some(100);
        c.samples = Some(2);
        c.last_ok_ms = Some(20);
        let mut rows = vec![b.clone(), c.clone(), a.clone()];
        let name = |t: &str| t.to_uppercase();
        let no_note = |_: &pb::AutoSelectorMember| String::new();
        let tags = |rows: &[pb::AutoSelectorMember]| {
            rows.iter().map(|m| m.tag().to_owned()).collect::<Vec<_>>()
        };
        sort_rows(&mut rows, (Column::Rank, true), &name, &no_note);
        assert_eq!(tags(&rows), ["a", "b", "c"]);
        // Unknown latencies stay last either way.
        sort_rows(&mut rows, (Column::Latency, true), &name, &no_note);
        assert_eq!(tags(&rows), ["c", "a", "b"]);
        sort_rows(&mut rows, (Column::Latency, false), &name, &no_note);
        assert_eq!(tags(&rows), ["a", "c", "b"]);
        sort_rows(&mut rows, (Column::State, false), &name, &no_note);
        assert_eq!(tags(&rows), ["b", "a", "c"]);
        let clicked = header_clicked((Column::Rank, true), Column::LastOk);
        assert_eq!(clicked, (Column::LastOk, false));
        sort_rows(&mut rows, clicked, &name, &no_note);
        assert_eq!(tags(&rows), ["c", "a", "b"]);
        assert_eq!(
            header_clicked(clicked, Column::LastOk),
            (Column::LastOk, true)
        );
        let (text, tip) = cell(&a, Column::Latency, "", &[], "", 0);
        assert_eq!((text.as_str(), tip.as_str()), ("300 ms", ""));
        let (text, tip) = cell(&b, Column::Name, "Bee", &[], "", 0);
        assert_eq!((text.as_str(), tip.as_str()), ("Bee", "b"));
        assert_eq!(cell(&b, Column::Checks, "", &[], "", 0).0, "0 / 4 ok");
    }
}
