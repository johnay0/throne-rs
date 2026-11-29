//! The group tab strip's pure parts (`mainwindow_groups.cpp`): a tab's tool tip (`updateTabToolTip`, plain
//! text where 1.4.5 writes HTML) and the tab order a drag leaves (`tabMoved` → `SetGroupsTabOrder`).

use throne_model::Group;

/// What the tip shows beside the group's own fields.
pub struct TipInput<'a> {
    pub group: &'a Group,
    /// `ResolveAutoUpdate`'s interval in seconds; 0 for none.
    pub interval: i64,
    /// `DisplayTime` of a Unix time.
    pub time: &'a dyn Fn(i64) -> String,
    /// `QuotaSize`.
    pub size: &'a dyn Fn(i64) -> String,
    /// `HumanizeDuration` of seconds.
    pub duration: &'a dyn Fn(i64) -> String,
}

/// `updateTabToolTip`: the name for a local group; the subscription's details for one with a URL.
pub fn tooltip(input: &TipInput) -> String {
    let tr = crate::i18n::tr;
    let g = input.group;
    if g.url.is_empty() {
        return g.name.clone();
    }
    let s = &g.sub_info;
    let mut lines = vec![g.name.clone()];
    if !s.title.is_empty() && s.title != g.name {
        lines.push(tr("Provider: %1").replace("%1", &s.title));
    }
    lines.push(tr("Type: Subscription"));
    if g.sub_last_update > 0 {
        lines.push(format!(
            "{}: {}",
            tr("Last updated"),
            (input.time)(g.sub_last_update)
        ));
    }
    if input.interval > 0 {
        lines.push(tr("Auto-update: every %1").replace("%1", &(input.duration)(input.interval)));
    }
    if s.has_quota {
        let used = s.upload + s.download;
        lines.push(format!("{}: {}", tr("Used"), (input.size)(used)));
        if s.total > 0 {
            lines.push(format!(
                "{}: {} ({}: {})",
                tr("Total"),
                (input.size)(s.total),
                tr("Remaining"),
                (input.size)((s.total - used).max(0))
            ));
        }
    }
    if s.expire > 0 {
        lines.push(format!("{}: {}", tr("Expires"), (input.time)(s.expire)));
    }
    if !s.support_url.is_empty() {
        lines.push(format!("{}: {}", tr("Support"), s.support_url));
    }
    if !s.web_url.is_empty() {
        lines.push(format!("{}: {}", tr("Portal"), s.web_url));
    }
    let announce = s.announce.trim();
    if !announce.is_empty() {
        lines.push(String::new());
        lines.push(format!("{}: {announce}", tr("Announcement")));
    }
    lines.join("\n")
}

/// `QTabBar::moveTab(from, to)` on the tab order: the tab at `from` lands at `to`.
pub fn moved(order: &[i64], from: usize, to: usize) -> Vec<i64> {
    let mut out = order.to_vec();
    if from >= out.len() || to >= out.len() || from == to {
        return out;
    }
    let id = out.remove(from);
    out.insert(to, id);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_groups_show_their_name() {
        let g = Group {
            name: "Default".into(),
            ..Default::default()
        };
        let tip = tooltip(&TipInput {
            group: &g,
            interval: 3600,
            time: &|_| unreachable!(),
            size: &|_| unreachable!(),
            duration: &|_| unreachable!(),
        });
        assert_eq!(tip, "Default");
    }

    #[test]
    fn subscriptions_show_their_details() {
        let mut g = Group {
            name: "Provider X".into(),
            url: "https://example.com/sub".into(),
            sub_last_update: 10,
            ..Default::default()
        };
        g.sub_info.title = "X Networks".into();
        g.sub_info.has_quota = true;
        g.sub_info.upload = 1;
        g.sub_info.download = 2;
        g.sub_info.total = 10;
        g.sub_info.expire = 20;
        g.sub_info.web_url = "https://x.example".into();
        g.sub_info.announce = " Maintenance tonight ".into();
        let tip = tooltip(&TipInput {
            group: &g,
            interval: 7200,
            time: &|t| format!("T{t}"),
            size: &|b| format!("{b} B"),
            duration: &|s| format!("{}h", s / 3600),
        });
        assert_eq!(
            tip,
            "Provider X\nProvider: X Networks\nType: Subscription\nLast updated: T10\n\
             Auto-update: every 2h\nUsed: 3 B\nTotal: 10 B (Remaining: 7 B)\nExpires: T20\n\
             Portal: https://x.example\n\nAnnouncement: Maintenance tonight"
        );
    }

    #[test]
    fn tab_moves() {
        assert_eq!(moved(&[1, 2, 3, 4], 0, 2), [2, 3, 1, 4]);
        assert_eq!(moved(&[1, 2, 3, 4], 3, 0), [4, 1, 2, 3]);
        assert_eq!(moved(&[1, 2, 3], 1, 1), [1, 2, 3]);
        assert_eq!(moved(&[1, 2, 3], 5, 0), [1, 2, 3]);
    }
}
