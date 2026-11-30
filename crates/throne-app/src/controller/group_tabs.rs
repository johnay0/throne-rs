//! The group tab strip (`mainwindow_groups.cpp`): tabs dragged into a new order (`SetGroupsTabOrder`), each
//! tab's tool tip (`updateTabToolTip`), the current group kept across runs (`current_group`) and each group's
//! scroll position (`scroll_last_profile`, the first row shown when the tab was left).

use std::cell::Cell;

use super::Ctx;

thread_local! {
    /// The group whose rows the table shows (`settingsRepo->current_group` as the window last showed it).
    static SHOWN: Cell<Option<i64>> = const { Cell::new(None) };
}

impl Ctx {
    /// `updateTabToolTip` for a group.
    pub(super) fn group_tip(&self, g: &throne_model::Group, st: &throne_model::Settings) -> String {
        let (interval, _) = throne_sub::resolve_auto_update_plan(g, st);
        crate::group_tabs::tooltip(&crate::group_tabs::TipInput {
            group: g,
            interval,
            time: &super::display_time,
            size: &crate::sub_card::quota_size,
            duration: &crate::runtime_stats::humanize_duration,
        })
    }

    /// The tab to show after the groups were read again: the one shown before (by id, wherever it moved),
    /// else the saved `current_group`, else the first.
    pub(super) fn current_tab_after_reload(&self, groups: &[throne_model::Group]) -> i32 {
        let wanted = SHOWN.with(Cell::get).or_else(|| {
            self.db()
                .and_then(|db| db.setting("current_group").ok().flatten())
                .and_then(|v| v.trim().parse::<i64>().ok())
        });
        wanted
            .and_then(|id| groups.iter().position(|g| g.id == id))
            .unwrap_or(0) as i32
    }

    /// `show_group`: the group left keeps its first shown row, the new one is saved as current and scrolled
    /// to where it was left.
    pub(super) fn group_shown(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let gid = self.current_gid();
        let previous = SHOWN.with(|s| s.replace(gid));
        let db = self.db();
        if previous != gid
            && let Some(db) = &db
        {
            if let Some(prev) = previous {
                let _ = db.set_scroll_last_profile(prev, i64::from(ui.get_profile_first_visible()));
            }
            if let Some(gid) = gid {
                let _ = db.set_setting("current_group", &gid.to_string());
            }
        }
        self.reload_profiles();
        self.render_move_targets();
        if previous == gid {
            return;
        }
        let target = gid
            .zip(db)
            .and_then(|(g, db)| db.scroll_last_profile(g).ok())
            .unwrap_or(-1);
        let rows = self.view.borrow().profiles.len() as i64;
        let row = if target >= rows && rows > 0 {
            rows - 1
        } else {
            target
        };
        if row >= 0 {
            let weak = self.ui.clone();
            crate::ui::Timer::single_shot(std::time::Duration::ZERO, move || {
                if let Some(ui) = weak.upgrade() {
                    ui.invoke_scroll_profiles_to(row as i32);
                }
            });
        }
    }

    /// The strip's actions; false for any other.
    pub(super) fn group_tab_action(&self, name: &str) -> bool {
        // `tabMoved`: `group_tab_move:FROM:TO` in tab indexes.
        let Some(rest) = name.strip_prefix("group_tab_move:") else {
            return false;
        };
        let Some((from, to)) = rest
            .split_once(':')
            .and_then(|(a, b)| Some((a.parse::<usize>().ok()?, b.parse::<usize>().ok()?)))
        else {
            return true;
        };
        let order: Vec<i64> = self.view.borrow().groups.iter().map(|g| g.id).collect();
        let moved = crate::group_tabs::moved(&order, from, to);
        if moved != order
            && let Some(mut db) = self.db()
        {
            if let Err(e) = db.set_groups_tab_order(&moved) {
                self.log(format!("[ERROR] {e}"));
            }
            self.reload_groups();
        }
        true
    }
}
