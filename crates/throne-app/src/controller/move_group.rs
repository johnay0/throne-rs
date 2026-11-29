//! `MainWindow`'s Move to group (`ProfileService::MoveToGroup` and `moveRefusalText`): the selected profiles
//! join another local group, leaving their groups' listings, pins and custom orders.

use std::collections::HashSet;
use std::sync::Mutex;

use slint::{ModelRc, VecModel};

use super::Ctx;
use crate::MoveTarget;

/// Groups whose subscription refresh is running in this window (`GroupUpdater::IsBusy`).
static REFRESHING: Mutex<Option<HashSet<i64>>> = Mutex::new(None);

/// Marks `gid`'s refresh as running (`true`) or done.
pub(super) fn set_refreshing(gid: i64, on: bool) {
    if let Ok(mut set) = REFRESHING.lock() {
        let set = set.get_or_insert_with(HashSet::new);
        if on {
            set.insert(gid);
        } else {
            set.remove(&gid);
        }
    }
}

fn refreshing(gid: i64) -> bool {
    REFRESHING
        .lock()
        .ok()
        .and_then(|s| s.as_ref().map(|s| s.contains(&gid)))
        .unwrap_or(false)
}

/// `ImportService::CheckTarget`'s refusals as `moveRefusalText` words them; `None` when the group takes profiles.
fn target_refusal(group: Option<&throne_model::Group>) -> Option<&'static str> {
    match group {
        None => Some("The group was not found."),
        Some(g) if g.archive => Some("The group is archived."),
        Some(g) if !g.url.is_empty() => Some(
            "A subscription group's next update removes profiles moved into it. Choose another group.",
        ),
        Some(_) => None,
    }
}

impl Ctx {
    /// The submenu's groups: tab order, without the current group and the ones `CheckTarget` refuses.
    pub(super) fn render_move_targets(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let current = self.current_gid();
        let targets: Vec<MoveTarget> = self
            .view
            .borrow()
            .groups
            .iter()
            .filter(|g| Some(g.id) != current && target_refusal(Some(g)).is_none())
            .map(|g| MoveTarget {
                id: g.id as i32,
                // Shown as written: Slint menus have no mnemonics to escape.
                name: g.name.as_str().into(),
            })
            .collect();
        ui.set_move_targets(ModelRc::new(VecModel::from(targets)));
    }

    /// `move_to_group:<gid>` and `move_to_new_group`; false for other actions.
    pub(super) fn move_group_action(&self, name: &str) -> bool {
        if let Some(gid) = name.strip_prefix("move_to_group:") {
            if let Ok(gid) = gid.parse::<i64>() {
                let ids = self.selected_ids();
                self.move_to_group(&ids, gid);
            }
            return true;
        }
        if name == "move_to_new_group" {
            let ids = self.selected_ids();
            self.action("actionAdd_New_Group");
            // After the dialog opened, which clears a move left by a cancelled one.
            self.view.borrow_mut().pending_move = Some(ids);
            return true;
        }
        false
    }

    /// A new group was saved: the move that asked for it.
    pub(super) fn finish_pending_move(&self, gid: i64) {
        let pending = self.view.borrow_mut().pending_move.take();
        if let Some(ids) = pending {
            self.move_to_group(&ids, gid);
        }
    }

    /// `MoveToGroup` with its refusals in a "Move to group" message.
    fn move_to_group(&self, ids: &[i64], target: i64) {
        let Some(mut db) = self.db() else { return };
        let group = db.group(target).ok().flatten();
        if let Some(why) = target_refusal(group.as_ref()) {
            return self.message(format!("Move to group\n\n{why}"));
        }
        // `profileServiceEditing`.
        let editing = {
            let view = self.view.borrow();
            ids.iter().any(|id| {
                matches!(view.editor.as_ref().map(|e| &e.target), Some(super::EditTarget::Profile(p)) if p == id)
                    || view.form.as_ref().is_some_and(|f| f.profile_id == *id)
            })
        };
        if editing {
            return self.message(
                "Move to group\n\nA selected profile is open in an editor. Close it first.",
            );
        }
        // A refresh rewrites its group's listing from a snapshot, which would bring a moved profile back or delete it.
        let sources: HashSet<i64> = ids
            .iter()
            .filter_map(|id| db.profile(*id).ok().flatten().map(|p| p.gid))
            .filter(|gid| *gid != target)
            .collect();
        if sources.iter().any(|gid| refreshing(*gid)) {
            return self.message(
                "Move to group\n\nThis group's subscription is being updated. Try again when it finishes.",
            );
        }
        let moved = match db.move_profiles(ids, target) {
            Ok((moved, _)) => moved,
            Err(e) => return self.message(format!("Move to group\n\n{e}")),
        };
        if moved.is_empty() {
            return;
        }
        let _ = db.resort_group(target);
        // The running config was built with the old group's proxies, routing and endpoint.
        let running = self.rt.block_on(self.engine.running_profile());
        if running.is_some_and(|r| moved.contains(&r)) {
            self.set_restart_reasons(vec!["Group"]);
        }
        self.reload_groups();
    }
}
