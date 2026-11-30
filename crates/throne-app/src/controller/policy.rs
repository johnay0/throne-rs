//! The window's answers to the engine (`mainwindow_policy.cpp`): "Network unavailable" after URL tests the
//! network failed (`testsInconclusive`, Retest / Delete / Ignore, its ids gathered while it is open), "Tun
//! device misbehaving" with Reset (`offerCoreReset`), "Stop return error" (`stopFailed`) and the restart
//! question a start or stop that takes too long raises (`slowOperation`, `RestartPrompt`).

use std::cell::RefCell;
use std::time::Duration;

use super::Ctx;
use crate::i18n::tr;

#[derive(Default)]
struct State {
    /// The profiles the open "Network unavailable" box is about.
    inconclusive: Vec<i64>,
    /// `RestartPrompt`: the question after the delay, and whether it is up.
    slow: Option<crate::ui::Timer>,
    slow_open: bool,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
}

fn button(text: &str, action: &str, primary: bool) -> crate::ChoiceButton {
    crate::ChoiceButton {
        text: tr(text).into(),
        action: action.into(),
        primary,
    }
}

/// `%n profile(s) could not be tested …`.
pub(super) fn inconclusive_text(n: usize) -> String {
    tr("%n profile(s) could not be tested because the network was unavailable. Their earlier results were kept.")
        .replace("%n", &n.to_string())
}

impl Ctx {
    fn policy_box(&self, title: &str, text: &str, buttons: Vec<crate::ChoiceButton>) {
        let Some(ui) = self.ui.upgrade() else { return };
        ui.set_choice_title(tr(title).into());
        ui.set_choice_buttons(crate::ui::ModelRc::new(crate::ui::VecModel::from(buttons)));
        ui.set_choice_text(text.into());
    }

    /// `testsInconclusive`: a box that is open takes the new ids and counts them all.
    pub(super) fn tests_inconclusive(&self, ids: &[i64]) {
        let Some(ui) = self.ui.upgrade() else { return };
        let open =
            ui.get_choice_title() == tr("Network unavailable") && !ui.get_choice_text().is_empty();
        let n = STATE.with(|s| {
            let mut s = s.borrow_mut();
            if !open {
                s.inconclusive.clear();
            }
            for id in ids {
                if !s.inconclusive.contains(id) {
                    s.inconclusive.push(*id);
                }
            }
            s.inconclusive.len()
        });
        if open {
            ui.set_choice_text(inconclusive_text(n).into());
            return;
        }
        self.policy_box(
            "Network unavailable",
            &inconclusive_text(n),
            vec![
                button("Retest", "policy:retest", false),
                button("Delete", "policy:delete_inconclusive", false),
                button("Ignore", "", true),
            ],
        );
    }

    /// `slowOperation`: after `delay` the restart question shows, until the operation ends.
    pub(super) fn slow_operation(&self, delay: Duration) {
        let timer = crate::ui::Timer::default();
        let weak = self.ui.clone();
        timer.start(crate::ui::TimerMode::SingleShot, delay, move || {
            let Some(ui) = weak.upgrade() else { return };
            STATE.with(|s| s.borrow_mut().slow_open = true);
            ui.set_confirm_check(crate::ui::SharedString::new());
            ui.set_confirm_action("actionRestart_Program".into());
            ui.set_confirm_text(
                format!(
                    "Throne\n\n{}",
                    tr("If there is no response for a long time, it is recommended to restart the software.")
                )
                .into(),
            );
        });
        STATE.with(|s| s.borrow_mut().slow = Some(timer));
    }

    /// `SlowOperation::dismiss`: the timer stops and an open question closes.
    pub(super) fn dismiss_slow_operation(&self) {
        let open = STATE.with(|s| {
            let mut s = s.borrow_mut();
            s.slow = None;
            std::mem::take(&mut s.slow_open)
        });
        if open
            && let Some(ui) = self.ui.upgrade()
            && ui.get_confirm_action() == "actionRestart_Program"
        {
            ui.set_confirm_text(crate::ui::SharedString::new());
        }
    }

    /// The actions of this module (`policy:…`); false for any other.
    pub(super) fn policy_action(&self, name: &str) -> bool {
        let Some(rest) = name.strip_prefix("policy:") else {
            return false;
        };
        let (verb, arg) = rest.split_once(':').unwrap_or((rest, ""));
        match verb {
            "inconclusive" => {
                let ids: Vec<i64> = arg.split(',').filter_map(|i| i.parse().ok()).collect();
                if !ids.is_empty() {
                    self.tests_inconclusive(&ids);
                }
            }
            "retest" | "delete_inconclusive" => {
                let ids = STATE.with(|s| std::mem::take(&mut s.borrow_mut().inconclusive));
                let existing: Vec<i64> = self.db().map_or_else(Vec::new, |db| {
                    ids.into_iter()
                        .filter(|id| db.profile(*id).ok().flatten().is_some())
                        .collect()
                });
                if existing.is_empty() {
                    return true;
                }
                if verb == "retest" {
                    self.url_test(existing);
                } else {
                    // Delete in the box was the confirmation; ask again only to name the groups losing a hop.
                    let Some(db) = self.db() else { return true };
                    let hops = super::hop_warning(&db, &existing.iter().copied().collect(), -1);
                    let skip = db
                        .setting("skip_delete_confirmation")
                        .ok()
                        .flatten()
                        .is_some_and(|v| v == "true");
                    if hops.is_empty() || skip {
                        self.delete_ids(true, existing);
                    } else {
                        self.confirm_delete(
                            format!("Remove {} item(s) ?{hops}", existing.len()),
                            &existing,
                            true,
                        );
                    }
                }
            }
            // `offerCoreReset` after a start the Tun device failed.
            "core_reset" => self.policy_box(
                "Tun device misbehaving",
                &tr("If you have trouble starting VPN, you can force reset Core process here and then try starting the profile again. The error is %1").replace("%1", arg),
                vec![
                    button("Reset", "actionRestart_Proxy", false),
                    button("Cancel", "", true),
                ],
            ),
            "stop_failed" => self.message(format!("{}\n\n{arg}", tr("Stop return error"))),
            "slow_done" => self.dismiss_slow_operation(),
            _ => return false,
        }
        true
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn inconclusive_counts() {
        assert_eq!(
            super::inconclusive_text(3),
            "3 profile(s) could not be tested because the network was unavailable. Their earlier results were kept."
        );
    }
}
