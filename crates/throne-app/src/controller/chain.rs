//! The window's side of 1.4.5's chain editor (`EditChain`, `ProxyItem`) and the main window's Select mode
//! (`start_select_mode`, `finish_select_mode`): the hop list with its checks, picking a hop in the profiles table
//! while the editor is hidden, and the hop-by-hop test. The logic is in `crate::chain_hops`.
//!
//! Every button of the editor is a `chain:` action, so `THRONE_GUI_ACTION` drives it too: `chain:select`,
//! `chain:change:N`, `chain:remove:N`, `chain:up:N`, `chain:down:N`, `chain:name:TEXT`, `chain:test`, `chain:ok`,
//! `chain:cancel`, `chain:json`, and for Select mode `chain:pick_row:N` (a double click on row N) and
//! `chain:escape` (Esc).

use std::cell::RefCell;
use std::sync::{Arc, Mutex};

use crate::ui::{ModelRc, SharedString, VecModel};
use throne_model::Profile;

use super::Ctx;
use crate::chain_hops::{self as hops, HopInfo, StepReport, StepRow};
use crate::i18n::tr;

/// One row of the list: the hop's profile id and the step test's cell, when it shows one (`showStepResult`).
struct Hop {
    id: i64,
    step: Option<StepRow>,
}

/// Where a pick in Select mode goes: a new hop at the bottom, or in place of row N ("Change").
#[derive(Clone, Copy)]
enum Pick {
    Add,
    Replace(usize),
}

struct Edit {
    profile_id: i64,
    gid: i64,
    /// The stored outbound, kept for the keys the editor does not show.
    original: serde_json::Map<String, serde_json::Value>,
    name: String,
    hops: Vec<Hop>,
    /// Stored hops left out on load: deleted profiles and chains.
    dropped: usize,
    /// `step_status`: text and colour role; `None` while hidden.
    status: Option<(String, String)>,
    running: bool,
    /// The hops and their names when the running test started.
    tested: Vec<i64>,
    tested_names: Vec<String>,
    /// Set while the editor is hidden for Select mode.
    picking: Option<Pick>,
    save_error: String,
    /// Bumped by every test, so a result from an earlier one is dropped.
    serial: u64,
    report: Arc<Mutex<Option<StepReport>>>,
}

thread_local! {
    static EDIT: RefCell<Option<Edit>> = const { RefCell::new(None) };
}

fn with_edit<T>(f: impl FnOnce(&mut Edit) -> T) -> Option<T> {
    EDIT.with(|e| e.borrow_mut().as_mut().map(f))
}

fn chain_list(o: &serde_json::Map<String, serde_json::Value>) -> Vec<i64> {
    o.get("list")
        .and_then(serde_json::Value::as_array)
        .map(|l| l.iter().filter_map(serde_json::Value::as_i64).collect())
        .unwrap_or_default()
}

/// The chain bean's name key (`chain::ParseFromJson` reads `name`).
fn chain_name(o: &serde_json::Map<String, serde_json::Value>) -> String {
    o.get("name")
        .or_else(|| o.get("tag"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

impl Ctx {
    /// `DialogEditProfile` for a chain: `EditChain::onStart` loads the hops it accepts and counts the rest.
    pub(super) fn open_chain(&self, p: &Profile) {
        let Some(db) = self.db() else { return };
        let original = p.outbound.json().clone();
        let mut dropped = 0;
        let mut list = Vec::new();
        for id in chain_list(&original) {
            if hops::accept_hop(db.profile(id).ok().flatten().as_ref()) {
                list.push(Hop { id, step: None });
            } else {
                dropped += 1;
            }
        }
        self.chain_stop_test();
        EDIT.with(|e| {
            *e.borrow_mut() = Some(Edit {
                profile_id: p.id,
                gid: p.gid,
                name: chain_name(&original),
                original,
                hops: list,
                dropped,
                status: None,
                running: false,
                tested: Vec::new(),
                tested_names: Vec::new(),
                picking: None,
                save_error: String::new(),
                serial: 0,
                report: Arc::default(),
            })
        });
        self.chain_render();
    }

    /// A `chain:` action.
    pub(super) fn chain_action(&self, cmd: &str) {
        let (verb, rest) = cmd.split_once(':').unwrap_or((cmd, ""));
        let row = rest.parse::<usize>().ok();
        match verb {
            "name" => {
                with_edit(|e| e.name = rest.to_owned());
            }
            "select" => self.start_select_mode(Pick::Add),
            "change" => {
                if let Some(i) = row.filter(|i| with_edit(|e| *i < e.hops.len()) == Some(true)) {
                    self.start_select_mode(Pick::Replace(i));
                }
            }
            "remove" => self.chain_edit_hops(|h| {
                if let Some(i) = row.filter(|i| *i < h.len()) {
                    h.remove(i);
                }
            }),
            "up" => self.chain_edit_hops(|h| {
                if let Some(i) = row.filter(|i| *i > 0 && *i < h.len()) {
                    h.swap(i - 1, i);
                }
            }),
            "down" => self.chain_edit_hops(|h| {
                if let Some(i) = row.filter(|i| i + 1 < h.len()) {
                    h.swap(i, i + 1);
                }
            }),
            "test" => self.chain_test(),
            "step_done" => self.chain_step_done(rest.parse().unwrap_or(0)),
            "ok" => self.chain_accept(),
            "cancel" => self.chain_close(),
            "json" => self.chain_json(),
            "pick_row" => {
                if let Some(i) = row {
                    self.select_pick_row(i);
                }
            }
            "escape" => {
                self.select_cancel();
            }
            _ => {}
        }
    }

    /// The hops' checks as `bindValidation` binds them: `hopsError`, then the dropped-hops warning.
    fn chain_hops_error(&self, ids: &[i64]) -> Option<String> {
        let db = self.db()?;
        let infos: Vec<Option<HopInfo>> = ids
            .iter()
            .map(|&id| db.profile(id).ok().flatten().map(|p| HopInfo::of(&p)))
            .collect();
        hops::hops_error(&infos)
    }

    /// The editor drawn from its state; hidden while Select mode picks a hop.
    fn chain_render(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let Some(db) = self.db() else { return };
        let snapshot = with_edit(|e| {
            (
                e.hops
                    .iter()
                    .map(|h| (h.id, h.step.clone()))
                    .collect::<Vec<_>>(),
                e.name.clone(),
                e.dropped,
                e.status.clone(),
                e.running,
                e.picking.is_some(),
                e.save_error.clone(),
            )
        });
        let Some((list, name, dropped, status, running, picking, save_error)) = snapshot else {
            ui.set_chain_open(false);
            return;
        };
        let names: std::collections::HashMap<i64, String> = db
            .groups()
            .unwrap_or_default()
            .into_iter()
            .map(|g| (g.id, g.name))
            .collect();
        let group_name = |gid: i64| names.get(&gid).cloned();
        let rows: Vec<crate::ChainHopRow> = db.with_endpoints(|endpoints| {
            list.iter()
                .map(|(id, step)| {
                    let p = db.profile(*id).ok().flatten();
                    // `ProxyItem::refresh_data`, or the step test's cell over the test result.
                    let mut row = match &p {
                        Some(p) => crate::ChainHopRow {
                            kind: throne_model::group_order::display_type(p).into(),
                            name: throne_model::subscription::display_name(&p.outbound).into(),
                            address: endpoints.display_effective_address(p, &group_name).into(),
                            traffic: if p.traffic_dl + p.traffic_up == 0 {
                                SharedString::new()
                            } else {
                                format!(
                                    "{}↑ {}↓",
                                    crate::data_view::readable_size(p.traffic_up),
                                    crate::data_view::readable_size(p.traffic_dl)
                                )
                                .into()
                            },
                            result: tr(&p.display_test_result()).into(),
                            result_tip: SharedString::new(),
                            result_role: SharedString::new(),
                        },
                        None => crate::ChainHopRow::default(),
                    };
                    if let Some(s) = step {
                        row.result = s.text.as_str().into();
                        row.result_tip = s.tip.as_str().into();
                        row.result_role = s.role.as_str().into();
                    }
                    row
                })
                .collect()
        });
        let ids: Vec<i64> = list.iter().map(|(id, _)| *id).collect();
        let (status, status_role) = status.unwrap_or_default();
        ui.set_chain_view(crate::ChainView {
            title: format!("{}: {name}", tr("Proxy Chain")).into(),
            name: name.into(),
            rows: ModelRc::new(VecModel::from(rows)),
            error: self.chain_hops_error(&ids).unwrap_or_default().into(),
            warning: hops::dropped_warning(dropped).unwrap_or_default().into(),
            status: status.into(),
            status_role: status_role.into(),
            testing: running,
            save_error: save_error.into(),
        });
        ui.set_chain_open(!picking);
    }

    /// Adding, removing, replacing and moving hops: `onHopsChanged` drops shown step results unless a test runs.
    fn chain_edit_hops(&self, f: impl FnOnce(&mut Vec<Hop>)) {
        with_edit(|e| {
            f(&mut e.hops);
            if !e.running && e.status.is_some() {
                clear_step_results(e);
            }
        });
        self.chain_render();
    }

    // ---- Select mode -----------------------------------------------------------------------------------------

    /// Whether the window is picking a hop for the chain editor (`select_mode`).
    pub(super) fn selecting(&self) -> bool {
        with_edit(|e| e.picking.is_some()).unwrap_or(false)
    }

    /// `start_select_mode`: the editor hides and the next pick in the profiles table goes to it.
    fn start_select_mode(&self, pick: Pick) {
        with_edit(|e| e.picking = Some(pick));
        self.chain_render();
        self.refresh_labels();
    }

    /// `finish_select_mode`: the editor shows again with the pick; -1 cancels.
    fn finish_select_mode(&self, profile_id: i64) {
        let Some(pick) = with_edit(|e| e.picking.take()).flatten() else {
            return;
        };
        let accepted = self.db().is_some_and(|db| {
            profile_id >= 0 && hops::accept_hop(db.profile(profile_id).ok().flatten().as_ref())
        });
        if accepted {
            // `AddProfileToListIfExist` / `ReplaceProfile` (the replaced row shows its own result again).
            self.chain_edit_hops(|h| match pick {
                Pick::Add => h.push(Hop {
                    id: profile_id,
                    step: None,
                }),
                Pick::Replace(i) => {
                    if let Some(hop) = h.get_mut(i) {
                        *hop = Hop {
                            id: profile_id,
                            step: None,
                        };
                    }
                }
            });
        } else {
            self.chain_render();
        }
        self.refresh_labels();
    }

    /// A double click on a profile row while selecting (`on_profilesTableView_doubleClicked`); false when not
    /// selecting, so the double click edits as usual.
    pub(super) fn select_pick_row(&self, row: usize) -> bool {
        if !self.selecting() {
            return false;
        }
        let id = self.view.borrow().profiles.get(row).map_or(-1, |p| p.id);
        self.finish_select_mode(id);
        true
    }

    /// Esc while selecting.
    pub(super) fn select_cancel(&self) -> bool {
        if !self.selecting() {
            return false;
        }
        self.finish_select_mode(-1);
        true
    }

    /// `profile_start`: while selecting, starting an existing profile picks it instead.
    pub(super) fn profile_start(&self, id: Option<i64>) {
        if self.selecting()
            && let Some(id) = id
            && self
                .db()
                .is_some_and(|db| db.profile(id).ok().flatten().is_some())
        {
            return self.finish_select_mode(id);
        }
        if let Some(id) = id {
            self.start(id);
        }
    }

    /// `refresh_status`'s Select mode: "Select *" in place of the running label, with how to pick.
    pub(super) fn select_status(&self, ui: &crate::MainWindow) {
        if self.selecting() {
            ui.set_running_label(format!("{} *", tr("Select")).into());
            ui.set_running_tip(
                tr("Double-click or press Enter to pick a profile; Esc to cancel.").into(),
            );
        } else {
            ui.set_running_tip(SharedString::new());
        }
    }

    // ---- The step test ---------------------------------------------------------------------------------------

    fn chain_set_status(&self, text: String, role: &str) {
        with_edit(|e| e.status = Some((text, role.to_owned())));
    }

    /// `on_test_hops_clicked`.
    fn chain_test(&self) {
        let Some((ids, running, gid)) = with_edit(|e| {
            (
                e.hops.iter().map(|h| h.id).collect::<Vec<_>>(),
                e.running,
                e.gid,
            )
        }) else {
            return;
        };
        if running {
            return;
        }
        if let Some(error) = self.chain_hops_error(&ids) {
            with_edit(clear_step_results);
            self.chain_set_status(error, "danger");
            return self.chain_render();
        }
        // `runChainStepTest` holds the test session: another test running refuses it.
        if self.view.borrow().test.is_some() {
            with_edit(clear_step_results);
            self.chain_set_status(
                tr("Another test is running; try again when it finishes."),
                "danger",
            );
            return self.chain_render();
        }
        let names: Vec<String> = self.db().map_or_else(Vec::new, |db| {
            ids.iter()
                .map(|&id| {
                    db.profile(id)
                        .ok()
                        .flatten()
                        .map(|p| throne_model::subscription::display_name(&p.outbound))
                        .unwrap_or_default()
                })
                .collect()
        });
        let Some((serial, slot)) = with_edit(|e| {
            for h in &mut e.hops {
                h.step = Some(StepRow {
                    text: tr("Testing…"),
                    tip: String::new(),
                    role: "muted".into(),
                });
            }
            e.running = true;
            e.tested = ids.clone();
            e.tested_names = names;
            e.serial += 1;
            e.status = Some((
                tr("Testing each hop on its own and through the hops above it…"),
                "muted".into(),
            ));
            (e.serial, e.report.clone())
        }) else {
            return;
        };
        self.chain_render();
        let (engine, db_path, weak) = (self.engine.clone(), self.db_path.clone(), self.ui.clone());
        self.rt.spawn(async move {
            let report = hops::run_step_test(&engine, &db_path, &ids, gid).await;
            if let Ok(mut s) = slot.lock() {
                *s = Some(report);
            }
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.invoke_action(format!("chain:step_done:{serial}").into());
            });
        });
    }

    /// The test's report back on the window: each hop's cell and the status line (`judgeSteps`).
    fn chain_step_done(&self, serial: u64) {
        let ids: Vec<i64> =
            with_edit(|e| e.hops.iter().map(|h| h.id).collect()).unwrap_or_default();
        with_edit(|e| {
            if e.serial != serial || !e.running {
                return;
            }
            e.running = false;
            let Some(report) = e.report.lock().ok().and_then(|mut s| s.take()) else {
                return;
            };
            if ids != e.tested {
                clear_step_results(e);
                e.status = Some((
                    tr("The hops changed during the test; test again."),
                    "muted".into(),
                ));
                return;
            }
            let verdict = hops::judge_steps(&report, &e.tested_names);
            for (hop, row) in e.hops.iter_mut().zip(verdict.rows) {
                hop.step = Some(row);
            }
            e.status = Some((verdict.status, verdict.status_role));
        });
        self.chain_render();
    }

    /// `~EditChain`: a test still running is stopped.
    fn chain_stop_test(&self) {
        if with_edit(|e| e.running) != Some(true) {
            return;
        }
        let engine = self.engine.clone();
        self.rt.spawn(async move {
            if let Some(client) = engine.client(std::time::Duration::from_secs(1)).await {
                let _ = client.stop_test(&throne_proto::EmptyReq {}).await;
            }
        });
    }

    // ---- OK, Cancel, Edit JSON -------------------------------------------------------------------------------

    fn chain_close(&self) {
        self.chain_stop_test();
        EDIT.with(|e| e.borrow_mut().take());
        if let Some(ui) = self.ui.upgrade() {
            ui.set_chain_open(false);
        }
    }

    /// The chain bean the editor holds: the stored one with its name and hops.
    fn chain_draft(e: &Edit) -> serde_json::Map<String, serde_json::Value> {
        let mut out = e.original.clone();
        out.insert("type".into(), "chain".into());
        out.insert("name".into(), e.name.clone().into());
        out.insert(
            "list".into(),
            e.hops.iter().map(|h| h.id).collect::<Vec<_>>().into(),
        );
        out
    }

    /// OK: `EditChain::onEnd` (the name, then the list stored) after the "Hops" checks, saved through
    /// `ApplyConfig`'s checks as the other editors save.
    fn chain_accept(&self) {
        use throne_model::diag::config::{ConfigInput, Refusal, apply};
        let Some(db) = self.db() else { return };
        let Some((profile_id, gid, draft, ids, name)) = with_edit(|e| {
            (
                e.profile_id,
                e.gid,
                Self::chain_draft(e),
                e.hops.iter().map(|h| h.id).collect::<Vec<_>>(),
                e.name.clone(),
            )
        }) else {
            return;
        };
        if self.chain_hops_error(&ids).is_some() {
            return self.chain_render();
        }
        if name.is_empty() {
            return self.message(tr("Name cannot be empty."));
        }
        // A new chain (New profile's Proxy Chain) is added to the group on OK.
        let fresh = || {
            let mut p = Profile::new(gid, throne_model::Outbound::from_json(draft.clone()));
            p.id = -1;
            p.profile_type = "chain".into();
            p
        };
        let found = if profile_id < 0 {
            Some(fresh())
        } else {
            db.profile(profile_id).ok().flatten()
        };
        let Some(mut profile) = found else {
            self.chain_close();
            return self.message("This profile was deleted while you were editing it.");
        };
        let env = throne_model::diag::validate::Env::from_settings(&crate::assemble::settings(&db));
        let hop = |id: i64| {
            db.profile(id)
                .ok()
                .flatten()
                .map(|p| p.profile_type.clone())
        };
        let input = ConfigInput::Outbound(draft);
        let result = throne_model::diag::validate::with_env(env, || apply(&profile, &input, &hop));
        let (outbound, warnings) = match result {
            Ok(r) => r,
            Err(Refusal::Status(_, _, message)) => {
                with_edit(|e| e.save_error = message);
                return self.chain_render();
            }
            Err(Refusal::NotPorted(what)) => {
                with_edit(|e| e.save_error = format!("{what} is not supported by throne-rs yet."));
                return self.chain_render();
            }
        };
        profile.outbound = outbound;
        let saved = if profile_id < 0 {
            db.insert_profile(&mut profile).map(|id| {
                let _ =
                    db.reposition_profiles(&[id], throne_model::group_order::SortInput::Membership);
            })
        } else {
            db.save_profile(&profile).map(|()| {
                let _ = db.reposition_profiles(
                    &[profile_id],
                    throne_model::group_order::SortInput::Config,
                );
            })
        };
        if let Err(e) = saved {
            with_edit(|ed| ed.save_error = e.to_string());
            return self.chain_render();
        }
        for w in warnings {
            self.log(format!("[{}] {w}", profile.name()));
        }
        self.chain_close();
        self.note_profile_edited(profile_id);
        self.reload_profiles();
    }

    /// "Edit JSON": what the editor holds, in the JSON editor.
    fn chain_json(&self) {
        let Some((id, draft)) = with_edit(|e| (e.profile_id, Self::chain_draft(e))) else {
            return;
        };
        let Some(p) = self.db().and_then(|db| db.profile(id).ok().flatten()) else {
            return;
        };
        self.chain_close();
        self.open_editor(&p);
        let Some(ui) = self.ui.upgrade() else { return };
        let json =
            serde_json::to_string_pretty(&serde_json::Value::Object(draft)).unwrap_or_default();
        let modes = crate::ui::Model::row_count(&ui.get_editor_modes());
        ui.set_editor_mode(modes as i32 - 1);
        ui.set_editor_text(json.clone().into());
        if let Some(e) = self.view.borrow_mut().editor.as_mut() {
            e.json = json;
        }
    }
}

/// `clearStepResults`: every hop shows its own result again and the status line hides.
fn clear_step_results(e: &mut Edit) {
    for h in &mut e.hops {
        h.step = None;
    }
    e.status = None;
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn draft_keeps_unknown_keys() {
        let original = json!({"type": "chain", "name": "old", "list": [1, 2], "extra": 5});
        let e = Edit {
            profile_id: 3,
            gid: 0,
            original: original.as_object().unwrap().clone(),
            name: "new".into(),
            hops: vec![Hop { id: 2, step: None }, Hop { id: 1, step: None }],
            dropped: 0,
            status: None,
            running: false,
            tested: Vec::new(),
            tested_names: Vec::new(),
            picking: None,
            save_error: String::new(),
            serial: 0,
            report: Arc::default(),
        };
        assert_eq!(
            serde_json::Value::Object(Ctx::chain_draft(&e)),
            json!({"type": "chain", "name": "new", "list": [2, 1], "extra": 5})
        );
        assert_eq!(chain_name(original.as_object().unwrap()), "old");
        assert_eq!(chain_list(original.as_object().unwrap()), [1, 2]);
    }
}
