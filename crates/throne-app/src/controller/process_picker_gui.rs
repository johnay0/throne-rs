//! The window's side of the process picker (`ProcessPicker::Pick` from the rule editor's "Choose app",
//! `ProcessPicker::ChooseProgram` from Route Lookup's Pick): the sources read off the UI thread (`reload`), the
//! rows, selection, search and scope, a typed path in place of Browse, and the answer handed back. Pure parts
//! are in `crate::process_picker`.

use std::cell::RefCell;
use std::sync::Mutex;

use crate::ui::{ModelRc, SharedString, VecModel};

use super::Ctx;
use crate::PickerRow;
use crate::i18n::tr;
use crate::process_picker::{self as pp, Match, Program};

/// Who asked.
#[derive(Clone, PartialEq)]
enum Target {
    /// A rule's process condition: several programs, as its match.
    Rule(String),
    /// Route Lookup's Process field: one program.
    Lookup,
}

struct Picker {
    target: Target,
    programs: Vec<Program>,
    /// The programs shown, by index into `programs`.
    shown: Vec<usize>,
    /// Selected programs, by index into `programs`.
    selected: Vec<usize>,
    /// `generation`: an older reload's answer is dropped.
    generation: u64,
}

thread_local! {
    static PICKER: RefCell<Option<Picker>> = const { RefCell::new(None) };
}

/// A reload's answer: its generation, the programs and the problem to show.
static ANSWER: Mutex<Option<(u64, Vec<Program>, String)>> = Mutex::new(None);

fn now() -> i64 {
    super::now()
}

impl Picker {
    fn choose_one(&self) -> bool {
        self.target == Target::Lookup
    }

    fn kind(&self) -> Match {
        match &self.target {
            Target::Rule(attr) => Match::of_attr(attr),
            Target::Lookup => Match::Path,
        }
    }

    fn chosen(&self) -> Vec<&Program> {
        let mut rows = self.selected.clone();
        rows.sort_unstable();
        rows.iter().filter_map(|&i| self.programs.get(i)).collect()
    }
}

impl Ctx {
    /// `pp:` actions.
    pub(super) fn process_picker_action(&self, cmd: &str) {
        let Some(ui) = self.ui.upgrade() else { return };
        let (verb, rest) = cmd.split_once(':').unwrap_or((cmd, ""));
        match verb {
            "open" | "open_lookup" => {
                let target = if verb == "open" {
                    Target::Rule(rest.to_owned())
                } else {
                    Target::Lookup
                };
                let one = target == Target::Lookup;
                PICKER.set(Some(Picker {
                    target,
                    programs: Vec::new(),
                    shown: Vec::new(),
                    selected: Vec::new(),
                    generation: 0,
                }));
                ui.set_pp_search(SharedString::new());
                ui.set_pp_scope(0);
                ui.set_pp_typed(SharedString::new());
                ui.set_pp_title(
                    if one {
                        tr("Choose a Program")
                    } else {
                        tr("Add Programs")
                    }
                    .into(),
                );
                ui.set_pp_ok_text(if one { tr("Choose") } else { tr("Add") }.into());
                self.pp_reload();
            }
            "refresh" => self.pp_reload(),
            "loaded" => {
                let Some((generation, programs, problem)) = ANSWER.lock().expect("picker").take()
                else {
                    return;
                };
                let stale = PICKER.with_borrow_mut(|p| {
                    let Some(p) = p.as_mut().filter(|p| p.generation == generation) else {
                        return true;
                    };
                    let chosen: Vec<String> =
                        p.chosen().iter().map(|c| pp::chosen_program(c)).collect();
                    p.programs = pp::keep_browsed(&p.programs, programs);
                    p.selected = (0..p.programs.len())
                        .filter(|&i| chosen.contains(&pp::chosen_program(&p.programs[i])))
                        .collect();
                    false
                });
                if !stale {
                    ui.set_pp_loading(false);
                    ui.set_pp_status(problem.into());
                }
            }
            "search" | "scope" => {}
            "toggle" | "pick" => {
                let Ok(row) = rest.parse::<usize>() else {
                    return;
                };
                let accept = PICKER.with_borrow_mut(|p| {
                    let Some(p) = p.as_mut() else { return false };
                    let Some(&i) = p.shown.get(row) else {
                        return false;
                    };
                    if p.choose_one() || verb == "pick" {
                        p.selected = vec![i];
                    } else if let Some(at) = p.selected.iter().position(|&s| s == i) {
                        p.selected.remove(at);
                    } else {
                        p.selected.push(i);
                    }
                    verb == "pick"
                });
                if accept {
                    return self.process_picker_action("ok");
                }
            }
            // `browse`: the typed file, added first and selected.
            "browse" => {
                let typed = ui.get_pp_typed().to_string();
                if typed.trim().is_empty() {
                    return;
                }
                let program = pp::typed_program(&typed);
                PICKER.with_borrow_mut(|p| {
                    let Some(p) = p.as_mut() else { return };
                    let at = match p.programs.iter().position(|x| x.path == program.path) {
                        Some(at) => {
                            p.programs[at].browsed = true;
                            p.programs[at].note = program.note.clone();
                            at
                        }
                        None => {
                            p.programs.insert(0, program);
                            for s in &mut p.selected {
                                *s += 1;
                            }
                            0
                        }
                    };
                    if p.choose_one() {
                        p.selected = vec![at];
                    } else if !p.selected.contains(&at) {
                        p.selected.push(at);
                    }
                });
                ui.set_pp_typed(SharedString::new());
                ui.set_pp_search(SharedString::new());
            }
            "ok" => {
                let answer = PICKER.with_borrow(|p| {
                    let p = p.as_ref()?;
                    let chosen = p.chosen();
                    Some(match &p.target {
                        Target::Lookup => (
                            p.target.clone(),
                            chosen
                                .first()
                                .map(|c| pp::chosen_program(c))
                                .unwrap_or_default(),
                        ),
                        Target::Rule(_) => {
                            (p.target.clone(), pp::values(&chosen, p.kind()).join("\n"))
                        }
                    })
                });
                let Some((target, value)) = answer else {
                    return;
                };
                if value.is_empty() {
                    return;
                }
                self.pp_close();
                match target {
                    Target::Lookup => ui.set_rt_process(value.into()),
                    Target::Rule(attr) => {
                        self.route_editor_action(&format!("pick_values:{attr}:{value}"))
                    }
                }
                return;
            }
            "cancel" => return self.pp_close(),
            _ => return,
        }
        self.pp_render();
    }

    fn pp_close(&self) {
        PICKER.set(None);
        if let Some(ui) = self.ui.upgrade() {
            ui.set_pp_title(SharedString::new());
        }
    }

    /// `reload`: the connections, the core's process list and the app statistics, read off the UI thread.
    fn pp_reload(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let Some(generation) = PICKER.with_borrow_mut(|p| {
            p.as_mut().map(|p| {
                p.generation += 1;
                p.generation
            })
        }) else {
            return;
        };
        ui.set_pp_loading(true);
        ui.set_pp_status(tr("Looking for programs…").into());
        let programs = self.programs_future();
        let weak = self.ui.clone();
        self.rt.spawn(async move {
            let (programs, problem) = programs.await;
            *ANSWER.lock().expect("picker") = Some((generation, programs, problem));
            let _ = weak.upgrade_in_event_loop(|ui| ui.invoke_action("pp:loaded".into()));
        });
        self.pp_render();
    }

    /// `processPickerCollect`: the connections read now, the running programs and the app statistics read off the
    /// window's thread; the programs and the problem to show. The completers' catalog loads the same way.
    pub(super) fn programs_future(
        &self,
    ) -> impl std::future::Future<Output = (Vec<Program>, String)> + Send + 'static {
        let (_, conns) = self.engine.connections();
        let mut sources = pp::Sources::default();
        for c in conns {
            if c.closed_at_ms == 0 {
                sources.active.push((c.process, c.process_path));
            } else {
                sources
                    .closed
                    .push((c.process, c.process_path, c.closed_at_ms / 1000));
            }
        }
        let (engine, stats) = (
            self.engine.clone(),
            self.db_path.with_file_name("throne_stats.db"),
        );
        async move {
            let mut problem = String::new();
            match engine
                .client(throne_engine::supervisor::CONNECT_TIMEOUT)
                .await
            {
                None => {
                    problem = tr("The core is not connected, so running programs are not listed.")
                }
                Some(client) => match client.list_processes(&throne_proto::EmptyReq {}).await {
                    Err(_) => {
                        problem = tr("The core did not answer, so running programs are not listed.")
                    }
                    Ok(reply) => {
                        if !reply.error().is_empty() {
                            problem = tr("Some programs could not be listed: %1")
                                .replace("%1", reply.error());
                        }
                        sources.processes = reply
                            .processes
                            .iter()
                            .map(|p| {
                                (
                                    p.name().to_owned(),
                                    p.path().to_owned(),
                                    p.service().to_owned(),
                                )
                            })
                            .collect();
                    }
                },
            }
            let programs = tokio::task::spawn_blocking(move || {
                sources.app_meta = throne_db::stats::StatsDb::open(&stats)
                    .and_then(|db| db.app_meta_seen())
                    .unwrap_or_default();
                pp::collect(&sources, now())
            })
            .await
            .unwrap_or_default();
            (programs, problem)
        }
    }

    /// The rows, the summary and OK.
    fn pp_render(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let (search, everything) = (ui.get_pp_search(), ui.get_pp_scope() == 1);
        let t = now();
        let view = PICKER.with_borrow_mut(|p| {
            let p = p.as_mut()?;
            p.shown = pp::filter(&p.programs, everything, &search);
            let rows: Vec<PickerRow> = p
                .shown
                .iter()
                .map(|&i| {
                    let prog = &p.programs[i];
                    PickerRow {
                        name: prog.name.clone().into(),
                        status: pp::status(prog, t).into(),
                        path: prog.path.clone().into(),
                        tip: if prog.path.is_empty() {
                            tr("The core could not read where this program is.")
                        } else {
                            prog.path.clone()
                        }
                        .into(),
                        selected: p.selected.contains(&i),
                    }
                })
                .collect();
            let chosen = p.chosen();
            let summary = pp::summary(&chosen, p.kind(), p.choose_one());
            let ok = if p.choose_one() {
                !chosen.is_empty()
            } else {
                !pp::values(&chosen, p.kind()).is_empty()
            };
            Some((rows, summary, ok))
        });
        let Some((rows, summary, ok)) = view else {
            return;
        };
        ui.set_pp_rows(ModelRc::new(VecModel::from(rows)));
        ui.set_pp_summary(summary.into());
        ui.set_pp_ok_enabled(ok);
    }
}
