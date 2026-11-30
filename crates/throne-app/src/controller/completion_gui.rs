//! The completers' window side (`ProcessCompletionModel`'s shared `processCatalog`): the programs, loaded in the
//! background when a program completer is focused and kept for 30 s (`processCatalogRequest`), each source's items
//! built from them, and the Slint global `Completions` answering the `CompleterEdit` fields. The lists and the
//! filter are `crate::completer`.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::time::{Duration, Instant};

use slint::{ComponentHandle, ModelRc, VecModel};

use super::Ctx;
use crate::completer::{self, Source};
use crate::process_picker::Program;
use crate::{CompletionRow, Completions, MainWindow};

/// `processCatalogRequest`'s 30 s.
const CATALOG_AGE: Duration = Duration::from_secs(30);

#[derive(Default)]
struct Catalog {
    programs: Vec<Program>,
    loaded: Option<Instant>,
    loading: bool,
    /// The group editor's profile names (`proxyNameList`).
    group_proxies: Rc<Vec<String>>,
    /// Each source's items, built from `programs` when first asked for.
    items: HashMap<&'static str, Rc<Vec<String>>>,
}

thread_local! {
    static CATALOG: RefCell<Catalog> = RefCell::new(Catalog::default());
}

fn key(source: Source) -> &'static str {
    match source {
        Source::RuleSet => "rule_set",
        Source::ProcessName => "process_name",
        Source::ProcessPath => "process_path",
        Source::Process => "process",
        Source::Quick => "quick",
        Source::GroupProxies => "group_proxies",
    }
}

fn items(source: Source) -> Rc<Vec<String>> {
    CATALOG.with_borrow_mut(|c| {
        if source == Source::GroupProxies {
            return c.group_proxies.clone();
        }
        if let Some(items) = c.items.get(key(source)) {
            return items.clone();
        }
        let built = Rc::new(completer::items(&completer::layout(source), &c.programs));
        c.items.insert(key(source), built.clone());
        built
    })
}

/// `Completions.matches`: the items of `source` containing `query`, each shown in at most `chars` characters.
fn matches(source: &str, query: &str, chars: i32) -> ModelRc<CompletionRow> {
    let Some(source) = Source::parse(source) else {
        return ModelRc::default();
    };
    let items = items(source);
    let max = usize::try_from(chars).unwrap_or(0).max(20);
    let rows: Vec<CompletionRow> = completer::filter(&items, query)
        .into_iter()
        .map(|text| CompletionRow {
            text: text.into(),
            shown: completer::elide_middle(text, max).into(),
        })
        .collect();
    ModelRc::new(VecModel::from(rows))
}

fn bump(ui: &MainWindow) {
    let g = ui.global::<Completions>();
    g.set_revision(g.get_revision().wrapping_add(1));
}

/// Answers the `Completions` global.
pub(super) fn install(ui: &MainWindow, ctx: Ctx) {
    let g = ui.global::<Completions>();
    g.on_matches(|source, query, _revision, chars| matches(&source, &query, chars));
    g.on_wanted(move |source| {
        if Source::parse(&source).is_some_and(Source::wants_programs) {
            ctx.completion_programs();
        }
    });
}

impl Ctx {
    /// `processCatalogRequest`: loads the programs unless loading or loaded less than 30 s ago.
    fn completion_programs(&self) {
        let start = CATALOG.with_borrow_mut(|c| {
            if c.loading || c.loaded.is_some_and(|t| t.elapsed() < CATALOG_AGE) {
                return false;
            }
            c.loading = true;
            true
        });
        if !start {
            return;
        }
        let programs = self.programs_future();
        let weak = self.ui.clone();
        self.rt.spawn(async move {
            let (programs, _) = programs.await;
            let _ = weak.upgrade_in_event_loop(move |ui| {
                let changed = CATALOG.with_borrow_mut(|c| {
                    c.loading = false;
                    c.loaded = Some(Instant::now());
                    let changed = c.programs != programs;
                    if changed {
                        c.programs = programs;
                        c.items.clear();
                    }
                    changed
                });
                if changed {
                    bump(&ui);
                }
            });
        });
    }

    /// Debug builds' `completion_demo:<source>:<text>`: the fields of that source show the text typed and their list
    /// (the programs loaded first when the source lists them).
    pub(super) fn completion_demo(&self, rest: &str) {
        let Some(ui) = self.ui.upgrade() else { return };
        let (source, text) = rest.split_once(':').unwrap_or((rest, ""));
        if Source::parse(source).is_some_and(Source::wants_programs) {
            self.completion_programs();
        }
        let g = ui.global::<Completions>();
        g.set_debug_source(source.into());
        g.set_debug_text(text.into());
        g.set_debug_serial(g.get_debug_serial() + 1);
    }

    /// Debug builds' `completion_key:<down|up|return|escape>`: the key pressed and released in the window, as typed.
    pub(super) fn completion_key(&self, name: &str) {
        use slint::platform::{Key, WindowEvent};
        let Some(ui) = self.ui.upgrade() else { return };
        let key = match name {
            "down" => Key::DownArrow,
            "up" => Key::UpArrow,
            "return" => Key::Return,
            "escape" => Key::Escape,
            _ => return,
        };
        let text = slint::SharedString::from(key);
        ui.window()
            .dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
        ui.window()
            .dispatch_event(WindowEvent::KeyReleased { text });
    }

    /// The group editor's Front and Landing Proxy offer these names.
    pub(super) fn completion_group_proxies(&self, names: Vec<String>) {
        CATALOG.with_borrow_mut(|c| c.group_proxies = Rc::new(names));
        if let Some(ui) = self.ui.upgrade() {
            bump(&ui);
        }
    }
}
