//! 1.4.5's IP Lists, Edit IP List and Scan Instance dialogs (`src/ui/scanner/{dialog_ip_lists,
//! dialog_edit_ip_list,dialog_scan_instance,IpListItem,IpEntriesModel,ScannerUi}.cpp`) as overlays of the
//! main window, on top of the scanner engine (`crate::scanner`).
//!
//! The controller forwards the window actions starting with `ipl_` or `scan_` (and the scanner's
//! `scan_changed` / `scan_lists_changed`) to [`State::action`] with an [`Env`]. Slow work (fetching a URL,
//! importing files) runs on a thread that leaves its result in a slot and posts `ipl_done`.

mod ip_lists;
mod scan_instance;
mod texts;

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use crate::ui::ComponentHandle;
use throne_db::Database;
use throne_model::Profile;

use crate::MainWindow;
use crate::scanner::{HttpFetcher, IpListUpdater, ScanManager};

/// What the dialogs need from the controller for one action.
pub struct Env<'a> {
    pub ui: &'a MainWindow,
    pub db_path: &'a Path,
    pub scanner: Option<&'a ScanManager>,
    /// The profiles table's selected row (the Profile menu's "Find resolvers").
    pub current_profile: Option<Profile>,
    /// The profile the open per-type form edits (its "Find resolvers" row).
    pub form_profile: Option<i64>,
    /// A profile was saved: the restart notice and the profiles table.
    pub profile_saved: &'a dyn Fn(i64),
}

impl Env<'_> {
    fn db(&self) -> Option<Database> {
        Database::open(self.db_path).ok()
    }

    /// A message box with its title (both already translated).
    fn message(&self, title: &str, text: &str) {
        self.ui.set_message(format!("{title}\n\n{text}").into());
    }

    /// `QMessageBox::question`: Yes runs `action`.
    fn confirm(&self, title: &str, text: &str, action: &str) {
        self.ui.set_confirm_action(action.into());
        self.ui
            .set_confirm_text(format!("{title}\n\n{text}").into());
    }

    /// A text asked for; OK posts `ipl_prompt_ok` and `kind` says what it was for.
    fn prompt(&self, kind: &str, title: &str, label: &str, text: &str, multiline: bool) {
        self.ui.set_sgp_title(title.into());
        self.ui.set_sgp_label(label.into());
        self.ui.set_sgp_text(text.into());
        self.ui.set_sgp_multiline(multiline);
        self.ui.set_sgp_kind(kind.into());
    }
}

/// Work finished on a thread.
enum Done {
    Fetched {
        generation: u64,
        kind: throne_model::scanner::SourceKind,
        source: String,
        outcome: crate::scanner::ImportOutcome,
    },
    Imported(ip_lists::ImportReport),
}

/// UI-thread state of the three dialogs; clones share it.
#[derive(Default, Clone)]
pub struct State(Rc<RefCell<Inner>>);

#[derive(Default)]
struct Inner {
    /// `IpListUpdater`, made on first use.
    updater: Option<IpListUpdater>,
    lists: ip_lists::ListsState,
    edit: Option<ip_lists::EditState>,
    scan: Option<scan_instance::ScanState>,
    done: Arc<Mutex<Vec<Done>>>,
    /// `DialogEditIpList::summaryTimer`.
    summary_timer: crate::ui::Timer,
    /// The IP Lists dialog's reload while scans write their results (once a second at most).
    lists_timer: crate::ui::Timer,
    /// The Scan Instance dialog's results reload (`resultsReload`).
    results_timer: crate::ui::Timer,
    copied_timer: crate::ui::Timer,
}

impl State {
    /// The updater; its notices reach the window as `scan_lists_changed`.
    fn updater(&self, env: &Env) -> IpListUpdater {
        let mut inner = self.0.borrow_mut();
        inner
            .updater
            .get_or_insert_with(|| {
                let weak = env.ui.as_weak();
                IpListUpdater::new(
                    env.db_path.to_path_buf(),
                    Arc::new(HttpFetcher {
                        db_path: env.db_path.to_path_buf(),
                    }),
                    Arc::new(move |_| {
                        let _ = weak.upgrade_in_event_loop(|ui| {
                            ui.invoke_action("scan_lists_changed".into());
                        });
                    }),
                )
            })
            .clone()
    }

    /// `IpListUpdater::NotifyListsChanged`.
    fn lists_changed(&self, env: &Env) {
        self.updater(env).notify_lists_changed();
    }

    /// One window action (`ipl_*`, `scan_*`).
    pub fn action(&self, env: &Env, name: &str) {
        match name {
            "scan_changed" => {
                scan_instance::scan_changed(self, env);
                ip_lists::scan_changed(self, env);
            }
            "scan_lists_changed" => {
                ip_lists::render(self, env);
                scan_instance::lists_changed(self, env);
            }
            "ipl_done" => self.drain_done(env),
            "ipl_prompt_ok" => {
                let kind = env.ui.get_sgp_kind().to_string();
                let text = env.ui.get_sgp_text().to_string();
                env.ui.set_sgp_kind("".into());
                if !ip_lists::prompt_accepted(self, env, &kind, &text) {
                    scan_instance::prompt_accepted(self, env, &kind, &text);
                }
            }
            // Screenshots (`THRONE_GUI_ACTION`): `ipl_set:<field>:<value>`, `|` for a line break.
            set if cfg!(debug_assertions) && set.starts_with("ipl_set:") => {
                if let Some((field, value)) = set["ipl_set:".len()..].split_once(':') {
                    debug_set(env, field, &value.replace('|', "\n"));
                }
            }
            n if n.starts_with("ipl_") => ip_lists::action(self, env, n),
            n if n.starts_with("scan_") => scan_instance::action(self, env, n),
            _ => {}
        }
    }

    fn drain_done(&self, env: &Env) {
        let done = {
            let inner = self.0.borrow();
            let mut slot = inner.done.lock().expect("scanner_gui slot");
            std::mem::take(&mut *slot)
        };
        for d in done {
            match d {
                Done::Fetched {
                    generation,
                    kind,
                    source,
                    outcome,
                } => ip_lists::fetched(self, env, generation, kind, &source, outcome),
                Done::Imported(report) => ip_lists::imported(self, env, report),
            }
        }
    }

    /// Runs `work` on a thread; its result arrives as `ipl_done`.
    fn spawn(&self, env: &Env, work: impl FnOnce() -> Done + Send + 'static) {
        let slot = self.0.borrow().done.clone();
        let weak = env.ui.as_weak();
        std::thread::spawn(move || {
            let done = work();
            slot.lock().expect("scanner_gui slot").push(done);
            let _ = weak.upgrade_in_event_loop(|ui| ui.invoke_action("ipl_done".into()));
        });
    }
}

/// Fills a field as if typed (debug builds).
fn debug_set(env: &Env, field: &str, value: &str) {
    let ui = env.ui;
    match field {
        "name" => ui.set_ipe_name(value.into()),
        "kind" => ui.set_ipe_kind(value.parse().unwrap_or(0)),
        "url" => ui.set_ipe_url(value.into()),
        "auto" => ui.set_ipe_auto_update(value == "1"),
        "interval" => ui.set_ipe_interval(value.into()),
        "entries" => ui.set_ipe_entries(value.into()),
        "prompt" => ui.set_sgp_text(value.into()),
        "stop" => ui.set_si_stop_after(value.into()),
        "conc" => ui.set_si_concurrency(value.into()),
        "base" => ui.set_si_base_index(value.parse().unwrap_or(0)),
        "profile_row" => ui.invoke_action(format!("table:select:{value}").into()),
        _ => {}
    }
}

/// The home directory, where the file paths start (`QDir::homePath()`).
fn home_dir() -> std::path::PathBuf {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map(std::path::PathBuf::from)
        .unwrap_or_default()
}

/// A typed path: `~/` is the home directory.
pub(crate) fn expand_path(text: &str) -> std::path::PathBuf {
    let t = text.trim();
    match t.strip_prefix("~/") {
        Some(rest) => home_dir().join(rest),
        None => std::path::PathBuf::from(t),
    }
}

/// `QSaveFile`: the whole text or nothing.
fn save_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp-throne");
    let tmp = std::path::PathBuf::from(tmp);
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

fn set_clipboard(text: String) -> Result<(), String> {
    arboard::Clipboard::new()
        .and_then(|mut c| c.set_text(text))
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        let dir = std::env::temp_dir().join(format!("throne-scangui-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("out.txt");
        save_file(&file, b"1.2.3.4\n").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"1.2.3.4\n");
        assert!(save_file(&dir.join("missing/out.txt"), b"x").is_err());
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(expand_path(" /a/b "), std::path::PathBuf::from("/a/b"));
        assert!(expand_path("~/x.txt").ends_with("x.txt"));
    }
}
