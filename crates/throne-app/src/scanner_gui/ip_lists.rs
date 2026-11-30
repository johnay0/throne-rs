//! `DialogIpLists` and `DialogEditIpList`.

use std::collections::HashMap;
use std::rc::Rc;

use crate::ui::{ModelRc, SharedString, VecModel};
use throne_model::scanner::{
    IpList, IpListEntry, ListRole, SourceKind, format_entry, parse_ip_list_text,
};

use super::texts::{self, arg, count};
use super::{Done, Env, State};
use crate::IpListRow;
use crate::i18n::tr;
use crate::scanner::{HttpFetcher, ImportOutcome};

/// A row's height in the list (`ip_lists.slint`), and what an error line adds: a drag maps its offset to
/// a row with these.
pub const ROW_HEIGHT: f32 = 46.0;
pub const ERROR_HEIGHT: f32 = 18.0;

fn row_height(list: &IpList) -> f32 {
    ROW_HEIGHT
        + if list.last_error.is_empty() {
            0.0
        } else {
            ERROR_HEIGHT
        }
}

#[derive(Default)]
pub struct ListsState {
    /// The lists the rows show, in order.
    shown: Vec<IpList>,
    /// `pendingSelectId`.
    pending_select: Option<i64>,
    importing: bool,
}

/// The open Edit IP List dialog.
pub struct EditState {
    list: IpList,
    is_new: bool,
    scan_owned: bool,
    missing: bool,
    fetched: Vec<IpListEntry>,
    has_fetch: bool,
    fetched_kind: SourceKind,
    fetched_source: String,
    fetched_rejected: usize,
    fetched_samples: Vec<String>,
    editor_total: i64,
    editor_from_db: bool,
    editor_truncated: bool,
    /// The text last put in the editor, for `document()->isModified()`.
    editor_loaded: String,
    fetching: bool,
    accept_after_fetch: bool,
    generation: u64,
    summary: String,
    summary_error: bool,
}

/// What an import from files did.
pub struct ImportReport {
    created: usize,
    imported: i64,
    last_id: Option<i64>,
    problems: Vec<String>,
}

pub fn action(st: &State, env: &Env, name: &str) {
    let (verb, rest) = name.split_once(':').unwrap_or((name, ""));
    let id = rest.parse::<i64>().ok();
    match verb {
        "ipl_open" => open(st, env, None),
        "ipl_open_for" => open(st, env, id.filter(|i| *i >= 0)),
        "ipl_close" => {
            env.ui.set_ipl_open(false);
            st.0.borrow_mut().lists.shown.clear();
        }
        "ipl_new" => open_edit(st, env, None, SourceKind::Manual, ""),
        "ipl_from_text" => {
            let text = arboard::Clipboard::new()
                .and_then(|mut c| c.get_text())
                .unwrap_or_default();
            open_edit(st, env, None, SourceKind::Manual, &text);
        }
        "ipl_from_url" => open_edit(st, env, None, SourceKind::Url, ""),
        "ipl_from_file" => {
            if st.0.borrow().lists.importing {
                return;
            }
            env.prompt(
                "ipl_import",
                &tr("Import IP lists"),
                &format!("{}\n{}", tr("File path"), tr("One per line")),
                "",
                true,
            );
        }
        "ipl_add_defaults" => {
            let created = env
                .db()
                .and_then(|db| db.ensure_all_default_ip_lists().ok())
                .unwrap_or(0);
            if created == 0 {
                env.message(
                    &tr("IP Lists"),
                    &tr("Every default list is already present."),
                );
                return;
            }
            st.lists_changed(env);
        }
        "ipl_refresh" => {
            if let Some(id) = id {
                st.updater(env).refresh(id, None);
                render(st, env);
            }
        }
        "ipl_edit" => {
            if let Some(id) = id {
                open_edit(st, env, Some(id), SourceKind::Manual, "");
            }
        }
        "ipl_delete" => {
            if let Some(id) = id {
                delete(st, env, id);
            }
        }
        "ipl_delete_confirmed" => {
            if let (Some(id), Some(db)) = (id, env.db()) {
                // Detach before deleting, or a scan started meanwhile would adopt this result list.
                let _ = db.detach_ip_list(id);
                let _ = db.delete_ip_list(id, true);
                st.lists_changed(env);
                render(st, env);
            }
        }
        "ipl_duplicate" => {
            let Some(list) = selected(st, env) else {
                return;
            };
            let suggested = arg("%1 copy", &[&list.name]);
            env.prompt(
                &format!("ipl_duplicate:{}", list.id),
                &tr("Duplicate IP list"),
                &tr("Name of the copy:"),
                &suggested,
                false,
            );
        }
        "ipl_export" => {
            let Some(list) = selected(st, env) else {
                return;
            };
            let file = texts::safe_file_name(&list.name, "ip-list");
            let path = super::home_dir().join(format!("{file}.txt"));
            env.prompt(
                &format!("ipl_export:{}", list.id),
                &tr("Export IP list"),
                &tr("File path"),
                &path.to_string_lossy(),
                false,
            );
        }
        "ipl_drag" | "ipl_drop" => {
            let Some((row, dy)) = rest.split_once(':') else {
                return;
            };
            let (Ok(row), Ok(dy)) = (row.parse::<usize>(), dy.parse::<f32>()) else {
                return;
            };
            let target = {
                let inner = st.0.borrow();
                let heights: Vec<f32> = inner.lists.shown.iter().map(row_height).collect();
                drop_target(&heights, row, dy)
            };
            if verb == "ipl_drag" {
                env.ui.set_ipl_drop_row(target.map_or(-1, |t| t as i32));
            } else {
                env.ui.set_ipl_drop_row(-1);
                if let Some(to) = target {
                    move_list(st, env, row, to);
                }
            }
        }
        // Screenshots (`THRONE_GUI_ACTION`).
        "ipl_select" if cfg!(debug_assertions) => {
            env.ui.set_ipl_current(rest.parse::<i32>().unwrap_or(-1));
        }
        "ipl_check_auto_update" => st.updater(env).check_auto_update(),
        "ipl_e_kind" => {
            update_controls(st, env);
            update_summary(st, env);
        }
        "ipl_e_url" | "ipl_e_entries" => {
            update_controls(st, env);
            let weak = crate::ui::ComponentHandle::as_weak(env.ui);
            st.0.borrow().summary_timer.start(
                crate::ui::TimerMode::SingleShot,
                std::time::Duration::from_millis(400),
                move || {
                    if let Some(ui) = weak.upgrade() {
                        ui.invoke_action("ipl_e_summary".into());
                    }
                },
            );
        }
        "ipl_e_auto" | "ipl_e_interval" => update_controls(st, env),
        "ipl_e_summary" => update_summary(st, env),
        "ipl_e_fetch" => start_fetch(st, env, false),
        "ipl_e_ok" => accept(st, env, false),
        "ipl_e_ok_dropping" => accept(st, env, true),
        "ipl_e_cancel" => close_edit(st, env),
        _ => {}
    }
}

/// `MainWindow::showIpListsDialog`.
fn open(st: &State, env: &Env, select: Option<i64>) {
    env.ui.set_ipl_drop_row(-1);
    if !env.ui.get_ipl_open() {
        env.ui.set_ipl_current(-1);
        env.ui.set_ipl_open(true);
    }
    st.0.borrow_mut().lists.pending_select = select;
    render(st, env);
}

/// `DialogIpLists::reloadLists`: the rows, the selection kept by id.
pub fn render(st: &State, env: &Env) {
    if !env.ui.get_ipl_open() {
        return;
    }
    let Some(db) = env.db() else { return };
    let fresh = db.ip_lists(false).unwrap_or_default();
    let scan_names: HashMap<i64, String> = if fresh.iter().any(|l| l.role == ListRole::ScanResult) {
        db.ip_scans()
            .unwrap_or_default()
            .into_iter()
            .map(|s| (s.id, s.name))
            .collect()
    } else {
        HashMap::new()
    };
    let updater = st.updater(env);
    let now = crate::scanner::now_secs();
    let mut top = 0.0;
    let rows: Vec<IpListRow> = fresh
        .iter()
        .map(|l| {
            let row_top = top;
            top += row_height(l);
            let owner = if l.role == ListRole::ScanResult {
                scan_names
                    .get(&l.related_test_id)
                    .map(String::as_str)
                    .unwrap_or("")
            } else {
                ""
            };
            IpListRow {
                id: l.id as i32,
                name: l.name.as_str().into(),
                subtitle: texts::list_subtitle(l, owner, now).into(),
                error: texts::list_error(l).into(),
                tooltip: texts::list_tooltip(l).into(),
                refreshing: updater.is_refreshing(l.id),
                can_refresh: texts::can_refresh(l),
                user: l.role == ListRole::User,
                top: row_top,
            }
        })
        .collect();
    let mut inner = st.0.borrow_mut();
    let current = usize::try_from(env.ui.get_ipl_current()).ok();
    let previous = current.and_then(|c| inner.lists.shown.get(c)).map(|l| l.id);
    let pending = inner.lists.pending_select.take();
    let index = pending
        .or(previous)
        .and_then(|id| fresh.iter().position(|l| l.id == id))
        .map_or(-1, |i| i as i32);
    env.ui
        .set_ipl_rows(ModelRc::from(Rc::new(VecModel::from(rows))));
    if pending.is_some() && index >= 0 {
        // `selectList` scrolls the row into view, once the list has laid out its new rows.
        env.ui.set_ipl_current(-1);
        let weak = crate::ui::ComponentHandle::as_weak(env.ui);
        crate::ui::Timer::single_shot(std::time::Duration::from_millis(50), move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_ipl_current(index);
            }
        });
    } else {
        env.ui.set_ipl_current(index);
    }
    env.ui.set_ipl_importing(inner.lists.importing);
    inner.lists.shown = fresh;
}

/// A running scan changes its result list on every chunk: the rows follow once a second at most.
pub fn scan_changed(st: &State, env: &Env) {
    if !env.ui.get_ipl_open() {
        return;
    }
    let inner = st.0.borrow();
    if inner.lists_timer.running() {
        return;
    }
    let weak = crate::ui::ComponentHandle::as_weak(env.ui);
    inner.lists_timer.start(
        crate::ui::TimerMode::SingleShot,
        std::time::Duration::from_secs(1),
        move || {
            if let Some(ui) = weak.upgrade() {
                ui.invoke_action("scan_lists_changed".into());
            }
        },
    );
}

fn selected(st: &State, env: &Env) -> Option<IpList> {
    let current = usize::try_from(env.ui.get_ipl_current()).ok()?;
    st.0.borrow().lists.shown.get(current).cloned()
}

/// The row a row dragged by `dy` pixels lands on (the one under its moved middle); `None` when it stays.
pub fn drop_target(heights: &[f32], from: usize, dy: f32) -> Option<usize> {
    if from >= heights.len() {
        return None;
    }
    let top: f32 = heights[..from].iter().sum();
    let middle = top + heights[from] / 2.0 + dy;
    let mut row = 0;
    let mut y = 0.0;
    for (i, h) in heights.iter().enumerate() {
        if middle >= y {
            row = i;
        }
        y += h;
    }
    (row != from).then_some(row)
}

/// `DialogIpLists::moveList`.
fn move_list(st: &State, env: &Env, from: usize, to: usize) {
    let ids = {
        let mut inner = st.0.borrow_mut();
        let shown = &mut inner.lists.shown;
        if from >= shown.len() || to >= shown.len() || from == to {
            return;
        }
        let list = shown.remove(from);
        inner.lists.pending_select = Some(list.id);
        inner.lists.shown.insert(to, list);
        inner.lists.shown.iter().map(|l| l.id).collect::<Vec<_>>()
    };
    if let Some(db) = env.db() {
        let _ = db.update_ip_lists_order(&ids);
    }
    render(st, env);
    st.lists_changed(env);
}

/// `DialogIpLists::deleteList`: refused while it refreshes or a running scan writes to it.
fn delete(st: &State, env: &Env, id: i64) {
    let title = tr("Delete IP list");
    let Some(db) = env.db() else { return };
    let Some(list) = db.ip_list_header(id).ok().flatten() else {
        return;
    };
    if st.updater(env).is_refreshing(id) {
        return env.message(
            &title,
            &arg(
                "\"%1\" is being refreshed. Delete it when the refresh has finished.",
                &[&list.name],
            ),
        );
    }
    let mut question = arg("Delete the IP list \"%1\"?", &[&list.name]);
    let mut target_of = Vec::new();
    for scan in db.ip_scans().unwrap_or_default() {
        if scan.base_list_id == id {
            target_of.push(scan.name.clone());
        }
        if list.role != ListRole::ScanResult || scan.id != list.related_test_id {
            continue;
        }
        if env.scanner.is_some_and(|m| m.is_running(scan.id)) {
            return env.message(
                &title,
                &arg(
                    "Scan \"%1\" is running and stores its results in this list. Pause it first.",
                    &[&scan.name],
                ),
            );
        }
        question += "\n\n";
        question += &arg(
            "It holds the results of scan \"%1\", which creates a new result list the next time it runs.",
            &[&scan.name],
        );
    }
    if !target_of.is_empty() {
        question += "\n\n";
        question += &arg(
            "These scans use it as their targets: %1",
            &[&target_of.join(", ")],
        );
    }
    env.confirm(&title, &question, &format!("ipl_delete_confirmed:{id}"));
}

/// The prompts this dialog asked for; false for another one's.
pub fn prompt_accepted(st: &State, env: &Env, kind: &str, text: &str) -> bool {
    let (verb, rest) = kind.split_once(':').unwrap_or((kind, ""));
    let id = rest.parse::<i64>().unwrap_or(-1);
    match verb {
        "ipl_duplicate" => {
            let Some(db) = env.db() else { return true };
            let name = match text.trim() {
                "" => db
                    .ip_list_header(id)
                    .ok()
                    .flatten()
                    .map(|l| arg("%1 copy", &[&l.name]))
                    .unwrap_or_default(),
                t => t.to_owned(),
            };
            match db.copy_ip_list_as_user_list(id, &name).ok().flatten() {
                Some(copy) => {
                    st.0.borrow_mut().lists.pending_select = Some(copy.id);
                    render(st, env);
                    st.lists_changed(env);
                }
                None => env.message(&tr("Duplicate IP list"), &tr("Failed to copy the IP list.")),
            }
        }
        "ipl_export" => {
            if text.trim().is_empty() {
                return true;
            }
            let title = tr("Export IP list");
            let path = super::expand_path(text);
            let entries = env
                .db()
                .and_then(|db| db.ip_list_entries(id, 0, None).ok())
                .unwrap_or_default();
            let mut out = String::with_capacity(entries.len() * 20);
            for e in &entries {
                out += &format_entry(e);
                out.push('\n');
            }
            let shown = path.display().to_string();
            match super::save_file(&path, out.as_bytes()) {
                Ok(()) => env.message(
                    &title,
                    &count(
                        "Exported %Ln entries to:\n%1",
                        entries.len() as i64,
                        &[&shown],
                    ),
                ),
                Err(_) => env.message(&title, &arg("Cannot write to: %1", &[&shown])),
            }
        }
        "ipl_import" => import_files(st, env, text),
        _ => return false,
    }
    true
}

/// `DialogIpLists::importFromFiles`: one list per file, on a thread.
fn import_files(st: &State, env: &Env, text: &str) {
    let paths: Vec<std::path::PathBuf> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(super::expand_path)
        .collect();
    if paths.is_empty() || st.0.borrow().lists.importing {
        return;
    }
    st.0.borrow_mut().lists.importing = true;
    env.ui.set_ipl_importing(true);
    let db_path = env.db_path.to_path_buf();
    st.spawn(env, move || Done::Imported(import_worker(&db_path, &paths)));
}

/// `ipListsUtf8Bytes`: UTF-16 with a byte order mark becomes UTF-8.
fn utf8_bytes(bytes: Vec<u8>) -> Vec<u8> {
    let decode = |le: bool| {
        let (pairs, _) = bytes[2..].as_chunks::<2>();
        let units: Vec<u16> = pairs
            .iter()
            .map(|&c| {
                if le {
                    u16::from_le_bytes(c)
                } else {
                    u16::from_be_bytes(c)
                }
            })
            .collect();
        String::from_utf16(&units).ok().map(String::into_bytes)
    };
    let converted = match bytes.get(..2) {
        Some([0xFF, 0xFE]) => decode(true),
        Some([0xFE, 0xFF]) => decode(false),
        _ => None,
    };
    converted.unwrap_or(bytes)
}

fn import_worker(db_path: &std::path::Path, paths: &[std::path::PathBuf]) -> ImportReport {
    use std::io::Read;
    let mut report = ImportReport {
        created: 0,
        imported: 0,
        last_id: None,
        problems: Vec::new(),
    };
    let Ok(db) = throne_db::Database::open(db_path) else {
        return report;
    };
    let mut taken: Vec<String> = db
        .ip_lists(true)
        .unwrap_or_default()
        .into_iter()
        .map(|l| l.name)
        .collect();
    for path in paths {
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        let Ok(file) = std::fs::File::open(path) else {
            report
                .problems
                .push(arg("%1: cannot be opened", &[&file_name]));
            continue;
        };
        let too_large = arg("%1: larger than 50 MB, skipped", &[&file_name]);
        if file.metadata().map_or(0, |m| m.len()) > texts::MAX_IMPORT_FILE {
            report.problems.push(too_large);
            continue;
        }
        // Bounded: a pipe or device reports size 0 and may never end.
        let mut raw = Vec::new();
        if file
            .take(texts::MAX_IMPORT_FILE + 1)
            .read_to_end(&mut raw)
            .is_err()
        {
            report
                .problems
                .push(arg("%1: cannot be opened", &[&file_name]));
            continue;
        }
        if raw.len() as u64 > texts::MAX_IMPORT_FILE {
            report.problems.push(too_large);
            continue;
        }
        let outcome = crate::scanner::parse_import_bytes(&utf8_bytes(raw));
        if !outcome.error.is_empty() {
            report
                .problems
                .push(format!("{file_name}: {}", outcome.error));
            continue;
        }
        if outcome.entries.is_empty() {
            report
                .problems
                .push(arg("%1: no addresses found", &[&file_name]));
            continue;
        }
        // `QFileInfo::completeBaseName`.
        let base = match file_name.rfind('.') {
            Some(dot) if dot > 0 => file_name[..dot].to_owned(),
            _ => file_name.clone(),
        };
        let mut list = IpList {
            name: texts::unique_name(&base, &taken),
            entry_count: outcome.entries.len() as i64,
            entries: outcome.entries,
            entries_loaded: true,
            ..IpList::default()
        };
        if db.add_ip_list(&mut list).is_err() {
            report
                .problems
                .push(arg("%1: could not be stored", &[&file_name]));
            continue;
        }
        taken.push(list.name.clone());
        report.created += 1;
        report.imported += list.entry_count;
        report.last_id = Some(list.id);
        if outcome.rejected > 0 {
            let mut problem = count(
                "%1: %Ln unreadable entries skipped",
                outcome.rejected as i64,
                &[&file_name],
            );
            if !outcome.samples.is_empty() {
                problem += &format!(" ({})", outcome.samples.join(", "));
            }
            report.problems.push(problem);
        }
    }
    report
}

pub fn imported(st: &State, env: &Env, report: ImportReport) {
    {
        let mut inner = st.0.borrow_mut();
        inner.lists.importing = false;
        if report.last_id.is_some() {
            inner.lists.pending_select = report.last_id;
        }
    }
    env.ui.set_ipl_importing(false);
    if report.created > 0 {
        st.lists_changed(env);
    }
    render(st, env);
    let title = tr("Import IP lists");
    if report.created == 0 {
        return env.message(
            &title,
            &format!(
                "{}\n{}",
                tr("Nothing could be imported:"),
                texts::problems_text(&report.problems)
            ),
        );
    }
    let mut summary = format!(
        "{} {}",
        count("Imported %Ln list(s)", report.created as i64, &[]),
        count("with %Ln entries.", report.imported, &[])
    );
    if !report.problems.is_empty() {
        summary += "\n\n";
        summary += &texts::problems_text(&report.problems);
    }
    env.message(&title, &summary);
}

// ---------------------------------------------------------------- Edit IP List

fn kind_of(env: &Env) -> SourceKind {
    if env.ui.get_ipe_kind() == 1 {
        SourceKind::Url
    } else {
        SourceKind::Manual
    }
}

/// `currentSource`.
fn current_source(env: &Env) -> String {
    match kind_of(env) {
        SourceKind::Url => env.ui.get_ipe_url().trim().to_owned(),
        SourceKind::Manual => String::new(),
    }
}

impl EditState {
    fn fetch_matches(&self, kind: SourceKind, source: &str) -> bool {
        self.has_fetch && self.fetched_kind == kind && self.fetched_source == source
    }

    fn title(&self) -> String {
        if self.is_new {
            tr("New IP List")
        } else if self.scan_owned {
            tr("IP List")
        } else {
            tr("Edit IP List")
        }
    }
}

/// `DialogEditIpList`'s constructor: a new list of `kind` (prefilled for a manual one), or list `id`.
fn open_edit(st: &State, env: &Env, id: Option<i64>, kind: SourceKind, prefill: &str) {
    let mut edit = EditState {
        list: IpList::default(),
        is_new: true,
        scan_owned: false,
        missing: false,
        fetched: Vec::new(),
        has_fetch: false,
        fetched_kind: SourceKind::Manual,
        fetched_source: String::new(),
        fetched_rejected: 0,
        fetched_samples: Vec::new(),
        editor_total: 0,
        editor_from_db: false,
        editor_truncated: false,
        editor_loaded: String::new(),
        fetching: false,
        accept_after_fetch: false,
        generation: 0,
        summary: String::new(),
        summary_error: false,
    };
    let ui = env.ui;
    ui.set_ipe_name(SharedString::new());
    ui.set_ipe_url(SharedString::new());
    ui.set_ipe_entries(SharedString::new());
    let mut managed_note = String::new();
    match id {
        None => {
            ui.set_ipe_kind(kind as i32);
            ui.set_ipe_auto_update(edit.list.auto_update);
            ui.set_ipe_interval(
                edit.list
                    .update_interval
                    .max(texts::MIN_INTERVAL)
                    .to_string()
                    .into(),
            );
            if kind == SourceKind::Manual && !prefill.is_empty() {
                ui.set_ipe_entries(prefill.into());
            }
        }
        Some(id) => {
            let db = env.db();
            let header = db
                .as_ref()
                .and_then(|db| db.ip_lists(true).ok())
                .and_then(|lists| lists.into_iter().find(|l| l.id == id));
            edit.is_new = false;
            match header {
                None => {
                    edit.missing = true;
                    edit.summary = tr("This list no longer exists.");
                    edit.summary_error = true;
                    ui.set_ipe_kind(0);
                }
                Some(list) => {
                    edit.scan_owned = list.role != ListRole::User;
                    ui.set_ipe_name(list.name.as_str().into());
                    ui.set_ipe_kind(list.source_kind as i32);
                    if list.source_kind == SourceKind::Url {
                        ui.set_ipe_url(list.source.as_str().into());
                    }
                    ui.set_ipe_auto_update(list.auto_update);
                    ui.set_ipe_interval(
                        list.update_interval
                            .max(texts::MIN_INTERVAL)
                            .to_string()
                            .into(),
                    );
                    let total = list.entry_count;
                    let preview = total > texts::EDITABLE_ENTRIES;
                    let entries = db
                        .as_ref()
                        .and_then(|db| {
                            db.ip_list_entries(id, 0, preview.then_some(texts::PREVIEW_ENTRIES))
                                .ok()
                        })
                        .unwrap_or_default();
                    show_entries(&mut edit, env, &entries, total, true);
                    if edit.scan_owned {
                        let owner = db
                            .as_ref()
                            .and_then(|db| db.ip_scan(list.related_test_id).ok().flatten())
                            .map(|s| s.name)
                            .unwrap_or_default();
                        managed_note = if owner.is_empty() {
                            tr("Managed by a scan that no longer exists.")
                        } else {
                            arg("Managed by scan %1", &[&owner])
                        };
                    }
                    edit.list = list;
                }
            }
        }
    }
    let missing = edit.missing;
    st.0.borrow_mut().edit = Some(edit);
    let mut view = ui.get_ipe_view();
    view.managed_note = managed_note.into();
    view.interval_placeholder = IpList::default().update_interval.to_string().into();
    ui.set_ipe_view(view);
    ui.set_ipe_open(true);
    update_controls(st, env);
    if !missing {
        update_summary(st, env);
    }
}

/// `showEntries`: the whole list, or the first 1000 of a list too long to edit.
fn show_entries(
    edit: &mut EditState,
    env: &Env,
    entries: &[IpListEntry],
    total: i64,
    from_db: bool,
) {
    let preview = total > texts::EDITABLE_ENTRIES;
    let shown = if preview {
        entries.len().min(texts::PREVIEW_ENTRIES)
    } else {
        entries.len()
    };
    let text = entries[..shown]
        .iter()
        .map(format_entry)
        .collect::<Vec<_>>()
        .join("\n");
    env.ui.set_ipe_entries(text.as_str().into());
    edit.editor_loaded = text;
    edit.editor_total = total;
    edit.editor_truncated = preview;
    edit.editor_from_db = from_db;
}

/// `updateControls`, and the fields' problems (`Validation::Form`).
fn update_controls(st: &State, env: &Env) {
    let inner = st.0.borrow();
    let Some(edit) = inner.edit.as_ref() else {
        return;
    };
    let ui = env.ui;
    let kind = kind_of(env);
    let remote = kind != SourceKind::Manual;
    let editable = !edit.scan_owned && !edit.missing;
    let inputs_enabled = editable && !edit.fetching;
    let mut view = ui.get_ipe_view();
    view.title = edit.title().into();
    view.name_placeholder = texts::default_list_name(&current_source(env)).into();
    view.editable = editable;
    view.inputs_enabled = inputs_enabled;
    view.fetch_enabled = !edit.fetching;
    view.fetch_text = if edit.fetching {
        tr("Fetching…")
    } else {
        tr("Fetch now")
    }
    .into();
    view.entries_read_only = !editable || remote || edit.editor_truncated;
    view.ok_enabled = !edit.fetching && !edit.missing;
    view.close_only = edit.scan_owned;
    view.url_error = if kind == SourceKind::Url && editable {
        texts::url_error(&ui.get_ipe_url())
    } else {
        String::new()
    }
    .into();
    view.interval_error = if remote && editable && ui.get_ipe_auto_update() {
        texts::interval_error(&ui.get_ipe_interval())
    } else {
        String::new()
    }
    .into();
    view.summary = edit.summary.as_str().into();
    view.summary_error = edit.summary_error;
    ui.set_ipe_view(view);
}

fn set_summary(st: &State, env: &Env, text: String, error: bool) {
    if let Some(edit) = st.0.borrow_mut().edit.as_mut() {
        edit.summary = text;
        edit.summary_error = error;
    }
    let mut view = env.ui.get_ipe_view();
    let inner = st.0.borrow();
    if let Some(edit) = inner.edit.as_ref() {
        view.summary = edit.summary.as_str().into();
        view.summary_error = edit.summary_error;
    }
    env.ui.set_ipe_view(view);
}

/// `updateSummary`.
fn update_summary(st: &State, env: &Env) {
    let (text, error) = {
        let inner = st.0.borrow();
        let Some(edit) = inner.edit.as_ref() else {
            return;
        };
        if edit.missing || edit.fetching {
            return;
        }
        let kind = kind_of(env);
        let source = current_source(env);
        if !edit.scan_owned && kind == SourceKind::Manual && !edit.editor_truncated {
            texts::manual_summary(&env.ui.get_ipe_entries())
        } else if kind != SourceKind::Manual && edit.fetch_matches(kind, &source) {
            let mut parts = vec![count("Fetched %Ln entries", edit.fetched.len() as i64, &[])];
            if edit.editor_truncated {
                parts.push(count(
                    "showing the first %Ln",
                    texts::PREVIEW_ENTRIES as i64,
                    &[],
                ));
            }
            if edit.fetched_rejected > 0 {
                parts.push(texts::rejected_text(
                    edit.fetched_rejected,
                    &edit.fetched_samples,
                ));
            }
            (parts.join(" · "), false)
        } else {
            let source_changed = edit.is_new
                || kind != edit.list.source_kind
                || (kind != SourceKind::Manual && source != edit.list.source);
            if kind != SourceKind::Manual && source_changed && !edit.scan_owned {
                (
                    tr("The entries are fetched when you press Fetch now or OK."),
                    false,
                )
            } else {
                let mut parts = vec![count("%Ln entries", edit.editor_total, &[])];
                if edit.editor_truncated {
                    parts.push(count(
                        "showing the first %Ln",
                        texts::PREVIEW_ENTRIES as i64,
                        &[],
                    ));
                }
                let mut error = false;
                if edit.list.is_remote() && kind != SourceKind::Manual {
                    if edit.list.last_update > 0 {
                        parts.push(arg(
                            "updated %1",
                            &[&texts::display_time(edit.list.last_update)],
                        ));
                    }
                    if !edit.list.last_error.is_empty() {
                        parts.push(arg("last update failed: %1", &[&edit.list.last_error]));
                        error = true;
                    }
                }
                (parts.join(" · "), error)
            }
        }
    };
    set_summary(st, env, text, error);
}

/// `startFetch`: the URL's entries, on a thread; `then_accept` saves once they are in.
fn start_fetch(st: &State, env: &Env, then_accept: bool) {
    let kind = kind_of(env);
    let source = current_source(env);
    let generation = {
        let mut inner = st.0.borrow_mut();
        let Some(edit) = inner.edit.as_mut() else {
            return;
        };
        if edit.fetching || kind == SourceKind::Manual {
            return;
        }
        let error = texts::url_error(&source);
        if !error.is_empty() {
            let title = edit.title();
            drop(inner);
            if then_accept {
                env.message(&title, &error);
            }
            set_summary(st, env, error, true);
            return;
        }
        edit.fetching = true;
        edit.accept_after_fetch = then_accept;
        edit.generation += 1;
        edit.generation
    };
    update_controls(st, env);
    set_summary(st, env, tr("Fetching…"), false);
    let db_path = env.db_path.to_path_buf();
    st.spawn(env, move || {
        let outcome = crate::scanner::fetch_entries(kind, &source, &HttpFetcher { db_path });
        Done::Fetched {
            generation,
            kind,
            source,
            outcome,
        }
    });
}

/// `onFetched`.
pub fn fetched(
    st: &State,
    env: &Env,
    generation: u64,
    kind: SourceKind,
    source: &str,
    outcome: ImportOutcome,
) {
    let (then_accept, title) = {
        let mut inner = st.0.borrow_mut();
        let Some(edit) = inner.edit.as_mut() else {
            return;
        };
        if edit.generation != generation || !edit.fetching {
            return;
        }
        edit.fetching = false;
        let then_accept = std::mem::take(&mut edit.accept_after_fetch);
        (then_accept, edit.title())
    };
    if !outcome.error.is_empty() {
        update_controls(st, env);
        set_summary(st, env, arg("Fetch failed: %1", &[&outcome.error]), true);
        if then_accept {
            env.message(
                &title,
                &arg("Could not fetch the list:\n%1", &[&outcome.error]),
            );
        }
        return;
    }
    {
        let mut inner = st.0.borrow_mut();
        let Some(edit) = inner.edit.as_mut() else {
            return;
        };
        edit.fetched_rejected = outcome.rejected;
        edit.fetched_samples = outcome.samples;
        edit.fetched_kind = kind;
        edit.fetched_source = source.to_owned();
        edit.has_fetch = true;
        let total = outcome.entries.len() as i64;
        show_entries(edit, env, &outcome.entries, total, false);
        edit.fetched = outcome.entries;
    }
    update_controls(st, env);
    update_summary(st, env);
    let matches =
        st.0.borrow()
            .edit
            .as_ref()
            .is_some_and(|e| e.fetch_matches(kind_of(env), &current_source(env)));
    if then_accept && matches {
        accept(st, env, false);
    }
}

/// `DialogEditIpList::accept`: `confirmed` once the user agreed to drop unreadable lines.
fn accept(st: &State, env: &Env, confirmed: bool) {
    let ui = env.ui;
    let (scan_owned, missing, fetching, is_new, list_id, title) = {
        let inner = st.0.borrow();
        let Some(edit) = inner.edit.as_ref() else {
            return;
        };
        (
            edit.scan_owned,
            edit.missing,
            edit.fetching,
            edit.is_new,
            edit.list.id,
            edit.title(),
        )
    };
    if scan_owned || missing {
        return close_edit(st, env);
    }
    if fetching {
        return;
    }
    let kind = kind_of(env);
    let remote = kind != SourceKind::Manual;
    // `validateAll`: the problems are already shown under their fields.
    if kind == SourceKind::Url && !texts::url_error(&ui.get_ipe_url()).is_empty() {
        update_controls(st, env);
        return;
    }
    if remote && ui.get_ipe_auto_update() && texts::parse_interval(&ui.get_ipe_interval()).is_none()
    {
        update_controls(st, env);
        return;
    }
    let source = if remote {
        current_source(env)
    } else {
        String::new()
    };
    let auto_update = remote && ui.get_ipe_auto_update();
    let interval = texts::parse_interval(&ui.get_ipe_interval());
    if !is_new && st.updater(env).is_refreshing(list_id) {
        return env.message(
            &title,
            &tr("This list is being refreshed. Save again when the refresh has finished."),
        );
    }

    let mut inner = st.0.borrow_mut();
    let Some(edit) = inner.edit.as_mut() else {
        return;
    };
    let source_changed = is_new || kind != edit.list.source_kind || source != edit.list.source;
    let mut entries = Vec::new();
    let mut write_entries = false;
    let mut from_fetch = false;
    if !remote {
        if !edit.editor_truncated {
            let text = ui.get_ipe_entries();
            if is_new || !edit.editor_from_db || text.as_str() != edit.editor_loaded {
                let parsed = parse_ip_list_text(text.as_bytes(), 0);
                if parsed.rejected > 0 && !confirmed {
                    drop(inner);
                    return env.confirm(
                        &title,
                        &texts::drop_question(parsed.rejected, &parsed.samples),
                        "ipl_e_ok_dropping",
                    );
                }
                entries = parsed.entries;
                write_entries = true;
            }
        } else if !edit.editor_from_db && edit.has_fetch {
            entries = edit.fetched.clone();
            write_entries = true;
        }
    } else if edit.fetch_matches(kind, &source) {
        entries = edit.fetched.clone();
        write_entries = true;
        from_fetch = true;
    } else if source_changed {
        drop(inner);
        return start_fetch(st, env, true);
    }

    let mut candidate = edit.list.clone();
    let typed = ui.get_ipe_name().trim().to_owned();
    candidate.name = if typed.is_empty() {
        texts::default_list_name(&current_source(env))
    } else {
        typed
    };
    if source_changed {
        candidate.last_update = 0;
    }
    candidate.source_kind = kind;
    candidate.source = source;
    candidate.auto_update = auto_update;
    if let Some(minutes) = interval {
        candidate.update_interval = minutes;
    }
    if from_fetch {
        candidate.last_update = crate::scanner::now_secs();
        candidate.last_error.clear();
    }
    if !remote {
        candidate.last_error.clear();
    }
    drop(inner);

    let Some(db) = env.db() else { return };
    let stored = if is_new {
        candidate.entry_count = entries.len() as i64;
        candidate.entries = entries;
        candidate.entries_loaded = true;
        db.add_ip_list(&mut candidate).is_ok()
    } else {
        db.save_ip_list_header(&candidate).unwrap_or(false)
            && (!write_entries
                || db
                    .replace_ip_list_entries(candidate.id, &entries)
                    .unwrap_or(false))
    };
    if !stored {
        return env.message(&title, &tr("Failed to store the IP list."));
    }
    st.0.borrow_mut().lists.pending_select = Some(candidate.id);
    close_edit(st, env);
    render(st, env);
    st.lists_changed(env);
}

fn close_edit(st: &State, env: &Env) {
    {
        let mut inner = st.0.borrow_mut();
        inner.edit = None;
        inner.summary_timer.stop();
    }
    env.ui.set_ipe_open(false);
    env.ui.set_ipe_entries(SharedString::new());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drop_targets() {
        let heights = [46.0, 64.0, 46.0, 46.0];
        assert_eq!(drop_target(&heights, 0, 10.0), None);
        assert_eq!(drop_target(&heights, 0, 60.0), Some(1));
        assert_eq!(drop_target(&heights, 0, 130.0), Some(2));
        assert_eq!(drop_target(&heights, 0, 1000.0), Some(3));
        assert_eq!(drop_target(&heights, 3, -50.0), Some(2));
        assert_eq!(drop_target(&heights, 3, -1000.0), Some(0));
        assert_eq!(drop_target(&heights, 1, -20.0), None);
        assert_eq!(drop_target(&heights, 9, 0.0), None);
    }

    #[test]
    fn utf16_import() {
        let mut bytes = vec![0xFF, 0xFE];
        for u in "10.0.0.1\n".encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        assert_eq!(utf8_bytes(bytes), b"10.0.0.1\n");
        assert_eq!(utf8_bytes(b"1.2.3.4".to_vec()), b"1.2.3.4");
    }

    #[test]
    fn imports_files() {
        let dir = std::env::temp_dir().join(format!("throne-ipl-import-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("throne.db");
        throne_db::Database::open(&db_path).unwrap();
        std::fs::write(dir.join("mine.txt"), "10.0.0.1\n10.0.0.0/30\nbad-line\n").unwrap();
        std::fs::write(dir.join("empty.txt"), "\n").unwrap();
        let report = import_worker(
            &db_path,
            &[
                dir.join("mine.txt"),
                dir.join("empty.txt"),
                dir.join("missing.txt"),
                dir.join("mine.txt"),
            ],
        );
        assert_eq!(report.created, 2);
        assert_eq!(report.imported, 4);
        assert!(report.problems.iter().any(|p| p.starts_with("empty.txt: ")));
        assert!(
            report
                .problems
                .contains(&"missing.txt: cannot be opened".to_owned())
        );
        assert!(
            report
                .problems
                .iter()
                .any(|p| p.starts_with("mine.txt: 1 unreadable entries skipped"))
        );
        let db = throne_db::Database::open(&db_path).unwrap();
        let names: Vec<String> = db
            .ip_lists(false)
            .unwrap()
            .into_iter()
            .map(|l| l.name)
            .collect();
        assert!(names.contains(&"mine".to_owned()));
        assert!(names.contains(&"mine (2)".to_owned()));
        // Windows keeps an open database file from being removed.
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
