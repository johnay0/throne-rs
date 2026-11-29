//! `DialogScanInstance` with what it uses of `ScannerUi` (`FindResolvers`, `ConfirmStartOver`, `StartScan`,
//! `Watch`) and `IpEntriesModel`.

use std::rc::Rc;

use slint::{Model, ModelRc, SharedString, VecModel};
use throne_model::scanner::scan::ScanConfig;
use throne_model::scanner::{IpListEntry, IpScan, ListRole, ScanKind, format_entry, profiles};

use super::texts::{self, arg, count};
use super::{Env, State};
use crate::i18n::tr;
use crate::scanner::{StartMode, row_state, status_line};
use crate::{ScanResultRow, ScanView};

/// The open dialog.
pub struct ScanState {
    id: i64,
    scan: IpScan,
    config: ScanConfig,
    dirty: bool,
    /// The list ids behind the base list combo's rows; -1 for "Select an IP list…".
    base_ids: Vec<i64>,
    /// The loaded results, in the list's own order, and which of them are selected.
    results: Vec<IpListEntry>,
    selected: Vec<bool>,
    /// The results index of each shown row.
    order: Vec<usize>,
    /// The row a shift-click extends from (a results index).
    anchor: Option<usize>,
    /// The sorted column and direction; `None` for the list's order (best first).
    sort: Option<(i32, bool)>,
    rows: Rc<VecModel<ScanResultRow>>,
    result_count: i64,
    loaded_list_id: i64,
    loaded_count: i64,
    log: Vec<String>,
    copied: String,
    /// What the last refresh saw, to reload the results when it changes.
    seen: (bool, i64, i64, i64, i64),
}

pub fn action(st: &State, env: &Env, name: &str) {
    let (verb, rest) = name.split_once(':').unwrap_or((name, ""));
    match verb {
        "scan_find_resolvers" => {
            let id = env.current_profile.as_ref().map_or(-1, |p| p.id);
            find_resolvers(st, env, id);
        }
        "scan_form_find" => find_resolvers(st, env, env.form_profile.unwrap_or(-1)),
        "scan_refresh_menu" => env.ui.set_scan_find_available(
            env.scanner.is_some()
                && env
                    .current_profile
                    .as_ref()
                    .is_some_and(profiles::is_dns_tunnel_base),
        ),
        "scan_open" => {
            if let Ok(id) = rest.parse() {
                open(st, env, id);
            }
        }
        "scan_dirty" => {
            if let Some(scan) = st.0.borrow_mut().scan.as_mut() {
                scan.dirty = true;
            }
            refresh_run(st, env);
        }
        "scan_close" => close(st, env, false),
        "scan_close_discard" => close(st, env, true),
        "scan_manage_lists" => {
            let index = env.ui.get_si_base_index();
            let id = st.0.borrow().scan.as_ref().map_or(-1, |s| {
                usize::try_from(index)
                    .ok()
                    .and_then(|i| s.base_ids.get(i).copied())
                    .unwrap_or(-1)
            });
            super::ip_lists::action(st, env, &format!("ipl_open_for:{id}"));
        }
        "scan_start_over" => start_from_beginning(st, env),
        "scan_start_confirmed" => start(st, env, StartMode::FromInitial),
        "scan_rescan" => {
            if save_if_dirty(st, env) {
                start(st, env, StartMode::RescanResults);
            }
        }
        "scan_pause" => pause(st, env),
        "scan_reload_results" => reload_results(st, env, false),
        "scan_sort" => {
            if let Ok(column) = rest.parse::<i32>() {
                sort(st, env, column);
            }
        }
        "scan_click" => {
            let mut parts = rest.split(':');
            let row = parts.next().and_then(|r| r.parse::<usize>().ok());
            let ctrl = parts.next() == Some("1");
            let shift = parts.next() == Some("1");
            if let Some(row) = row {
                click(st, row, ctrl, shift);
            }
        }
        "scan_copy" => copy(st, env),
        "scan_export" => {
            let Some((name, has)) = with_scan(st, |s| (s.scan.name.clone(), has_results(s))) else {
                return;
            };
            if !has {
                return;
            }
            let file = texts::safe_file_name(&name, "");
            let path = super::home_dir().join(format!("{file}.txt"));
            env.prompt(
                "scan_export",
                &tr("Export results"),
                &tr("File path"),
                &path.to_string_lossy(),
                false,
            );
        }
        "scan_save_as_list" => {
            let Some((name, has)) = with_scan(st, |s| (s.scan.name.clone(), has_results(s))) else {
                return;
            };
            if has {
                env.prompt(
                    "scan_save_as_list",
                    &tr("Save as IP list"),
                    &tr("Name of the new IP list:"),
                    &arg("%1 results", &[&name]),
                    false,
                );
            }
        }
        "scan_remove_selected" => remove_selected(st, env),
        "scan_use_as_resolvers" => use_as_resolvers(st, env),
        "scan_copied_clear" => {
            if let Some(scan) = st.0.borrow_mut().scan.as_mut() {
                scan.copied.clear();
            }
            refresh_run(st, env);
        }
        _ => {}
    }
}

fn with_scan<T>(st: &State, f: impl FnOnce(&ScanState) -> T) -> Option<T> {
    st.0.borrow().scan.as_ref().map(f)
}

fn has_results(s: &ScanState) -> bool {
    s.result_count > 0 && !s.results.is_empty()
}

fn running(env: &Env, id: i64) -> bool {
    env.scanner.is_some_and(|m| m.is_running(id))
}

/// `ScannerUi::FindResolvers`: the profile's newest resolver scan, or a new one, in the dialog.
fn find_resolvers(st: &State, env: &Env, profile_id: i64) {
    let Some(manager) = env.scanner else { return };
    match manager.find_resolvers_scan(profile_id) {
        Ok(id) => open(st, env, id),
        Err(e) => env.message(&tr("Find resolvers"), &e),
    }
}

/// `DialogScanInstance::Open`: one scan at a time; another one's edits are saved first.
fn open(st: &State, env: &Env, id: i64) {
    let current = with_scan(st, |s| s.id);
    if current == Some(id) {
        return refresh_run(st, env);
    }
    if current.is_some() {
        let _ = save(st, env);
        close(st, env, true);
    }
    let Some(db) = env.db() else { return };
    let Some(scan) = db
        .ip_scan(id)
        .ok()
        .flatten()
        .filter(|s| s.kind == ScanKind::Resolver)
    else {
        return;
    };
    let state = ScanState {
        id,
        config: scan.config.clone(),
        scan,
        dirty: false,
        base_ids: Vec::new(),
        results: Vec::new(),
        selected: Vec::new(),
        order: Vec::new(),
        anchor: None,
        sort: None,
        rows: Rc::new(VecModel::default()),
        result_count: 0,
        loaded_list_id: -1,
        loaded_count: -1,
        log: Vec::new(),
        copied: String::new(),
        seen: (false, 0, -1, 0, 0),
    };
    env.ui.set_si_rows(ModelRc::from(
        state.rows.clone() as Rc<dyn Model<Data = ScanResultRow>>
    ));
    st.0.borrow_mut().scan = Some(state);
    load_form(st, env);
    // `ScannerUi::Watch`: the data view leaves a scan a window shows to it.
    if let Some(m) = env.scanner {
        m.set_watched(id, true);
    }
    env.ui.set_si_open(true);
    reload_row(st, env);
    reload_results(st, env, true);
    refresh_run(st, env);
}

/// `loadForm`.
fn load_form(st: &State, env: &Env) {
    let (base, stop, conc) = {
        let inner = st.0.borrow();
        let Some(s) = inner.scan.as_ref() else { return };
        (
            s.scan.base_list_id,
            s.config.stop_after,
            s.config.concurrency,
        )
    };
    reload_base_lists(st, env, base);
    env.ui.set_si_stop_after(
        if stop > 0 {
            stop.to_string()
        } else {
            String::new()
        }
        .into(),
    );
    env.ui.set_si_concurrency(conc.to_string().into());
    if let Some(s) = st.0.borrow_mut().scan.as_mut() {
        s.dirty = false;
    }
}

/// `reloadBaseLists`: every visible list but the scan's own result list.
fn reload_base_lists(st: &State, env: &Env, select: i64) {
    let Some(id) = with_scan(st, |s| s.id) else {
        return;
    };
    let lists = env
        .db()
        .and_then(|db| db.ip_lists(false).ok())
        .unwrap_or_default();
    let mut labels = vec![SharedString::from(tr("Select an IP list…"))];
    let mut ids = vec![-1];
    for l in lists {
        // "Rescan current results" covers the scan's own list.
        if l.role == ListRole::ScanResult && l.related_test_id == id {
            continue;
        }
        labels.push(texts::base_list_label(&l.name, l.entry_count).into());
        ids.push(l.id);
    }
    let index = ids.iter().position(|i| *i == select).unwrap_or(0);
    env.ui
        .set_si_base_lists(ModelRc::from(Rc::new(VecModel::from(labels))));
    env.ui.set_si_base_index(index as i32);
    if let Some(s) = st.0.borrow_mut().scan.as_mut() {
        s.base_ids = ids;
    }
}

fn selected_base(st: &State, env: &Env) -> i64 {
    let index = env.ui.get_si_base_index();
    with_scan(st, |s| {
        usize::try_from(index)
            .ok()
            .and_then(|i| s.base_ids.get(i).copied())
            .unwrap_or(-1)
    })
    .unwrap_or(-1)
}

/// The window's title: "<profile> - Find resolvers".
fn title(env: &Env, scan: &IpScan) -> String {
    let id = scan.config.resolver_profile_id;
    let name = (id >= 0)
        .then(|| env.db().and_then(|db| db.profile(id).ok().flatten()))
        .flatten()
        .map_or_else(|| scan.name.clone(), |p| p.name().to_owned());
    arg("%1 - Find resolvers", &[&name])
}

/// `reloadRow`.
fn reload_row(st: &State, env: &Env) {
    let Some(id) = with_scan(st, |s| s.id) else {
        return;
    };
    let Some(db) = env.db() else { return };
    let row = db.ip_scan(id).ok().flatten();
    let mut inner = st.0.borrow_mut();
    let Some(s) = inner.scan.as_mut() else { return };
    if let Some(row) = row {
        s.scan = row;
    }
    s.result_count = if s.scan.result_list_id >= 0 {
        db.ip_list_entry_count(s.scan.result_list_id).unwrap_or(0)
    } else {
        0
    };
}

/// `DialogScanInstance::refreshRun` and `applyLock`.
fn refresh_run(st: &State, env: &Env) {
    let mut inner = st.0.borrow_mut();
    let Some(s) = inner.scan.as_mut() else { return };
    let ui = env.ui;
    let is_running = running(env, s.id);
    let live = match env.scanner {
        Some(m) if is_running => m.live_state(s.id),
        _ => row_state(&s.scan),
    };
    let progress = if is_running && live.total == 0 {
        -1.0
    } else {
        live.tested
            .saturating_mul(1000)
            .checked_div(live.total)
            .map_or(0.0, |p| p.min(1000) as f32 / 1000.0)
    };
    let (status, status_error) = status_line(&s.scan, &live, true);
    // A stopped scan has no live log; the last lines stay up until the next run.
    if is_running || !live.log.is_empty() {
        s.log = live.log.clone();
    }
    let first = s.log.len().saturating_sub(3);
    let line = |i: usize| -> SharedString {
        s.log
            .get(first + i)
            .map(|l| SharedString::from(l.as_str()))
            .unwrap_or_default()
    };
    let resumable = !is_running && s.scan.is_resumable();
    let idle = !is_running;
    let has = has_results(s);
    let stop_text = ui.get_si_stop_after();
    let conc_text = ui.get_si_concurrency();
    let (smin, smax) = texts::STOP_AFTER_RANGE;
    let (cmin, cmax) = texts::CONCURRENCY_RANGE;
    let view = ScanView {
        title: title(env, &s.scan).into(),
        concurrency_placeholder: IpScan::default_config(ScanKind::Resolver)
            .concurrency
            .to_string()
            .into(),
        stop_after_error: if stop_text.is_empty() {
            String::new()
        } else {
            texts::number_error(&stop_text, smin, smax)
        }
        .into(),
        concurrency_error: texts::number_error(&conc_text, cmin, cmax).into(),
        settings_enabled: !is_running,
        results_summary: texts::results_summary(s.loaded_count.max(0), s.results.len()).into(),
        sort_column: s.sort.map_or(-1, |(c, _)| c),
        sort_ascending: s.sort.is_none_or(|(_, a)| a),
        has_results: has,
        remove_enabled: !is_running && has,
        result_count: s.result_count.min(i64::from(i32::MAX)) as i32,
        progress,
        status: status.into(),
        status_error,
        log0: line(0),
        log1: line(1),
        log2: line(2),
        start_enabled: idle,
        pause_text: if resumable { tr("Resume") } else { tr("Pause") }.into(),
        pause_enabled: if is_running {
            !live.stopping
        } else {
            idle && resumable
        },
        copied: s.copied.as_str().into(),
    };
    ui.set_si_view(view);
}

/// A scan event: the run panel follows; the results follow once a second while they change.
pub fn scan_changed(st: &State, env: &Env) {
    let Some(id) = with_scan(st, |s| s.id) else {
        return;
    };
    reload_row(st, env);
    refresh_run(st, env);
    let live = match env.scanner {
        Some(m) if running(env, id) => m.live_state(id),
        _ => with_scan(st, |s| row_state(&s.scan)).unwrap_or_default(),
    };
    let changed = {
        let mut inner = st.0.borrow_mut();
        let Some(s) = inner.scan.as_mut() else { return };
        let seen = (
            live.running,
            s.scan.status as i64,
            s.scan.result_list_id,
            live.found,
            live.removed,
        );
        std::mem::replace(&mut s.seen, seen) != seen
    };
    if changed {
        schedule_results_reload(st, env);
    }
}

/// `scheduleResultsReload`: throttled to once a second.
fn schedule_results_reload(st: &State, env: &Env) {
    let inner = st.0.borrow();
    if inner.results_timer.running() {
        return;
    }
    let weak = slint::ComponentHandle::as_weak(env.ui);
    inner.results_timer.start(
        slint::TimerMode::SingleShot,
        std::time::Duration::from_secs(1),
        move || {
            if let Some(ui) = weak.upgrade() {
                ui.invoke_action("scan_reload_results".into());
            }
        },
    );
}

/// IP lists changed: the base list choices (the current choice kept), or the scan was deleted.
pub fn lists_changed(st: &State, env: &Env) {
    let Some(id) = with_scan(st, |s| s.id) else {
        return;
    };
    if env
        .db()
        .is_some_and(|db| db.ip_scan(id).ok().flatten().is_none())
    {
        return close(st, env, true);
    }
    let dirty = with_scan(st, |s| s.dirty).unwrap_or(false);
    let select = selected_base(st, env);
    reload_base_lists(st, env, select);
    if let Some(s) = st.0.borrow_mut().scan.as_mut() {
        s.dirty = dirty;
    }
    reload_row(st, env);
    refresh_run(st, env);
}

/// `reloadResults`: the first 50000 results; a running scan's unchanged count skips the reload.
fn reload_results(st: &State, env: &Env, force: bool) {
    let Some(id) = with_scan(st, |s| s.id) else {
        return;
    };
    let Some(db) = env.db() else { return };
    let row = db.ip_scan(id).ok().flatten();
    let (list_id, known) = {
        let mut inner = st.0.borrow_mut();
        let Some(s) = inner.scan.as_mut() else { return };
        if let Some(row) = row {
            s.scan = row;
        }
        let list_id = s.scan.result_list_id;
        let known =
            (!force && running(env, id) && list_id == s.loaded_list_id).then_some(s.loaded_count);
        (list_id, known)
    };
    let mut total = if list_id >= 0 {
        db.ip_list_entry_count(list_id).unwrap_or(0)
    } else {
        0
    };
    if known == Some(total) {
        return;
    }
    let mut entries = Vec::new();
    if total > 0 {
        entries = db
            .ip_list_entries(list_id, 0, Some(texts::RESULTS_PREVIEW))
            .unwrap_or_default();
        let loaded = entries.len() as i64;
        total = if loaded < texts::RESULTS_PREVIEW as i64 {
            loaded
        } else {
            total.max(loaded)
        };
    }
    {
        let mut inner = st.0.borrow_mut();
        let Some(s) = inner.scan.as_mut() else { return };
        s.loaded_list_id = list_id;
        s.loaded_count = total;
        s.result_count = total;
        s.selected = vec![false; entries.len()];
        s.results = entries;
        s.anchor = None;
        rebuild_rows(s);
    }
    refresh_run(st, env);
}

/// The rows in the shown order.
fn rebuild_rows(s: &mut ScanState) {
    s.order = match s.sort {
        Some((column, ascending)) => texts::sorted_order(&s.results, column, ascending),
        None => (0..s.results.len()).collect(),
    };
    let rows: Vec<ScanResultRow> = s.order.iter().map(|&i| result_row(s, i)).collect();
    s.rows.set_vec(rows);
}

fn result_row(s: &ScanState, i: usize) -> ScanResultRow {
    let [address, port, loss, latency] = texts::result_cells(&s.results[i]);
    ScanResultRow {
        address: address.into(),
        port: port.into(),
        loss: loss.into(),
        latency: latency.into(),
        selected: s.selected.get(i).copied().unwrap_or(false),
    }
}

/// A header click: ascending, descending, then the list's own order again (`setSortIndicatorClearable`).
fn sort(st: &State, env: &Env, column: i32) {
    if let Some(s) = st.0.borrow_mut().scan.as_mut() {
        s.sort = match s.sort {
            Some((c, true)) if c == column => Some((column, false)),
            Some((c, false)) if c == column => None,
            _ => Some((column, true)),
        };
        rebuild_rows(s);
    }
    refresh_run(st, env);
}

/// Row selection: a click selects one row, Ctrl toggles, Shift extends from the last click.
fn click(st: &State, row: usize, ctrl: bool, shift: bool) {
    let mut inner = st.0.borrow_mut();
    let Some(s) = inner.scan.as_mut() else { return };
    let Some(&index) = s.order.get(row) else {
        return;
    };
    let before = s.selected.clone();
    if shift {
        let from = s
            .anchor
            .and_then(|a| s.order.iter().position(|&i| i == a))
            .unwrap_or(row);
        if !ctrl {
            s.selected.iter_mut().for_each(|v| *v = false);
        }
        for r in from.min(row)..=from.max(row) {
            s.selected[s.order[r]] = true;
        }
    } else if ctrl {
        s.selected[index] = !s.selected[index];
        s.anchor = Some(index);
    } else {
        s.selected.iter_mut().for_each(|v| *v = false);
        s.selected[index] = true;
        s.anchor = Some(index);
    }
    for (r, &i) in s.order.iter().enumerate() {
        if before[i] != s.selected[i] {
            s.rows.set_row_data(r, result_row(s, i));
        }
    }
}

/// `selectedResults`: in the shown order.
fn selected_results(s: &ScanState) -> Vec<IpListEntry> {
    s.order
        .iter()
        .filter(|&&i| s.selected[i])
        .map(|&i| s.results[i].clone())
        .collect()
}

/// Every result in the shown order (copy and export follow the view).
fn all_results_sorted(env: &Env, s: &ScanState) -> Vec<IpListEntry> {
    let entries = env
        .db()
        .and_then(|db| db.ip_list_entries(s.scan.result_list_id, 0, None).ok())
        .unwrap_or_default();
    match s.sort {
        Some((column, ascending)) => texts::sorted_order(&entries, column, ascending)
            .into_iter()
            .map(|i| entries[i].clone())
            .collect(),
        None => entries,
    }
}

/// `copyResults`: the selected entries, or all of them.
fn copy(st: &State, env: &Env) {
    let entries = {
        let inner = st.0.borrow();
        let Some(s) = inner.scan.as_ref() else { return };
        let selected = selected_results(s);
        if !selected.is_empty() {
            selected
        } else if s.scan.result_list_id < 0 || s.result_count == 0 {
            return;
        } else {
            all_results_sorted(env, s)
        }
    };
    if entries.is_empty() {
        return;
    }
    let text = entries
        .iter()
        .map(format_entry)
        .collect::<Vec<_>>()
        .join("\n");
    let note = match super::set_clipboard(text) {
        Ok(()) => count("Copied %n entries", entries.len() as i64, &[]),
        Err(e) => format!("Could not set the clipboard: {e}"),
    };
    if let Some(s) = st.0.borrow_mut().scan.as_mut() {
        s.copied = note;
    }
    let weak = slint::ComponentHandle::as_weak(env.ui);
    st.0.borrow().copied_timer.start(
        slint::TimerMode::SingleShot,
        std::time::Duration::from_secs(3),
        move || {
            if let Some(ui) = weak.upgrade() {
                ui.invoke_action("scan_copied_clear".into());
            }
        },
    );
    refresh_run(st, env);
}

/// The prompts this dialog asked for.
pub fn prompt_accepted(st: &State, env: &Env, kind: &str, text: &str) {
    match kind {
        "scan_export" => {
            if text.trim().is_empty() {
                return;
            }
            let path = super::expand_path(text);
            let entries = {
                let inner = st.0.borrow();
                let Some(s) = inner.scan.as_ref() else { return };
                if s.scan.result_list_id < 0 || s.result_count == 0 {
                    return;
                }
                all_results_sorted(env, s)
            };
            let mut out = String::with_capacity(entries.len() * 20);
            for e in &entries {
                out += &format_entry(e);
                out.push('\n');
            }
            if std::fs::write(&path, out).is_err() {
                env.message(
                    &tr("Export results"),
                    &arg("Cannot write to: %1", &[&path.display().to_string()]),
                );
            }
        }
        "scan_save_as_list" => {
            let name = text.trim();
            if name.is_empty() {
                return;
            }
            let Some((list_id, expected)) =
                with_scan(st, |s| (s.scan.result_list_id, s.result_count))
            else {
                return;
            };
            if list_id < 0 || expected == 0 {
                return;
            }
            let title = tr("Save as IP list");
            let copy = env
                .db()
                .and_then(|db| db.copy_ip_list_as_user_list(list_id, name).ok().flatten());
            match copy {
                None => env.message(&title, &tr("Failed to store the IP list.")),
                Some(copy) => {
                    st.lists_changed(env);
                    let n = if copy.entry_count > 0 {
                        copy.entry_count
                    } else {
                        expected
                    };
                    env.message(
                        &title,
                        &count("Saved %n entries to the IP list \"%1\".", n, &[name]),
                    );
                }
            }
        }
        _ => {}
    }
}

/// `removeSelectedResults`, then `scanInstanceSyncFoundCount`.
fn remove_selected(st: &State, env: &Env) {
    let (id, list_id, entries) = {
        let inner = st.0.borrow();
        let Some(s) = inner.scan.as_ref() else { return };
        (s.id, s.scan.result_list_id, selected_results(s))
    };
    if list_id < 0 || running(env, id) || entries.is_empty() {
        return;
    }
    let Some(db) = env.db() else { return };
    let _ = db.remove_ip_list_entries(list_id, &entries);
    if !running(env, id)
        && let Some(row) = db.ip_scan(id).ok().flatten()
    {
        let found = if row.result_list_id >= 0 {
            db.ip_list_entry_count(row.result_list_id).unwrap_or(0)
        } else {
            0
        };
        let _ = db.save_ip_scan_progress(
            id,
            row.mode,
            row.active_cursor(),
            row.active_total(),
            found,
            row.removed,
        );
        if let Some(m) = env.scanner {
            m.notify_scans_changed();
        }
        st.lists_changed(env);
    }
    reload_row(st, env);
    reload_results(st, env, true);
}

/// `useResultsAsResolvers`: the profile takes its resolvers from the result list.
fn use_as_resolvers(st: &State, env: &Env) {
    reload_row(st, env);
    let Some((list_id, count, profile_id)) = with_scan(st, |s| {
        (
            s.scan.result_list_id,
            s.result_count,
            s.scan.config.resolver_profile_id,
        )
    }) else {
        return;
    };
    if list_id < 0 || count == 0 {
        return;
    }
    let title = tr("Use as resolvers");
    let Some(db) = env.db() else { return };
    let profile = (profile_id >= 0)
        .then(|| db.profile(profile_id).ok().flatten())
        .flatten()
        .filter(profiles::is_dns_tunnel_base);
    let Some(mut profile) = profile else {
        return env.message(
            &title,
            &tr("The scan's profile was deleted or is no longer a DNS tunnel profile."),
        );
    };
    let list_name = db
        .ip_list_header(list_id)
        .ok()
        .flatten()
        .map_or_else(|| list_id.to_string(), |l| l.name);
    let profile_name = profile.name().to_owned();
    // The open form would write its own copy back on OK.
    if env.form_profile == Some(profile_id) {
        return env.message(
            &title,
            &arg(
                "\"%1\" is open in an editor; close it and try again.",
                &[&profile_name],
            ),
        );
    }
    let current = profiles::resolver_source(&profile).map_or(-1, |(s, _)| s.ip_list_id);
    if current != list_id {
        if !profiles::set_resolver_ip_list(&mut profile, list_id)
            || db.save_profile(&profile).is_err()
        {
            return env.message(&title, &tr("Failed to store the profile."));
        }
        (env.profile_saved)(profile_id);
    }
    env.message(
        &title,
        &arg(
            "\"%1\" now takes resolvers from the IP list \"%2\".",
            &[&profile_name, &list_name],
        ),
    );
}

/// `DialogScanInstance::save`: the base list, stop after and concurrency, refused while running.
fn save(st: &State, env: &Env) -> Result<(), String> {
    let (stop, conc) =
        texts::collect_numbers(&env.ui.get_si_stop_after(), &env.ui.get_si_concurrency())?;
    let base = selected_base(st, env);
    let Some((id, config)) = with_scan(st, |s| (s.id, s.config.clone())) else {
        return Ok(());
    };
    if running(env, id) {
        return Err(tr("Pause the scan before changing its settings."));
    }
    let db = env.db().ok_or_else(|| tr("Failed to store the scan."))?;
    // Re-read, so the progress columns written by the last run are kept.
    let Some(mut row) = db.ip_scan(id).ok().flatten() else {
        return Err(tr("The scan no longer exists."));
    };
    let mut collected = config;
    collected.stop_after = stop;
    collected.concurrency = conc;
    row.base_list_id = base;
    row.config = collected.clone();
    if !db.save_ip_scan(&row).unwrap_or(false) {
        return Err(tr("Failed to store the scan."));
    }
    if let Some(s) = st.0.borrow_mut().scan.as_mut() {
        s.config = collected;
        s.scan = row;
        s.dirty = false;
    }
    refresh_run(st, env);
    Ok(())
}

/// `saveIfDirty`.
fn save_if_dirty(st: &State, env: &Env) -> bool {
    if !with_scan(st, |s| s.dirty).unwrap_or(false) {
        return true;
    }
    match save(st, env) {
        Ok(()) => true,
        Err(e) => {
            env.message(&tr("Find resolvers"), &e);
            false
        }
    }
}

/// OK, Escape: the edits are saved, or the user agrees to lose them (`reject`).
fn close(st: &State, env: &Env, discard: bool) {
    let Some((id, dirty)) = with_scan(st, |s| (s.id, s.dirty)) else {
        return;
    };
    if !discard
        && dirty
        && let Err(e) = save(st, env)
    {
        return env.confirm(
            &tr("Find resolvers"),
            &arg(
                "The settings could not be saved:\n%1\n\nClose without saving?",
                &[&e],
            ),
            "scan_close_discard",
        );
    }
    if let Some(m) = env.scanner {
        m.set_watched(id, false);
    }
    {
        let mut inner = st.0.borrow_mut();
        inner.scan = None;
        inner.results_timer.stop();
        inner.copied_timer.stop();
    }
    env.ui.set_si_open(false);
    env.ui
        .set_si_rows(ModelRc::from(Rc::new(VecModel::<ScanResultRow>::default())));
}

/// `startFromBeginning`: `ConfirmStartOver` when that loses progress or results.
fn start_from_beginning(st: &State, env: &Env) {
    if !save_if_dirty(st, env) {
        return;
    }
    reload_row(st, env);
    let Some(manager) = env.scanner else { return };
    let question = with_scan(st, |s| manager.start_over_question(&s.scan)).flatten();
    match question {
        Some(q) => env.confirm(&tr("Find resolvers"), &q, "scan_start_confirmed"),
        None => start(st, env, StartMode::FromInitial),
    }
}

/// `pauseClicked`: pauses a running scan, resumes a paused one.
fn pause(st: &State, env: &Env) {
    let Some(id) = with_scan(st, |s| s.id) else {
        return;
    };
    let Some(manager) = env.scanner else { return };
    if manager.is_running(id) {
        manager.pause(id);
        return refresh_run(st, env);
    }
    if !save_if_dirty(st, env) {
        return;
    }
    reload_row(st, env);
    if with_scan(st, |s| s.scan.is_resumable()).unwrap_or(false) {
        start(st, env, StartMode::Resume);
    }
}

/// `ScannerUi::StartScan`: a paused scan whose targets changed asks to start over.
fn start(st: &State, env: &Env, mode: StartMode) {
    let Some(id) = with_scan(st, |s| s.id) else {
        return;
    };
    let Some(manager) = env.scanner else { return };
    let title = tr("Find resolvers");
    let result = manager.start(id, mode);
    if result.targets_changed {
        return env.confirm(
            &title,
            &tr("The targets changed since this scan was paused, so it cannot resume. Start over from the beginning?"),
            "scan_start_confirmed",
        );
    }
    if !result.ok() {
        env.message(
            &title,
            &if result.error.is_empty() {
                tr("The scan could not be started.")
            } else {
                result.error
            },
        );
    }
    reload_row(st, env);
    refresh_run(st, env);
}
