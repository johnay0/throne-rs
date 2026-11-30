//! The window's side of the Logs tab (`setupLogView`, `log_process_loop`, `flush_log_batch`,
//! `applyLogSearch`, `setLogFilterVisible`, `updateLogStatus` and the context menu): lines from the log buffer's
//! sink, cut by `log_exclude_regex`, batched onto the UI thread, highlighted and shown, with the filter bar,
//! follow mode, selection and Clear. The model is `crate::log_view`.

use std::cell::RefCell;
use std::sync::Mutex;

use crate::ui::{ComponentHandle, Model, ModelRc, SharedString, VecModel};

use crate::log_view::{self, ALL_LEVELS, Level, LogModel, Rgb, Search, Update, level_bit};
use crate::{LogPaneState, LogRow, LogSpan, MainWindow};

const SEARCH_DEBOUNCE_MS: u64 = 150;
/// `MAX_PENDING_LOG_CHARS`, counted in lines here: the most a batch holds before the UI thread takes it.
const MAX_PENDING_LINES: usize = 20_000;

#[derive(Default)]
struct Pane {
    model: LogModel,
    /// The shown rows' texts, in the model's order.
    shown: Vec<String>,
    search_text: String,
    match_case: bool,
    regex: bool,
    filter_shown: bool,
    search_error: String,
    colors: Vec<Rgb>,
    anchor: Option<usize>,
    debounce: Option<crate::ui::Timer>,
    scroll_serial: i32,
    focus_serial: i32,
}

thread_local! {
    static PANE: RefCell<Pane> = RefCell::default();
}

/// Lines waiting for the UI thread, and whether a flush is already posted (`logPendingText`).
static PENDING: Mutex<(Vec<String>, bool)> = Mutex::new((Vec::new(), false));
/// `logHidePattern`.
static HIDE: Mutex<Option<fancy_regex::Regex>> = Mutex::new(None);

/// `max_log_line` and `log_exclude_regex` (`updateLogFilterFields`), read again when the settings change.
pub(super) fn configure(db: &throne_db::Database) {
    let limit = db
        .setting("max_log_line")
        .ok()
        .flatten()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(500);
    let patterns: Vec<String> = db
        .setting("log_exclude_regex")
        .ok()
        .flatten()
        .and_then(|v| serde_json::from_str(&v).ok())
        .unwrap_or_default();
    if let Ok(mut hide) = HIDE.lock() {
        *hide = log_view::exclude_pattern(&patterns);
    }
    PANE.with_borrow_mut(|p| p.model.limit = limit);
}

/// `setupLogView`: the sink, the lines already buffered, the callbacks.
pub(super) fn setup(ui: &MainWindow) {
    ui.set_log_rows(ModelRc::new(VecModel::<LogRow>::default()));
    let weak = ui.as_weak();
    crate::logbuf::set_sink(move |lines| queue(lines, &weak));
    let held: Vec<String> = crate::logbuf::tail(5000)
        .lines
        .into_iter()
        .map(|l| l.text)
        .collect();
    queue(&held, &ui.as_weak());
    let weak = ui.as_weak();
    ui.on_log_action(move |cmd| {
        if let Some(ui) = weak.upgrade() {
            action(&ui, cmd.as_str());
        }
    });
    refresh_colors(ui);
}

/// `log_process_loop`: blank and excluded lines dropped, each line made one row, the batch posted once.
fn queue(lines: &[String], weak: &crate::ui::Weak<MainWindow>) {
    let hide = HIDE.lock().ok().and_then(|h| h.clone());
    let kept: Vec<String> = lines
        .iter()
        .filter(|l| log_view::should_print(l, hide.as_ref()))
        .map(|l| log_view::one_row(l))
        .collect();
    if kept.is_empty() {
        return;
    }
    let post = {
        let Ok(mut pending) = PENDING.lock() else {
            return;
        };
        pending.0.extend(kept);
        let len = pending.0.len();
        if len > MAX_PENDING_LINES {
            pending.0.drain(..len - MAX_PENDING_LINES);
        }
        !std::mem::replace(&mut pending.1, true)
    };
    if post {
        let _ = weak.upgrade_in_event_loop(|ui| flush(&ui));
    }
}

/// `flush_log_batch`.
fn flush(ui: &MainWindow) {
    let batch = match PENDING.lock() {
        Ok(mut pending) => {
            pending.1 = false;
            std::mem::take(&mut pending.0)
        }
        Err(_) => return,
    };
    if batch.is_empty() {
        return;
    }
    let update = PANE.with_borrow_mut(|p| p.model.add(batch));
    show(ui, update);
}

fn row(text: &str, search: Option<&Search>, selected: bool) -> LogRow {
    let spans: Vec<LogSpan> = log_view::highlight(text, search.map(|s| &s.regex))
        .into_iter()
        .map(|(text, style)| LogSpan {
            text: text.into(),
            color: style.color as i32,
            bold: style.bold,
            hit: style.hit,
        })
        .collect();
    LogRow {
        spans: ModelRc::new(VecModel::from(spans)),
        selected,
    }
}

/// The rows and the status after a change.
fn show(ui: &MainWindow, update: Update) {
    let model = ui.get_log_rows();
    let Some(vec) = model.as_any().downcast_ref::<VecModel<LogRow>>() else {
        return;
    };
    PANE.with_borrow_mut(|p| match update {
        Update::Status => {}
        Update::Append { drop, lines } => {
            let drop = drop.min(vec.row_count());
            if drop > 0 {
                if drop >= vec.row_count() {
                    vec.set_vec(Vec::new());
                } else {
                    for _ in 0..drop {
                        vec.remove(0);
                    }
                }
                p.shown.drain(..drop.min(p.shown.len()));
                p.anchor = p.anchor.and_then(|a| a.checked_sub(drop));
            }
            let search = p.model.search.clone();
            for text in lines {
                vec.push(row(&text, search.as_ref(), false));
                p.shown.push(text);
            }
        }
        Update::Rebuild(lines) => {
            let search = p.model.search.clone();
            let rows: Vec<LogRow> = lines
                .iter()
                .map(|t| row(t, search.as_ref(), false))
                .collect();
            vec.set_vec(rows);
            p.shown = lines;
            p.anchor = None;
            p.scroll_serial += 1;
        }
    });
    render_state(ui);
}

/// `updateLogStatus` and the bar's state.
fn render_state(ui: &MainWindow) {
    let tr = crate::i18n::tr;
    let selected = ui.get_log_rows().iter().filter(|r| r.selected).count() as i32;
    let state = PANE.with_borrow(|p| {
        let m = &p.model;
        let counts = |l: Level| m.counts[l as usize].to_string();
        let chips: Vec<SharedString> = [
            tr("Errors %1").replace("%1", &counts(Level::Error)),
            tr("Warnings %1").replace("%1", &counts(Level::Warn)),
            tr("Info %1").replace("%1", &counts(Level::Info)),
            tr("Debug %1").replace("%1", &counts(Level::Debug)),
        ]
        .into_iter()
        .map(SharedString::from)
        .collect();
        let chips_on: Vec<bool> = [Level::Error, Level::Warn, Level::Info, Level::Debug]
            .iter()
            .map(|l| m.level_choice & level_bit(*l) != 0)
            .collect();
        let colors: Vec<crate::ui::Color> = p
            .colors
            .iter()
            .map(|c| {
                let (r, g, b) = c.to_u8();
                crate::ui::Color::from_rgb_u8(r, g, b)
            })
            .collect();
        LogPaneState {
            filter_shown: p.filter_shown,
            chips: ModelRc::new(VecModel::from(chips)),
            chips_on: ModelRc::new(VecModel::from(chips_on)),
            match_text: m.match_text().into(),
            search_error: p.search_error.as_str().into(),
            follow: m.follow,
            jump_text: m.jump_text().into(),
            colors: ModelRc::new(VecModel::from(colors)),
            selected_count: selected,
            scroll_serial: p.scroll_serial,
            focus_serial: p.focus_serial,
        }
    });
    ui.set_log_state(state);
}

/// `setLogHighlighter`: the colours worked out from the window's palette.
fn refresh_colors(ui: &MainWindow) {
    let rgb = |b: crate::ui::Brush| {
        let c = b.color();
        Rgb::from_u8(c.red(), c.green(), c.blue())
    };
    let colors = log_view::colors(rgb(ui.get_log_surface()), rgb(ui.get_log_on_surface()));
    PANE.with_borrow_mut(|p| p.colors = colors);
    render_state(ui);
}

/// `applyLogSearch`: a hidden bar keeps its text and toggles but stops filtering; an invalid pattern keeps
/// the last valid filter.
fn apply_search(ui: &MainWindow) {
    let update = PANE.with_borrow_mut(|p| {
        p.debounce = None;
        let text = if p.filter_shown {
            p.search_text.clone()
        } else {
            String::new()
        };
        match log_view::compile_search(&text, p.match_case, p.regex) {
            Err(e) => {
                p.search_error = e;
                Update::Status
            }
            Ok(search) => {
                p.search_error.clear();
                let levels = if p.filter_shown {
                    p.model.level_choice
                } else {
                    ALL_LEVELS
                };
                p.model.apply(search, levels)
            }
        }
    });
    show(ui, update);
}

fn set_selection(ui: &MainWindow, f: impl Fn(usize, bool) -> bool) {
    let model = ui.get_log_rows();
    for i in 0..model.row_count() {
        if let Some(mut r) = model.row_data(i) {
            let now = f(i, r.selected);
            if now != r.selected {
                r.selected = now;
                model.set_row_data(i, r);
            }
        }
    }
    render_state(ui);
}

fn action(ui: &MainWindow, cmd: &str) {
    let (name, arg) = cmd.split_once(':').unwrap_or((cmd, ""));
    match name {
        "search" => {
            let mut parts = arg.splitn(3, ':');
            let case = parts.next() == Some("1");
            let regex = parts.next() == Some("1");
            let text = parts.next().unwrap_or_default().to_owned();
            let toggled = PANE.with_borrow_mut(|p| {
                let toggled = p.match_case != case || p.regex != regex;
                p.match_case = case;
                p.regex = regex;
                p.search_text = text;
                toggled
            });
            if toggled {
                apply_search(ui);
            } else {
                // `m_logSearchDebounce`.
                let timer = crate::ui::Timer::default();
                let weak = ui.as_weak();
                timer.start(
                    crate::ui::TimerMode::SingleShot,
                    std::time::Duration::from_millis(SEARCH_DEBOUNCE_MS),
                    move || {
                        if let Some(ui) = weak.upgrade() {
                            apply_search(&ui);
                        }
                    },
                );
                PANE.with_borrow_mut(|p| p.debounce = Some(timer));
            }
        }
        "chip" => {
            let level = match arg {
                "0" => Level::Debug,
                "1" => Level::Info,
                "2" => Level::Warn,
                _ => Level::Error,
            };
            PANE.with_borrow_mut(|p| p.model.level_choice ^= level_bit(level));
            apply_search(ui);
        }
        // `setLogFilterVisible`, from the funnel or Esc in the bar.
        "filter" => {
            PANE.with_borrow_mut(|p| {
                p.filter_shown = arg == "1";
                if p.filter_shown {
                    p.focus_serial += 1;
                }
            });
            apply_search(ui);
        }
        "follow" => {
            let follow = arg == "1";
            let held = PANE.with_borrow_mut(|p| {
                p.model.follow = follow;
                !p.model.held.is_empty()
            });
            if follow && held {
                // Deferred, as 1.4.5 merges after the scroll settles.
                let weak = ui.as_weak();
                crate::ui::Timer::single_shot(std::time::Duration::ZERO, move || {
                    if let Some(ui) = weak.upgrade()
                        && PANE.with_borrow(|p| p.model.follow)
                    {
                        let update = PANE.with_borrow_mut(|p| p.model.release());
                        show(&ui, update);
                    }
                });
            }
            render_state(ui);
        }
        // `releaseHeldLogs` from Jump to latest.
        "jump" => {
            let update = PANE.with_borrow_mut(|p| {
                p.scroll_serial += 1;
                p.model.release()
            });
            show(ui, update);
        }
        "press" => {
            let mut parts = arg.split(':');
            let Some(row) = parts.next().and_then(|r| r.parse::<usize>().ok()) else {
                return;
            };
            let shift = parts.next() == Some("1");
            let ctrl = parts.next() == Some("1");
            let anchor = PANE.with_borrow(|p| p.anchor);
            match (shift, anchor) {
                (true, Some(a)) => {
                    let (lo, hi) = (a.min(row), a.max(row));
                    set_selection(ui, |i, was| (ctrl && was) || (lo..=hi).contains(&i));
                }
                _ if ctrl => {
                    PANE.with_borrow_mut(|p| p.anchor = Some(row));
                    set_selection(ui, |i, was| if i == row { !was } else { was });
                }
                _ => {
                    PANE.with_borrow_mut(|p| p.anchor = Some(row));
                    set_selection(ui, |i, _| i == row);
                }
            }
        }
        "select_all" => set_selection(ui, |_, _| true),
        "copy" => {
            let rows = ui.get_log_rows();
            let text = PANE.with_borrow(|p| {
                (0..rows.row_count())
                    .filter(|&i| rows.row_data(i).is_some_and(|r| r.selected))
                    .filter_map(|i| p.shown.get(i).cloned())
                    .collect::<Vec<_>>()
                    .join("\n")
            });
            if !text.is_empty()
                && let Err(e) = arboard::Clipboard::new().and_then(|mut c| c.set_text(text))
            {
                crate::logbuf::push(&format!("Clipboard: {e}"));
            }
        }
        "clear" => {
            if let Ok(mut pending) = PENDING.lock() {
                pending.0.clear();
            }
            let update = PANE.with_borrow_mut(|p| p.model.clear());
            show(ui, update);
        }
        "theme" => refresh_colors(ui),
        _ => {}
    }
}

/// `THRONE_GUI_ACTION`'s `log:` actions, for tests: `log:<pane action>`, `log:demo` (a line of each kind).
pub(super) fn gui_action(ui: &MainWindow, cmd: &str) {
    if cmd == "demo" {
        crate::logbuf::push(concat!(
            "+0800 2026-11-29 10:00:00 INFO [1234 0.5s] inbound/mixed[mixed-in]: inbound connection to example.com:443\n",
            "+0800 2026-11-29 10:00:01 DEBUG [1234 0.6s] router: match[3] domain_suffix=example.com => route(proxy)\n",
            "+0800 2026-11-29 10:00:02 WARN [5678 1.1s] dns: exchange failed for a.test: NXDOMAIN\n",
            "+0800 2026-11-29 10:00:03 ERROR [42 2.0s] outbound/direct[direct]: dial tcp 10.0.0.1:80: connection refused\n",
            "2026/11/29 10:00:04 [Warning] [91] app/proxyman/outbound: slow handshake\n",
            "[ERROR] Closing connections failed: the core is not running\n",
            "[Routing] Appended suffix:example.com to the proxy rules of \"Default\"",
        ));
        return;
    }
    action(ui, cmd);
}
