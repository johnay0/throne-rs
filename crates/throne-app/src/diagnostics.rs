//! Basic Settings' Diagnostics tab (`src/ui/setting/DiagnosticsTab.cpp`) and the capture behind it
//! (`Sys::CoreDiagnostics`, `src/sys/CoreDiagnostics.cpp`): a 30-second pprof profile of the core
//! (`CaptureDiagnostics`, `StopDiagnostics`), sent `client.json` and, when asked, the last 4 MiB of
//! `throne.log` to zip under `app/`, saved as `<data dir>/diagnostics/throne-profile-<stamp>.zip`; and
//! Save logs, this session's log files as one file.
//!
//! The capture outlives the dialog: its state lives here, on the UI thread, and a capture that ends while
//! the tab is not showing says so in a message box.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::ui::ComponentHandle;
use throne_engine::Engine;
use throne_proto as pb;
use tokio::runtime::Handle;

use crate::i18n::tr;
use crate::{DiagnosticsState, MainWindow};

/// `kCaptureMs`.
pub const CAPTURE_MS: u64 = 30_000;
/// `kReplySlackMs`: the core zips and answers after the capture.
const REPLY_SLACK_MS: u64 = 60_000;
/// `kLogTailBytes`.
const LOG_TAIL_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Options {
    pub contention: bool,
    pub trace: bool,
    pub include_logs: bool,
}

#[derive(Default)]
struct State {
    capturing: bool,
    stopping: bool,
    started: Option<Instant>,
    options: Options,
    last_path: Option<PathBuf>,
    last_size: i64,
    last_error: String,
    logs_status: String,
    logs_failed: bool,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
}

/// `CoreDiagnostics::Outcome`.
#[derive(Debug, Default)]
pub struct Outcome {
    pub rpc_ok: bool,
    pub core_error: String,
    pub empty: bool,
    pub path: PathBuf,
    pub size: i64,
    pub save_error: String,
}

/// `CoreDiagnostics::directory`: `<data dir>/diagnostics`, beside `config/` (`Configs::GetBasePath`).
pub fn directory(config_dir: &Path) -> PathBuf {
    config_dir
        .parent()
        .unwrap_or(config_dir)
        .join("diagnostics")
}

/// `clockText`: `m:ss`, rounded up.
pub fn clock_text(ms: i64) -> String {
    let secs = (ms.max(0) + 999) / 1000;
    format!("{}:{:02}", secs / 60, secs % 60)
}

/// `archivePath`: `throne-profile-<stamp>.zip`, then `-2`, `-3`, … while taken.
pub fn archive_path(dir: &Path, stamp: &str) -> PathBuf {
    let stem = format!("throne-profile-{stamp}");
    let mut path = dir.join(format!("{stem}.zip"));
    let mut n = 2;
    while path.exists() {
        path = dir.join(format!("{stem}-{n}.zip"));
        n += 1;
    }
    path
}

fn stamp() -> String {
    chrono::Local::now().format("%Y%m%d-%H%M%S").to_string()
}

/// `logTail`: the last 4 MiB of the file.
pub fn log_tail(path: &Path) -> Vec<u8> {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let size = file.metadata().map_or(0, |m| m.len());
    if size > LOG_TAIL_BYTES && file.seek(SeekFrom::Start(size - LOG_TAIL_BYTES)).is_err() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let _ = file.take(LOG_TAIL_BYTES).read_to_end(&mut out);
    out
}

/// `QSaveFile`: written beside `path`, then moved over it.
fn save_atomically(
    path: &Path,
    write: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let temp = path.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    let result = std::fs::File::create(&temp).and_then(|mut f| {
        write(&mut f)?;
        f.sync_all()
    });
    match result.and_then(|()| std::fs::rename(&temp, path)) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&temp);
            Err(e)
        }
    }
}

/// `saveLogs`' copy: the files one after another into `out`; unreadable ones are skipped.
pub fn save_logs(files: &[PathBuf], out: &Path) -> std::io::Result<u64> {
    use std::io::Write;
    save_atomically(out, |f| {
        for file in files {
            if let Ok(data) = std::fs::read(file) {
                f.write_all(&data)?;
            }
        }
        Ok(())
    })?;
    Ok(std::fs::metadata(out)?.len())
}

/// `QSysInfo::kernelType`.
fn kernel_type() -> &'static str {
    match std::env::consts::OS {
        "windows" => "winnt",
        "macos" => "darwin",
        other => other,
    }
}

/// What `clientInfo` says about the running state.
#[derive(Debug, Default)]
pub struct Live {
    pub core_running: bool,
    pub running_profile: Option<i64>,
    pub tun: bool,
    pub system_proxy: bool,
}

/// `clientInfo`: Throne's side of the capture, as `client.json` (keys sorted and indented, as
/// `QJsonDocument::toJson` writes them).
pub fn client_info(live: &Live, db: Option<&throne_db::Database>) -> Vec<u8> {
    let settings = db.and_then(|d| d.settings().ok()).unwrap_or_default();
    let setting_on = |k: &str| {
        db.and_then(|d| d.setting(k).ok().flatten())
            .is_some_and(|v| v == "true")
    };
    let profile = live
        .running_profile
        .and_then(|id| db.and_then(|d| d.profile(id).ok().flatten()));
    // `RouteDns::Current`: the routing profile in use, its own DNS when it has one, else the global.
    let route_id = profile
        .as_ref()
        .and_then(|p| db.and_then(|d| d.group(p.gid).ok().flatten()))
        .map(|g| g.route_id)
        .filter(|id| *id >= 0)
        .unwrap_or(settings.current_route_id);
    let route_dns = db
        .and_then(|d| d.route_profile(route_id).ok().flatten())
        .and_then(|r| r.dns);
    let kernel = crate::preflight::kernel_version();
    let info = serde_json::json!({
        "throne_version": format!("throne-rs {}", env!("CARGO_PKG_VERSION")),
        "ui_toolkit": "Slint",
        "os": crate::preflight::pretty_product_name(),
        "kernel": format!("{} {kernel}", kernel_type()).trim().to_owned(),
        "cpu_arch": std::env::consts::ARCH,
        "core_running": live.core_running,
        "proxy_running": live.running_profile.is_some(),
        "running_profile_type": profile.map(|p| p.profile_type).unwrap_or_default(),
        "tun": live.tun,
        "system_proxy": live.system_proxy,
        "enable_stats": settings.enable_stats,
        "traffic_aggregation": !setting_on("disable_traffic_aggregation"),
        "resolve_domain_strategy": settings.resolve_domain_strategy,
        "fake_dns": route_dns.as_ref().map_or(settings.fake_dns, |d| d.fake_dns),
        "route_custom_dns": route_dns.is_some(),
        "enable_tun_routing": settings.enable_tun_routing,
    });
    // A flat object: four spaces where serde_json indents with two.
    let text = serde_json::to_string_pretty(&info).unwrap_or_default();
    (text.replace("\n  ", "\n    ") + "\n").into_bytes()
}

fn attachment(name: &str, data: Vec<u8>) -> pb::DiagnosticsAttachment {
    pb::DiagnosticsAttachment {
        name: Some(name.to_owned()),
        data: Some(data),
    }
}

/// The capture off the UI thread: the request, the call, the archive saved.
async fn capture(engine: Engine, db_path: PathBuf, options: Options) -> Outcome {
    let live = Live {
        core_running: engine.core_state() == throne_engine::supervisor::CoreState::Connected,
        running_profile: engine.running_profile().await,
        tun: engine.tun(),
        system_proxy: engine.system_proxy(),
    };
    let config_dir = db_path.parent().map(Path::to_path_buf).unwrap_or_default();
    let blocking = tokio::task::spawn_blocking(move || {
        let db = throne_db::Database::open(&db_path).ok();
        let info = client_info(&live, db.as_ref());
        // The current file only, as 1.4.5 sends it; asking for the list flushes it.
        let log = if options.include_logs {
            crate::logfile::log_files()
                .last()
                .map(|p| log_tail(p))
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        (info, log)
    })
    .await;
    let (info, log) = blocking.unwrap_or_default();
    let mut request = pb::DiagnosticsRequest {
        duration_ms: Some(CAPTURE_MS as i32),
        contention: Some(options.contention),
        trace: Some(options.trace),
        attachments: vec![attachment("client.json", info)],
    };
    if !log.is_empty() {
        request.attachments.push(attachment("throne.log", log));
    }

    let mut outcome = Outcome {
        empty: true,
        ..Outcome::default()
    };
    let Some(client) = engine.client(Duration::ZERO).await else {
        return outcome;
    };
    let response = client
        .call::<_, pb::DiagnosticsResponse>(
            "CaptureDiagnostics",
            &request,
            Duration::from_millis(CAPTURE_MS + REPLY_SLACK_MS),
        )
        .await;
    let response = match response {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("CaptureDiagnostics: {e}");
            return outcome;
        }
    };
    outcome.rpc_ok = true;
    outcome.core_error = response.error.unwrap_or_default();
    let archive = response.archive.unwrap_or_default();
    if outcome.core_error.is_empty() && !archive.is_empty() {
        outcome.empty = false;
        let dir = directory(&config_dir);
        let _ = std::fs::create_dir_all(&dir);
        outcome.path = archive_path(&dir, &stamp());
        outcome.size = archive.len() as i64;
        if let Err(e) = save_atomically(&outcome.path, |f| std::io::Write::write_all(f, &archive)) {
            outcome.save_error = e.to_string();
        }
    }
    outcome
}

/// `complete`'s verdict: the saved file and its size, or why there is none.
pub fn verdict(outcome: &Outcome) -> Result<(PathBuf, i64), String> {
    if !outcome.rpc_ok {
        Err(tr("Could not reach the core. See the log for details."))
    } else if !outcome.core_error.is_empty() {
        Err(tr("The core could not capture the profile: %1").replace("%1", &outcome.core_error))
    } else if outcome.empty {
        Err(tr("The core returned an empty profile."))
    } else if !outcome.save_error.is_empty() {
        Err(tr("Could not save %1: %2")
            .replace("%1", &outcome.path.display().to_string())
            .replace("%2", &outcome.save_error))
    } else {
        Ok((outcome.path.clone(), outcome.size))
    }
}

/// `showProgress`: the bar's fill (or busy), and the status line.
pub fn progress(elapsed_ms: i64, stopping: bool) -> (f32, bool, String) {
    let duration = CAPTURE_MS as i64;
    if elapsed_ms >= duration || stopping {
        (0.0, true, tr("Finishing…"))
    } else {
        (
            elapsed_ms as f32 / duration as f32,
            false,
            tr("Recording… %1 left").replace("%1", &clock_text(duration - elapsed_ms)),
        )
    }
}

fn file_name(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// The window's `DiagnosticsState` actions go through the window's action handler, so `THRONE_GUI_ACTION`
/// reaches them too.
pub fn install(ui: &MainWindow) {
    let weak = ui.as_weak();
    ui.global::<DiagnosticsState>().on_action(move |name| {
        if let Some(ui) = weak.upgrade() {
            ui.invoke_action(name);
        }
    });
}

/// Whether the tab shows (`viewShowing`): Basic Settings is open on it.
fn view_showing(ui: &MainWindow) -> bool {
    use crate::ui::Model;
    !ui.get_settings_title().is_empty()
        && ui
            .get_settings_tabs()
            .row_data(ui.get_settings_tab().max(0) as usize)
            .is_some_and(|t| t == "Diagnostics")
}

/// `refresh` and `refreshStart`.
fn refresh(ui: &MainWindow, engine: &Engine) {
    let g = ui.global::<DiagnosticsState>();
    let core_up = engine.core_state() == throne_engine::supervisor::CoreState::Connected;
    STATE.with_borrow(|s| {
        g.set_busy(s.capturing);
        g.set_stopping(s.stopping);
        g.set_can_start(core_up && !s.capturing);
        g.set_start_tip(if core_up {
            "".into()
        } else {
            tr("The core is not running.").into()
        });
        g.set_can_show(s.last_path.as_ref().is_some_and(|p| p.exists()));
        let (fill, busy, status, tone) = if s.capturing {
            let elapsed = s.started.map_or(0, |t| t.elapsed().as_millis() as i64);
            let (fill, busy, text) = progress(elapsed, s.stopping);
            (fill, busy, text, 0)
        } else if !s.last_error.is_empty() {
            (0.0, false, s.last_error.clone(), 2)
        } else if let Some(p) = &s.last_path {
            let text = tr("Saved %1 (%2)")
                .replace("%1", &file_name(p))
                .replace("%2", &crate::data_view::readable_size(s.last_size));
            (0.0, false, text, 1)
        } else {
            (0.0, false, String::new(), 0)
        };
        g.set_progress(fill);
        g.set_indeterminate(busy);
        g.set_status(status.into());
        g.set_status_tone(tone);
        g.set_logs_status(s.logs_status.clone().into());
        g.set_logs_failed(s.logs_failed);
    });
}

fn fail(ui: &MainWindow, engine: &Engine, error: String) {
    STATE.with_borrow_mut(|s| s.last_error = error.clone());
    crate::logbuf::push(&tr("Performance profile failed: %1").replace("%1", &error));
    refresh(ui, engine);
    if !view_showing(ui) {
        show_box(ui, &error, Vec::new());
    }
}

fn succeed(ui: &MainWindow, engine: &Engine, path: PathBuf, size: i64) {
    let shown = path.display().to_string();
    STATE.with_borrow_mut(|s| {
        s.last_path = Some(path);
        s.last_size = size;
        s.last_error.clear();
    });
    crate::logbuf::push(&tr("Performance profile saved to %1").replace("%1", &shown));
    refresh(ui, engine);
    if !view_showing(ui) {
        let text = tr("The performance profile was saved (%1).")
            .replace("%1", &crate::data_view::readable_size(size));
        show_box(
            ui,
            &format!("{text}\n{shown}"),
            vec![crate::ChoiceButton {
                text: tr("Show in folder").into(),
                action: "diag_show".into(),
                primary: false,
            }],
        );
    }
}

/// `notify`: a box of its own, as the tab is gone.
fn show_box(ui: &MainWindow, text: &str, mut buttons: Vec<crate::ChoiceButton>) {
    use crate::ui::{ModelRc, VecModel};
    buttons.push(crate::ChoiceButton {
        text: tr(if buttons.is_empty() { "OK" } else { "Close" }).into(),
        action: "".into(),
        primary: true,
    });
    ui.set_choice_title(tr("Performance profile").into());
    ui.set_choice_buttons(ModelRc::new(VecModel::from(buttons)));
    ui.set_choice_text(text.into());
}

fn open(target: &Path) {
    let opener = if cfg!(windows) {
        "explorer"
    } else if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    if let Err(e) = std::process::Command::new(opener).arg(target).spawn() {
        tracing::warn!("diagnostics: could not open {}: {e}", target.display());
    }
}

/// `openDirectory`.
fn open_directory(config_dir: &Path) {
    let dir = directory(config_dir);
    let _ = std::fs::create_dir_all(&dir);
    open(&dir);
}

/// `showInFolder`: the file selected where the file manager can, else its folder.
fn show_in_folder(config_dir: &Path, path: Option<&Path>) {
    let Some(path) = path.filter(|p| p.is_file()) else {
        open_directory(config_dir);
        return;
    };
    let spawned = if cfg!(windows) {
        let mut select = std::ffi::OsString::from("/select,");
        select.push(path.as_os_str());
        std::process::Command::new("explorer.exe")
            .arg(select)
            .spawn()
    } else if cfg!(target_os = "macos") {
        std::process::Command::new("/usr/bin/open")
            .arg("-R")
            .arg(path)
            .spawn()
    } else {
        return open(path.parent().unwrap_or(path));
    };
    if let Err(e) = spawned {
        tracing::warn!("diagnostics: could not show {}: {e}", path.display());
    }
}

fn start(ui: &MainWindow, engine: &Engine, rt: &Handle, db_path: &Path) {
    if STATE.with_borrow(|s| s.capturing) {
        return;
    }
    let g = ui.global::<DiagnosticsState>();
    let options = Options {
        contention: g.get_contention(),
        trace: g.get_trace(),
        include_logs: g.get_include_logs(),
    };
    STATE.with_borrow_mut(|s| s.options = options);
    if engine.core_state() != throne_engine::supervisor::CoreState::Connected {
        fail(ui, engine, tr("The core is not running."));
        return;
    }
    STATE.with_borrow_mut(|s| {
        s.capturing = true;
        s.stopping = false;
        s.last_error.clear();
        s.started = Some(Instant::now());
    });
    refresh(ui, engine);
    let weak = ui.as_weak();
    let task_engine = engine.clone();
    let db_path = db_path.to_path_buf();
    rt.spawn(async move {
        let outcome = capture(task_engine.clone(), db_path, options).await;
        let _ = weak.upgrade_in_event_loop(move |ui| {
            STATE.with_borrow_mut(|s| {
                s.capturing = false;
                s.stopping = false;
                s.started = None;
            });
            match verdict(&outcome) {
                Ok((path, size)) => succeed(&ui, &task_engine, path, size),
                Err(e) => fail(&ui, &task_engine, e),
            }
        });
    });
}

fn stop(ui: &MainWindow, engine: &Engine, rt: &Handle) {
    if !STATE.with_borrow(|s| s.capturing && !s.stopping) {
        return;
    }
    STATE.with_borrow_mut(|s| s.stopping = true);
    refresh(ui, engine);
    let weak = ui.as_weak();
    let task_engine = engine.clone();
    rt.spawn(async move {
        let stopped = match task_engine.client(Duration::ZERO).await {
            Some(c) => c.stop_diagnostics(&pb::EmptyReq {}).await.is_ok(),
            None => false,
        };
        if stopped {
            return;
        }
        let _ = weak.upgrade_in_event_loop(move |ui| {
            if STATE.with_borrow(|s| s.capturing) {
                STATE.with_borrow_mut(|s| s.stopping = false);
                refresh(&ui, &task_engine);
            }
        });
    });
}

/// `saveLogs`: first where (under the home directory by default), then the copy.
fn save_logs_ask(ui: &MainWindow, engine: &Engine) {
    if crate::logfile::log_files().is_empty() {
        STATE.with_borrow_mut(|s| {
            s.logs_failed = true;
            s.logs_status = tr("There is no log file to save.");
        });
        refresh(ui, engine);
        return;
    }
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map(PathBuf::from)
        .unwrap_or_default();
    let name = format!("throne-{}.log", stamp());
    let g = ui.global::<DiagnosticsState>();
    g.set_save_path(home.join(name).display().to_string().into());
    g.set_saving(true);
}

fn save_logs_to(ui: &MainWindow, engine: &Engine, text: &str) {
    let g = ui.global::<DiagnosticsState>();
    if text.trim().is_empty() {
        return;
    }
    g.set_saving(false);
    let path = crate::scanner_gui::expand_path(text);
    let files = crate::logfile::log_files();
    let result = if files.is_empty() {
        Err(std::io::Error::other("no log file"))
    } else {
        save_logs(&files, &path)
    };
    STATE.with_borrow_mut(|s| {
        s.logs_failed = result.is_err();
        s.logs_status = match result {
            Ok(size) => tr("Saved %1 (%2)")
                .replace("%1", &file_name(&path))
                .replace("%2", &crate::data_view::readable_size(size as i64)),
            Err(_) => tr("Cannot write to: %1").replace("%1", &path.display().to_string()),
        };
    });
    refresh(ui, engine);
}

/// The tab's `diag_` actions; false for anything else.
pub fn gui_action(
    ui: &MainWindow,
    engine: &Engine,
    rt: &Handle,
    db_path: &Path,
    name: &str,
) -> bool {
    let config_dir = db_path.parent().unwrap_or(db_path);
    match name {
        "diag_tick" => refresh(ui, engine),
        "diag_start" => start(ui, engine, rt, db_path),
        "diag_stop" => stop(ui, engine, rt),
        "diag_show" => {
            let last = STATE.with_borrow(|s| s.last_path.clone());
            show_in_folder(config_dir, last.as_deref());
        }
        "diag_open" => open_directory(config_dir),
        "diag_save_logs" => save_logs_ask(ui, engine),
        "diag_save_logs_ok" => {
            let text = ui.global::<DiagnosticsState>().get_save_path();
            save_logs_to(ui, engine, &text);
        }
        // Tests: `diag_options:<contention><trace><logs>` as 0/1, and `diag_save_logs_to:<path>`.
        _ if name.starts_with("diag_options:") => {
            let flags: Vec<bool> = name["diag_options:".len()..]
                .chars()
                .map(|c| c == '1')
                .collect();
            let g = ui.global::<DiagnosticsState>();
            g.set_contention(flags.first().copied().unwrap_or(false));
            g.set_trace(flags.get(1).copied().unwrap_or(false));
            g.set_include_logs(flags.get(2).copied().unwrap_or(false));
        }
        _ if name.starts_with("diag_save_logs_to:") => {
            save_logs_to(ui, engine, &name["diag_save_logs_to:".len()..]);
        }
        _ => return false,
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("throne-diag-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn clock_and_progress() {
        assert_eq!(clock_text(30_000), "0:30");
        assert_eq!(clock_text(29_001), "0:30");
        assert_eq!(clock_text(1), "0:01");
        assert_eq!(clock_text(0), "0:00");
        assert_eq!(clock_text(-5), "0:00");
        assert_eq!(clock_text(61_000), "1:01");
        let (fill, busy, text) = progress(10_000, false);
        assert!(!busy && (fill - 1.0 / 3.0).abs() < 1e-6);
        assert_eq!(text, "Recording… 0:20 left");
        assert_eq!(
            progress(30_000, false),
            (0.0, true, "Finishing…".to_owned())
        );
        assert_eq!(progress(100, true), (0.0, true, "Finishing…".to_owned()));
    }

    #[test]
    fn paths_and_files() {
        let dir = temp("paths");
        assert_eq!(directory(&dir.join("config")), dir.join("diagnostics"));
        let first = archive_path(&dir, "20261129-120000");
        assert_eq!(first, dir.join("throne-profile-20261129-120000.zip"));
        std::fs::write(&first, "x").unwrap();
        assert_eq!(
            archive_path(&dir, "20261129-120000"),
            dir.join("throne-profile-20261129-120000-2.zip")
        );

        let big = dir.join("big.log");
        let mut data = vec![b'a'; LOG_TAIL_BYTES as usize];
        data.extend_from_slice(b"TAIL");
        std::fs::write(&big, &data).unwrap();
        let tail = log_tail(&big);
        assert_eq!(tail.len() as u64, LOG_TAIL_BYTES);
        assert!(tail.ends_with(b"TAIL") && tail.starts_with(b"aaa"));
        assert!(log_tail(&dir.join("missing")).is_empty());

        let (a, b) = (dir.join("a.log"), dir.join("b.log"));
        std::fs::write(&a, "one\n").unwrap();
        std::fs::write(&b, "two\n").unwrap();
        let out = dir.join("saved.log");
        assert_eq!(save_logs(&[a, dir.join("gone"), b], &out).unwrap(), 8);
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "one\ntwo\n");
        assert!(save_logs(&[], &dir.join("missing/dir/x.log")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verdicts() {
        let mut o = Outcome::default();
        assert_eq!(
            verdict(&o).unwrap_err(),
            "Could not reach the core. See the log for details."
        );
        o.rpc_ok = true;
        o.core_error = "busy".into();
        assert_eq!(
            verdict(&o).unwrap_err(),
            "The core could not capture the profile: busy"
        );
        o.core_error.clear();
        o.empty = true;
        assert_eq!(
            verdict(&o).unwrap_err(),
            "The core returned an empty profile."
        );
        o.empty = false;
        o.path = PathBuf::from("/x/p.zip");
        o.save_error = "denied".into();
        assert_eq!(verdict(&o).unwrap_err(), "Could not save /x/p.zip: denied");
        o.save_error.clear();
        o.size = 5;
        assert_eq!(verdict(&o).unwrap(), (PathBuf::from("/x/p.zip"), 5));
    }

    #[test]
    fn client_json() {
        let live = Live {
            core_running: true,
            running_profile: None,
            tun: false,
            system_proxy: true,
        };
        let text = String::from_utf8(client_info(&live, None)).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["core_running"], true);
        assert_eq!(v["proxy_running"], false);
        assert_eq!(v["system_proxy"], true);
        assert_eq!(v["route_custom_dns"], false);
        assert!(text.starts_with("{\n    \"core_running\": true,"), "{text}");
        assert!(text.ends_with("}\n"));
    }
}
