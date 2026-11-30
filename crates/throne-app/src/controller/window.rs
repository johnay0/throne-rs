//! The main window's own state and events (`mainwindow_events.cpp`, `mainwindow_setup.cpp`, `saveWindowState`):
//! the geometry, size, splitter and bottom tab kept across runs; files dropped on the window; the animated
//! Start/Stop button with a start that is still connecting cancelled by a click; the Routing menu's right click;
//! the headless-running warning (`GuiStartup::WarnAboutHeadless`); the About dialog.

use std::cell::RefCell;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use slint::ComponentHandle;
use slint::winit_030::{EventResult, WinitWindowAccessor, winit};
use throne_engine::ConnectionState;

use super::Ctx;
use crate::window_state::{self as ws, ButtonState, Geometry, Rect, Splitter};

/// The splitter's handle (`QSplitter`'s default on the Fusion style).
const HANDLE_WIDTH: i32 = 6;

#[derive(Default)]
struct State {
    /// A start runs that this window asked for.
    starting: bool,
    /// Stop was clicked during that start (`stopPending`): it stops once the start settles.
    stop_held: bool,
    /// The window was shown at some point, so its geometry is worth saving.
    shown: bool,
    /// The geometry while not maximized (logical position and size).
    normal: Option<(f32, f32, f32, f32)>,
    /// The right button was let go last, and when (the Routing menu's right click).
    right_release: Option<Instant>,
    /// Files dropped and not yet imported.
    dropped: Vec<PathBuf>,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
}

fn with<T>(f: impl FnOnce(&mut State) -> T) -> T {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

/// Records what the window manager reports (and the drops) before Slint sees it.
fn on_window_event(ctx: &Ctx, window: &slint::Window, event: &winit::event::WindowEvent) {
    use winit::event::{ElementState, MouseButton, WindowEvent};
    match event {
        WindowEvent::DroppedFile(path) => {
            let first = with(|s| {
                s.dropped.push(path.clone());
                s.dropped.len() == 1
            });
            // winit sends one event per file: they are imported together once the batch is in.
            if first {
                let ctx = ctx.clone();
                slint::Timer::single_shot(Duration::from_millis(50), move || {
                    ctx.action("drop_files")
                });
            }
        }
        WindowEvent::MouseInput { state, button, .. } => {
            let right = *button == MouseButton::Right && *state == ElementState::Released;
            if *state == ElementState::Released {
                with(|s| s.right_release = right.then(Instant::now));
            }
        }
        WindowEvent::Resized(_) | WindowEvent::Moved(_) => {
            with(|s| s.shown = true);
            if !window.is_maximized() && !window.is_fullscreen() {
                let scale = window.scale_factor();
                let pos = window.position().to_logical(scale);
                let size = window.size().to_logical(scale);
                if size.width > 0.0 && size.height > 0.0 {
                    with(|s| s.normal = Some((pos.x, pos.y, size.width, size.height)));
                }
            }
        }
        _ => {}
    }
}

impl Ctx {
    /// `MainWindow`'s constructor: the saved geometry, size, splitter and bottom tab, and the event hook.
    pub(super) fn window_setup(&self, ui: &crate::MainWindow) {
        if let Some(db) = self.db() {
            let setting = |k: &str| db.setting(k).ok().flatten().unwrap_or_default();
            let window = ui.window();
            if let Some(g) = Geometry::from_setting(&setting("main_window_geometry")) {
                // Qt restores the client area where the frame was.
                let size = if g.maximized { g.normal } else { g.client };
                if size.width > 0 && size.height > 0 {
                    window.set_size(slint::LogicalSize::new(
                        size.width as f32,
                        size.height as f32,
                    ));
                }
                let at = if g.maximized { g.normal } else { g.frame };
                window.set_position(slint::LogicalPosition::new(at.x as f32, at.y as f32));
                if g.maximized {
                    window.set_maximized(true);
                }
            }
            if let Some((w, h)) = ws::parse_size(&setting("mw_size")) {
                window.set_size(slint::LogicalSize::new(w as f32, h as f32));
            }
            if let Some(f) =
                Splitter::from_setting(&setting("splitter_state")).and_then(|s| s.bottom_fraction())
            {
                ui.set_bottom_fraction(f.clamp(0.05, 0.95));
            }
            let tab = setting("stats_tab").trim().parse::<i32>().unwrap_or(0);
            ui.set_bottom_tab(tab.clamp(0, 3));
        }
        let ctx = self.clone();
        ui.window().on_winit_window_event(move |window, event| {
            on_window_event(&ctx, window, event);
            EventResult::Propagate
        });
    }

    /// `saveWindowState`: the geometry as Qt saves it, the normal size and the splitter's sizes.
    pub(super) fn save_window_state(&self) {
        let (Some(ui), Some(db)) = (self.ui.upgrade(), self.db()) else {
            return;
        };
        let window = ui.window();
        let (shown, normal) = with(|s| (s.shown || window.is_visible(), s.normal));
        if !shown {
            return;
        }
        let scale = window.scale_factor();
        let pos = window.position().to_logical(scale);
        let size = window.size().to_logical(scale);
        let maximized = window.is_maximized();
        let outer = window
            .with_winit_window(|w| w.outer_size().to_logical::<f32>(f64::from(scale)))
            .map_or((size.width, size.height), |o| (o.width, o.height));
        let rect = |x: f32, y: f32, w: f32, h: f32| Rect {
            x: x.round() as i32,
            y: y.round() as i32,
            width: w.round() as i32,
            height: h.round() as i32,
        };
        let client = rect(pos.x, pos.y, size.width, size.height);
        let normal = normal.map_or(client, |(x, y, w, h)| rect(x, y, w, h));
        let geometry = Geometry {
            frame: rect(pos.x, pos.y, outer.0, outer.1),
            normal,
            screen: 0,
            maximized,
            full_screen: window.is_fullscreen(),
            screen_width: 0,
            client,
        };
        let _ = db.set_setting("main_window_geometry", &geometry.to_setting());
        if !maximized {
            let _ = db.set_setting("mw_size", &format!("{}x{}", client.width, client.height));
        }
        let total = (ui.get_splitter_height() as i32 - HANDLE_WIDTH).max(0);
        let bottom = (total as f32 * ui.get_bottom_fraction()).round() as i32;
        let splitter = Splitter {
            sizes: vec![total - bottom, bottom],
            handle_width: HANDLE_WIDTH,
        };
        let _ = db.set_setting("splitter_state", &splitter.to_setting());
    }

    /// The toolbar's Start/Stop: during a start the click stops it once it settles (`stopPending`).
    pub(super) fn start_stop_clicked(&self) {
        let connecting = self.engine.state() == ConnectionState::Connecting || with(|s| s.starting);
        if connecting || self.rt.block_on(self.engine.running_profile()).is_some() {
            self.stop();
        } else {
            self.profile_start(self.profile_to_start());
        }
    }

    /// A stop asked for while this window's start runs waits for it; true when it was held.
    pub(super) fn hold_stop(&self) -> bool {
        let held = with(|s| {
            if s.starting {
                s.stop_held = true;
            }
            s.starting
        });
        if held {
            // A start still ranking is superseded; one past its claim logs the hold and stops after its build.
            self.engine.hold_stop();
        }
        if held && let Some(ui) = self.ui.upgrade() {
            self.render_start_stop(&ui);
        }
        held
    }

    pub(super) fn note_start_begins(&self) {
        with(|s| {
            s.starting = true;
            s.stop_held = false;
        });
    }

    /// `refresh_startstop_button`: state, mode, the kill switch's lock and the tool tip.
    pub(super) fn render_start_stop(&self, ui: &crate::MainWindow) {
        let state = self.engine.state();
        let running = self.rt.block_on(self.engine.running_profile()).is_some();
        let (starting, held) = with(|s| (s.starting, s.stop_held));
        let connecting = state == ConnectionState::Connecting || starting;
        let disconnecting = state == ConnectionState::Stopping;
        let button = ws::button_state(
            connecting,
            held,
            disconnecting,
            running,
            self.profile_to_start().is_some(),
        );
        let (tun, proxy) = (self.engine.tun(), self.engine.system_proxy());
        let mode = match (running, tun, proxy) {
            (false, _, _) => 0,
            (true, true, _) => 3,
            (true, false, true) => 2,
            _ => 1,
        };
        let setting_on = self
            .db()
            .is_some_and(|db| crate::assemble::settings(&db).kill_switch);
        let status = self.engine.kill_switch().status();
        let lock = crate::kill_switch::lock(setting_on, &status, running && tun);
        let mut tip = crate::i18n::tr(ws::button_tip(button));
        if let Some(l) = lock {
            tip.push('\n');
            tip.push_str(&crate::i18n::tr(crate::kill_switch::lock_text(l, &status)));
        }
        use crate::kill_switch::Lock;
        ui.set_ss_state(button as i32);
        ui.set_ss_mode(mode);
        ui.set_ss_lock(match lock {
            None => 0,
            Some(Lock::Pending) => 1,
            Some(Lock::Blocking) => 2,
            Some(Lock::Passing) => 3,
            Some(Lock::Fault) => 4,
        });
        ui.set_ss_tip(tip.into());
        // A held stop shows as Disconnecting on the tray too.
        ui.set_busy(connecting || disconnecting || button == ButtonState::Disconnecting);
    }

    /// The window's actions of this module; false for any other.
    pub(super) fn window_action(&self, name: &str) -> bool {
        let (verb, arg) = name.split_once(':').unwrap_or((name, ""));
        match verb {
            // A start of this window's settled: a held stop runs now.
            "start_done" => {
                let held = with(|s| {
                    s.starting = false;
                    std::mem::take(&mut s.stop_held)
                });
                self.dismiss_slow_operation();
                if held && arg == "1" {
                    self.stop();
                }
                self.refresh_labels();
            }
            "drop_files" => {
                let paths = with(|s| std::mem::take(&mut s.dropped));
                if !paths.is_empty() {
                    if let Some(ui) = self.ui.upgrade() {
                        let _ = ui.show();
                    }
                    self.import_from_files(&paths);
                }
            }
            // Debug builds: `drop_debug:PATH|PATH` drops files as the window manager would.
            "drop_debug" if cfg!(debug_assertions) => {
                with(|s| s.dropped.extend(arg.split('|').map(PathBuf::from)));
                self.action("drop_files");
            }
            "bottom_tab_changed" => {
                if let (Some(ui), Some(db)) = (self.ui.upgrade(), self.db()) {
                    let _ = db.set_setting("stats_tab", &ui.get_bottom_tab().to_string());
                }
            }
            // `eventFilter`'s double click on the splitter: both panes get half.
            "splitter_reset" => {
                if let Some(ui) = self.ui.upgrade() {
                    ui.set_bottom_fraction(0.5);
                }
            }
            // The Routing menu's routing profiles: a click chooses one, a right click opens its editor.
            "route_menu" => {
                let Ok(id) = arg.parse::<i64>() else {
                    return true;
                };
                let right = with(|s| {
                    s.right_release
                        .take()
                        .is_some_and(|t| t.elapsed() < Duration::from_millis(800))
                });
                if right {
                    self.routes_clicked("edit", id);
                } else {
                    self.action(&format!("tray_route:{id}"));
                }
            }
            // `show_startstop_menu`: the kill switch's Disable, while it is on.
            "ss_context" => {
                if self
                    .db()
                    .is_some_and(|db| crate::assemble::settings(&db).kill_switch)
                {
                    self.action("kill_switch_disable_confirm");
                }
            }
            "startup_headless" => self.warn_about_headless(arg == "1"),
            // Debug builds: closes the message box, for screenshots.
            "message_dismiss" if cfg!(debug_assertions) => {
                if let Some(ui) = self.ui.upgrade() {
                    ui.set_message(slint::SharedString::new());
                }
            }
            "actionAbout" => self.open_about(),
            "about_github" => open_url(ABOUT_GITHUB),
            "about_telegram" => open_url(ABOUT_TELEGRAM),
            "about_support" => open_url(ABOUT_SUPPORT),
            "about_close" => {
                if let Some(ui) = self.ui.upgrade() {
                    ui.set_about_open(false);
                }
            }
            "about_versions" => {
                if let Some(ui) = self.ui.upgrade() {
                    let mut v = ui.get_about_view();
                    let (sing_box, xray, go) = parse_core_versions(arg);
                    v.sing_box = sing_box.into();
                    v.xray = xray.into();
                    v.go = go.into();
                    ui.set_about_view(v);
                }
            }
            _ => return false,
        }
        true
    }

    /// `GuiStartup::WarnAboutHeadless`: a log line, and a notice unless started into the tray.
    fn warn_about_headless(&self, tray: bool) {
        let Some(holder) = crate::host_presence::other_headless() else {
            return;
        };
        let text = crate::i18n::tr("A background Throne (PID %1) is running on this computer (data directory: %2). Tun mode is unavailable here while it runs; stop it or use thronectl.")
            .replacen("%1", &holder.pid.to_string(), 1)
            .replacen("%2", &native_separators(&holder.data_dir), 1);
        self.log(format!("[Warn] {text}"));
        if !tray {
            self.message(format!(
                "{}\n\n{text}",
                crate::i18n::tr("Throne is running in the background")
            ));
        }
    }

    /// `DialogAbout`: the versions show "…" until `ThroneCore --version` answers (3 s at most).
    fn open_about(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let dots = slint::SharedString::from("…");
        ui.set_about_view(crate::AboutView {
            version: env!("CARGO_PKG_VERSION").into(),
            sing_box: dots.clone(),
            xray: dots.clone(),
            toolkit: SLINT_VERSION.into(),
            go: dots,
        });
        ui.set_about_open(true);
        let (core, weak) = (self.core_path.clone(), self.ui.clone());
        self.rt.spawn(async move {
            let output = core_version_output(core).await;
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.invoke_action(format!("about_versions:{output}").into());
            });
        });
    }
}

/// The Slint the window is built with (in place of 1.4.5's Qt line).
const SLINT_VERSION: &str = "1.16.1";
/// throne-rs's repository, where 1.4.5 links its own.
const ABOUT_GITHUB: &str = "https://github.com/johnay0/throne-rs";
/// throne-rs has no channel or donations of its own: these stay Throne's.
const ABOUT_TELEGRAM: &str = "https://t.me/ThroneProj";
const ABOUT_SUPPORT: &str =
    "https://github.com/throneproj/Throne/blob/dev/.github/donate/Donate.md";

fn open_url(url: &str) {
    let opener = if cfg!(windows) {
        "explorer"
    } else if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    let _ = std::process::Command::new(opener).arg(url).spawn();
}

/// `QDir::toNativeSeparators`.
fn native_separators(path: &str) -> String {
    if cfg!(windows) {
        path.replace('/', "\\")
    } else {
        path.to_owned()
    }
}

/// `ThroneCore --version`'s output, with stdin closed; killed after 3 s; empty if it cannot start.
async fn core_version_output(core: PathBuf) -> String {
    tokio::task::spawn_blocking(move || {
        let child = std::process::Command::new(core)
            .arg("--version")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn();
        let Ok(mut child) = child else {
            return String::new();
        };
        let deadline = Instant::now() + Duration::from_secs(3);
        while matches!(child.try_wait(), Ok(None)) {
            if Instant::now() >= deadline {
                let _ = child.kill();
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        child
            .wait_with_output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default()
    })
    .await
    .unwrap_or_default()
}

/// `showCoreVersions`: the "name: value" lines for sing-box, Xray-core and Go; "Unknown" for a missing one.
fn parse_core_versions(output: &str) -> (String, String, String) {
    let mut found = std::collections::HashMap::new();
    for line in output.split('\n') {
        if let Some(colon) = line.find(": ")
            && colon > 0
        {
            found.insert(&line[..colon], line[colon + 2..].trim().to_owned());
        }
    }
    let get = |k: &str| {
        found
            .get(k)
            .cloned()
            .unwrap_or_else(|| crate::i18n::tr("Unknown"))
    };
    (get("sing-box"), get("Xray-core"), get("Go"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_versions() {
        let out = "Throne: 1.4.5\nsing-box: 1.13.0-beta.2\nXray-core: 25.10.15\nGo: go1.25.3\n";
        assert_eq!(
            parse_core_versions(out),
            ("1.13.0-beta.2".into(), "25.10.15".into(), "go1.25.3".into())
        );
        assert_eq!(
            parse_core_versions(""),
            ("Unknown".into(), "Unknown".into(), "Unknown".into())
        );
    }
}
