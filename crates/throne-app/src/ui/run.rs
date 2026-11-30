//! The UI loop: eframe's window, the jobs other threads queued, the timers, and the window commands the controller
//! asked for (show, hide, size, position).

use std::time::Instant;

use super::core::*;
use super::views::{self, Pending};

struct App {
    window: MainWindow,
    quitting: bool,
    shown: Option<bool>,
}

impl App {
    fn housekeeping(&mut self, ctx: &egui::Context) {
        run_queued();
        if let Some(next) = poll_timers() {
            ctx.request_repaint_after(next.saturating_duration_since(Instant::now()));
        }
        // Jobs a timer queued run now rather than a frame later.
        run_queued();
        let w = self.window.window();
        if quit_requested() && !self.quitting {
            self.quitting = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        let shown = w.visible.get();
        if self.shown != Some(shown) || w.visibility_changed.replace(false) {
            self.shown = Some(shown);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(shown));
            if shown {
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            }
        }
        if let Some(size) = w.size.take() {
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(
                size.width,
                size.height,
            )));
        }
        if let Some(pos) = w.position.take() {
            ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(egui::pos2(
                pos.x, pos.y,
            )));
        }
        if let Some(m) = w.minimized.take() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(m));
        }
        if let Some(m) = w.maximized.take() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(m));
        }
        if w.focus.replace(false) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }
        let (events, moved) = ctx.input(|i| {
            let vp = i.viewport();
            let before = (w.current_size.get(), w.current_position.get());
            if let Some(r) = vp.inner_rect {
                w.current_size.set(LogicalSize::new(r.width(), r.height()));
            }
            if let Some(r) = vp.outer_rect {
                w.current_position
                    .set(LogicalPosition::new(r.min.x, r.min.y));
                w.outer_size.set(LogicalSize::new(r.width(), r.height()));
            }
            w.is_maximized.set(vp.maximized.unwrap_or(false));
            w.is_minimized.set(vp.minimized.unwrap_or(false));
            w.is_fullscreen.set(vp.fullscreen.unwrap_or(false));
            let mut events: Vec<WindowEvent> = i
                .raw
                .dropped_files
                .iter()
                .map(|f| f.path().to_path_buf())
                .map(WindowEvent::DroppedFile)
                .collect();
            for e in &i.events {
                if let egui::Event::PointerButton {
                    button,
                    pressed: false,
                    ..
                } = e
                {
                    events.push(WindowEvent::MouseReleased {
                        right: *button == egui::PointerButton::Secondary,
                    });
                }
            }
            let moved = before != (w.current_size.get(), w.current_position.get());
            (events, moved)
        });
        for e in &events {
            w.emit(e);
        }
        if moved {
            w.emit(&WindowEvent::Moved);
        }
        // The close button: the controller decides (hide to the tray, or quit through `quit_event_loop`).
        if !self.quitting && ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            let response = w
                .close_requested
                .borrow()
                .as_ref()
                .map_or(CloseRequestResponse::HideWindow, |f| f());
            if response == CloseRequestResponse::HideWindow {
                w.set_shown(false);
            }
        }
    }
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.housekeeping(ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let mut pending = Pending::default();
        views::draw(ui, &self.window, &mut pending);
        // Callbacks run after drawing, when no state is borrowed.
        pending.run(&self.window);
    }
}

/// Runs the window until `quit_event_loop`; a hidden window keeps the loop (and the tray) alive.
pub fn run_until_quit(window: &MainWindow) -> Result<(), PlatformError> {
    let shown = window.window().is_visible();
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("Throne")
        .with_app_id("throne")
        .with_inner_size([1100.0, 720.0])
        .with_min_inner_size([680.0, 440.0])
        .with_drag_and_drop(true)
        .with_visible(shown);
    if let Some((w, h, rgba)) = window.get_window_icon().rgba() {
        viewport = viewport.with_icon(egui::IconData {
            rgba,
            width: w,
            height: h,
        });
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    let window = window.clone();
    eframe::run_native(
        "Throne",
        options,
        Box::new(move |cc| {
            set_context(cc.egui_ctx.clone());
            views::setup(&cc.egui_ctx);
            Ok(Box::new(App {
                window,
                quitting: false,
                shown: Some(shown),
            }))
        }),
    )
    .map_err(|e| PlatformError(e.to_string()))
}
