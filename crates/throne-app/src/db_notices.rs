//! `NotifyError`'s reports (throne-db's `health`): the line goes to the log, the "Database error" notice to
//! `PostNotice`, which logs `notice: <title>: <text>` and, in the window, shows the passive warning.

use std::sync::{Mutex, OnceLock};

use crate::ui::ComponentHandle;

use crate::MainWindow;

fn window() -> &'static Mutex<Option<crate::ui::Weak<MainWindow>>> {
    static WINDOW: OnceLock<Mutex<Option<crate::ui::Weak<MainWindow>>>> = OnceLock::new();
    WINDOW.get_or_init(Default::default)
}

/// Installs the sink; until `attach_window`, notices are only logged (as headless does).
pub fn install() {
    throne_db::health::set_error_sink(|report| {
        if let Some(line) = &report.log {
            if report.warning {
                tracing::warn!("{line}");
            } else {
                tracing::error!("{line}");
            }
        }
        if let Some((title, text)) = &report.notice {
            let title = crate::i18n::tr(title);
            tracing::error!("notice: {title}: {text}");
            let ui = window().lock().unwrap_or_else(|e| e.into_inner()).clone();
            if let Some(ui) = ui {
                let message = format!("{title}\n\n{text}");
                // `ShowPassiveWarning`: the open box takes the new text.
                let _ = ui.upgrade_in_event_loop(move |ui| ui.set_message(message.into()));
            }
        }
    });
}

/// The window shows notices from now on.
pub fn attach_window(ui: &MainWindow) {
    *window().lock().unwrap_or_else(|e| e.into_inner()) = Some(ui.as_weak());
}
