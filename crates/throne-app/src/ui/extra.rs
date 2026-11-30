//! What MainWindow did in Slint code rather than through properties: the theme and fonts (`apply-theme`,
//! `apply-font`, `apply-log-font`).

use super::core::*;

impl MainWindow {
    /// `apply-theme`: the views take the colours of `theme` (or the system's) at the next frame.
    pub fn invoke_apply_theme(&self) {
        self.style.theme_dirty.set(true);
        request_repaint();
    }

    /// `apply-font`: only what is set replaces the default (family, size in points).
    pub fn invoke_apply_font(&self, family: SharedString, points: i32) {
        if !family.is_empty() {
            *self.style.font_family.borrow_mut() = family;
        }
        if points > 0 {
            self.style.font_points.set(points);
        }
        self.style.font_dirty.set(true);
        request_repaint();
    }

    /// `applyLogBrowserFont`: `log_font_family` (else monospace) and `log_font_size` (points, else 9).
    pub fn invoke_apply_log_font(&self, family: SharedString, points: i32) {
        self.set_log_font_family(if family.is_empty() {
            "monospace".into()
        } else {
            family
        });
        self.set_log_font_size(if points > 0 {
            points as f32 * 4.0 / 3.0
        } else {
            12.0
        });
    }
}

/// The style the views apply: fonts and whether the theme changed.
#[derive(Default)]
pub struct Style {
    pub theme_dirty: std::cell::Cell<bool>,
    pub font_dirty: std::cell::Cell<bool>,
    pub font_family: std::cell::RefCell<SharedString>,
    pub font_points: std::cell::Cell<i32>,
}
