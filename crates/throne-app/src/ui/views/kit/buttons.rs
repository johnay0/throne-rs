//! Buttons: Slint's `Button` (accented when `primary`), rows of them, and the flat painted buttons of the main
//! window (`MenuButton`, `ToolToggle`).

use egui::{Align, Color32, Layout, Response, RichText, Sense, Ui, Vec2};

use super::color::alpha;
use super::text::text_width;
use crate::ui::views::widgets::palette;

/// A Slint `Button`: in the accent colours when `primary` and enabled (a disabled one looks like any other).
pub fn button(ui: &mut Ui, text: &str, primary: bool, enabled: bool) -> Response {
    let b = if primary && enabled {
        let p = palette();
        egui::Button::new(RichText::new(text).color(p.accent_foreground)).fill(p.accent_background)
    } else {
        egui::Button::new(text)
    };
    ui.add_enabled(enabled, b)
}

/// A button of a row, reported by its `key`.
pub struct Btn<'a> {
    pub text: String,
    pub key: &'a str,
    pub primary: bool,
    pub enabled: bool,
    pub tip: String,
}

impl<'a> Btn<'a> {
    pub fn new(text: impl Into<String>, key: &'a str) -> Self {
        Self {
            text: text.into(),
            key,
            primary: false,
            enabled: true,
            tip: String::new(),
        }
    }
    pub fn primary(mut self) -> Self {
        self.primary = true;
        self
    }
    pub fn primary_if(mut self, primary: bool) -> Self {
        self.primary = primary;
        self
    }
    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
    pub fn tip(mut self, tip: impl Into<String>) -> Self {
        self.tip = tip.into();
        self
    }
    fn show(&self, ui: &mut Ui) -> bool {
        let r = button(ui, &self.text, self.primary, self.enabled);
        let r = if self.tip.is_empty() {
            r
        } else {
            r.on_hover_text(&self.tip).on_disabled_hover_text(&self.tip)
        };
        r.clicked()
    }
}

/// `buttons` ending at the right edge, in their order; the index of the one clicked.
fn right_aligned(ui: &mut Ui, buttons: &[Btn<'_>]) -> Option<usize> {
    let mut clicked = None;
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        for (i, b) in buttons.iter().enumerate().rev() {
            if b.show(ui) {
                clicked = Some(i);
            }
        }
    });
    clicked
}

/// A row of buttons: `left` from the left, `right` ending at the right edge, in their order; the key of the one
/// clicked.
pub fn bar<'a>(ui: &mut Ui, left: &[Btn<'a>], right: &[Btn<'a>]) -> Option<&'a str> {
    let mut clicked = None;
    ui.horizontal(|ui| {
        for b in left {
            if b.show(ui) {
                clicked = Some(b.key);
            }
        }
        if let Some(i) = right_aligned(ui, right) {
            clicked = Some(right[i].key);
        }
    });
    clicked
}

/// Buttons at the right end of the row being laid out (`HorizontalBox { alignment: end; }`), in the order given;
/// the index of the one clicked. `primary` marks the accented one, -1 none.
pub fn right_buttons(ui: &mut Ui, labels: &[&str], primary: i32) -> Option<usize> {
    let buttons: Vec<Btn<'_>> = labels
        .iter()
        .enumerate()
        .map(|(i, l)| Btn::new(*l, "").primary_if(i as i32 == primary))
        .collect();
    right_aligned(ui, &buttons)
}

/// A flat button with a hover tint and centred text (`MenuButton`, the corner's buttons).
pub fn flat_button(ui: &mut Ui, text: impl Into<RichText>, h: f32, pad: f32) -> Response {
    let p = palette();
    let galley = egui::WidgetText::from(text.into()).into_galley(
        ui,
        Some(egui::TextWrapMode::Extend),
        f32::INFINITY,
        egui::TextStyle::Body,
    );
    let (rect, r) = ui.allocate_exact_size(Vec2::new(galley.size().x + pad, h), Sense::click());
    r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, galley.text()));
    if r.hovered() {
        ui.painter().rect_filled(rect, 4.0, p.alternate_background);
    }
    let pos = rect.center() - galley.size() / 2.0;
    ui.painter().galley(pos, galley, p.foreground);
    r
}

/// A flat tool button: hover tint, `checked` with the accent's border (`ToolToggle`). A toggle button named `text`
/// to screen readers.
pub fn tool_toggle(ui: &mut Ui, text: &str, checked: bool, min_w: f32, h: f32) -> Response {
    let p = palette();
    let font = egui::TextStyle::Body.resolve(ui.style());
    let w = (text_width(ui, text, &font) + 12.0).max(min_w);
    let (rect, r) = ui.allocate_exact_size(Vec2::new(w, h), Sense::click());
    r.widget_info(|| egui::WidgetInfo::selected(egui::Role::Button, true, checked, text));
    let bg = if checked {
        alpha(p.accent_background, 0.18)
    } else if r.hovered() {
        p.alternate_background
    } else {
        Color32::TRANSPARENT
    };
    ui.painter().rect_filled(rect, 4.0, bg);
    if checked {
        ui.painter().rect_stroke(
            rect,
            4.0,
            egui::Stroke::new(1.0, p.accent_background),
            egui::StrokeKind::Inside,
        );
    }
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        text,
        font,
        p.foreground,
    );
    r
}
