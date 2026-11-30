//! Text: Slint's sizes against the body font, labels (titles, hints, coloured and wrapped lines), text painted elided
//! into a rect, tool tips, and character/byte offsets.

use egui::{Align, Color32, FontId, Rect, Response, RichText, Ui};

use super::color::muted;
use crate::ui::views::widgets::{bold, deflag, palette};

/// The window's body font size.
pub fn body_size(ui: &Ui) -> f32 {
    ui.style().text_styles[&egui::TextStyle::Body].size
}

/// A Slint pixel size scaled to the body font (Slint's default text was 13px).
pub fn px(ui: &Ui, n: f32) -> f32 {
    n * body_size(ui) / 13.0
}

/// A small text (`font-size: 11px`).
pub fn small(ui: &Ui, text: impl Into<String>) -> RichText {
    RichText::new(text).size(px(ui, 11.0))
}

/// The width `text` takes in `font`.
pub fn text_width(ui: &Ui, text: &str, font: &FontId) -> f32 {
    ui.ctx().fonts_mut(|f| {
        f.layout_no_wrap(text.to_owned(), font.clone(), Color32::WHITE)
            .size()
            .x
    })
}

/// A dialog's title (`Text { font-weight: 700; }`): bold, one line, elided.
pub fn title(ui: &mut Ui, text: &str) {
    ui.add(egui::Label::new(RichText::new(text).strong().family(bold())).truncate());
}

/// A bold line that wraps (`font-weight: 700`).
pub fn bold_label(ui: &mut Ui, s: &str) -> Response {
    ui.add(egui::Label::new(RichText::new(s).strong().family(bold())).wrap())
}

/// A word-wrapped line.
pub fn wrapped(ui: &mut Ui, text: &str) -> Response {
    ui.add(egui::Label::new(text).wrap())
}

/// A word-wrapped line in `color`, `size` points (0 for the body size).
pub fn text(ui: &mut Ui, s: &str, color: Color32, size: f32) -> Response {
    let mut t = RichText::new(s).color(color);
    if size > 0.0 {
        t = t.size(size);
    }
    ui.add(egui::Label::new(t).wrap())
}

/// The 11 px muted hint under a field.
pub fn hint(ui: &mut Ui, s: &str) -> Response {
    text(ui, s, muted(), 11.0)
}

/// A one-line label taking `width`, left-aligned and elided.
pub fn elided(ui: &mut Ui, width: f32, text: impl Into<RichText>) {
    let h = ui.spacing().interact_size.y;
    ui.allocate_ui_with_layout(
        egui::vec2(width.max(0.0), h),
        egui::Layout::left_to_right(Align::Center),
        |ui| {
            ui.set_min_width(width.max(0.0));
            ui.add(egui::Label::new(text.into()).truncate());
        },
    );
}

/// Paints `text` in `font` and `color` in `rect`: one line cut with "…", vertically centred, aligned by `align`.
/// Flags show as their letters (`deflag`).
pub fn paint_elided(ui: &Ui, rect: Rect, text: &str, font: &FontId, color: Color32, align: Align) {
    if text.is_empty() || rect.width() <= 0.0 {
        return;
    }
    let text = deflag(text);
    let mut job = egui::text::LayoutJob::simple_singleline(text.into_owned(), font.clone(), color);
    job.wrap = egui::text::TextWrapping::truncate_at_width(rect.width());
    let galley = ui.ctx().fonts_mut(|f| f.layout_job(job));
    paint_galley(ui, rect, galley, color, align);
}

/// `paint_elided` for a styled text (bold, coloured) in the body font.
pub fn paint_rich_elided(ui: &Ui, rect: Rect, text: RichText, align: Align) {
    let galley = egui::WidgetText::from(text).into_galley(
        ui,
        Some(egui::TextWrapMode::Truncate),
        rect.width().max(1.0),
        egui::TextStyle::Body,
    );
    paint_galley(ui, rect, galley, palette().foreground, align);
}

fn paint_galley(
    ui: &Ui,
    rect: Rect,
    galley: std::sync::Arc<egui::Galley>,
    color: Color32,
    align: Align,
) {
    let x = match align {
        Align::Min => rect.left(),
        Align::Center => rect.center().x - galley.size().x / 2.0,
        Align::Max => rect.right() - galley.size().x,
    };
    let pos = egui::pos2(x, rect.center().y - galley.size().y / 2.0);
    ui.painter()
        .with_clip_rect(rect.intersect(ui.clip_rect()))
        .galley(pos, galley, color);
}

/// `TipArea`/`TipText`: the tip while hovered, when there is one.
pub fn tip(r: Response, text: &str) -> Response {
    if text.is_empty() {
        r
    } else {
        r.on_hover_text(text)
    }
}

/// A byte offset in `s` for a character index (egui's cursors count characters, the controller bytes).
pub fn byte_offset(s: &str, chars: usize) -> usize {
    s.char_indices().nth(chars).map_or(s.len(), |(b, _)| b)
}

/// The character index of a byte offset.
pub fn char_index(s: &str, bytes: usize) -> usize {
    let b = bytes.min(s.len());
    s.char_indices().take_while(|(i, _)| *i < b).count()
}
