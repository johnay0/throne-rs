//! Form pieces: labels in a column naming the field beside them, combo boxes, line edits, group boxes and framed
//! areas, the progress indicator.

use std::sync::Arc;

use egui::{
    Align, Color32, Galley, Id, Layout, Rect, Response, RichText, Sense, Stroke, Ui, Vec2, vec2,
};

use super::color::{enabled_color, mix};
use super::text::text_width;
use crate::ui::views::widgets::{Name, bold, palette};

/// `text` laid out to wrap at `width`, and the height of a row showing it (at least a control's, and `min_height`).
fn label_layout(ui: &Ui, text: RichText, width: f32, min_height: f32) -> (Arc<Galley>, f32) {
    let galley = egui::WidgetText::from(text).into_galley(
        ui,
        Some(egui::TextWrapMode::Wrap),
        width,
        egui::TextStyle::Body,
    );
    let h = galley
        .size()
        .y
        .max(ui.spacing().interact_size.y)
        .max(min_height);
    (galley, h)
}

/// Paints a laid out label in a `width` × `h` cell, vertically centred, as a label screen readers see.
fn paint_label(ui: &mut Ui, galley: Arc<Galley>, width: f32, h: f32, enabled: bool) -> Response {
    let (rect, r) = ui.allocate_exact_size(vec2(width, h), Sense::hover());
    let text = galley.text().to_owned();
    r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, enabled, &text));
    let y = rect.center().y - galley.size().y / 2.0;
    ui.painter()
        .galley(egui::pos2(rect.left(), y), galley, palette().foreground);
    r
}

/// A label in a column `width` wide, vertically centred on a control's height, wrapping when longer; its id names
/// the field beside it (`Name::By`).
pub fn label_cell(ui: &mut Ui, width: f32, text: impl Into<RichText>) -> Id {
    let (galley, h) = label_layout(ui, text.into(), width, 0.0);
    paint_label(ui, galley, width, h, true).id
}

/// `HorizontalLayout { Text { min-width: 200px; wrap } field }`: the label in a column of `label_width` (half its
/// colour when disabled), the field in the rest. `field` gets the label's id, to name itself by (`Name::By`).
pub fn labeled<R>(
    ui: &mut Ui,
    label: &str,
    enabled: bool,
    label_width: f32,
    field: impl FnOnce(&mut Ui, Id) -> R,
) -> R {
    labeled_h(ui, label, enabled, label_width, 0.0, field)
}

/// `labeled` with a row at least `min_height` tall, the label centred on it.
pub fn labeled_h<R>(
    ui: &mut Ui,
    label: &str,
    enabled: bool,
    label_width: f32,
    min_height: f32,
    field: impl FnOnce(&mut Ui, Id) -> R,
) -> R {
    let text = RichText::new(label).color(enabled_color(enabled));
    let (galley, h) = label_layout(ui, text, label_width, min_height);
    ui.allocate_ui_with_layout(
        vec2(ui.available_width(), h),
        Layout::left_to_right(Align::Center),
        |ui| {
            let id = paint_label(ui, galley, label_width, h, enabled).id;
            field(ui, id)
        },
    )
    .inner
}

/// A combo box over `options` showing `index`, called `name` for screen readers, `width` wide (0: the room left);
/// the index picked, if another one was.
pub fn combo<'n>(
    ui: &mut Ui,
    id: impl std::hash::Hash + std::fmt::Debug,
    name: impl Into<Name<'n>>,
    options: &[impl AsRef<str>],
    index: i32,
    width: f32,
    enabled: bool,
) -> Option<usize> {
    let mut chosen = None;
    let current = usize::try_from(index)
        .ok()
        .and_then(|i| options.get(i))
        .map(|o| o.as_ref().to_owned())
        .unwrap_or_default();
    let width = if width > 0.0 {
        width
    } else {
        ui.available_width().max(60.0)
    };
    let name = name.into();
    ui.add_enabled_ui(enabled, |ui| {
        let r = egui::ComboBox::from_id_salt(id)
            .width(width)
            .selected_text(current)
            .truncate()
            .show_ui(ui, |ui| {
                for (k, o) in options.iter().enumerate() {
                    if ui.selectable_label(k as i32 == index, o.as_ref()).clicked() {
                        chosen = Some(k);
                    }
                }
            });
        name.apply(r.response);
    });
    chosen.filter(|&k| k as i32 != index)
}

/// `combo` over `index` itself; whether it changed.
pub fn combo_mut<'n>(
    ui: &mut Ui,
    id: impl std::hash::Hash + std::fmt::Debug,
    name: impl Into<Name<'n>>,
    options: &[impl AsRef<str>],
    index: &mut i32,
    width: f32,
    enabled: bool,
) -> bool {
    match combo(ui, id, name, options, *index, width, enabled) {
        Some(k) => {
            *index = k as i32;
            true
        }
        None => false,
    }
}

/// A combo box's preferred width for `options`.
pub fn combo_width(ui: &Ui, options: &[String]) -> f32 {
    let font = egui::TextStyle::Button.resolve(ui.style());
    let widest = options
        .iter()
        .map(|o| text_width(ui, o, &font))
        .fold(0.0, f32::max);
    widest + ui.spacing().icon_width + ui.spacing().button_padding.x * 2.0 + 8.0
}

/// A single-line field filling the width.
pub fn line_edit(ui: &mut Ui, text: &mut String, placeholder: &str, enabled: bool) -> Response {
    ui.add_enabled(
        enabled,
        egui::TextEdit::singleline(text)
            .hint_text(placeholder)
            .desired_width(f32::INFINITY),
    )
}

/// A line edit over a value the controller owns (Slint's `LineEdit { text: prop; edited(t) => … }`): it keeps what
/// was typed until `prop` itself changes, so a value the controller normalises does not fight the typing. The text
/// typed this frame, if any. `reset` puts `prop` back into it now.
pub fn synced_edit(
    ui: &mut Ui,
    id: Id,
    prop: &str,
    hint: &str,
    width: f32,
    enabled: bool,
    reset: bool,
) -> (Option<String>, Response) {
    let (mut last, mut buf): (String, String) = ui
        .ctx()
        .data(|d| d.get_temp(id))
        .unwrap_or_else(|| (prop.to_owned(), prop.to_owned()));
    if last != prop || reset {
        last = prop.to_owned();
        buf = prop.to_owned();
    }
    let r = ui.add_enabled(
        enabled,
        egui::TextEdit::singleline(&mut buf)
            .id(id.with("edit"))
            .hint_text(hint)
            .desired_width(width),
    );
    let typed = r.changed().then(|| buf.clone());
    ui.ctx().data_mut(|d| d.insert_temp(id, (last, buf)));
    (typed, r)
}

/// Whether Enter was pressed in the field this frame (Slint's `accepted`).
pub fn entered(ui: &Ui, r: &Response) -> bool {
    r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
}

/// `GroupBox`: a bold title over a framed box.
pub fn group_box<R>(ui: &mut Ui, title: &str, content: impl FnOnce(&mut Ui) -> R) -> R {
    ui.label(RichText::new(title).strong().family(bold()));
    bordered(ui, palette().border, 4, 8, content)
}

/// A bordered box (`Rectangle { border-width: 1px; border-radius }`) as wide as the space, around its content.
pub fn bordered<R>(
    ui: &mut Ui,
    color: Color32,
    radius: u8,
    padding: i8,
    content: impl FnOnce(&mut Ui) -> R,
) -> R {
    egui::Frame::new()
        .stroke(Stroke::new(1.0, color))
        .corner_radius(radius)
        .inner_margin(egui::Margin::same(padding))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            content(ui)
        })
        .inner
}

/// A framed area (`border-width: 1px; border-color: Palette.border`) of exactly `size`, its content clipped to it.
pub fn framed<T>(
    ui: &mut Ui,
    size: Vec2,
    fill: Option<Color32>,
    content: impl FnOnce(&mut Ui) -> T,
) -> T {
    let p = palette();
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    if let Some(fill) = fill {
        ui.painter().rect_filled(rect, 0.0, fill);
    }
    ui.painter().rect_stroke(
        rect,
        0.0,
        Stroke::new(1.0, p.border),
        egui::StrokeKind::Inside,
    );
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect.shrink(1.0))
            .layout(Layout::top_down(Align::Min)),
    );
    child.set_clip_rect(rect.shrink(1.0).intersect(ui.clip_rect()));
    content(&mut child)
}

/// A 2 px accent line from `left` to `right` at `y` (a drag's drop place).
pub fn drop_line(ui: &Ui, left: f32, right: f32, y: f32) {
    ui.painter().rect_filled(
        Rect::from_min_max(egui::pos2(left, y - 1.0), egui::pos2(right, y + 1.0)),
        0.0,
        palette().accent_background,
    );
}

/// Slint's `ProgressIndicator`, `width` × `height`: `progress` (0..1) of it filled, or a sweeping segment while
/// negative (an unknown total).
pub fn progress_bar(ui: &mut Ui, progress: f32, width: f32, height: f32) {
    let p = palette();
    let (rect, _) = ui.allocate_exact_size(vec2(width, height), Sense::hover());
    let painter = ui.painter();
    let radius = height / 2.0;
    painter.rect_filled(rect, radius, mix(p.foreground, p.background, 0.15));
    if progress >= 0.0 {
        let mut done = rect;
        done.set_width(rect.width() * progress.clamp(0.0, 1.0));
        painter.rect_filled(done, radius, p.accent_background);
    } else {
        let t = ui.input(|i| i.time) as f32;
        let span = rect.width() * 0.3;
        let x = rect.left() + ((t * 0.8).fract() * (rect.width() + span)) - span;
        let seg = Rect::from_min_max(
            egui::pos2(x.max(rect.left()), rect.top()),
            egui::pos2((x + span).min(rect.right()), rect.bottom()),
        );
        if seg.width() > 0.0 {
            painter.rect_filled(seg, radius, p.accent_background);
        }
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(33));
    }
}
