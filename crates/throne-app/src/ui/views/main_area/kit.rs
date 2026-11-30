//! Small pieces the main window's views share: tool tips, menu items, popups opened at a point, Slint's colour
//! helpers and text measuring.

use egui::{Color32, FontId, Id, Pos2, Rect, Response, RichText, Sense, Ui, Vec2};

use crate::ui::views::widgets::palette;

/// `TipArea`/`TipText`: the tip while hovered, when there is one.
pub fn tip(r: Response, text: &str) -> Response {
    if text.is_empty() {
        r
    } else {
        r.on_hover_text(text.to_owned())
    }
}

/// A menu item; true when chosen.
pub fn item(ui: &mut Ui, title: &str) -> bool {
    ui.button(title).clicked()
}

/// A menu item that may be disabled.
pub fn item_enabled(ui: &mut Ui, enabled: bool, title: &str) -> bool {
    ui.add_enabled(enabled, egui::Button::new(title)).clicked()
}

/// A greyed label item ("Choose profile:", "Show:").
pub fn item_label(ui: &mut Ui, title: &str) {
    ui.add_enabled(false, egui::Button::new(title));
}

/// A checkable menu item (`checkable: true`), with the check mark before its title.
pub fn item_checked(ui: &mut Ui, checked: bool, title: &str) -> bool {
    let mut c = checked;
    ui.checkbox(&mut c, title).clicked()
}

/// Slint's `color.with-alpha(a)`.
pub fn alpha(c: Color32, a: f32) -> Color32 {
    let [r, g, b, _] = c.to_srgba_unmultiplied();
    Color32::from_rgba_unmultiplied(r, g, b, (a.clamp(0.0, 1.0) * 255.0).round() as u8)
}

/// Slint's `color.transparentize(t)`: the alpha times 1 - t.
pub fn transparentize(c: Color32, t: f32) -> Color32 {
    let [r, g, b, a] = c.to_srgba_unmultiplied();
    Color32::from_rgba_unmultiplied(r, g, b, (a as f32 * (1.0 - t)).round() as u8)
}

/// `#rrggbbaa` / `#rrggbb` literals.
pub const fn rgb(v: u32) -> Color32 {
    Color32::from_rgb((v >> 16) as u8, (v >> 8) as u8, v as u8)
}

pub fn rgba(v: u32) -> Color32 {
    Color32::from_rgba_unmultiplied((v >> 24) as u8, (v >> 16) as u8, (v >> 8) as u8, v as u8)
}

/// The window's body font size.
pub fn body_size(ui: &Ui) -> f32 {
    ui.style().text_styles[&egui::TextStyle::Body].size
}

/// Fluent's body text in tables (`14 * 0.0769rem`).
pub fn table_font(ui: &Ui) -> FontId {
    FontId::proportional(body_size(ui) * 14.0 * 0.0769)
}

/// The width `text` takes in `font`.
pub fn text_width(ui: &Ui, text: &str, font: &FontId) -> f32 {
    ui.ctx().fonts_mut(|f| {
        f.layout_no_wrap(text.to_owned(), font.clone(), Color32::WHITE)
            .size()
            .x
    })
}

/// Paints `text` at `pos` (left, vertically centred in `rect`), cut with "…" to `max_w`.
pub fn paint_elided(
    ui: &Ui,
    rect: Rect,
    text: &str,
    font: &FontId,
    color: Color32,
    align: egui::Align,
) {
    if text.is_empty() || rect.width() <= 0.0 {
        return;
    }
    let text = crate::ui::views::widgets::deflag(text);
    let mut job = egui::text::LayoutJob::simple_singleline(text.into_owned(), font.clone(), color);
    job.wrap = egui::text::TextWrapping::truncate_at_width(rect.width());
    let galley = ui.ctx().fonts_mut(|f| f.layout_job(job));
    let x = match align {
        egui::Align::Min => rect.left(),
        egui::Align::Center => rect.center().x - galley.size().x / 2.0,
        egui::Align::Max => rect.right() - galley.size().x,
    };
    let pos = egui::pos2(x, rect.center().y - galley.size().y / 2.0);
    ui.painter()
        .with_clip_rect(rect.intersect(ui.clip_rect()))
        .galley(pos, galley, color);
}

/// A popup menu opened by code at a point (Slint's `ContextMenuArea.show(point)`); `open` opens it there.
pub fn menu_at<R>(
    ui: &Ui,
    id: Id,
    open: Option<Pos2>,
    content: impl FnOnce(&mut Ui) -> R,
) -> Option<R> {
    let ctx = ui.ctx();
    let pos_id = id.with("pos");
    if let Some(pos) = open {
        ctx.data_mut(|d| d.insert_temp(pos_id, pos));
        egui::Popup::open_id(ctx, id);
    }
    if !egui::Popup::is_id_open(ctx, id) {
        return None;
    }
    let pos = ctx.data(|d| d.get_temp::<Pos2>(pos_id)).unwrap_or_default();
    egui::Popup::new(id, ctx.clone(), pos, ui.layer_id())
        .kind(egui::PopupKind::Menu)
        .layout(egui::Layout::top_down_justified(egui::Align::Min))
        .style(egui::containers::menu::menu_style)
        .info(egui::UiStackInfo::new(egui::UiKind::Menu))
        .open_memory(None)
        .show(content)
        .map(|r| r.inner)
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

/// How an overlay was asked to close: Escape, or a click outside it.
pub struct Closing {
    pub escape: bool,
    pub outside: bool,
}

/// A Slint overlay box over a dimmed window: `width` (at most the window's less 40 px), its top at `top` or centred,
/// `height` fixed when given (at most the window's less 40 px).
pub fn overlay<T>(
    ctx: &egui::Context,
    id: &str,
    width: f32,
    height: Option<f32>,
    top: Option<f32>,
    content: impl FnOnce(&mut Ui) -> T,
) -> (T, Closing) {
    let p = palette();
    let id = Id::unique(("overlay", id));
    let screen = ctx.content_rect();
    let w = width.min(screen.width() - 40.0);
    let mut area = egui::Modal::default_area(id);
    if let Some(top) = top {
        area = area.anchor(egui::Align2::CENTER_TOP, egui::vec2(0.0, top));
    }
    let frame = egui::Frame::window(&ctx.global_style())
        .fill(p.background)
        .stroke(egui::Stroke::new(1.0, p.border))
        .corner_radius(6)
        .inner_margin(egui::Margin::same(12));
    let escape = ctx.input(|i| i.key_pressed(egui::Key::Escape));
    let r = egui::Modal::new(id)
        .area(area)
        .frame(frame)
        .show(ctx, |ui| {
            ui.set_width(w - 24.0);
            if let Some(h) = height {
                let h = h.min(screen.height() - 40.0) - 24.0;
                ui.set_height(h);
                ui.set_max_height(h);
            }
            content(ui)
        });
    let close = r.should_close();
    (
        r.inner,
        Closing {
            escape: close && escape,
            outside: close && !escape,
        },
    )
}

/// A dialog's bold title.
pub fn title(ui: &mut Ui, text: &str) {
    ui.label(
        RichText::new(text)
            .strong()
            .family(crate::ui::views::widgets::bold()),
    );
}

/// A primary (accent) button.
pub fn primary(ui: &mut Ui, text: &str) -> Response {
    let p = palette();
    ui.add(
        egui::Button::new(RichText::new(text).color(p.accent_foreground)).fill(p.accent_background),
    )
}

/// Whether an overlay shows for the first frame (it was not drawn the frame before), to focus its field.
pub fn opened(ctx: &egui::Context, key: &str) -> bool {
    let id = Id::unique(("opened", key));
    let now = ctx.cumulative_pass_nr();
    let prev = ctx.data(|d| d.get_temp::<u64>(id));
    ctx.data_mut(|d| d.insert_temp(id, now));
    prev.is_none_or(|p| p + 1 < now)
}
