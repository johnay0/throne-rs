//! Slint's overlays (`Rectangle { background: #00000080; TouchArea { } Rectangle { … border-radius: 6px; } }`) as
//! egui modals, and the footer/body split of the dialogs whose buttons sit at the bottom.

use egui::{Align, Color32, Id, Layout, Rect, Stroke, Ui, Vec2, vec2};

use crate::ui::views::widgets::palette;

/// The dimmed window under an overlay (`#00000080`).
const BACKDROP: Color32 = Color32::from_black_alpha(128);
/// The box's padding (`VerticalBox`'s).
const PAD: f32 = 12.0;

/// The item spacing the settings and routing dialogs lay out with (their `VerticalBox`es' 6 px between rows); the
/// other dialogs keep egui's and space their rows themselves.
pub const BOX_SPACING: Vec2 = vec2(8.0, 6.0);

/// How tall an overlay is.
#[derive(Clone, Copy, Debug)]
pub enum Height {
    /// Its content's height, up to the window's less the margin; the content scrolls beyond.
    Fit,
    /// Its content's height, laid out in the room the overlay had the frame before (the main window's overlays).
    Content,
    /// Its content's height, the content given the window's less the margin as its room, to size its scroll areas
    /// by (the settings and routing dialogs that are not full height).
    Bounded,
    /// `min(px, parent.height - margin)`: exactly that tall.
    Max(f32),
    /// `parent.height - margin`.
    Full,
}

/// How an overlay was asked to close: Escape (Qt's `reject`), or a click outside it. Most overlays ignore the
/// latter, as their backdrop's `TouchArea { }` swallowed it; otp_codes.slint and tray_picker.slint closed on it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Closing {
    pub escape: bool,
    pub outside: bool,
}

/// An overlay: modal and centred (or at `top`), `min(width, parent.width - margin)` wide, as tall as `height`
/// says, with `margin` 40 px unless set.
pub struct Overlay<'a> {
    id: &'a str,
    width: f32,
    height: Height,
    margin: f32,
    top: Option<f32>,
    spacing: Option<Vec2>,
}

impl<'a> Overlay<'a> {
    pub fn new(id: &'a str, width: f32, height: Height) -> Self {
        Self {
            id,
            width,
            height,
            margin: 40.0,
            top: None,
            spacing: None,
        }
    }

    /// The room left around it (route_editor.slint's is 30 px).
    pub fn margin(mut self, margin: f32) -> Self {
        self.margin = margin;
        self
    }

    /// Its top this far down the window instead of centred (the command palette's).
    pub fn top(mut self, top: f32) -> Self {
        self.top = Some(top);
        self
    }

    /// The content's item spacing.
    pub fn spacing(mut self, spacing: Vec2) -> Self {
        self.spacing = Some(spacing);
        self
    }

    /// Draws it; what `content` returned and how it was asked to close.
    pub fn show<T>(self, ctx: &egui::Context, content: impl FnOnce(&mut Ui) -> T) -> (T, Closing) {
        let p = palette();
        let screen = ctx.content_rect();
        let id = Id::unique(("overlay", self.id));
        let mut area = egui::Modal::default_area(id);
        if let Some(top) = self.top {
            area = area.anchor(egui::Align2::CENTER_TOP, vec2(0.0, top));
        }
        let frame = egui::Frame::new()
            .fill(p.background)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(6)
            .inner_margin(egui::Margin::same(PAD as i8));
        let inner_w = self.width.min(screen.width() - self.margin) - 2.0 * PAD;
        let max_h = screen.height() - self.margin - 2.0 * PAD;
        let r = egui::Modal::new(id)
            .area(area)
            .backdrop_color(BACKDROP)
            .frame(frame)
            .show(ctx, |ui| {
                if let Some(s) = self.spacing {
                    ui.spacing_mut().item_spacing = s;
                }
                ui.set_width(inner_w);
                match self.height {
                    // The modal's room is last frame's size: the scroll area claims its height to grow it.
                    Height::Fit => {
                        egui::ScrollArea::vertical()
                            .max_height(max_h)
                            .min_scrolled_height(max_h)
                            .auto_shrink([false, true])
                            .show(ui, content)
                            .inner
                    }
                    Height::Content => content(ui),
                    Height::Bounded => {
                        ui.set_max_height(max_h);
                        content(ui)
                    }
                    Height::Max(h) => fixed(ui, inner_w, (h - 2.0 * PAD).min(max_h), content),
                    Height::Full => fixed(ui, inner_w, max_h, content),
                }
            });
        let outside = r.backdrop_response.clicked() || r.response.should_close();
        let escape = r.is_top_modal
            && !r.any_popup_open
            && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
        (r.inner, Closing { escape, outside })
    }
}

/// The content exactly `h` tall (at least 60 px), so a footer sits at the bottom.
fn fixed<T>(ui: &mut Ui, w: f32, h: f32, content: impl FnOnce(&mut Ui) -> T) -> T {
    let h = h.max(60.0);
    let rect = Rect::from_min_size(ui.cursor().min, vec2(w, h));
    ui.set_height(h);
    ui.scope_builder(egui::UiBuilder::new().max_rect(rect), content)
        .inner
}

/// `Overlay::new(id, width, height).show(ctx, content)`.
pub fn overlay<T>(
    ctx: &egui::Context,
    id: &str,
    width: f32,
    height: Height,
    content: impl FnOnce(&mut Ui) -> T,
) -> (T, Closing) {
    Overlay::new(id, width, height).show(ctx, content)
}

/// The settings and routing dialogs' overlay: `overlay` with their `BOX_SPACING` between rows.
pub fn box_overlay<T>(
    ctx: &egui::Context,
    id: &str,
    width: f32,
    height: Height,
    content: impl FnOnce(&mut Ui) -> T,
) -> (T, Closing) {
    Overlay::new(id, width, height)
        .spacing(BOX_SPACING)
        .show(ctx, content)
}

/// The rows below a stretching area: drawn at the bottom of the space left, which `body` (drawn after) then fills.
pub fn footer<T>(
    ui: &mut Ui,
    id: impl std::hash::Hash + std::fmt::Debug,
    content: impl FnOnce(&mut Ui) -> T,
) -> T {
    egui::Panel::bottom(("kit-footer", id))
        .frame(egui::Frame::NONE.inner_margin(egui::Margin {
            top: 6,
            ..Default::default()
        }))
        .show_separator_line(false)
        .resizable(false)
        .show(ui, content)
        .inner
}

/// The area above the footer, filling what is left.
pub fn body<T>(ui: &mut Ui, content: impl FnOnce(&mut Ui) -> T) -> T {
    egui::CentralPanel::no_frame().show(ui, content).inner
}

/// A column whose one-row `footer` sits at the bottom and whose `body` takes the height above it.
pub fn with_footer<B, F>(
    ui: &mut Ui,
    footer_row: impl FnOnce(&mut Ui) -> F,
    content: impl FnOnce(&mut Ui) -> B,
) -> (B, F) {
    let f = footer(ui, "with-footer", |ui| ui.horizontal(footer_row).inner);
    let b = body(ui, |ui| {
        ui.with_layout(Layout::top_down(Align::Min), |ui| {
            ui.set_width(ui.available_width());
            content(ui)
        })
        .inner
    });
    (b, f)
}
