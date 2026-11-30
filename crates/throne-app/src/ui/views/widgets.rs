//! What every view shares: the palette (the `theme` setting's colours or the system's), applying theme and fonts,
//! the modal dialog frame Slint's overlays had, and small helpers.

use std::cell::RefCell;

use egui::{Color32, RichText};

use crate::ui::core::*;

/// Slint's `Palette`, worked out from `theme` (custom) or egui's own light/dark visuals.
#[derive(Clone, Copy, Debug)]
pub struct Palette {
    pub dark: bool,
    pub background: Color32,
    pub foreground: Color32,
    pub alternate_background: Color32,
    pub control_background: Color32,
    pub control_foreground: Color32,
    pub accent_background: Color32,
    pub accent_foreground: Color32,
    pub selection_background: Color32,
    pub selection_foreground: Color32,
    pub border: Color32,
    pub base: Color32,
    /// Secondary text (Slint's `foreground` at reduced opacity).
    pub muted: Color32,
}

impl Palette {
    /// The fluent style's defaults, which the Slint UI used.
    pub fn system(dark: bool) -> Self {
        if dark {
            Self {
                dark,
                background: Color32::from_rgb(0x1c, 0x1c, 0x1c),
                foreground: Color32::from_rgb(0xff, 0xff, 0xff),
                alternate_background: Color32::from_rgb(0x2b, 0x2b, 0x2b),
                control_background: Color32::from_rgb(0x2d, 0x2d, 0x2d),
                control_foreground: Color32::from_rgb(0xff, 0xff, 0xff),
                accent_background: Color32::from_rgb(0x60, 0xcd, 0xff),
                accent_foreground: Color32::from_rgb(0x00, 0x00, 0x00),
                selection_background: Color32::from_rgb(0x00, 0x5f, 0xb8),
                selection_foreground: Color32::from_rgb(0xff, 0xff, 0xff),
                border: Color32::from_rgb(0x3d, 0x3d, 0x3d),
                base: Color32::from_rgb(0x20, 0x20, 0x20),
                muted: Color32::from_rgb(0xa0, 0xa0, 0xa0),
            }
        } else {
            Self {
                dark,
                background: Color32::from_rgb(0xfa, 0xfa, 0xfa),
                foreground: Color32::from_rgb(0x1a, 0x1a, 0x1a),
                alternate_background: Color32::from_rgb(0xf3, 0xf3, 0xf3),
                control_background: Color32::from_rgb(0xff, 0xff, 0xff),
                control_foreground: Color32::from_rgb(0x1a, 0x1a, 0x1a),
                accent_background: Color32::from_rgb(0x00, 0x5f, 0xb8),
                accent_foreground: Color32::from_rgb(0xff, 0xff, 0xff),
                selection_background: Color32::from_rgb(0x00, 0x5f, 0xb8),
                selection_foreground: Color32::from_rgb(0xff, 0xff, 0xff),
                border: Color32::from_rgb(0xd1, 0xd1, 0xd1),
                base: Color32::from_rgb(0xff, 0xff, 0xff),
                muted: Color32::from_rgb(0x60, 0x60, 0x60),
            }
        }
    }

    pub fn from_theme(t: &crate::ThemeColors, system_dark: bool) -> Self {
        if !t.custom {
            return Self::system(system_dark);
        }
        let c = |c: Color| c.to_egui();
        let fg = c(t.foreground);
        Self {
            dark: t.dark,
            background: c(t.background),
            foreground: fg,
            alternate_background: c(t.alternate_background),
            control_background: c(t.control_background),
            control_foreground: c(t.control_foreground),
            accent_background: c(t.accent_background),
            accent_foreground: c(t.accent_foreground),
            selection_background: c(t.selection_background),
            selection_foreground: c(t.selection_foreground),
            border: c(t.border),
            base: c(t.base),
            muted: fg.gamma_multiply(0.65),
        }
    }

    /// The egui visuals for this palette.
    pub fn visuals(&self) -> egui::Visuals {
        let mut v = if self.dark {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        };
        v.panel_fill = self.background;
        v.window_fill = self.background;
        v.extreme_bg_color = self.base;
        v.faint_bg_color = self.alternate_background;
        v.override_text_color = Some(self.foreground);
        v.selection.bg_fill = self.selection_background;
        v.selection.stroke.color = self.selection_foreground;
        v.hyperlink_color = self.accent_background;
        v.window_stroke.color = self.border;
        v.widgets.noninteractive.bg_stroke.color = self.border;
        v.widgets.noninteractive.bg_fill = self.background;
        v.widgets.inactive.bg_fill = self.control_background;
        v.widgets.inactive.weak_bg_fill = self.control_background;
        v.widgets.inactive.bg_stroke.color = self.border;
        v.widgets.inactive.fg_stroke.color = self.control_foreground;
        v
    }
}

thread_local! {
    static PALETTE: RefCell<Palette> = RefCell::new(Palette::system(true));
    static NAMED_FAMILIES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    static LOADED_FAMILIES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// The palette of this frame.
pub fn palette() -> Palette {
    PALETTE.with(|p| *p.borrow())
}

/// A family the log pane asked for, added at the next font rebuild.
pub fn request_named_family(family: &str) {
    NAMED_FAMILIES.with(|n| {
        let mut n = n.borrow_mut();
        if !n.iter().any(|f| f == family) {
            n.push(family.to_owned());
        }
    });
    request_repaint();
}

/// Applies `theme`, the fonts and the out-properties derived from them; once per frame, before drawing.
pub fn apply_style(ctx: &egui::Context, w: &MainWindow) {
    let system_dark = ctx.system_theme().is_none_or(|t| t == egui::Theme::Dark);
    let theme = w.get_theme();
    let p = Palette::from_theme(&theme, system_dark);
    let changed = PALETTE.with(|cur| {
        let mut cur = cur.borrow_mut();
        let changed = cur.background != p.background || cur.dark != p.dark;
        *cur = p;
        changed
    });
    if changed || w.style.theme_dirty.replace(false) {
        ctx.set_visuals(p.visuals());
        // `log-surface` / `log-on-surface` and `system-scheme`, which Slint bound to the palette.
        let to = |c: Color32| Brush::SolidColor(Color::from_argb_u8(c.a(), c.r(), c.g(), c.b()));
        w.set_log_surface(to(p.base));
        w.set_log_on_surface(to(p.foreground));
        w.set_system_scheme(if system_dark {
            ColorScheme::Dark
        } else {
            ColorScheme::Light
        });
        w.global::<crate::ServiceTones>()
            .set_muted(Color::hex(if p.dark { 0x707070 } else { 0xa0a0a0 }));
    }
    let pending_named: Vec<String> = NAMED_FAMILIES.with(|n| n.borrow_mut().drain(..).collect());
    if w.style.font_dirty.replace(false) || !pending_named.is_empty() {
        LOADED_FAMILIES.with(|l| l.borrow_mut().extend(pending_named));
        let family = w.style.font_family.borrow().clone();
        let mut defs = super::fonts::definitions(&family);
        LOADED_FAMILIES.with(|l| {
            for f in l.borrow().iter() {
                super::fonts::add_named(&mut defs, f);
            }
        });
        ctx.set_fonts(defs);
        let points = w.style.font_points.get();
        let body = if points > 0 {
            points as f32 * 4.0 / 3.0
        } else {
            13.0
        };
        ctx.all_styles_mut(|s| {
            use egui::{FontFamily, FontId, TextStyle};
            s.text_styles = [
                (
                    TextStyle::Small,
                    FontId::new(body * 0.8, FontFamily::Proportional),
                ),
                (TextStyle::Body, FontId::new(body, FontFamily::Proportional)),
                (
                    TextStyle::Button,
                    FontId::new(body, FontFamily::Proportional),
                ),
                (
                    TextStyle::Monospace,
                    FontId::new(body, FontFamily::Monospace),
                ),
                (
                    TextStyle::Heading,
                    FontId::new(body * 1.3, FontFamily::Proportional),
                ),
            ]
            .into();
        });
    }
}

/// Flags as their country letters: egui draws no colour emoji, and a flag (two regional indicators, 🇺🇸) would
/// show as two empty boxes. Names from subscriptions often start with one.
pub fn deflag(text: &str) -> std::borrow::Cow<'_, str> {
    const A: u32 = 0x1F1E6;
    let is_ri = |c: char| (A..A + 26).contains(&(c as u32));
    if !text.chars().any(is_ri) {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if is_ri(c) {
            out.push(char::from(b'A' + (c as u32 - A) as u8));
        } else {
            out.push(c);
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Bold text's family (`font-weight: 700`).
pub fn bold() -> egui::FontFamily {
    egui::FontFamily::Name(super::fonts::BOLD.into())
}

/// Translated text (`@tr`).
pub fn tr(s: &str) -> String {
    crate::i18n::tr(s)
}

/// What names a control for screen readers (its AccessKit name): the visible label beside it, or, when nothing
/// visible names it (an icon button, a dialog's only text area), a translated text.
#[derive(Clone, Copy, Debug)]
pub enum Name<'a> {
    /// The label widget with this id.
    By(egui::Id),
    Text(&'a str),
}

impl Name<'_> {
    /// Gives `r` this name.
    pub fn apply(self, r: egui::Response) -> egui::Response {
        match self {
            Name::By(id) => r.labelled_by(id),
            Name::Text(t) => r.accessible_name(t),
        }
    }
}

impl From<egui::Id> for Name<'_> {
    fn from(id: egui::Id) -> Self {
        Name::By(id)
    }
}

impl<'a> From<&'a str> for Name<'a> {
    fn from(t: &'a str) -> Self {
        Name::Text(t)
    }
}

impl<'a> From<&'a String> for Name<'a> {
    fn from(t: &'a String) -> Self {
        Name::Text(t)
    }
}

/// A Slint-style overlay dialog: modal, centred, with a title. `content` draws the body; the result is what it
/// returned, plus whether Escape or a click outside asked to close.
pub fn dialog<T>(
    ctx: &egui::Context,
    id: &str,
    title: &str,
    width: f32,
    content: impl FnOnce(&mut egui::Ui) -> T,
) -> (T, bool) {
    let p = palette();
    let frame = egui::Frame::window(&ctx.global_style())
        .fill(p.background)
        .stroke(egui::Stroke::new(1.0, p.border))
        .inner_margin(egui::Margin::same(16));
    let r = egui::Modal::new(egui::Id::unique(id))
        .frame(frame)
        .show(ctx, |ui| {
            ui.set_width(width.min(ctx.content_rect().width() - 48.0));
            if !title.is_empty() {
                ui.label(
                    RichText::new(title)
                        .strong()
                        .family(crate::ui::views::widgets::bold())
                        .size(ui.style().text_styles[&egui::TextStyle::Body].size * 1.15),
                );
                ui.add_space(8.0);
            }
            let max_h = ctx.content_rect().height() - 120.0;
            // A modal's room is last frame's size: claiming the full height lets a tall body grow it.
            egui::ScrollArea::vertical()
                .max_height(max_h)
                .min_scrolled_height(max_h)
                .auto_shrink([false, true])
                .show(ui, content)
                .inner
        });
    let close = r.should_close();
    (r.inner, close)
}

/// A row of buttons at the bottom right; the index of the one clicked.
pub fn button_row(ui: &mut egui::Ui, labels: &[&str]) -> Option<usize> {
    let mut clicked = None;
    ui.add_space(8.0);
    // One row high: a right-to-left layout would otherwise take all the height the dialog offers.
    let height = ui.spacing().interact_size.y;
    let width = ui.available_width();
    ui.allocate_ui_with_layout(
        egui::vec2(width, height),
        egui::Layout::right_to_left(egui::Align::Center),
        |ui| {
            for (i, label) in labels.iter().enumerate().rev() {
                if ui.button(*label).clicked() {
                    clicked = Some(i);
                }
            }
        },
    );
    clicked
}

/// The key a frame pressed, as Slint's key text with its modifiers (ctrl, alt, shift, meta), for shortcut and
/// recorder callbacks; the injected debug keys first.
pub fn pressed_keys(ctx: &egui::Context, w: &MainWindow) -> Vec<(String, bool, bool, bool, bool)> {
    let mut out: Vec<(String, bool, bool, bool, bool)> = w
        .window()
        .injected_keys
        .borrow_mut()
        .drain(..)
        .map(|t| (t, false, false, false, false))
        .collect();
    ctx.input(|i| {
        for e in &i.events {
            if let egui::Event::Key {
                key,
                pressed: true,
                modifiers,
                ..
            } = e
                && let Some(text) = crate::ui::platform::key_text(*key)
            {
                out.push((
                    text,
                    modifiers.ctrl || (modifiers.command && !cfg!(target_os = "macos")),
                    modifiers.alt,
                    modifiers.shift,
                    modifiers.mac_cmd,
                ));
            }
            // egui-winit turns the clipboard shortcuts into these events instead of keys.
            let clip = match e {
                egui::Event::Copy => "c",
                egui::Event::Cut => "x",
                egui::Event::Paste(_) => "v",
                _ => continue,
            };
            out.push((clip.to_owned(), true, false, i.modifiers.shift, false));
        }
    });
    out
}

/// A colour from the state as egui's.
pub fn c32(c: Color) -> Color32 {
    c.to_egui()
}

/// A brush from the state as egui's colour.
pub fn b32(b: Brush) -> Color32 {
    b.color().to_egui()
}
