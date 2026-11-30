//! What the settings and routing dialogs share: the full-height overlay frame their Slint versions had, colour
//! helpers (Slint's `transparentize` and `mix`, ThemeManager's roles), labelled rows, combo boxes, primary buttons,
//! group boxes, and the completer field (ui/completer.slint's `CompleterEdit` with the `Completions` global).

use egui::{Align, Color32, Id, Layout, Rect, Response, RichText, Sense, Stroke, Ui, vec2};

use super::Pending;
use super::widgets::{Name, palette};
use crate::ui::core::*;
use crate::ui::platform::Key;

/// The red Slint used for errors (`#d32f2f`).
pub const ERROR: Color32 = Color32::from_rgb(0xd3, 0x2f, 0x2f);
/// The orange of warnings (`#e08600`).
pub const WARNING: Color32 = Color32::from_rgb(0xe0, 0x86, 0x00);
/// The green of a success line (`#2e7d32`).
pub const SUCCESS: Color32 = Color32::from_rgb(0x2e, 0x7d, 0x32);

/// Slint's `color.transparentize(t)`: the colour at `1 - t` of its opacity.
pub fn fade(c: Color32, t: f32) -> Color32 {
    c.gamma_multiply((1.0 - t).clamp(0.0, 1.0))
}

/// Slint's `a.mix(b, f)`: `f` of `a` and the rest of `b`.
pub fn mix(a: Color32, b: Color32, f: f32) -> Color32 {
    let l = |x: u8, y: u8| (x as f32 * f + y as f32 * (1.0 - f)).round() as u8;
    Color32::from_rgba_unmultiplied(
        l(a.r(), b.r()),
        l(a.g(), b.g()),
        l(a.b(), b.b()),
        l(a.a(), b.a()),
    )
}

/// Secondary text: the foreground at 60 % (`transparentize(0.4)`).
pub fn muted() -> Color32 {
    fade(palette().foreground, 0.4)
}

/// The foreground, or half of it when disabled.
pub fn enabled_color(enabled: bool) -> Color32 {
    let fg = palette().foreground;
    if enabled { fg } else { fade(fg, 0.5) }
}

/// ThemeManager's colour roles as the route editor used them: "danger", "warning", "muted", or the text's.
pub fn role_color(role: &str) -> Color32 {
    let p = palette();
    match role {
        "danger" => {
            if p.dark {
                Color32::from_rgb(0xef, 0x53, 0x50)
            } else {
                Color32::from_rgb(0xc6, 0x28, 0x28)
            }
        }
        "warning" => {
            if p.dark {
                Color32::from_rgb(0xff, 0xb7, 0x4d)
            } else {
                Color32::from_rgb(0xb2, 0x6a, 0x00)
            }
        }
        "muted" => mix(p.foreground, p.background, 0.45),
        _ => p.foreground,
    }
}

/// A wrapped label in `color`, `size` points (0 for the body size).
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

/// A bold line (`font-weight: 700`).
pub fn bold(ui: &mut Ui, s: &str) -> Response {
    ui.add(
        egui::Label::new(
            RichText::new(s)
                .strong()
                .family(crate::ui::views::widgets::bold()),
        )
        .wrap(),
    )
}

/// A dialog's title.
pub fn title(ui: &mut Ui, s: &str) {
    ui.label(
        RichText::new(s)
            .strong()
            .family(crate::ui::views::widgets::bold())
            .size(ui.style().text_styles[&egui::TextStyle::Body].size * 1.15),
    );
}

/// Which showing of the overlay `key` this is: it grows each time the overlay appears again after a frame without
/// it, so the state its widgets keep (typed text, open lists) starts afresh as Slint's recreated elements did.
pub fn session(ctx: &egui::Context, key: &str) -> u64 {
    let id = Id::unique(("overlay_session", key));
    let pass = ctx.cumulative_pass_nr();
    let (last, mut n): (u64, u64) = ctx.data(|d| d.get_temp(id)).unwrap_or((0, 0));
    if last + 1 != pass && last != pass {
        n += 1;
    }
    ctx.data_mut(|d| d.insert_temp(id, (pass, n)));
    n
}

/// A Slint overlay: the dimmed window under a centred panel `width` wide (at most the window less 40 px) and the
/// window's height less `margin` when `full`, else as tall as its content. The result is what `content` returned and
/// whether Escape asked to close it (clicks outside do nothing, as Slint's `TouchArea { }` swallowed them).
pub fn overlay<T>(
    ctx: &egui::Context,
    id: &str,
    width: f32,
    full: bool,
    margin: f32,
    content: impl FnOnce(&mut Ui) -> T,
) -> (T, bool) {
    let height = full.then(|| ctx.content_rect().height() - margin);
    overlay_sized(ctx, id, width, height, margin, content)
}

/// `overlay` exactly `height` tall (at most the window's height less `margin`), or as tall as its content.
pub fn overlay_sized<T>(
    ctx: &egui::Context,
    id: &str,
    width: f32,
    height: Option<f32>,
    margin: f32,
    content: impl FnOnce(&mut Ui) -> T,
) -> (T, bool) {
    let p = palette();
    let screen = ctx.content_rect();
    let pad = 12.0;
    let w = width.min(screen.width() - margin);
    let frame = egui::Frame::new()
        .fill(p.background)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(6)
        .inner_margin(egui::Margin::same(pad as i8));
    let r = egui::Modal::new(Id::unique(id))
        .backdrop_color(Color32::from_black_alpha(128))
        .frame(frame)
        .show(ctx, |ui| {
            ui.spacing_mut().item_spacing = vec2(8.0, 6.0);
            let inner_w = w - 2.0 * pad;
            let max_h = screen.height() - margin - 2.0 * pad;
            ui.set_width(inner_w);
            if let Some(h) = height {
                // Exactly this big, so a footer laid out bottom-up sits at the bottom.
                let h = h.min(screen.height() - margin) - 2.0 * pad;
                let rect = Rect::from_min_size(ui.cursor().min, vec2(inner_w, h));
                ui.set_height(h);
                ui.scope_builder(egui::UiBuilder::new().max_rect(rect), content)
                    .inner
            } else {
                ui.set_max_height(max_h);
                content(ui)
            }
        });
    let escape =
        r.is_top_modal && !r.any_popup_open && ctx.input(|i| i.key_pressed(egui::Key::Escape));
    (r.inner, escape)
}

/// A column whose `footer` sits at the bottom and whose `body` takes the height above it.
pub fn with_footer<B, F>(
    ui: &mut Ui,
    footer: impl FnOnce(&mut Ui) -> F,
    body: impl FnOnce(&mut Ui) -> B,
) -> (B, F) {
    ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
        let f = ui.horizontal(footer).inner;
        let b = ui
            .with_layout(Layout::top_down(Align::Min), |ui| {
                ui.set_width(ui.available_width());
                body(ui)
            })
            .inner;
        (b, f)
    })
    .inner
}

/// A button; the accent colours when `primary` (Slint's `primary: true`).
pub fn button(ui: &mut Ui, label: &str, primary: bool, enabled: bool) -> Response {
    let p = palette();
    let b = if primary && enabled {
        egui::Button::new(RichText::new(label).color(p.accent_foreground)).fill(p.accent_background)
    } else {
        egui::Button::new(label)
    };
    ui.add_enabled(enabled, b)
}

/// Buttons at the right end of a row (in the order given); the index of the one clicked. `primary` marks the
/// accented one, -1 none.
pub fn right_buttons(ui: &mut Ui, labels: &[&str], primary: i32) -> Option<usize> {
    let mut clicked = None;
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        for (i, l) in labels.iter().enumerate().rev() {
            if button(ui, l, i as i32 == primary, true).clicked() {
                clicked = Some(i);
            }
        }
    });
    clicked
}

/// `HorizontalLayout { Text { min-width: 200px; wrap } field }`: the label in a column of `label_width`, the
/// field in the rest. `field` gets the label's id, to name itself by (`Name::By`).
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
    let color = enabled_color(enabled);
    let galley = egui::WidgetText::from(RichText::new(label).color(color)).into_galley(
        ui,
        Some(egui::TextWrapMode::Wrap),
        label_width,
        egui::TextStyle::Body,
    );
    let h = galley
        .size()
        .y
        .max(ui.spacing().interact_size.y)
        .max(min_height);
    ui.allocate_ui_with_layout(
        vec2(ui.available_width(), h),
        Layout::left_to_right(Align::Center),
        |ui| {
            let (rect, r) = ui.allocate_exact_size(vec2(label_width, h), Sense::hover());
            r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, enabled, label));
            let y = rect.center().y - galley.size().y / 2.0;
            ui.painter()
                .galley(egui::pos2(rect.left(), y), galley, color);
            field(ui, r.id)
        },
    )
    .inner
}

/// A combo box over `options` showing `index`, called `name` for screen readers; the index picked, if one was.
pub fn combo<'n>(
    ui: &mut Ui,
    id: impl std::hash::Hash + std::fmt::Debug,
    name: impl Into<Name<'n>>,
    options: &[String],
    index: i32,
    width: f32,
    enabled: bool,
) -> Option<usize> {
    let mut chosen = None;
    let current = usize::try_from(index)
        .ok()
        .and_then(|i| options.get(i))
        .cloned()
        .unwrap_or_default();
    let name = name.into();
    ui.add_enabled_ui(enabled, |ui| {
        let r = egui::ComboBox::from_id_salt(id)
            .width(width)
            .selected_text(current)
            .truncate()
            .show_ui(ui, |ui| {
                for (k, o) in options.iter().enumerate() {
                    if ui.selectable_label(k as i32 == index, o.as_str()).clicked() {
                        chosen = Some(k);
                    }
                }
            });
        name.apply(r.response);
    });
    chosen.filter(|&k| k as i32 != index)
}

/// The same over string literals (translated by the caller).
pub fn combo_str<'n>(
    ui: &mut Ui,
    id: impl std::hash::Hash + std::fmt::Debug,
    name: impl Into<Name<'n>>,
    options: &[&str],
    index: &mut i32,
    width: f32,
    enabled: bool,
) -> bool {
    let owned: Vec<String> = options.iter().map(|s| (*s).to_owned()).collect();
    match combo(ui, id, name, &owned, *index, width, enabled) {
        Some(k) => {
            *index = k as i32;
            true
        }
        None => false,
    }
}

/// A single-line field filling the width; whether it changed.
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

/// `GroupBox`: a titled frame.
pub fn group_box<R>(ui: &mut Ui, title: &str, content: impl FnOnce(&mut Ui) -> R) -> R {
    let p = palette();
    ui.label(
        RichText::new(title)
            .strong()
            .family(crate::ui::views::widgets::bold()),
    );
    egui::Frame::new()
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(4)
        .inner_margin(egui::Margin::same(8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            content(ui)
        })
        .inner
}

/// A bordered box (`Rectangle { border-width: 1px; border-radius }`) as wide as the space.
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

/// A 2 px accent line across `rect` at `y` (a drag's drop place).
pub fn drop_line(ui: &Ui, left: f32, right: f32, y: f32) {
    ui.painter().rect_filled(
        Rect::from_min_max(egui::pos2(left, y - 1.0), egui::pos2(right, y + 1.0)),
        0.0,
        palette().accent_background,
    );
}

/// `ProgressIndicator`: a thin bar, `progress` of it filled, or a sliding segment when `indeterminate`.
pub fn progress_bar(ui: &mut Ui, progress: f32, indeterminate: bool, width: f32, height: f32) {
    let p = palette();
    let (rect, _) = ui.allocate_exact_size(vec2(width, height), Sense::hover());
    let painter = ui.painter();
    let r = (height / 2.0) as u8;
    painter.rect_filled(rect, r, fade(p.foreground, 0.85));
    if indeterminate {
        let t = ui.input(|i| i.time) as f32;
        let phase = (t * 0.8).fract();
        let seg = rect.width() * 0.3;
        let x0 = rect.left() - seg + phase * (rect.width() + seg);
        let bar = Rect::from_min_max(
            egui::pos2(x0.max(rect.left()), rect.top()),
            egui::pos2((x0 + seg).min(rect.right()), rect.bottom()),
        );
        painter.rect_filled(bar, r, p.accent_background);
        ui.ctx().request_repaint();
    } else {
        let bar = Rect::from_min_max(
            rect.min,
            egui::pos2(
                rect.left() + rect.width() * progress.clamp(0.0, 1.0),
                rect.bottom(),
            ),
        );
        painter.rect_filled(bar, r, p.accent_background);
    }
}

/// A tool tip when there is one.
pub fn tip(r: Response, tip: &str) -> Response {
    if tip.is_empty() {
        r
    } else {
        r.on_hover_text(tip)
    }
}

/// The injected debug keys among `keys` (`completion_key:`), taken out of the window's queue.
pub fn take_injected(w: &MainWindow, keys: &[Key]) -> Vec<String> {
    let wanted: Vec<String> = keys.iter().map(|k| char::from(*k).to_string()).collect();
    let mut queue = w.window().injected_keys.borrow_mut();
    let mut taken = Vec::new();
    queue.retain(|k| {
        if wanted.contains(k) {
            taken.push(k.clone());
            false
        } else {
            true
        }
    });
    taken
}

/// The clipboard shortcuts egui turns into events of their own (Ctrl+C, Ctrl+X, Ctrl+V): 'c', 'x', 'v'.
pub fn clipboard_keys(ui: &Ui) -> Vec<char> {
    ui.input(|i| {
        i.events
            .iter()
            .filter_map(|e| match e {
                egui::Event::Copy => Some('c'),
                egui::Event::Cut => Some('x'),
                egui::Event::Paste(_) => Some('v'),
                _ => None,
            })
            .collect()
    })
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

// ---------------------------------------------------------------------------------------------------------------
// The completer

#[derive(Clone, Default)]
struct CompleterState {
    open: bool,
    query: String,
    current: i32,
    rows: Vec<crate::CompletionRow>,
    rows_key: Option<(String, i32, i32)>,
    debounce_at: Option<f64>,
    debug_serial: Option<i32>,
    popup_rect: Option<Rect>,
    scroll_current: bool,
    show_all: bool,
    focus: bool,
}

/// What a completer field reported this frame.
#[derive(Default)]
pub struct CompleterOut {
    /// Typed (not picked).
    pub edited: bool,
    /// Enter with no item highlighted, and the text.
    pub accepted: Option<String>,
    /// An item put into the field.
    pub picked: Option<String>,
    pub focused: bool,
    /// The field lost the keyboard focus (not to its own list).
    pub lost_focus: bool,
    pub rect: Option<Rect>,
}

/// ui/completer.slint's `CompleterEdit`: a line edit whose typing opens the items of `source` containing the
/// text (`Completions.matches`) under it; Up and Down move through them, Enter or a click picks one, Escape closes
/// the list; `debounce` seconds of pause first when set (the group editor's 0.3 s). An empty `source` completes
/// nothing. `id` keeps its state; `show_all` and `focus` act on it from outside.
pub struct Completer<'a> {
    pub id: Id,
    /// What screen readers call the field.
    pub name: Name<'a>,
    pub source: &'a str,
    pub placeholder: &'a str,
    pub debounce: f64,
    pub width: f32,
}

impl Completer<'_> {
    /// `show-all()`: the whole list, as an editable combo box's arrow shows it.
    pub fn show_all(ctx: &egui::Context, id: Id) {
        ctx.data_mut(|d| {
            let s: &mut CompleterState = d.get_temp_mut_or_default(id);
            s.show_all = true;
            s.focus = true;
        });
    }

    /// Whether its list shows.
    pub fn is_open(ctx: &egui::Context, id: Id) -> bool {
        ctx.data(|d| d.get_temp::<CompleterState>(id))
            .is_some_and(|s| s.open)
    }

    /// `focus-field()`.
    pub fn focus(ctx: &egui::Context, id: Id) {
        ctx.data_mut(|d| d.get_temp_mut_or_default::<CompleterState>(id).focus = true);
    }

    fn field_id(id: Id) -> Id {
        id.with("field")
    }

    pub fn show(
        self,
        ui: &mut Ui,
        w: &MainWindow,
        q: &mut Pending,
        text: &mut String,
    ) -> CompleterOut {
        let ctx = ui.ctx().clone();
        let field_id = Self::field_id(self.id);
        let mut st: CompleterState = ctx.data(|d| d.get_temp(self.id)).unwrap_or_default();
        let mut out = CompleterOut::default();
        let active = !self.source.is_empty();
        let g = w.global::<crate::Completions>();
        let (revision, debug_source, debug_text, debug_serial) = {
            let gp = g.inner.props.borrow();
            (
                gp.revision,
                gp.debug_source.clone(),
                gp.debug_text.clone(),
                gp.debug_serial,
            )
        };
        let chars = (((self.width - 16.0) / 7.0).floor() as i32).max(1);
        let rows_of = |st: &mut CompleterState| {
            let key = (st.query.clone(), revision, chars);
            if st.rows_key.as_ref() != Some(&key) {
                st.rows = if active {
                    g.invoke_matches(self.source.into(), st.query.clone(), revision, chars)
                        .rows()
                        .clone()
                } else {
                    Vec::new()
                };
                st.rows_key = Some(key);
            }
        };
        // `show-list()`.
        let show_list = |st: &mut CompleterState| {
            st.current = -1;
            rows_of(st);
            st.open = !st.rows.is_empty();
        };
        let mut want_focus = std::mem::take(&mut st.focus);
        // Debug builds' `completion_demo`.
        match st.debug_serial {
            None => st.debug_serial = Some(debug_serial),
            Some(s) if s != debug_serial => {
                st.debug_serial = Some(debug_serial);
                if active && debug_source == self.source {
                    want_focus = true;
                    *text = debug_text;
                    st.query = text.clone();
                    show_list(&mut st);
                }
            }
            _ => {}
        }
        if std::mem::take(&mut st.show_all) && active {
            st.query.clear();
            show_list(&mut st);
        }
        // The keys, before the field sees them.
        let had_focus = ctx.memory(|m| m.has_focus(field_id));
        let mut pick: Option<usize> = None;
        if active && (had_focus || st.open) {
            use egui::Key as E;
            let mut keys: Vec<Key> = Vec::new();
            ui.input_mut(|i| {
                for (k, n) in [
                    (E::ArrowUp, Key::UpArrow),
                    (E::ArrowDown, Key::DownArrow),
                    (E::Enter, Key::Return),
                    (E::Escape, Key::Escape),
                ] {
                    let blocked = (k == E::ArrowDown || k == E::ArrowUp)
                        && (i.modifiers.ctrl || i.modifiers.alt);
                    if had_focus && !blocked && i.key_pressed(k) {
                        // Enter with nothing highlighted stays the field's (accepted).
                        if k == E::Enter && !(st.open && st.current >= 0) {
                            continue;
                        }
                        if k == E::Escape && !st.open {
                            continue;
                        }
                        if !st.open && k != E::ArrowDown {
                            continue;
                        }
                        i.consume_key(egui::Modifiers::NONE, k);
                        keys.push(n);
                    }
                }
            });
            for k in take_injected(w, &[Key::UpArrow, Key::DownArrow, Key::Return, Key::Escape]) {
                keys.push(match k.chars().next().map(|c| c as u32) {
                    Some(0xF700) => Key::UpArrow,
                    Some(0xF701) => Key::DownArrow,
                    Some(0x0A) => Key::Return,
                    _ => Key::Escape,
                });
            }
            for k in keys {
                if st.open {
                    let n = st.rows.len() as i32;
                    match k {
                        Key::UpArrow => {
                            st.current = (st.current - 1).max(0);
                            st.scroll_current = true;
                        }
                        Key::DownArrow => {
                            st.current = (st.current + 1).min(n - 1);
                            st.scroll_current = true;
                        }
                        Key::Return if st.current >= 0 => pick = Some(st.current as usize),
                        Key::Return => {
                            st.open = false;
                            st.current = -1;
                            out.accepted = Some(text.clone());
                        }
                        _ => {
                            st.open = false;
                            st.current = -1;
                        }
                    }
                } else if k == Key::DownArrow {
                    st.query = text.clone();
                    show_list(&mut st);
                } else if k == Key::Return {
                    out.accepted = Some(text.clone());
                }
            }
        }
        let before = text.clone();
        let r = ui.add(
            egui::TextEdit::singleline(text)
                .id(field_id)
                .hint_text(self.placeholder)
                .desired_width(self.width)
                .return_key(None::<egui::KeyboardShortcut>),
        );
        let r = self.name.apply(r);
        if want_focus {
            r.request_focus();
        }
        out.rect = Some(r.rect);
        out.focused = r.has_focus() || want_focus;
        // Enter (the field keeps the focus, as Slint's LineEdit did).
        if r.has_focus()
            && out.accepted.is_none()
            && pick.is_none()
            && ui.input(|i| i.key_pressed(egui::Key::Enter))
        {
            if st.open {
                st.open = false;
                st.current = -1;
            }
            out.accepted = Some(text.clone());
        }
        if r.gained_focus() && active {
            let source = self.source.to_owned();
            q.push(move |w| {
                w.global::<crate::Completions>().invoke_wanted(source);
            });
        }
        if *text != before {
            out.edited = true;
            if active {
                if text.is_empty() {
                    st.debounce_at = None;
                    st.open = false;
                    st.current = -1;
                } else if self.debounce > 0.0 {
                    st.debounce_at = Some(ui.input(|i| i.time) + self.debounce);
                } else {
                    st.query = text.clone();
                    show_list(&mut st);
                }
            }
        }
        if let Some(at) = st.debounce_at {
            let now = ui.input(|i| i.time);
            if now >= at {
                st.debounce_at = None;
                if !text.is_empty() && r.has_focus() {
                    st.query = text.clone();
                    show_list(&mut st);
                }
            } else {
                ctx.request_repaint_after(std::time::Duration::from_secs_f64(at - now));
            }
        }
        let over_popup = st
            .popup_rect
            .zip(ui.input(|i| i.pointer.interact_pos()))
            .is_some_and(|(rect, pos)| rect.contains(pos));
        if r.lost_focus() && !over_popup {
            st.open = false;
            st.current = -1;
            out.lost_focus = true;
        }
        // The list may need the latest items (the programs arrived).
        if st.open {
            rows_of(&mut st);
            if st.rows.is_empty() {
                st.open = false;
            }
        }
        if let Some(i) = pick {
            if let Some(row) = st.rows.get(i) {
                *text = row.text.clone();
                out.picked = Some(text.clone());
            }
            st.open = false;
            st.current = -1;
        }
        st.popup_rect = None;
        if st.open {
            let p = palette();
            let row_h = 24.0;
            let list_h = (st.rows.len().clamp(1, 8) as f32) * row_h;
            let popup = egui::Popup::new(self.id.with("popup"), ctx.clone(), r.rect, ui.layer_id())
                .open(true)
                .gap(1.0)
                .width(r.rect.width())
                .frame(
                    egui::Frame::new()
                        .fill(p.background)
                        .stroke(Stroke::new(1.0, p.border))
                        .corner_radius(3)
                        .inner_margin(egui::Margin::same(2))
                        .shadow(egui::Shadow {
                            offset: [0, 2],
                            blur: 6,
                            spread: 0,
                            color: Color32::from_black_alpha(64),
                        }),
                );
            let mut clicked = None;
            let scroll = std::mem::take(&mut st.scroll_current);
            let current = st.current;
            let rows = &st.rows;
            let shown = popup.show(|ui| {
                ui.set_width(r.rect.width() - 4.0);
                egui::ScrollArea::vertical()
                    .max_height(list_h)
                    .auto_shrink([false, true])
                    .show_rows(ui, row_h, rows.len(), |ui, range| {
                        for i in range {
                            let row = &rows[i];
                            let (rect, resp) = ui.allocate_exact_size(
                                vec2(ui.available_width(), row_h),
                                Sense::click(),
                            );
                            let selected = i as i32 == current;
                            let bg = if selected {
                                p.accent_background
                            } else if resp.hovered() {
                                fade(p.foreground, 0.92)
                            } else {
                                Color32::TRANSPARENT
                            };
                            ui.painter().rect_filled(rect, 0, bg);
                            let color = if selected {
                                p.accent_foreground
                            } else {
                                p.foreground
                            };
                            let galley =
                                egui::WidgetText::from(RichText::new(&row.shown).color(color))
                                    .into_galley(
                                        ui,
                                        Some(egui::TextWrapMode::Truncate),
                                        rect.width() - 12.0,
                                        egui::TextStyle::Body,
                                    );
                            ui.painter().galley(
                                egui::pos2(
                                    rect.left() + 6.0,
                                    rect.center().y - galley.size().y / 2.0,
                                ),
                                galley,
                                color,
                            );
                            if selected && scroll {
                                resp.scroll_to_me(None);
                            }
                            if resp.clicked() {
                                clicked = Some(i);
                            }
                        }
                    });
            });
            if let Some(shown) = shown {
                st.popup_rect = Some(shown.response.rect);
            }
            if let Some(i) = clicked {
                if let Some(row) = st.rows.get(i) {
                    *text = row.text.clone();
                    out.picked = Some(text.clone());
                }
                st.open = false;
                st.current = -1;
                st.popup_rect = None;
                r.request_focus();
                // `set-selection-offsets(1000000, 1000000)`: the cursor after the picked text.
                if let Some(mut s) = egui::TextEdit::load_state(&ctx, field_id) {
                    let end = egui::text::CCursor::new(text.chars().count());
                    s.cursor
                        .set_char_range(Some(egui::text::CCursorRange::one(end)));
                    egui::TextEdit::store_state(&ctx, field_id, s);
                }
            }
        }
        ctx.data_mut(|d| d.insert_temp(self.id, st));
        out
    }
}
