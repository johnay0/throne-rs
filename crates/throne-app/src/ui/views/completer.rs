//! ui/completer.slint's `CompleterEdit` with the `Completions` global: a line edit listing the matching items of a
//! source under it (the route editor's, the route lookup's and the group dialog's fields).

use egui::{Color32, Id, Rect, RichText, Sense, Stroke, Ui, vec2};

use super::Pending;
use super::kit::{take_injected, transparentize};
use super::widgets::{Name, palette};
use crate::ui::core::*;
use crate::ui::platform::Key;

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
                        super::kit::a11y::list(
                            ui,
                            egui::accesskit::Role::ListBox,
                            &super::widgets::tr("Suggestions"),
                        );
                        for i in range {
                            let row = &rows[i];
                            let (rect, resp) = ui.allocate_exact_size(
                                vec2(ui.available_width(), row_h),
                                Sense::click(),
                            );
                            let selected = i as i32 == current;
                            super::kit::a11y::Item::option(row.shown.as_str())
                                .selected(selected)
                                .apply(&resp);
                            let bg = if selected {
                                p.accent_background
                            } else if resp.hovered() {
                                transparentize(p.foreground, 0.92)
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
