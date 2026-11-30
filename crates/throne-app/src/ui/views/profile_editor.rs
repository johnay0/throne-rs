//! ProfileEditor (ui/profile_editor.slint): the profile as its share link or as its outbound JSON, the mode
//! chosen at the top right, the OTP entry bound for OpenVPN/OpenConnect, the text (the JSON editor's pane in the
//! JSON modes), the problem and Cancel / OK.
//!
//! The pane drawn here is the JSON editor's core: the monospace text reporting each edit with its caret
//! (`je:edited:<cursor>`), the selection jumps the controller asks for, the problems list (a click selects the
//! place), the status line and Format. The full `JsonPane` (line numbers, outline, completion, auto-closing
//! brackets) is the JSON editor dialog's and takes this place once that view offers it.

use egui::{Color32, RichText, TextEdit, text::CCursor, text::CCursorRange};

use super::Pending;
use super::kit_tools::{
    Btn, ERROR, Height, SUCCESS, WARNING, bar, body, colored, combo, combo_width, elided, faded,
    footer, opened_now, overlay, set_state, state,
};
use super::widgets::{palette, tr};
use crate::ui::core::*;

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let mut p = w.state.props.borrow_mut();
    // `changed jump-serial`: only a change after the editor opened selects.
    if opened_now(ctx, "profile-editor") {
        set_state(ctx, "profile-editor", p.je_view.jump_serial);
    }
    let heading = p.editor_title.clone();
    let modes: Vec<String> = p.editor_modes.rows().clone();
    let otp: Vec<String> = p.editor_otp_entries.rows().clone();
    let pane = p.je_view.clone();
    let error = p.editor_error.clone();
    let mut actions: Vec<String> = Vec::new();
    let mut mode_chosen = None;
    let width = if pane.enabled { 960.0 } else { 760.0 };
    let (clicked, close) = overlay(ctx, "profile-editor", width, Height::Full, |ui| {
        let clicked = footer(ui, "profile-editor", |ui| {
            if !error.is_empty() {
                colored(ui, &error, ERROR);
            }
            bar(
                ui,
                &[],
                &[
                    Btn::new(tr("Cancel"), "cancel"),
                    Btn::new(tr("OK"), "ok").primary(),
                ],
            )
        });
        body(ui, |ui| {
            ui.horizontal(|ui| {
                let cw = combo_width(ui, &modes);
                elided(
                    ui,
                    ui.available_width() - cw - 8.0,
                    RichText::new(heading.as_str()).strong(),
                );
                if combo(ui, "editor-mode", &modes, &mut p.editor_mode, cw) {
                    mode_chosen = Some(p.editor_mode);
                }
            });
            if !otp.is_empty() {
                ui.horizontal(|ui| {
                    ui.label(tr("OTP"));
                    let cw = combo_width(ui, &otp);
                    combo(ui, "editor-otp", &otp, &mut p.editor_otp_index, cw);
                    let hint =
                        tr("OTP entry whose code replaces {0} in credentials and form fields.")
                            .replace("{0}", "{otp}");
                    ui.add(egui::Label::new(RichText::new(hint).color(faded(0.4))).truncate());
                });
            }
            if pane.enabled {
                let last_jump: i32 = state(ui.ctx(), "profile-editor");
                let jump =
                    (pane.jump_serial != last_jump).then_some((pane.jump_start, pane.jump_end));
                set_state(ui.ctx(), "profile-editor", pane.jump_serial);
                json_pane(ui, &pane, &mut p.editor_text, jump, &mut actions);
            } else {
                let font = egui::FontId::proportional(
                    12.0 * ui.style().text_styles[&egui::TextStyle::Body].size / 13.0,
                );
                egui::ScrollArea::vertical()
                    .id_salt("editor-text")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.add_sized(
                            ui.available_size(),
                            TextEdit::multiline(&mut p.editor_text).font(font),
                        );
                    });
            }
        });
        clicked
    });
    match clicked {
        Some("ok") => q.push(|w| w.invoke_editor_accepted()),
        Some(_) => p.editor_title.clear(),
        None if close => p.editor_title.clear(),
        None => {}
    }
    drop(p);
    if let Some(m) = mode_chosen {
        q.push(move |w| w.invoke_editor_mode_chosen(m));
    }
    for a in actions {
        q.action(format!("je:{a}"));
    }
}

/// The byte offset of char `c` in `text` (Slint's cursor positions are byte offsets).
fn byte_of(text: &str, c: usize) -> usize {
    text.char_indices().nth(c).map_or(text.len(), |(b, _)| b)
}

/// The char index of byte offset `b`.
fn char_of(text: &str, b: usize) -> usize {
    text.char_indices().take_while(|(i, _)| *i < b).count()
}

/// The JSON pane's core (`JsonPane`): the text, the problems, the status line and Format; its events in `actions`.
fn json_pane(
    ui: &mut egui::Ui,
    view: &crate::JsonPaneView,
    text: &mut String,
    jump: Option<(i32, i32)>,
    actions: &mut Vec<String>,
) {
    let problems: Vec<crate::JsonProblem> = view.problems.rows().clone();
    let pal = palette();
    let line = ui.spacing().interact_size.y;
    let problems_h = if problems.is_empty() {
        0.0
    } else {
        (problems.len() as f32 * 22.0 + 4.0).min(110.0) + ui.spacing().item_spacing.y
    };
    let text_h =
        (ui.available_height() - problems_h - line - ui.spacing().item_spacing.y).max(80.0);
    let id = ui.make_persistent_id("je-pane-text");
    let out = egui::ScrollArea::vertical()
        .id_salt("je-pane")
        .max_height(text_h)
        .min_scrolled_height(text_h)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let mut edit = TextEdit::multiline(text)
                .id(id)
                .code_editor()
                .desired_width(f32::INFINITY)
                .min_size(egui::vec2(0.0, text_h - 4.0))
                .interactive(!view.read_only);
            if !view.placeholder.is_empty() {
                edit = edit.hint_text(view.placeholder.as_str());
            }
            edit.show(ui)
        })
        .inner;
    if out.response.changed() {
        let cursor = out
            .cursor_range
            .map_or(text.chars().count(), |r| r.primary.index.into());
        actions.push(format!("edited:{}", byte_of(text, cursor)));
    }
    if let Some((start, end)) = jump {
        let (s, e) = (
            char_of(text, start.max(0) as usize),
            char_of(text, end.max(0) as usize),
        );
        let mut st = out.state.clone();
        st.cursor
            .set_char_range(Some(CCursorRange::two(CCursor::new(s), CCursor::new(e))));
        st.store(ui.ctx(), id);
        ui.memory_mut(|m| m.request_focus(id));
    }
    // `JsonIssueList`: a click goes to the place.
    if !problems.is_empty() {
        egui::ScrollArea::vertical()
            .id_salt("je-problems")
            .max_height(problems_h)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                for (i, pr) in problems.iter().enumerate() {
                    let (rect, r) = ui.allocate_exact_size(
                        egui::vec2(ui.available_width(), 22.0),
                        egui::Sense::click(),
                    );
                    let bg = if r.hovered() {
                        Some(pal.foreground.gamma_multiply(0.08))
                    } else if i % 2 == 1 {
                        Some(pal.alternate_background)
                    } else {
                        None
                    };
                    if let Some(bg) = bg {
                        ui.painter().rect_filled(rect, 0.0, bg);
                    }
                    let dot = if pr.error {
                        Color32::from_rgb(0xc6, 0x28, 0x28)
                    } else {
                        WARNING
                    };
                    let font = egui::TextStyle::Body.resolve(ui.style());
                    ui.painter().text(
                        rect.left_center() + egui::vec2(6.0, 0.0),
                        egui::Align2::LEFT_CENTER,
                        "●",
                        font.clone(),
                        dot,
                    );
                    super::kit_tools::text_in(
                        ui,
                        egui::Rect::from_min_max(rect.min + egui::vec2(24.0, 0.0), rect.max),
                        &pr.text,
                        RichText::new(pr.text.as_str()),
                        egui::Align::Min,
                    );
                    if r.clicked() {
                        actions.push(format!("problem:{i}"));
                    }
                }
            });
    }
    ui.horizontal(|ui| {
        let color = match view.status_tone {
            3 => ERROR,
            2 => WARNING,
            1 => SUCCESS,
            _ => faded(0.4),
        };
        let format = !view.read_only;
        let bw = if format { 70.0 } else { 0.0 };
        elided(
            ui,
            ui.available_width() - bw,
            RichText::new(view.status.as_str()).color(color),
        );
        if format && ui.small_button(tr("Format")).clicked() {
            actions.push("format".into());
        }
    });
}
