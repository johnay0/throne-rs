//! The window's small dialogs (ui/main.slint): the two-field prompt, the Yes/No confirmation with its optional
//! check box, the message box, and the choice box (ui/choice_box.slint). The reference for how views are written.

use super::Pending;
use super::kit::{self, Btn, Height};
use super::widgets::tr;
use crate::ui::core::*;

/// One of these dialogs: `title` (when not empty) over `content`, closed by Escape (a click outside does nothing,
/// as the backdrop's `TouchArea { }` swallowed it).
fn dialog<T>(
    ctx: &egui::Context,
    id: &str,
    title: &str,
    width: f32,
    content: impl FnOnce(&mut egui::Ui) -> T,
) -> (T, bool) {
    let (r, closing) = kit::overlay(ctx, id, width, Height::Fit, |ui| {
        if !title.is_empty() {
            kit::title(ui, title);
            ui.add_space(8.0);
        }
        content(ui)
    });
    (r, closing.escape)
}

/// The buttons at the bottom right, the last one primary (OK, Yes); the index of the one clicked.
fn button_row(ui: &mut egui::Ui, labels: &[&str]) -> Option<usize> {
    ui.add_space(8.0);
    let primary = labels.len() as i32 - 1;
    ui.horizontal(|ui| kit::right_buttons(ui, labels, primary))
        .inner
}

/// `prompt-kind`: a title, one or two labelled fields, Cancel/OK; OK reports `prompt-accepted(kind, text1, text2)`.
pub fn prompt(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let mut p = w.state.props.borrow_mut();
    let title = p.prompt_title.clone();
    let (clicked, close) = dialog(ctx, "prompt", &title, 520.0, |ui| {
        for (label, text) in [(p.prompt_label1.clone(), 1), (p.prompt_label2.clone(), 2)] {
            if label.is_empty() {
                continue;
            }
            let label = ui.label(label);
            let field = if text == 1 {
                &mut p.prompt_text1
            } else {
                &mut p.prompt_text2
            };
            let r = ui
                .add(egui::TextEdit::singleline(field).desired_width(f32::INFINITY))
                .labelled_by(label.id);
            if text == 1 && !r.has_focus() && ui.memory(|m| m.focused().is_none()) {
                r.request_focus();
            }
        }
        button_row(ui, &[&tr("Cancel"), &tr("OK")])
    });
    match clicked {
        Some(1) => {
            let (kind, a, b) = (
                p.prompt_kind.clone(),
                p.prompt_text1.clone(),
                p.prompt_text2.clone(),
            );
            p.prompt_kind.clear();
            q.push(move |w| w.invoke_prompt_accepted(kind, a, b));
        }
        Some(_) => p.prompt_kind.clear(),
        None if close => p.prompt_kind.clear(),
        None => {}
    }
}

/// `confirm-text`: "Confirmation", the text, the optional check box, No/Yes; Yes runs `confirm-action`.
pub fn confirm(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let mut p = w.state.props.borrow_mut();
    let (clicked, close) = dialog(ctx, "confirm", &tr("Confirmation"), 520.0, |ui| {
        ui.label(p.confirm_text.clone());
        if !p.confirm_check.is_empty() {
            let label = p.confirm_check.clone();
            ui.checkbox(&mut p.confirm_checked, label);
        }
        button_row(ui, &[&tr("No"), &tr("Yes")])
    });
    match clicked {
        Some(1) => {
            p.confirm_text.clear();
            let action = p.confirm_action.clone();
            p.confirm_check.clear();
            q.action(action);
        }
        Some(_) => {
            p.confirm_text.clear();
            p.confirm_check.clear();
        }
        None if close => {
            p.confirm_text.clear();
            p.confirm_check.clear();
        }
        None => {}
    }
}

/// `message`: the text and OK.
pub fn message(ctx: &egui::Context, w: &MainWindow, _q: &mut Pending) {
    let mut p = w.state.props.borrow_mut();
    let text = p.message.clone();
    let (clicked, close) = dialog(ctx, "message", "", 520.0, |ui| {
        ui.label(text);
        button_row(ui, &[&tr("OK")])
    });
    if clicked.is_some() || close {
        p.message.clear();
    }
}

/// `choice-text`: a message box with buttons of its own; each runs its action, a plain close none.
pub fn choice(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let mut p = w.state.props.borrow_mut();
    let title = p.choice_title.clone();
    let text = p.choice_text.clone();
    let buttons: Vec<crate::ChoiceButton> = p.choice_buttons.rows().clone();
    // Wide enough for four buttons (Slint's `max(520px, buttons-row.min-width + 24px)`).
    let (chosen, close) = dialog(ctx, "choice", "", 552.0, |ui| {
        kit::bold_label(ui, &title);
        ui.add_space(4.0);
        ui.label(text);
        ui.add_space(8.0);
        let row: Vec<Btn<'_>> = buttons
            .iter()
            .map(|b| Btn::new(b.text.as_str(), b.action.as_str()).primary_if(b.primary))
            .collect();
        kit::bar(ui, &[], &row).map(str::to_owned)
    });
    if let Some(action) = chosen {
        p.choice_text.clear();
        if !action.is_empty() {
            q.action(action);
        }
    } else if close {
        p.choice_text.clear();
    }
}
