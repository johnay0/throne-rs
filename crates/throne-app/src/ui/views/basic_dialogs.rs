//! The window's small dialogs (ui/main.slint): the two-field prompt, the Yes/No confirmation with its optional
//! check box, the message box, and the choice box (ui/choice_box.slint). The reference for how views are written.

use egui::RichText;

use super::Pending;
use super::widgets::{button_row, dialog, tr};
use crate::ui::core::*;

/// `prompt-kind`: a title, one or two labelled fields, Cancel/OK; OK reports `prompt-accepted(kind, text1, text2)`.
pub fn prompt(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let mut p = w.state.props.borrow_mut();
    let title = p.prompt_title.clone();
    let (clicked, close) = dialog(ctx, "prompt", &title, 480.0, |ui| {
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
    let (clicked, close) = dialog(ctx, "confirm", &tr("Confirmation"), 480.0, |ui| {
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
    let (clicked, close) = dialog(ctx, "message", "", 480.0, |ui| {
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
    let (chosen, close) = dialog(ctx, "choice", "", 520.0, |ui| {
        ui.label(
            RichText::new(title)
                .strong()
                .family(crate::ui::views::widgets::bold()),
        );
        ui.add_space(4.0);
        ui.label(text);
        ui.add_space(8.0);
        let mut chosen = None;
        let row = egui::vec2(ui.available_width(), ui.spacing().interact_size.y);
        ui.allocate_ui_with_layout(
            row,
            egui::Layout::right_to_left(egui::Align::Center),
            |ui| {
                for b in buttons.iter().rev() {
                    let mut button = egui::Button::new(b.text.as_str());
                    if b.primary {
                        let pal = super::widgets::palette();
                        button = egui::Button::new(
                            RichText::new(b.text.as_str()).color(pal.accent_foreground),
                        )
                        .fill(pal.accent_background);
                    }
                    if ui.add(button).clicked() {
                        chosen = Some(b.action.clone());
                    }
                }
            },
        );
        chosen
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
