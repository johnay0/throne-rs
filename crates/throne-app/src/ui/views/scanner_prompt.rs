//! ScannerPrompt (ui/ip_lists.slint): a name or a file path the IP Lists and Scan Instance dialogs ask for
//! (`QInputDialog`, the file dialogs); several lines for a list of files. OK is `ipl_prompt_ok`.

use egui::TextEdit;

use super::Pending;
use super::kit::{Btn, Height, bar, overlay, title, wrapped};
use super::widgets::tr;
use crate::ui::core::*;

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let mut p = w.state.props.borrow_mut();
    let heading = p.sgp_title.clone();
    let label = p.sgp_label.clone();
    let multiline = p.sgp_multiline;
    let mut entered = false;
    // The field is named by the question above it, or the title when there is none.
    let name = if label.is_empty() {
        heading.clone()
    } else {
        label.clone()
    };
    let (clicked, close) = overlay(ctx, "scanner-prompt", 480.0, Height::Fit, |ui| {
        title(ui, &heading);
        wrapped(ui, &label);
        if multiline {
            egui::ScrollArea::both().max_height(120.0).show(ui, |ui| {
                ui.add(
                    TextEdit::multiline(&mut p.sgp_text)
                        .desired_width(f32::INFINITY)
                        .desired_rows(6),
                )
                .accessible_name(name.as_str());
            });
        } else {
            let r = ui
                .add(TextEdit::singleline(&mut p.sgp_text).desired_width(f32::INFINITY))
                .accessible_name(name.as_str());
            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                entered = true;
            }
            if ui.memory(|m| m.focused().is_none()) {
                r.request_focus();
            }
        }
        ui.add_space(4.0);
        bar(
            ui,
            &[],
            &[
                Btn::new(tr("Cancel"), "cancel"),
                Btn::new(tr("OK"), "ok").primary(),
            ],
        )
    });
    match clicked {
        Some("ok") => q.action("ipl_prompt_ok"),
        Some(_) => p.sgp_kind.clear(),
        None if entered => q.action("ipl_prompt_ok"),
        None if close.escape => p.sgp_kind.clear(),
        None => {}
    }
}
