//! ProfileEditor (ui/profile_editor.slint): the profile as its share link or as its outbound JSON, the mode
//! chosen at the top right, the OTP entry bound for OpenVPN/OpenConnect, the text (the JSON editor's pane in the
//! JSON modes), the problem and Cancel / OK.
//!
//! The JSON modes use the JSON editor's pane (`json_editor::pane`), its events sent as `je:<action>`.

use egui::{RichText, TextEdit};

use super::Pending;
use super::kit::{
    self, Btn, ERROR, Height, bar, body, combo_mut, combo_width, elided, faded, footer, overlay,
};
use super::widgets::tr;
use crate::ui::core::*;

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let mut p = w.state.props.borrow_mut();
    let heading = p.editor_title.clone();
    let modes: Vec<String> = p.editor_modes.rows().clone();
    let otp: Vec<String> = p.editor_otp_entries.rows().clone();
    let pane = p.je_view.clone();
    let error = p.editor_error.clone();
    let mut mode_chosen = None;
    let width = if pane.enabled { 960.0 } else { 760.0 };
    let (clicked, close) = overlay(ctx, "profile-editor", width, Height::Full, |ui| {
        let clicked = footer(ui, "profile-editor", |ui| {
            if !error.is_empty() {
                kit::text(ui, &error, ERROR, 0.0);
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
                    RichText::new(heading.as_str())
                        .strong()
                        .family(crate::ui::views::widgets::bold()),
                );
                if combo_mut(
                    ui,
                    "editor-mode",
                    &tr("Mode"),
                    &modes,
                    &mut p.editor_mode,
                    cw,
                    true,
                ) {
                    mode_chosen = Some(p.editor_mode);
                }
            });
            if !otp.is_empty() {
                ui.horizontal(|ui| {
                    let label = ui.label(tr("OTP")).id;
                    let cw = combo_width(ui, &otp);
                    combo_mut(
                        ui,
                        "editor-otp",
                        label,
                        &otp,
                        &mut p.editor_otp_index,
                        cw,
                        true,
                    );
                    let hint =
                        tr("OTP entry whose code replaces {0} in credentials and form fields.")
                            .replace("{0}", "{otp}");
                    ui.add(egui::Label::new(RichText::new(hint).color(faded(0.4))).truncate());
                });
            }
            if pane.enabled {
                super::json_editor::pane(
                    ui,
                    q,
                    "profile-editor",
                    &heading,
                    &pane,
                    &mut p.editor_text,
                );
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
                        )
                        .accessible_name(heading.as_str());
                    });
            }
        });
        clicked
    });
    match clicked {
        Some("ok") => q.push(|w| w.invoke_editor_accepted()),
        Some(_) => p.editor_title.clear(),
        None if close.escape => p.editor_title.clear(),
        None => {}
    }
    drop(p);
    if let Some(m) = mode_chosen {
        q.push(move |w| w.invoke_editor_mode_chosen(m));
    }
}
