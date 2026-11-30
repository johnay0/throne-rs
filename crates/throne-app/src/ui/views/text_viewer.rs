//! TextViewer (ui/text_viewer.slint): a read-only text in tabs (Export Config: the sing-box config and each Xray
//! config), with Copy and Close.

use egui::TextEdit;

use super::Pending;
use super::kit::{Btn, Height, bar, body, button, footer, overlay, title};
use super::widgets::tr;
use crate::ui::core::*;

pub fn draw(ctx: &egui::Context, w: &MainWindow, q: &mut Pending) {
    let mut p = w.state.props.borrow_mut();
    let heading = p.viewer_title.clone();
    let tabs: Vec<String> = p.viewer_tabs.rows().clone();
    let texts: Vec<String> = p.viewer_texts.rows().clone();
    let (clicked, close) = overlay(ctx, "text-viewer", 900.0, Height::Full, |ui| {
        let clicked = footer(ui, "text-viewer", |ui| {
            bar(
                ui,
                &[],
                &[
                    Btn::new(tr("Copy"), "copy"),
                    Btn::new(tr("Close"), "close").primary(),
                ],
            )
        });
        body(ui, |ui| {
            title(ui, &heading);
            if tabs.len() > 1 {
                ui.horizontal(|ui| {
                    for (i, t) in tabs.iter().enumerate() {
                        if button(ui, t, i as i32 == p.viewer_current, true).clicked() {
                            p.viewer_current = i as i32;
                        }
                    }
                });
            }
            let mut text = texts
                .get(p.viewer_current.max(0) as usize)
                .cloned()
                .unwrap_or_default();
            // Named after its tab, or the dialog when it has one text.
            let name = match tabs.get(p.viewer_current.max(0) as usize) {
                Some(t) if tabs.len() > 1 => t.clone(),
                _ => heading.clone(),
            };
            egui::ScrollArea::both()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.add(
                        TextEdit::multiline(&mut text)
                            .font(egui::TextStyle::Monospace)
                            .interactive(true)
                            .desired_width(f32::INFINITY)
                            .desired_rows(40)
                            .code_editor(),
                    )
                    .accessible_name(name);
                });
        });
        clicked
    });
    let current = texts
        .get(p.viewer_current.max(0) as usize)
        .cloned()
        .unwrap_or_default();
    match clicked {
        Some("copy") => q.push(move |w| w.invoke_viewer_copy(current)),
        Some(_) => p.viewer_title.clear(),
        None if close.escape => p.viewer_title.clear(),
        None => {}
    }
}
