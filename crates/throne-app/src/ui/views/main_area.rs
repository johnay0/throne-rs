//! The main window's own area (ui/main.slint up to the overlays): menu bar, group tabs, the profiles table,
//! Start/Stop, the bottom tabs. Not ported to egui yet.

use crate::ui::core::*;
use crate::ui::views::Pending;

pub fn draw(ui: &mut egui::Ui, w: &MainWindow, _q: &mut Pending) {
    egui::CentralPanel::default().show(ui, |ui| {
        ui.label(w.get_running_label());
    });
}
