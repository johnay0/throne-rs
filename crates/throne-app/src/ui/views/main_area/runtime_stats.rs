//! The Runtime Stats tab (ui/runtime_stats.slint).

use egui::Ui;

use crate::ui::core::*;
use crate::ui::views::Pending;

#[derive(Default)]
pub struct StatsLocal {}

pub fn draw(_ui: &mut Ui, _w: &MainWindow, _q: &mut Pending, _l: &mut StatsLocal) {}
