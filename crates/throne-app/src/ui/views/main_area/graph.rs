//! The Traffic Graph tab (ui/traffic_graph.slint, ui/live_chart.slint).

use egui::Ui;

use crate::ui::core::*;
use crate::ui::views::Pending;

#[derive(Default)]
pub struct GraphLocal {}

pub fn draw(_ui: &mut Ui, _w: &MainWindow, _q: &mut Pending, _l: &mut GraphLocal) {}
