//! The Connections tab (ui/connections_pane.slint).

use egui::Ui;

use super::{Focus, Keys};
use crate::ui::core::*;
use crate::ui::views::Pending;

#[derive(Default)]
pub struct ConnLocal {}

pub fn draw(
    _ui: &mut Ui,
    _w: &MainWindow,
    _q: &mut Pending,
    _l: &mut ConnLocal,
    _keys: &mut Keys,
    _focus: &mut Focus,
) {
}

pub fn corner(_ui: &mut Ui, _state: &crate::ConnPaneState, _q: &mut Pending) {}
