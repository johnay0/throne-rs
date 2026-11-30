//! Menu items, and popup menus opened by code at a point.

use egui::{Id, Pos2, Ui};

/// A menu item; true when chosen.
pub fn item(ui: &mut Ui, title: &str) -> bool {
    ui.button(title).clicked()
}

/// A menu item that may be disabled.
pub fn item_enabled(ui: &mut Ui, enabled: bool, title: &str) -> bool {
    ui.add_enabled(enabled, egui::Button::new(title)).clicked()
}

/// A greyed label item ("Choose profile:", "Show:").
pub fn item_label(ui: &mut Ui, title: &str) {
    ui.add_enabled(false, egui::Button::new(title));
}

/// A checkable menu item (`checkable: true`), with the check mark before its title.
pub fn item_checked(ui: &mut Ui, checked: bool, title: &str) -> bool {
    let mut c = checked;
    ui.checkbox(&mut c, title).clicked()
}

/// A popup menu opened by code at a point (Slint's `ContextMenuArea.show(point)`); `open` opens it there.
pub fn menu_at<R>(
    ui: &Ui,
    id: Id,
    open: Option<Pos2>,
    content: impl FnOnce(&mut Ui) -> R,
) -> Option<R> {
    let ctx = ui.ctx();
    let pos_id = id.with("pos");
    if let Some(pos) = open {
        ctx.data_mut(|d| d.insert_temp(pos_id, pos));
        egui::Popup::open_id(ctx, id);
    }
    if !egui::Popup::is_id_open(ctx, id) {
        return None;
    }
    let pos = ctx.data(|d| d.get_temp::<Pos2>(pos_id)).unwrap_or_default();
    egui::Popup::new(id, ctx.clone(), pos, ui.layer_id())
        .kind(egui::PopupKind::Menu)
        .layout(egui::Layout::top_down_justified(egui::Align::Min))
        .style(egui::containers::menu::menu_style)
        .info(egui::UiStackInfo::new(egui::UiKind::Menu))
        .open_memory(None)
        .show(content)
        .map(|r| r.inner)
}
