//! The egui views. Each draws from the window's state and queues the callbacks it fires in `Pending`, which runs
//! them after the frame, when nothing is borrowed.
//!
//! Conventions for every view:
//! - Read and change properties through `w.state.props.borrow_mut()` (Slint's `root.x = …` and `<=>` bindings);
//!   never call `w.set_x`/`w.invoke_x` while drawing, and drop the borrow before anything else borrows it.
//! - Fire callbacks with `q.push(|w| w.invoke_x(…))` or `q.action("name")`; they run after the frame.
//! - Overlays are modal dialogs (`kit::overlay`), drawn in Slint's order: later ones sit on top.
//! - Colours come from `widgets::palette()` or `kit`'s Slint colours; texts go through `widgets::tr`.
//! - Shared pieces (labels, buttons, fields, tables, menus, overlay state) live in `kit`; a helper only one view
//!   needs stays with that view.
//! - Every control has a name screen readers announce (AccessKit): `labelled_by` the label beside it, or
//!   `accessible_name(tr(…))` when nothing visible names it (an icon button, a dialog's only text area); the kit
//!   helpers take one as `widgets::Name`. Painted controls give themselves a role and name with `widget_info`;
//!   painted lists and tables with `kit::a11y`: `a11y::list` makes the `Ui` holding the rows the list (or table,
//!   tree, tab strip), `a11y::Item` gives each row its role, its visible text as its name and its selected, checked
//!   or expanded state. tests.rs fails on any unnamed control or row; tests_lists.rs clicks and drags the rows.

pub mod about;
pub mod auto_selector;
pub mod backup;
pub mod basic_dialogs;
pub mod chain_editor;
pub mod completer;
pub mod conn_rules;
pub mod endpoint_details;
pub mod fonts;
pub mod group_advanced;
pub mod group_dialog;
pub mod ip_list_edit;
pub mod ip_lists;
pub mod json_editor;
pub mod kit;
pub mod main_area;
pub mod manage_groups;
pub mod otp_codes;
pub mod otp_manager;
pub mod palette;
pub mod process_picker;
pub mod profile_editor;
pub mod profile_form;
pub mod qr;
pub mod route_editor;
pub mod route_lookup;
pub mod routes_manager;
pub mod scan_instance;
pub mod scanner_prompt;
pub mod settings;
pub mod sub_details;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_lists;
pub mod text_viewer;
pub mod traffic_stats;
pub mod tray_picker;
pub mod update_dialog;
pub mod vpn_auth;
pub mod warp_finder;
pub mod webdav;
pub mod widgets;

use super::core::*;

/// Callbacks a frame fired, run once it is drawn.
#[derive(Default)]
pub struct Pending(Vec<Job>);

type Job = Box<dyn FnOnce(&MainWindow)>;

impl Pending {
    pub fn push(&mut self, f: impl FnOnce(&MainWindow) + 'static) {
        self.0.push(Box::new(f));
    }
    /// `root.action(name)`.
    pub fn action(&mut self, name: impl Into<String>) {
        let name = name.into();
        self.push(move |w| w.invoke_action(name));
    }
    pub fn run(self, window: &MainWindow) {
        for f in self.0 {
            f(window);
        }
    }
}

/// Whether an overlay's condition holds now.
fn shown(w: &MainWindow, f: impl FnOnce(&crate::MainWindowProps) -> bool) -> bool {
    f(&w.state.props.borrow())
}

/// Fonts and style before the first frame.
pub fn setup(ctx: &egui::Context) {
    ctx.set_fonts(fonts::definitions(""));
}

/// The whole window: its area, then the overlays in Slint's stacking order.
pub fn draw(ui: &mut egui::Ui, w: &MainWindow, q: &mut Pending) {
    let ctx = ui.ctx().clone();
    widgets::apply_style(&ctx, w);
    main_area::draw(ui, w, q);
    let ctx = &ctx;
    if shown(w, |p| !p.prompt_kind.is_empty()) {
        basic_dialogs::prompt(ctx, w, q);
    }
    if shown(w, |p| p.wf_open) {
        warp_finder::draw(ctx, w, q);
    }
    if shown(w, |p| !p.update_title.is_empty()) {
        update_dialog::draw(ctx, w, q);
    }
    if shown(w, |p| !p.sub_details_title.is_empty()) {
        sub_details::draw(ctx, w, q);
    }
    if shown(w, |p| !p.viewer_title.is_empty()) {
        text_viewer::draw(ctx, w, q);
    }
    if shown(w, |p| p.palette_open) {
        palette::draw(ctx, w, q);
    }
    if shown(w, |p| p.rt_open) {
        route_lookup::draw(ctx, w, q);
    }
    if shown(w, |p| !p.ed_title.is_empty()) {
        endpoint_details::draw(ctx, w, q);
    }
    if shown(w, |p| p.as_open) {
        auto_selector::draw(ctx, w, q);
    }
    if shown(w, |p| p.stats_open) {
        traffic_stats::draw(ctx, w, q);
    }
    if shown(w, |p| p.otp_open) {
        otp_manager::draw(ctx, w, q);
    }
    if shown(w, |p| p.otp_codes_open) {
        otp_codes::draw(ctx, w, q);
    }
    if shown(w, |p| p.tp_open) {
        tray_picker::draw(ctx, w, q);
    }
    if shown(w, |p| p.about_open) {
        about::draw(ctx, w, q);
    }
    if shown(w, |p| p.backup_open) {
        backup::draw(ctx, w, q);
    }
    if shown(w, |p| {
        !p.webdav_page.is_empty() || !p.webdav_busy.is_empty()
    }) {
        webdav::draw(ctx, w, q);
    }
    if shown(w, |p| !p.qr_title.is_empty()) {
        qr::draw(ctx, w, q);
    }
    if shown(w, |p| p.routes_open) {
        routes_manager::draw(ctx, w, q);
    }
    if shown(w, |p| !p.form_title.is_empty()) {
        profile_form::draw(ctx, w, q);
    }
    if shown(w, |p| p.chain_open) {
        chain_editor::draw(ctx, w, q);
    }
    if shown(w, |p| p.route_editor_open) {
        route_editor::draw(ctx, w, q);
    }
    if shown(w, |p| !p.conn_rules.title.is_empty()) {
        conn_rules::draw(ctx, w, q);
    }
    if shown(w, |p| !p.pp_title.is_empty()) {
        process_picker::draw(ctx, w, q);
    }
    if shown(w, |p| !p.editor_title.is_empty()) {
        profile_editor::draw(ctx, w, q);
    }
    if shown(w, |p| p.manage_groups_open) {
        manage_groups::draw(ctx, w, q);
    }
    if shown(w, |p| !p.settings_title.is_empty()) {
        settings::draw(ctx, w, q);
    }
    if shown(w, |p| !p.je_title.is_empty()) {
        json_editor::draw(ctx, w, q);
    }
    if shown(w, |p| p.group_dialog_open) {
        group_dialog::draw(ctx, w, q);
    }
    if shown(w, |p| p.ga_open) {
        group_advanced::draw(ctx, w, q);
    }
    if shown(w, |p| p.si_open) {
        scan_instance::draw(ctx, w, q);
    }
    if shown(w, |p| p.ipl_open) {
        ip_lists::draw(ctx, w, q);
    }
    if shown(w, |p| p.ipe_open) {
        ip_list_edit::draw(ctx, w, q);
    }
    if shown(w, |p| !p.sgp_kind.is_empty()) {
        scanner_prompt::draw(ctx, w, q);
    }
    if shown(w, |p| !p.vpn_auth.title.is_empty()) {
        vpn_auth::draw(ctx, w, q);
    }
    if shown(w, |p| !p.confirm_text.is_empty()) {
        basic_dialogs::confirm(ctx, w, q);
    }
    if shown(w, |p| !p.message.is_empty()) {
        basic_dialogs::message(ctx, w, q);
    }
    if shown(w, |p| !p.choice_text.is_empty()) {
        basic_dialogs::choice(ctx, w, q);
    }
}
