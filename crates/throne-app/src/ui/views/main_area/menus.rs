//! The toolbar's drop-down menus (Program, Settings, Groups, Routing, Tools), the Profile menu of the table's
//! rows and the strip's menus, item for item as ui/main.slint. Every item reports its 1.4.5 action name.

use egui::Ui;

use crate::ui::views::Pending;
use crate::ui::views::kit::{item, item_enabled, item_label};
use crate::ui::views::widgets::tr;

/// What the menus show of the window's state, read once per frame.
#[derive(Clone, Default)]
pub struct MenuState {
    pub autorun: bool,
    pub remember_last: bool,
    pub allow_lan: bool,
    pub updater_available: bool,
    pub exit_warp: bool,
    pub adblock: bool,
    pub routes: Vec<(i32, String, bool)>,
    pub as_available: bool,
    pub warp_finder_available: bool,
    pub scan_find_available: bool,
    pub current_pinned: bool,
    pub move_targets: Vec<(i32, String)>,
    pub group_sorted: bool,
}

impl MenuState {
    pub fn read(p: &crate::MainWindowProps) -> Self {
        Self {
            autorun: p.autorun,
            remember_last: p.remember_last,
            allow_lan: p.allow_lan,
            updater_available: p.updater_available,
            exit_warp: p.exit_warp,
            adblock: p.adblock,
            routes: p
                .route_rows
                .rows()
                .iter()
                .map(|r| (r.id, r.name.clone(), r.active))
                .collect(),
            as_available: p.as_available,
            warp_finder_available: p.warp_finder_available,
            scan_find_available: p.scan_find_available,
            current_pinned: p.current_pinned,
            move_targets: p
                .move_targets
                .rows()
                .iter()
                .map(|t| (t.id, t.name.clone()))
                .collect(),
            group_sorted: p.group_sorted,
        }
    }
}

fn act(ui: &mut Ui, q: &mut Pending, title: &str, action: &str) {
    if item(ui, title) {
        q.action(action);
    }
}

fn checked(on: bool, title: &str) -> String {
    if on {
        format!("✓ {title}")
    } else {
        title.to_owned()
    }
}

pub fn program(ui: &mut Ui, s: &MenuState, q: &mut Pending) {
    act(ui, q, &tr("Hide window"), "actionHide_window");
    ui.separator();
    act(ui, q, &tr("New profile"), "menu_add_from_input");
    act(
        ui,
        q,
        &tr("Paste from clipboard"),
        "menu_add_from_clipboard",
    );
    act(
        ui,
        q,
        &tr("Import from file"),
        "actionAdd_profile_from_File",
    );
    act(ui, q, &tr("Scan QR code"), "menu_scan_qr");
    ui.separator();
    act(
        ui,
        q,
        &checked(s.autorun, &tr("Start with system")),
        "actionStart_with_system",
    );
    act(
        ui,
        q,
        &checked(s.remember_last, &tr("Remember last profile")),
        "actionRemember_last_proxy",
    );
    act(
        ui,
        q,
        &checked(s.allow_lan, &tr("Allow other devices to connect")),
        "actionAllow_LAN",
    );
    ui.separator();
    if item_enabled(ui, s.updater_available, &tr("Check for updates")) {
        q.action("actionCheck_For_Update");
    }
    act(ui, q, &tr("About"), "actionAbout");
    ui.separator();
    act(ui, q, &tr("Quit"), "menu_exit");
}

pub fn settings(ui: &mut Ui, q: &mut Pending) {
    act(ui, q, &tr("Basic Settings"), "menu_basic_settings");
    act(ui, q, &tr("Routing Settings"), "menu_routing_settings");
    act(ui, q, &tr("Tun Settings"), "menu_vpn_settings");
    act(ui, q, &tr("Preset Settings"), "menu_preset_settings");
    act(
        ui,
        q,
        &tr("Integration Settings"),
        "menu_integration_settings",
    );
    act(ui, q, &tr("Backup"), "menu_backup");
    act(ui, q, &tr("Open config folder"), "menu_open_config_folder");
}

/// The Groups menu, also the group tabs' right-click menu.
pub fn groups(ui: &mut Ui, q: &mut Pending) {
    act(ui, q, &tr("New group"), "actionAdd_New_Group");
    act(ui, q, &tr("Edit group"), "actionEdit_Group");
    act(ui, q, &tr("Delete group"), "actionDelete_Group");
    ui.menu_button(tr("Test"), |ui| {
        act(ui, q, &tr("URL test"), "actionUrl_Test_Group");
        act(ui, q, &tr("Speed test"), "actionSpeedtest_Group");
        act(ui, q, &tr("Service check"), "actionService_Check_Group");
        act(ui, q, &tr("Exit IP"), "actionResolve_Out_IP");
        act(ui, q, &tr("Resolve domains"), "menu_resolve_domain");
        ui.separator();
        act(ui, q, &tr("Stop testing"), "menu_stop_testing");
        act(ui, q, &tr("Clear results"), "menu_clear_test_result");
    });
    ui.menu_button(tr("Clean up"), |ui| {
        act(ui, q, &tr("Remove duplicates"), "menu_delete_repeat");
        act(ui, q, &tr("Remove unavailable"), "menu_remove_unavailable");
        act(ui, q, &tr("Remove invalid"), "menu_remove_invalid");
        act(
            ui,
            q,
            &tr("Remove insecure profiles"),
            "menu_remove_insecure",
        );
    });
    ui.separator();
    act(
        ui,
        q,
        &tr("Update subscription"),
        "menu_update_subscription",
    );
    act(
        ui,
        q,
        &tr("Update all subscriptions"),
        "actionUpdate_All_Subscriptions",
    );
    ui.separator();
    act(ui, q, &tr("Add subscription"), "menu_add_subscription");
    act(ui, q, &tr("Manage groups"), "menu_manage_groups");
}

pub fn routing(ui: &mut Ui, s: &MenuState, q: &mut Pending) {
    act(ui, q, &tr("Routing Settings"), "menu_routing_settings");
    act(ui, q, &tr("Edit"), "menu_edit_route");
    ui.menu_button(tr("Exit through"), |ui| {
        act(
            ui,
            q,
            &checked(!s.exit_warp, &tr("Selected profile")),
            "menu_exit_server",
        );
        act(ui, q, &checked(s.exit_warp, &tr("WARP")), "menu_exit_warp");
    });
    act(
        ui,
        q,
        &checked(s.adblock, &tr("Block ads")),
        "actionAdblock",
    );
    ui.separator();
    item_label(ui, &tr("Choose profile:"));
    // A click chooses the routing profile, a right click opens its editor (`route_menu`).
    for (id, name, active) in &s.routes {
        let r = ui.button(checked(*active, name));
        if r.clicked() {
            q.action(format!("route_menu:{id}"));
        } else if r.secondary_clicked() {
            q.action(format!("route_menu:{id}"));
            ui.close();
        }
    }
    ui.separator();
    act(ui, q, &tr("Route lookup"), "actionRule_Tester");
    act(ui, q, &tr("Update rule-sets"), "actionUpdate_Rule_Sets");
    ui.menu_button(tr("Download routing profile"), |ui| {
        act(ui, q, &tr("China"), "rshare:download:China");
        act(ui, q, &tr("Iran"), "rshare:download:Iran");
        act(ui, q, &tr("Russia"), "rshare:download:Russia");
    });
    act(ui, q, &tr("Routing Profiles"), "menu_routing_profiles");
}

pub fn tools(ui: &mut Ui, s: &MenuState, q: &mut Pending) {
    act(ui, q, &tr("Search Settings"), "palette_open");
    ui.separator();
    if s.as_available {
        act(ui, q, &tr("Auto Selector Stats"), "actionAuto_Selector");
    }
    act(ui, q, &tr("Open web dashboard"), "menu_open_dashboard");
    act(
        ui,
        q,
        &tr("Speed test current connection"),
        "actionSpeedtest_Current",
    );
    ui.separator();
    act(ui, q, &tr("OTP Manager"), "menu_otp_manager");
    ui.separator();
    act(ui, q, &tr("Traffic Statistics"), "actionTraffic_Stats");
}

/// The strip past the last group tab: New group and Manage groups.
pub fn strip(ui: &mut Ui, q: &mut Pending) {
    act(ui, q, &tr("New group"), "actionAdd_New_Group");
    act(ui, q, &tr("Manage groups"), "menu_manage_groups");
}

/// The Profile menu of the table's rows.
pub fn profile(ui: &mut Ui, s: &MenuState, q: &mut Pending) {
    act(ui, q, &tr("Start"), "menu_start");
    act(ui, q, &tr("Stop"), "menu_stop");
    act(ui, q, &tr("Edit"), "menu_edit");
    if item_enabled(ui, s.warp_finder_available, &tr("Find WARP endpoint")) {
        q.action("menu_find_warp_endpoint");
    }
    if item_enabled(ui, s.scan_find_available, &tr("Find resolvers")) {
        q.action("scan_find_resolvers");
    }
    ui.separator();
    ui.menu_button(tr("Test"), |ui| {
        act(ui, q, &tr("URL test"), "actionUrl_Test_Selected");
        act(ui, q, &tr("Speed test"), "actionSpeedtest_Selected");
        act(ui, q, &tr("Service check"), "actionService_Check_Selected");
        act(ui, q, &tr("Exit IP"), "actionResolve_Selected_Out_IP");
        act(ui, q, &tr("Resolve domain"), "menu_resolve_selected");
        ui.separator();
        act(ui, q, &tr("Stop testing"), "menu_stop_testing");
        act(ui, q, &tr("Clear results"), "actionClear_Test_Result");
    });
    ui.menu_button(tr("Share"), |ui| {
        act(ui, q, &tr("QR code and link"), "menu_qr");
        act(ui, q, &tr("Copy link"), "menu_copy_links");
        act(ui, q, &tr("Copy deep link"), "menu_copy_links_nkr");
        act(ui, q, &tr("Copy test result"), "actionCopy_Test_Result");
        ui.separator();
        act(ui, q, &tr("Export config"), "menu_export_config");
    });
    act(ui, q, &tr("Clone"), "menu_clone");
    ui.separator();
    act(ui, q, &tr("Reset traffic"), "menu_reset_traffic");
    act(ui, q, &tr("Delete"), "menu_delete");
    act(
        ui,
        q,
        &if s.current_pinned {
            tr("Unpin")
        } else {
            tr("Pin to top")
        },
        "menu_pin",
    );
    ui.menu_button(tr("Move to group"), |ui| {
        for (id, name) in &s.move_targets {
            act(ui, q, name, &format!("move_to_group:{id}"));
        }
        ui.separator();
        act(ui, q, &tr("New group"), "move_to_new_group");
    });
    if s.group_sorted {
        act(
            ui,
            q,
            &tr("Restore original order"),
            "restore_original_order",
        );
    }
}
