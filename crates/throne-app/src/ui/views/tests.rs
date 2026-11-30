//! Interaction tests: the real views driven headless by egui_kittest (clicks, typing and keys through AccessKit,
//! raw pointer events for what the painter draws), checking the callbacks the controller would get.

use std::cell::RefCell;
use std::rc::Rc;

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;

use super::Pending;
use crate::ui::core::*;

/// A window with its `action` callback recorded.
pub(super) fn window() -> (MainWindow, Rc<RefCell<Vec<String>>>) {
    let w = MainWindow::new().expect("window");
    let log: Rc<RefCell<Vec<String>>> = Rc::default();
    let l = log.clone();
    w.on_action(move |a| l.borrow_mut().push(a));
    (w, log)
}

pub(super) fn harness(w: &MainWindow) -> Harness<'static> {
    harness_stepping(w, 0.25)
}

/// A harness whose frames are `step_dt` seconds apart (kittest's default is a quarter second, too long for two
/// clicks to make a double click).
pub(super) fn harness_stepping(w: &MainWindow, step_dt: f32) -> Harness<'static> {
    let w = w.clone();
    Harness::builder()
        .with_size([1100.0, 720.0])
        .with_step_dt(step_dt)
        .allow_missing_glyphs()
        .build_ui(move |ui| {
            let mut q = Pending::default();
            super::draw(ui, &w, &mut q);
            q.run(&w);
        })
}

#[test]
fn confirm_yes_runs_its_action_and_closes() {
    let (w, log) = window();
    w.set_confirm_text("Remove 2 profiles?".into());
    w.set_confirm_action("remove_confirmed".into());
    let mut h = harness(&w);
    h.run();
    h.get_by_label("Yes").click();
    h.run();
    assert_eq!(*log.borrow(), ["remove_confirmed"]);
    assert!(w.get_confirm_text().is_empty());
}

#[test]
fn confirm_no_closes_without_an_action() {
    let (w, log) = window();
    w.set_confirm_text("Sure?".into());
    w.set_confirm_action("x".into());
    let mut h = harness(&w);
    h.run();
    h.get_by_label("No").click();
    h.run();
    assert!(log.borrow().is_empty());
    assert!(w.get_confirm_text().is_empty());
}

#[test]
fn prompt_reports_what_was_typed() {
    let (w, _) = window();
    let got: Rc<RefCell<Option<(String, String, String)>>> = Rc::default();
    let g = got.clone();
    w.on_prompt_accepted(move |k, a, b| *g.borrow_mut() = Some((k, a, b)));
    w.set_prompt_kind("rename".into());
    w.set_prompt_title("Rename".into());
    w.set_prompt_label1("Name".into());
    let mut h = harness(&w);
    h.run();
    // The profiles table behind the dialog has a "Name" column too.
    let field = egui::accesskit::Role::TextInput;
    h.get_by_role_and_label(field, "Name").click();
    h.run();
    h.get_by_role_and_label(field, "Name").type_text("Work");
    h.run();
    h.get_by_label("OK").click();
    h.run();
    assert_eq!(
        *got.borrow(),
        Some(("rename".into(), "Work".into(), String::new()))
    );
    assert!(w.get_prompt_kind().is_empty());
}

#[test]
fn message_ok_closes() {
    let (w, _) = window();
    w.set_message("Done".into());
    let mut h = harness(&w);
    h.run();
    h.get_by_label("OK").click();
    h.run();
    assert!(w.get_message().is_empty());
}

#[test]
fn choice_buttons_run_their_actions() {
    let (w, log) = window();
    w.set_choice_title("URL detected".into());
    w.set_choice_text("How to update?".into());
    w.set_choice_buttons(ModelRc::from(vec![
        crate::ChoiceButton {
            text: "Cancel".into(),
            action: String::new(),
            primary: false,
        },
        crate::ChoiceButton {
            text: "As a subscription".into(),
            action: "url:sub".into(),
            primary: true,
        },
    ]));
    let mut h = harness(&w);
    h.run();
    h.get_by_label("As a subscription").click();
    h.run();
    assert_eq!(*log.borrow(), ["url:sub"]);
    assert!(w.get_choice_text().is_empty());
}

#[test]
fn toolbar_menu_items_run_their_actions() {
    let (w, log) = window();
    let mut h = harness(&w);
    h.run();
    h.get_by_label_contains("Program").click();
    h.run();
    h.get_by_label("Hide window").click();
    h.run();
    assert!(
        log.borrow().iter().any(|a| a == "actionHide_window"),
        "{:?}",
        log.borrow()
    );
}

#[test]
fn palette_keys_move_and_activate() {
    let (w, _) = window();
    let moved: Rc<RefCell<Vec<i32>>> = Rc::default();
    let activated: Rc<RefCell<Vec<i32>>> = Rc::default();
    let (m, a) = (moved.clone(), activated.clone());
    w.on_palette_moved(move |d| m.borrow_mut().push(d));
    w.on_palette_activated(move |i| a.borrow_mut().push(i));
    w.set_palette_rows(ModelRc::from(vec![
        crate::PaletteRow {
            before: "Start".into(),
            ..Default::default()
        },
        crate::PaletteRow {
            before: "Stop".into(),
            ..Default::default()
        },
    ]));
    w.set_palette_current(0);
    w.set_palette_open(true);
    let mut h = harness(&w);
    h.run();
    h.key_press(egui::Key::ArrowDown);
    h.run();
    h.key_press(egui::Key::Enter);
    h.run();
    assert_eq!(*moved.borrow(), [1]);
    assert_eq!(activated.borrow().len(), 1);
}

/// The painted rows, items, tabs and column headers, and the lists, tables and tab strips holding them, that have
/// no name: a screen reader would announce nothing there (kittest's own check covers only what one acts on). A
/// table cell may be empty, as its text is.
pub(super) fn unnamed_items(h: &Harness<'_>) -> Vec<String> {
    use egui::accesskit::Role;
    use egui_kittest::kittest::NodeT as _;
    h.root()
        .children_recursive()
        .map(|n| n.accesskit_node())
        .filter(|n| {
            matches!(
                n.role(),
                Role::Row
                    | Role::ListItem
                    | Role::TreeItem
                    | Role::ListBoxOption
                    | Role::ColumnHeader
                    | Role::Tab
                    | Role::List
                    | Role::ListBox
                    | Role::Table
                    | Role::Tree
                    | Role::TreeGrid
                    | Role::TabList
            )
        })
        .filter(|n| n.label().is_none_or(|l| l.trim().is_empty()))
        .map(|n| format!("{:?} at {:?}", n.role(), n.raw_bounds()))
        .collect()
}

/// Each case opened in a window of its own: it draws without panicking, every widget has an accessible name
/// (kittest's check, after the frame has settled) and so has every painted row and list (`unnamed_items`). The
/// failures, one line each.
fn sweep<'a>(cases: impl IntoIterator<Item = Case<'a>>) -> Vec<String> {
    let mut failures = Vec::new();
    for (name, open) in cases {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let (w, _) = window();
            open(&w);
            let mut h = harness(&w);
            h.run();
            let unnamed = unnamed_items(&h);
            assert!(unnamed.is_empty(), "unnamed: {}", unnamed.join(", "));
        }));
        if let Err(e) = result {
            let msg = e
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                .unwrap_or_default();
            failures.push(format!(
                "{name}: {}",
                msg.lines().take(8).collect::<Vec<_>>().join(" | ")
            ));
        }
    }
    failures
}

/// A sweep's case: its name, and what opens it in a fresh window.
type Case<'a> = (String, Box<dyn Fn(&MainWindow) + 'a>);

fn case<'a>(name: impl Into<String>, open: impl Fn(&MainWindow) + 'a) -> Case<'a> {
    (name.into(), Box::new(open))
}

pub(super) fn strings(items: &[&str]) -> ModelRc<SharedString> {
    ModelRc::from(
        items
            .iter()
            .map(|s| SharedString::from(*s))
            .collect::<Vec<_>>(),
    )
}

/// Each overlay opened on its own with nearly empty state (the texts its buttons always have).
#[test]
fn every_overlay_draws_and_is_accessible() {
    type Open = fn(&MainWindow);
    let overlays: &[(&str, Open)] = &[
        ("warp_finder", |w| {
            w.set_wf_run_text("Find".into());
            w.set_wf_open(true);
        }),
        ("update_dialog", |w| w.set_update_title("Update".into())),
        ("sub_details", |w| w.set_sub_details_title("Sub".into())),
        ("text_viewer", |w| w.set_viewer_title("Viewer".into())),
        ("palette", |w| w.set_palette_open(true)),
        ("route_lookup", |w| w.set_rt_open(true)),
        ("endpoint_details", |w| w.set_ed_title("Endpoint".into())),
        ("auto_selector", |w| w.set_as_open(true)),
        ("traffic_stats", |w| w.set_stats_open(true)),
        ("otp_manager", |w| w.set_otp_open(true)),
        ("otp_codes", |w| w.set_otp_codes_open(true)),
        ("tray_picker", |w| w.set_tp_open(true)),
        ("about", |w| w.set_about_open(true)),
        ("backup", |w| w.set_backup_open(true)),
        ("webdav", |w| w.set_webdav_page("login".into())),
        ("qr", |w| w.set_qr_title("QR".into())),
        ("routes_manager", |w| w.set_routes_open(true)),
        ("profile_form", |w| w.set_form_title("Form".into())),
        ("chain_editor", |w| w.set_chain_open(true)),
        ("route_editor", |w| w.set_route_editor_open(true)),
        ("process_picker", |w| {
            w.set_pp_ok_text("Add".into());
            w.set_pp_title("Pick".into());
        }),
        ("profile_editor", |w| w.set_editor_title("Editor".into())),
        ("manage_groups", |w| w.set_manage_groups_open(true)),
        ("settings", |w| w.set_settings_title("Settings".into())),
        ("json_editor", |w| w.set_je_title("JSON".into())),
        ("group_dialog", |w| w.set_group_dialog_open(true)),
        ("group_advanced", |w| w.set_ga_open(true)),
        ("scan_instance", |w| {
            w.set_si_view(crate::ScanView {
                title: "Find resolvers".into(),
                pause_text: "Pause".into(),
                ..Default::default()
            });
            w.set_si_open(true);
        }),
        ("ip_lists", |w| w.set_ipl_open(true)),
        ("ip_list_edit", |w| w.set_ipe_open(true)),
        ("scanner_prompt", |w| {
            w.set_sgp_title("New IP list".into());
            w.set_sgp_kind("name".into());
        }),
        ("conn_rules", |w| {
            w.set_conn_rules(crate::ConnRulesState {
                title: "Rules".into(),
                ..Default::default()
            })
        }),
        ("vpn_auth", |w| {
            w.set_vpn_auth(crate::VpnAuthView {
                title: "Sign in".into(),
                submit: "Sign in".into(),
                cancel: "Cancel".into(),
                ..Default::default()
            })
        }),
    ];
    let failures = sweep(overlays.iter().map(|&(name, open)| case(name, open)));
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// The overlays with content: forms with every kind of row, a subscription group, the OTP entry and import, an
/// IP list from a URL, and the sign-in fields.
#[test]
fn filled_overlays_draw_and_are_accessible() {
    let form_row = |index: i32, kind: i32, label: &str| crate::ProfileFormRow {
        index,
        kind,
        label: label.into(),
        visible: true,
        enabled: true,
        ..Default::default()
    };
    let cases = [
        case("profile_form", |w| {
            let mut rows: Vec<_> = (0..9)
                .map(|k| form_row(k, k, &format!("Field {k}")))
                .collect();
            rows[2].options = strings(&["a", "b"]);
            rows[3].options = strings(&["TCP", "UDP"]);
            rows[4].json = "Edit JSON".into();
            rows[7].text = "button".into();
            rows[8].text = "A note".into();
            w.set_form_sections(ModelRc::from(vec![crate::ProfileFormSection {
                title: "Common".into(),
                visible: true,
                rows: ModelRc::from(rows),
            }]));
            w.set_form_title("Edit profile".into());
        }),
        case("group_dialog subscription", |w| {
            w.set_group_dialog(crate::GroupDialogData {
                r#type: 1,
                show_share: true,
                routes: strings(&["Default"]),
                front_error: "No such profile".into(),
                ..Default::default()
            });
            w.set_group_dialog_open(true);
        }),
        case("group_advanced subscription", |w| {
            w.set_ga_view(crate::GroupAdvancedView {
                subscription: true,
                endpoint_modes: strings(&["Keep", "Address", "IP list"]),
                tls_items: strings(&["Auto"]),
                http_items: strings(&["Auto"]),
                hwid_items: strings(&["Off"]),
                server_items: strings(&["Use"]),
                ..Default::default()
            });
            w.set_ga_types(ModelRc::from(vec![crate::GroupAdvancedType {
                label: "VMess".into(),
                ..Default::default()
            }]));
            w.set_ga_open(true);
        }),
        case("group_advanced address", |w| {
            w.set_ga_view(crate::GroupAdvancedView {
                endpoint_modes: strings(&["Keep", "Address", "IP list"]),
                ..Default::default()
            });
            w.set_ga_form(crate::GroupAdvancedForm {
                endpoint_mode: 1,
                ..Default::default()
            });
            w.set_ga_open(true);
        }),
        case("group_advanced list", |w| {
            w.set_ga_view(crate::GroupAdvancedView {
                endpoint_modes: strings(&["Keep", "Address", "IP list"]),
                endpoint_lists: strings(&["Cloudflare"]),
                ..Default::default()
            });
            w.set_ga_form(crate::GroupAdvancedForm {
                endpoint_mode: 2,
                ..Default::default()
            });
            w.set_ga_open(true);
        }),
        case("otp_manager rows", |w| {
            w.set_otp_rows(ModelRc::from(vec![crate::OtpRow {
                id: 1,
                name: "Mail".into(),
                code: "123 456".into(),
                timer: "20".into(),
            }]));
            w.set_otp_open(true);
        }),
        case("otp_manager entry", |w| {
            w.set_otp_editing(true);
            w.set_otp_import_mode("text".into());
            w.set_otp_open(true);
        }),
        case("otp_manager import", |w| {
            w.set_otp_import_mode("text".into());
            w.set_otp_open(true);
        }),
        case("otp_codes rows", |w| {
            w.set_otp_codes_rows(ModelRc::from(vec![crate::OtpRow {
                id: 1,
                name: "Mail".into(),
                code: "123 456".into(),
                timer: "20".into(),
            }]));
            w.set_otp_codes_open(true);
        }),
        case("ip_list_edit url", |w| {
            w.set_ipe_view(crate::IpEditView {
                title: "Edit IP List".into(),
                editable: true,
                inputs_enabled: true,
                fetch_text: "Fetch".into(),
                ..Default::default()
            });
            w.set_ipe_kind(1);
            w.set_ipe_open(true);
        }),
        case("vpn_auth fields", |w| {
            w.set_vpn_auth_fields(ModelRc::from(vec![
                crate::VpnAuthField {
                    label: "Username".into(),
                    kind: "text".into(),
                    ..Default::default()
                },
                crate::VpnAuthField {
                    label: "Password".into(),
                    kind: "password".into(),
                    ..Default::default()
                },
                crate::VpnAuthField {
                    label: "Group".into(),
                    kind: "select".into(),
                    options: strings(&["A", "B"]),
                    ..Default::default()
                },
            ]));
            w.set_vpn_auth(crate::VpnAuthView {
                title: "Sign in".into(),
                submit: "Sign in".into(),
                cancel: "Cancel".into(),
                ..Default::default()
            });
        }),
        case("profile_editor otp", |w| {
            w.set_editor_modes(strings(&["Link", "JSON"]));
            w.set_editor_otp_entries(strings(&["None", "Mail"]));
            w.set_editor_title("Edit".into());
        }),
        case("scanner_prompt files", |w| {
            w.set_sgp_title("Import".into());
            w.set_sgp_label("Files, one a line".into());
            w.set_sgp_multiline(true);
            w.set_sgp_kind("files".into());
        }),
        case("text_viewer tabs", |w| {
            w.set_viewer_tabs(strings(&["sing-box", "Xray"]));
            w.set_viewer_texts(strings(&["{}", "{}"]));
            w.set_viewer_title("Export Config".into());
        }),
    ];
    let failures = sweep(cases);
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// The rows of a settings dialog's tab as the controller makes them (with their defaults), plus a DNS server list's
/// servers and a status row's buttons.
fn settings_rows(dialog: crate::settings_dialog::Dialog, tab: &str) -> Vec<crate::SettingRow> {
    let mut rows = Vec::new();
    let mut section = "";
    for f in dialog.fields().iter().filter(|f| f.tab == tab) {
        if f.section != section {
            section = f.section;
            rows.push(crate::SettingRow {
                kind: 0,
                label: section.into(),
                ..Default::default()
            });
        }
        let mut row = crate::controller::settings_row(f, f.default, None, None);
        if row.kind == 4 && f.label == f.section {
            row.label = SharedString::new();
        }
        match row.kind {
            9 => {
                row.items = strings(&["1.1.1.1", "8.8.8.8"]);
                row.presets = strings(&["tls://1.1.1.1"]);
            }
            10 => {
                row.text = "Running".into();
                row.buttons = strings(&["Copy"]);
            }
            _ => {}
        }
        rows.push(row);
    }
    rows
}

/// Every settings dialog on each of its tabs.
#[test]
fn settings_tabs_draw_and_are_accessible() {
    use crate::settings_dialog::Dialog;
    let dialogs = [
        Dialog::Basic,
        Dialog::Tun,
        Dialog::Preset,
        Dialog::Routing,
        Dialog::Integration,
        Dialog::WarpAdvanced { masque: true },
        Dialog::WarpAdvanced { masque: false },
        Dialog::CustomIcons,
    ];
    let cases = dialogs.into_iter().flat_map(|d| {
        d.tabs().iter().enumerate().map(move |(i, tab)| {
            case(format!("{} / {tab}", d.title()), move |w| {
                w.set_settings_tabs(strings(d.tabs()));
                w.set_settings_tab(i as i32);
                w.set_settings_rows(ModelRc::from(settings_rows(d, tab)));
                w.set_settings_title(d.title().into());
            })
        })
    });
    let failures = sweep(cases);
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// A remote routing profile in the editor with a rule, a quick list and an endpoint rule selected, on each tab.
#[test]
fn route_editor_tabs_draw_and_are_accessible() {
    fn view(tab: i32, pane: i32) -> crate::RouteEditorView {
        let chip = |index: i32, text: &str| crate::ReChip {
            index,
            text: text.into(),
            ..Default::default()
        };
        let leaf = |attr: &str, label: &str, input: i32, editing: bool| crate::ReLeaf {
            attr: attr.into(),
            label: label.into(),
            input,
            editing,
            rows: ModelRc::from(vec![crate::ReChipLine {
                chips: ModelRc::from(vec![chip(0, "example.com"), chip(1, "example.org")]),
                last: true,
            }]),
            menu: ModelRc::from(vec![crate::ReMenuItem {
                title: "TCP".into(),
                value: "tcp".into(),
                enabled: true,
                checked: false,
            }]),
            ..Default::default()
        };
        crate::RouteEditorView {
            title: "Routing Profile".into(),
            tab,
            endpoints_tab: true,
            remote: true,
            header: ModelRc::from(vec![crate::ReHeader {
                name: "Default".into(),
                url: "https://example.com/route".into(),
                auto_update: true,
            }]),
            rows: ModelRc::from(vec![crate::ReRow {
                number: "1".into(),
                title: "Ads".into(),
                pill: "Block".into(),
                tone: "block".into(),
                checkable: true,
                checked: true,
                ..Default::default()
            }]),
            selected: 0,
            pane,
            rule: ModelRc::from(vec![crate::ReRulePane {
                name: "Ads".into(),
                then_label: "Block".into(),
                leaves: ModelRc::from(vec![
                    leaf("domain", "Domain", 0, false),
                    crate::ReLeaf {
                        kind: 1,
                        ..Default::default()
                    },
                    leaf("process_name", "Process name", 0, true),
                    leaf("network", "Network", 1, false),
                ]),
                show_extras: true,
                show_reject: true,
                method_options: strings(&["Default", "Drop"]),
                show_sniff: true,
                show_resolve: true,
                strategy_options: strings(&["Default"]),
                show_options_toggle: true,
                options_open: true,
                fragment_options: strings(&["Off", "On"]),
                show_delay: true,
                spoof_methods: strings(&["Default"]),
                json_open: true,
                json: "{}".into(),
                ..Default::default()
            }]),
            quick: ModelRc::from(vec![crate::ReQuickPane {
                title: "Direct list".into(),
                entries: ModelRc::from(vec![crate::ReEntry {
                    label: "Domain".into(),
                    value: "example.com".into(),
                    ..Default::default()
                }]),
                ..Default::default()
            }]),
            endpoint: ModelRc::from(vec![crate::ReEndpointPane {
                title: "Office VPN".into(),
                ..Default::default()
            }]),
            endpoint_candidates: strings(&["Office VPN"]),
            endpoint_rows: ModelRc::from(vec![crate::ReEndpointRow {
                id: 1,
                name: "Office VPN".into(),
                offers_inner: true,
                ..Default::default()
            }]),
            dns: ModelRc::from(vec![crate::ReDns {
                custom: true,
                ..Default::default()
            }]),
            ..Default::default()
        }
    }
    let cases = [(0, 0), (0, 1), (0, 2), (0, 3), (1, 0), (2, 0)].map(|(tab, pane)| {
        case(format!("tab {tab} pane {pane}"), move |w| {
            w.set_route_editor_view(view(tab, pane));
            w.set_route_editor_open(true);
        })
    });
    let failures = sweep(cases);
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// The main window on each bottom tab, with a few profiles in the table.
#[test]
fn main_window_tabs_draw_and_are_accessible() {
    let cases = (0..4).map(|tab| {
        case(format!("tab {tab}"), move |w| {
            let column = |title: &str| crate::ui::core::TableColumn {
                title: title.into(),
                min_width: 60.0,
                horizontal_stretch: 1.0,
                width: 0.0,
                sort_order: 0,
            };
            w.set_profile_columns(ModelRc::from(vec![
                column("Type"),
                column("Address"),
                column("Name"),
                column("Latency"),
            ]));
            let row = |name: &str, selected: bool| crate::ProfileRow {
                cells: strings(&["VLESS", "example.com:443", name, "120 ms"]),
                selected,
                ..Default::default()
            };
            w.set_profiles(ModelRc::from(vec![
                row("Tokyo", true),
                row("Frankfurt", false),
                row("Ashburn", false),
            ]));
            w.set_bottom_tab(tab);
        })
    });
    let failures = sweep(cases);
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// Controls take the names of the labels beside them, and icon buttons and lone text areas names of their own.
#[test]
fn controls_are_named_for_screen_readers() {
    use egui::accesskit::Role;
    let (w, _) = window();
    w.set_rt_open(true);
    let h = {
        let mut h = harness(&w);
        h.run();
        h
    };
    h.get_by_role_and_label(Role::ComboBox, "Routing profile");
    h.get_by_role_and_label(Role::TextInput, "Domain");
    h.get_by_role_and_label(Role::TextInput, "Process");
    h.get_by_role_and_label(Role::ComboBox, "Sniffed protocol");

    let (w, _) = window();
    w.set_group_dialog_open(true);
    let mut h = harness(&w);
    h.run();
    h.get_by_role_and_label(Role::TextInput, "Front Proxy");
    h.get_by_role_and_label(Role::ComboBox, "Type");
    assert_eq!(h.get_all_by_label("Suggestions").count(), 2);

    let (w, _) = window();
    w.set_viewer_title("Export Config".into());
    let mut h = harness(&w);
    h.run();
    h.get_by_role_and_label(Role::MultilineTextInput, "Export Config");

    let (w, _) = window();
    w.set_settings_tabs(strings(&["Tun"]));
    w.set_settings_rows(ModelRc::from(settings_rows(
        crate::settings_dialog::Dialog::Tun,
        "Tun",
    )));
    w.set_settings_title("Tun Settings".into());
    let mut h = harness(&w);
    h.run();
    h.get_by_role_and_label(Role::TextInput, "MTU");
    h.get_by_role_and_label(Role::Button, "Suggestions");
    h.get_by_role_and_label(Role::TextInput, "IPv4 CIDR");

    let (w, _) = window();
    w.set_bottom_tab(2);
    let mut h = harness(&w);
    h.run();
    h.get_by_role_and_label(Role::ComboBox, "Time range");
    h.get_by_role_and_label(Role::Tab, "Traffic Graph");
}
