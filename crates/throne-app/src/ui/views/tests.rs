//! Interaction tests: the real views driven headless by egui_kittest (clicks, typing and keys through AccessKit,
//! raw pointer events for what the painter draws), checking the callbacks the controller would get.

use std::cell::RefCell;
use std::rc::Rc;

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;

use super::Pending;
use crate::ui::core::*;

/// A window with its `action` callback recorded.
fn window() -> (MainWindow, Rc<RefCell<Vec<String>>>) {
    let w = MainWindow::new().expect("window");
    let log: Rc<RefCell<Vec<String>>> = Rc::default();
    let l = log.clone();
    w.on_action(move |a| l.borrow_mut().push(a));
    (w, log)
}

fn harness(w: &MainWindow) -> Harness<'static> {
    let w = w.clone();
    Harness::builder()
        .with_size([1100.0, 720.0])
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
    h.get_by_label("Name").click();
    h.run();
    h.get_by_label("Name").type_text("Work");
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

/// Each overlay opened on its own with empty state: it draws without panicking, and every widget has an accessible
/// name (kittest's check).
#[test]
#[ignore = "unnamed widgets being labelled"]
fn every_overlay_draws_and_is_accessible() {
    type Open = fn(&MainWindow);
    let overlays: &[(&str, Open)] = &[
        ("warp_finder", |w| w.set_wf_open(true)),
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
        ("process_picker", |w| w.set_pp_title("Pick".into())),
        ("profile_editor", |w| w.set_editor_title("Editor".into())),
        ("manage_groups", |w| w.set_manage_groups_open(true)),
        ("settings", |w| w.set_settings_title("Settings".into())),
        ("json_editor", |w| w.set_je_title("JSON".into())),
        ("group_dialog", |w| w.set_group_dialog_open(true)),
        ("group_advanced", |w| w.set_ga_open(true)),
        ("scan_instance", |w| w.set_si_open(true)),
        ("ip_lists", |w| w.set_ipl_open(true)),
        ("ip_list_edit", |w| w.set_ipe_open(true)),
        ("scanner_prompt", |w| w.set_sgp_kind("name".into())),
    ];
    let mut failures = Vec::new();
    for (name, open) in overlays {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let (w, _) = window();
            open(&w);
            let mut h = harness(&w);
            h.run();
        }));
        if let Err(e) = result {
            let msg = e
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                .unwrap_or_default();
            failures.push(format!(
                "{name}: {}",
                msg.lines().take(6).collect::<Vec<_>>().join(" | ")
            ));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// The main window with its tabs: draws and is accessible.
#[test]
#[ignore = "unnamed widgets being labelled"]
fn main_window_tabs_draw_and_are_accessible() {
    let mut failures = Vec::new();
    for tab in 0..4 {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let (w, _) = window();
            w.set_bottom_tab(tab);
            let mut h = harness(&w);
            h.run();
        }));
        if let Err(e) = result {
            let msg = e.downcast_ref::<String>().cloned().unwrap_or_default();
            failures.push(format!(
                "tab {tab}: {}",
                msg.lines().take(8).collect::<Vec<_>>().join(" | ")
            ));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}
