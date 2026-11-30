//! The painted lists and tables driven headless through their AccessKit nodes (`kit::a11y`): each row is found by
//! its role and name, then clicked, Ctrl/Shift-clicked, right-clicked, double-clicked or dragged with pointer
//! events (one a frame, as kittest sends them), checking the callbacks and actions the controller would get.

use std::cell::RefCell;
use std::rc::Rc;

use egui::accesskit::{Role, SortDirection, Toggled};
use egui::{Event, Modifiers, PointerButton, Pos2, Rect, pos2};
use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT as _, Queryable as _};

use super::tests::{harness_stepping, strings, unnamed_items, window};
use crate::ui::core::*;

/// The window drawn by a harness whose frames are a tenth of a second apart, so that two clicks a frame apart are
/// a double click (under 0.3 s).
fn harness(w: &MainWindow) -> Harness<'static> {
    harness_stepping(w, 0.1)
}

/// The rect of the node with this role and name.
fn rect(h: &Harness<'_>, role: Role, name: &str) -> Rect {
    h.get_by_role_and_label(role, name).rect()
}

/// A point inside `r`, `dx` from its left edge, at half its height.
fn left(r: Rect, dx: f32) -> Pos2 {
    pos2(r.left() + dx, r.center().y)
}

fn press(h: &Harness<'_>, pos: Pos2, button: PointerButton, pressed: bool) {
    h.event(Event::PointerButton {
        pos,
        button,
        pressed,
        modifiers: Modifiers::NONE,
    });
}

/// A primary click at `pos`: moved there, pressed, released, a frame each.
fn click_at(h: &mut Harness<'_>, pos: Pos2) {
    h.hover_at(pos);
    press(h, pos, PointerButton::Primary, true);
    press(h, pos, PointerButton::Primary, false);
    h.run();
}

/// Two primary clicks at `pos` in a row: a double click.
fn double_click_at(h: &mut Harness<'_>, pos: Pos2) {
    h.hover_at(pos);
    for _ in 0..2 {
        press(h, pos, PointerButton::Primary, true);
        press(h, pos, PointerButton::Primary, false);
    }
    h.run();
}

/// A drag with the primary button from `from` to `to`, moved there in a few steps, then let go.
fn drag(h: &mut Harness<'_>, from: Pos2, to: Pos2) {
    h.hover_at(from);
    h.drag_at(from);
    for k in 1..=6 {
        h.hover_at(from + (to - from) * (k as f32 / 6.0));
    }
    h.drop_at(to);
    h.run();
}

/// The actions logged since the last call that start with `prefix`.
fn taken(log: &Rc<RefCell<Vec<String>>>, prefix: &str) -> Vec<String> {
    log.borrow_mut()
        .drain(..)
        .filter(|a| a.starts_with(prefix))
        .collect()
}

/// A callback's arguments, recorded.
type Got<T> = Rc<RefCell<Vec<T>>>;

fn got<T>() -> (Got<T>, Got<T>) {
    let g: Got<T> = Rc::default();
    (g.clone(), g)
}

fn assert_named(h: &Harness<'_>) {
    let unnamed = unnamed_items(h);
    assert!(unnamed.is_empty(), "unnamed: {}", unnamed.join(", "));
}

// ---- The profiles table and the main window.

const TOKYO: &str = "VLESS, example.com:443, Tokyo, 120 ms";
const FRANKFURT: &str = "VLESS, example.com:443, Frankfurt, 120 ms";
const ASHBURN: &str = "VLESS, example.com:443, Ashburn, 120 ms";

/// Three profiles, Tokyo selected, sorted by Name ascending; `reorder` lets rows be dragged.
fn profiles(w: &MainWindow, reorder: bool) {
    let column = |title: &str| TableColumn {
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
    w.set_profile_table(crate::ProfilesTableState {
        sort_column: 2,
        sort_descending: false,
        latency_column: 3,
        speed_column: -1,
        reorder,
        ..Default::default()
    });
}

#[test]
fn profiles_table_rows_are_named_with_their_selection() {
    let (w, _) = window();
    profiles(&w, false);
    let mut h = harness(&w);
    h.run();
    assert_named(&h);
    let table = h.get_by_role_and_label(Role::Table, "Profiles");
    let rows: Vec<String> = table
        .children()
        .filter(|n| n.accesskit_node().role() == Role::Row)
        .filter_map(|n| n.accesskit_node().label())
        .collect();
    assert_eq!(rows, [TOKYO, FRANKFURT, ASHBURN]);
    let selected = |name| {
        h.get_by_role_and_label(Role::Row, name)
            .accesskit_node()
            .is_selected()
    };
    assert_eq!(selected(TOKYO), Some(true));
    assert_eq!(selected(FRANKFURT), Some(false));
    let sorted = |title| {
        h.get_by_role_and_label(Role::ColumnHeader, title)
            .accesskit_node()
            .data()
            .sort_direction()
    };
    assert_eq!(sorted("Name"), Some(SortDirection::Ascending));
    assert_eq!(sorted("Type"), None);
}

#[test]
fn profiles_table_clicks_press_and_release_with_their_keys() {
    let (w, log) = window();
    profiles(&w, false);
    let mut h = harness(&w);
    h.run();
    h.get_by_role_and_label(Role::Row, FRANKFURT).click();
    h.run();
    assert_eq!(
        taken(&log, "table:"),
        ["table:press:1:0:0", "table:release:1:0:0"]
    );
    h.get_by_role_and_label(Role::Row, ASHBURN)
        .click_modifiers(Modifiers::CTRL);
    h.run();
    assert_eq!(
        taken(&log, "table:"),
        ["table:press:2:1:0", "table:release:2:1:0"]
    );
    h.get_by_role_and_label(Role::Row, ASHBURN)
        .click_modifiers(Modifiers::SHIFT);
    h.run();
    assert_eq!(
        taken(&log, "table:"),
        ["table:press:2:0:1", "table:release:2:0:1"]
    );
    // A double click is two presses and releases; the controller times them.
    let tokyo = rect(&h, Role::Row, TOKYO).center();
    double_click_at(&mut h, tokyo);
    assert_eq!(
        taken(&log, "table:"),
        [
            "table:press:0:0:0",
            "table:release:0:0:0",
            "table:press:0:0:0",
            "table:release:0:0:0"
        ]
    );
}

#[test]
fn profiles_table_right_click_asks_for_the_row_menu() {
    let (w, log) = window();
    profiles(&w, false);
    let mut h = harness(&w);
    h.run();
    h.get_by_role_and_label(Role::Row, FRANKFURT)
        .click_secondary();
    h.run();
    let got = log.borrow().clone();
    assert!(got.contains(&"table:context:1:0".to_owned()), "{got:?}");
    assert!(got.contains(&"refresh_sort_state".to_owned()), "{got:?}");
}

#[test]
fn profiles_table_drag_drops_a_row_into_its_new_place() {
    let (w, log) = window();
    profiles(&w, true);
    let mut h = harness(&w);
    h.run();
    let from = rect(&h, Role::Row, TOKYO).center();
    let target = rect(&h, Role::Row, ASHBURN);
    // The upper half of Ashburn's row: the drop goes above it.
    drag(&mut h, from, pos2(from.x, target.top() + 4.0));
    let got = taken(&log, "table:");
    assert_eq!(got.first().map(String::as_str), Some("table:press:0:0:0"));
    assert!(got.contains(&"table:drag".to_owned()), "{got:?}");
    assert_eq!(got.last().map(String::as_str), Some("table:drop:0:2:0"));
    // Without `reorder` the same drag only presses and releases.
    profiles(&w, false);
    h.run();
    drag(&mut h, from, pos2(from.x, target.top() + 4.0));
    assert_eq!(
        taken(&log, "table:"),
        ["table:press:0:0:0", "table:release:0:0:0"]
    );
}

#[test]
fn profiles_table_header_sorts_and_opens_its_menu() {
    let (w, log) = window();
    profiles(&w, false);
    let (sorted, s) = got();
    w.on_sort_column(move |c| s.borrow_mut().push(c));
    let mut h = harness(&w);
    h.run();
    h.get_by_role_and_label(Role::ColumnHeader, "Latency")
        .click();
    h.run();
    assert_eq!(*sorted.borrow(), [3]);
    h.get_by_role_and_label(Role::ColumnHeader, "Address")
        .click_secondary();
    h.run();
    assert_eq!(taken(&log, "table:"), ["table:header_menu:1"]);
}

/// Three groups, the first current.
fn groups(w: &MainWindow) {
    let group = |name: &str, subscription: bool| crate::GroupItem {
        name: name.into(),
        subscription,
        tip: String::new(),
    };
    w.set_groups(ModelRc::from(vec![
        group("Default", false),
        group("Work", false),
        group("Sub", true),
    ]));
    w.set_current_group(0);
}

#[test]
fn group_tabs_select_and_move() {
    let (w, log) = window();
    groups(&w);
    let (selected, s) = got();
    w.on_group_selected(move |i| s.borrow_mut().push(i));
    let mut h = harness(&w);
    h.run();
    assert_named(&h);
    h.get_by_role_and_label(Role::TabList, "Groups");
    let tab = |h: &Harness<'_>, name| {
        h.get_by_role_and_label(Role::Tab, name)
            .accesskit_node()
            .is_selected()
    };
    assert_eq!(tab(&h, "Default"), Some(true));
    assert_eq!(tab(&h, "Work"), Some(false));
    h.get_by_role_and_label(Role::Tab, "Work").click();
    h.run();
    assert_eq!(*selected.borrow(), [1]);
    assert_eq!(tab(&h, "Work"), Some(true));
    // Default dragged onto Sub.
    let from = rect(&h, Role::Tab, "Default").center();
    let to = rect(&h, Role::Tab, "Sub").center();
    drag(&mut h, from, to);
    assert_eq!(taken(&log, "group_tab_move"), ["group_tab_move:0:2"]);
}

#[test]
fn start_stop_button_starts() {
    let (w, _) = window();
    w.set_ss_state(1);
    let (clicked, c) = got();
    w.on_start_stop(move || c.borrow_mut().push(()));
    let mut h = harness(&w);
    h.run();
    h.get_by_role_and_label(Role::Button, "Start").click();
    h.run();
    assert_eq!(clicked.borrow().len(), 1);
}

#[test]
fn log_lines_are_named_and_pressed_with_their_keys() {
    let (w, _) = window();
    let line = |text: &str, selected: bool| crate::LogRow {
        spans: ModelRc::from(vec![
            crate::LogSpan {
                text: "12:00:00 ".into(),
                ..Default::default()
            },
            crate::LogSpan {
                text: text.into(),
                color: 3,
                ..Default::default()
            },
        ]),
        selected,
    };
    w.set_log_rows(ModelRc::from(vec![
        line("started", true),
        line("connected to example.com", false),
    ]));
    let (actions, a) = got();
    w.on_log_action(move |x| a.borrow_mut().push(x));
    let mut h = harness(&w);
    h.run();
    assert_named(&h);
    h.get_by_role_and_label(Role::List, "Logs");
    let second = "12:00:00 connected to example.com";
    let node = h.get_by_role_and_label(Role::ListItem, "12:00:00 started");
    assert_eq!(node.accesskit_node().is_selected(), Some(true));
    h.get_by_role_and_label(Role::ListItem, second).click();
    h.run();
    h.get_by_role_and_label(Role::ListItem, second)
        .click_modifiers(Modifiers::SHIFT);
    h.run();
    h.get_by_role_and_label(Role::ListItem, second)
        .click_modifiers(Modifiers::CTRL);
    h.run();
    // A right click on a line not selected selects it first.
    h.get_by_role_and_label(Role::ListItem, second)
        .click_secondary();
    h.run();
    assert_eq!(
        *actions.borrow(),
        ["press:1:0:0", "press:1:1:0", "press:1:0:1", "press:1:0:0"]
    );
}

#[test]
fn connection_rows_form_a_tree_table_and_are_pressed() {
    let (w, _) = window();
    w.set_conn_state(crate::ConnPaneState {
        titles: strings(&[
            "Process / Destination",
            "Source",
            "Protocol",
            "Outbound",
            "Download",
            "Upload",
        ]),
        source_shown: true,
        sort_column: 4,
        sort_descending: true,
        ..Default::default()
    });
    w.set_conn_rows(ModelRc::from(vec![
        crate::ConnRow {
            cells: strings(&["firefox", "", "", "", "1 KB", "2 KB"]),
            process: true,
            expanded: true,
            ..Default::default()
        },
        crate::ConnRow {
            cells: strings(&[
                "example.com:443",
                "10.0.0.2:5000",
                "TCP",
                "proxy",
                "1 KB",
                "2 KB",
            ]),
            selected: true,
            ..Default::default()
        },
    ]));
    w.set_bottom_tab(1);
    let (actions, a) = got();
    w.on_conn_action(move |x| a.borrow_mut().push(x));
    let mut h = harness(&w);
    h.run();
    assert_named(&h);
    h.get_by_role_and_label(Role::TreeGrid, "Connections");
    let process = h.get_by_role_and_label(Role::Row, "firefox, 1 KB, 2 KB");
    assert_eq!(process.accesskit_node().data().is_expanded(), Some(true));
    let conn = "example.com:443, 10.0.0.2:5000, TCP, proxy, 1 KB, 2 KB";
    let node = h.get_by_role_and_label(Role::Row, conn);
    assert_eq!(node.accesskit_node().is_selected(), Some(true));
    assert_eq!(node.accesskit_node().data().is_expanded(), None);
    let header = h.get_by_role_and_label(Role::ColumnHeader, "Download");
    assert_eq!(
        header.accesskit_node().data().sort_direction(),
        Some(SortDirection::Descending)
    );
    h.get_by_role_and_label(Role::Row, conn).click();
    h.run();
    h.get_by_role_and_label(Role::Row, conn).click_secondary();
    h.run();
    h.get_by_role_and_label(Role::ColumnHeader, "Protocol")
        .click();
    h.run();
    assert_eq!(*actions.borrow(), ["press:1", "context:1", "sort:2"]);
}

// ---- The dialogs' lists.

#[test]
fn routes_manager_rows_select_edit_and_move() {
    let (w, _) = window();
    let route = |id: i32, name: &str, kind: &str, active: bool| crate::RouteRow {
        id,
        name: name.into(),
        kind: kind.into(),
        active,
        ..Default::default()
    };
    w.set_route_rows(ModelRc::from(vec![
        route(1, "Default", "Local", true),
        route(2, "Office", "Remote", false),
    ]));
    w.set_routes_selected(-1);
    w.set_routes_open(true);
    let (clicked, c) = got();
    w.on_routes_clicked(move |what, id| c.borrow_mut().push((what, id)));
    let mut h = harness(&w);
    h.run();
    assert_named(&h);
    h.get_by_role_and_label(Role::List, "Routing Profiles");
    let default = h.get_by_role_and_label(Role::ListItem, "Default, Local");
    assert_eq!(default.accesskit_node().toggled(), Some(Toggled::True));
    // Its buttons are the row's children.
    assert!(
        default
            .children_recursive()
            .any(|n| n.accesskit_node().label().as_deref() == Some("Edit"))
    );
    let office = rect(&h, Role::ListItem, "Office, Remote");
    click_at(&mut h, left(office, 20.0));
    assert_eq!(w.get_routes_selected(), 1);
    let node = h.get_by_role_and_label(Role::ListItem, "Office, Remote");
    assert_eq!(node.accesskit_node().is_selected(), Some(true));
    double_click_at(&mut h, left(office, 20.0));
    assert_eq!(*clicked.borrow(), [("edit".to_owned(), 2)]);
    clicked.borrow_mut().clear();
    // Default dragged below Office.
    let from = left(rect(&h, Role::ListItem, "Default, Local"), 20.0);
    drag(&mut h, from, pos2(from.x, office.center().y + 4.0));
    assert_eq!(*clicked.borrow(), [("move:2".to_owned(), 0)]);
}

#[test]
fn ip_list_rows_edit_and_move() {
    let (w, log) = window();
    let list = |id: i32, name: &str, subtitle: &str| crate::IpListRow {
        id,
        name: name.into(),
        subtitle: subtitle.into(),
        user: true,
        ..Default::default()
    };
    w.set_ipl_rows(ModelRc::from(vec![
        list(7, "Cloudflare", "6 entries"),
        list(8, "Resolvers", "4 entries"),
    ]));
    w.set_ipl_current(0);
    w.set_ipl_drop_row(-1);
    w.set_ipl_open(true);
    let mut h = harness(&w);
    h.run();
    assert_named(&h);
    let first = h.get_by_role_and_label(Role::ListItem, "Cloudflare, 6 entries");
    assert_eq!(first.accesskit_node().is_selected(), Some(true));
    let second = rect(&h, Role::ListItem, "Resolvers, 4 entries");
    double_click_at(&mut h, second.center());
    assert_eq!(taken(&log, "ipl_"), ["ipl_edit:8"]);
    assert_eq!(w.get_ipl_current(), 1);
    // On the name itself too: the texts are not selectable, so they leave the clicks to the row.
    let name = h.get_by_role_and_label(Role::Label, "Resolvers").rect();
    double_click_at(&mut h, name.center());
    assert_eq!(taken(&log, "ipl_"), ["ipl_edit:8"]);
    let from = rect(&h, Role::ListItem, "Cloudflare, 6 entries").center();
    drag(&mut h, from, pos2(from.x, from.y + 48.0));
    let got = taken(&log, "ipl_");
    assert!(
        got.first().is_some_and(|a| a.starts_with("ipl_drag:0:")),
        "{got:?}"
    );
    assert_eq!(got.last().map(String::as_str), Some("ipl_drop:0:48"));
}

#[test]
fn otp_rows_copy_on_click_and_move_on_drag() {
    let (w, _) = window();
    let otp = |id: i32, name: &str| crate::OtpRow {
        id,
        name: name.into(),
        code: "123 456".into(),
        timer: "20".into(),
    };
    w.set_otp_rows(ModelRc::from(vec![otp(1, "Mail"), otp(2, "Bank")]));
    w.set_otp_open(true);
    let (clicked, c) = got();
    w.on_otp_clicked(move |what, id| c.borrow_mut().push((what, id)));
    let mut h = harness(&w);
    h.run();
    assert_named(&h);
    h.get_by_role_and_label(Role::List, "OTP Manager");
    let bank = rect(&h, Role::ListItem, "Bank, 123 456, 20");
    click_at(&mut h, left(bank, 20.0));
    assert_eq!(*clicked.borrow(), [("copy".to_owned(), 2)]);
    clicked.borrow_mut().clear();
    // On the code itself: it is not selectable, so the click copies.
    let codes: Vec<Rect> = h
        .query_all_by_role_and_label(Role::Label, "123 456")
        .map(|n| n.rect())
        .collect();
    let code = *codes
        .iter()
        .find(|r| bank.contains(r.center()))
        .expect("the bank row's code");
    click_at(&mut h, code.center());
    assert_eq!(*clicked.borrow(), [("copy".to_owned(), 2)]);
    clicked.borrow_mut().clear();
    let mail = rect(&h, Role::ListItem, "Mail, 123 456, 20");
    drag(&mut h, left(mail, 20.0), left(bank, 20.0));
    let got = clicked.borrow().clone();
    assert!(
        got.iter()
            .all(|(what, i)| *i == 0 && what.starts_with("dr")),
        "{got:?}"
    );
    assert!(got.first().is_some_and(|(w, _)| w.starts_with("drag:")));
    assert!(got.last().is_some_and(|(w, _)| w.starts_with("drop:")));
}

/// A routing profile on its rules tab with two rules, the first selected, and the quick list pane `pane`.
fn route_editor(w: &MainWindow, pane: i32) {
    let rule = |row: i32, title: &str, pill: &str, checked: bool| crate::ReRow {
        number: (row + 1).to_string(),
        title: title.into(),
        pill: pill.into(),
        tone: "block".into(),
        checkable: true,
        checked,
        row,
        ..Default::default()
    };
    let entry = |value: &str| crate::ReEntry {
        label: "Domain".into(),
        value: value.into(),
        ..Default::default()
    };
    w.set_route_editor_view(crate::RouteEditorView {
        title: "Routing Profile".into(),
        rows: ModelRc::from(vec![
            rule(0, "Ads", "Block", true),
            rule(1, "Video", "Proxy", false),
        ]),
        selected: 0,
        drop_gap: -1,
        pane,
        quick: ModelRc::from(vec![crate::ReQuickPane {
            title: "Direct list".into(),
            entries: ModelRc::from(vec![entry("example.com"), entry("example.org")]),
            selected: -1,
            ..Default::default()
        }]),
        final_pill: "Proxy".into(),
        ..Default::default()
    });
    w.set_route_editor_open(true);
}

#[test]
fn route_editor_rule_rows_select_toggle_and_drag() {
    let (w, log) = window();
    route_editor(&w, 0);
    let mut h = harness(&w);
    h.run();
    assert_named(&h);
    h.get_by_role_and_label(Role::List, "Rules");
    let ads = h.get_by_role_and_label(Role::ListItem, "1, Ads, Block");
    assert_eq!(ads.accesskit_node().is_selected(), Some(true));
    assert_eq!(ads.accesskit_node().toggled(), Some(Toggled::True));
    h.get_by_role_and_label(Role::ListItem, "Everything else, Proxy");
    let video = rect(&h, Role::ListItem, "2, Video, Proxy");
    click_at(&mut h, left(video, 120.0));
    // The check box is its first 30 px.
    click_at(&mut h, left(video, 10.0));
    assert_eq!(taken(&log, "redit:"), ["redit:select:1", "redit:toggle:1"]);
    let from = left(rect(&h, Role::ListItem, "1, Ads, Block"), 120.0);
    drag(&mut h, from, pos2(from.x, from.y + 30.0));
    let got = taken(&log, "redit:");
    assert_eq!(got.first().map(String::as_str), Some("redit:select:0"));
    assert!(
        got.iter().any(|a| a.starts_with("redit:drag:0:")),
        "{got:?}"
    );
    assert_eq!(got.last().map(String::as_str), Some("redit:drop:0:30"));
}

#[test]
fn route_editor_quick_entries_select_and_edit() {
    let (w, log) = window();
    route_editor(&w, 2);
    let mut h = harness(&w);
    h.run();
    assert_named(&h);
    h.get_by_role_and_label(Role::List, "Direct list");
    let entry = rect(&h, Role::ListItem, "Domain, example.org");
    double_click_at(&mut h, left(entry, 120.0));
    let got = taken(&log, "redit:");
    assert!(got.contains(&"redit:entry_select:1".to_owned()), "{got:?}");
    assert_eq!(got.last().map(String::as_str), Some("redit:entry_edit:1"));
}

#[test]
fn palette_rows_are_options_and_run_on_click() {
    let (w, _) = window();
    let row = |text: &str, header: bool| crate::PaletteRow {
        header,
        before: text.into(),
        path: "Program".into(),
        state: -1,
        ..Default::default()
    };
    w.set_palette_rows(ModelRc::from(vec![
        row("Program", true),
        row("Start", false),
        row("Stop", false),
    ]));
    w.set_palette_current(1);
    w.set_palette_open(true);
    let (activated, a) = got();
    w.on_palette_activated(move |i| a.borrow_mut().push(i));
    let mut h = harness(&w);
    h.run();
    assert_named(&h);
    h.get_by_role_and_label(Role::ListBox, "Commands");
    h.get_by_role_and_label(Role::Heading, "Program");
    let start = h.get_by_role_and_label(Role::ListBoxOption, "Start");
    assert_eq!(start.accesskit_node().is_selected(), Some(true));
    h.get_by_role_and_label(Role::ListBoxOption, "Stop").click();
    h.run();
    assert_eq!(*activated.borrow(), [2]);
}

#[test]
fn process_picker_rows_toggle_and_pick() {
    let (w, log) = window();
    let row = |name: &str, selected: bool| crate::PickerRow {
        name: name.into(),
        status: "Running".into(),
        path: format!("/usr/bin/{name}"),
        selected,
        ..Default::default()
    };
    w.set_pp_rows(ModelRc::from(vec![
        row("firefox", true),
        row("curl", false),
    ]));
    w.set_pp_ok_text("Add".into());
    w.set_pp_title("Pick processes".into());
    let mut h = harness(&w);
    h.run();
    assert_named(&h);
    h.get_by_role_and_label(Role::List, "Pick processes");
    let firefox = "firefox, Running, /usr/bin/firefox";
    let node = h.get_by_role_and_label(Role::ListItem, firefox);
    assert_eq!(node.accesskit_node().is_selected(), Some(true));
    let curl = rect(&h, Role::ListItem, "curl, Running, /usr/bin/curl");
    click_at(&mut h, curl.center());
    assert_eq!(taken(&log, "pp:"), ["pp:toggle:1"]);
    double_click_at(&mut h, curl.center());
    assert_eq!(
        taken(&log, "pp:"),
        ["pp:toggle:1", "pp:toggle:1", "pp:pick:1"]
    );
}

#[test]
fn tray_picker_options_pick() {
    let (w, log) = window();
    let item = |text: &str, enabled: bool| crate::PickerItem {
        text: text.into(),
        enabled,
    };
    w.set_tp_items(ModelRc::from(vec![
        item("Tokyo", true),
        item("Frankfurt", true),
        item("No profiles in Work", false),
    ]));
    w.set_tp_view(crate::TrayPickerView {
        title: "Select profile".into(),
        ..Default::default()
    });
    w.set_tp_current(0);
    w.set_tp_open(true);
    let mut h = harness(&w);
    h.run();
    assert_named(&h);
    h.get_by_role_and_label(Role::ListBox, "Select profile");
    let tokyo = h.get_by_role_and_label(Role::ListBoxOption, "Tokyo");
    assert_eq!(tokyo.accesskit_node().is_selected(), Some(true));
    let none = h.get_by_role_and_label(Role::ListBoxOption, "No profiles in Work");
    assert!(none.accesskit_node().is_disabled());
    h.get_by_role_and_label(Role::ListBoxOption, "Frankfurt")
        .click();
    h.run();
    assert_eq!(taken(&log, "tpk:"), ["tpk:pick:1"]);
}

#[test]
fn dns_server_rows_move_on_drag() {
    let (w, log) = window();
    w.set_settings_tabs(strings(&["DNS"]));
    w.set_settings_rows(ModelRc::from(vec![crate::SettingRow {
        kind: 9,
        label: "Remote DNS".into(),
        enabled: true,
        items: strings(&["1.1.1.1", "8.8.8.8", "9.9.9.9"]),
        ..Default::default()
    }]));
    w.set_settings_title("Routing Settings".into());
    let mut h = harness(&w);
    h.run();
    assert_named(&h);
    let list = h.get_by_role_and_label(Role::List, "Remote DNS");
    // The × buttons are the rows' children.
    assert_eq!(
        list.children_recursive()
            .filter(|n| n.accesskit_node().label().as_deref() == Some("Remove"))
            .count(),
        3
    );
    let from = left(rect(&h, Role::ListItem, "1.1.1.1"), 40.0);
    let to = rect(&h, Role::ListItem, "9.9.9.9").center().y;
    drag(&mut h, from, pos2(from.x, to));
    assert_eq!(
        taken(&log, "settings_extra:"),
        ["settings_extra:dns:0:move:0:3"]
    );
}

#[test]
fn json_editor_outline_and_problems_go_to_their_place() {
    let (w, log) = window();
    let outline = |depth: i32, label: &str| crate::JsonOutlineRow {
        depth,
        label: label.into(),
        ..Default::default()
    };
    w.set_je_view(crate::JsonPaneView {
        enabled: true,
        outline: ModelRc::from(vec![outline(0, "dns"), outline(1, "servers")]),
        problems: ModelRc::from(vec![crate::JsonProblem {
            text: "Line 3: unknown key".into(),
            error: true,
        }]),
        ..Default::default()
    });
    w.set_je_title("JSON".into());
    let mut h = harness(&w);
    h.run();
    assert_named(&h);
    h.get_by_role_and_label(Role::Tree, "Outline");
    let servers = h.get_by_role_and_label(Role::TreeItem, "servers");
    assert_eq!(servers.accesskit_node().data().level(), Some(2));
    h.get_by_role_and_label(Role::TreeItem, "servers").click();
    h.run();
    h.get_by_role_and_label(Role::ListItem, "Line 3: unknown key")
        .click();
    h.run();
    assert_eq!(taken(&log, "je:"), ["je:outline:1", "je:problem:0"]);
    let outline = h.get_by_role_and_label(Role::Button, "Outline");
    assert_eq!(outline.accesskit_node().toggled(), Some(Toggled::True));
}

#[test]
fn auto_selector_rows_select_and_pin() {
    let (w, log) = window();
    let column = |title: &str, column: i32| crate::AsColumn {
        title: title.into(),
        column,
        width: 120.0,
        stretch: 0.0,
    };
    let cell = |text: &str| crate::AsCell {
        text: text.into(),
        tip: String::new(),
    };
    let row = |name: &str| crate::AsRow {
        cells: ModelRc::from(vec![cell(name), cell("Working")]),
        ..Default::default()
    };
    w.set_as_view(crate::AsView {
        columns: ModelRc::from(vec![column("Profile", 2), column("Status", 3)]),
        rows: ModelRc::from(vec![row("tokyo"), row("paris")]),
        ..Default::default()
    });
    w.set_as_row(-1);
    w.set_as_open(true);
    let mut h = harness(&w);
    h.run();
    assert_named(&h);
    let paris = h.get_by_role_and_label(Role::Row, "paris, Working");
    // Its cells are its children.
    assert!(
        paris
            .children_recursive()
            .any(|n| n.accesskit_node().role() == Role::Cell
                && n.accesskit_node().label().as_deref() == Some("paris"))
    );
    h.get_by_role_and_label(Role::Cell, "paris").click();
    h.run();
    assert_eq!(w.get_as_row(), 1);
    let paris = h.get_by_role_and_label(Role::Row, "paris, Working");
    assert_eq!(paris.accesskit_node().is_selected(), Some(true));
    let tokyo = rect(&h, Role::Cell, "tokyo").center();
    double_click_at(&mut h, tokyo);
    assert_eq!(taken(&log, "as_"), ["as_pin"]);
    assert_eq!(w.get_as_row(), 0);
}

#[test]
fn traffic_stats_rows_are_named_and_the_header_sorts() {
    let (w, log) = window();
    let item = |t: &str| StandardListViewItem { text: t.into() };
    let row = |name: &str| {
        ModelRc::from(vec![
            item(name),
            item("Default"),
            item("1 MB"),
            item("2 MB"),
            item("3 MB"),
        ])
    };
    w.set_stats_profiles(ModelRc::from(vec![row("Tokyo"), row("Paris")]));
    w.set_stats_open(true);
    let mut h = harness(&w);
    h.run();
    assert_named(&h);
    h.get_by_role_and_label(Role::Table, "By Profile");
    let paris = h.get_by_role_and_label(Role::Row, "Paris, Default, 1 MB, 2 MB, 3 MB");
    // Nothing is selected in these tables.
    assert_eq!(paris.accesskit_node().is_selected(), None);
    h.get_by_role_and_label(Role::ColumnHeader, "Upload")
        .click();
    h.run();
    let got = taken(&log, "traffic_stats_sort:");
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(got[0].starts_with("traffic_stats_sort:0:3:"), "{got:?}");
}

#[test]
fn runtime_stats_endpoint_rows_open_their_details() {
    let (w, log) = window();
    w.set_stat_rows(ModelRc::from(vec![crate::StatRow {
        label: "Endpoints".into(),
        endpoints: true,
        ..Default::default()
    }]));
    w.set_stat_endpoints(ModelRc::from(vec![crate::EndpointRow {
        tag: "ovpn".into(),
        name: "Office VPN".into(),
        state: "Connected".into(),
        ..Default::default()
    }]));
    w.set_bottom_tab(3);
    let mut h = harness(&w);
    h.run();
    assert_named(&h);
    h.get_by_role_and_label(Role::Table, "Endpoints");
    let row = h.get_by_role_and_label(Role::Row, "Office VPN, Connected");
    assert!(
        row.children_recursive()
            .any(|n| n.accesskit_node().label().as_deref() == Some("Details"))
    );
    let office = left(rect(&h, Role::Row, "Office VPN, Connected"), 20.0);
    double_click_at(&mut h, office);
    assert_eq!(taken(&log, "rts:"), ["rts:details:ovpn"]);
    assert_eq!(w.get_stat_endpoint_selected(), "ovpn");
}
