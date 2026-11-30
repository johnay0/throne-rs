//! The main window's own area (ui/main.slint up to the overlays), laid out like Throne 1.4.5's mainwindow.ui: a
//! toolbar of drop-down menus (Program, Settings, Groups, Routing, Tools), the data view, the Tun and System proxy
//! switches and Start/Stop; group tabs over the profiles table; Logs / Connections / Traffic Graph / Runtime Stats
//! under a splitter; the status labels last. The window's shortcuts get the keys nothing else took.

mod chart;
pub use self::runtime_stats::tone;
mod conn_pane;
mod data_view;
mod graph;
mod log_pane;
mod logos;
mod menus;
mod runtime_stats;
pub mod service_icons;
mod start_stop;
mod table;

use std::cell::{Cell, RefCell};

use egui::{Color32, Id, Rect, Sense, Stroke, Ui, pos2, vec2};

use self::menus::MenuState;
use crate::ui::core::*;
use crate::ui::views::Pending;
use crate::ui::views::kit::{self, DANGER, SUCCESS_TONE, alpha, tip, transparentize};
use crate::ui::views::widgets::{palette, tr};

/// Which part of the window has the keyboard (Slint's focus scopes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Focus {
    #[default]
    None,
    Table,
    Log,
}

/// The keys of this frame (Slint's key texts with ctrl, alt, shift, meta) that no widget took yet.
#[derive(Default)]
pub struct Keys(Vec<(String, bool, bool, bool, bool)>);

impl Keys {
    /// Offers each key to `f`; the ones it takes (true) are gone.
    pub fn take(&mut self, mut f: impl FnMut(&(String, bool, bool, bool, bool)) -> bool) {
        self.0.retain(|k| !f(k));
    }
}

#[derive(Default)]
struct Local {
    init: bool,
    bottom_tab: Option<i32>,
    surface: Option<Color32>,
    focus: Focus,
    table: table::TableLocal,
    log: log_pane::LogLocal,
    conn: conn_pane::ConnLocal,
    graph: graph::GraphLocal,
    stats: runtime_stats::StatsLocal,
    split_drag: Option<f32>,
    /// The window icon last sent (`GetTaskbarIcon`).
    icon: Option<Image>,
}

thread_local! {
    static LOCAL: RefCell<Local> = RefCell::default();
    /// `scroll-profiles-to`, from the window, for the table's next frame.
    static SCROLL_TO: Cell<Option<i32>> = const { Cell::new(None) };
}

/// Whether one of the overlays is open (they take the keyboard).
fn any_overlay(p: &crate::MainWindowProps) -> bool {
    !p.prompt_kind.is_empty()
        || p.wf_open
        || !p.update_title.is_empty()
        || !p.sub_details_title.is_empty()
        || !p.viewer_title.is_empty()
        || p.palette_open
        || p.rt_open
        || !p.ed_title.is_empty()
        || p.as_open
        || p.stats_open
        || p.otp_open
        || p.otp_codes_open
        || p.tp_open
        || p.about_open
        || p.backup_open
        || !p.webdav_page.is_empty()
        || !p.webdav_busy.is_empty()
        || !p.qr_title.is_empty()
        || p.routes_open
        || !p.form_title.is_empty()
        || p.chain_open
        || p.route_editor_open
        || !p.conn_rules.title.is_empty()
        || !p.pp_title.is_empty()
        || !p.editor_title.is_empty()
        || p.manage_groups_open
        || !p.settings_title.is_empty()
        || !p.je_title.is_empty()
        || p.group_dialog_open
        || p.ga_open
        || p.si_open
        || p.ipl_open
        || p.ipe_open
        || !p.sgp_kind.is_empty()
        || !p.vpn_auth.title.is_empty()
        || !p.confirm_text.is_empty()
        || !p.message.is_empty()
        || !p.choice_text.is_empty()
}

/// The keys for the window, unless an overlay has the keyboard; while a text field is focused only the keys it
/// leaves alone (with Ctrl or Alt, function keys, Escape).
fn frame_keys(ctx: &egui::Context, w: &MainWindow) -> Keys {
    if any_overlay(&w.state.props.borrow()) || egui::Popup::is_any_open(ctx) {
        return Keys::default();
    }
    let mut keys = kit::pressed_keys(ctx, w);
    if ctx.text_edit_focused() {
        keys.retain(|(text, ctrl, alt, ..)| {
            let c = text.chars().next().unwrap_or('\0');
            let editing = *ctrl
                && matches!(
                    text.to_lowercase().as_str(),
                    "a" | "c" | "v" | "x" | "z" | "y"
                );
            ((*ctrl || *alt) && !editing) || ('\u{F704}'..='\u{F70F}').contains(&c) || c == '\u{1b}'
        });
    }
    Keys(keys)
}

pub fn draw(ui: &mut Ui, w: &MainWindow, q: &mut Pending) {
    let p = palette();
    let frame = egui::Frame::NONE
        .fill(p.background)
        .inner_margin(egui::Margin::same(8));
    egui::CentralPanel::default().frame(frame).show(ui, |ui| {
        LOCAL.with_borrow_mut(|l| body(ui, w, q, l));
    });
}

fn body(ui: &mut Ui, w: &MainWindow, q: &mut Pending, l: &mut Local) {
    let ctx = ui.ctx().clone();
    let pal = palette();
    if !l.init {
        l.init = true;
        w.on_scroll_profiles_to(|row| SCROLL_TO.with(|s| s.set(Some(row))));
        ctx.send_viewport_cmd(egui::ViewportCommand::Title(tr("Throne")));
    }
    // `icon: root.window-icon`: the status icon, or Throne's own.
    let icon = w.state.props.borrow().window_icon.clone();
    if l.icon.as_ref() != Some(&icon) {
        if let Some((width, height, rgba)) = icon.rgba() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Icon(Some(std::sync::Arc::new(
                egui::IconData {
                    rgba,
                    width,
                    height,
                },
            ))));
        }
        l.icon = Some(icon);
    }
    if let Some(row) = SCROLL_TO.with(|s| s.take()) {
        table::scroll_to_top(&mut l.table, row);
    }
    // `changed bottom-tab` and the log's `changed surface`.
    let tab = w.state.props.borrow().bottom_tab;
    if l.bottom_tab.is_some_and(|t| t != tab) {
        q.action("bottom_tab_changed");
    }
    l.bottom_tab = Some(tab);
    if l.surface.is_some_and(|s| s != pal.background) {
        q.push(|w| w.invoke_log_action("theme".into()));
    }
    l.surface = Some(pal.background);

    let mut keys = frame_keys(&ctx, w);
    if ctx.input(|i| i.pointer.any_pressed()) {
        l.focus = Focus::None;
    }
    let menu = MenuState::read(&w.state.props.borrow());

    let full = ui.available_rect_before_wrap();
    ui.allocate_rect(full, Sense::hover());
    let spacing = 6.0;
    let bar = Rect::from_min_size(full.min, vec2(full.width(), 36.0));
    let status = Rect::from_min_max(pos2(full.left(), full.bottom() - 22.0), full.max);
    let split = Rect::from_min_max(
        pos2(full.left(), bar.bottom() + spacing),
        pos2(full.right(), status.top() - spacing),
    );

    let mut bui = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(bar)
            .layout(egui::Layout::left_to_right(egui::Align::Center)),
    );
    toolbar(&mut bui, w, q, &menu);
    splitter_area(ui, split, w, q, l, &mut keys, &menu);
    let mut sui = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(status)
            .layout(egui::Layout::left_to_right(egui::Align::Center)),
    );
    status_bar(&mut sui, w, q);

    // The window's shortcuts (`loadShortcuts`) get what is left.
    for (text, ctrl, alt, shift, meta) in keys.0 {
        q.push(move |w| {
            w.invoke_key_shortcut(text, ctrl, alt, shift, meta);
        });
    }
}

fn toolbar(ui: &mut Ui, w: &MainWindow, q: &mut Pending, menu: &MenuState) {
    ui.spacing_mut().item_spacing.x = 4.0;
    let menu_button = |ui: &mut Ui, text: String, f: &mut dyn FnMut(&mut Ui)| {
        let b = egui::Button::new(format!("{text} ▾"))
            .frame_when_inactive(false)
            .min_size(vec2(0.0, 30.0));
        let (r, _) = egui::containers::menu::MenuButton::from_button(b).ui(ui, |ui| f(ui));
        debug_open_menu(ui, &r, &text);
    };
    menu_button(ui, tr("Program"), &mut |ui| menus::program(ui, menu, q));
    menu_button(ui, tr("Settings"), &mut |ui| menus::settings(ui, q));
    menu_button(ui, tr("Groups"), &mut |ui| menus::groups(ui, q));
    menu_button(ui, tr("Routing"), &mut |ui| menus::routing(ui, menu, q));
    menu_button(ui, tr("Tools"), &mut |ui| menus::tools(ui, menu, q));
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        let (state, mode, lock, ss_tip) = {
            let p = w.state.props.borrow();
            (p.ss_state, p.ss_mode, p.ss_lock, p.ss_tip.clone())
        };
        let c = start_stop::button(ui, state, mode, lock, &ss_tip);
        if c.clicked {
            q.push(|w| w.invoke_start_stop());
        }
        if c.context {
            q.action("ss_context");
        }
        let mut p = w.state.props.borrow_mut();
        if ui
            .checkbox(&mut p.system_proxy, tr("System Proxy"))
            .clicked()
        {
            let on = p.system_proxy;
            q.push(move |w| w.invoke_system_proxy_toggled(on));
        }
        if ui.checkbox(&mut p.tun, tr("Tun Mode")).clicked() {
            let on = p.tun;
            q.push(move |w| w.invoke_tun_toggled(on));
        }
        let (lines, data_tip) = (p.data_lines.clone(), p.data_tip.clone());
        drop(p);
        let rest = ui.available_rect_before_wrap();
        data_view::draw(ui, rest, &lines, &data_tip, q);
    });
}

/// Debug builds: `THRONE_GUI_MENU=<title>` opens that toolbar menu once, for screenshots (nothing can click).
fn debug_open_menu(ui: &Ui, r: &egui::Response, title: &str) {
    thread_local! {
        static DONE: Cell<bool> = const { Cell::new(false) };
    }
    if cfg!(debug_assertions)
        && !DONE.with(Cell::get)
        && std::env::var("THRONE_GUI_MENU").is_ok_and(|m| m == title)
        && ui.input(|i| i.time) > 1.0
    {
        DONE.with(|d| d.set(true));
        egui::Popup::open_id(ui.ctx(), egui::Popup::default_response_id(r));
    }
}

/// The group tabs and the profiles over the splitter, the bottom tabs under it.
fn splitter_area(
    ui: &mut Ui,
    split: Rect,
    w: &MainWindow,
    q: &mut Pending,
    l: &mut Local,
    keys: &mut Keys,
    menu: &MenuState,
) {
    let pal = palette();
    let fraction = {
        let mut p = w.state.props.borrow_mut();
        p.splitter_height = split.height();
        p.bottom_fraction
    };
    let bottom_h = (split.height() - 120.0)
        .min((split.height() - 6.0) * fraction)
        .max(60.0);
    let top = Rect::from_min_max(
        split.min,
        pos2(split.right(), split.bottom() - bottom_h - 6.0),
    );
    let handle = Rect::from_min_max(
        pos2(split.left(), top.bottom()),
        pos2(split.right(), top.bottom() + 6.0),
    );
    let bottom = Rect::from_min_max(pos2(split.left(), split.bottom() - bottom_h), split.max);

    // The top: group tabs, the subscription card, the filter fields, the table.
    let mut tui = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(top)
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    tui.spacing_mut().item_spacing.y = 6.0;
    group_tabs(&mut tui, w, q);
    let card = w.state.props.borrow().sub_card.clone();
    if card.visible {
        sub_card(&mut tui, &card, q);
    }
    if w.state.props.borrow().filter_open {
        filter_row(&mut tui, w, q);
    }
    let table_rect = tui.available_rect_before_wrap();
    let mut table_ui = tui.new_child(egui::UiBuilder::new().max_rect(table_rect));
    table::draw(&mut table_ui, w, q, &mut l.table, keys, &mut l.focus, menu);

    // The splitter's handle: dragged to share the height, a double click halves it.
    let hr = ui
        .interact(handle, Id::unique("splitter"), Sense::click_and_drag())
        .on_hover_cursor(egui::CursorIcon::ResizeRow);
    ui.painter().rect_filled(
        Rect::from_center_size(handle.center(), vec2(40.0, 2.0)),
        1.0,
        pal.border,
    );
    if hr.drag_started() {
        l.split_drag = Some(fraction);
    }
    if hr.dragged()
        && let Some(start) = l.split_drag
    {
        let dy = hr.total_drag_delta().map_or(0.0, |d| d.y);
        let f = (start - dy / (split.height() - 6.0).max(1.0)).clamp(0.05, 0.95);
        w.state.props.borrow_mut().bottom_fraction = f;
    }
    if hr.drag_stopped() {
        l.split_drag = None;
    }
    if hr.double_clicked() {
        q.action("splitter_reset");
    }

    bottom_tabs(ui, bottom, w, q, l, keys);
}

/// The group tabs: a click shows one, the right button its menu, a drag moves it, the tool tip describes it.
fn group_tabs(ui: &mut Ui, w: &MainWindow, q: &mut Pending) {
    let pal = palette();
    let ctx = ui.ctx().clone();
    let (groups, current, drag_from, drag_x, drop_target, filter_open) = {
        let p = w.state.props.borrow();
        (
            p.groups.rows().clone(),
            p.current_group,
            p.tab_drag_from,
            p.tab_drag_x,
            p.tab_drop_target,
            p.filter_open,
        )
    };
    let strip = ui
        .allocate_exact_size(vec2(ui.available_width(), 28.0), Sense::hover())
        .0;
    let mut sui = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(strip)
            .layout(egui::Layout::right_to_left(egui::Align::Center)),
    );
    // The filter button in the tab strip's corner ("Enable Filter").
    let label = if filter_open {
        tr("Filter ✕")
    } else {
        tr("Filter")
    };
    if sui.button(label).clicked() {
        let mut p = w.state.props.borrow_mut();
        p.filter_open = !p.filter_open;
        if !p.filter_open {
            p.filter_type.clear();
            p.filter_address.clear();
            p.filter_name.clear();
            p.filter_test.clear();
            q.push(|w| w.invoke_filter_changed());
        }
    }
    let tabs_rect =
        Rect::from_min_max(strip.min, pos2(sui.min_rect().left() - 4.0, strip.bottom()));
    let mut tui = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(tabs_rect)
            .layout(egui::Layout::left_to_right(egui::Align::Center)),
    );
    let font = egui::TextStyle::Body.resolve(ui.style());
    let mut new_drag: Option<(i32, f32)> = None;
    let mut new_target = drop_target;
    let mut drag_end = false;
    let mut open_groups_menu = None;
    egui::ScrollArea::horizontal()
        .id_salt("group-tabs")
        .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysHidden)
        .auto_shrink([false, false])
        .show(&mut tui, |ui| {
            kit::a11y::list(ui, egui::Role::TabList, &tr("Groups"));
            ui.spacing_mut().item_spacing.x = 2.0;
            let origin = ui.min_rect().left();
            for (i, g) in groups.iter().enumerate() {
                let i = i as i32;
                let name = super::widgets::deflag(&g.name);
                let text = if g.subscription {
                    format!("{name} ⟳")
                } else {
                    name.to_string()
                };
                let tw = kit::text_width(ui, &text, &font);
                let (rect, r) =
                    ui.allocate_exact_size(vec2(tw + 24.0, 28.0), Sense::click_and_drag());
                let selected = i == current;
                let sub = if g.subscription {
                    tr("Subscription")
                } else {
                    String::new()
                };
                kit::a11y::Item::new(egui::Role::Tab, name.as_ref())
                    .selected(selected)
                    .description(sub)
                    .apply(&r);
                let target = drag_from >= 0 && drag_from != i && drop_target == i;
                let bg = if selected {
                    pal.selection_background
                } else if r.hovered() {
                    pal.alternate_background
                } else {
                    Color32::TRANSPARENT
                };
                ui.painter().rect_filled(rect, 4.0, bg);
                if target {
                    ui.painter().rect_stroke(
                        rect,
                        4.0,
                        Stroke::new(2.0, pal.accent_background),
                        egui::StrokeKind::Inside,
                    );
                }
                ui.painter().text(
                    rect.center(),
                    egui::Align2::CENTER_CENTER,
                    &text,
                    font.clone(),
                    if selected {
                        pal.selection_foreground
                    } else {
                        pal.foreground
                    },
                );
                let dragging = drag_from == i;
                let r = if dragging { r } else { tip(r, &g.tip) };
                if r.clicked() && drag_from < 0 {
                    w.state.props.borrow_mut().current_group = i;
                    q.push(move |w| w.invoke_group_selected(i));
                }
                if r.secondary_clicked() {
                    w.state.props.borrow_mut().current_group = i;
                    q.push(move |w| w.invoke_group_selected(i));
                    open_groups_menu = ctx.pointer_interact_pos();
                }
                if r.dragged() {
                    let dx = r.total_drag_delta().map_or(0.0, |d| d.x);
                    if dragging || dx.abs() > 10.0 {
                        let x = ctx.pointer_interact_pos().map_or(0.0, |p| p.x) - origin;
                        new_drag = Some((i, x));
                    }
                }
                if r.drag_stopped() && dragging {
                    drag_end = true;
                }
                // `under-drag`: the dragged pointer is over this tab.
                if drag_x >= 0.0 && drag_x >= rect.left() - origin && drag_x < rect.right() - origin
                {
                    new_target = i;
                }
            }
            // The strip past the last tab: New group and Manage groups.
            let rest = ui.available_rect_before_wrap();
            if rest.width() > 0.0 {
                let r = ui.allocate_rect(rest, Sense::click());
                r.context_menu(|ui| menus::strip(ui, q));
            }
        });
    {
        let mut p = w.state.props.borrow_mut();
        if let Some((from, x)) = new_drag {
            p.tab_drag_from = from;
            p.tab_drag_x = x;
        }
        p.tab_drop_target = new_target;
        if drag_end {
            if p.tab_drag_from >= 0
                && p.tab_drop_target >= 0
                && p.tab_drop_target != p.tab_drag_from
            {
                q.action(format!(
                    "group_tab_move:{}:{}",
                    p.tab_drag_from, p.tab_drop_target
                ));
            }
            p.tab_drag_from = -1;
            p.tab_drag_x = -1.0;
            p.tab_drop_target = -1;
        }
    }
    kit::menu_at(ui, Id::unique("group-tab-menu"), open_groups_menu, |ui| {
        menus::groups(ui, q)
    });
}

/// `ProfilesTableFilterHeader`: Type, Address (or port=N, port=min:max), Name and the test results, each while its
/// column shows.
fn filter_row(ui: &mut Ui, w: &MainWindow, q: &mut Pending) {
    let mut p = w.state.props.borrow_mut();
    let fields = p.profile_table.filter_fields.rows().clone();
    let shown: Vec<usize> = (0..4)
        .filter(|i| fields.get(*i).copied().unwrap_or(false))
        .collect();
    if shown.is_empty() {
        return;
    }
    let mut changed = false;
    ui.horizontal(|ui| {
        let gap = ui.spacing().item_spacing.x;
        let each = (ui.available_width() - gap * (shown.len() as f32 - 1.0)) / shown.len() as f32;
        for i in shown {
            let (text, hint) = match i {
                0 => (&mut p.filter_type, tr("Type")),
                1 => (
                    &mut p.filter_address,
                    tr("Address, port=443 or port=1000:2000"),
                ),
                2 => (&mut p.filter_name, tr("Name")),
                _ => (&mut p.filter_test, tr("Filter by country or service...")),
            };
            let r = ui.add(
                egui::TextEdit::singleline(text)
                    .hint_text(hint)
                    .desired_width(each - 8.0),
            );
            let r = if i == 3 {
                r.on_hover_text(tr("Countries or working services, e.g. \"!RU gemini+US\" (Gemini sees US); \"!netflix\" finds refusals."))
            } else {
                r
            };
            changed |= r.changed();
        }
    });
    if changed {
        q.push(|w| w.invoke_filter_changed());
    }
}

/// `SubscriptionCard`: the subscription's name, quota bar, expiry, update interval and its buttons.
fn sub_card(ui: &mut Ui, card: &crate::SubCard, q: &mut Pending) {
    let pal = palette();
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 34.0), Sense::hover());
    ui.painter()
        .rect_filled(rect, 0.0, pal.alternate_background);
    let mut cui = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect.shrink2(vec2(8.0, 0.0)))
            .layout(egui::Layout::left_to_right(egui::Align::Center)),
    );
    cui.spacing_mut().item_spacing.x = 10.0;
    let ui = &mut cui;
    let title = ui
        .add_sized(
            vec2(
                kit::text_width(ui, &card.title, &egui::TextStyle::Body.resolve(ui.style()))
                    .min(260.0)
                    + 4.0,
                20.0,
            ),
            egui::Label::new(
                egui::RichText::new(card.title.as_str())
                    .strong()
                    .family(crate::ui::views::widgets::bold()),
            )
            .truncate()
            .sense(Sense::click()),
        )
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    if title.clicked() {
        q.action("sub_details");
    }
    if card.has_quota {
        ui.spacing_mut().item_spacing.x = 6.0;
        let (bar, _) = ui.allocate_exact_size(vec2(110.0, 8.0), Sense::hover());
        ui.painter().rect_filled(bar, 4.0, pal.background);
        ui.painter().rect_stroke(
            bar,
            4.0,
            Stroke::new(1.0, pal.border),
            egui::StrokeKind::Inside,
        );
        let fill = Rect::from_min_size(
            bar.min + vec2(1.0, 1.0),
            vec2(
                (bar.width() - 2.0) * card.quota_progress.clamp(0.0, 1.0),
                bar.height() - 2.0,
            ),
        );
        ui.painter().rect_filled(
            fill,
            3.0,
            if card.quota_danger {
                DANGER
            } else {
                SUCCESS_TONE
            },
        );
        ui.label(card.quota_text.as_str());
        ui.spacing_mut().item_spacing.x = 10.0;
    }
    if !card.expiry_text.is_empty() {
        let text = format!(
            "{}{}",
            if card.expiry_urgent { "⚠ " } else { "⌛ " },
            card.expiry_text
        );
        let color = if card.expiry_urgent {
            DANGER
        } else {
            transparentize(pal.foreground, 0.35)
        };
        let r = ui.label(
            egui::RichText::new(text)
                .strong()
                .family(crate::ui::views::widgets::bold())
                .color(color),
        );
        tip(r, &card.expiry_tip);
    }
    if !card.interval_text.is_empty() {
        let r = ui.label(
            egui::RichText::new(format!("⟳ {}", card.interval_text))
                .color(transparentize(pal.foreground, 0.35)),
        );
        tip(r, &card.interval_tip);
    }
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        if card.has_support && ui.button(tr("Support")).clicked() {
            q.action("sub_support");
        }
        if card.has_portal && ui.button(tr("Portal")).clicked() {
            q.action("sub_portal");
        }
        // "ⓘ" (with "•" while the announcement is unread), drawn: few fonts have the glyph.
        let w = if card.announce_unseen { 40.0 } else { 28.0 };
        let r = ui.add(egui::Button::new("").min_size(vec2(w, 22.0)));
        let c = pos2(r.rect.left() + 14.0, r.rect.center().y);
        let ink = pal.foreground;
        ui.painter().circle_stroke(c, 6.5, Stroke::new(1.2, ink));
        ui.painter().circle_filled(c + vec2(0.0, -3.2), 1.0, ink);
        ui.painter().line_segment(
            [c + vec2(0.0, -1.0), c + vec2(0.0, 3.8)],
            Stroke::new(1.4, ink),
        );
        if card.announce_unseen {
            ui.painter()
                .circle_filled(pos2(r.rect.right() - 10.0, c.y), 2.0, ink);
        }
        if r.clicked() {
            q.action("sub_details");
        }
    });
}

/// Logs, Connections, Traffic Graph, Runtime Stats, with the Logs and Connections tabs' buttons in the top-right
/// corner (`stats_widget`'s corner widget).
fn bottom_tabs(
    ui: &mut Ui,
    rect: Rect,
    w: &MainWindow,
    q: &mut Pending,
    l: &mut Local,
    keys: &mut Keys,
) {
    let pal = palette();
    let current = w.state.props.borrow().bottom_tab;
    let titles = [
        tr("Logs"),
        tr("Connections"),
        tr("Traffic Graph"),
        tr("Runtime Stats"),
    ];
    let bar = Rect::from_min_size(rect.min, vec2(rect.width(), 32.0));
    let font = egui::TextStyle::Body.resolve(ui.style());
    let mut x = bar.left();
    for (i, title) in titles.iter().enumerate() {
        let tw = kit::text_width(ui, title, &font) + 24.0;
        let tab = Rect::from_min_size(pos2(x, bar.top()), vec2(tw, bar.height()));
        x += tw + 2.0;
        let selected = i as i32 == current;
        let r = kit::a11y::Item::new(egui::Role::Tab, title.as_str())
            .selected(selected)
            .interact(ui, tab, Id::unique(("bottom-tab", i)), Sense::click());
        if selected {
            ui.painter().rect_filled(
                tab,
                egui::CornerRadius {
                    nw: 4,
                    ne: 4,
                    sw: 0,
                    se: 0,
                },
                pal.base,
            );
            ui.painter().rect_filled(
                Rect::from_min_max(
                    pos2(tab.left() + 8.0, tab.bottom() - 3.0),
                    pos2(tab.right() - 8.0, tab.bottom() - 1.0),
                ),
                1.0,
                pal.accent_background,
            );
        } else if r.hovered() {
            ui.painter().rect_filled(tab, 4.0, pal.alternate_background);
        }
        ui.painter().text(
            tab.center() - vec2(0.0, 1.0),
            egui::Align2::CENTER_CENTER,
            title,
            font.clone(),
            if selected {
                pal.foreground
            } else {
                alpha(pal.foreground, 0.7)
            },
        );
        if r.clicked() && !selected {
            w.state.props.borrow_mut().bottom_tab = i as i32;
        }
    }
    let content = Rect::from_min_max(pos2(rect.left(), bar.bottom()), rect.max);
    ui.painter().rect_filled(content, 4.0, pal.base);
    ui.painter().rect_stroke(
        content,
        4.0,
        Stroke::new(1.0, pal.border),
        egui::StrokeKind::Inside,
    );
    let inner = content.shrink(1.0);
    // The plots' sizes, which the window traces the lines in, kept current whichever tab shows.
    {
        let mut p = w.state.props.borrow_mut();
        let (gw, gh) = graph::plot_size(inner);
        p.graph_plot_width = gw;
        p.graph_plot_height = gh;
        p.stat_spark_width = runtime_stats::spark_width(inner.width());
        p.stat_spark_height = 72.0;
    }
    let mut cui = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(inner)
            .id_salt(("bottom-content", current))
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    cui.set_clip_rect(inner.intersect(ui.clip_rect()));
    match current {
        0 => log_pane::draw(&mut cui, w, q, &mut l.log, keys, &mut l.focus),
        1 => conn_pane::draw(&mut cui, w, q, &mut l.conn),
        2 => graph::draw(&mut cui, w, q, &mut l.graph),
        _ => runtime_stats::draw(&mut cui, w, q, &mut l.stats),
    }
    // The corner's buttons.
    if current == 0 || current == 1 {
        let corner = Rect::from_min_max(
            pos2(x + 8.0, bar.top() + 2.0),
            pos2(bar.right() - 4.0, bar.top() + 30.0),
        );
        let mut kui = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(corner)
                .layout(egui::Layout::right_to_left(egui::Align::Center)),
        );
        if current == 0 {
            let state = w.state.props.borrow().log_state.clone();
            log_pane::corner(&mut kui, &state, q);
        } else {
            let state = w.state.props.borrow().conn_state.clone();
            conn_pane::corner(&mut kui, &state, q);
        }
    }
}

/// `label_running`, `label_inbound`, `label_speed`.
fn status_bar(ui: &mut Ui, w: &MainWindow, q: &mut Pending) {
    let (running, running_tip, inbound, inbound_tip, speed) = {
        let p = w.state.props.borrow();
        (
            p.running_label.clone(),
            p.running_tip.clone(),
            p.inbound_label.clone(),
            p.inbound_tip.clone(),
            p.speed_label.clone(),
        )
    };
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        ui.label(speed.as_str());
        // A click opens Basic Settings.
        let r = ui.add(egui::Label::new(inbound.as_str()).sense(Sense::click()));
        if tip(r, &inbound_tip).clicked() {
            q.action("menu_basic_settings");
        }
        // A click tests the running connection.
        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
            let r = ui.add(
                egui::Label::new(running.as_str())
                    .truncate()
                    .sense(Sense::click()),
            );
            if tip(r, &running_tip).clicked() {
                q.action("label_running_clicked");
            }
        });
    });
}
