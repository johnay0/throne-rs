//! The window's side of the Connections tab (`setupConnectionList`, `UpdateConnectionList`,
//! `applyConnectionSort`, `setupConnectionSortMenu`, `onConnectionContextMenu`, `showTargetsDialog`,
//! `toggleRuleInCurrentRoute`): the engine's connections as the process tree each second while the tab shows,
//! the sort kept as `connection_sort` / `connection_sort_asc`, the widths dragged by hand kept as
//! `connection_column_widths`, the filters, the menus, "Modify rules" and its dialog. The model is
//! `crate::conn_tree`.

use std::cell::RefCell;
use std::collections::HashMap;

use crate::ui::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use throne_db::Database;
use throne_model::route_edit::toggle::{self, RuleTarget};
use throne_model::route_edit::{RouteDraft, RouteEnv, SimpleAction};
use throne_model::{Profile, RouteDns};

use super::Ctx;
use crate::conn_tree::{
    self as ct, COL_SPEED, COL_TRAFFIC, COLUMN_COUNT, Filters, Group, Meta, RouteTarget, RowRef,
    Sort, SortState,
};
use crate::i18n::tr;
use crate::{
    ConnHeaderMenu, ConnMenu, ConnPaneState, ConnRow, ConnRulesState, MainWindow, RuleBox,
};

/// "Modify rules"' dialog while it is open.
struct RulesDialog {
    /// The list chosen in the menu; `None` routes through the profile picked in the dialog.
    action: Option<SimpleAction>,
    route_name: String,
    targets: Vec<RouteTarget>,
    /// Profiles a rule can route through: id, label and full label.
    servers: Vec<(i64, String, String)>,
    /// The servers the search leaves, as indexes into `servers`.
    shown: Vec<usize>,
    server: Option<i64>,
    /// Each box as it opened (`boxes[i].second`), and as it is now.
    initial: Vec<bool>,
    current: Vec<bool>,
}

#[derive(Default)]
struct Pane {
    loaded: bool,
    sort: SortState,
    filters: Filters,
    filters_shown: bool,
    /// `m_processExpanded` and `m_processesExpandedByDefault`.
    expanded: HashMap<String, bool>,
    expanded_default: bool,
    groups: Vec<Group>,
    rows: Vec<RowRef>,
    /// The selected row: its process and, for a connection, its key.
    selected: Option<(String, Option<String>)>,
    /// What the row menu was opened on.
    menu_host: String,
    menu_process: String,
    menu_ids: Vec<String>,
    menu_targets: Vec<RouteTarget>,
    menu: ConnMenu,
    header_menu: ConnHeaderMenu,
    header_menu_column: usize,
    user_widths: HashMap<usize, i32>,
    /// The Traffic and Speed columns only ever widen (`growSection`).
    grown: [usize; COLUMN_COUNT],
    longest_grown: [String; COLUMN_COUNT],
    source_shown: bool,
    renders: u64,
    tip: String,
    tip_timer: Option<crate::ui::Timer>,
    focus_serial: i32,
    rules: Option<RulesDialog>,
}

thread_local! {
    static PANE: RefCell<Pane> = RefCell::default();
}

/// `LocalNetwork::LanInboundEnabled`: the Source column shows only while LAN clients can connect.
fn lan_inbound_enabled(db: &Database) -> bool {
    let Ok(s) = db.settings() else { return false };
    !s.disable_mixed_inbound
        && s.inbound_address
            .trim()
            .parse::<std::net::IpAddr>()
            .is_ok_and(|a| !a.is_loopback())
}

fn header_titles() -> [String; COLUMN_COUNT] {
    [
        tr("Process / Destination"),
        tr("Source"),
        tr("Protocol"),
        tr("Outbound"),
        tr("Traffic"),
        tr("Speed"),
    ]
}

fn header_tips() -> [String; COLUMN_COUNT] {
    [
        tr("Click To Sort By Process"),
        tr("Click To Sort By Source"),
        tr("Click To Sort By Protocol"),
        tr("Click To Sort By Outbound"),
        tr("Click to sort by traffic; right-click to choose total/down/up"),
        tr("Click to sort by speed; right-click to choose total/down/up"),
    ]
}

fn strings(v: impl IntoIterator<Item = String>) -> ModelRc<SharedString> {
    ModelRc::new(VecModel::from(
        v.into_iter().map(SharedString::from).collect::<Vec<_>>(),
    ))
}

/// The label of a list or a profile (`targetLabel`).
fn target_label(t: RuleTarget, names: &HashMap<i64, String>) -> String {
    if let Some(id) = t.server {
        return names.get(&id).cloned().unwrap_or_else(|| format!("#{id}"));
    }
    match t.action {
        SimpleAction::Bypass => tr("Direct"),
        SimpleAction::Proxy => tr("Proxy"),
        SimpleAction::Block => tr("Block"),
        SimpleAction::WarpBypass => tr("Proxy without exit"),
    }
}

/// `ServerName`: named as in the server list, an unnamed profile by its type and address.
fn server_name(p: &Profile) -> String {
    if p.name().trim().is_empty() {
        throne_model::endpoint::display_type_and_name(p)
    } else {
        p.name().to_owned()
    }
}

/// The routing profile's checks with every profile read once.
struct MapEnv<'a> {
    inner: &'a dyn RouteEnv,
    profiles: &'a HashMap<i64, Profile>,
}

impl RouteEnv for MapEnv<'_> {
    fn profile(&self, id: i64) -> Option<Profile> {
        self.profiles.get(&id).cloned()
    }
    fn known_rule_set(&self, name: &str) -> bool {
        self.inner.known_rule_set(name)
    }
    fn known_spelling(&self, attr: &str, value: &str) -> String {
        self.inner.known_spelling(attr, value)
    }
    fn global_dns(&self) -> RouteDns {
        self.inner.global_dns()
    }
    fn dns_list_problem(&self, text: &str) -> String {
        self.inner.dns_list_problem(text)
    }
}

const LIST_ACTIONS: [SimpleAction; 4] = [
    SimpleAction::Bypass,
    SimpleAction::Proxy,
    SimpleAction::Block,
    SimpleAction::WarpBypass,
];

impl Ctx {
    /// `restoreConnectionSort` and the saved widths, once.
    fn conn_load(&self, ui: &MainWindow) {
        if PANE.with_borrow(|p| p.loaded) {
            return;
        }
        let Some(db) = self.db() else { return };
        let source_shown = lan_inbound_enabled(&db);
        let stored = db
            .setting("connection_sort")
            .ok()
            .flatten()
            .and_then(|v| v.trim().parse::<i64>().ok());
        let asc = db.setting("connection_sort_asc").ok().flatten().as_deref() == Some("true");
        let widths: Vec<String> = db
            .setting("connection_column_widths")
            .ok()
            .flatten()
            .and_then(|v| serde_json::from_str(&v).ok())
            .unwrap_or_default();
        PANE.with_borrow_mut(|p| {
            p.loaded = true;
            p.sort = SortState::restore(stored, asc, source_shown);
            p.source_shown = source_shown;
            p.user_widths = ct::parse_widths(&widths);
        });
        Self::conn_push_widths(ui);
    }

    fn conn_push_widths(ui: &MainWindow) {
        let widths: Vec<f32> = PANE.with_borrow(|p| {
            (0..COLUMN_COUNT)
                .map(|c| p.user_widths.get(&c).map_or(0.0, |w| *w as f32))
                .collect()
        });
        ui.set_conn_user_widths(ModelRc::new(VecModel::from(widths)));
    }

    /// `applyConnectionSort`: kept in the settings.
    fn conn_apply_sort(&self, f: impl FnOnce(&mut SortState)) {
        let sort = PANE.with_borrow_mut(|p| {
            f(&mut p.sort);
            p.sort
        });
        if let Some(db) = self.db() {
            let _ = db.set_setting("connection_sort", &(sort.sort as i64).to_string());
            let _ = db.set_setting(
                "connection_sort_asc",
                if sort.asc { "true" } else { "false" },
            );
        }
    }

    fn conn_save_widths(&self) {
        let saved = PANE.with_borrow(|p| ct::serialize_widths(&p.user_widths));
        if let Some(db) = self.db() {
            let _ = db.set_setting(
                "connection_column_widths",
                &serde_json::to_string(&saved).unwrap_or_else(|_| "[]".into()),
            );
        }
    }

    /// `UpdateConnectionList` each second while the tab shows, and after every change made in it.
    pub(super) fn render_connections(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if ui.get_bottom_tab() != 1 {
            return;
        }
        self.conn_load(&ui);
        // `syncConnectionSourceColumn`, read again every few seconds.
        let renders = PANE.with_borrow_mut(|p| {
            p.renders += 1;
            p.renders
        });
        if renders % 5 == 1
            && let Some(db) = self.db()
        {
            let shown = lan_inbound_enabled(&db);
            let hide_sort = PANE.with_borrow_mut(|p| {
                let was = p.source_shown;
                p.source_shown = shown;
                if !shown && was {
                    p.filters.source.clear();
                }
                !shown && p.sort.sort == Sort::BySource
            });
            if hide_sort {
                self.conn_apply_sort(|s| *s = SortState::default());
            }
        }
        let (_, all) = self.engine.connections();
        let local = tr("Local");
        let mut rows: Vec<Meta> = all
            .into_iter()
            .filter(|c| c.closed_at_ms == 0)
            .map(|c| Meta {
                source_display: if c.source_local {
                    local.clone()
                } else {
                    c.source_host.clone()
                },
                c,
            })
            .collect();
        let sort = PANE.with_borrow(|p| p.sort);
        ct::sort_rows(&mut rows, sort);
        let groups = ct::build_tree(&rows, sort);
        PANE.with_borrow_mut(|p| p.groups = groups);
        self.conn_show(&ui);
    }

    /// The rows and the state from the tree held.
    fn conn_show(&self, ui: &MainWindow) {
        let (rows, state) = PANE.with_borrow_mut(|p| {
            let (expanded, default) = (&p.expanded, p.expanded_default);
            let refs = ct::visible_rows(&p.groups, &p.filters, |name| {
                expanded.get(name).copied().unwrap_or(default)
            });
            let mut longest: [String; COLUMN_COUNT] = Default::default();
            let mut out = Vec::with_capacity(refs.len());
            for r in &refs {
                let (cells, tip, outbound_tip, process, key, is_process, icon) = match *r {
                    RowRef::Process(g) => {
                        let group = &p.groups[g];
                        let (tip, out) = ct::group_tips(group);
                        let icon = crate::process_icon::for_path(&group.process_path);
                        (
                            ct::group_cells(group),
                            tip,
                            out,
                            group.process.clone(),
                            None,
                            true,
                            icon,
                        )
                    }
                    RowRef::Leaf(g, l) => {
                        let group = &p.groups[g];
                        let leaf = &group.children[l];
                        let (tip, out) = ct::leaf_tips(group, leaf);
                        (
                            ct::leaf_cells(leaf),
                            tip,
                            out,
                            group.process.clone(),
                            Some(leaf.key.clone()),
                            false,
                            None,
                        )
                    }
                };
                for (c, text) in cells.iter().enumerate() {
                    if text.chars().count() > longest[c].chars().count() {
                        longest[c] = text.clone();
                    }
                }
                let selected = p.selected.as_ref() == Some(&(process.clone(), key));
                out.push(ConnRow {
                    cells: strings(cells),
                    process: is_process,
                    expanded: is_process && expanded.get(&process).copied().unwrap_or(default),
                    has_icon: icon.is_some(),
                    icon: icon.unwrap_or_default(),
                    tip: tip.into(),
                    outbound_tip: outbound_tip.into(),
                    selected,
                });
            }
            // `growSection`: Traffic and Speed only ever widen, so live digits do not resize them each poll.
            for c in [COL_TRAFFIC, COL_SPEED] {
                let n = longest[c].chars().count();
                if n > p.grown[c] {
                    p.grown[c] = n;
                    p.longest_grown[c] = format!("{}  ", longest[c]);
                }
                longest[c] = p.longest_grown[c].clone();
            }
            // `connectionGroupsExpanded`: with nothing listed, what the next processes will do.
            let any_expanded = if refs.iter().any(|r| matches!(r, RowRef::Process(_))) {
                refs.iter().any(|r| match r {
                    RowRef::Process(g) => expanded
                        .get(&p.groups[*g].process)
                        .copied()
                        .unwrap_or(default),
                    RowRef::Leaf(..) => false,
                })
            } else {
                default
            };
            p.rows = refs;
            let (sort_column, descending) = p.sort.indicator();
            let state = ConnPaneState {
                titles: strings(header_titles()),
                header_tips: strings(header_tips()),
                longest: strings(longest),
                sort_column: sort_column.map_or(-1, |c| c as i32),
                sort_descending: descending,
                source_shown: p.source_shown,
                filters_shown: p.filters_shown,
                filter_texts: strings([
                    p.filters.target.clone(),
                    p.filters.source.clone(),
                    p.filters.protocol.clone(),
                    p.filters.outbound.clone(),
                ]),
                expanded: any_expanded,
                menu: p.menu.clone(),
                header_menu: p.header_menu.clone(),
                tip: p.tip.as_str().into(),
                focus_serial: p.focus_serial,
            };
            (out, state)
        });
        // Updated in place, so the list keeps its scroll position.
        let model = ui.get_conn_rows();
        if let Some(vec) = model.as_any().downcast_ref::<VecModel<ConnRow>>() {
            for (i, row) in rows.into_iter().enumerate() {
                if i < vec.row_count() {
                    vec.set_row_data(i, row);
                } else {
                    vec.push(row);
                }
            }
            let n = PANE.with_borrow(|p| p.rows.len());
            while vec.row_count() > n {
                vec.remove(vec.row_count() - 1);
            }
        } else {
            ui.set_conn_rows(ModelRc::new(VecModel::from(rows)));
        }
        ui.set_conn_state(state);
    }

    /// `setConnectionGroupsExpanded`: also how processes that show up later start out.
    fn conn_expand_all(&self, expanded: bool) {
        PANE.with_borrow_mut(|p| {
            p.expanded_default = expanded;
            p.expanded.clear();
        });
    }

    fn conn_tip(&self, ui: &MainWindow, text: String) {
        let timer = crate::ui::Timer::default();
        let weak = ui.as_weak();
        let ctx = self.clone();
        timer.start(
            crate::ui::TimerMode::SingleShot,
            std::time::Duration::from_secs(2),
            move || {
                PANE.with_borrow_mut(|p| p.tip.clear());
                if let Some(ui) = weak.upgrade() {
                    ctx.conn_show(&ui);
                }
            },
        );
        PANE.with_borrow_mut(|p| {
            p.tip = text;
            p.tip_timer = Some(timer);
        });
    }

    /// `routeRuleAppendBlocker`: why the active routing profile cannot take a rule from here, else empty,
    /// with the profile.
    fn conn_route_blocker(&self, db: &Database) -> (String, Option<RouteDraft>) {
        let Ok(settings) = db.settings() else {
            return (tr("No active routing profile found."), None);
        };
        let Some(route) = db.route_draft(settings.current_route_id).ok().flatten() else {
            return (tr("No active routing profile found."), None);
        };
        let why = if route.prevent_modifications {
            tr("The current routing profile is locked against modifications.")
        } else if route.is_raw {
            tr("The current routing profile is raw JSON.")
        } else if route.is_remote && route.auto_update {
            tr("The current routing profile auto-updates from a URL.")
        } else if let Some(owner) = db
            .group(route.source_gid)
            .ok()
            .flatten()
            .filter(|g| g.import_sub_route)
        {
            tr("The current routing profile is updated by the subscription \"%1\".")
                .replace("%1", &owner.name)
        } else if self
            .ui
            .upgrade()
            .is_some_and(|ui| ui.get_routes_open() || ui.get_route_editor_open())
        {
            tr("Routing Settings is open; close it and try again.")
        } else {
            String::new()
        };
        (why, Some(route))
    }

    /// The row menu (`onConnectionContextMenu`), filled before it opens.
    fn conn_context(&self, row: i32) {
        let Some(db) = self.db() else { return };
        let (blocker, route) = self.conn_route_blocker(&db);
        PANE.with_borrow_mut(|p| {
            p.menu = ConnMenu::default();
            p.menu_targets.clear();
            p.menu_ids.clear();
            p.menu_host.clear();
            p.menu_process.clear();
            let Some(r) = usize::try_from(row)
                .ok()
                .and_then(|r| p.rows.get(r).cloned())
            else {
                return;
            };
            let route_header = |targets: &[RouteTarget]| -> (String, bool) {
                if targets.is_empty() {
                    return (String::new(), false);
                }
                match (&route, blocker.is_empty()) {
                    (Some(route), true) => (
                        tr("Modify rules in \"%1\"").replace("%1", &route.name),
                        true,
                    ),
                    // Menus show no tool tips here, so the reason goes in the heading.
                    _ => (format!("{} ({blocker})", tr("Modify rules")), false),
                }
            };
            match r {
                RowRef::Leaf(g, l) => {
                    let group = &p.groups[g];
                    let leaf = &group.children[l];
                    let c = &leaf.meta.c;
                    p.selected = Some((group.process.clone(), Some(leaf.key.clone())));
                    let host = ct::menu_host(c);
                    let process = group.process.clone();
                    let targets = ct::leaf_targets(&host, &process);
                    let (header, enabled) = route_header(&targets);
                    let ids = leaf.ids.clone();
                    p.menu = ConnMenu {
                        kind: 1,
                        matched: ct::matched_rule_text(c, 48).into(),
                        route_header: header.into(),
                        route_enabled: enabled,
                        copy_dest: if host.is_empty() {
                            SharedString::new()
                        } else {
                            tr("Copy destination (%1)").replace("%1", &host).into()
                        },
                        copy_process: if process.is_empty() {
                            SharedString::new()
                        } else {
                            tr("Copy process name (%1)").replace("%1", &process).into()
                        },
                        close: if ids.is_empty() {
                            SharedString::new()
                        } else if ids.len() > 1 {
                            tr("Close all connections (%1)")
                                .replace("%1", &ids.len().to_string())
                                .into()
                        } else {
                            tr("Close connection").into()
                        },
                    };
                    p.menu_targets = targets;
                    p.menu_ids = ids;
                    p.menu_host = host;
                    p.menu_process = process;
                }
                RowRef::Process(g) => {
                    let group = &p.groups[g];
                    p.selected = Some((group.process.clone(), None));
                    let process = group.process.clone();
                    let targets = ct::process_targets(&process);
                    let (header, enabled) = route_header(&targets);
                    let ids = group.ids();
                    p.menu = ConnMenu {
                        kind: 2,
                        matched: SharedString::new(),
                        route_header: header.into(),
                        route_enabled: enabled,
                        copy_dest: SharedString::new(),
                        copy_process: if process.is_empty() {
                            SharedString::new()
                        } else {
                            tr("Copy process name").into()
                        },
                        close: if ids.is_empty() {
                            SharedString::new()
                        } else {
                            ct::fill(
                                &tr("Close all connections for \"%1\" (%2)"),
                                &[&ct::display_process_name(&process), &ids.len().to_string()],
                            )
                            .into()
                        },
                    };
                    p.menu_targets = targets;
                    p.menu_ids = ids;
                    p.menu_process = process;
                }
            }
        });
    }

    /// `RoutableServers`: every profile a rule can route through, "[group] name" in tab order.
    fn conn_routable_servers(&self, db: &Database) -> Vec<(i64, String, String)> {
        let profiles: HashMap<i64, Profile> = db
            .all_profiles()
            .unwrap_or_default()
            .into_iter()
            .map(|p| (p.id, p))
            .collect();
        let inner = crate::headless::RouteEnv::new(db, &self.db_path);
        let env = MapEnv {
            inner: &inner,
            profiles: &profiles,
        };
        let mut out = Vec::new();
        for group in db.groups().unwrap_or_default() {
            let short = ct::short_display_name(&group.name, 20);
            for id in throne_model::group_order::displayed_profiles(&group) {
                let Some(p) = profiles.get(&id) else { continue };
                if !toggle::routable(&env, id) {
                    continue;
                }
                let name = server_name(p);
                out.push((
                    id,
                    format!("[{short}] {name}"),
                    format!("[{}] {name}", group.name),
                ));
            }
        }
        out
    }

    /// `showTargetsDialog`: opened once the menu has closed, on the list chosen or a profile to pick.
    fn conn_open_rules(&self, action: Option<SimpleAction>) {
        let Some(ui) = self.ui.upgrade() else { return };
        let Some(db) = self.db() else { return };
        let (blocker, route) = self.conn_route_blocker(&db);
        if !blocker.is_empty() {
            return self.log(blocker);
        }
        let Some(route) = route else { return };
        let servers = if action.is_none() {
            self.conn_routable_servers(&db)
        } else {
            Vec::new()
        };
        if action.is_none() && servers.is_empty() {
            return self.conn_tip(&ui, tr("There are no profiles to route to."));
        }
        let targets = PANE.with_borrow(|p| p.menu_targets.clone());
        // Opens on a listed profile that already holds one of the targets.
        let server = if action.is_none() {
            targets
                .iter()
                .flat_map(|t| toggle::servers_holding_simple_rule(&route, &t.rule))
                .find(|id| servers.iter().any(|s| s.0 == *id))
                .or_else(|| servers.first().map(|s| s.0))
        } else {
            None
        };
        let shown = (0..servers.len()).collect();
        PANE.with_borrow_mut(|p| {
            p.rules = Some(RulesDialog {
                action,
                route_name: route.name.clone(),
                targets,
                servers,
                shown,
                server,
                initial: Vec::new(),
                current: Vec::new(),
            })
        });
        ui.set_conn_rules_search(SharedString::new());
        self.conn_render_rules(&route, true);
    }

    fn conn_rules_target(d: &RulesDialog) -> Option<RuleTarget> {
        match (d.action, d.server) {
            (Some(a), _) => Some(RuleTarget::list(a)),
            (None, Some(id)) => Some(RuleTarget::server(id)),
            (None, None) => None,
        }
    }

    /// The boxes for the chosen list or profile (`refresh`): checked where the target sits, with where else
    /// it sits and the earlier rule that would leave it dead.
    fn conn_render_rules(&self, route: &RouteDraft, reset: bool) {
        let Some(ui) = self.ui.upgrade() else { return };
        let names: HashMap<i64, String> = self
            .db()
            .and_then(|db| db.all_profiles().ok())
            .unwrap_or_default()
            .iter()
            .map(|p| (p.id, server_name(p)))
            .collect();
        let state = PANE.with_borrow_mut(|p| {
            let d = p.rules.as_mut()?;
            let chosen = Self::conn_rules_target(d);
            let label = chosen.map(|t| target_label(t, &names)).unwrap_or_default();
            let mut boxes = Vec::new();
            let mut here_all = Vec::new();
            for target in &d.targets {
                let here = chosen.is_some_and(|t| toggle::has_simple_rule(route, &target.rule, t));
                here_all.push(here);
                let mut elsewhere = Vec::new();
                for a in LIST_ACTIONS {
                    let other = RuleTarget::list(a);
                    if Some(other) != chosen && toggle::has_simple_rule(route, &target.rule, other) {
                        elsewhere.push(target_label(other, &names));
                    }
                }
                for id in toggle::servers_holding_simple_rule(route, &target.rule) {
                    let other = RuleTarget::server(id);
                    if Some(other) != chosen {
                        elsewhere.push(target_label(other, &names));
                    }
                }
                let mut notes = Vec::new();
                let mut tips = vec![target.rule.clone()];
                if !elsewhere.is_empty() {
                    notes.push(tr("in %1").replace("%1", &elsewhere.join(", ")));
                    tips.push(ct::fill(
                        &tr("Checking it moves the rule from %1 to %2"),
                        &[&elsewhere.join(", "), &label],
                    ));
                }
                if let Some(t) = chosen
                    && let Some((covering, other)) = toggle::covering_simple_rule(route, &target.rule, t)
                {
                    let value = covering.split_once(':').map_or("", |(_, v)| v);
                    let covering_label = if covering.starts_with("keyword:") {
                        format!("*{value}*")
                    } else {
                        format!("*.{value}")
                    };
                    let list = target_label(other, &names);
                    notes.push(ct::fill(&tr("covered by %1 in %2"), &[&covering_label, &list]));
                    tips.push(ct::fill(
                        &tr("Never applies: %1 in %2 is matched first."),
                        &[&covering, &list],
                    ));
                }
                boxes.push((target, notes, tips, here));
            }
            if reset || d.initial.len() != here_all.len() {
                d.initial = here_all.clone();
                d.current = here_all;
            }
            let rows: Vec<RuleBox> = boxes
                .into_iter()
                .enumerate()
                .map(|(i, (target, notes, tips, _))| RuleBox {
                    label: if notes.is_empty() {
                        target.label.clone()
                    } else {
                        ct::fill(&tr("%1  (%2)"), &[&target.label, &notes.join("; ")])
                    }
                    .into(),
                    tip: tips.join("\n").into(),
                    checked: d.current[i],
                    separator: target.separator_before,
                })
                .collect();
            let (title, hint) = match d.action {
                Some(_) => (
                    tr("%1 Rules").replace("%1", &label),
                    ct::fill(
                        &tr("Routing profile \"%1\". Checked targets go %2; unchecking one removes its rule."),
                        &[&d.route_name, &label],
                    ),
                ),
                None => (
                    tr("Specific Profile Rules"),
                    tr("Routing profile \"%1\". Checked targets go through the chosen profile; unchecking one removes its rule.")
                        .replace("%1", &d.route_name),
                ),
            };
            let server_index = d
                .shown
                .iter()
                .position(|&i| Some(d.servers[i].0) == d.server)
                .map_or(-1, |i| i as i32);
            Some(ConnRulesState {
                title: title.into(),
                hint: hint.into(),
                server_mode: d.action.is_none(),
                servers: strings(d.shown.iter().map(|&i| d.servers[i].1.clone())),
                server_tips: strings(d.shown.iter().map(|&i| {
                    let (_, label, full) = &d.servers[i];
                    if full != label { full.clone() } else { String::new() }
                })),
                server_index,
                boxes: ModelRc::new(VecModel::from(rows)),
            })
        });
        if let Some(state) = state {
            ui.set_conn_rules(state);
        }
    }

    fn conn_close_rules(&self) {
        PANE.with_borrow_mut(|p| p.rules = None);
        if let Some(ui) = self.ui.upgrade() {
            ui.set_conn_rules(ConnRulesState::default());
        }
    }

    /// OK: each box flipped is applied (`toggleRuleInCurrentRoute`): checking adds the rule, moving it out of
    /// the other lists and profiles; unchecking removes it.
    fn conn_apply_rules(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let Some(db) = self.db() else { return };
        let Some(d) = PANE.with_borrow_mut(|p| p.rules.take()) else {
            return;
        };
        ui.set_conn_rules(ConnRulesState::default());
        let Some(t) = Self::conn_rules_target(&d) else {
            return;
        };
        let (blocker, route) = self.conn_route_blocker(&db);
        if !blocker.is_empty() {
            return self.log(blocker);
        }
        let Some(mut route) = route else { return };
        let names: HashMap<i64, String> = db
            .all_profiles()
            .unwrap_or_default()
            .iter()
            .map(|p| (p.id, server_name(p)))
            .collect();
        let name_of = |t: RuleTarget| match t.server {
            Some(id) => names.get(&id).cloned().unwrap_or_else(|| format!("#{id}")),
            None => t.action.label().to_owned(),
        };
        let env = crate::headless::RouteEnv::new(&db, &self.db_path);
        let mut changes = Vec::new();
        for (i, target) in d.targets.iter().enumerate() {
            if d.current.get(i) == d.initial.get(i) {
                continue;
            }
            let rule = &target.rule;
            if toggle::has_simple_rule(&route, rule, t) {
                toggle::remove_simple_rule(&mut route, rule, t);
                self.log(ct::fill(
                    &tr("Removed %1 from the %2 rules of \"%3\""),
                    &[rule, &name_of(t), &route.name],
                ));
                changes.push(tr("Removed %1").replace("%1", rule));
                continue;
            }
            if toggle::append_simple_rule_to(&env, &mut route, rule, t).is_err() {
                self.log(tr("Failed to add routing rule: %1").replace("%1", rule));
                continue;
            }
            // With one target in two lists the earlier rule silently wins, so taking it pulls it out of the others.
            let mut others: Vec<RuleTarget> =
                LIST_ACTIONS.into_iter().map(RuleTarget::list).collect();
            others.extend(
                toggle::servers_holding_simple_rule(&route, rule)
                    .into_iter()
                    .map(RuleTarget::server),
            );
            let moved: Vec<String> = others
                .into_iter()
                .filter(|o| *o != t && toggle::remove_simple_rule(&mut route, rule, *o))
                .map(name_of)
                .collect();
            if moved.is_empty() {
                self.log(ct::fill(
                    &tr("Appended %1 to the %2 rules of \"%3\""),
                    &[rule, &name_of(t), &route.name],
                ));
                changes.push(tr("Added %1").replace("%1", rule));
            } else {
                self.log(ct::fill(
                    &tr("Moved %1 from the %2 to the %3 rules of \"%4\""),
                    &[rule, &moved.join(", "), &name_of(t), &route.name],
                ));
                changes.push(tr("Moved %1").replace("%1", rule));
            }
        }
        if changes.is_empty() {
            return;
        }
        if let Err(e) = throne_db::health::notify("save_route_draft", db.save_route_draft(&route)) {
            return self.log(format!(
                "{}: {e}",
                tr("Failed to save routing rule: %1").replace("%1", "")
            ));
        }
        // `RouteService::Save`: `noteRestartNeeded(Routing)` for the active profile while running.
        if self.rt.block_on(self.engine.running_profile()).is_some() {
            self.set_restart_reasons(vec!["Routing"]);
        }
        self.render_routes();
        let label = target_label(t, &names);
        self.conn_tip(
            &ui,
            ct::fill(&tr("%1 rules:\n%2"), &[&label, &changes.join("\n")]),
        );
        self.conn_show(&ui);
    }

    fn conn_copy(&self, ui: &MainWindow, text: String) {
        match arboard::Clipboard::new().and_then(|mut c| c.set_text(text.clone())) {
            Ok(()) => self.conn_tip(ui, tr("Copied: %1").replace("%1", &text)),
            Err(e) => self.message(format!("Could not set the clipboard: {e}")),
        }
    }

    /// The pane's actions (`ConnectionsPane.action`), also reachable as `THRONE_GUI_ACTION`'s `conn:…`.
    pub(super) fn conn_action(&self, cmd: &str) {
        let Some(ui) = self.ui.upgrade() else { return };
        self.conn_load(&ui);
        let (name, arg) = cmd.split_once(':').unwrap_or((cmd, ""));
        match name {
            "sort" => {
                let Ok(col) = arg.parse::<usize>() else {
                    return;
                };
                self.conn_apply_sort(|s| {
                    s.header_clicked(col);
                });
                self.render_connections();
            }
            "header_menu" => {
                let col = arg.parse::<usize>().unwrap_or(usize::MAX);
                PANE.with_borrow_mut(|p| {
                    p.header_menu_column = col;
                    let resized = !p.user_widths.is_empty();
                    let options = Self::sort_options(col);
                    p.header_menu = ConnHeaderMenu {
                        show: !options.is_empty() || resized,
                        sort_keys: strings(options.iter().map(|(_, l)| l.clone())),
                        sort_checked: ModelRc::new(VecModel::from(
                            options
                                .iter()
                                .map(|(s, _)| *s == p.sort.sort)
                                .collect::<Vec<_>>(),
                        )),
                        widths: resized,
                    };
                });
                self.conn_show(&ui);
            }
            "header" => {
                if arg == "widths" {
                    // Refresh column widths.
                    PANE.with_borrow_mut(|p| p.user_widths.clear());
                    Self::conn_push_widths(&ui);
                    self.conn_save_widths();
                } else if let Some(i) = arg
                    .strip_prefix("key:")
                    .and_then(|i| i.parse::<usize>().ok())
                {
                    let col = PANE.with_borrow(|p| p.header_menu_column);
                    if let Some((sort, _)) = Self::sort_options(col).get(i) {
                        let sort = *sort;
                        self.conn_apply_sort(|s| s.set(sort));
                        self.render_connections();
                    }
                }
            }
            "resized" => {
                let widths = ui.get_conn_user_widths();
                PANE.with_borrow_mut(|p| {
                    for c in 1..COLUMN_COUNT {
                        if let Some(w) = widths.row_data(c).filter(|w| *w > 0.0) {
                            p.user_widths.insert(c, w.round() as i32);
                        }
                    }
                });
                self.conn_save_widths();
            }
            "reset_width" => {
                let Ok(col) = arg.parse::<usize>() else {
                    return;
                };
                if PANE
                    .with_borrow_mut(|p| p.user_widths.remove(&col))
                    .is_some()
                {
                    Self::conn_push_widths(&ui);
                    self.conn_save_widths();
                }
            }
            "press" => {
                let Ok(row) = arg.parse::<usize>() else {
                    return;
                };
                PANE.with_borrow_mut(|p| match p.rows.get(row).cloned() {
                    // A click on a process row folds or unfolds it.
                    Some(RowRef::Process(g)) => {
                        let name = p.groups[g].process.clone();
                        let now = !p.expanded.get(&name).copied().unwrap_or(p.expanded_default);
                        p.expanded.insert(name.clone(), now);
                        p.selected = Some((name, None));
                    }
                    Some(RowRef::Leaf(g, l)) => {
                        p.selected = Some((
                            p.groups[g].process.clone(),
                            Some(p.groups[g].children[l].key.clone()),
                        ));
                    }
                    None => {}
                });
                self.conn_show(&ui);
            }
            "context" => {
                self.conn_context(arg.parse().unwrap_or(-1));
                self.conn_show(&ui);
            }
            "filter_text" => {
                let (col, text) = arg.split_once(':').unwrap_or((arg, ""));
                let Ok(col) = col.parse::<usize>() else {
                    return;
                };
                PANE.with_borrow_mut(|p| p.filters.set(col, text));
                self.conn_show(&ui);
            }
            "filters" => {
                PANE.with_borrow_mut(|p| {
                    p.filters_shown = arg == "1";
                    if p.filters_shown {
                        p.focus_serial += 1;
                    } else {
                        p.filters = Filters::default();
                    }
                });
                self.conn_show(&ui);
            }
            "expand_all" | "collapse_all" => {
                self.conn_expand_all(name == "expand_all");
                self.conn_show(&ui);
            }
            "close" => {
                let ids = PANE.with_borrow(|p| p.menu_ids.clone());
                self.close_connections(ids);
            }
            "close_listed" => {
                let ids = PANE.with_borrow(|p| ct::listed_ids(&p.groups, &p.filters));
                self.close_connections(ids);
            }
            "copy_dest" => {
                let host = PANE.with_borrow(|p| p.menu_host.clone());
                self.conn_copy(&ui, host);
            }
            "copy_process" => {
                let process = PANE.with_borrow(|p| p.menu_process.clone());
                self.conn_copy(&ui, process);
            }
            "route" => {
                let action = match arg {
                    "direct" => Some(SimpleAction::Bypass),
                    "proxy" => Some(SimpleAction::Proxy),
                    "block" => Some(SimpleAction::Block),
                    _ => None,
                };
                // After the menu has closed.
                let ctx = self.clone();
                crate::ui::Timer::single_shot(std::time::Duration::ZERO, move || {
                    ctx.conn_open_rules(action)
                });
            }
            "rules_search" => {
                let search = ui.get_conn_rules_search().to_lowercase();
                PANE.with_borrow_mut(|p| {
                    if let Some(d) = p.rules.as_mut() {
                        d.shown = (0..d.servers.len())
                            .filter(|&i| d.servers[i].2.to_lowercase().contains(&search))
                            .collect();
                    }
                });
                self.conn_rerender_rules(false);
            }
            "rules_server" => {
                let Ok(i) = arg.parse::<usize>() else { return };
                PANE.with_borrow_mut(|p| {
                    if let Some(d) = p.rules.as_mut()
                        && let Some(&s) = d.shown.get(i)
                    {
                        d.server = Some(d.servers[s].0);
                    }
                });
                // Switching profiles resets the boxes to its rules.
                self.conn_rerender_rules(true);
            }
            "rules_box" => {
                let Ok(i) = arg.parse::<usize>() else { return };
                PANE.with_borrow_mut(|p| {
                    if let Some(d) = p.rules.as_mut()
                        && let Some(b) = d.current.get_mut(i)
                    {
                        *b = !*b;
                    }
                });
            }
            "rules_ok" => self.conn_apply_rules(),
            "rules_cancel" => self.conn_close_rules(),
            _ => {}
        }
    }

    fn conn_rerender_rules(&self, reset: bool) {
        let Some(db) = self.db() else { return };
        let (_, route) = self.conn_route_blocker(&db);
        match route {
            Some(route) => self.conn_render_rules(&route, reset),
            None => self.conn_close_rules(),
        }
    }

    /// The header menu's "Sort by:" choices for Traffic and Speed.
    fn sort_options(col: usize) -> Vec<(Sort, String)> {
        match col {
            COL_TRAFFIC => vec![
                (Sort::ByTraffic, tr("Total")),
                (Sort::ByDownload, tr("Downloaded")),
                (Sort::ByUpload, tr("Uploaded")),
            ],
            COL_SPEED => vec![
                (Sort::BySpeed, tr("Total")),
                (Sort::ByDownloadSpeed, tr("Download speed")),
                (Sort::ByUploadSpeed, tr("Upload speed")),
            ],
            _ => Vec::new(),
        }
    }

    /// `THRONE_GUI_ACTION`'s `conn:` actions: the pane's, plus `conn:menu:<row>` (the row menu's state, logged),
    /// `conn:tab` (shows the tab) and `conn:dump` (the rows and state, logged).
    pub(super) fn conn_gui_action(&self, cmd: &str) {
        let Some(ui) = self.ui.upgrade() else { return };
        match cmd {
            "tab" => {
                ui.set_bottom_tab(1);
                self.render_connections();
            }
            "dump" => {
                let state = ui.get_conn_state();
                let rows = ui.get_conn_rows();
                let mut out = vec![format!(
                    "[conn] sort={} desc={} source={} filters={} expanded={}",
                    state.sort_column,
                    state.sort_descending,
                    state.source_shown,
                    state.filters_shown,
                    state.expanded
                )];
                for r in rows.iter() {
                    let cells: Vec<String> = r.cells.iter().map(|c| c.to_string()).collect();
                    out.push(format!(
                        "[conn] {}{} | {} | icon={}",
                        if r.process { "" } else { "    " },
                        cells.join(" | "),
                        r.tip.replace('\n', " / "),
                        r.has_icon
                    ));
                }
                let m = &state.menu;
                out.push(format!(
                    "[conn] menu kind={} matched={:?} route={:?} enabled={} dest={:?} process={:?} close={:?}",
                    m.kind, m.matched, m.route_header, m.route_enabled, m.copy_dest, m.copy_process, m.close
                ));
                let rules = ui.get_conn_rules();
                if !rules.title.is_empty() {
                    out.push(format!("[conn] rules {:?} {:?}", rules.title, rules.hint));
                    for s in rules.servers.iter() {
                        out.push(format!("[conn]   server {s}"));
                    }
                    for b in rules.boxes.iter() {
                        out.push(format!(
                            "[conn]   [{}] {}",
                            if b.checked { "x" } else { " " },
                            b.label
                        ));
                    }
                }
                let (_, all) = self.engine.connections();
                out.push(format!("[conn] engine rows: {}", all.len()));
                for line in out {
                    // On stderr too, for tests reading the process's output.
                    eprintln!("{line}");
                    self.log(line);
                }
            }
            _ => self.conn_action(cmd),
        }
    }
}
