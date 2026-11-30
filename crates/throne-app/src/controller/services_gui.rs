//! The window's side of service checks, as Throne 1.4.5 shows and picks them: the profiles table's Exit IP
//! column with each profile's service strip and summary tool tip (`ProfilesTableModel`'s
//! `ServiceItemsRole`), the columns a test reveals (`testPanelSeeded`), Runtime Stats' Services row and its
//! Check (`RuntimeStatsWidget::refreshServices`, `runCurrentServiceCheck`), and Basic Settings' service
//! list (`ServiceCheckSelector`). Parsing is in `crate::service_view`, drawing in `ui/service_icons.slint`.

use std::cell::{Cell, RefCell};

use crate::ui::{Model, ModelRc, SharedString, VecModel};
use throne_db::Database;
use throne_model::Profile;
use throne_model::group_order::{COL_EXIT_IP, COL_LATENCY, COL_SPEED, COL_TRAFFIC, COL_TYPE};

use super::{Ctx, push_log};
use crate::data_view::TestKind;
use crate::profile_columns;
use crate::service_view::{self, Item, State};
use crate::{
    ProfileRow, ServiceCheckChoice, ServiceCheckLine, ServiceIconData, SettingRow, StatServices,
};

/// `ServiceCheckSelector`'s definitions, read when Basic Settings opens.
enum Catalog {
    Loading,
    Failed(String),
    Loaded(Vec<service_view::SelectorGroup>),
}

thread_local! {
    /// `serviceChecking_`: Runtime Stats' Check is running.
    static CHECKING: Cell<bool> = const { Cell::new(false) };
    static CATALOG: RefCell<Catalog> = const { RefCell::new(Catalog::Loading) };
    static SHOWN: RefCell<Option<ServicesKey>> = const { RefCell::new(None) };
}

/// What Runtime Stats' Services row shows: the stored check, the services turned off, the age text and
/// whether Check can run.
type ServicesKey = (String, Vec<String>, String, bool);

/// The settings key of the service list.
const DISABLED_KEY: &str = "service_check_disabled";
/// `ServiceCheckSelector`'s columns.
const PER_LINE: usize = 4;

fn icon(id: &str, name: &str, state: State, tip: String) -> ServiceIconData {
    let label = service_view::tile_label(id, name);
    let rgb = service_view::tile_color(label);
    ServiceIconData {
        id: id.into(),
        initials: service_view::initials(label).into(),
        tile: crate::ui::Color::from_rgb_u8((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8),
        state: state as i32,
        tip: tip.into(),
    }
}

fn icons(items: &[Item]) -> ModelRc<ServiceIconData> {
    ModelRc::new(VecModel::from(
        items
            .iter()
            .map(|i| icon(&i.id, &i.name, i.state, i.tool_tip.clone()))
            .collect::<Vec<_>>(),
    ))
}

fn disabled(db: &Database) -> Vec<String> {
    service_view::parse_disabled(&db.setting(DISABLED_KEY).ok().flatten().unwrap_or_default())
}

/// What the profiles table needs from the group and settings to draw its rows.
pub(super) struct Table {
    /// The shown columns, in `ProfilesTableModel` order.
    pub shown: Vec<usize>,
    /// `Group::visible_columns`.
    pub visible: i64,
    /// `Group::show_services`.
    pub show_services: bool,
    /// The services turned off in Basic Settings.
    pub disabled: Vec<String>,
    /// `Group::column_width`: every column's kept width, or none while the widths are fitted.
    pub widths: Vec<i64>,
    /// The column showing the kept sort's indicator (`columnOfSort`), and whether it descends.
    pub sort: Option<(usize, bool)>,
}

impl Table {
    pub fn new(db: Option<&Database>, gid: i64) -> Self {
        let (show_services, visible) = db
            .and_then(|db| db.group_columns(gid).ok().flatten())
            .unwrap_or((true, profile_columns::DEFAULT_VISIBLE));
        let widths = db
            .and_then(|db| db.column_widths(gid).ok())
            .map(|w| profile_columns::parse_widths(&w))
            .unwrap_or_default();
        let sort = db
            .and_then(|db| db.group(gid).ok().flatten())
            .and_then(|g| {
                throne_model::group_order::column_of_sort(&g).map(|c| (c, g.sort_descending))
            });
        Self {
            shown: profile_columns::shown(visible),
            visible,
            show_services,
            disabled: db.map(disabled).unwrap_or_default(),
            widths,
            sort,
        }
    }

    /// A row: the shown cells of `cells` (all seven, in column order), and in Exit IP the service strip
    /// with the check's summary as the cell's tool tip.
    pub fn row(&self, p: &Profile, cells: [String; profile_columns::COUNT]) -> ProfileRow {
        let services = self.show_services && self.shown.contains(&COL_EXIT_IP);
        let items = if services {
            service_view::items(&p.service_checks, &self.disabled)
        } else {
            Vec::new()
        };
        let tip = if services {
            service_view::summary_line(&p.service_checks)
        } else {
            String::new()
        };
        let mut cells = cells.map(Some);
        ProfileRow {
            cells: ModelRc::new(VecModel::from(
                self.shown
                    .iter()
                    .map(|c| SharedString::from(cells[*c].take().unwrap_or_default()))
                    .collect::<Vec<_>>(),
            )),
            services: icons(&items),
            services_tip: tip.into(),
            ..Default::default()
        }
    }

    /// A column 1.4.5 sizes to its contents (Type, Latency, Speed, Traffic) as wide as its widest cell.
    fn content_width(&self, rows: &[ProfileRow], column: usize) -> f32 {
        let at = self.shown.iter().position(|c| *c == column);
        let chars = rows
            .iter()
            .filter_map(|r| at.and_then(|at| r.cells.row_data(at)))
            .map(|t| t.chars().count())
            .max()
            .unwrap_or(0);
        profile_columns::content_width(column, chars)
    }

    /// Shows the columns when they changed: the kept widths (`refresh_proxy_list_column_size`), else Exit IP
    /// as wide as its widest cell.
    pub fn apply(&self, ui: &crate::MainWindow, rows: &[ProfileRow]) {
        let exit_width = rows
            .iter()
            .filter_map(|r| {
                let at = self.shown.iter().position(|c| *c == COL_EXIT_IP)?;
                let text = r.cells.row_data(at).unwrap_or_default();
                Some(profile_columns::exit_ip_width(
                    text.chars().count(),
                    r.services.row_count(),
                ))
            })
            .fold(0.0, f32::max);
        let columns: Vec<crate::ui::TableColumn> = self
            .shown
            .iter()
            .map(|c| {
                let min_width = match *c {
                    COL_EXIT_IP => exit_width.max(profile_columns::MIN_WIDTHS[*c]),
                    COL_TYPE | COL_LATENCY | COL_SPEED | COL_TRAFFIC => {
                        self.content_width(rows, *c)
                    }
                    _ => profile_columns::MIN_WIDTHS[*c],
                };
                crate::ui::TableColumn {
                    title: crate::i18n::tr(profile_columns::TITLES[*c]).into(),
                    min_width,
                    width: profile_columns::kept_width(&self.widths, *c),
                    horizontal_stretch: profile_columns::stretch(*c),
                    ..Default::default()
                }
            })
            .collect();
        let current = ui.get_profile_columns();
        let same = current.row_count() == columns.len()
            && current.iter().zip(&columns).all(|(a, b)| {
                a.title == b.title && a.min_width == b.min_width && a.width == b.width
            });
        if !same {
            ui.set_profile_columns(ModelRc::new(VecModel::from(columns)));
        }
        let exit_ip = self.shown.iter().position(|c| *c == COL_EXIT_IP);
        ui.set_profile_services_column(exit_ip.map_or(-1, |i| i as i32));
    }
}

/// `ServiceCheckSelector::populate` / `showMessage` into the settings row.
pub(super) fn fill_selector(row: &mut SettingRow, value: &str) {
    let disabled = service_view::parse_disabled(value);
    CATALOG.with_borrow(|catalog| match catalog {
        Catalog::Loading => row.text = crate::i18n::tr("Loading services").into(),
        Catalog::Failed(e) => {
            row.text = crate::i18n::tr("Cannot load services: %1")
                .replace("%1", e)
                .into()
        }
        Catalog::Loaded(groups) if groups.is_empty() => {
            row.text = crate::i18n::tr("No services available").into()
        }
        Catalog::Loaded(groups) => {
            row.text = SharedString::new();
            let mut lines = Vec::new();
            for group in groups {
                for (n, chunk) in group.checks.chunks(PER_LINE).enumerate() {
                    let choices: Vec<ServiceCheckChoice> = chunk
                        .iter()
                        .map(|c| ServiceCheckChoice {
                            icon: icon(&c.id, &c.name, State::Plain, String::new()),
                            name: c.name.as_str().into(),
                            checked: !disabled.contains(&c.id),
                        })
                        .collect();
                    lines.push(ServiceCheckLine {
                        label: if n == 0 {
                            group.label.as_str().into()
                        } else {
                            SharedString::new()
                        },
                        choices: ModelRc::new(VecModel::from(choices)),
                    });
                }
            }
            row.services = ModelRc::new(VecModel::from(lines));
        }
    });
}

impl Ctx {
    /// `testPanelSeeded`: the column a test fills shows in the groups of the profiles it tests; Exit IP for
    /// a service check only where the group shows service icons.
    pub(super) fn reveal_test_column(&self, kind: TestKind, ids: &[i64]) {
        let Some(db) = self.db() else { return };
        let column = profile_columns::of_test(kind);
        let mut gids: Vec<i64> = ids
            .iter()
            .filter_map(|id| db.profile(*id).ok().flatten().map(|p| p.gid))
            .collect();
        gids.sort_unstable();
        gids.dedup();
        let mut current = false;
        for gid in gids {
            let Some((show_services, visible)) = db.group_columns(gid).ok().flatten() else {
                continue;
            };
            if kind == TestKind::Service && !show_services {
                continue;
            }
            if let Some(bits) = profile_columns::reveal(visible, column)
                && db.set_visible_columns(gid, bits).is_ok()
            {
                current |= self.current_gid() == Some(gid);
            }
        }
        if current {
            self.reload_profiles();
        }
    }

    /// `RuntimeStatsWidget::refreshServices`: the running profile's strip, exit kind or failure, the age of
    /// the check, and whether Check can run (not for an auto selector, nor while a test runs). Set only when
    /// it changed, so the strip's tool tips last.
    pub(super) fn render_services_row(
        &self,
        ui: &crate::MainWindow,
        db: &Database,
        running: Option<i64>,
    ) {
        let profile = running.and_then(|id| db.profile(id).ok().flatten());
        let stored = profile
            .as_ref()
            .map(|p| p.service_checks.clone())
            .unwrap_or_default();
        let disabled = disabled(db);
        let checked = service_view::checked_text(
            service_view::checked_at(&stored),
            super::now(),
            CHECKING.get(),
        );
        let can_check = profile
            .as_ref()
            .is_some_and(|p| p.profile_type != "autoselector")
            && self.view.borrow().test.is_none();
        let key = (stored, disabled, checked, can_check);
        if SHOWN.with_borrow(|shown| shown.as_ref() == Some(&key)) {
            return;
        }
        let (stored, disabled, checked, can_check) = &key;
        let items = service_view::items(stored, disabled);
        let error = service_view::failure(stored);
        let kind = if error.is_empty() {
            service_view::ip_kind(stored)
        } else {
            Default::default()
        };
        ui.set_stat_services(StatServices {
            icons: icons(&items),
            kind: kind.kind.into(),
            listed: kind.listed.into(),
            error: error.into(),
            checked: checked.as_str().into(),
            can_check: *can_check,
        });
        SHOWN.set(Some(key));
    }

    /// `runCurrentServiceCheck`: the running profile, through the running instance.
    pub(super) fn check_current_service(&self) {
        let Some(id) = self.rt.block_on(self.engine.running_profile()) else {
            return;
        };
        if self.view.borrow().test.is_some() {
            return;
        }
        CHECKING.set(true);
        let ctl = self.begin_test(TestKind::Service, 1);
        self.reveal_test_column(TestKind::Service, &[id]);
        self.render_runtime_stats();
        let (engine, db_path, weak) = (self.engine.clone(), self.db_path.clone(), self.ui.clone());
        self.rt.spawn(async move {
            let result = crate::services::service_test_current(&engine, &db_path, id, &ctl).await;
            let _ = weak.upgrade_in_event_loop(move |ui| {
                CHECKING.set(false);
                match result {
                    Ok(_) => push_log(&ui, "Service check finished!".into()),
                    Err(e) => push_log(&ui, format!("[ERROR] {e}")),
                }
                ui.invoke_action("tests_done".into());
                ui.invoke_action("reload_profiles".into());
            });
        });
    }

    /// `ServiceCheckSelector`'s constructor: the definitions load off the UI thread.
    pub(super) fn load_service_list(&self) {
        CATALOG.set(Catalog::Loading);
        let (engine, db_path, weak) = (self.engine.clone(), self.db_path.clone(), self.ui.clone());
        self.rt.spawn(async move {
            let catalog = match crate::services::current(&engine, &db_path).await {
                Err(e) => Catalog::Failed(e),
                Ok(defs) => {
                    let categories: Vec<(String, String)> = defs
                        .categories
                        .iter()
                        .map(|c| (c.id.clone(), c.name.clone()))
                        .collect();
                    Catalog::Loaded(service_view::selector_groups(&categories, &defs.checks))
                }
            };
            let _ = weak.upgrade_in_event_loop(move |ui| {
                CATALOG.set(catalog);
                ui.invoke_action("settings_service_list".into());
            });
        });
    }

    /// The settings row of the service list, when the open dialog shows it.
    fn service_list_row(&self) -> Option<(usize, usize)> {
        let view = self.view.borrow();
        let st = view.settings.as_ref()?;
        st.row_fields.iter().enumerate().find_map(|(row, f)| {
            let f = (*f)?;
            (st.fields[f].key == DISABLED_KEY).then_some((row, f))
        })
    }

    /// The loaded definitions or a toggle: the list's row drawn again from the dialog's value.
    pub(super) fn refresh_service_list(&self) {
        let Some((row, field)) = self.service_list_row() else {
            return;
        };
        let view = self.view.borrow();
        let Some(st) = view.settings.as_ref() else {
            return;
        };
        let Some(mut data) = st.rows.row_data(row) else {
            return;
        };
        fill_selector(&mut data, &st.values[field]);
        st.rows.set_row_data(row, data);
    }

    /// A service turned on or off (`ServiceCheckSelector::disabledIds` over the dialog's value).
    pub(super) fn service_toggled(&self, id: &str, on: bool) {
        let Some((row, field)) = self.service_list_row() else {
            return;
        };
        let listed: Vec<String> = CATALOG.with_borrow(|c| match c {
            Catalog::Loaded(groups) => groups
                .iter()
                .flat_map(|g| g.checks.iter().map(|c| c.id.clone()))
                .collect(),
            _ => Vec::new(),
        });
        if !listed.iter().any(|l| l == id) {
            return;
        }
        let value = {
            let view = self.view.borrow();
            let Some(st) = view.settings.as_ref() else {
                return;
            };
            let current = service_view::parse_disabled(&st.values[field]);
            let unchecked: Vec<String> = listed
                .iter()
                .filter(|l| {
                    if l.as_str() == id {
                        !on
                    } else {
                        current.contains(l)
                    }
                })
                .cloned()
                .collect();
            let original = service_view::parse_disabled(&st.loaded[field]);
            let ids = service_view::disabled_ids(&original, &listed, &unchecked);
            // An untouched list keeps its stored text, so OK does not write it.
            if ids == original {
                st.loaded[field].clone()
            } else {
                serde_json::to_string(&ids).unwrap_or_default()
            }
        };
        self.settings_set(row, value);
        self.refresh_service_list();
    }
}
