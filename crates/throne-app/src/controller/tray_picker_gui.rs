//! The tray's profile and routing picker (`openTraySelector`, `TrayProfileSelector`) as a panel in the window:
//! the tray's "Search…" items open it, and a window the tray had hidden hides again once it closes. The tray
//! menus themselves list the same groups, pages and Stop item (`crate::tray`).

use std::cell::RefCell;

use crate::ui::{ComponentHandle, ModelRc, VecModel};

use super::Ctx;
use crate::tray_picker::{Mode, Pick, Picker, Row, Source};

/// Groups the tray lists with this many pages at most; the picker's search reaches the rest.
pub(super) const TRAY_MAX_PAGES: usize = 20;

#[derive(Default)]
struct State {
    picker: Option<Picker>,
    rows: Vec<Row>,
    /// The window was hidden when the picker opened.
    rehide: bool,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
}

impl Ctx {
    /// What the picker and the tray list: groups in tab order (not archived) with their displayed profiles,
    /// the routing profiles, and the running profile.
    pub(super) fn picker_source(&self, db: &throne_db::Database, running: Option<i64>) -> Source {
        let groups = db
            .groups()
            .unwrap_or_default()
            .into_iter()
            .filter(|g| !g.archive)
            .map(|g| crate::tray_picker::Group {
                id: g.id,
                profiles: db
                    .displayed_profiles(g.id)
                    .unwrap_or_default()
                    .iter()
                    .map(|p| (p.id, throne_model::subscription::display_name(&p.outbound)))
                    .collect(),
                name: g.name,
            })
            .collect();
        let running = running
            .and_then(|id| db.profile(id).ok().flatten())
            .map(|p| {
                (
                    p.id,
                    p.gid,
                    throne_model::subscription::display_name(&p.outbound),
                )
            });
        Source {
            groups,
            routes: db
                .route_summaries()
                .unwrap_or_default()
                .into_iter()
                .map(|r| (r.id, r.name))
                .collect(),
            current_route: crate::assemble::settings(db).current_route_id,
            running,
        }
    }

    fn open_tray_picker(&self, mode: Mode) {
        let Some(ui) = self.ui.upgrade() else { return };
        let hidden = !ui.window().is_visible();
        let _ = ui.show();
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            // Reopening keeps the first opening's window state.
            if s.picker.is_none() {
                s.rehide = hidden;
            }
            s.picker = Some(Picker::new(mode));
        });
        ui.set_tp_query(crate::ui::SharedString::new());
        ui.set_tp_open(true);
        self.render_tray_picker();
    }

    fn render_tray_picker(&self) {
        let (Some(ui), Some(db)) = (self.ui.upgrade(), self.db()) else {
            return;
        };
        let running = self.rt.block_on(self.engine.running_profile());
        let source = self.picker_source(&db, running);
        let Some(view) = STATE.with(|s| {
            let mut s = s.borrow_mut();
            let view = s.picker.as_mut()?.view(&source);
            s.rows = view.rows.clone();
            Some(view)
        }) else {
            return;
        };
        let items: Vec<crate::PickerItem> = view
            .rows
            .iter()
            .map(|r| crate::PickerItem {
                text: r.text.clone().into(),
                enabled: r.enabled(),
            })
            .collect();
        ui.set_tp_items(ModelRc::new(VecModel::from(items)));
        ui.set_tp_current(0);
        ui.set_tp_view(crate::TrayPickerView {
            title: view.title.clone().into(),
            back: view.back,
            stop: view.stop.clone().unwrap_or_default().into(),
            page: view.page_text().into(),
            prev: view.page > 0,
            next: view.page + 1 < view.pages,
        });
    }

    fn close_tray_picker(&self) {
        let rehide = STATE.with(|s| {
            let mut s = s.borrow_mut();
            s.picker = None;
            std::mem::take(&mut s.rehide)
        });
        if let Some(ui) = self.ui.upgrade() {
            ui.set_tp_open(false);
            if rehide && self.tray.borrow().is_some() {
                let _ = ui.hide();
            }
        }
    }

    /// The tray's and the picker's actions; false for any other.
    pub(super) fn tray_picker_action(&self, name: &str) -> bool {
        match name {
            "tray_picker:server" => self.open_tray_picker(Mode::Server),
            "tray_picker:routing" => self.open_tray_picker(Mode::Routing),
            // The tray's "Stop: name" (`profile_stop`).
            "tray_stop" => self.stop(),
            n if n.starts_with("tpk:") => {
                let (verb, arg) = n[4..].split_once(':').unwrap_or((&n[4..], ""));
                match verb {
                    "pick" => {
                        let row = arg
                            .parse::<usize>()
                            .ok()
                            .and_then(|i| STATE.with(|s| s.borrow().rows.get(i).cloned()));
                        let pick = row.and_then(|r| {
                            STATE.with(|s| s.borrow_mut().picker.as_mut().map(|p| p.pick(&r)))
                        });
                        match pick {
                            Some(Pick::Opened) => self.render_tray_picker(),
                            Some(Pick::Start(id)) => {
                                self.close_tray_picker();
                                self.profile_start(Some(id));
                            }
                            Some(Pick::Route(id)) => {
                                self.close_tray_picker();
                                self.action(&format!("tray_route:{id}"));
                            }
                            _ => {}
                        }
                    }
                    "back" | "prev" | "next" | "search" => {
                        let query = self.ui.upgrade().map(|ui| ui.get_tp_query().to_string());
                        STATE.with(|s| {
                            if let Some(p) = s.borrow_mut().picker.as_mut() {
                                match verb {
                                    "back" => p.back(),
                                    "prev" => p.turn(-1),
                                    "next" => p.turn(1),
                                    _ => p.search(&query.unwrap_or_default()),
                                }
                            }
                        });
                        self.render_tray_picker();
                    }
                    "stop" => {
                        self.close_tray_picker();
                        self.stop();
                    }
                    "close" => self.close_tray_picker(),
                    // Debug builds: `tpk:query:TEXT` types into the search.
                    "query" if cfg!(debug_assertions) => {
                        if let Some(ui) = self.ui.upgrade() {
                            ui.set_tp_query(arg.into());
                        }
                        self.tray_picker_action("tpk:search");
                    }
                    _ => {}
                }
            }
            _ => return false,
        }
        true
    }
}
