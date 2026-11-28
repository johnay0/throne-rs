//! Glue between the Slint window and the engine, the database and the import/subscription/test code.
//! UI state lives on the UI thread; slow work runs on the tokio runtime and posts results back with
//! `upgrade_in_event_loop`. Menu items arrive as their 1.4.5 action names.

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

use anyhow::Result;
use slint::{ComponentHandle, Model, ModelRc, SharedString, StandardListViewItem, VecModel, Weak};
use throne_db::Database;
use throne_engine::{Engine, Notice, StartOutcome, TunError};
use throne_ipc::CoreLaunch;
use throne_model::{Group, Profile};
use tokio::runtime::Handle;

use crate::{GroupItem, MainWindow};

const MAX_LOG_LINES: usize = 2000;

/// UI-thread-only view state.
#[derive(Default)]
struct View {
    groups: Vec<Group>,
    profiles: Vec<Profile>,
    log: Vec<String>,
    log_filter: String,
    /// The connection ids of the Connections tab's rows.
    connection_ids: Vec<String>,
}

pub struct App {
    engine: Engine,
    db_path: PathBuf,
    /// Refreshes the Connections tab while it shows.
    _connections_timer: slint::Timer,
    restart: Rc<std::cell::Cell<bool>>,
}

#[derive(Clone)]
struct Ctx {
    engine: Engine,
    rt: Handle,
    db_path: PathBuf,
    data_dir: PathBuf,
    view: Rc<RefCell<View>>,
    ui: Weak<MainWindow>,
    tray: Rc<Option<crate::tray::Handle>>,
    /// "Restart Program": main restarts once the event loop ends.
    restart: Rc<std::cell::Cell<bool>>,
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

impl App {
    pub fn new(data_dir: PathBuf, core: CoreLaunch, rt: Handle, ui: &MainWindow) -> Result<Self> {
        let db_path = data_dir.join("throne.db");
        let boot = Database::open(&db_path)
            .map(|db| crate::session::gui_boot(&db))
            .unwrap_or_default();
        let engine = {
            let _guard = rt.enter();
            let engine = Engine::new(
                core.clone(),
                Arc::new(crate::run::DbBuilder::new(db_path.clone())),
                boot.resume,
            );
            engine.restore_modes(boot.tun, boot.system_proxy);
            crate::session::persist_starts(&engine, db_path.clone());
            engine
        };
        let tray = {
            let weak = ui.as_weak();
            let dispatch: crate::tray::Dispatch = Arc::new(move |name: String| {
                let _ = weak.upgrade_in_event_loop(move |ui| ui.invoke_action(name.into()));
            });
            let spawn = crate::tray::spawn(data_dir.clone(), dispatch);
            rt.block_on(async {
                tokio::time::timeout(std::time::Duration::from_secs(3), spawn).await
            })
            .ok()
            .flatten()
        };
        let ctx = Ctx {
            engine: engine.clone(),
            rt: rt.clone(),
            db_path: db_path.clone(),
            data_dir,
            view: Rc::new(RefCell::new(View::default())),
            ui: ui.as_weak(),
            tray: Rc::new(tray),
            restart: Rc::new(std::cell::Cell::new(false)),
        };
        {
            // With a tray, closing the window hides it (`closeEvent`); without one it quits.
            let has_tray = ctx.tray.is_some();
            ui.window().on_close_requested(move || {
                if !has_tray {
                    let _ = slint::quit_event_loop();
                }
                slint::CloseRequestResponse::HideWindow
            });
        }
        ui.set_logs(ModelRc::new(VecModel::<SharedString>::default()));
        if !core.core_path.exists() {
            ctx.log(format!(
                "ThroneCore not found at {} (use --core PATH)",
                core.core_path.display()
            ));
        }
        ctx.reload_groups();
        ctx.refresh_labels();

        // Engine notices: state, running profile, core log lines.
        {
            let mut notices = engine.subscribe();
            let ctx2 = ctx.clone_sendable();
            rt.spawn(async move {
                let mut samples: u64 = 0;
                while let Ok(n) = notices.recv().await {
                    let line = match &n {
                        Notice::CoreLog(l) => Some(l.clone()),
                        Notice::CoreGaveUp(r) => Some(format!("[ERROR] {r}")),
                        Notice::ResumeDeclined => Some("[ERROR] Core exits too frequently, stop automatic restart this profile.".into()),
                        _ => None,
                    };
                    let refresh = matches!(n, Notice::Running(_) | Notice::State(_));
                    // `onTrafficSample`: "Proxy: up↑ down↓" over "Direct: …"; the table's traffic column every 10 s.
                    let speed = match &n {
                        Notice::Traffic(r) => {
                            samples += 1;
                            Some(format!(
                                "Proxy: {}↑ {}↓\nDirect: {}↑ {}↓",
                                readable_size(r.proxy_up as i64),
                                readable_size(r.proxy_down as i64),
                                readable_size(r.direct_up as i64),
                                readable_size(r.direct_down as i64)
                            ))
                        }
                        Notice::Running(None) => Some(String::new()),
                        _ => None,
                    };
                    let reload = matches!(n, Notice::Traffic(_)) && samples.is_multiple_of(10);
                    let _ = ctx2.ui.upgrade_in_event_loop(move |ui| {
                        if let Some(line) = line {
                            push_log(&ui, line);
                        }
                        if let Some(speed) = speed {
                            ui.set_speed_label(speed.into());
                        }
                        if refresh {
                            ui.invoke_action("refresh_labels".into());
                        } else if reload {
                            ui.invoke_action("reload_profiles".into());
                        }
                    });
                }
            });
        }

        {
            let ctx = ctx.clone();
            ui.on_group_selected(move |_| ctx.reload_profiles());
        }
        {
            let ctx = ctx.clone();
            ui.on_profile_activated(move |row| ctx.start_row(row));
        }
        {
            let ctx = ctx.clone();
            ui.on_start_stop(move || {
                if ctx.engine.state() == throne_engine::ConnectionState::Running {
                    ctx.stop();
                } else if let Some(ui) = ctx.ui.upgrade() {
                    ctx.start_row(ui.get_current_profile());
                }
            });
        }
        {
            let ctx = ctx.clone();
            ui.on_tun_toggled(move |on| ctx.set_tun(on));
        }
        {
            let ctx = ctx.clone();
            ui.on_system_proxy_toggled(move |on| {
                let (engine, weak) = (ctx.engine.clone(), ctx.ui.clone());
                ctx.rt.spawn(async move {
                    let ok = engine.set_system_proxy(on).await;
                    let _ = weak.upgrade_in_event_loop(move |ui| {
                        if !ok {
                            ui.set_system_proxy(false);
                            ui.set_message(
                                "The system proxy needs the mixed inbound, which is disabled."
                                    .into(),
                            );
                        }
                        ui.invoke_action("refresh_labels".into());
                    });
                });
            });
        }
        {
            let ctx = ctx.clone();
            ui.on_prompt_accepted(move |kind, a, b| {
                ctx.prompt_accepted(&kind, a.as_str(), b.as_str())
            });
        }
        {
            let ctx = ctx.clone();
            ui.on_log_filter(move |text| {
                ctx.view.borrow_mut().log_filter = text.to_string();
                ctx.render_log();
            });
        }
        {
            let ctx = ctx.clone();
            ui.on_action(move |name| ctx.action(name.as_str()));
        }
        let connections_timer = slint::Timer::default();
        {
            let ctx = ctx.clone();
            connections_timer.start(
                slint::TimerMode::Repeated,
                std::time::Duration::from_secs(1),
                move || ctx.render_connections(),
            );
        }
        Ok(Self {
            engine,
            db_path,
            _connections_timer: connections_timer,
            restart: ctx.restart.clone(),
        })
    }

    /// "Restart Program" ended the event loop.
    pub fn restart_requested(&self) -> bool {
        self.restart.get()
    }

    /// `persistSessionState`, then stops the profile and the core before the runtime goes away.
    pub async fn shutdown(&self) {
        crate::session::persist_modes(&self.db_path, self.engine.tun(), self.engine.system_proxy());
        self.engine.shutdown().await;
    }
}

/// What background tasks may hold: no `Rc`.
#[derive(Clone)]
struct SendCtx {
    ui: Weak<MainWindow>,
}

impl Ctx {
    fn clone_sendable(&self) -> SendCtx {
        SendCtx {
            ui: self.ui.clone(),
        }
    }

    fn db(&self) -> Option<Database> {
        match Database::open(&self.db_path) {
            Ok(db) => Some(db),
            Err(e) => {
                self.log(format!("database: {e}"));
                None
            }
        }
    }

    fn log(&self, line: String) {
        if let Some(ui) = self.ui.upgrade() {
            push_log(&ui, line);
        }
    }

    fn message(&self, text: impl Into<String>) {
        if let Some(ui) = self.ui.upgrade() {
            ui.set_message(text.into().into());
        }
    }

    fn not_ported(&self, what: &str) {
        self.message(format!("{what} is not supported by throne-rs yet."));
    }

    fn prompt(&self, kind: &str, title: &str, label1: &str, label2: &str) {
        if let Some(ui) = self.ui.upgrade() {
            ui.set_prompt_title(title.into());
            ui.set_prompt_label1(label1.into());
            ui.set_prompt_label2(label2.into());
            ui.set_prompt_text1("".into());
            ui.set_prompt_text2("".into());
            ui.set_prompt_kind(kind.into());
        }
    }

    fn current_gid(&self) -> Option<i64> {
        let ui = self.ui.upgrade()?;
        self.view
            .borrow()
            .groups
            .get(ui.get_current_group() as usize)
            .map(|g| g.id)
    }

    fn current_profile(&self) -> Option<Profile> {
        let ui = self.ui.upgrade()?;
        self.view
            .borrow()
            .profiles
            .get(ui.get_current_profile() as usize)
            .cloned()
    }

    fn reload_groups(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let groups = self
            .db()
            .and_then(|db| db.groups().ok())
            .unwrap_or_default();
        let items: Vec<GroupItem> = groups
            .iter()
            .map(|g| GroupItem {
                name: g.name.as_str().into(),
                subscription: !g.url.is_empty(),
            })
            .collect();
        ui.set_groups(ModelRc::new(VecModel::from(items)));
        if ui.get_current_group() < 0 || ui.get_current_group() as usize >= groups.len() {
            ui.set_current_group(0);
        }
        self.view.borrow_mut().groups = groups;
        self.reload_profiles();
    }

    fn reload_profiles(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let Some(gid) = self.current_gid() else {
            ui.set_profiles(ModelRc::new(
                VecModel::<ModelRc<StandardListViewItem>>::default(),
            ));
            return;
        };
        let profiles = self
            .db()
            .and_then(|db| db.profiles_in_group(gid).ok())
            .unwrap_or_default();
        let running = self.rt.block_on(self.engine.running_profile());
        let rows: Vec<ModelRc<StandardListViewItem>> = profiles
            .iter()
            .map(|p| {
                let latency = match p.latency {
                    0 => String::new(),
                    -2 => "Connect OK".into(),
                    -3 => "Unknown".into(),
                    l if l < 0 => "Unavailable".into(),
                    l => format!("{l} ms"),
                };
                let traffic = if p.traffic_dl + p.traffic_up == 0 {
                    String::new()
                } else {
                    format!(
                        "{}↑ {}↓",
                        readable_size(p.traffic_up),
                        readable_size(p.traffic_dl)
                    )
                };
                let name = if running == Some(p.id) {
                    format!("✓ {}", p.name())
                } else {
                    p.name().to_owned()
                };
                let cells: Vec<StandardListViewItem> = [
                    p.profile_type.clone(),
                    p.outbound.address(),
                    name,
                    latency,
                    traffic,
                ]
                .into_iter()
                .map(|s| StandardListViewItem::from(SharedString::from(s)))
                .collect();
                ModelRc::new(VecModel::from(cells))
            })
            .collect();
        ui.set_profiles(ModelRc::new(VecModel::from(rows)));
        if ui.get_current_profile() as usize >= profiles.len() {
            ui.set_current_profile(-1);
        }
        self.view.borrow_mut().profiles = profiles;
    }

    /// `label_running`, `label_inbound`, the switches.
    fn refresh_labels(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let db = self.db();
        let settings = db
            .as_ref()
            .map(crate::assemble::settings)
            .unwrap_or_default();
        let running = self.rt.block_on(self.engine.running_profile());
        let label = match (running, &db) {
            (Some(id), Some(db)) => match db.profile(id).ok().flatten() {
                Some(p) => {
                    let group = db
                        .group(p.gid)
                        .ok()
                        .flatten()
                        .map(|g| g.name)
                        .unwrap_or_default();
                    format!(
                        "[{group}] {}",
                        throne_model::subscription::display_name(&p.outbound)
                    )
                }
                None => "Not Running".into(),
            },
            _ => "Not Running".into(),
        };
        ui.set_running_label(label.into());
        let host = &settings.inbound_address;
        let address = if host.contains(':') {
            format!("[{host}]:{}", settings.inbound_socks_port)
        } else {
            format!("{host}:{}", settings.inbound_socks_port)
        };
        ui.set_inbound_label(
            format!(
                "Mixed: {}",
                if settings.disable_mixed_inbound {
                    "Disabled".to_owned()
                } else {
                    address
                }
            )
            .into(),
        );
        ui.set_running(running.is_some());
        ui.set_busy(matches!(
            self.engine.state(),
            throne_engine::ConnectionState::Connecting | throne_engine::ConnectionState::Stopping
        ));
        ui.set_tun(self.engine.tun());
        ui.set_system_proxy(self.engine.system_proxy());
        ui.set_allow_lan(matches!(
            settings.inbound_address.as_str(),
            "0.0.0.0" | "::"
        ));
        ui.set_remember_last(
            db.as_ref()
                .and_then(|d| d.setting("remember_enable").ok().flatten())
                .is_some_and(|v| v == "true"),
        );
        self.reload_profiles();
        self.refresh_tray(db.as_ref(), &settings, running);
    }

    /// The profile Connect starts (`get_profile_to_start`): the selected row, else the last one started.
    fn profile_to_start(&self) -> Option<i64> {
        let ui = self.ui.upgrade()?;
        let view = self.view.borrow();
        view.profiles
            .get(ui.get_current_profile() as usize)
            .map(|p| p.id)
            .or_else(|| {
                self.db()?
                    .setting("remember_id")
                    .ok()
                    .flatten()?
                    .parse()
                    .ok()
                    .filter(|id: &i64| *id >= 0)
            })
    }

    /// `refreshTrayMenu`, `refresh_tray_tooltip` and the tray icon.
    fn refresh_tray(
        &self,
        db: Option<&Database>,
        settings: &throne_model::settings::Settings,
        running: Option<i64>,
    ) {
        let Some(tray) = self.tray.as_ref() else {
            return;
        };
        let Some(db) = db else { return };
        let state = self.engine.state();
        let (tun, proxy) = (self.engine.tun(), self.engine.system_proxy());
        let busy = matches!(
            state,
            throne_engine::ConnectionState::Connecting | throne_engine::ConnectionState::Stopping
        );
        let icon = if busy {
            crate::tray::IconStatus::Connecting
        } else if running.is_none() {
            crate::tray::IconStatus::None
        } else if tun {
            crate::tray::IconStatus::Vpn
        } else if proxy {
            crate::tray::IconStatus::SystemProxy
        } else {
            crate::tray::IconStatus::Running
        };
        let name_of = |id: i64| {
            db.profile(id)
                .ok()
                .flatten()
                .map(|p| throne_model::subscription::display_name(&p.outbound))
        };
        let running_profile = running.and_then(|id| db.profile(id).ok().flatten());
        let shown = running.or_else(|| self.profile_to_start());
        let routes: Vec<(i64, String)> = db
            .route_summaries()
            .unwrap_or_default()
            .into_iter()
            .map(|r| (r.id, r.name))
            .collect();
        let route_name = routes
            .iter()
            .find(|(id, _)| *id == settings.current_route_id)
            .map(|(_, n)| n.clone())
            .unwrap_or_default();
        let mut tooltip = Vec::new();
        match (tun, proxy) {
            (true, false) => tooltip.push("[Tun]".to_owned()),
            (false, true) => tooltip.push("[System proxy]".to_owned()),
            (true, true) => tooltip.push("[Tun+System proxy]".to_owned()),
            _ => {}
        }
        tooltip.push("Throne".to_owned());
        if !route_name.is_empty() && route_name != "Default" {
            tooltip.push(format!("[{route_name}]"));
        }
        if let Some(p) = &running_profile {
            let group = db
                .group(p.gid)
                .ok()
                .flatten()
                .map(|g| g.name)
                .unwrap_or_default();
            tooltip.push(format!(
                "{}@{group}",
                throne_model::subscription::display_type_and_name(p)
            ));
        }
        tray.update(crate::tray::State {
            icon,
            status: match running.and_then(name_of) {
                Some(n) => format!("Connected · {n}"),
                None => "Not connected".into(),
            },
            running: running.is_some(),
            busy,
            profile: match shown.and_then(name_of) {
                Some(n) => format!("Profile: {n}"),
                None => "Select profile".into(),
            },
            profiles: self
                .view
                .borrow()
                .profiles
                .iter()
                .map(|p| (p.id, p.name().to_owned()))
                .collect(),
            selected_profile: shown,
            routes,
            active_route: settings.current_route_id,
            system_proxy: proxy,
            tun,
            remember_last: db
                .setting("remember_enable")
                .ok()
                .flatten()
                .is_some_and(|v| v == "true"),
            allow_lan: matches!(settings.inbound_address.as_str(), "0.0.0.0" | "::"),
            tooltip: tooltip.join("\n"),
        });
    }

    /// The Connections tab (`ConnectionsTreeModel`, flat): process and destination, source, protocol,
    /// outbound, traffic and speed; open connections first.
    fn render_connections(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if ui.get_bottom_tab() != 1 {
            return;
        }
        let (_, rows) = self.engine.connections();
        let open: Vec<_> = rows.into_iter().filter(|c| c.closed_at_ms == 0).collect();
        let cells: Vec<ModelRc<StandardListViewItem>> = open
            .iter()
            .map(|c| {
                let target = if c.domain.is_empty() {
                    c.destination.clone()
                } else {
                    c.domain.clone()
                };
                let process = if c.process.is_empty() {
                    "System"
                } else {
                    c.process.as_str()
                };
                let source = if c.source_local {
                    "Local".to_owned()
                } else {
                    c.source_host.clone()
                };
                let protocol = if c.protocol.is_empty() {
                    c.network.clone()
                } else {
                    c.protocol.clone()
                };
                let items: Vec<StandardListViewItem> = [
                    format!("{process}: {target}"),
                    source,
                    protocol,
                    c.outbound_name.clone(),
                    format!(
                        "{}↑ {}↓",
                        readable_size(c.upload),
                        readable_size(c.download)
                    ),
                    format!(
                        "{}/s↑ {}/s↓",
                        readable_size(c.upload_speed),
                        readable_size(c.download_speed)
                    ),
                ]
                .into_iter()
                .map(|t| StandardListViewItem::from(SharedString::from(t)))
                .collect();
                ModelRc::new(VecModel::from(items))
            })
            .collect();
        self.view.borrow_mut().connection_ids = open.into_iter().map(|c| c.id).collect();
        ui.set_connections(ModelRc::new(VecModel::from(cells)));
    }

    fn close_connections(&self, ids: Vec<String>) {
        if ids.is_empty() {
            return;
        }
        let (engine, weak) = (self.engine.clone(), self.ui.clone());
        self.rt.spawn(async move {
            let result = engine.close_connections(ids).await;
            let _ = weak.upgrade_in_event_loop(move |ui| match result {
                Ok(n) => push_log(&ui, format!("Closed {n} connection(s).")),
                Err(e) => push_log(&ui, format!("[ERROR] Closing connections failed: {e}")),
            });
        });
    }

    fn render_log(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let view = self.view.borrow();
        let filter = view.log_filter.to_lowercase();
        let lines: Vec<SharedString> = view
            .log
            .iter()
            .filter(|l| filter.is_empty() || l.to_lowercase().contains(&filter))
            .map(|l| l.as_str().into())
            .collect();
        ui.set_logs(ModelRc::new(VecModel::from(lines)));
    }

    fn start_row(&self, row: i32) {
        let Some(id) = self.view.borrow().profiles.get(row as usize).map(|p| p.id) else {
            return;
        };
        self.start(id);
    }

    fn start(&self, id: i64) {
        let (engine, weak) = (self.engine.clone(), self.ui.clone());
        if let Some(ui) = self.ui.upgrade() {
            ui.set_busy(true);
        }
        self.rt.spawn(async move {
            let outcome = engine.start(id).await;
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.set_busy(false);
                if outcome != StartOutcome::Started {
                    let why = match &outcome {
                        StartOutcome::BuildFailed(e)
                        | StartOutcome::StartFailed(e)
                        | StartOutcome::TunFailed(e)
                        | StartOutcome::StrictRouteUnavailable(e)
                        | StartOutcome::CoreUnavailable(e) => e.clone(),
                        other => format!("{other:?}"),
                    };
                    push_log(&ui, format!("[ERROR] Start failed: {why}"));
                    ui.set_message(format!("Could not start the profile: {why}").into());
                }
                ui.invoke_action("refresh_labels".into());
            });
        });
    }

    fn stop(&self) {
        let (engine, weak) = (self.engine.clone(), self.ui.clone());
        self.rt.spawn(async move {
            engine.stop().await;
            let _ = weak.upgrade_in_event_loop(|ui| ui.invoke_action("refresh_labels".into()));
        });
    }

    fn set_tun(&self, on: bool) {
        let (engine, weak) = (self.engine.clone(), self.ui.clone());
        self.rt.spawn(async move {
            let r = engine.set_tun(on).await;
            let _ = weak.upgrade_in_event_loop(move |ui| {
                if r == Err(TunError::NeedsPrivileges) {
                    ui.set_tun(false);
                    ui.set_message(
                        "Tun mode needs the core to run with privileges. Grant them once with `Throne --grant-core` (it asks for your password), then restart Throne."
                            .into(),
                    );
                }
                ui.invoke_action("refresh_labels".into());
            });
        });
    }

    fn import_text(&self, text: &str) {
        let Some(mut db) = self.db() else { return };
        let gid = self.current_gid();
        match crate::import::import_text(&mut db, text, gid) {
            Ok(report) => {
                if report.get("error").is_some() {
                    self.message("No profiles were found.");
                } else {
                    let unported = report["unported"].as_array().map_or(0, Vec::len);
                    self.log(format!(
                        "Imported {} profile(s). {} could not be imported.{}",
                        report["imported"],
                        report["failed"],
                        if unported > 0 {
                            format!(" {unported} are not supported by throne-rs yet.")
                        } else {
                            String::new()
                        }
                    ));
                }
            }
            Err(e) => self.message(format!("Import failed: {e}")),
        }
        self.reload_profiles();
    }

    /// A subscription refresh on a blocking thread.
    fn refresh_groups(&self, gids: Vec<i64>) {
        let (db_path, data_dir, weak) =
            (self.db_path.clone(), self.data_dir.clone(), self.ui.clone());
        let running = self.rt.block_on(self.engine.running_profile());
        self.rt.spawn_blocking(move || {
            for gid in gids {
                let Ok(mut db) = Database::open(&db_path) else {
                    return;
                };
                let settings = crate::assemble::settings(&db);
                let ctx = throne_sub::Context {
                    settings: &settings,
                    config_dir: &data_dir,
                    mixed_proxy: None,
                    running_profile: running,
                    now: now(),
                };
                let outcome = throne_sub::refresh(&mut db, &ctx, gid);
                let mut lines = outcome.log.clone();
                if !outcome.ok() {
                    lines.push(format!("[ERROR] {}", outcome.error));
                }
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    for l in lines {
                        push_log(&ui, l);
                    }
                    ui.invoke_action("reload_groups".into());
                });
            }
        });
    }

    fn url_test(&self, ids: Vec<i64>) {
        let (engine, db_path, weak) = (self.engine.clone(), self.db_path.clone(), self.ui.clone());
        self.rt.spawn(async move {
            let result = crate::testrunner::url_test(&engine, &db_path, &ids).await;
            let _ = weak.upgrade_in_event_loop(move |ui| {
                match result {
                    Ok(_) => push_log(&ui, "URL test finished!".into()),
                    Err(e) => push_log(&ui, format!("[ERROR] URL test failed: {e}")),
                }
                ui.invoke_action("reload_profiles".into());
            });
        });
    }

    /// `runSpeedTests`: download/upload speed of `ids`.
    fn speed_test(&self, ids: Vec<i64>) {
        let (engine, db_path, weak) = (self.engine.clone(), self.db_path.clone(), self.ui.clone());
        self.rt.spawn(async move {
            let stop = std::sync::atomic::AtomicBool::new(false);
            let result =
                crate::testrunner::speed_test_cancellable(&engine, &db_path, &ids, &stop).await;
            let _ = weak.upgrade_in_event_loop(move |ui| {
                match result {
                    Ok(_) => push_log(&ui, "Speed test finished!".into()),
                    Err(e) => push_log(&ui, format!("[ERROR] Speed test failed: {e}")),
                }
                ui.invoke_action("reload_profiles".into());
            });
        });
    }

    /// `runServiceChecks`: which services `ids` reach.
    fn service_check(&self, ids: Vec<i64>) {
        let (engine, db_path, weak) = (self.engine.clone(), self.db_path.clone(), self.ui.clone());
        self.rt.spawn(async move {
            let stop = std::sync::atomic::AtomicBool::new(false);
            let result =
                crate::services::service_test_cancellable(&engine, &db_path, &ids, &stop).await;
            let _ = weak.upgrade_in_event_loop(move |ui| {
                match result {
                    Ok(_) => push_log(&ui, "Service check finished!".into()),
                    Err(e) => push_log(&ui, format!("[ERROR] {e}")),
                }
                ui.invoke_action("reload_profiles".into());
            });
        });
    }

    /// `runIpTests`: exit IP and country of `ids`.
    fn ip_test(&self, ids: Vec<i64>) {
        let (engine, db_path, weak) = (self.engine.clone(), self.db_path.clone(), self.ui.clone());
        self.rt.spawn(async move {
            let stop = std::sync::atomic::AtomicBool::new(false);
            let result =
                crate::testrunner::ip_test_cancellable(&engine, &db_path, &ids, &stop).await;
            let _ = weak.upgrade_in_event_loop(move |ui| {
                match result {
                    Ok(_) => push_log(&ui, "Exit IP test finished!".into()),
                    Err(e) => push_log(&ui, format!("[ERROR] Exit IP test failed: {e}")),
                }
                ui.invoke_action("reload_profiles".into());
            });
        });
    }

    fn prompt_accepted(&self, kind: &str, a: &str, b: &str) {
        match kind {
            "new_profile" => self.import_text(a),
            "import_file" => match std::fs::read_to_string(a.trim()) {
                Ok(text) => self.import_text(&text),
                Err(e) => self.message(format!("Could not read {}: {e}", a.trim())),
            },
            "new_group" => {
                let name = a.trim();
                if name.is_empty() {
                    return;
                }
                if let Some(db) = self.db()
                    && let Err(e) = db.add_group(name, "")
                {
                    self.message(e.to_string());
                }
                self.reload_groups();
            }
            "add_subscription" => {
                let (name, url) = (a.trim(), b.trim());
                let Some(db) = self.db() else { return };
                let name = if name.is_empty() {
                    throne_sub::url_host(url)
                } else {
                    name.to_owned()
                };
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    self.message("The subscription URL must be an http or https URL");
                    return;
                }
                match db.add_subscription_group(&name, url, true, -1, false) {
                    Ok(gid) => {
                        self.reload_groups();
                        self.refresh_groups(vec![gid]);
                    }
                    Err(e) => self.message(e.to_string()),
                }
            }
            "rename_group" => {
                if let (Some(db), Some(gid)) = (self.db(), self.current_gid()) {
                    let _ = db.rename_group(gid, a.trim());
                }
                self.reload_groups();
            }
            _ => {}
        }
    }

    fn action(&self, name: &str) {
        match name {
            // Internal refreshes posted from background tasks.
            "refresh_labels" => self.refresh_labels(),
            "reload_groups" => self.reload_groups(),
            "reload_profiles" => self.reload_profiles(),
            "close_connection" => {
                let id = self.ui.upgrade().and_then(|ui| {
                    self.view
                        .borrow()
                        .connection_ids
                        .get(ui.get_current_connection() as usize)
                        .cloned()
                });
                self.close_connections(id.into_iter().collect());
            }
            "close_all_connections" => {
                let ids = self.view.borrow().connection_ids.clone();
                self.close_connections(ids);
            }

            "menu_start" => {
                if let Some(p) = self.current_profile() {
                    self.start(p.id);
                }
            }
            "menu_stop" => self.stop(),
            "menu_add_from_input" => self.prompt("new_profile", "New profile", "Share link or subscription body", ""),
            "actionAdd_profile_from_File" => self.prompt("import_file", "Import from file", "File path", ""),
            "menu_add_from_clipboard" => match arboard::Clipboard::new().and_then(|mut c| c.get_text()) {
                Ok(text) => self.import_text(&text),
                Err(e) => self.message(format!("Could not read the clipboard: {e}")),
            },
            "menu_add_subscription" => self.prompt("add_subscription", "Add subscription", "Name", "URL"),
            "actionAdd_New_Group" => self.prompt("new_group", "New group", "Name", ""),
            "actionEdit_Group" => self.prompt("rename_group", "Edit group", "Name", ""),
            "actionDelete_Group" => {
                if let (Some(mut db), Some(gid)) = (self.db(), self.current_gid()) {
                    if db.groups().map(|g| g.len()).unwrap_or(0) <= 1 {
                        self.message("The last group cannot be deleted.");
                        return;
                    }
                    if let Err(e) = db.delete_group(gid) {
                        self.message(e.to_string());
                    }
                }
                self.reload_groups();
            }
            "menu_update_subscription" => {
                if let Some(gid) = self.current_gid() {
                    self.refresh_groups(vec![gid]);
                }
            }
            "actionUpdate_All_Subscriptions" => {
                let gids = self
                    .view
                    .borrow()
                    .groups
                    .iter()
                    .filter(|g| !g.url.is_empty() && !g.archive)
                    .map(|g| g.id)
                    .collect();
                self.refresh_groups(gids);
            }
            "actionUrl_Test_Selected" => {
                if let Some(p) = self.current_profile() {
                    self.url_test(vec![p.id]);
                }
            }
            "actionService_Check_Selected" => {
                if let Some(p) = self.current_profile() {
                    self.service_check(vec![p.id]);
                }
            }
            "actionService_Check_Group" => {
                let ids = self.view.borrow().profiles.iter().map(|p| p.id).collect();
                self.service_check(ids);
            }
            "actionSpeedtest_Selected" => {
                if let Some(p) = self.current_profile() {
                    self.speed_test(vec![p.id]);
                }
            }
            "actionSpeedtest_Group" => {
                let ids = self.view.borrow().profiles.iter().map(|p| p.id).collect();
                self.speed_test(ids);
            }
            "actionResolve_Selected_Out_IP" => {
                if let Some(p) = self.current_profile() {
                    self.ip_test(vec![p.id]);
                }
            }
            "actionResolve_Out_IP" => {
                let ids = self.view.borrow().profiles.iter().map(|p| p.id).collect();
                self.ip_test(ids);
            }
            "actionUrl_Test_Group" => {
                let ids = self.view.borrow().profiles.iter().map(|p| p.id).collect();
                self.url_test(ids);
            }
            "actionClear_Test_Result" | "menu_clear_test_result" => {
                let ids: Vec<i64> = if name == "actionClear_Test_Result" {
                    self.current_profile().map(|p| vec![p.id]).unwrap_or_default()
                } else {
                    self.view.borrow().profiles.iter().map(|p| p.id).collect()
                };
                if let Some(db) = self.db() {
                    for id in ids {
                        let _ = db.clear_test_results(id);
                    }
                }
                self.reload_profiles();
            }
            "menu_copy_links" => {
                let Some(p) = self.current_profile() else { return };
                // A type without a share link (XDRIVE, custom) is copied as a throne://add/ link, as 1.4.5 does.
                let link = throne_model::export_link(&p.outbound)
                    .unwrap_or_else(|| throne_model::export_json_link(&p.outbound));
                match arboard::Clipboard::new().and_then(|mut c| c.set_text(link)) {
                    Ok(()) => self.log(format!("Copied the link of {}", p.name())),
                    Err(e) => self.message(format!("Could not set the clipboard: {e}")),
                }
            }
            "menu_clone" => {
                let Some(p) = self.current_profile() else { return };
                if let Some(mut db) = self.db() {
                    let _ = db.add_profile(&mut Profile::new(p.gid, p.outbound.clone()));
                }
                self.reload_profiles();
            }
            "menu_delete" => {
                let Some(p) = self.current_profile() else { return };
                if self.rt.block_on(self.engine.running_profile()) == Some(p.id) {
                    self.stop();
                }
                if let Some(mut db) = self.db() {
                    let _ = db.delete_profiles(&[p.id]);
                }
                self.reload_profiles();
            }
            "menu_delete_repeat" | "menu_remove_unavailable" => {
                let profiles = self.view.borrow().profiles.clone();
                let mut doomed = Vec::new();
                if name == "menu_delete_repeat" {
                    let mut seen = std::collections::HashSet::new();
                    for p in &profiles {
                        let mut bean = p.outbound.json().clone();
                        bean.remove("tag");
                        if !seen.insert(serde_json::Value::Object(bean).to_string()) {
                            doomed.push(p.id);
                        }
                    }
                } else {
                    doomed = profiles.iter().filter(|p| p.latency < 0 && p.latency != -2).map(|p| p.id).collect();
                }
                if let Some(mut db) = self.db() {
                    let _ = db.delete_profiles(&doomed);
                }
                self.log(format!("Removed {} profiles.", doomed.len()));
                self.reload_profiles();
            }
            "menu_reset_traffic" => {
                if let (Some(db), Some(mut p)) = (self.db(), self.current_profile()) {
                    p.traffic_dl = 0;
                    p.traffic_up = 0;
                    let _ = db.save_profile(&p);
                }
                self.reload_profiles();
            }
            "actionRemember_last_proxy" => {
                if let Some(db) = self.db() {
                    let on = db.setting("remember_enable").ok().flatten().is_some_and(|v| v == "true");
                    let _ = db.set_setting("remember_enable", if on { "false" } else { "true" });
                }
                self.refresh_labels();
            }
            "actionAllow_LAN" => {
                if let Some(db) = self.db() {
                    let lan = matches!(crate::assemble::settings(&db).inbound_address.as_str(), "0.0.0.0" | "::");
                    let _ = db.set_setting("inbound_address", if lan { "127.0.0.1" } else { "0.0.0.0" });
                    self.log("The inbound address changed; it applies on the next start.".into());
                }
                self.refresh_labels();
            }
            "menu_open_config_folder" => {
                let opener = if cfg!(windows) { "explorer" } else if cfg!(target_os = "macos") { "open" } else { "xdg-open" };
                if let Err(e) = std::process::Command::new(opener).arg(&self.data_dir).spawn() {
                    self.message(format!("Could not open {}: {e}", self.data_dir.display()));
                }
            }
            "actionAbout" => self.message(format!(
                "Throne (throne-rs) {}\nA Rust rewrite of Throne 1.4.5.\nhttps://github.com/johnay0/throne-rs",
                env!("CARGO_PKG_VERSION")
            )),
            "menu_exit" => {
                let _ = slint::quit_event_loop();
            }
            "actionShow_window" => {
                if let Some(ui) = self.ui.upgrade() {
                    let _ = ui.show();
                }
            }
            "actionHide_window" if self.tray.is_some() => {
                if let Some(ui) = self.ui.upgrade() {
                    let _ = ui.hide();
                }
            }
            // `trayClickEvent`.
            "tray_toggle_window" => {
                if let Some(ui) = self.ui.upgrade() {
                    let _ = if ui.window().is_visible() { ui.hide() } else { ui.show() };
                }
            }
            "tray_connect" => {
                if self.rt.block_on(self.engine.running_profile()).is_some() {
                    self.stop();
                } else if let Some(id) = self.profile_to_start() {
                    self.start(id);
                }
            }
            "tray_system_proxy" => {
                if let Some(ui) = self.ui.upgrade() {
                    let on = !self.engine.system_proxy();
                    ui.set_system_proxy(on);
                    ui.invoke_system_proxy_toggled(on);
                }
            }
            "tray_tun" => {
                if let Some(ui) = self.ui.upgrade() {
                    let on = !self.engine.tun();
                    ui.set_tun(on);
                    self.set_tun(on);
                }
            }
            "actionRestart_Proxy" => {
                if let Some(id) = self.rt.block_on(self.engine.running_profile()) {
                    self.start(id);
                }
            }
            "actionRestart_Program" => {
                self.restart.set(true);
                let _ = slint::quit_event_loop();
            }
            tray if tray.starts_with("tray_profile:") => {
                if let Ok(id) = tray["tray_profile:".len()..].parse() {
                    self.start(id);
                }
            }
            tray if tray.starts_with("tray_route:") => {
                let Ok(id) = tray["tray_route:".len()..].parse::<i64>() else { return };
                if let Some(db) = self.db() {
                    let _ = db.set_setting("current_route_id", &id.to_string());
                }
                // A new routing profile applies by restarting the running profile (`put_active_route`).
                if let Some(running) = self.rt.block_on(self.engine.running_profile()) {
                    self.start(running);
                }
                self.refresh_labels();
            }
            other => self.not_ported(match other {
                "actionHide_window" => "Hiding to the tray",
                "menu_scan_qr" | "menu_qr" => "QR codes",
                "actionStart_with_system" => "Start with system",
                "actionCheck_For_Update" => "The updater",
                "menu_basic_settings" | "menu_routing_settings" | "menu_vpn_settings" | "menu_preset_settings"
                | "menu_integration_settings" => "The settings dialogs",
                "menu_edit" => "The profile editor",
                "menu_find_warp_endpoint" => "The WARP endpoint finder",
                "actionSpeedtest_Current" => "Testing the running connection's speed",
                "menu_resolve_selected" | "menu_resolve_domain" => "Resolving domains",
                "menu_stop_testing" => "Stopping a test",
                "menu_copy_links_nkr" => "Deep links",
                "actionCopy_Test_Result" => "Copying test results",
                "menu_export_config" => "Exporting a config",
                "menu_pin" => "Pinning",
                "menu_remove_invalid" | "menu_remove_insecure" => "This clean-up",
                "menu_manage_groups" => "The group manager",
                "actionAuto_Selector" => "Auto Selector stats",
                "menu_open_dashboard" => "The web dashboard",
                "menu_otp_manager" => "The OTP manager",
                "actionTraffic_Stats" => "Traffic statistics",
                _ => "This action",
            }),
        }
    }
}

/// `ReadableSize`: binary units, always two decimals ("0.00 B").
fn readable_size(bytes: i64) -> String {
    const UNITS: [&str; 9] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB", "ZiB", "YiB"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    format!("{v:.2} {}", UNITS[u])
}

fn push_log(ui: &MainWindow, line: String) {
    crate::logbuf::push(&line);
    let model = ui.get_logs();
    if let Some(vec) = model.as_any().downcast_ref::<VecModel<SharedString>>() {
        if vec.row_count() >= MAX_LOG_LINES {
            vec.remove(0);
        }
        vec.push(line.into());
    }
}
