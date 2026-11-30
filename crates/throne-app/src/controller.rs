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

use crate::{
    DataLine, DataSpan, GroupDialogData, GroupItem, MainWindow, ManagedGroup, OtpForm, OtpRow,
    RouteRow, SettingRow, StatRow, TrafficBar,
};

fn to_slint_parts(p: throne_db::backup::Parts) -> crate::BackupParts {
    crate::BackupParts {
        profiles: p.profiles,
        routes: p.routes,
        settings: p.settings,
        otp: p.otp,
        ip_lists: p.ip_lists,
        icons: p.icons,
    }
}

fn from_slint_parts(p: &crate::BackupParts) -> throne_db::backup::Parts {
    throne_db::backup::Parts {
        profiles: p.profiles,
        routes: p.routes,
        settings: p.settings,
        otp: p.otp,
        ip_lists: p.ip_lists,
        icons: p.icons,
    }
}

/// A QR code (`qrcodegen`, medium error correction) with a two-module quiet zone, one pixel per module.
fn qr_image(text: &str) -> Result<slint::Image, String> {
    use qrcodegen::{QrCode, QrCodeEcc};
    const PADDING: i32 = 2;
    let qr = QrCode::encode_text(text, QrCodeEcc::Medium).map_err(|e| format!("error: {e:?}"))?;
    let side = qr.size() + PADDING * 2;
    let mut buffer = slint::SharedPixelBuffer::<slint::Rgb8Pixel>::new(side as u32, side as u32);
    let width = side as usize;
    for (i, px) in buffer.make_mut_slice().iter_mut().enumerate() {
        let (x, y) = ((i % width) as i32 - PADDING, (i / width) as i32 - PADDING);
        let dark = x >= 0 && y >= 0 && x < qr.size() && y < qr.size() && qr.get_module(x, y);
        let v = if dark { 0 } else { 255 };
        *px = slint::Rgb8Pixel { r: v, g: v, b: v };
    }
    Ok(slint::Image::from_rgb8(buffer))
}

/// The Traffic Graph's time ranges, in seconds.
const GRAPH_RANGES: [usize; 4] = [60, 120, 300, 600];

/// `max_log_line` and `log_exclude_regex` for the Logs tab.
fn set_max_log_lines(db: &Database) {
    log_pane::configure(db);
}

/// UI-thread-only view state.
#[derive(Default)]
struct View {
    /// Counts the runs; an exit lookup answers for the run it was started for.
    run_serial: u64,
    /// How the window's Throne API last applied its settings (Integration Settings' status line).
    api_outcome: crate::settings_states::ApiOutcome,
    /// Routing Settings' Generate WARP config while it runs or just succeeded ("Generating config...").
    warp_busy: String,
    /// The window icon shown (`GetTaskbarIcon`'s inputs), so it is decoded only when it changes.
    window_icon: Option<(crate::tray::IconStatus, bool, bool)>,
    /// The profiles "Move to group › New group" moves once that group is saved.
    pending_move: Option<Vec<i64>>,
    /// The global hotkeys registered with the desktop (`globalHotkeys`).
    hotkeys: Option<crate::hotkeys::Hotkeys>,
    /// `last_test_time`: a test result holds the running label for 2 s.
    last_test_time: i64,
    /// The Runtime Stats tab showed at the last render.
    stats_shown: bool,
    /// Its Running Config probe.
    egress: Arc<std::sync::Mutex<crate::runtime_stats::Egress>>,
    /// `runningCountryInfo`: the running profile's exit location, once the lookup answers.
    running_detail: String,
    groups: Vec<Group>,
    profiles: Vec<Profile>,
    /// The open group editor.
    group_dialog: Option<GroupDialogState>,
    /// Why the running profile needs a restart (`restartReasons`): "Group", …
    restart_reasons: Vec<&'static str>,
    /// The open Basic Settings dialog.
    settings: Option<SettingsState>,
    /// The open profile editor.
    editor: Option<EditorState>,
    /// The open per-type form.
    form: Option<FormState>,
    /// The last left click on a profile row, for double clicks.
    last_click: Option<(i32, std::time::Instant)>,
    /// The OTP entry being edited; `None` for a new one.
    otp_editing: Option<i64>,
    /// The member tag behind each Auto Selector Stats row.
    as_tags: Vec<String>,
    /// Auto Selector Stats' sort (`m_sortColumn`, ascending); `None` = rank, best first.
    as_sort: Option<(crate::auto_selector_view::Column, bool)>,
    /// What the last button press answered, and when (the footer shows it until the next poll).
    as_message: Option<(String, std::time::Instant)>,
    /// Debug builds' `as_demo`: a selector to show without a running core.
    as_demo: Option<throne_engine::SelectorView>,
    /// Traffic Statistics' header sorts (By Profile, By App) since the last refresh; `None` = Total, largest first.
    stats_sort: [Option<crate::traffic_view::Sort>; 2],
    /// The command palette's entries (read on its first open) and the rows it shows.
    palette_entries: Vec<crate::palette::Entry>,
    palette_rows: Vec<crate::palette::Row>,
    /// The WARP finder's run (a negative id), the hits it shows, and whether the user picked a row.
    wf_run: Option<i64>,
    wf_profile: i64,
    /// `OverrideOrigin`: where the address the profile dials instead of its own comes from; empty if none.
    wf_origin: String,
    wf_hits: Vec<throne_model::scanner::IpListEntry>,
    wf_error: String,
    wf_started: Option<std::time::Instant>,
    /// Advanced Group Settings' excluded types throne-rs does not list, kept as they are.
    ga_unknown_types: Vec<String>,
    /// The Server Address combo boxes' modes and lists.
    ga_endpoint: crate::group_advanced::EndpointChoices,
    /// The release the update offer is about.
    update: Option<crate::update::Release>,
    /// The routing profiles behind Route Lookup's combo box.
    rt_route_ids: Vec<i64>,
    /// The request Route Lookup last sent, for its offline retry.
    rt_request: Option<throne_proto::TestRouteRequest>,
    /// The test the data view follows (`testPanelSeeded` until `testPanelsCleared`).
    test: Option<TestRun>,
    /// The IP Lists and Find resolvers dialogs.
    scangui: crate::scanner_gui::State,
    /// The Backup dialog's WebDAV part.
    webdav: crate::webdav::gui::State,
}

struct TestRun {
    kind: crate::data_view::TestKind,
    total: usize,
    ctl: crate::testrunner::Control,
    stopping: bool,
}

/// What the editor edits.
#[derive(Clone, Copy, PartialEq, Eq)]
enum EditTarget {
    Profile(i64),
    Route(i64),
    NewRoute,
}

/// The profile being edited, as a link and as JSON.
struct EditorState {
    target: EditTarget,
    /// Empty for a type without a share link; a raw routing profile's route (`json_edit_gui`).
    link: String,
    json: String,
    /// A raw routing profile: Route (`link`) and Settings (`json`).
    raw: bool,
}

/// The open per-type profile form.
struct FormState {
    profile_id: i64,
    form: crate::profile_form::Form,
    original: serde_json::Map<String, serde_json::Value>,
    values: Vec<String>,
    /// The Server Address section, for a profile an endpoint source can point elsewhere.
    endpoint: Option<crate::profile_endpoint::ProfileEndpoint>,
    gid: i64,
    /// One model per section, updated row by row so a focused field is not rebuilt on each keystroke.
    rows: Vec<Rc<VecModel<crate::ProfileFormRow>>>,
    sections: Rc<VecModel<crate::ProfileFormSection>>,
}

struct SettingsState {
    dialog: crate::settings_dialog::Dialog,
    fields: Vec<crate::settings_dialog::Field>,
    loaded: Vec<String>,
    values: Vec<String>,
    tab: usize,
    /// The field behind each shown row; `None` for a section header.
    row_fields: Vec<Option<usize>>,
    rows: Rc<VecModel<crate::SettingRow>>,
    /// The dialog this one was opened from (Advanced WARP Settings over Routing Settings), shown again after it.
    parent: Option<Box<SettingsState>>,
}

/// What `DialogEditGroup` keeps beside its widgets.
struct GroupDialogState {
    group: Group,
    /// `proxyNameToId`: the Front and Landing Proxy's names ("None", a deleted profile's, every profile's) and ids.
    proxy_names: Vec<(String, i64)>,
    /// The Front and Landing Proxy as loaded: text and id.
    front_loaded: (String, i64),
    landing_loaded: (String, i64),
    /// The ids behind the routing combo box's rows.
    route_ids: Vec<i64>,
}

pub struct App {
    engine: Engine,
    db_path: PathBuf,
    /// Refreshes the Connections tab while it shows.
    _connections_timer: slint::Timer,
    /// `PeriodicRunner`: automatic subscription updates every minute.
    _periodic_timer: slint::Timer,
    restart: Rc<std::cell::Cell<bool>>,
    start_hidden: bool,
    has_tray: bool,
    api: Rc<RefCell<Option<crate::headless::GuiApi>>>,
    /// For `saveWindowState` at exit.
    ctx: Ctx,
}

#[derive(Clone)]
struct Ctx {
    engine: Engine,
    /// `Scanner::ScanManager`: resolver scans and the WARP finder; `None` if it could not start.
    scanner: Option<crate::scanner::ScanManager>,
    /// `mw_sub_updating` for domain resolving: one run at a time.
    resolving: Rc<std::cell::Cell<bool>>,
    rt: Handle,
    db_path: PathBuf,
    data_dir: PathBuf,
    view: Rc<RefCell<View>>,
    ui: Weak<MainWindow>,
    /// `disable_tray` hides it while Throne runs, so it comes and goes.
    tray: Rc<RefCell<Option<crate::tray::Handle>>>,
    last_target: crate::session::LastTarget,
    /// The Traffic Graph's samples, fed by the engine's notices.
    graph: Arc<std::sync::Mutex<crate::traffic_graph::Graph>>,
    /// `traffic_graph_seconds`.
    graph_seconds: Rc<std::cell::Cell<usize>>,
    /// Subscriptions' automatic updates (`GroupUpdater::CheckAutoUpdate`).
    auto_updates: Rc<RefCell<throne_sub::AutoUpdates>>,
    /// When Throne started, for Runtime Stats' uptime.
    started_at: i64,
    metrics: Rc<RefCell<crate::runtime_stats::ProcessMetrics>>,
    /// The Throne API served from the window, while `remote_api_enable` is on.
    api: Rc<RefCell<Option<crate::headless::GuiApi>>>,
    /// Where the core reads its assets (the API's geo downloads).
    assets_dir: PathBuf,
    /// "Restart Program": main restarts once the event loop ends.
    restart: Rc<std::cell::Cell<bool>>,
    /// OpenVPN/OpenConnect sign-in prompts and status.
    vpn: Rc<crate::vpn_auth::gui::Gui>,
    /// `Configs::FindCoreRealPath()`: About's `--version`.
    core_path: PathBuf,
}

/// `Configs::warpProfileID`: the WARP exit's id in traffic stats.
const WARP_STAT_PROFILE_ID: i64 = -2408;

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

pub(super) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

impl App {
    pub fn new(data_dir: PathBuf, core: CoreLaunch, rt: Handle, ui: &MainWindow) -> Result<Self> {
        let db_path = data_dir.join("throne.db");
        crate::stats_guard::startup(&data_dir);
        let boot = Database::open(&db_path)
            .map(|db| crate::session::gui_boot(&db))
            .unwrap_or_default();
        let (engine, last_target, vpn, early_notices) = {
            let _guard = rt.enter();
            let engine = Engine::new(
                core.clone(),
                Arc::new(crate::run::DbBuilder::new(db_path.clone())),
                boot.resume,
            );
            // At once: the core's first lines (its versions) come while the window is still being set up.
            let early_notices = engine.subscribe();
            // Before the core can resume a profile (`EngineHost::construct`).
            engine.kill_switch().apply();
            engine.restore_modes(boot.tun, boot.system_proxy);
            crate::net::register(&engine);
            let last_target = crate::session::persist_starts(&engine, db_path.clone());
            let vpn = crate::vpn_auth::install(&engine, db_path.clone());
            (engine, last_target, vpn, early_notices)
        };
        let setting_on = |key: &str| {
            Database::open(&db_path)
                .ok()
                .and_then(|db| db.setting(key).ok().flatten())
                .is_some_and(|v| v == "true")
        };
        // `disable_tray`: no tray, and closing the window quits.
        let tray = if setting_on("disable_tray") {
            None
        } else {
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
        let start_hidden = tray.is_some() && setting_on("start_minimal");
        // `GetBasePath()`: where the core's Xray reads geoip.dat and geosite.dat (`XRAY_LOCATION_ASSET`).
        let assets_dir = core.asset_dir.clone();
        let _ = crate::geo_assets::PATHS.set((data_dir.join("throne.db"), assets_dir.clone()));
        // Scan events arrive on worker threads; the window refreshes on its own.
        let scanner = {
            let weak = ui.as_weak();
            let listener: crate::scanner::ScanListener = Arc::new(move |event| {
                let name = match event {
                    crate::scanner::ScanEvent::Progress(_)
                    | crate::scanner::ScanEvent::Status(_)
                    | crate::scanner::ScanEvent::Results(_) => "scan_changed",
                    _ => "scan_lists_changed",
                };
                let _ = weak.upgrade_in_event_loop(move |ui| ui.invoke_action(name.into()));
            });
            match crate::scanner::ScanManager::new(
                db_path.clone(),
                Arc::new(crate::scanner::EngineCore(engine.clone())),
                Arc::new(crate::scanner::DbBuilds {
                    db_path: db_path.clone(),
                }),
                rt.clone(),
                listener,
            ) {
                Ok(m) => Some(m),
                Err(e) => {
                    tracing::warn!("scanner: {e}");
                    None
                }
            }
        };
        let ctx = Ctx {
            engine: engine.clone(),
            scanner,
            resolving: Rc::default(),
            rt: rt.clone(),
            db_path: db_path.clone(),
            data_dir,
            view: Rc::new(RefCell::new(View::default())),
            ui: ui.as_weak(),
            tray: Rc::new(RefCell::new(tray)),
            last_target,
            graph: Arc::default(),
            auto_updates: Rc::default(),
            started_at: now(),
            metrics: Rc::default(),
            api: Rc::default(),
            assets_dir,
            graph_seconds: Rc::new(std::cell::Cell::new(120)),
            restart: Rc::new(std::cell::Cell::new(false)),
            vpn: crate::vpn_auth::gui::Gui::new(ui, rt.clone(), db_path.clone(), vpn),
            core_path: core.core_path.clone(),
        };
        {
            // With a tray, closing the window hides it (`closeEvent`); without one it quits.
            let tray = ctx.tray.clone();
            ui.window().on_close_requested(move || {
                if tray.borrow().is_none() {
                    let _ = slint::quit_event_loop();
                }
                slint::CloseRequestResponse::HideWindow
            });
        }
        ui.set_updater_available(updater_path().is_file());
        ctx.apply_theme();
        // `AutoRun_IsEnabled` once (it asks Task Scheduler on Windows); the toggle reads it again.
        ui.set_autorun(throne_sys::autorun::is_enabled(&autorun_launch()));
        // Lines from anywhere (tests, the auto selector, the API) show in the window.
        log_pane::setup(ui);
        // After the log sink, so its failures reach the log.
        ctx.register_hotkeys(false);
        if !core.core_path.exists() {
            ctx.log(format!(
                "ThroneCore not found at {} (use --core PATH)",
                core.core_path.display()
            ));
        }
        ctx.window_setup(ui);
        ctx.reload_groups();
        ctx.refresh_labels();

        // Engine notices: state, running profile, core log lines.
        {
            let mut notices = early_notices;
            let ctx2 = ctx.clone_sendable();
            let graph = ctx.graph.clone();
            let db_path = ctx.db_path.clone();
            let assets_dir = ctx.assets_dir.clone();
            rt.spawn(async move {
                let mut samples: u64 = 0;
                let mut runs: u64 = 0;
                let mut ks_failed = false;
                let mut is_running = false;
                while let Ok(n) = notices.recv().await {
                    // A start the window did not ask for itself (`HandleXrayGeoError` without a prompt).
                    crate::geo_assets::gui_notice(&n, &db_path, &assets_dir);
                    if let Notice::Running(running) = &n {
                        is_running = running.is_some();
                        runs += 1;
                        let _ = ctx2.ui.upgrade_in_event_loop(move |ui| {
                            ui.invoke_action(format!("running_detail:{runs}:").into());
                        });
                        if let Some(id) = *running {
                            crate::net::spawn_exit_lookup(&db_path, id, runs, ctx2.ui.clone());
                        }
                    }
                    // `onKillSwitchStateChanged`: the problem box on entering Failed, closed once it is not.
                    if let Notice::KillSwitch(st) = &n {
                        let failed = st.state == throne_engine::killswitch::State::Failed;
                        let what = match (failed, ks_failed) {
                            (true, false) => Some("kill_switch_problem"),
                            (false, _) => Some("kill_switch_resolved"),
                            _ => None,
                        };
                        ks_failed = failed;
                        let _ = ctx2.ui.upgrade_in_event_loop(move |ui| {
                            if let Some(what) = what {
                                ui.invoke_action(what.into());
                            }
                            ui.invoke_action("refresh_labels".into());
                        });
                    }
                    let line = match &n {
                        Notice::CoreLog(l) | Notice::Log(l) => Some(l.clone()),
                        Notice::CoreGaveUp(r) => Some(format!("[ERROR] {r}")),
                        Notice::ResumeDeclined => Some("[ERROR] Core exits too frequently, stop automatic restart this profile.".into()),
                        _ => None,
                    };
                    let refresh = matches!(n, Notice::Running(_) | Notice::State(_));
                    // `onTrafficSample`: "Proxy: up↑ down↓" over "Direct: …"; the table's traffic column every 10 s.
                    let speed = match &n {
                        Notice::Traffic(r) => {
                            samples += 1;
                            if is_running && let Ok(mut g) = graph.lock() {
                                let extras = g.extras();
                                g.sync(crate::traffic_graph::lines(), extras);
                                g.push(&crate::traffic_graph::Sample {
                                    t: now_ms(),
                                    lines: r.lines.clone(),
                                    direct: [r.direct_down, r.direct_up],
                                    totals: [r.proxy_down, r.proxy_up, r.direct_down, r.direct_up],
                                });
                            }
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
            ui.on_stat_spark_hovered(move |i, x, y| ctx.spark_hovered(i, x, y));
        }
        {
            let ctx = ctx.clone();
            ui.on_graph_hovered(move |x, y| ctx.graph_hovered(x, y));
        }
        {
            let ctx = ctx.clone();
            ui.on_group_selected(move |_| ctx.group_shown());
        }
        {
            let ctx = ctx.clone();
            ui.on_editor_mode_chosen(move |mode| ctx.editor_mode(mode));
        }
        {
            let ctx = ctx.clone();
            ui.on_editor_accepted(move || ctx.editor_accepted());
        }
        {
            let ctx = ctx.clone();
            ui.on_form_edited(move |r, t| {
                ctx.form_changed(|f| {
                    crate::profile_form::edit(&mut f.values, r as usize, t.as_str())
                })
            });
        }
        {
            let ctx = ctx.clone();
            ui.on_form_toggled(move |r, b| {
                ctx.form_changed(|f| crate::profile_form::toggle(&mut f.values, r as usize, b))
            });
        }
        {
            let ctx = ctx.clone();
            ui.on_form_chosen(move |r, i| {
                ctx.form_changed(|f| {
                    if let Some(e) = f.endpoint.as_mut().filter(|e| e.owns(r as usize)) {
                        return e.choose(r as usize, i.max(0) as usize);
                    }
                    crate::profile_form::choose(
                        &f.form,
                        &mut f.values,
                        r as usize,
                        i.max(0) as usize,
                    )
                })
            });
        }
        {
            let ctx = ctx.clone();
            ui.on_form_accepted(move || ctx.form_accepted());
        }
        {
            let ctx = ctx.clone();
            ui.on_form_json(move || ctx.form_json());
        }
        {
            let ctx = ctx.clone();
            ui.on_viewer_copy(move |t| {
                if let Err(e) =
                    arboard::Clipboard::new().and_then(|mut c| c.set_text(t.to_string()))
                {
                    ctx.message(format!("Could not set the clipboard: {e}"));
                }
            });
        }
        {
            let ctx = ctx.clone();
            ui.on_key_shortcut(move |text, ctrl, alt, shift, meta| {
                let Some(seq) = crate::shortcuts::from_event(&text, ctrl, alt, shift, meta) else {
                    return false;
                };
                if seq == "Escape" && ctx.select_cancel() {
                    return true;
                }
                let table = ctx
                    .db()
                    .and_then(|db| db.setting("shortcuts").ok().flatten())
                    .map(|j| crate::shortcuts::table(&j))
                    .unwrap_or_else(|| crate::shortcuts::table("{}"));
                match table.get(&seq) {
                    Some(action) => {
                        ctx.action(action);
                        true
                    }
                    None => false,
                }
            });
        }
        {
            let ctx = ctx.clone();
            ui.on_palette_edited(move |q| ctx.palette_render(q.as_str()));
        }
        {
            let ctx = ctx.clone();
            ui.on_palette_moved(move |d| ctx.palette_move(d));
        }
        {
            let ctx = ctx.clone();
            ui.on_palette_activated(move |i| ctx.palette_activate(i));
        }
        {
            let ctx = ctx.clone();
            ui.on_routes_clicked(move |what, id| ctx.routes_clicked(what.as_str(), i64::from(id)));
        }
        {
            let ctx = ctx.clone();
            ui.on_start_stop(move || ctx.start_stop_clicked());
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
                        } else {
                            ui.invoke_action(
                                format!("remember_mode:system_proxy_enabled:{on}").into(),
                            );
                            if !on {
                                ui.invoke_action("system_proxy_turned_off".into());
                            }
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
            ui.on_conn_action(move |a| ctx.conn_action(a.as_str()));
        }
        {
            let ctx = ctx.clone();
            ui.on_action(move |name| ctx.action(name.as_str()));
        }
        completion_gui::install(ui, ctx.clone());
        {
            let ctx = ctx.clone();
            ui.on_group_dialog_accepted(move || ctx.group_dialog_accepted());
        }
        {
            let ctx = ctx.clone();
            ui.on_filter_changed(move || ctx.reload_profiles());
        }
        {
            let ctx = ctx.clone();
            ui.on_sort_column(move |column| ctx.sort_column(column as usize));
        }
        {
            let ctx = ctx.clone();
            ui.on_qr_deep_toggled(move |deep| ctx.render_qr(deep));
        }
        {
            let ctx = ctx.clone();
            ui.on_otp_clicked(move |what, id| ctx.otp_clicked(what.as_str(), i64::from(id)));
        }
        {
            let ctx = ctx.clone();
            ui.on_otp_form_changed(move || ctx.otp_form_changed());
        }
        {
            let ctx = ctx.clone();
            ui.on_otp_form_accepted(move || ctx.otp_form_accepted());
        }
        {
            let ctx = ctx.clone();
            ui.on_manage_groups_clicked(move |what, id| {
                ctx.manage_groups_clicked(what.as_str(), i64::from(id))
            });
        }
        {
            let ctx = ctx.clone();
            ui.on_settings_tab_selected(move |i| ctx.settings_tab(i as usize));
        }
        {
            let ctx = ctx.clone();
            ui.on_settings_text_edited(move |row, text| {
                ctx.settings_set(row as usize, text.to_string())
            });
        }
        {
            let ctx = ctx.clone();
            ui.on_settings_toggled(move |row, on| ctx.settings_set(row as usize, on.to_string()));
        }
        {
            let ctx = ctx.clone();
            ui.on_settings_key_recorded(move |row, text, ctrl, alt, shift, meta| {
                // A lone modifier is not a sequence yet.
                if let Some(seq) = crate::shortcuts::from_event(&text, ctrl, alt, shift, meta) {
                    ctx.settings_set(row as usize, seq);
                }
            });
        }
        {
            let ctx = ctx.clone();
            ui.on_settings_chosen(move |row, choice| {
                ctx.settings_choose(row as usize, choice as usize)
            });
        }
        {
            let ctx = ctx.clone();
            ui.on_settings_accepted(move || ctx.settings_accepted());
        }
        ctx.restart_api();
        // `UrlScheme_RegisterIfNeeded`.
        if let Some(db) = ctx.db() {
            for line in settings_gui::url_scheme_register_if_needed(&db) {
                ctx.log(line);
            }
        }
        if let Some(db) = ctx.db() {
            set_max_log_lines(&db);
            let seconds = db
                .setting("traffic_graph_seconds")
                .ok()
                .flatten()
                .and_then(|v| v.trim().parse::<usize>().ok())
                .filter(|s| *s > 0)
                .unwrap_or(120);
            ctx.graph_seconds.set(seconds);
            ui.set_graph_range(GRAPH_RANGES.iter().position(|r| *r == seconds).unwrap_or(1) as i32);
            if let Ok(mut g) = ctx.graph.lock() {
                traffic_graph_gui::load_state(&db, &mut g);
            }
            ui.set_graph_stats_action(
                db.setting("disable_traffic_aggregation")
                    .ok()
                    .flatten()
                    .as_deref()
                    != Some("true"),
            );
        }
        // Debug builds: run window actions once the event loop runs (`THRONE_GUI_ACTION=a,b`), for tests.
        if cfg!(debug_assertions)
            && let Ok(actions) = std::env::var("THRONE_GUI_ACTION")
        {
            // `wait_MS` delays the actions after it.
            fn run(ctx: Ctx, mut rest: std::collections::VecDeque<String>, delay: u64) {
                slint::Timer::single_shot(std::time::Duration::from_millis(delay), move || {
                    while let Some(action) = rest.pop_front() {
                        if let Some(ms) = action.strip_prefix("wait_").and_then(|n| n.parse().ok())
                        {
                            return run(ctx, rest, ms);
                        }
                        ctx.action(&action);
                    }
                });
            }
            let list = actions
                .split(',')
                .filter(|a| !a.is_empty())
                .map(str::to_owned)
                .collect();
            run(ctx.clone(), list, 300);
        }
        {
            let ctx = ctx.clone();
            ui.on_group_dialog_button(move |b| ctx.group_dialog_button(b.as_str()));
        }
        {
            let ctx = ctx.clone();
            ui.on_group_dialog_url_edited(move |text| {
                if let Some(ui) = ctx.ui.upgrade() {
                    let mut d = ui.get_group_dialog();
                    d.url_error = group_url_problem(text.as_str()).unwrap_or_default().into();
                    ui.set_group_dialog(d);
                }
            });
        }
        let connections_timer = slint::Timer::default();
        {
            let ctx = ctx.clone();
            connections_timer.start(
                slint::TimerMode::Repeated,
                std::time::Duration::from_secs(1),
                move || {
                    ctx.render_connections();
                    ctx.render_graph();
                    ctx.render_runtime_stats();
                    ctx.render_otp();
                    ctx.render_otp_codes();
                    ctx.render_auto_selector();
                    ctx.render_data_view();
                    ctx.render_warp_finder();
                    ctx.render_sub_card();
                    // `POST /v1/shutdown` / `/v1/restart` through the window's API.
                    let exit = ctx.api.borrow().as_ref().and_then(|a| a.exit_requested());
                    if let Some(restart) = exit {
                        ctx.restart.set(restart);
                        let _ = slint::quit_event_loop();
                    }
                },
            );
        }
        // `PeriodicRunner`: a poll every minute, the first shortly after launch.
        let periodic_timer = slint::Timer::default();
        {
            let ctx = ctx.clone();
            periodic_timer.start(
                slint::TimerMode::Repeated,
                std::time::Duration::from_secs(60),
                move || ctx.check_auto_update(),
            );
        }
        {
            let ctx = ctx.clone();
            slint::Timer::single_shot(std::time::Duration::from_secs(10), move || {
                ctx.check_auto_update()
            });
        }
        // `EditLock`s: what the window's open editors save back on OK, for the API served from the window.
        {
            let ctx = ctx.clone();
            crate::edit_locks::install_window(move || ctx.edit_snapshot());
        }
        let has_tray = ctx.tray.borrow().is_some();
        Ok(Self {
            engine,
            db_path,
            _connections_timer: connections_timer,
            _periodic_timer: periodic_timer,
            restart: ctx.restart.clone(),
            start_hidden,
            has_tray,
            api: ctx.api.clone(),
            ctx,
        })
    }

    /// `saveWindowState`, while the window still has its geometry.
    pub fn save_window_state(&self) {
        self.ctx.save_window_state();
    }

    /// `start_minimal`, when a tray can bring the window back.
    pub fn start_hidden(&self) -> bool {
        self.start_hidden
    }

    /// Whether the window can hide to a tray (`-tray` needs one).
    pub fn has_tray(&self) -> bool {
        self.has_tray
    }

    /// "Restart Program" ended the event loop.
    pub fn restart_requested(&self) -> bool {
        self.restart.get()
    }

    /// `persistSessionState`, then stops the profile and the core before the runtime goes away.
    pub async fn shutdown(&self) {
        // `prepare_exit`: the guard is not re-armed for the API port the stop below gives up.
        self.engine.kill_switch().note_exiting();
        let api = self.api.borrow_mut().take();
        if let Some(api) = api {
            api.stop().await;
        }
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
    /// The editors open in the window (`EditLock`): Settings for any settings dialog, Routes for the Routing
    /// Profiles list (all) or one routing profile's editor, a profile's editor or form, a group's dialog.
    fn edit_snapshot(&self) -> crate::edit_locks::Snapshot {
        use crate::edit_locks::Target;
        let mut open = Vec::new();
        let Some(ui) = self.ui.upgrade() else {
            return open;
        };
        if !ui.get_settings_title().is_empty() {
            open.push((Target::Settings, -1));
        }
        if ui.get_routes_open() {
            open.push((Target::Routes, -1));
        }
        if let Some(id) = route_editor::locked_route() {
            open.push((Target::Routes, id));
        }
        let Ok(v) = self.view.try_borrow() else {
            return open;
        };
        if let Some(e) = &v.editor {
            match e.target {
                EditTarget::Profile(id) => open.push((Target::Profile, id)),
                EditTarget::Route(id) => open.push((Target::Routes, id)),
                EditTarget::NewRoute => {}
            }
        }
        if let Some(f) = v.form.as_ref().filter(|f| f.profile_id >= 0) {
            open.push((Target::Profile, f.profile_id));
        }
        if let Some(g) = v.group_dialog.as_ref().filter(|g| g.group.id >= 0) {
            open.push((Target::Group, g.group.id));
        }
        open
    }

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
            ui.set_message(crate::i18n::tr(&text.into()).into());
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

    /// The one selected profile (`profiles_table`).
    fn current_profile(&self) -> Option<Profile> {
        self.single_selected()
    }

    fn reload_groups(&self) {
        if self
            .ui
            .upgrade()
            .is_some_and(|ui| ui.get_manage_groups_open())
        {
            self.render_manage_groups();
        }
        let Some(ui) = self.ui.upgrade() else { return };
        let groups = self
            .db()
            .and_then(|db| db.groups().ok())
            .unwrap_or_default();
        let settings = self
            .db()
            .map(|db| crate::assemble::settings(&db))
            .unwrap_or_default();
        let items: Vec<GroupItem> = groups
            .iter()
            .map(|g| GroupItem {
                name: g.name.as_str().into(),
                subscription: !g.url.is_empty(),
                tip: self.group_tip(g, &settings).into(),
            })
            .collect();
        ui.set_groups(ModelRc::new(VecModel::from(items)));
        ui.set_current_group(self.current_tab_after_reload(&groups));
        self.view.borrow_mut().groups = groups;
        self.group_shown();
    }

    /// `SubscriptionInfoCard::updateData` for the current group.
    fn render_sub_card(&self) {
        use crate::sub_card as sc;
        let Some(ui) = self.ui.upgrade() else { return };
        let group = self.current_gid().and_then(|gid| {
            self.view
                .borrow()
                .groups
                .iter()
                .find(|g| g.id == gid)
                .cloned()
        });
        let Some(group) = group.filter(sc::has_subscription) else {
            if ui.get_sub_card().visible {
                ui.set_sub_card(crate::SubCard::default());
            }
            return;
        };
        let Some(db) = self.db() else { return };
        let settings = crate::assemble::settings(&db);
        let s = &group.sub_info;
        let t = now();
        let tr = crate::i18n::tr;
        let pct = sc::percent_used(s);
        let (interval, source) = throne_sub::resolve_auto_update_plan(&group, &settings);
        let every =
            tr("Every %1").replace("%1", &crate::runtime_stats::humanize_duration(interval));
        let seen: Vec<String> = db
            .setting("sub_announce_seen")
            .ok()
            .flatten()
            .and_then(|v| serde_json::from_str(&v).ok())
            .unwrap_or_default();
        let hash = sc::announcement_hash(&sc::announcement_text(s));
        let card = crate::SubCard {
            visible: true,
            title: group.name.clone().into(),
            has_quota: s.has_quota,
            quota_progress: if s.total > 0 {
                (pct / 100.0) as f32
            } else {
                1.0
            },
            quota_danger: sc::is_expired(s, t) || (s.total > 0 && pct >= 90.0),
            quota_text: if s.total > 0 {
                format!(
                    "{} · {}%",
                    sc::quota_usage(s.upload + s.download, s.total),
                    pct as i64
                )
            } else {
                sc::quota_usage(s.upload + s.download, s.total)
            }
            .into(),
            expiry_text: sc::expiry_text(s.expire, t).into(),
            expiry_urgent: s.expire > 0 && sc::expiry_urgent(s.expire, t),
            expiry_tip: tr("Expires: %1")
                .replace("%1", &display_time(s.expire))
                .into(),
            interval_text: if interval > 0 {
                every.clone()
            } else {
                String::new()
            }
            .into(),
            interval_tip: if interval > 0 {
                std::iter::once(
                    tr("Auto-update: every %1")
                        .replace("%1", &crate::runtime_stats::humanize_duration(interval)),
                )
                .chain(sc::auto_update_source(source, s))
                .collect::<Vec<_>>()
                .join("\n")
            } else {
                String::new()
            }
            .into(),
            has_portal: sc::link_url(&s.web_url, false).is_some(),
            has_support: sc::link_url(&s.support_url, true).is_some(),
            announce_unseen: !hash.is_empty() && hash != sc::seen_hash(&seen, group.id),
        };
        if ui.get_sub_card() != card {
            ui.set_sub_card(card);
        }
    }

    /// `SubscriptionInfoCard::showDetails`: opening it marks the announcement seen.
    fn show_sub_details(&self) {
        use crate::sub_card as sc;
        let (Some(ui), Some(db)) = (self.ui.upgrade(), self.db()) else {
            return;
        };
        let group = self.current_gid().and_then(|gid| {
            self.view
                .borrow()
                .groups
                .iter()
                .find(|g| g.id == gid)
                .cloned()
        });
        let Some(group) = group.filter(sc::has_subscription) else {
            return;
        };
        let s = &group.sub_info;
        let (t, tr) = (now(), crate::i18n::tr);
        let announce = sc::announcement_text(s);
        let hash = sc::announcement_hash(&announce);
        if !hash.is_empty() {
            let seen: Vec<String> = db
                .setting("sub_announce_seen")
                .ok()
                .flatten()
                .and_then(|v| serde_json::from_str(&v).ok())
                .unwrap_or_default();
            if sc::seen_hash(&seen, group.id) != hash {
                let ids: Vec<i64> = db
                    .groups()
                    .unwrap_or_default()
                    .iter()
                    .map(|g| g.id)
                    .collect();
                let stored = sc::store_seen(&seen, group.id, &hash, &ids);
                let _ = db.set_setting(
                    "sub_announce_seen",
                    &serde_json::to_string(&stored).unwrap_or_default(),
                );
            }
        }
        let mut rows = Vec::new();
        let mut row = |label: String, text: String, danger: bool| {
            rows.push(crate::SubDetailRow {
                label: label.into(),
                text: text.into(),
                danger,
            });
        };
        if !s.title.is_empty() && s.title != group.name {
            row(tr("Provider"), s.title.clone(), false);
        }
        if s.has_quota {
            let used = sc::quota_size(s.upload + s.download);
            row(
                tr("Traffic"),
                if s.total > 0 {
                    tr("%1 of %2 used (%3%)")
                        .replacen("%1", &used, 1)
                        .replacen("%2", &sc::quota_size(s.total), 1)
                        .replacen("%3", &(sc::percent_used(s) as i64).to_string(), 1)
                } else {
                    tr("%1 used, no limit").replace("%1", &used)
                },
                false,
            );
        }
        if s.expire > 0 {
            let when = display_time(s.expire);
            if sc::is_expired(s, t) {
                row(tr("Expired"), when, true);
            } else {
                row(
                    tr("Expires"),
                    format!("{when} ({})", sc::expiry_text(s.expire, t)),
                    sc::expiry_urgent(s.expire, t),
                );
            }
        }
        if group.sub_last_update > 0 {
            row(
                tr("Last updated"),
                display_time(group.sub_last_update),
                false,
            );
        }
        let settings = crate::assemble::settings(&db);
        let (interval, source) = throne_sub::resolve_auto_update_plan(&group, &settings);
        if interval > 0 {
            let lines: Vec<String> = std::iter::once(
                tr("Every %1").replace("%1", &crate::runtime_stats::humanize_duration(interval)),
            )
            .chain(sc::auto_update_source(source, s))
            .collect();
            row(tr("Auto-update"), lines.join("\n"), false);
        }
        ui.set_sub_details_rows(ModelRc::new(VecModel::from(rows)));
        ui.set_sub_details_announcement(announce.into());
        ui.set_sub_details_website(sc::link_url(&s.web_url, false).is_some());
        ui.set_sub_details_support(sc::link_url(&s.support_url, true).is_some());
        ui.set_sub_details_title(group.name.clone().into());
        self.render_sub_card();
    }

    /// The current group's portal or support link in the browser.
    fn open_sub_link(&self, support: bool) {
        let group = self.current_gid().and_then(|gid| {
            self.view
                .borrow()
                .groups
                .iter()
                .find(|g| g.id == gid)
                .cloned()
        });
        let Some(g) = group else { return };
        let link = if support {
            crate::sub_card::link_url(&g.sub_info.support_url, true)
        } else {
            crate::sub_card::link_url(&g.sub_info.web_url, false)
        };
        if let Some(url) = link {
            let opener = if cfg!(windows) {
                "explorer"
            } else if cfg!(target_os = "macos") {
                "open"
            } else {
                "xdg-open"
            };
            let _ = std::process::Command::new(opener).arg(url).spawn();
        }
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
                    let mut text = format!(
                        "[{group}] {}",
                        throne_model::subscription::display_name(&p.outbound)
                    );
                    let detail = self.running_detail();
                    if !detail.is_empty() {
                        text += "\n";
                        text += &detail;
                    }
                    text
                }
                None => crate::i18n::tr("Not Running"),
            },
            _ => crate::i18n::tr("Not Running"),
        };
        if now() - self.view.borrow().last_test_time > 2 {
            ui.set_running_label(label.into());
        }
        self.select_status(&ui);
        let host = &settings.inbound_address;
        let mut address = if host.contains(':') {
            format!("[{host}]:{}", settings.inbound_socks_port)
        } else {
            format!("{host}:{}", settings.inbound_socks_port)
        };
        // On every interface: the LAN address other devices use, the wildcard in the tool tip.
        let mut tip = String::new();
        if !settings.disable_mixed_inbound && crate::lan::is_wildcard(host) {
            let lan = crate::lan::lan_address();
            if !lan.is_empty() {
                tip = format!("Listening on all interfaces ({address})");
                address = format!("{lan}:{}", settings.inbound_socks_port);
            }
        }
        ui.set_inbound_tip(tip.into());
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
        self.render_start_stop(&ui);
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
        ui.set_adblock(settings.adblock_enable);
        ui.set_exit_warp(settings.exit_through == "warp");
        self.render_routes();
        self.refresh_tray(db.as_ref(), &settings, running);
        self.refresh_window_icon(running);
    }

    /// `get_profile_to_start`: the one selected profile; with none selected the last target, the remembered
    /// profile, or the current group's first profile, each only while it exists; nothing with several.
    fn profile_to_start(&self) -> Option<i64> {
        match self.selected_ids().as_slice() {
            [id] => return Some(*id),
            [] => {}
            _ => return None,
        }
        let view = self.view.borrow();
        let db = self.db()?;
        let exists = |id: i64| id >= 0 && db.profile(id).ok().flatten().is_some();
        let last = self.last_target.load(std::sync::atomic::Ordering::Relaxed);
        let remembered = db.settings().map_or(-1, |s| s.remember_id);
        [last, remembered]
            .into_iter()
            .find(|id| exists(*id))
            .or_else(|| view.profiles.first().map(|p| p.id).filter(|id| exists(*id)))
    }

    /// `refreshTrayMenu`, `refresh_tray_tooltip` and the tray icon.
    fn refresh_tray(
        &self,
        db: Option<&Database>,
        settings: &throne_model::settings::Settings,
        running: Option<i64>,
    ) {
        let tray = self.tray.borrow();
        let Some(tray) = tray.as_ref() else {
            return;
        };
        let Some(db) = db else { return };
        let (tun, proxy) = (self.engine.tun(), self.engine.system_proxy());
        // As the Start/Stop button shows it: a held stop is Disconnecting.
        let busy = self.ui.upgrade().is_some_and(|ui| ui.get_busy());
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
        if self.selecting() {
            tooltip.push(format!("[{}]", crate::i18n::tr("Select")));
        }
        match (tun, proxy) {
            (true, false) => tooltip.push("[Tun]".to_owned()),
            (false, true) => tooltip.push("[System proxy]".to_owned()),
            (true, true) => tooltip.push("[Tun+System proxy]".to_owned()),
            _ => {}
        }
        tooltip.extend(crate::kill_switch::tray_line(
            settings.kill_switch,
            &self.engine.kill_switch().status(),
        ));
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
            let detail = self.running_detail();
            if !detail.is_empty() {
                tooltip.push(detail);
            }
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
            groups: {
                let mut source = self.picker_source(db, running);
                let cap = tray_picker_gui::TRAY_MAX_PAGES * crate::tray_picker::PER_PAGE;
                for g in &mut source.groups {
                    g.profiles.truncate(cap);
                }
                source.groups
            },
            running_profile: running_profile.as_ref().map(|p| {
                (
                    p.id,
                    p.gid,
                    throne_model::subscription::display_name(&p.outbound),
                )
            }),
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
            custom_icons: db.setting("use_custom_icons").ok().flatten().as_deref() == Some("true"),
            tooltip: tooltip.join("\n"),
        });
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

    fn start(&self, id: i64) {
        self.set_restart_reasons(Vec::new());
        let (engine, weak) = (self.engine.clone(), self.ui.clone());
        self.note_start_begins();
        self.slow_operation(std::time::Duration::from_secs(10));
        if let Some(ui) = self.ui.upgrade() {
            ui.set_busy(true);
            self.render_start_stop(&ui);
        }
        let (db_path, assets_dir) = (self.db_path.clone(), self.assets_dir.clone());
        self.rt.spawn(async move {
            crate::geo_assets::INTERACTIVE.store(id, std::sync::atomic::Ordering::SeqCst);
            let outcome = engine.start_interactive(id).await;
            crate::geo_assets::INTERACTIVE.store(-1, std::sync::atomic::Ordering::SeqCst);
            let ks = engine.kill_switch().state();
            // `HandleXrayGeoError` with a prompt.
            let geo = match &outcome {
                StartOutcome::GeoAssetsMissing(e) => crate::geo_assets::gui_prompt(
                    e,
                    &crate::geo_assets::context_name(&db_path, id),
                    &assets_dir,
                ),
                _ => None,
            };
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.set_busy(false);
                if let StartOutcome::GeoAssetsMissing(_) = outcome {
                    match geo {
                        Some(crate::geo_assets::Prompt::Warning(title, text)) => {
                            ui.set_message(format!("{title}\n\n{text}").into());
                        }
                        Some(crate::geo_assets::Prompt::Ask(title, text)) => {
                            ui.set_confirm_action("geo_download".into());
                            ui.set_confirm_text(format!("{title}\n\n{text}").into());
                        }
                        None => {}
                    }
                    ui.invoke_action("refresh_labels".into());
                    return;
                }
                // `killSwitchProblem` / `extraCoreNotPermitted` instead of the start failure.
                if let StartOutcome::KillSwitchInactive(_) | StartOutcome::ExtraCoreBlocked = outcome {
                    if outcome == StartOutcome::ExtraCoreBlocked
                        && !matches!(ks, throne_engine::killswitch::State::Failed)
                    {
                        ui.set_message(
                            format!(
                                "{}\n\n{}",
                                crate::i18n::tr("Kill switch"),
                                crate::i18n::tr("The kill switch could not be updated to allow this profile's extra core, so the profile was not started. See the log for details.")
                            )
                            .into(),
                        );
                    } else {
                        ui.invoke_action("kill_switch_problem".into());
                    }
                } else if let StartOutcome::TunFailed(e) = &outcome {
                    // `offerCoreReset`.
                    ui.invoke_action(format!("policy:core_reset:{e}").into());
                } else if let StartOutcome::StrictRouteUnavailable(e) = &outcome {
                    // `strictRouteUnavailable`.
                    ui.set_message(
                        format!(
                            "{}\n\n{}",
                            crate::i18n::tr("Strict routing unavailable"),
                            crate::i18n::tr("Windows could not enable strict routing. Open Tun Settings, disable Strict route, and start the profile again.\n\nDisabling Strict route may cause DNS leaks.\n\nError: %1").replace("%1", e)
                        )
                        .into(),
                    );
                } else if let StartOutcome::BuildFailed(why)
                | StartOutcome::StartFailed(why)
                | StartOutcome::Busy(why)
                | StartOutcome::CoreUnavailable(why) = &outcome
                    && !why.is_empty()
                {
                    // `startFailed`: the core's or the builder's error under 1.4.5's title; an IPC failure is in the log.
                    ui.set_message(
                        format!("{}\n\n{why}", crate::i18n::tr(outcome.title())).into(),
                    );
                }
                let started = u8::from(outcome == StartOutcome::Started);
                ui.invoke_action(format!("start_done:{started}").into());
            });
        });
    }

    fn stop(&self) {
        self.set_restart_reasons(Vec::new());
        // A start of this window's still running stops once it settles (`stopPending`).
        if self.hold_stop() {
            return;
        }
        let (engine, weak) = (self.engine.clone(), self.ui.clone());
        let db_path = self.db_path.clone();
        if self.rt.block_on(engine.running_profile()).is_some() {
            self.slow_operation(std::time::Duration::from_secs(5));
        }
        self.rt.spawn(async move {
            let refused = engine.stop_checked().await;
            crate::session::forget_resume_target(&db_path);
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.invoke_action("policy:slow_done".into());
                if let Some(e) = refused {
                    ui.invoke_action(format!("policy:stop_failed:{e}").into());
                }
                ui.invoke_action("refresh_labels".into());
            });
        });
    }

    fn set_tun(&self, on: bool) {
        let (engine, weak) = (self.engine.clone(), self.ui.clone());
        self.rt.spawn(async move {
            let r = engine.set_tun(on).await;
            let _ = weak.upgrade_in_event_loop(move |ui| {
                match r {
                    Err(TunError::NeedsPrivileges) => {
                        ui.set_tun(false);
                        ui.set_message(
                            "Tun mode needs the core to run with privileges. Grant them once with `Throne --grant-core` (it asks for your password), then restart Throne."
                                .into(),
                        );
                    }
                    // `PostNotice(Warning, "Tun mode", reason)`: another Tun owner (a background Throne), or a core
                    // that cannot use Tun whatever is granted; the engine logged it.
                    Err(TunError::Conflict(why) | TunError::Unusable(why)) => {
                        ui.set_tun(false);
                        ui.set_message(format!("{}\n\n{why}", crate::i18n::tr("Tun mode")).into());
                    }
                    Ok(_) => ui.invoke_action(format!("remember_mode:tun_mode_enabled:{on}").into()),
                }
                ui.invoke_action("refresh_labels".into());
            });
        });
    }

    fn import_text(&self, text: &str) {
        if self.import_intercept(text) {
            return;
        }
        self.import_parsed(text);
    }

    /// The text's profiles into the current group, without the deep-link and URL questions.
    fn import_parsed(&self, text: &str) {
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

    /// A subscription refresh on a blocking thread; `surface` is where it shows what it did.
    fn refresh_groups(&self, gids: Vec<i64>, surface: crate::subpost::Surface) {
        let (db_path, data_dir, weak) =
            (self.db_path.clone(), self.data_dir.clone(), self.ui.clone());
        let running = self.rt.block_on(self.engine.running_profile());
        let (engine, rt) = (self.engine.clone(), self.rt.clone());
        self.rt.spawn_blocking(move || {
            let validator = crate::subpost::validator(engine.clone(), db_path.clone());
            for gid in gids {
                let Ok(mut db) = Database::open(&db_path) else {
                    return;
                };
                let settings = crate::assemble::settings(&db);
                let ctx = throne_sub::Context {
                    settings: &settings,
                    config_dir: &data_dir,
                    request: crate::net::request_state(),
                    running_profile: running,
                    allow_stopping_active_profile: db
                        .setting("allow_stopping_active_profile")
                        .ok()
                        .flatten()
                        .is_some_and(|v| v == "true"),
                    now: now(),
                    validator: Some(&validator),
                    country_tester: true,
                };
                let before = crate::autoselector::snapshot_group(&db, gid);
                move_group::set_refreshing(gid, true);
                let mut outcome = throne_sub::refresh(&mut db, &ctx, gid);
                move_group::set_refreshing(gid, false);
                let editing =
                    outcome.routing.is_some() && crate::subpost::routes_being_edited(&weak);
                let routing = crate::routes_remote::import_subscription_route(
                    &db,
                    &db_path,
                    &mut outcome,
                    running,
                    editing,
                );
                if outcome.ok()
                    && let Some(id) = crate::autoselector::after_refresh(&db, gid, &before, running)
                {
                    let engine = engine.clone();
                    rt.spawn(async move { engine.start(id).await });
                }
                // `allow_stopping_active_profile`: the deleted or replaced running profile stops, and its
                // successor starts from idle (`subscriptionReplacedRunning`).
                if outcome.stopped_running {
                    let (engine, successor) = (engine.clone(), outcome.successor);
                    rt.spawn(async move {
                        engine.stop().await;
                        if let Some(id) = successor
                            && engine.state() == throne_engine::ConnectionState::Idle
                        {
                            let _ = engine.start(id).await;
                        }
                    });
                }
                let mut lines = outcome.log.clone();
                if !outcome.ok() {
                    lines.push(format!("[ERROR] {}", outcome.error));
                }
                let popup =
                    crate::subpost::popup(&outcome, surface, settings.sub_show_change_popup);
                if outcome.ok() && !outcome.post.is_empty() {
                    let weak = weak.clone();
                    rt.spawn(crate::subpost::run(
                        engine.clone(),
                        db_path.clone(),
                        gid,
                        std::mem::take(&mut outcome.post),
                        move |lines| {
                            let _ = weak.upgrade_in_event_loop(move |ui| {
                                for l in lines {
                                    push_log(&ui, l);
                                }
                                ui.invoke_action("reload_profiles".into());
                            });
                        },
                    ));
                }
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    for l in lines {
                        push_log(&ui, l);
                    }
                    ui.invoke_action("reload_groups".into());
                    if routing {
                        ui.invoke_action("rshare:restart".into());
                    }
                    if let Some((title, text)) = popup {
                        crate::subpost::show_popup(&ui, &title, &text);
                    }
                });
            }
        });
    }

    fn url_test(&self, ids: Vec<i64>) {
        let ctl = self.begin_test(crate::data_view::TestKind::Url, ids.len());
        self.reveal_test_column(crate::data_view::TestKind::Url, &ids);
        let (engine, db_path, weak) = (self.engine.clone(), self.db_path.clone(), self.ui.clone());
        self.rt.spawn(async move {
            let result =
                crate::testrunner::url_test_cancellable(&engine, &db_path, &ids, &ctl).await;
            // Groups with "Auto clear unavailable profiles" lose the ones the test found unavailable.
            let clearable: Vec<i64> = match (&result, Database::open(&db_path)) {
                (Ok(_), Ok(db)) => {
                    let groups = db.groups().unwrap_or_default();
                    let profiles = db.all_profiles().unwrap_or_default();
                    ids.iter()
                        .copied()
                        .filter(|id| {
                            profiles.iter().find(|p| p.id == *id).is_some_and(|p| {
                                groups
                                    .iter()
                                    .any(|g| g.id == p.gid && g.auto_clear_unavailable)
                            })
                        })
                        .collect()
                }
                _ => Vec::new(),
            };
            let inconclusive: Vec<String> = match &result {
                Ok(results) => results
                    .iter()
                    .filter(|(_, r)| *r == crate::testrunner::UrlResult::Inconclusive)
                    .map(|(id, _)| id.to_string())
                    .collect(),
                Err(_) => Vec::new(),
            };
            let _ = weak.upgrade_in_event_loop(move |ui| {
                match result {
                    Ok(_) => {
                        if !inconclusive.is_empty() {
                            push_log(&ui, policy::inconclusive_text(inconclusive.len()));
                            ui.invoke_action(
                                format!("policy:inconclusive:{}", inconclusive.join(",")).into(),
                            );
                        }
                        if !clearable.is_empty() {
                            push_log(
                                &ui,
                                "URL test finished, clearing unavailable profiles...".into(),
                            );
                            ui.invoke_action(
                                format!(
                                    "remove_unavailable:{}",
                                    clearable
                                        .iter()
                                        .map(i64::to_string)
                                        .collect::<Vec<_>>()
                                        .join(",")
                                )
                                .into(),
                            );
                        }
                        push_log(&ui, "URL test finished!".into())
                    }
                    Err(e) => push_log(&ui, format!("[ERROR] URL test failed: {e}")),
                }
                ui.invoke_action("tests_done".into());
                ui.invoke_action("reload_profiles".into());
            });
        });
    }

    /// `runSpeedTests`: download/upload speed of `ids`.
    fn speed_test(&self, ids: Vec<i64>) {
        let ctl = self.begin_test(crate::data_view::TestKind::Speed, ids.len());
        self.reveal_test_column(crate::data_view::TestKind::Speed, &ids);
        let (engine, db_path, weak) = (self.engine.clone(), self.db_path.clone(), self.ui.clone());
        self.rt.spawn(async move {
            let result =
                crate::testrunner::speed_test_cancellable(&engine, &db_path, &ids, &ctl).await;
            let _ = weak.upgrade_in_event_loop(move |ui| {
                match result {
                    Ok(_) => push_log(&ui, "Speed test finished!".into()),
                    Err(e) => push_log(&ui, format!("[ERROR] Speed test failed: {e}")),
                }
                ui.invoke_action("tests_done".into());
                ui.invoke_action("reload_profiles".into());
            });
        });
    }

    /// `runServiceChecks`: which services `ids` reach.
    fn service_check(&self, ids: Vec<i64>) {
        let ctl = self.begin_test(crate::data_view::TestKind::Service, ids.len());
        self.reveal_test_column(crate::data_view::TestKind::Service, &ids);
        let (engine, db_path, weak) = (self.engine.clone(), self.db_path.clone(), self.ui.clone());
        self.rt.spawn(async move {
            let result =
                crate::services::service_test_cancellable(&engine, &db_path, &ids, &ctl).await;
            let _ = weak.upgrade_in_event_loop(move |ui| {
                match result {
                    Ok(_) => push_log(&ui, "Service check finished!".into()),
                    Err(e) => push_log(&ui, format!("[ERROR] {e}")),
                }
                ui.invoke_action("tests_done".into());
                ui.invoke_action("reload_profiles".into());
            });
        });
    }

    /// `runIpTests`: exit IP and country of `ids`.
    fn ip_test(&self, ids: Vec<i64>) {
        let ctl = self.begin_test(crate::data_view::TestKind::Ip, ids.len());
        self.reveal_test_column(crate::data_view::TestKind::Ip, &ids);
        let (engine, db_path, weak) = (self.engine.clone(), self.db_path.clone(), self.ui.clone());
        self.rt.spawn(async move {
            let result =
                crate::testrunner::ip_test_cancellable(&engine, &db_path, &ids, &ctl).await;
            let _ = weak.upgrade_in_event_loop(move |ui| {
                match result {
                    Ok(_) => push_log(&ui, "Exit IP test finished!".into()),
                    Err(e) => push_log(&ui, format!("[ERROR] Exit IP test failed: {e}")),
                }
                ui.invoke_action("tests_done".into());
                ui.invoke_action("reload_profiles".into());
            });
        });
    }

    fn prompt_accepted(&self, kind: &str, a: &str, _b: &str) {
        match kind {
            "new_profile" => self.import_text(a),
            "import_route" => self.import_route_text(a),
            // `importFromFiles`, one path a line.
            "import_file" => {
                let paths: Vec<PathBuf> = a
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(PathBuf::from)
                    .collect();
                self.import_from_files(&paths);
            }
            _ => {}
        }
    }

    /// `DialogEditGroup`'s constructor: the lists, then the group's values.
    fn open_group_dialog(&self, group: Group, as_subscription: bool) {
        self.view.borrow_mut().pending_move = None;
        let (Some(ui), Some(db)) = (self.ui.upgrade(), self.db()) else {
            return;
        };
        let groups = db.groups().unwrap_or_default();
        let profiles = db.all_profiles().unwrap_or_default();
        let name_of = |id: i64| -> String {
            match profiles.iter().find(|p| p.id == id) {
                Some(p) => match groups.iter().find(|g| g.id == p.gid) {
                    Some(g) => format!("[{}] {}", g.name, p.name()),
                    None => "INVALID".into(),
                },
                None => format!("Missing profile (#{id})"),
            }
        };
        // An auto selector moves server on its own, so it cannot hold a fixed front/landing slot.
        let mut proxy_names = vec![("None".to_owned(), -1)];
        // A stored id of a deleted profile stays listed, so OK keeps it.
        for id in [group.front_proxy_id, group.landing_proxy_id] {
            if id >= 0 && !profiles.iter().any(|p| p.id == id) {
                proxy_names.push((name_of(id), id));
            }
        }
        for g in &groups {
            for id in &g.profile_order {
                let Some(p) = profiles.iter().find(|p| p.id == *id && p.gid == g.id) else {
                    continue;
                };
                if p.profile_type != "autoselector" {
                    proxy_names.push((format!("[{}] {}", g.name, p.name()), p.id));
                }
            }
        }
        let shown = |id: i64| {
            if id < 0 {
                "None".to_owned()
            } else {
                name_of(id)
            }
        };
        let (front, landing) = (shown(group.front_proxy_id), shown(group.landing_proxy_id));
        self.completion_group_proxies(proxy_names.iter().map(|(n, _)| n.clone()).collect());
        let settings = crate::assemble::settings(&db);
        let summaries = db.route_summaries().unwrap_or_default();
        let global = summaries.iter().find(|r| r.id == settings.current_route_id);
        let mut route_ids = vec![-1];
        let mut routes = vec![SharedString::from(match global {
            Some(r) => format!("Global ({})", r.name),
            None => "Global".into(),
        })];
        for r in &summaries {
            route_ids.push(r.id);
            let owned = group.id >= 0 && r.source_gid == group.id;
            routes.push(
                if owned {
                    format!("{} (from this subscription)", r.name)
                } else {
                    r.name.clone()
                }
                .into(),
            );
        }
        // A dangling id builds with the global routing profile, so it shows as Global.
        let route = route_ids
            .iter()
            .position(|x| *x == group.route_id)
            .unwrap_or(0) as i32;
        let editing = group.id >= 0;
        let kind = i32::from(!group.url.is_empty() || as_subscription);
        ui.set_group_dialog(GroupDialogData {
            editing,
            show_share: editing && !group.profile_order.is_empty(),
            name: group.name.clone().into(),
            r#type: kind,
            url: group.url.clone().into(),
            // `form->markAll()`: an empty subscription URL shows its problem at once.
            url_error: if kind == 1 {
                group_url_problem(&group.url).unwrap_or_default().into()
            } else {
                SharedString::new()
            },
            front: front.clone().into(),
            front_error: SharedString::new(),
            landing: landing.clone().into(),
            landing_error: SharedString::new(),
            routes: ModelRc::new(VecModel::from(routes)),
            route,
            auto_clear: group.auto_clear_unavailable,
            skip_update: group.skip_auto_update,
            import_route: group.import_sub_route,
        });
        self.view.borrow_mut().group_dialog = Some(GroupDialogState {
            front_loaded: (front, group.front_proxy_id),
            landing_loaded: (landing, group.landing_proxy_id),
            group,
            proxy_names,
            route_ids,
        });
        ui.set_group_dialog_open(true);
    }

    /// `DialogEditGroup::accept`, then `GroupService::Add` or `Save`.
    fn group_dialog_accepted(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let mut d = ui.get_group_dialog();
        let subscription = d.r#type == 1;
        let proxies = {
            let view = self.view.borrow();
            let Some(state) = view.group_dialog.as_ref() else {
                return;
            };
            let resolve = |text: &str, (loaded, id): &(String, i64)| {
                crate::completer::resolve_proxy(text, loaded, *id, &state.proxy_names)
            };
            (
                resolve(&d.front, &state.front_loaded),
                resolve(&d.landing, &state.landing_loaded),
            )
        };
        let url_problem = subscription.then(|| group_url_problem(&d.url)).flatten();
        let (Ok(front), Ok(landing), None) = (&proxies.0, &proxies.1, &url_problem) else {
            d.url_error = url_problem.unwrap_or_default().into();
            d.front_error = proxies.0.err().unwrap_or_default().into();
            d.landing_error = proxies.1.err().unwrap_or_default().into();
            ui.set_group_dialog(d);
            return;
        };
        let (front, landing) = (*front, *landing);
        let Some(state) = self.view.borrow_mut().group_dialog.take() else {
            return;
        };
        ui.set_group_dialog_open(false);
        let Some(db) = self.db() else { return };
        let mut g = state.group;
        // A basic group keeps no URL, even one typed before switching the type back.
        let url = if subscription {
            d.url.trim().to_owned()
        } else {
            String::new()
        };
        if g.url != url {
            g.sub_info = Default::default();
            g.sub_last_update = 0;
            g.info.clear();
        }
        g.name = d.name.trim().to_owned();
        g.auto_clear_unavailable = d.auto_clear;
        g.url = url;
        g.skip_auto_update = d.skip_update;
        let route_id = state.route_ids.get(d.route as usize).copied().unwrap_or(-1);
        // A changed routing profile for the running profile's group needs a restart.
        let resolve = |id: i64| {
            if id < 0 {
                crate::assemble::settings(&db).current_route_id
            } else {
                id
            }
        };
        let running = self.rt.block_on(self.engine.running_profile());
        let running_gid = running
            .and_then(|id| db.profile(id).ok().flatten())
            .map(|p| p.gid);
        let mut restart =
            g.id >= 0 && running_gid == Some(g.id) && resolve(route_id) != resolve(g.route_id);
        // `editGroupRunningProfileInherits`: a changed Server Address restarts a running member that inherits it
        // (the started profile, or a hop of the started chain).
        if g.id >= 0
            && let Some(run) = running
            && db
                .group(g.id)
                .ok()
                .flatten()
                .is_some_and(|s| s.endpoint != g.endpoint)
        {
            let hops = (db.profile(run).ok().flatten())
                .filter(|p| p.profile_type == "chain")
                .map(|p| throne_config::chain_list(&p.outbound))
                .unwrap_or_default();
            restart |= (g.profile_order.iter())
                .filter(|id| **id == run || hops.contains(id))
                .filter_map(|id| db.profile(*id).ok().flatten())
                .any(|p| p.endpoint.mode == throne_model::endpoint::EndpointMode::Inherit);
        }
        g.route_id = route_id;
        g.import_sub_route = !g.url.is_empty() && d.import_route;
        // Written only when changed from the loaded value (a profile deleted meanwhile cleared it).
        if front != state.front_loaded.1 {
            g.front_proxy_id = front;
        }
        if landing != state.landing_loaded.1 {
            g.landing_proxy_id = landing;
        }
        let created = g.id < 0;
        let saved = if created {
            db.add_group(&g.name, &g.url).and_then(|id| {
                g.id = id;
                db.save_group_settings(&g)
            })
        } else {
            db.save_group_settings(&g)
        };
        if created && saved.is_ok() {
            self.finish_pending_move(g.id);
        }
        match saved {
            Ok(()) if restart => self.set_restart_reasons(vec!["Group"]),
            Ok(()) => {}
            Err(throne_db::DbError::NoSuchGroup(_)) => {
                self.message("This group was deleted while you were editing it.")
            }
            Err(e) => self.log(e.to_string()),
        }
        self.reload_groups();
    }

    fn group_dialog_button(&self, which: &str) {
        // The Front or Landing Proxy typed: its problem (`proxyRule`).
        if let Some(rest) = which.strip_prefix("proxy:") {
            let (field, text) = rest.split_once(':').unwrap_or((rest, ""));
            let Some(ui) = self.ui.upgrade() else { return };
            let problem = {
                let view = self.view.borrow();
                let Some(state) = view.group_dialog.as_ref() else {
                    return;
                };
                let (loaded, id) = if field == "front" {
                    &state.front_loaded
                } else {
                    &state.landing_loaded
                };
                crate::completer::resolve_proxy(text, loaded, *id, &state.proxy_names)
                    .err()
                    .unwrap_or_default()
            };
            let mut d = ui.get_group_dialog();
            let slot = if field == "front" {
                &mut d.front_error
            } else {
                &mut d.landing_error
            };
            if slot.as_str() != problem {
                *slot = problem.into();
                ui.set_group_dialog(d);
            }
            return;
        }
        let profiles = {
            let view = self.view.borrow();
            let Some(state) = view.group_dialog.as_ref() else {
                return;
            };
            if which == "advanced" {
                drop(view);
                return self.open_group_advanced();
            }
            let gid = state.group.id;
            drop(view);
            self.db()
                .and_then(|db| db.profiles_in_group(gid).ok())
                .unwrap_or_default()
        };
        let links: Vec<String> = profiles
            .iter()
            .map(|p| match which {
                "copy_links" => throne_model::export_link(&p.outbound)
                    .unwrap_or_else(|| throne_model::export_json_link(&p.outbound)),
                _ => throne_model::export_json_link(&p.outbound),
            })
            .collect();
        match arboard::Clipboard::new().and_then(|mut c| c.set_text(links.join("\n"))) {
            Ok(()) => self.message("Copied"),
            Err(e) => self.message(format!("Could not set the clipboard: {e}")),
        }
    }

    /// `IsUnavailable` among `profiles`, minus the running one (`BatchDeleteProfiles` keeps the resume target).
    fn unavailable(&self, profiles: &[Profile]) -> Vec<i64> {
        let running = self.rt.block_on(self.engine.running_profile());
        profiles
            .iter()
            .filter(|p| {
                p.latency < 0 && p.latency != -2 && p.latency != -3 && Some(p.id) != running
            })
            .map(|p| p.id)
            .collect()
    }

    /// `DialogBasicSettings`: every field loaded from the settings table.
    fn open_settings(&self, dialog: crate::settings_dialog::Dialog) {
        let Some(db) = self.db() else { return };
        // The hotkeys let go while their keys are recorded.
        if dialog == crate::settings_dialog::Dialog::Integration {
            self.register_hotkeys(true);
        }
        let fields = dialog.fields();
        let loaded = crate::settings_dialog::load(&db, &fields);
        self.view.borrow_mut().settings = Some(SettingsState {
            dialog,
            values: loaded.clone(),
            loaded,
            fields,
            tab: 0,
            row_fields: Vec::new(),
            rows: Rc::new(VecModel::default()),
            parent: None,
        });
        if let Some(ui) = self.ui.upgrade() {
            ui.set_settings_tabs(ModelRc::new(VecModel::from(
                dialog
                    .tabs()
                    .iter()
                    .map(|t| SharedString::from(crate::i18n::tr(t)))
                    .collect::<Vec<_>>(),
            )));
            ui.set_settings_title(crate::i18n::tr(dialog.title()).into());
        }
        if dialog == crate::settings_dialog::Dialog::Basic {
            self.load_service_list();
        }
        self.settings_tab(0);
        self.settings_opened();
    }

    /// The API ports saved in Integration Settings, which the dialog's ports must not take.
    fn saved_ports(&self) -> Vec<(i64, &'static str)> {
        let Some(db) = self.db() else {
            return Vec::new();
        };
        let int = |k: &str| {
            db.setting(k)
                .ok()
                .flatten()
                .and_then(|v| v.trim().parse::<i64>().ok())
        };
        let on = |k: &str| db.setting(k).ok().flatten().as_deref() == Some("true");
        let mut taken = Vec::new();
        let integration = self.view.borrow().settings.as_ref().map(|s| s.dialog)
            == Some(crate::settings_dialog::Dialog::Integration);
        if integration {
            // Integration Settings checks against the ports Basic Settings owns.
            if !on("disable_mixed_inbound") && !on("random_inbound_port") {
                taken.push((int("inbound_socks_port").unwrap_or(2080), "Mixed inbound"));
            }
            taken.push((int("core_dns_in_port").unwrap_or(5533), "DNS server"));
            return taken;
        }
        if let Some(p) = int("core_box_clash_api").filter(|p| *p > 0) {
            taken.push((p, "Clash API"));
        }
        if let Some(p) = int("core_box_api_port").filter(|p| *p > 0) {
            taken.push((p, "sing-box API"));
        }
        if on("remote_api_enable") {
            taken.push((int("remote_api_port").unwrap_or(9095), "Throne API"));
        }
        taken
    }

    fn settings_row(
        f: &crate::settings_dialog::Field,
        value: &str,
        error: Option<String>,
        warning: Option<String>,
    ) -> SettingRow {
        use crate::settings_dialog::Kind;
        let (kind, options, index) = match f.kind {
            Kind::Check => (1, Vec::new(), 0),
            Kind::Text(_) => (2, Vec::new(), 0),
            Kind::Lines(_) => (4, Vec::new(), 0),
            Kind::ServiceChecks => (5, Vec::new(), 0),
            Kind::GeoUrl { .. } => (7, Vec::new(), 0),
            Kind::KeySeq { .. } => (6, Vec::new(), 0),
            Kind::DnsServers { .. } => (9, Vec::new(), 0),
            Kind::Status(_) => (10, Vec::new(), 0),
            Kind::Choice(shown, stored) => {
                let index = match stored {
                    Some(stored) => stored.iter().position(|s| *s == value).unwrap_or(0),
                    None => value.parse().unwrap_or(0),
                };
                (
                    3,
                    shown
                        .iter()
                        .map(|s| SharedString::from(crate::i18n::tr(s)))
                        .collect(),
                    index as i32,
                )
            }
        };
        let mut row = SettingRow {
            kind,
            label: crate::i18n::tr(f.label).into(),
            text: value.into(),
            checked: value == "true",
            options: ModelRc::new(VecModel::from(options)),
            index,
            error: error.unwrap_or_default().into(),
            warning: warning.unwrap_or_default().into(),
            tip: crate::i18n::tr(f.tip).into(),
            enabled: true,
            ..Default::default()
        };
        if matches!(f.kind, Kind::ServiceChecks) {
            services_gui::fill_selector(&mut row, value);
        }
        // `custom_inbound_edit`: an Edit button opening the JSON editor.
        if f.key == "custom_inbound" {
            row.kind = 8;
        }
        row.placeholder = crate::i18n::tr(crate::settings_dialog::placeholder(f.key)).into();
        // An editable combo box with presets (`vpn_mtu`).
        let presets = crate::settings_dialog::presets(f.key);
        if !presets.is_empty() {
            row.kind = 7;
            row.options = ModelRc::new(VecModel::from(
                presets
                    .iter()
                    .map(|p| SharedString::from(*p))
                    .collect::<Vec<_>>(),
            ));
        }
        row
    }

    /// Shows one tab: its section headers and fields.
    fn settings_tab(&self, tab: usize) {
        let saved = self.saved_ports();
        let deco = self.settings_deco();
        let mut view = self.view.borrow_mut();
        let Some(st) = view.settings.as_mut() else {
            return;
        };
        let Some(name) = st.dialog.tabs().get(tab) else {
            return;
        };
        st.tab = tab;
        let problems = crate::settings_dialog::problems(&st.fields, &st.values, &saved);
        let warnings = crate::settings_dialog::warnings(&st.fields, &st.values);
        let enabled = crate::settings_states::enabled(&st.fields, &st.values);
        let visible = crate::settings_states::visible(&st.fields, &st.values);
        let (mut rows, mut row_fields, mut section) = (Vec::new(), Vec::new(), "");
        for (i, f) in (st.fields.iter().enumerate()).filter(|(i, f)| f.tab == *name && visible[*i])
        {
            if f.section != section {
                section = f.section;
                rows.push(SettingRow {
                    kind: 0,
                    label: crate::i18n::tr(section).into(),
                    tip: crate::i18n::tr(crate::settings_dialog::section_tip(st.dialog, section))
                        .into(),
                    ..Default::default()
                });
                row_fields.push(None);
            }
            let mut row =
                Self::settings_row(f, &st.values[i], problems[i].clone(), warnings[i].clone());
            // A text box under a header of the same name needs no label of its own.
            if matches!(f.kind, crate::settings_dialog::Kind::Lines(_)) && f.label == f.section {
                row.label = SharedString::new();
            }
            if let crate::settings_dialog::Kind::GeoUrl {
                geoip, history_key, ..
            } = f.kind
            {
                geo_history::fill(&self.db_path, &mut row, geoip, history_key);
            }
            settings_gui::decorate(&deco, st, &enabled, i, &mut row);
            rows.push(row);
            row_fields.push(Some(i));
        }
        st.rows = Rc::new(VecModel::from(rows));
        st.row_fields = row_fields;
        // The Core tab's Download buttons beside the geo URLs.
        let extra: Vec<SharedString> = match (st.dialog, *name) {
            (crate::settings_dialog::Dialog::Basic, "Core") => {
                vec!["Download geoip.dat".into(), "Download geosite.dat".into()]
            }
            (crate::settings_dialog::Dialog::Tun, _) => vec![
                "Restore default addresses".into(),
                "Restore default ranges".into(),
                "Restart core".into(),
            ],
            // The DNS Object editor's Format and Document.
            (crate::settings_dialog::Dialog::Routing, "DNS") => {
                vec!["Format".into(), "Document".into()]
            }
            // `api_key_copy`, `api_key_regenerate`, `api_copy_env`.
            (crate::settings_dialog::Dialog::Integration, "Throne API") => vec![
                "Copy key".into(),
                "Regenerate key".into(),
                "Copy for scripts".into(),
            ],
            _ => Vec::new(),
        };
        let model = ModelRc::from(st.rows.clone());
        drop(view);
        if let Some(ui) = self.ui.upgrade() {
            ui.set_settings_tab(tab as i32);
            ui.set_settings_rows(model);
            ui.set_settings_extra_buttons(ModelRc::new(VecModel::from(extra)));
        }
    }

    /// The open settings dialog's value of `key` as typed (its default when empty).
    fn settings_value(&self, key: &str) -> Option<String> {
        let view = self.view.borrow();
        let st = view.settings.as_ref()?;
        let i = st.fields.iter().position(|f| f.key == key)?;
        let v = st.values[i].trim();
        Some(if v.is_empty() {
            st.fields[i].default.to_owned()
        } else {
            v.to_owned()
        })
    }

    /// The shown row of `key`'s field.
    fn settings_row_of(&self, key: &str) -> Option<usize> {
        let view = self.view.borrow();
        let st = view.settings.as_ref()?;
        let f = st.fields.iter().position(|f| f.key == key)?;
        st.row_fields.iter().position(|r| *r == Some(f))
    }

    /// `QApplication::clipboard()->setText`.
    fn copy_text(&self, text: &str) {
        if let Err(e) = arboard::Clipboard::new().and_then(|mut c| c.set_text(text.to_owned())) {
            self.message(format!("Could not set the clipboard: {e}"));
        }
    }

    /// A field changed: its value, then every shown row's problem (rules depend on other fields).
    fn settings_set(&self, row: usize, value: String) {
        let saved = self.saved_ports();
        let mut view = self.view.borrow_mut();
        let Some(st) = view.settings.as_mut() else {
            return;
        };
        let Some(Some(field)) = st.row_fields.get(row).copied() else {
            return;
        };
        st.values[field] = value;
        let problems = crate::settings_dialog::problems(&st.fields, &st.values, &saved);
        let warnings = crate::settings_dialog::warnings(&st.fields, &st.values);
        for (r, f) in st.row_fields.iter().enumerate() {
            let Some(f) = *f else { continue };
            let Some(mut data) = st.rows.row_data(r) else {
                continue;
            };
            let error: SharedString = problems[f].clone().unwrap_or_default().into();
            let warning: SharedString = warnings[f].clone().unwrap_or_default().into();
            if r == row || data.error != error || data.warning != warning {
                data.error = error;
                data.warning = warning;
                if r == row {
                    data.text = st.values[f].as_str().into();
                    data.checked = st.values[f] == "true";
                }
                st.rows.set_row_data(r, data);
            }
        }
        drop(view);
        self.settings_refresh(field);
    }

    fn settings_choose(&self, row: usize, choice: usize) {
        let value = {
            let view = self.view.borrow();
            let Some(st) = view.settings.as_ref() else {
                return;
            };
            let Some(Some(field)) = st.row_fields.get(row).copied() else {
                return;
            };
            match st.fields[field].kind {
                crate::settings_dialog::Kind::Choice(_, Some(stored)) => {
                    stored.get(choice).copied().unwrap_or_default().to_owned()
                }
                _ => choice.to_string(),
            }
        };
        self.settings_set(row, value);
    }

    /// `accept`: validated, then only the changed keys written (`SettingsService::ApplyEdit`).
    fn settings_accepted(&self) {
        if self.settings_sub_accepted() {
            return;
        }
        let saved = self.saved_ports();
        let (first_bad, changed, restart) = {
            let view = self.view.borrow();
            let Some(st) = view.settings.as_ref() else {
                return;
            };
            let problems = crate::settings_dialog::problems(&st.fields, &st.values, &saved);
            let tabs = st.dialog.tabs();
            let first_bad = problems.iter().position(Option::is_some).map(|i| {
                tabs.iter()
                    .position(|t| *t == st.fields[i].tab)
                    .unwrap_or(0)
            });
            // By key: a list whose switch is off is left out of `stored` and stays as it was.
            let before: std::collections::HashMap<_, _> =
                crate::settings_dialog::stored(&st.fields, &st.loaded)
                    .into_iter()
                    .collect();
            let changed: Vec<(&'static str, String)> =
                crate::settings_dialog::stored(&st.fields, &st.values)
                    .into_iter()
                    .filter(|(k, v)| before.get(k) != Some(v))
                    .collect();
            let restart = changed
                .iter()
                .any(|(k, _)| st.fields.iter().any(|f| f.key == *k && f.restart));
            (first_bad, changed, restart)
        };
        if let Some(index) = first_bad {
            self.settings_tab(index);
            return;
        }
        if let Some(ui) = self.ui.upgrade() {
            ui.set_settings_title("".into());
        }
        let dialog = self.view.borrow_mut().settings.take().map(|st| st.dialog);
        let integration = dialog == Some(crate::settings_dialog::Dialog::Integration);
        let Some(db) = self.db() else { return };
        let changed = self.settings_effects_before(dialog, changed);
        for (key, value) in &changed {
            if let Err(e) = throne_db::health::notify("set_setting", db.set_setting(key, value)) {
                self.message(format!("Could not save {key}: {e}"));
                return;
            }
        }
        if integration {
            let failures = self.register_hotkeys(false);
            let supported = self
                .view
                .borrow()
                .hotkeys
                .as_ref()
                .is_some_and(|h| h.supported());
            if !failures.is_empty() && supported {
                self.message(format!(
                    "Hotkey\n\nThese global hotkeys could not be registered:\n\n{}",
                    failures.join("\n")
                ));
            }
        }
        set_max_log_lines(&db);
        // `RemoteApi::Server::applyConfig` on any change of the API's settings.
        if changed.iter().any(|(k, _)| {
            matches!(
                *k,
                "theme" | "font" | "font_size" | "log_font_family" | "log_font_size"
            )
        }) {
            self.apply_theme();
        }
        if changed.iter().any(|(k, _)| k.starts_with("remote_api_")) {
            self.restart_api();
        }
        // `SettingsSchema::KillSwitch`.
        if changed
            .iter()
            .any(|(k, _)| throne_engine::killswitch::SETTING_KEYS.contains(k))
        {
            self.engine.kill_switch().apply();
        }
        self.settings_effects(dialog, &changed, restart);
        self.refresh_labels();
    }

    /// `RegisterHotkey`: the saved global hotkeys, or none (`unregister`); the ones that failed, each logged.
    fn register_hotkeys(&self, unregister: bool) -> Vec<String> {
        let db = if unregister { None } else { self.db() };
        let stored = |key: &str| {
            db.as_ref()
                .and_then(|db| db.setting(key).ok().flatten())
                .unwrap_or_default()
        };
        let mut view = self.view.borrow_mut();
        let hotkeys = view
            .hotkeys
            .get_or_insert_with(|| crate::hotkeys::Hotkeys::new(self.ui.clone()));
        let failures = hotkeys.set(&stored);
        drop(view);
        for line in &failures {
            self.log(format!("Global hotkey not registered: {line}"));
        }
        failures
    }

    /// Deletes profiles, logging the groups that lose a front or landing proxy.
    fn delete_profiles(&self, db: &mut Database, ids: &[i64]) {
        if let Err(e) = throne_db::health::notify("delete_profiles", db.delete_profiles(ids)) {
            self.log(e.to_string());
        }
        for line in db.take_hop_log() {
            self.log(line);
        }
    }

    /// The Traffic Graph tab, while it shows.
    fn render_graph(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        // `onTrafficSample` without a running core: the lines break.
        if self.rt.block_on(self.engine.running_profile()).is_none()
            && let Ok(mut g) = self.graph.lock()
        {
            g.push_stopped(now_ms());
        }
        if ui.get_bottom_tab() == 2 {
            self.draw_graph(&ui);
        }
    }

    /// The profile editor, on the link when the type has one.
    /// `DialogEditProfile`: the type's form, or the link/JSON editor for a type without one.
    fn open_form_or_editor(&self, p: &Profile) {
        if p.profile_type == "chain" {
            return self.open_chain(p);
        }
        let Some(mut form) = crate::profile_form::form_for(&p.profile_type) else {
            return self.open_editor(p);
        };
        let (Some(ui), Some(db)) = (self.ui.upgrade(), self.db()) else {
            return;
        };
        let original = p.outbound.json().clone();
        let settings = crate::assemble::settings(&db);
        let values = crate::profile_form::prepare(&mut form, &original, &db, &settings, false);
        let lists: Vec<(i64, String)> = (self.db())
            .and_then(|db| db.ip_lists(false).ok())
            .unwrap_or_default()
            .into_iter()
            .map(|l| (l.id, l.name))
            .collect();
        let endpoint = crate::profile_endpoint::ProfileEndpoint::load(p, &lists, &form);
        ui.set_form_error(SharedString::new());
        ui.set_form_title(format!("{}: {}", form.title, p.name()).into());
        self.view.borrow_mut().form = Some(FormState {
            profile_id: p.id,
            form,
            original,
            values,
            endpoint,
            gid: p.gid,
            rows: Vec::new(),
            sections: Rc::new(VecModel::default()),
        });
        self.render_form(None);
    }

    /// The form's rows with validation under each; `refusal` places an `ApplyConfig` refusal instead.
    fn render_form(&self, refusal: Option<&str>) {
        use crate::profile_form as pf;
        self.form_derived();
        let (Some(ui), Some(db)) = (self.ui.upgrade(), self.db()) else {
            return;
        };
        let settings = crate::assemble::settings(&db);
        let env = throne_model::diag::validate::Env::from_settings(&settings);
        let mut view = self.view.borrow_mut();
        let Some(st) = view.form.as_mut() else { return };
        let mut checked = throne_model::diag::validate::with_env(env, || match refusal {
            Some(m) => pf::place_refusal(&st.form, &st.values, m),
            None => pf::check(&st.form, &st.values, &st.original),
        });
        if refusal.is_none() {
            pf::extras::add_editor_warnings(
                &st.form,
                &st.values,
                &st.original,
                &settings,
                &mut checked,
            );
        }
        let mut sections = pf::view(&st.form, &st.values, &checked);
        if let Some(e) = &st.endpoint {
            let mut draft = Profile::new(
                st.gid,
                throne_model::Outbound::from_json(pf::store(&st.form, &st.values, &st.original)),
            );
            draft.profile_type = st.form.profile_type.clone();
            db.with_endpoints(|r| {
                e.place(&mut sections, &crate::i18n::tr(&e.hint(r, st.gid)));
                let target = crate::profile_endpoint::effective(r, &draft, Some(e));
                crate::profile_endpoint::show_effective_address(
                    &st.form,
                    &st.values,
                    &mut sections,
                    &target,
                );
            });
        }
        let to_row = |r: &pf::RowView| crate::ProfileFormRow {
            index: r.index as i32,
            kind: r.kind,
            label: crate::i18n::tr(&r.label).into(),
            text: r.text.clone().into(),
            checked: r.checked,
            options: ModelRc::new(VecModel::from(
                r.options.iter().map(SharedString::from).collect::<Vec<_>>(),
            )),
            current: r.current,
            visible: r.visible,
            enabled: r.enabled,
            error: r.error.clone().into(),
            warning: r.warning.clone().into(),
            tip: crate::i18n::tr(&r.tip).into(),
            json: crate::i18n::tr(&r.json).into(),
        };
        let same_shape = st.rows.len() == sections.len()
            && st
                .rows
                .iter()
                .zip(&sections)
                .all(|(m, s)| m.row_count() == s.rows.len());
        if same_shape {
            for (i, (model, s)) in st.rows.iter().zip(&sections).enumerate() {
                for (j, r) in s.rows.iter().enumerate() {
                    let old = model.row_data(j);
                    let new = to_row(r);
                    // Options are a fresh model each time; compare what they hold.
                    let same = old.as_ref().is_some_and(|o| {
                        o.text == new.text
                            && o.checked == new.checked
                            && o.current == new.current
                            && o.visible == new.visible
                            && o.enabled == new.enabled
                            && o.error == new.error
                            && o.warning == new.warning
                            && o.label == new.label
                            && o.options.iter().eq(new.options.iter())
                    });
                    if !same {
                        model.set_row_data(j, new);
                    }
                }
                if st
                    .sections
                    .row_data(i)
                    .is_some_and(|old| old.visible != s.visible)
                {
                    st.sections.set_row_data(
                        i,
                        crate::ProfileFormSection {
                            title: crate::i18n::tr(&s.title).into(),
                            visible: s.visible,
                            rows: ModelRc::from(model.clone()),
                        },
                    );
                }
            }
        } else {
            st.rows = sections
                .iter()
                .map(|s| {
                    Rc::new(VecModel::from(
                        s.rows.iter().map(to_row).collect::<Vec<_>>(),
                    ))
                })
                .collect();
            st.sections = Rc::new(VecModel::from(
                sections
                    .iter()
                    .zip(&st.rows)
                    .map(|(s, m)| crate::ProfileFormSection {
                        title: crate::i18n::tr(&s.title).into(),
                        visible: s.visible,
                        rows: ModelRc::from(m.clone()),
                    })
                    .collect::<Vec<_>>(),
            ));
            ui.set_form_sections(ModelRc::from(st.sections.clone()));
        }
        ui.set_form_error(checked.general.join("\n").into());
    }

    fn form_changed(&self, f: impl FnOnce(&mut FormState)) {
        if let Some(st) = self.view.borrow_mut().form.as_mut() {
            f(st);
        }
        self.render_form(None);
    }

    /// OK: the stored outbound through `ApplyConfig`'s checks, as the JSON editor saves.
    fn form_accepted(&self) {
        use throne_model::diag::config::Refusal;
        let (Some(ui), Some(db)) = (self.ui.upgrade(), self.db()) else {
            return;
        };
        let env = throne_model::diag::validate::Env::from_settings(&crate::assemble::settings(&db));
        let Some((profile_id, out, has_error, endpoint, moved)) = self
            .view
            .borrow()
            .form
            .as_ref()
            .map(|st| {
                let checked = throne_model::diag::validate::with_env(env.clone(), || {
                    crate::profile_form::check(&st.form, &st.values, &st.original)
                });
                let out = crate::profile_form::store(&st.form, &st.values, &st.original);
                (
                    st.profile_id,
                    crate::profile_form::extras::server_moved(&st.original, &out),
                    out,
                    checked.has_error,
                    st.endpoint.as_ref().map(|e| e.source()),
                )
            })
            .map(|(id, moved, out, err, endpoint)| (id, out, err, endpoint, moved))
        else {
            return;
        };
        if has_error {
            return self.render_form(None);
        }
        if profile_id < 0 {
            return self.form_add(out);
        }
        let Some(mut profile) = db.profile(profile_id).ok().flatten() else {
            ui.set_form_title(SharedString::new());
            self.view.borrow_mut().form = None;
            return self.message("This profile was deleted while you were editing it.");
        };
        let hop = |id: i64| {
            db.profile(id)
                .ok()
                .flatten()
                .map(|p| p.profile_type.clone())
        };
        let result = throne_model::diag::validate::with_env(env, || {
            throne_model::diag::config::apply_window(&profile, out, &hop)
        });
        let (outbound, warnings) = match result {
            Ok(r) => r,
            Err(Refusal::Status(_, _, message)) => return self.render_form(Some(&message)),
            Err(Refusal::NotPorted(what)) => {
                return ui
                    .set_form_error(format!("{what} is not supported by throne-rs yet.").into());
            }
        };
        profile.outbound = outbound;
        if let Some(endpoint) = endpoint {
            profile.endpoint = endpoint;
        }
        if let Err(e) = throne_db::health::notify("save_profile", db.save_profile(&profile)) {
            return ui.set_form_error(e.to_string().into());
        }
        // The stored test results describe the old server.
        if moved {
            let _ = db.clear_test_results(profile_id);
        }
        if let Some(st) = self.view.borrow().form.as_ref() {
            crate::profile_form::extras::remember_bind_history(&st.form, &st.values, &db);
        }
        let _ = db.reposition_profiles(&[profile_id], throne_model::group_order::SortInput::Config);
        for w in warnings {
            self.log(format!("[{}] {w}", profile.name()));
        }
        ui.set_form_title(SharedString::new());
        self.view.borrow_mut().form = None;
        self.note_profile_edited(profile_id);
        self.reload_profiles();
    }

    /// "Edit JSON": what the form holds, in the JSON editor.
    fn form_json(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let Some((id, out)) = self.view.borrow().form.as_ref().map(|st| {
            (
                st.profile_id,
                crate::profile_form::store(&st.form, &st.values, &st.original),
            )
        }) else {
            return;
        };
        let Some(mut p) = self.db().and_then(|db| db.profile(id).ok().flatten()) else {
            return;
        };
        ui.set_form_title(SharedString::new());
        self.view.borrow_mut().form = None;
        // The editor opens on what the form holds, so an OpenVPN/OpenConnect OTP binding goes to its OTP row.
        p.outbound = throne_model::Outbound::from_json(out);
        self.open_editor(&p);
        let modes = ui.get_editor_modes().row_count();
        ui.set_editor_mode(modes as i32 - 1);
        let json = (self.view.borrow().editor.as_ref()).map(|e| e.json.clone());
        ui.set_editor_text(json.unwrap_or_default().into());
        self.je_sync_editor();
    }

    /// The started profile, or a hop of the started chain, runs the old config until restarted.
    fn note_profile_edited(&self, profile_id: i64) {
        let Some(db) = self.db() else { return };
        if let Some(run) = self.rt.block_on(self.engine.running_profile()) {
            let used = run == profile_id
                || db.profile(run).ok().flatten().is_some_and(|p| {
                    p.profile_type == "chain"
                        && p.outbound
                            .json()
                            .get("list")
                            .and_then(serde_json::Value::as_array)
                            .is_some_and(|l| l.iter().any(|h| h.as_i64() == Some(profile_id)))
                });
            if used {
                self.set_restart_reasons(vec!["Profile"]);
            }
        }
    }

    fn open_editor(&self, p: &Profile) {
        let Some(ui) = self.ui.upgrade() else { return };
        // `ExportToJson`: an empty name is left out (Tailscale writes its tag always).
        let mut outbound = p.outbound.json().clone();
        if p.outbound.kind() != "tailscale"
            && outbound.get("tag").and_then(serde_json::Value::as_str) == Some("")
        {
            outbound.remove("tag");
        }
        self.vpn.editor_opened(p, &mut outbound);
        let json =
            serde_json::to_string_pretty(&serde_json::Value::Object(outbound)).unwrap_or_default();
        let link = throne_model::export_link(&p.outbound).unwrap_or_default();
        let modes: Vec<SharedString> = if link.is_empty() {
            vec!["JSON".into()]
        } else {
            vec!["Link".into(), "JSON".into()]
        };
        ui.set_editor_modes(ModelRc::new(VecModel::from(modes)));
        ui.set_editor_mode(0);
        ui.set_editor_text(
            if link.is_empty() {
                json.clone()
            } else {
                link.clone()
            }
            .into(),
        );
        ui.set_editor_error("".into());
        ui.set_editor_title(format!("Edit {} profile: {}", p.profile_type, p.name()).into());
        self.view.borrow_mut().editor = Some(EditorState {
            target: EditTarget::Profile(p.id),
            link,
            json,
            raw: false,
        });
        self.je_sync_editor();
    }

    /// Switching between the link and the JSON keeps what was typed in the other.
    fn editor_mode(&self, mode: i32) {
        let Some(ui) = self.ui.upgrade() else { return };
        let mut view = self.view.borrow_mut();
        let Some(st) = view.editor.as_mut() else {
            return;
        };
        let text = ui.get_editor_text().to_string();
        let has_link = !st.link.is_empty() || st.raw;
        let showing_json = mode == 1 || !has_link;
        if showing_json {
            st.link = text;
            ui.set_editor_text(st.json.as_str().into());
        } else {
            st.json = text;
            ui.set_editor_text(st.link.as_str().into());
        }
        ui.set_editor_error("".into());
        drop(view);
        self.je_sync_editor();
    }

    /// `ApplyConfig`: parsed, checked and saved; refusals stay in the editor.
    fn editor_accepted(&self) {
        use throne_model::diag::config::{ConfigInput, Refusal, apply};
        let Some(ui) = self.ui.upgrade() else { return };
        let Some(target) = self.view.borrow().editor.as_ref().map(|e| e.target) else {
            return;
        };
        let profile_id = match target {
            EditTarget::Profile(id) => id,
            EditTarget::Route(_) | EditTarget::NewRoute => {
                if self.view.borrow().editor.as_ref().is_some_and(|e| e.raw) {
                    return self.je_raw_route_accepted(false);
                }
                return self.route_editor_accepted(target, &ui.get_editor_text());
            }
        };
        let Some(db) = self.db() else { return };
        let Some(mut profile) = db.profile(profile_id).ok().flatten() else {
            ui.set_editor_title("".into());
            self.message("This profile was deleted while you were editing it.");
            return;
        };
        let text = ui.get_editor_text().to_string();
        let has_link = self
            .view
            .borrow()
            .editor
            .as_ref()
            .is_some_and(|e| !e.link.is_empty());
        let input = if has_link && ui.get_editor_mode() == 0 {
            ConfigInput::Link(text)
        } else {
            match serde_json::from_str::<serde_json::Value>(&text) {
                Ok(serde_json::Value::Object(o)) => ConfigInput::Outbound(o),
                Ok(_) => return ui.set_editor_error("The outbound must be a JSON object.".into()),
                Err(e) => return ui.set_editor_error(format!("Not valid JSON: {e}").into()),
            }
        };
        let env = throne_model::diag::validate::Env::from_settings(&crate::assemble::settings(&db));
        let hop = |id: i64| {
            db.profile(id)
                .ok()
                .flatten()
                .map(|p| p.profile_type.clone())
        };
        let result = throne_model::diag::validate::with_env(env, || apply(&profile, &input, &hop));
        let (outbound, warnings) = match result {
            Ok(r) => r,
            Err(Refusal::Status(_, _, message)) => return ui.set_editor_error(message.into()),
            Err(Refusal::NotPorted(what)) => {
                return ui
                    .set_editor_error(format!("{what} is not supported by throne-rs yet.").into());
            }
        };
        let old = profile.outbound.json().clone();
        profile.outbound = outbound;
        let mut warnings = warnings;
        self.vpn
            .editor_accepted(&mut profile.outbound, &mut warnings);
        if let Err(e) = throne_db::health::notify("save_profile", db.save_profile(&profile)) {
            return ui.set_editor_error(e.to_string().into());
        }
        if crate::profile_form::extras::server_moved(&old, profile.outbound.json()) {
            let _ = db.clear_test_results(profile_id);
        }
        // `Configs::RepositionLater(.., SortInput::Config)`: a sorted group moves the edited row.
        let _ = db.reposition_profiles(&[profile_id], throne_model::group_order::SortInput::Config);
        for w in warnings {
            self.log(format!("[{}] {w}", profile.name()));
        }
        ui.set_editor_title("".into());
        self.view.borrow_mut().editor = None;
        self.note_profile_edited(profile_id);
        self.reload_profiles();
    }

    /// The Routing Profiles list.
    fn render_routes(&self) {
        let (Some(ui), Some(db)) = (self.ui.upgrade(), self.db()) else {
            return;
        };
        let current = crate::assemble::settings(&db).current_route_id;
        let groups = db.groups().unwrap_or_default();
        let rows: Vec<RouteRow> = db
            .route_summaries()
            .unwrap_or_default()
            .into_iter()
            .map(|r| RouteRow {
                // `reloadProfileItems`: a subscription that imports its routing overwrites this profile.
                owner: (groups.iter())
                    .find(|g| g.id == r.source_gid && g.import_sub_route)
                    .map(|g| g.name.clone())
                    .unwrap_or_default()
                    .into(),
                tip: (groups.iter())
                    .find(|g| g.id == r.source_gid && g.import_sub_route)
                    .map(|g| {
                        crate::i18n::tr("Each update of \"%1\" overwrites this profile's rules.")
                            .replace("%1", &g.name)
                    })
                    .unwrap_or_default()
                    .into(),
                id: r.id as i32,
                name: r.name.into(),
                kind: if r.is_raw {
                    "Raw"
                } else if r.is_remote {
                    "Remote"
                } else {
                    "Rules"
                }
                .into(),
                active: r.id == current,
            })
            .collect();
        ui.set_route_rows(ModelRc::new(VecModel::from(rows)));
    }

    fn routes_clicked(&self, what: &str, id: i64) {
        match what {
            // `reorderRequested`: the dragged row (its index) dropped in a gap; saved at once, as every change here is.
            m if m.starts_with("move:") => {
                let (Ok(gap), Some(db)) = (m[5..].parse::<i64>(), self.db()) else {
                    return;
                };
                let ids = db.route_profile_ids_in_order().unwrap_or_default();
                let from = id.max(0) as usize;
                let Some(to) =
                    crate::settings_states::drop_index(from, gap.max(0) as usize, ids.len())
                else {
                    return;
                };
                if let Err(e) = throne_db::health::notify(
                    "set_route_order",
                    db.set_route_order(&crate::otp_view::moved(&ids, from, to)),
                ) {
                    self.log(format!("[ERROR] {e}"));
                }
                self.render_routes();
                if let Some(ui) = self.ui.upgrade() {
                    ui.set_routes_selected(to as i32);
                }
            }
            "use" => self.action(&format!("tray_route:{id}")),
            "delete" => {
                let Some(db) = self.db() else { return };
                if db
                    .route_profile_ids_in_order()
                    .map(|v| v.len())
                    .unwrap_or(0)
                    <= 1
                {
                    return self.message(
                        "Throne needs at least one routing profile; add another one before deleting this one",
                    );
                }
                let name = db
                    .route_draft(id)
                    .ok()
                    .flatten()
                    .map(|r| r.name)
                    .unwrap_or_default();
                self.confirm(&format!("Remove {name}?"), &format!("delete_route:{id}"));
            }
            "edit" => {
                let Some(db) = self.db() else { return };
                let Some(route) = db.route_draft(id).ok().flatten() else {
                    return;
                };
                // `RouteItem` for a structured or remote profile; a raw one stays JSON (`RawRouteItem`).
                if !route.is_raw {
                    return self.open_route_editor(&route, true);
                }
                let env = crate::headless::RouteEnv::new(&db, &self.db_path);
                let detail = throne_model::route_edit::detail_json(&env, &route);
                // The fields `update` reads for this kind.
                let keys: &[&str] = match throne_model::route_edit::kind_of(&route) {
                    "raw" => &["raw_route", "prevent_modifications", "custom_dns", "dns"],
                    "remote" => &["remote_url", "auto_update", "custom_dns", "dns"],
                    _ => &[
                        "default_outbound",
                        "rules",
                        "endpoints",
                        "inner_hop_endpoints",
                        "custom_dns",
                        "dns",
                    ],
                };
                let mut body = serde_json::Map::new();
                body.insert("name".into(), route.name.clone().into());
                for k in keys {
                    if let Some(v) = detail.get(*k) {
                        body.insert((*k).into(), v.clone());
                    }
                }
                let title = format!("Edit routing profile: {}", route.name);
                if route.is_raw {
                    return self.je_open_raw_route(EditTarget::Route(id), title, body);
                }
                self.open_json_editor(
                    EditTarget::Route(id),
                    format!("Edit routing profile: {}", route.name),
                    &serde_json::Value::Object(body),
                );
            }
            // `on_new_route_clicked`: Structured, Raw or Remote profile.
            "new" => self.open_route_editor(&Default::default(), false),
            "new_remote" => self.open_route_editor(
                &throne_model::route_edit::RouteDraft {
                    is_remote: true,
                    ..Default::default()
                },
                false,
            ),
            "new_raw" => {
                let body = serde_json::json!({"name": "New routing profile", "kind": "raw"});
                let body = body.as_object().cloned().unwrap_or_default();
                self.je_open_raw_route(EditTarget::NewRoute, "New routing profile".into(), body)
            }
            other => self.routes_share_clicked(other, id),
        }
    }

    /// The editor on a JSON object only.
    fn open_json_editor(&self, target: EditTarget, title: String, value: &serde_json::Value) {
        let Some(ui) = self.ui.upgrade() else { return };
        let json = serde_json::to_string_pretty(value).unwrap_or_default();
        ui.set_editor_modes(ModelRc::new(VecModel::from(vec![SharedString::from(
            "JSON",
        )])));
        ui.set_editor_mode(0);
        ui.set_editor_text(json.as_str().into());
        ui.set_editor_error("".into());
        ui.set_editor_otp_entries(ModelRc::default());
        ui.set_editor_title(title.into());
        self.view.borrow_mut().editor = Some(EditorState {
            target,
            link: String::new(),
            json,
            raw: false,
        });
        self.je_sync_editor();
    }

    /// `RouteService` create or update, with its 400/422 texts kept in the editor.
    fn route_editor_accepted(&self, target: EditTarget, text: &str) {
        let Some(ui) = self.ui.upgrade() else { return };
        let Some(db) = self.db() else { return };
        let body = match serde_json::from_str::<serde_json::Value>(text) {
            Ok(serde_json::Value::Object(o)) => o,
            Ok(_) => {
                return ui.set_editor_error("The routing profile must be a JSON object.".into());
            }
            Err(e) => return ui.set_editor_error(format!("Not valid JSON: {e}").into()),
        };
        let env = crate::headless::RouteEnv::new(&db, &self.db_path);
        let result = match target {
            EditTarget::Route(id) => {
                let Some(stored) = db.route_draft(id).ok().flatten() else {
                    ui.set_editor_title("".into());
                    return self.message("The routing profile was deleted meanwhile");
                };
                throne_model::route_edit::update(&env, &stored, &body)
                    .map(|(route, notes)| (db.save_route_draft(&route).map(|()| id), notes))
            }
            _ => throne_model::route_edit::create(&env, &body)
                .map(|(mut route, notes)| (db.add_route_draft(&mut route), notes)),
        };
        let (saved, notes) = match result {
            Ok(r) => r,
            Err(e) => return ui.set_editor_error(e.message.into()),
        };
        let id = match saved {
            Ok(id) => id,
            Err(e) => return ui.set_editor_error(e.to_string().into()),
        };
        for n in notes {
            self.log(format!("[Routing] {n}"));
        }
        ui.set_editor_title("".into());
        self.view.borrow_mut().editor = None;
        // `noteRestartNeeded(Routing)` when the running profile uses this routing profile.
        if self.rt.block_on(self.engine.running_profile()).is_some()
            && crate::assemble::settings(&db).current_route_id == id
        {
            self.set_restart_reasons(vec!["Routing"]);
        }
        self.render_routes();
        self.refresh_labels();
    }

    /// `applyPendingRestart`: the running profile starts again with the changed settings.
    fn restart_running(&self) {
        if let Some(id) = self.rt.block_on(self.engine.running_profile()) {
            self.start(id);
        }
    }

    /// `RuntimeStatsWidget::refreshLive`, while the tab shows.
    fn render_runtime_stats(&self) {
        use crate::runtime_stats::{format_cpu, humanize_duration, next_update};
        let Some(ui) = self.ui.upgrade() else { return };
        if ui.get_bottom_tab() != 3 {
            if std::mem::replace(&mut self.view.borrow_mut().stats_shown, false) {
                self.runtime_extras_hidden(&ui);
            }
            return;
        }
        let egress = self.view.borrow().egress.clone();
        if !std::mem::replace(&mut self.view.borrow_mut().stats_shown, true) {
            egress.lock().expect("egress").shown();
        }
        let Some(db) = self.db() else { return };
        let settings = crate::assemble::settings(&db);
        let section = |label: &str| StatRow {
            section: true,
            label: label.into(),
            ..Default::default()
        };
        let row = |label: &str, value: String| StatRow {
            label: label.into(),
            value: value.into(),
            ..Default::default()
        };
        let ram = |s: &crate::runtime_stats::Sample| {
            s.rss_bytes.map_or("—".into(), |b| readable_size(b as i64))
        };
        let mut metrics = self.metrics.borrow_mut();
        let own = metrics.sample(std::process::id());
        let core = self
            .engine
            .core_pid()
            .map(|p| metrics.sample(p))
            .unwrap_or_default();
        drop(metrics);
        let endpoints = self.runtime_extras(&ui, &own, &core);
        let running = self.rt.block_on(self.engine.running_profile());
        let config = running
            .and_then(|id| db.profile(id).ok().flatten())
            .map(|p| throne_model::subscription::display_type_and_name(&p));
        // `runtimeExitLookupProvider`: empty while the lookup is off.
        let provider =
            if db.setting("exit_country_lookup").ok().flatten().as_deref() == Some("false") {
                String::new()
            } else {
                db.setting("exit_lookup_provider")
                    .ok()
                    .flatten()
                    .filter(|p| !p.trim().is_empty())
                    .unwrap_or_else(|| "auto".into())
            };
        let probe = egress.lock().expect("egress").tick(
            &provider,
            config.as_deref().unwrap_or_default(),
            now(),
        );
        if let Some(probe) = probe {
            self.probe_egress(probe, settings.clone(), egress.clone());
        }
        let (exit_ip, country, ping) = {
            let e = egress.lock().expect("egress");
            (e.ip.clone(), e.country.clone(), e.ping.clone())
        };
        let (_, conns) = self.engine.connections();
        let open: Vec<_> = conns.iter().filter(|c| c.closed_at_ms == 0).collect();
        let tcp = open.iter().filter(|c| c.network == "tcp").count();
        let udp = open.iter().filter(|c| c.network == "udp").count();
        let last = self
            .graph
            .lock()
            .ok()
            .and_then(|g| g.latest())
            .unwrap_or_default();
        let rate = |v: f64| format!("{}/s", readable_size(v as i64));
        let db_bytes: u64 = std::fs::read_dir(&self.data_dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with("throne") && n.contains(".db")
            })
            .filter_map(|e| e.metadata().ok().map(|m| m.len()))
            .sum();
        let raw_int = |key: &str, default: i64| {
            db.setting(key)
                .ok()
                .flatten()
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(default)
        };
        let next_sub = self
            .auto_updates
            .borrow()
            .next(&db.groups().unwrap_or_default(), &settings);
        let t = now();
        // `runtimeProcessName`: the core's report comes in after each start; a restarted core can hold other rights.
        let throne =
            crate::runtime_stats::process_name("Throne", &crate::runtime_stats::throne_privilege());
        let core_name = crate::runtime_stats::process_name(
            &crate::i18n::tr("Core"),
            &if self.engine.core_pid().is_some() {
                crate::runtime_stats::core_privilege(self.engine.capabilities().as_ref())
            } else {
                String::new()
            },
        );
        let mut rows = vec![
            section("Process"),
            row(&format!("{throne} RAM"), ram(&own)),
            row(&format!("{throne} CPU"), format_cpu(&own)),
            row(&format!("{core_name} RAM"), ram(&core)),
            row(&format!("{core_name} CPU"), format_cpu(&core)),
            StatRow {
                charts: true,
                ..Default::default()
            },
            section("Running Config"),
            row(
                "Config",
                config.clone().unwrap_or_else(|| "No active config".into()),
            ),
            row("Exit IP", exit_ip),
            row("Country", country),
            row("Ping", ping),
            StatRow {
                label: "Services".into(),
                services: true,
                ..Default::default()
            },
            StatRow {
                endpoints,
                ..Default::default()
            },
            section("Network"),
            row(
                "Connections",
                format!("{} active   ·   {tcp} TCP   ·   {udp} UDP", tcp + udp),
            ),
            row(
                "Proxy",
                if running.is_some() {
                    format!("↓ {}   ↑ {}", rate(last[0]), rate(last[1]))
                } else {
                    "—".into()
                },
            ),
            row(
                "Direct",
                if running.is_some() {
                    format!("↓ {}   ↑ {}", rate(last[2]), rate(last[3]))
                } else {
                    "—".into()
                },
            ),
            section("System"),
            row("Databases", readable_size(db_bytes as i64)),
            row("Uptime", humanize_duration(t - self.started_at)),
            row(
                "Next sub update",
                match next_sub {
                    None => "Disabled".into(),
                    Some(at) if at <= t => "Due now".into(),
                    Some(at) => format!("in {}", humanize_duration(at - t)),
                },
            ),
            row(
                "Next remote routing profile update",
                next_update(
                    raw_int("route_auto_update", -1440),
                    raw_int("route_auto_update_last", 0),
                    t,
                ),
            ),
        ];
        // `groupEndpoints` hides without endpoints.
        rows.retain(|r| !r.label.is_empty() || r.charts || r.endpoints);
        // Row by row, so the rows (the Services row's Check and tool tips) are not rebuilt each second.
        let model = ui.get_stat_rows();
        if model.row_count() == rows.len() {
            for (i, row) in rows.into_iter().enumerate() {
                if model.row_data(i).as_ref() != Some(&row) {
                    model.set_row_data(i, row);
                }
            }
        } else {
            ui.set_stat_rows(ModelRc::new(VecModel::from(rows)));
        }
        self.render_services_row(&ui, &db, running);
    }

    /// `probeEgress`: a URL test of the running connection, then the exit lookup through it.
    fn probe_egress(
        &self,
        probe: crate::runtime_stats::Probe,
        settings: throne_model::Settings,
        egress: Arc<std::sync::Mutex<crate::runtime_stats::Egress>>,
    ) {
        let (engine, db_path) = (self.engine.clone(), self.db_path.clone());
        self.rt.spawn(async move {
            let req = throne_proto::TestReq {
                test_current: Some(true),
                url: Some(settings.test_latency_url.clone()),
                ..Default::default()
            };
            let ping = match engine
                .client(throne_engine::supervisor::CONNECT_TIMEOUT)
                .await
            {
                Some(client) => match client
                    .call::<_, throne_proto::TestResp>(
                        "Test",
                        &req,
                        std::time::Duration::from_secs(30),
                    )
                    .await
                {
                    Ok(resp) if !resp.results.is_empty() => match resp.results[0].latency_ms() {
                        ms if ms > 0 => format!("{ms} ms"),
                        // `LiveVpnConnectOkText`: a connected VPN exit answers no probe.
                        _ => Some(crate::vpn_auth::live_state_text(&engine, &db_path, true).await)
                            .filter(|t| !t.is_empty())
                            .unwrap_or_else(|| "Unavailable".to_owned()),
                    },
                    _ => "N/A".to_owned(),
                },
                None => "N/A".to_owned(),
            };
            let provider = probe.provider.clone();
            let (ip, country, ok) = if provider.is_empty() {
                ("Off".to_owned(), "Off".to_owned(), true)
            } else {
                tokio::task::spawn_blocking(move || {
                    let info = match crate::net::lookup(&provider, &settings) {
                        Ok(info) => info,
                        Err((info, _)) => info,
                    };
                    let ok = !info.ip.is_empty() || info.has_country();
                    let ip = if info.ip.is_empty() {
                        "N/A".to_owned()
                    } else {
                        info.ip.clone()
                    };
                    let country = if info.has_country() {
                        crate::net::location_text(&info)
                    } else {
                        "N/A".to_owned()
                    };
                    (ip, country, ok)
                })
                .await
                .unwrap_or_else(|_| ("N/A".into(), "N/A".into(), false))
            };
            egress
                .lock()
                .expect("egress")
                .finish(&probe, ping, ip, country, ok);
        });
    }

    /// `RemoteApi::Server::applyConfig`: (re)starts the window's Throne API from the settings.
    fn restart_api(&self) {
        let old = self.api.borrow_mut().take();
        if let Some(api) = old {
            self.rt.block_on(api.stop());
        }
        let start = crate::headless::GuiApi::start(
            self.engine.clone(),
            self.data_dir.clone(),
            self.assets_dir.clone(),
            self.last_target.clone(),
        );
        let result = self.rt.block_on(start);
        self.view.borrow_mut().api_outcome = self.api_outcome_of(&result);
        match result {
            Ok(api) => *self.api.borrow_mut() = api,
            Err(e) => self.log(format!("[ERROR] {e}")),
        }
    }

    /// `CheckAutoUpdate`: subscriptions whose interval has passed update in the background.
    fn check_auto_update(&self) {
        // IP lists with a URL source (`IpListUpdater::CheckAutoUpdate`).
        self.scangui("ipl_check_auto_update");
        let Some(db) = self.db() else { return };
        let groups = db.groups().unwrap_or_default();
        let settings = crate::assemble::settings(&db);
        let due = self
            .auto_updates
            .borrow_mut()
            .take_due(&groups, &settings, now());
        if !due.is_empty() {
            self.refresh_groups(due, crate::subpost::Surface::Log);
        }
        self.route_share_action("auto_update");
    }

    /// `display_qr_link`: the selected profile's link, or its deep link, as a QR code.
    fn render_qr(&self, deep: bool) {
        let (Some(ui), Some(p)) = (self.ui.upgrade(), self.current_profile()) else {
            return;
        };
        let link = throne_model::export_link(&p.outbound).unwrap_or_default();
        let deep = deep || link.is_empty();
        let text = if deep {
            throne_model::export_json_link(&p.outbound)
        } else {
            link
        };
        match qr_image(&text) {
            Ok(image) => ui.set_qr_code(image),
            Err(e) => return self.message(e),
        }
        ui.set_qr_deep(deep);
        ui.set_qr_plain(false);
        ui.set_qr_error(SharedString::new());
        ui.set_qr_link(text.into());
        ui.set_qr_title(throne_model::subscription::display_type_and_name(&p).into());
    }

    /// `DialogOtpManager::refreshOtpCodes`: each entry's code and time left, while the manager shows.
    fn render_otp(&self) {
        let (Some(ui), Some(db)) = (self.ui.upgrade(), self.db()) else {
            return;
        };
        if !ui.get_otp_open() {
            return;
        }
        let t = now();
        let rows: Vec<OtpRow> = db
            .otp_profiles()
            .unwrap_or_default()
            .iter()
            .map(|p| {
                let code = throne_model::otp::generate_code(&p.entry, t);
                OtpRow {
                    id: p.id as i32,
                    name: throne_model::otp::display_name(&p.entry).into(),
                    code: if code.is_empty() {
                        "invalid".into()
                    } else {
                        code.into()
                    },
                    timer: match p.entry.kind {
                        throne_model::otp::Type::Hotp => format!("#{}", p.entry.counter),
                        throne_model::otp::Type::Totp => {
                            format!("{}s", throne_model::otp::seconds_remaining(&p.entry, t))
                        }
                    }
                    .into(),
                }
            })
            .collect();
        ui.set_otp_rows(ModelRc::new(VecModel::from(rows)));
    }

    fn otp_clicked(&self, what: &str, id: i64) {
        let (Some(ui), Some(db)) = (self.ui.upgrade(), self.db()) else {
            return;
        };
        let profile = db.otp_profile(id).ok().flatten();
        match what {
            "copy" => {
                let Some(p) = profile else { return };
                let code = throne_model::otp::generate_code(&p.entry, now());
                if code.is_empty() {
                    return self.message("No usable code; check the secret.");
                }
                match arboard::Clipboard::new().and_then(|mut c| c.set_text(code)) {
                    Ok(()) => self.log("Copied".into()),
                    Err(e) => self.message(format!("Could not set the clipboard: {e}")),
                }
            }
            "delete" => {
                let Some(p) = profile else { return };
                self.confirm(
                    &format!(
                        "Delete \"{}\"? Its secret cannot be recovered.",
                        throne_model::otp::display_name(&p.entry)
                    ),
                    &format!("delete_otp:{id}"),
                );
            }
            "add" | "edit" => {
                let e = profile
                    .as_ref()
                    .map(|p| p.entry.clone())
                    .unwrap_or_default();
                self.view.borrow_mut().otp_editing = profile.map(|p| p.id);
                ui.set_otp_form(OtpForm {
                    name: e.name.into(),
                    secret: e.secret.into(),
                    issuer: e.issuer.into(),
                    r#type: e.kind as i32,
                    algorithm: e.algorithm as i32,
                    digits: e.digits.to_string().into(),
                    period: e.period.to_string().into(),
                    counter: e.counter.to_string().into(),
                    preview: SharedString::new(),
                    error: SharedString::new(),
                });
                self.otp_form_changed();
                ui.set_otp_editing(true);
            }
            other => self.otp_extra(other, id),
        }
    }

    /// `importOtpFromText` → `importOtpEntries`.
    fn import_otp(&self, text: &str) {
        self.import_otp_with(text, Vec::new());
    }

    /// `importOtpEntries`: usable, new entries are added; the rest are listed after `problems`.
    fn import_otp_with(&self, text: &str, problems: Vec<String>) {
        let Some(db) = self.db() else { return };
        let mut reasons = problems;
        let entries = throne_model::otp::parse_any(text, &mut reasons);
        let notice = |summary: String, reasons: &[String]| {
            let mut text = summary;
            if !reasons.is_empty() {
                text += "\n\nNot imported:\n";
                text += &reasons
                    .iter()
                    .take(10)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("\n");
                if reasons.len() > 10 {
                    text += &format!("\n…and {} more", reasons.len() - 10);
                }
            }
            text
        };
        if entries.is_empty() {
            let summary = if reasons.is_empty() {
                "Nothing to import."
            } else {
                "Nothing could be imported."
            };
            return self.message(notice(summary.into(), &reasons));
        }
        let existing = db.otp_profiles().unwrap_or_default();
        let mut taken: Vec<String> = existing.iter().map(|p| p.entry.name.clone()).collect();
        let label = |e: &throne_model::otp::Entry| {
            if !e.name.is_empty() {
                e.name.clone()
            } else if !e.issuer.is_empty() {
                e.issuer.clone()
            } else {
                "Unnamed secret".into()
            }
        };
        let mut added = 0;
        for mut e in entries {
            if let Some(problem) = throne_model::otp::validate(&e) {
                reasons.push(format!("{}: {problem}", label(&e)));
                continue;
            }
            // Same secret and name is the same account; a bare secret arrives unnamed, so secret alone decides.
            if existing.iter().any(|o| {
                o.entry.secret == e.secret && (e.name.is_empty() || o.entry.name == e.name)
            }) {
                reasons.push(format!("{}: already in the list.", label(&e)));
                continue;
            }
            if e.name.is_empty() {
                e.name = "OTP".into();
                let mut n = 2;
                while taken.contains(&e.name) {
                    e.name = format!("OTP {n}");
                    n += 1;
                }
            }
            taken.push(e.name.clone());
            match db.add_otp_profile(e.clone()) {
                Ok(_) => added += 1,
                Err(_) => reasons.push(format!("{}: could not be stored.", label(&e))),
            }
        }
        self.render_otp();
        self.message(notice(format!("OTP entries imported: {added}."), &reasons));
    }

    /// The entry the edit form describes, or why it cannot be saved (`DialogEditOtp::readEntry`).
    fn otp_form_entry(form: &OtpForm) -> Result<throne_model::otp::Entry, String> {
        use throne_model::otp;
        let e = otp::Entry {
            name: form.name.trim().to_owned(),
            issuer: form.issuer.trim().to_owned(),
            secret: otp::normalize_secret(&form.secret),
            algorithm: otp::Algorithm::from_index(i64::from(form.algorithm)),
            kind: otp::Type::from_index(i64::from(form.r#type)),
            digits: form.digits.trim().parse().unwrap_or(0),
            period: form.period.trim().parse().unwrap_or(0),
            counter: form.counter.trim().parse().unwrap_or(-1),
        };
        if e.name.is_empty() {
            return Err("Name cannot be empty".into());
        }
        if form.secret.trim().is_empty() {
            return Err("Secret is empty".into());
        }
        if e.secret.is_empty() {
            return Err("Secret is not valid base32".into());
        }
        if e.kind == otp::Type::Hotp && e.counter < 0 {
            return Err("Counter must be 0 or more".into());
        }
        otp::validate(&e).map_or(Ok(e), Err)
    }

    /// The preview line: "Current code: 123456 (12s)".
    fn otp_form_changed(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let mut form = ui.get_otp_form();
        let probe = OtpForm {
            name: "x".into(),
            ..form.clone()
        };
        let preview = match Self::otp_form_entry(&probe) {
            Err(_) => "No code yet".to_owned(),
            Ok(e) => {
                let t = now();
                let code = throne_model::otp::generate_code(&e, t);
                match e.kind {
                    throne_model::otp::Type::Hotp => format!("Current code: {code}"),
                    throne_model::otp::Type::Totp => format!(
                        "Current code: {code} ({}s)",
                        throne_model::otp::seconds_remaining(&e, t)
                    ),
                }
            }
        };
        form.preview = preview.into();
        form.error = SharedString::new();
        ui.set_otp_form(form);
    }

    fn otp_form_accepted(&self) {
        let (Some(ui), Some(db)) = (self.ui.upgrade(), self.db()) else {
            return;
        };
        let mut form = ui.get_otp_form();
        let entry = match Self::otp_form_entry(&form) {
            Ok(e) => e,
            Err(e) => {
                form.error = e.into();
                return ui.set_otp_form(form);
            }
        };
        let editing = self.view.borrow().otp_editing;
        let saved = match editing {
            Some(id) => db.save_otp_profile(&throne_db::otp::OtpProfile { id, entry }),
            None => db.add_otp_profile(entry).map(|_| ()),
        };
        if saved.is_err() {
            return self.message("Failed to store the OTP entry.");
        }
        ui.set_otp_editing(false);
        self.render_otp();
    }

    /// `sectionClicked` → `sortCurrentGroup`; `column` counts the group's shown columns.
    fn sort_column(&self, column: usize) {
        let (Some(db), Some(gid)) = (self.db(), self.current_gid()) else {
            return;
        };
        let shown = services_gui::Table::new(Some(&db), gid).shown;
        let Some(&column) = shown.get(column) else {
            return;
        };
        if let Err(e) =
            throne_db::health::notify("sort_group_by_column", db.sort_group_by_column(gid, column))
        {
            self.message(e.to_string());
        }
        self.reload_profiles();
    }

    /// The menu's pin and sort state for the selected row and group.
    fn refresh_sort_state(&self) {
        let (Some(ui), Some(db), Some(gid)) = (self.ui.upgrade(), self.db(), self.current_gid())
        else {
            return;
        };
        let Some(group) = db.group(gid).ok().flatten() else {
            return;
        };
        ui.set_group_sorted(throne_model::group_order::keeps_sorted(&group));
        // `refresh_pin_action`: Unpin when every selected profile is pinned.
        let selected = self.selected_ids();
        let pinned = !selected.is_empty()
            && selected
                .iter()
                .all(|id| throne_model::group_order::is_pinned(&group, *id));
        ui.set_current_pinned(pinned);
    }

    /// `DialogTrafficStats::refresh`: the period's usage, by profile and by app, largest first.
    /// `DialogTrafficStats::refresh`: both breakdowns and the shown tab's chart and summary.
    fn render_traffic_stats(&self) {
        use crate::traffic_view as tv;
        let (Some(ui), Some(db)) = (self.ui.upgrade(), self.db()) else {
            return;
        };
        let table = |rows: Vec<tv::Row>| -> ModelRc<ModelRc<StandardListViewItem>> {
            ModelRc::new(VecModel::from(
                rows.iter()
                    .map(|r| {
                        ModelRc::new(VecModel::from(
                            r.texts()
                                .into_iter()
                                .map(|c| StandardListViewItem::from(SharedString::from(c)))
                                .collect::<Vec<_>>(),
                        ))
                    })
                    .collect::<Vec<_>>(),
            ))
        };
        let clear = |note: &str| {
            ui.set_stats_profiles(table(Vec::new()));
            ui.set_stats_apps(table(Vec::new()));
            ui.set_stats_bars(ModelRc::new(VecModel::<TrafficBar>::default()));
            ui.set_stats_summary(SharedString::new());
            ui.set_stats_note(note.into());
        };
        if db
            .setting("disable_traffic_aggregation")
            .ok()
            .flatten()
            .is_some_and(|v| v == "true")
        {
            return clear("Traffic statistics are turned off (Basic Settings > Core).");
        }
        // The current minute stays in memory until flushed.
        self.engine.flush_traffic();
        let Ok(stats) =
            throne_db::stats::StatsDb::open(&self.db_path.with_file_name("throne_stats.db"))
        else {
            return clear("No traffic recorded yet.");
        };
        let period = ui.get_stats_period().clamp(0, 3);
        let to = now();
        let from = to - tv::window_secs(period);
        let bucket = tv::bucket_secs(period);
        // Buckets are stored on UTC boundaries; this shifts them onto the viewer's local calendar.
        let tz_offset = i64::from(chrono::Local::now().offset().local_minus_utc());

        let meta = stats.config_meta().unwrap_or_default();
        let profiles = stats
            .config_usage(from, to)
            .unwrap_or_default()
            .into_iter()
            .map(|u| {
                let (mut name, group) = meta.get(&u.profile_id).cloned().unwrap_or_default();
                if name.is_empty() {
                    name = if u.profile_id == throne_engine::traffic::DIRECT_STAT_PROFILE_ID {
                        crate::i18n::tr("Direct")
                    } else if let Some(p) = db.profile(u.profile_id).ok().flatten() {
                        p.name().to_owned()
                    } else if u.profile_id == WARP_STAT_PROFILE_ID {
                        // `ExitOfProfileID`: the WARP exit's own id.
                        "WARP exit".to_owned()
                    } else {
                        format!("Profile #{} (deleted)", u.profile_id)
                    };
                }
                tv::Row {
                    cells: vec![name, group],
                    down: u.down,
                    up: u.up,
                }
            })
            .collect();
        let apps = stats
            .app_usage(from, to)
            .unwrap_or_default()
            .into_iter()
            .map(|(name, up, down)| tv::Row {
                cells: vec![if name.is_empty() {
                    crate::i18n::tr("Unknown")
                } else {
                    name
                }],
                down,
                up,
            })
            .collect();
        let sorts = self.view.borrow().stats_sort;
        let sorted = |rows: Vec<tv::Row>, name_cells: usize, sort: Option<tv::Sort>| {
            let mut rows = tv::breakdown(rows, name_cells);
            tv::sort(
                &mut rows,
                name_cells,
                sort.unwrap_or(tv::Sort::initial(name_cells)),
            );
            rows
        };
        ui.set_stats_profiles(table(sorted(profiles, 2, sorts[0])));
        ui.set_stats_apps(table(sorted(apps, 1, sorts[1])));
        ui.set_stats_note(SharedString::new());

        let series = stats
            .series(ui.get_stats_tab() == 1, from, to, bucket, tz_offset)
            .unwrap_or_default();
        let bars = tv::bars(&series, from, to, bucket, tz_offset);
        let max = bars.iter().map(|b| b.down + b.up).max().unwrap_or(0);
        let stride = tv::label_stride(bars.len());
        let shown: Vec<TrafficBar> = if max <= 0 {
            Vec::new()
        } else {
            bars.iter()
                .enumerate()
                .map(|(i, b)| TrafficBar {
                    down: b.down as f32 / max as f32,
                    up: b.up as f32 / max as f32,
                    label: if i % stride == 0 {
                        tv::bar_label(b.start, bucket).into()
                    } else {
                        SharedString::new()
                    },
                    tip: tv::bar_tip(b, bucket).into(),
                })
                .collect()
        };
        ui.set_stats_grid(ModelRc::new(VecModel::from(
            tv::grid_labels(&bars)
                .into_iter()
                .map(SharedString::from)
                .collect::<Vec<_>>(),
        )));
        ui.set_stats_bars(ModelRc::new(VecModel::from(shown)));
        ui.set_stats_summary(tv::summary(&series).into());
    }

    /// `DialogAutoSelector::refresh`, while it shows: the footer, and the members in the chosen order.
    fn render_auto_selector(&self) {
        use crate::auto_selector_view as av;
        let Some(ui) = self.ui.upgrade() else { return };
        if !ui.get_as_open() {
            return;
        }
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as i64);
        // An answer to the buttons shows until the next poll would have replaced it.
        let message = {
            let mut v = self.view.borrow_mut();
            if v.as_message
                .as_ref()
                .is_some_and(|(_, at)| at.elapsed() > std::time::Duration::from_secs(2))
            {
                v.as_message = None;
            }
            v.as_message.as_ref().map(|(m, _)| m.clone())
        };
        let (sort_column, ascending) = self
            .view
            .borrow()
            .as_sort
            .unwrap_or((av::Column::Rank, true));
        let mut view = crate::AsView {
            sort_column: sort_column.index() as i32,
            sort_ascending: ascending,
            ..Default::default()
        };
        let selector = if cfg!(debug_assertions) && self.view.borrow().as_demo.is_some() {
            self.view.borrow().as_demo.clone()
        } else {
            self.engine.selector_view()
        };
        let Some(selector) = selector else {
            view.headline = crate::i18n::tr("No auto selector is running.").into();
            ui.set_as_view(view);
            self.view.borrow_mut().as_tags.clear();
            return;
        };
        let Some(status) = selector.status.clone() else {
            view.headline = crate::i18n::tr("Auto selector starting — checking profiles").into();
            view.running = true;
            view.footer = message.unwrap_or_default().into();
            ui.set_as_view(view);
            self.view.borrow_mut().as_tags.clear();
            return;
        };
        let db = self.db();
        let name_of = |tag: &str| -> String {
            selector
                .info
                .members
                .iter()
                .find(|(t, _)| t == tag)
                .and_then(|(_, id)| db.as_ref()?.profile(*id).ok().flatten())
                .map(|p| p.name().to_owned())
                .unwrap_or_else(|| tag.to_owned())
        };
        // `SetBuild`'s tier labels, from the selector's own settings.
        let tier_labels = db
            .as_ref()
            .and_then(|db| {
                let profile = db.profile(selector.info.selector_id).ok().flatten()?;
                let settings = throne_model::autoselector::settings_of(&profile)?;
                let groups = db.groups().unwrap_or_default();
                Some(av::tier_labels(&settings, |gid| {
                    groups.iter().find(|g| g.id == gid).map(|g| g.name.clone())
                }))
            })
            .unwrap_or_default();
        view.headline = av::summary(
            &status,
            selector.info.upstream,
            &name_of(status.selected()),
            t,
        )
        .into();
        view.detail = av::detail(&status).into();
        let pinned_name = if status.pinned().is_empty() {
            String::new()
        } else {
            name_of(status.pinned())
        };
        view.footer = message
            .unwrap_or_else(|| {
                av::footer(&av::FooterInput {
                    status: &status,
                    tier_labels: &tier_labels,
                    pinned_name: &pinned_name,
                    exhausted_since_ms: selector.exhausted_since_ms,
                    now_ms: t,
                })
            })
            .into();
        view.running = true;
        view.has_pin = !status.pinned().is_empty();
        let columns = av::columns(&status);
        let new_columns: Vec<crate::AsColumn> = columns
            .iter()
            .map(|c| {
                let (width, stretch) = match c {
                    av::Column::Rank => (36.0, 0.0),
                    av::Column::Tier => (48.0, 0.0),
                    av::Column::Name => (160.0, 1.0),
                    av::Column::State => (96.0, 0.0),
                    av::Column::Latency => (76.0, 0.0),
                    av::Column::Checks | av::Column::Dials => (92.0, 0.0),
                    av::Column::Traffic => (120.0, 0.0),
                    av::Column::LastOk => (80.0, 0.0),
                    av::Column::Note => (200.0, 1.5),
                };
                crate::AsColumn {
                    title: c.title().into(),
                    column: c.index() as i32,
                    width,
                    stretch,
                }
            })
            .collect();
        // The shown models are updated in place where they fit, so the rows (and a tool tip shown over one) are
        // not rebuilt every second.
        let old = ui.get_as_view();
        view.columns = if old.columns.iter().eq(new_columns.iter().cloned()) {
            old.columns.clone()
        } else {
            ModelRc::new(VecModel::from(new_columns))
        };
        let failback = av::failback(&status);
        let pinned = |m: &throne_proto::AutoSelectorMember| {
            !status.pinned().is_empty() && status.pinned() == m.tag()
        };
        let note_of = |m: &throne_proto::AutoSelectorMember| av::note(m, pinned(m), &failback, t);
        let mut members = status.members.clone();
        if ui.get_as_only_problems() {
            members.retain(av::problem);
        }
        av::sort_rows(&mut members, (sort_column, ascending), &name_of, &note_of);
        let mut tags = Vec::new();
        let rows: Vec<(Vec<crate::AsCell>, bool, bool)> = members
            .iter()
            .map(|m| {
                tags.push(m.tag().to_owned());
                let (name, note) = (name_of(m.tag()), note_of(m));
                let cells = columns
                    .iter()
                    .map(|c| {
                        let (text, tip) = av::cell(m, *c, &name, &tier_labels, &note, t);
                        crate::AsCell {
                            text: text.into(),
                            tip: tip.into(),
                        }
                    })
                    .collect();
                (cells, m.selected(), pinned(m))
            })
            .collect();
        view.rows = if old.rows.row_count() == rows.len() {
            for (i, (cells, selected, pinned)) in rows.into_iter().enumerate() {
                let Some(mut row) = old.rows.row_data(i) else {
                    continue;
                };
                let mut changed = row.selected != selected || row.pinned != pinned;
                if row.cells.row_count() == cells.len() {
                    for (j, cell) in cells.into_iter().enumerate() {
                        if row.cells.row_data(j).as_ref() != Some(&cell) {
                            row.cells.set_row_data(j, cell);
                        }
                    }
                } else {
                    row.cells = ModelRc::new(VecModel::from(cells));
                    changed = true;
                }
                if changed {
                    row.selected = selected;
                    row.pinned = pinned;
                    old.rows.set_row_data(i, row);
                }
            }
            old.rows.clone()
        } else {
            ModelRc::new(VecModel::from(
                rows.into_iter()
                    .map(|(cells, selected, pinned)| crate::AsRow {
                        cells: ModelRc::new(VecModel::from(cells)),
                        selected,
                        pinned,
                    })
                    .collect::<Vec<_>>(),
            ))
        };
        ui.set_as_view(view);
        self.view.borrow_mut().as_tags = tags;
    }

    /// `RequestSelect` / `RequestRecheck` through the core's `AutoSelectorAction`.
    fn auto_selector_action(&self, action: &str, member: String) {
        let Some(view) = self.engine.selector_view() else {
            return;
        };
        let (engine, weak) = (self.engine.clone(), self.ui.clone());
        let tag = view.info.group_tag.clone();
        let action = action.to_owned();
        self.rt.spawn(async move {
            let Some(client) = engine.client(std::time::Duration::from_secs(2)).await else {
                return;
            };
            let req = throne_proto::AutoSelectorActionRequest {
                tag: Some(tag),
                action: Some(action.clone()),
                member: Some(member.clone()),
            };
            let tr = crate::i18n::tr;
            let footer = match client.auto_selector_action(&req).await {
                Ok(r) if r.error().is_empty() => match (action.as_str(), member.is_empty()) {
                    ("recheck", _) => tr("Re-checking every profile..."),
                    (_, true) => tr("Back to automatic — the selector will choose again."),
                    _ => tr("Now using your chosen profile."),
                },
                Ok(r) => tr("Could not change the profile: %1").replacen("%1", r.error(), 1),
                Err(e) => tr("Could not change the profile: %1").replacen("%1", &e.to_string(), 1),
            };
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.invoke_action(format!("as_message:{footer}").into())
            });
        });
    }

    /// `QMessageBox::question`: Yes runs `action`.
    fn confirm(&self, text: &str, action: &str) {
        if let Some(ui) = self.ui.upgrade() {
            ui.set_confirm_action(action.into());
            ui.set_confirm_text(text.into());
        }
    }

    /// "Remove %1?" with `HopReferenceWarning`; the last group is never removed.
    fn ask_delete_group(&self, gid: i64) {
        let Some(db) = self.db() else { return };
        let groups = db.groups().unwrap_or_default();
        let Some(group) = groups.iter().find(|g| g.id == gid) else {
            return;
        };
        if groups.len() <= 1 {
            return;
        }
        let owned: std::collections::HashSet<i64> = db
            .profiles_in_group(gid)
            .unwrap_or_default()
            .iter()
            .map(|p| p.id)
            .collect();
        let text = format!("Remove {}?", group.name) + &hop_warning(&db, &owned, gid);
        self.confirm(&text, &format!("delete_group:{gid}"));
    }

    /// The deletes 1.4.5 asks about first, unless `skip_delete_confirmation`: "Confirmation" with `question`.
    fn confirm_delete(&self, question: String, ids: &[i64], stop_running: bool) {
        if ids.is_empty() {
            return;
        }
        let list = ids.iter().map(i64::to_string).collect::<Vec<_>>().join(",");
        let action = format!("delete_ids:{}:{list}", u8::from(stop_running));
        let skip = self
            .db()
            .and_then(|db| db.setting("skip_delete_confirmation").ok().flatten())
            .is_some_and(|v| v == "true");
        if skip {
            self.action(&action);
        } else {
            self.confirm(&question, &action);
        }
    }

    /// `ProfileService::Delete`: with `stop_running` the running profile stops first; without, it is kept.
    fn delete_ids(&self, stop_running: bool, mut ids: Vec<i64>) {
        let running = self.rt.block_on(self.engine.running_profile());
        if let Some(r) = running
            && ids.contains(&r)
        {
            if stop_running {
                self.stop();
            } else {
                ids.retain(|i| *i != r);
            }
        }
        if let Some(mut db) = self.db() {
            self.delete_profiles(&mut db, &ids);
        }
        self.reload_profiles();
    }

    /// `delete_group`: the running profile stops first when it belongs to the group.
    fn delete_group(&self, gid: i64) {
        let Some(mut db) = self.db() else { return };
        if db.groups().map(|g| g.len()).unwrap_or(0) <= 1 {
            return;
        }
        let running = self.rt.block_on(self.engine.running_profile());
        if running
            .and_then(|id| db.profile(id).ok().flatten())
            .is_some_and(|p| p.gid == gid)
        {
            self.rt.block_on(self.engine.stop());
        }
        if let Err(e) = throne_db::health::notify("delete_group", db.delete_group(gid)) {
            self.message(e.to_string());
        }
        for line in db.take_hop_log() {
            self.log(line);
        }
        self.reload_groups();
        self.refresh_labels();
    }

    /// `DialogManageGroups::refreshGroups`: a `GroupItem` per group in tab order.
    fn render_manage_groups(&self) {
        let (Some(ui), Some(db)) = (self.ui.upgrade(), self.db()) else {
            return;
        };
        let rows: Vec<ManagedGroup> = db
            .groups()
            .unwrap_or_default()
            .iter()
            .map(|g| {
                let mut kind = if g.url.is_empty() {
                    "Basic"
                } else {
                    "Subscription"
                }
                .to_owned();
                if g.archive {
                    kind = format!("Archive {kind}");
                }
                let mut info = Vec::new();
                if !g.url.is_empty() {
                    if g.sub_last_update != 0 {
                        info.push(format!("Last update: {}", display_time(g.sub_last_update)));
                    }
                    let sub = &g.sub_info;
                    if sub.valid && sub.has_quota {
                        let used = sub.upload + sub.download;
                        let remain = if sub.total > 0 {
                            quota_size(sub.total - used)
                        } else {
                            "∞".into()
                        };
                        let expire = if sub.expire > 0 {
                            display_time(sub.expire)
                        } else {
                            "None".into()
                        };
                        info.push(format!(
                            "Used: {} Remain: {remain} Expire: {expire}",
                            quota_size(used)
                        ));
                    }
                }
                ManagedGroup {
                    id: g.id as i32,
                    name: g.name.as_str().into(),
                    r#type: format!("{kind} ({})", g.profile_order.len()).into(),
                    url: g.url.as_str().into(),
                    info: info.join(" | ").into(),
                    subscription: !g.url.is_empty(),
                }
            })
            .collect();
        ui.set_managed_groups(ModelRc::new(VecModel::from(rows)));
    }

    fn manage_groups_clicked(&self, what: &str, gid: i64) {
        match what {
            "update" => self.refresh_groups(vec![gid], crate::subpost::Surface::Diff),
            "edit" => {
                if let Some(g) = self.db().and_then(|db| db.group(gid).ok().flatten()) {
                    self.open_group_dialog(g, false);
                }
            }
            "remove" => self.ask_delete_group(gid),
            "new" => self.open_group_dialog(Group::default(), false),
            "update_all" => self.confirm("Update all subscriptions?", "update_all_confirmed"),
            _ => {}
        }
    }

    /// `showRestartReasons`: an empty list clears the pending restart; a reason joins the others once.
    fn set_restart_reasons(&self, reasons: Vec<&'static str>) {
        {
            let mut view = self.view.borrow_mut();
            if reasons.is_empty() {
                view.restart_reasons.clear();
            }
            for r in reasons {
                if !view.restart_reasons.contains(&r) {
                    view.restart_reasons.push(r);
                }
            }
        }
        self.render_data_view();
    }

    /// `resolve_profile_domains`: each domain server address replaced by its first resolved address.
    fn resolve_domains(&self, profiles: Vec<Profile>) {
        if self.resolving.replace(true) {
            return;
        }
        let pending: Vec<Profile> = profiles
            .into_iter()
            .filter(|p| {
                let a = p.outbound.get_address();
                !a.is_empty() && a.parse::<std::net::IpAddr>().is_err()
            })
            .collect();
        let mut domains: Vec<String> = pending.iter().map(|p| p.outbound.get_address()).collect();
        domains.dedup();
        let mut seen = std::collections::HashSet::new();
        domains.retain(|d| seen.insert(d.clone()));
        let Some(db) = self.db() else {
            return self.resolving.set(false);
        };
        if pending.is_empty() {
            return self.resolving.set(false);
        }
        let settings = crate::assemble::settings(&db);
        let config = match crate::assemble::build_test(&db, &settings, &[]) {
            Ok(b) => b.config.to_string(),
            Err(e) => {
                self.log(
                    crate::i18n::tr("Failed to resolve domains: %1").replace("%1", &e.to_string()),
                );
                return self.resolving.set(false);
            }
        };
        let (engine, weak, db_path) = (self.engine.clone(), self.ui.clone(), self.db_path.clone());
        self.rt.spawn(async move {
            // The core may start a probe box first, then runs 16 lookups at a time with 5 s each.
            let timeout = std::time::Duration::from_millis(
                30_000 + domains.len().div_ceil(16) as u64 * 5_000,
            );
            let req = throne_proto::ResolveDomainsRequest {
                domains: domains.clone(),
                config: Some(config),
            };
            let reply = match engine.client(std::time::Duration::from_secs(2)).await {
                Some(c) => c
                    .call::<_, throne_proto::ResolveDomainsResponse>(
                        "ResolveDomains",
                        &req,
                        timeout,
                    )
                    .await
                    .map_err(|e| e.to_string()),
                None => Err(crate::i18n::tr("the core did not answer")),
            };
            let mut lines = Vec::new();
            let mut resolved = std::collections::HashMap::new();
            match reply {
                Err(e) => {
                    lines.push(crate::i18n::tr("Failed to resolve domains: %1").replace("%1", &e))
                }
                Ok(r) => {
                    for d in &r.results {
                        match d.addresses.first() {
                            Some(a) => {
                                resolved.insert(d.domain().to_owned(), a.clone());
                            }
                            None => lines.push(
                                crate::i18n::tr("Failed to resolve %1: %2")
                                    .replacen("%1", d.domain(), 1)
                                    .replacen("%2", d.error(), 1),
                            ),
                        }
                    }
                }
            }
            if let Ok(db) = Database::open(&db_path) {
                for p in pending {
                    let Some(address) = resolved.get(&p.outbound.get_address()) else {
                        continue;
                    };
                    // Saved over the stored row, so an edit made meanwhile keeps everything else.
                    if let Ok(Some(mut current)) = db.profile(p.id) {
                        current.outbound.set_address(address);
                        let _ = db.save_profile(&current);
                    }
                }
            }
            let _ = weak.upgrade_in_event_loop(move |ui| {
                for l in lines {
                    push_log(&ui, l);
                }
                ui.invoke_action("resolve_done".into());
            });
        });
    }

    /// `OpenDashboard`: the sing-box API's dashboard in the browser, offering to download it first.
    fn open_dashboard(&self) {
        let Some(db) = self.db() else { return };
        let port = crate::assemble::settings(&db).core_box_api_port;
        if port <= 0 {
            return self.message(
                "The sing-box API is disabled. Set a listen port in Settings > Integration Settings > Core APIs.",
            );
        }
        if self.rt.block_on(self.engine.running_profile()).is_none() {
            return self
                .message("Start a profile first; the dashboard is served by the running core.");
        }
        crate::dashboard::seed_api(&self.data_dir);
        if crate::dashboard::installed(&self.data_dir) {
            return self.show_dashboard();
        }
        self.confirm(
            "The dashboard is not installed yet. Download it now?",
            "dashboard_download_confirmed",
        );
    }

    fn show_dashboard(&self) {
        let Some(db) = self.db() else { return };
        let settings = crate::assemble::settings(&db);
        crate::dashboard::seed_api(&self.data_dir);
        let url = crate::dashboard::url(settings.core_box_api_port, &settings.core_box_api_secret);
        let opener = if cfg!(windows) {
            "explorer"
        } else if cfg!(target_os = "macos") {
            "open"
        } else {
            "xdg-open"
        };
        if let Err(e) = std::process::Command::new(opener).arg(&url).spawn() {
            self.message(format!("Could not open {url}: {e}"));
        }
    }

    /// The dashboard archive, unpacked by the core's `InstallDashboard`.
    fn download_dashboard(&self) {
        static BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if BUSY.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return self.message("Cannot start\n\nA dashboard download is already running");
        }
        let settings = self
            .db()
            .map(|db| crate::assemble::settings(&db))
            .unwrap_or_default();
        let (engine, weak, dir) = (self.engine.clone(), self.ui.clone(), self.data_dir.clone());
        self.rt.spawn(async move {
            let archive = dir.join("throne-dashboard.zip");
            let fetched = tokio::task::spawn_blocking(move || {
                // `DownloadAsset(…, useProxy = true)`.
                crate::data_view::download_reporting(
                    "throne-dashboard.zip",
                    crate::dashboard::DOWNLOAD_URL,
                    256 * 1024 * 1024,
                    settings.net_insecure,
                    crate::net::route(&settings, true),
                )
            })
            .await
            .unwrap_or_else(|e| Err(e.to_string()));
            let mut error = match fetched {
                Ok((status, _, _)) if !(200..300).contains(&status) => {
                    format!("Download failed: server returned HTTP status {status}.")
                }
                Ok((_, _, body)) if body.is_empty() => {
                    "Download failed: the server sent nothing.".to_owned()
                }
                Ok((_, _, body)) => std::fs::write(&archive, body)
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_default(),
                Err(e) => e,
            };
            if error.is_empty() {
                let target = dir.join(throne_config::API_DASHBOARD_DIR);
                let req = throne_proto::InstallDashboardRequest {
                    archive_path: Some(archive.to_string_lossy().into_owned()),
                    target_dir: Some(target.to_string_lossy().into_owned()),
                };
                error = match engine.client(std::time::Duration::from_secs(5)).await {
                    Some(c) => match c.install_dashboard(&req).await {
                        Ok(r) => r.error().to_owned(),
                        Err(e) => e.to_string(),
                    },
                    None => "The core did not answer.".to_owned(),
                };
            }
            let _ = std::fs::remove_file(&archive);
            BUSY.store(false, std::sync::atomic::Ordering::SeqCst);
            let _ = weak.upgrade_in_event_loop(move |ui| {
                if error.is_empty() {
                    ui.invoke_action("menu_open_dashboard".into());
                } else {
                    ui.set_message(format!("Failed to install the dashboard\n\n{error}").into());
                }
            });
        });
    }

    /// Forwards an action to the IP Lists and Find resolvers dialogs.
    fn scangui(&self, name: &str) {
        let Some(ui) = self.ui.upgrade() else { return };
        let (state, form_profile) = {
            let v = self.view.borrow();
            (v.scangui.clone(), v.form.as_ref().map(|f| f.profile_id))
        };
        let saved = |id| {
            self.note_profile_edited(id);
            self.reload_profiles();
        };
        let env = crate::scanner_gui::Env {
            ui: &ui,
            db_path: &self.db_path,
            scanner: self.scanner.as_ref(),
            current_profile: self.current_profile(),
            form_profile,
            profile_saved: &saved,
        };
        state.action(&env, name);
    }

    /// `DialogWarpFinder::start`: a fresh search from the profile as it is now.
    fn warp_finder_start(&self) {
        self.warp_finder_forget();
        let Some(m) = self.scanner.clone() else {
            return;
        };
        let id = self.view.borrow().wf_profile;
        let base = (self.form_warp_draft(id))
            .or_else(|| self.db().and_then(|db| db.profile(id).ok().flatten()))
            .ok_or_else(|| crate::i18n::tr("The profile was deleted meanwhile."))
            .and_then(|p| {
                throne_model::scanner::profiles::clone_warp_scan_base(&p).map_err(crate::i18n::tr)
            });
        {
            let mut view = self.view.borrow_mut();
            view.wf_hits.clear();
            view.wf_started = Some(std::time::Instant::now());
            match base.and_then(|b| m.start_warp_finder(&b)) {
                Ok(run) => {
                    view.wf_run = Some(run);
                    view.wf_error.clear();
                }
                Err(e) => {
                    view.wf_error = if e.is_empty() {
                        crate::i18n::tr("The search could not be started")
                    } else {
                        e
                    };
                }
            }
        }
        if let Some(ui) = self.ui.upgrade() {
            ui.set_wf_row(-1);
        }
        self.render_warp_finder();
    }

    /// `forgetRun`.
    fn warp_finder_forget(&self) {
        if let (Some(id), Some(m)) = (self.view.borrow_mut().wf_run.take(), &self.scanner) {
            m.forget_warp_finder(id);
        }
    }

    /// `DialogWarpFinder::refresh`.
    fn render_warp_finder(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if !ui.get_wf_open() {
            return;
        }
        let tr = crate::i18n::tr;
        let (run, error, started) = {
            let v = self.view.borrow();
            (v.wf_run, v.wf_error.clone(), v.wf_started)
        };
        let m = self.scanner.as_ref();
        let running = run.zip(m).is_some_and(|(id, m)| m.is_running(id));
        let live = run
            .zip(m)
            .map(|(id, m)| m.live_state(id))
            .unwrap_or_default();
        let found = live.hits.len();
        let (status, role) = if run.is_none() {
            (error, "danger")
        } else if running {
            let s = if live.stopping {
                tr("Stopping")
            } else if live.stage.is_empty() {
                tr("Preparing")
            } else {
                live.stage.clone()
            };
            (s, "")
        } else if found > 0 {
            let seconds = if live.total > 0 {
                live.tested.min(live.total)
            } else {
                started.map_or(0, |s| s.elapsed().as_secs())
            };
            (
                tr("Found %n endpoint(s) in %1 s")
                    .replace("%n", &found.to_string())
                    .replace("%1", &seconds.to_string()),
                "success",
            )
        } else if !live.error.is_empty() {
            (live.error.clone(), "danger")
        } else {
            (
                live.log
                    .last()
                    .cloned()
                    .unwrap_or_else(|| tr("No working endpoint found")),
                "",
            )
        };
        let detail = if running && !live.stopping {
            live.log.last().cloned().unwrap_or_default()
        } else {
            String::new()
        };
        ui.set_wf_status(status.into());
        ui.set_wf_status_role(role.into());
        ui.set_wf_detail(detail.into());
        ui.set_wf_running(running);
        if live.total == 0 {
            ui.set_wf_progress(-1.0);
            ui.set_wf_progress_text(SharedString::new());
        } else {
            let tested = live.tested.min(live.total);
            ui.set_wf_progress(tested as f32 / live.total as f32);
            ui.set_wf_progress_text(
                tr("%1 s of %2 s")
                    .replacen("%1", &tested.to_string(), 1)
                    .replacen("%2", &live.total.to_string(), 1)
                    .into(),
            );
        }
        ui.set_wf_found_text(tr("Found %n").replace("%n", &found.to_string()).into());
        let mut notices = Vec::new();
        if live.warp_junk {
            notices.push(tr("Plain WireGuard is blocked on this network, but it gets through with AmneziaWG junk packets. Using an endpoint turns them on."));
        }
        if live.warp_http2 {
            notices.push(tr("HTTP/3 is blocked on this network, but HTTP/2 gets through. Using an endpoint turns on the fallback to HTTP/2."));
        }
        let origin = self.view.borrow().wf_origin.clone();
        if !origin.is_empty() {
            notices.push(tr("This profile dials %1 instead of its own address. Using an endpoint switches it back to its own address.").replace("%1", &origin));
        }
        ui.set_wf_notices(notices.join("\n").into());
        ui.set_wf_run_text(
            if running {
                tr("Stop")
            } else {
                tr("Search again")
            }
            .into(),
        );
        ui.set_wf_run_enabled(!running || !live.stopping);
        // `showHits`: rebuilt only when they change; the selection follows the best until the user picks.
        if live.hits != self.view.borrow().wf_hits {
            let unknown = "\u{2014}".to_owned();
            let rows: Vec<ModelRc<StandardListViewItem>> = live
                .hits
                .iter()
                .map(|h| {
                    let cells = [
                        if h.port > 0 {
                            throne_model::scanner::format_target(&h.cidr, h.port)
                        } else {
                            h.cidr.clone()
                        },
                        if h.latency_ms > 0 {
                            format!("{} ms", h.latency_ms)
                        } else {
                            unknown.clone()
                        },
                        if h.loss_pct >= 0 {
                            format!("{}%", h.loss_pct)
                        } else {
                            unknown.clone()
                        },
                    ];
                    ModelRc::new(VecModel::from(
                        cells
                            .into_iter()
                            .map(|c| StandardListViewItem::from(SharedString::from(c)))
                            .collect::<Vec<_>>(),
                    ))
                })
                .collect();
            let had = !self.view.borrow().wf_hits.is_empty();
            ui.set_wf_rows(ModelRc::new(VecModel::from(rows)));
            if !had || ui.get_wf_row() < 0 {
                ui.set_wf_row(if live.hits.is_empty() { -1 } else { 0 });
            }
            self.view.borrow_mut().wf_hits = live.hits.clone();
        }
    }

    /// `useSelected` and `applyFoundWarpEndpoint`.
    fn warp_finder_use(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let row = ui.get_wf_row();
        let (entry, run, id) = {
            let v = self.view.borrow();
            (
                usize::try_from(row)
                    .ok()
                    .and_then(|r| v.wf_hits.get(r).cloned()),
                v.wf_run,
                v.wf_profile,
            )
        };
        let Some(entry) = entry else { return };
        let live = run
            .zip(self.scanner.as_ref())
            .map(|(r, m)| m.live_state(r))
            .unwrap_or_default();
        self.warp_finder_forget();
        ui.set_wf_open(false);
        if self.form_warp_use(id, &entry, live.warp_junk, live.warp_http2) {
            return;
        }
        let title = "Find WARP endpoint";
        let Some(db) = self.db() else { return };
        let Some(mut profile) = db.profile(id).ok().flatten() else {
            return self.message(format!("{title}\n\nThe profile was deleted meanwhile."));
        };
        let overridden = db.with_endpoints(|e| !e.effective(&profile).address.is_empty());
        if !throne_model::scanner::profiles::apply_warp_endpoint(
            &mut profile,
            &entry,
            live.warp_junk,
            live.warp_http2,
            overridden,
        ) {
            return self.message(format!(
                "{title}\n\n\"{}\" is no longer a WARP profile.",
                profile.name()
            ));
        }
        // `ClearTestResults`.
        profile.latency = 0;
        profile.latency_at = 0;
        profile.dl_speed.clear();
        profile.ul_speed.clear();
        profile.test_country.clear();
        profile.ip_out.clear();
        profile.service_checks.clear();
        if let Err(e) = throne_db::health::notify("save_profile", db.save_profile(&profile)) {
            return self.message(e.to_string());
        }
        self.note_profile_edited(id);
        self.reload_profiles();
    }

    /// `on_menu_remove_invalid_triggered`: every profile of the group the core would refuse.
    fn remove_invalid(&self) {
        let Some(gid) = self.current_gid() else {
            return;
        };
        let (engine, weak, db_path) = (self.engine.clone(), self.ui.clone(), self.db_path.clone());
        self.rt.spawn(async move {
            let (rows, settings, members) = {
                let Ok(db) = Database::open(&db_path) else {
                    return;
                };
                (
                    crate::validity::Rows::load(&db),
                    crate::assemble::settings(&db),
                    db.profiles_in_group(gid).unwrap_or_default(),
                )
            };
            let Some(client) = engine.client(std::time::Duration::from_secs(2)).await else {
                crate::logbuf::push("Failed to Call the Core: IPC error");
                return;
            };
            let mut doomed = Vec::new();
            let mut unreachable = false;
            for p in members {
                if !crate::validity::is_valid(&rows, &settings, &client, &p, &mut unreachable).await
                {
                    doomed.push(p);
                }
            }
            let Ok(db) = Database::open(&db_path) else {
                return;
            };
            let mut preview = String::new();
            for (i, p) in doomed.iter().enumerate() {
                preview += &format!("{}\n", throne_model::subscription::display_type_and_name(p));
                if i + 1 == REMOVE_PREVIEW_LIMIT {
                    preview += "...";
                    break;
                }
            }
            let ids: Vec<i64> = doomed.iter().map(|p| p.id).collect();
            let question = format!("Remove {} Invalid item(s) ?\n{preview}", ids.len())
                + &hop_warning(&db, &ids.iter().copied().collect(), -1);
            let _ = weak.upgrade_in_event_loop(move |ui| {
                if ids.is_empty() {
                    return;
                }
                let list = ids.iter().map(i64::to_string).collect::<Vec<_>>().join(",");
                ui.invoke_action(
                    format!(
                        "confirm_delete:{}:{list}",
                        question.replace(':', "\u{F8FF}")
                    )
                    .into(),
                );
            });
        });
    }

    /// `CheckUpdate`: the newest release for this platform, offered when it is newer than this build.
    fn check_update(&self) {
        let Some(search) = crate::update::platform_search() else {
            return self.message("Update\n\nNot official support platform");
        };
        let allow_beta = self
            .db()
            .and_then(|db| db.setting("allow_beta_update").ok().flatten())
            .is_some_and(|v| v == "true");
        let weak = self.ui.clone();
        let data_dir = self.data_dir.clone();
        let settings = self
            .db()
            .map(|db| crate::assemble::settings(&db))
            .unwrap_or_default();
        self.rt.spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                let get = |url: &str, headers: &[(&str, String)]| {
                    // Releases carry no checksum or signature, so TLS is all that vouches for them: never insecure.
                    throne_sub::http_get_via(
                        url,
                        headers,
                        16 * 1024 * 1024,
                        throne_sub::DEFAULT_USER_AGENT,
                        false,
                        crate::net::route(&settings, false),
                    )
                };
                let (status, _, body) = get(
                    &format!("https://api.github.com/repos/{}/releases", crate::update::REPOSITORY),
                    &[],
                )?;
                if !(200..300).contains(&status) {
                    return Err(format!("HTTP {status}\n{}", String::from_utf8_lossy(&body)));
                }
                let releases: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
                let Some(release) = crate::update::pick_release(&releases, search, allow_beta) else {
                    return Ok(None);
                };
                if !crate::update::is_newer(env!("CARGO_PKG_VERSION"), &release.tag) {
                    return Ok(None);
                }
                let notes = get(
                    &format!(
                        "https://api.github.com/repos/{}/contents/CHANGELOG.md?ref={}",
                        crate::update::REPOSITORY,
                        release.tag
                    ),
                    &[("Accept", "application/vnd.github.raw+json".to_owned())],
                )
                .ok()
                .filter(|(s, _, _)| (200..300).contains(s))
                .map(|(_, _, b)| {
                    crate::update::release_notes(&String::from_utf8_lossy(&b), env!("CARGO_PKG_VERSION"), &release.tag)
                })
                .unwrap_or_default();
                Ok(Some((release, notes)))
            })
            .await
            .unwrap_or_else(|e| Err(e.to_string()));
            // The updater replaces the install, so it runs only for a portable install whose data is beside it.
            let exe_dir = std::env::current_exe().ok().and_then(|e| e.parent().map(std::path::Path::to_path_buf));
            let portable = exe_dir.is_some_and(|d| d.join("config") == data_dir);
            let _ = weak.upgrade_in_event_loop(move |ui| match result {
                Err(e) => ui.set_message(format!("Update\n\nRequesting update error: {e}").into()),
                Ok(None) => ui.set_message("Update\n\nNo update".into()),
                Ok(Some((release, notes))) => {
                    let tr = crate::i18n::tr;
                    ui.set_update_heading(
                        tr("Throne %1 is available, you are using %2.")
                            .replacen("%1", &release.tag, 1)
                            .replacen("%2", env!("CARGO_PKG_VERSION"), 1)
                            .into(),
                    );
                    ui.set_update_notes(update_note_lines(&notes));
                    ui.set_update_notice(SharedString::new());
                    ui.set_update_can_update(portable);
                    ui.set_update_title(
                        if release.prerelease { tr("Update (Pre-release)") } else { tr("Update") }.into(),
                    );
                    ui.invoke_action(format!("update_offer:{}", serde_json::json!({
                        "tag": release.tag, "html": release.html_url, "dl": release.download_url, "pre": release.prerelease
                    })).into());
                }
            });
        });
    }

    /// The update's zip into the config directory, then "restart to install?".
    fn download_update(&self) {
        static BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        let Some(release) = self.view.borrow().update.clone() else {
            return;
        };
        if BUSY.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return self.message("Cannot start\n\nLast download request has not finished yet");
        }
        let (weak, zip) = (self.ui.clone(), self.data_dir.join("Throne.zip"));
        let settings = self
            .db()
            .map(|db| crate::assemble::settings(&db))
            .unwrap_or_default();
        self.rt.spawn(async move {
            let error = tokio::task::spawn_blocking(move || {
                match crate::data_view::download_reporting(
                    "Throne.zip",
                    &release.download_url,
                    512 * 1024 * 1024,
                    false,
                    crate::net::route(&settings, false),
                ) {
                    Ok((status, _, _)) if !(200..300).contains(&status) => {
                        format!("Download failed: server returned HTTP status {status}.")
                    }
                    Ok((_, _, body)) => std::fs::write(&zip, body)
                        .err()
                        .map(|e| e.to_string())
                        .unwrap_or_default(),
                    Err(e) => e,
                }
            })
            .await
            .unwrap_or_else(|e| e.to_string());
            BUSY.store(false, std::sync::atomic::Ordering::SeqCst);
            let _ = weak.upgrade_in_event_loop(move |ui| {
                if error.is_empty() {
                    ui.set_confirm_action("update_install".into());
                    ui.set_confirm_text("Update is ready, restart to install?".into());
                } else {
                    ui.set_message(format!("Failed to download update assets\n\n{error}").into());
                }
            });
        });
    }

    /// `ThemeManager::ApplyTheme` with the saved theme.
    fn apply_theme(&self) {
        let (Some(ui), Some(db)) = (self.ui.upgrade(), self.db()) else {
            return;
        };
        let theme = db.setting("theme").ok().flatten().unwrap_or_default();
        ui.set_theme(crate::theme::slint_theme(&theme));
        ui.invoke_apply_theme();
        let font = db.setting("font").ok().flatten().unwrap_or_default();
        let size = db
            .setting("font_size")
            .ok()
            .flatten()
            .and_then(|v| v.trim().parse::<i32>().ok())
            .unwrap_or(0);
        ui.invoke_apply_font(font.trim().into(), size);
        let log_family = db
            .setting("log_font_family")
            .ok()
            .flatten()
            .unwrap_or_default();
        let log_size = db
            .setting("log_font_size")
            .ok()
            .flatten()
            .and_then(|v| v.trim().parse::<i32>().ok())
            .filter(|n| *n > 0)
            .unwrap_or(size);
        ui.invoke_apply_log_font(log_family.trim().into(), log_size);
    }

    /// `DialogEditGroupAdvanced`'s constructor, on the options the group editor holds.
    fn open_group_advanced(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let Some((options, endpoint)) = self
            .view
            .borrow()
            .group_dialog
            .as_ref()
            .map(|s| (s.group.sub_options.clone(), s.group.endpoint.clone()))
        else {
            return;
        };
        // `loadEndpoint`.
        let lists: Vec<(i64, String)> = (self.db())
            .and_then(|db| db.ip_lists(false).ok())
            .unwrap_or_default()
            .into_iter()
            .map(|l| (l.id, l.name))
            .collect();
        let (choices, mode, list) = crate::group_advanced::endpoint_choices(&endpoint, &lists);
        let mut form = crate::group_advanced::load(&options);
        form.endpoint_mode = mode;
        form.endpoint_list = list;
        if endpoint.mode == throne_model::endpoint::EndpointMode::Address {
            form.endpoint_address = endpoint.address.into();
        }
        self.view.borrow_mut().ga_endpoint = choices;
        ui.set_ga_form(form);
        let known: Vec<&str> = crate::group_advanced::PROTOCOLS
            .iter()
            .map(|(id, _)| *id)
            .collect();
        let types: Vec<crate::GroupAdvancedType> = crate::group_advanced::PROTOCOLS
            .iter()
            .map(|(id, label)| crate::GroupAdvancedType {
                label: crate::i18n::tr(label).into(),
                checked: options.type_exclude.iter().any(|t| t == id),
            })
            .collect();
        ui.set_ga_types(ModelRc::new(VecModel::from(types)));
        self.view.borrow_mut().ga_unknown_types = options
            .type_exclude
            .iter()
            .filter(|t| !known.contains(&t.as_str()))
            .cloned()
            .collect();
        self.render_group_advanced();
        ui.set_ga_open(true);
    }

    /// The texts that follow the settings and the values: Keep default (…) items, HWID fields, hints, problems.
    fn render_group_advanced(&self) {
        let (Some(ui), Some(db)) = (self.ui.upgrade(), self.db()) else {
            return;
        };
        let settings = crate::assemble::settings(&db);
        let form = ui.get_ga_form();
        let d = throne_model::subscription::resolve_identity(
            &settings,
            throne_sub::DEFAULT_USER_AGENT,
            throne_sub::device_details(&self.data_dir),
            None,
        );
        let keep = |what: &str| format!("Keep default ({what})");
        let strings = |v: Vec<String>| {
            ModelRc::new(VecModel::from(
                v.into_iter().map(SharedString::from).collect::<Vec<_>>(),
            ))
        };
        let tls = ["Auto", "TLS 1.2", "TLS 1.3"];
        let http = ["Auto", "HTTP/1.1"];
        let sent = match form.send_hwid {
            1 => true,
            2 => false,
            _ => d.send_hwid,
        };
        let problems = crate::group_advanced::problems(&form);
        let error = |key: &str| {
            problems
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, p)| p.clone())
                .unwrap_or_default()
        };
        let (subscription, profiles) = {
            let view = self.view.borrow();
            let gid = view.group_dialog.as_ref().map_or(-1, |s| s.group.id);
            (
                ui.get_group_dialog().r#type == 1,
                db.profiles_in_group(gid).map(|p| p.len()).unwrap_or(0),
            )
        };
        let view = crate::GroupAdvancedView {
            subscription,
            ua_placeholder: d.user_agent.clone().into(),
            tls_items: strings(
                std::iter::once(keep(tls[d.tls_version.clamp(0, 2) as usize]))
                    .chain(tls.iter().map(|s| s.to_string()))
                    .collect(),
            ),
            http_items: strings(
                std::iter::once(keep(http[d.http_version.clamp(0, 1) as usize]))
                    .chain(http.iter().map(|s| s.to_string()))
                    .collect(),
            ),
            hwid_items: strings(vec![
                keep(if d.send_hwid { "On" } else { "Off" }),
                "On".into(),
                "Off".into(),
            ]),
            server_items: strings(vec![
                keep(if settings.sub_respect_server_interval {
                    "Use"
                } else {
                    "Ignore"
                }),
                "Use".into(),
                "Ignore".into(),
            ]),
            interval_placeholder: format!(
                "Minutes between automatic updates of this subscription; 0: {}",
                keep(&if settings.sub_auto_update >= 30 {
                    format!("{} min", settings.sub_auto_update)
                } else {
                    "Off".to_owned()
                })
            )
            .into(),
            hwid_placeholders: strings(vec![
                d.device.hwid.clone(),
                d.device.os.clone(),
                d.device.os_version.clone(),
                d.device.model.clone(),
            ]),
            hwid_enabled: sent,
            country_hint: crate::group_advanced::country_hint(&form.country_filter, profiles)
                .into(),
            errors: strings(
                [
                    "user_agent",
                    "hwid",
                    "hwid_os",
                    "hwid_os_version",
                    "hwid_model",
                    "name_filter",
                    "name_exclude",
                    "country_filter",
                    "update_interval",
                ]
                .iter()
                .map(|k| error(k))
                .collect(),
            ),
            ..Default::default()
        };
        // `syncEndpoint`: an IP list's hint, and the fixed address's rule.
        let choices = self.view.borrow().ga_endpoint.clone();
        let source = crate::group_advanced::endpoint_source(&form, &choices);
        let hint = if source.mode == throne_model::endpoint::EndpointMode::IpList {
            crate::group_advanced::endpoint_hint(&db.with_endpoints(|e| e.resolve(&source)))
        } else {
            String::new()
        };
        let tr_all = |v: Vec<String>| strings(v.iter().map(|s| crate::i18n::tr(s)).collect());
        ui.set_ga_view(crate::GroupAdvancedView {
            endpoint_modes: tr_all(
                (choices.modes.iter())
                    .map(|m| crate::group_advanced::endpoint_mode_label(*m).to_owned())
                    .collect(),
            ),
            endpoint_lists: tr_all(choices.list_names.clone()),
            endpoint_hint: hint.into(),
            endpoint_error: crate::group_advanced::endpoint_address_problem(&form, &choices)
                .unwrap_or_default()
                .into(),
            ..view
        });
    }

    /// `accept`: the options back into the group editor; saved with the group.
    fn group_advanced_accepted(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let form = ui.get_ga_form();
        let choices = self.view.borrow().ga_endpoint.clone();
        if !crate::group_advanced::problems(&form).is_empty()
            || crate::group_advanced::endpoint_address_problem(&form, &choices).is_some()
        {
            return self.render_group_advanced();
        }
        let types: Vec<bool> = ui.get_ga_types().iter().map(|t| t.checked).collect();
        let unknown = self.view.borrow().ga_unknown_types.clone();
        if let Some(state) = self.view.borrow_mut().group_dialog.as_mut() {
            crate::group_advanced::store(&form, &types, &unknown, &mut state.group.sub_options);
            state.group.endpoint = crate::group_advanced::endpoint_source(&form, &choices);
        }
        ui.set_ga_open(false);
    }

    /// `showCommandPalette`: an empty query, the commands by menu.
    fn palette_open(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if self.view.borrow().palette_entries.is_empty() {
            let mut entries =
                crate::palette::commands(include_str!("../ui/main.slint"), "palette_open");
            entries.extend(crate::palette::settings());
            self.view.borrow_mut().palette_entries = entries;
        }
        ui.set_palette_query(SharedString::new());
        ui.set_palette_open(true);
        self.palette_render("");
    }

    /// A command's switch (`QAction::isChecked` of a checkable one) and whether it can run, as the window shows
    /// them now.
    fn palette_command_state(ui: &MainWindow, action: &str) -> (Option<bool>, bool) {
        let state = crate::palette::CHECKABLE
            .contains(&action)
            .then(|| match action {
                "actionStart_with_system" => ui.get_autorun(),
                "actionRemember_last_proxy" => ui.get_remember_last(),
                "actionAllow_LAN" => ui.get_allow_lan(),
                "menu_exit_server" => !ui.get_exit_warp(),
                "menu_exit_warp" => ui.get_exit_warp(),
                _ => ui.get_adblock(),
            });
        let enabled = match action {
            "actionCheck_For_Update" => ui.get_updater_available(),
            _ => true,
        };
        (state, enabled)
    }

    /// `refilter`: the rows for `query`, the first runnable entry selected; with `keep`, the selected row stays
    /// (a command toggled elsewhere while the palette is open).
    fn palette_render(&self, query: &str) {
        self.palette_render_keep(query, false);
    }

    fn palette_render_keep(&self, query: &str, keep: bool) {
        use crate::palette::{Kind, Row};
        let Some(ui) = self.ui.upgrade() else { return };
        // `action->shortcut()`: the window's shortcuts by action.
        let shortcuts: std::collections::HashMap<String, String> = {
            let json = self
                .db()
                .and_then(|db| db.setting("shortcuts").ok().flatten())
                .unwrap_or_else(|| "{}".into());
            crate::shortcuts::table(&json)
                .into_iter()
                .map(|(seq, action)| (action, seq))
                .collect()
        };
        let mut view = self.view.borrow_mut();
        let rows = crate::palette::match_rows(&view.palette_entries, query);
        let shown: Vec<crate::PaletteRow> = rows
            .iter()
            .map(|r| match r {
                Row::Header(h) => crate::PaletteRow {
                    header: true,
                    before: h.into(),
                    ..Default::default()
                },
                Row::Entry {
                    index,
                    match_start,
                    match_len,
                } => {
                    let e = &view.palette_entries[*index];
                    let (a, rest) = e.label.split_at((*match_start).min(e.label.len()));
                    let cut = rest
                        .char_indices()
                        .map(|(i, _)| i)
                        .chain(std::iter::once(rest.len()))
                        .find(|i| *i >= *match_len)
                        .unwrap_or(rest.len());
                    let (m, b) = rest.split_at(cut);
                    let blocked = match e.kind {
                        Kind::Command => unported(&e.action)
                            .map(|_| crate::i18n::tr("not supported by throne-rs yet"))
                            .unwrap_or_default(),
                        Kind::Setting => String::new(),
                    };
                    let (state, enabled) = match e.kind {
                        Kind::Command => Self::palette_command_state(&ui, &e.action),
                        Kind::Setting => (None, true),
                    };
                    let keys: Vec<SharedString> = match e.kind {
                        Kind::Command => shortcuts
                            .get(&e.action)
                            .map(|seq| crate::palette::key_caps(seq))
                            .unwrap_or_default()
                            .into_iter()
                            .map(SharedString::from)
                            .collect(),
                        Kind::Setting => Vec::new(),
                    };
                    crate::PaletteRow {
                        header: false,
                        before: a.into(),
                        matched: m.into(),
                        after: b.into(),
                        path: e.path.clone().into(),
                        tip: crate::palette::tip(&e.label, state, &e.path).into(),
                        blocked: blocked.into(),
                        disabled: !enabled,
                        state: state.map_or(-1, i32::from),
                        keys: ModelRc::new(VecModel::from(keys)),
                    }
                }
            })
            .collect();
        let first = shown
            .iter()
            .position(|r| !r.header && r.blocked.is_empty() && !r.disabled);
        view.palette_rows = rows;
        drop(view);
        let current = ui.get_palette_current();
        let keep = keep && usize::try_from(current).is_ok_and(|c| c < shown.len());
        ui.set_palette_rows(ModelRc::new(VecModel::from(shown)));
        if !keep {
            ui.set_palette_current(first.map_or(-1, |i| i as i32));
        }
    }

    /// Up/Down: the next entry, past the headings.
    fn palette_move(&self, delta: i32) {
        let Some(ui) = self.ui.upgrade() else { return };
        let rows = self.view.borrow().palette_rows.len() as i32;
        let mut i = ui.get_palette_current();
        loop {
            i += delta;
            if i < 0 || i >= rows {
                return;
            }
            if matches!(
                self.view.borrow().palette_rows[i as usize],
                crate::palette::Row::Entry { .. }
            ) {
                ui.set_palette_current(i);
                return;
            }
        }
    }

    /// `activate`: a command runs its action; a setting opens its dialog at its tab.
    fn palette_activate(&self, row: i32) {
        let Some(ui) = self.ui.upgrade() else { return };
        let entry = {
            let view = self.view.borrow();
            match usize::try_from(row)
                .ok()
                .and_then(|r| view.palette_rows.get(r))
            {
                Some(crate::palette::Row::Entry { index, .. }) => {
                    view.palette_entries.get(*index).cloned()
                }
                _ => None,
            }
        };
        let Some(entry) = entry else { return };
        if entry.kind == crate::palette::Kind::Command
            && (unported(&entry.action).is_some()
                || !Self::palette_command_state(&ui, &entry.action).1)
        {
            return;
        }
        ui.set_palette_open(false);
        if let Some(rest) = entry.action.strip_prefix("settings:") {
            use crate::settings_dialog::Dialog;
            let mut parts = rest.splitn(3, ':');
            let mut num = || {
                parts
                    .next()
                    .and_then(|p| p.parse::<usize>().ok())
                    .unwrap_or(0)
            };
            let (d, tab) = (num(), num());
            let key = rest.splitn(3, ':').nth(2).unwrap_or_default().to_owned();
            let dialog = [
                Dialog::Basic,
                Dialog::Routing,
                Dialog::Tun,
                Dialog::Preset,
                Dialog::Integration,
            ][d.min(4)];
            self.open_settings(dialog);
            self.settings_tab(tab);
            self.settings_reveal(&key);
        } else {
            self.action(&entry.action);
        }
    }

    /// `SettingsIndex::Reveal`: the row of `key` scrolled into view, its field focused and outlined, once the tab's
    /// rows are laid out.
    fn settings_reveal(&self, key: &str) {
        let Some(row) = self.settings_row_of(key) else {
            return;
        };
        let weak = self.ui.clone();
        slint::Timer::single_shot(std::time::Duration::from_millis(50), move || {
            if let Some(ui) = weak.upgrade() {
                let g = ui.global::<crate::SettingsReveal>();
                g.set_row(row as i32);
                g.set_serial(g.get_serial() + 1);
            }
        });
    }

    /// `DialogRuleTester::updateHeader`: the running config's scope, or the routing profiles to build from.
    fn rt_header(&self) {
        let (Some(ui), Some(db)) = (self.ui.upgrade(), self.db()) else {
            return;
        };
        if let Some(rules) = self.rt.block_on(self.engine.running_rules()) {
            let name = db
                .route_profile(rules.route_id)
                .ok()
                .flatten()
                .map(|r| r.name);
            ui.set_rt_scope(
                crate::route_lookup::scope_text(rules.route_id, name.as_deref()).into(),
            );
            ui.set_rt_running(true);
            return;
        }
        let routes = db.route_summaries().unwrap_or_default();
        let ids: Vec<i64> = routes.iter().map(|r| r.id).collect();
        let selected = {
            let view = self.view.borrow();
            view.rt_route_ids
                .get(ui.get_rt_route_index() as usize)
                .copied()
        };
        let current = crate::assemble::settings(&db).current_route_id;
        let index = selected
            .and_then(|id| ids.iter().position(|i| *i == id))
            .or_else(|| ids.iter().position(|i| *i == current))
            .unwrap_or(0);
        ui.set_rt_routes(ModelRc::new(VecModel::from(
            routes
                .into_iter()
                .map(|r| SharedString::from(r.name))
                .collect::<Vec<_>>(),
        )));
        ui.set_rt_route_index(index as i32);
        self.view.borrow_mut().rt_route_ids = ids;
        ui.set_rt_running(false);
    }

    /// `showMessage`: one line, no result.
    fn rt_message(ui: &MainWindow, text: &str) {
        ui.set_rt_headline(text.into());
        ui.set_rt_summary(SharedString::new());
        ui.set_rt_skipped(SharedString::new());
        ui.set_rt_steps(ModelRc::new(
            VecModel::<ModelRc<StandardListViewItem>>::default(),
        ));
    }

    /// `runTest`.
    fn rt_test(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if ui.get_rt_busy() {
            return;
        }
        let request = crate::route_lookup::build_request(
            &ui.get_rt_process(),
            &ui.get_rt_domain(),
            &ui.get_rt_ip(),
            ui.get_rt_port().trim().parse().unwrap_or(443),
            crate::route_lookup::NETWORKS
                .get(ui.get_rt_network() as usize)
                .copied()
                .unwrap_or("tcp"),
            crate::route_lookup::PROTOCOLS
                .get(ui.get_rt_protocol() as usize)
                .copied()
                .unwrap_or("auto"),
        );
        let request = match request {
            Ok(r) => r,
            Err(e) => return Self::rt_message(&ui, &e),
        };
        self.view.borrow_mut().rt_request = Some(request.clone());
        self.rt_header();
        match self.rt.block_on(self.engine.running_rules()) {
            Some(rules) => {
                let names = crate::route_lookup::Names {
                    origins: rules.origins,
                    outbound_names: rules.outbound_names,
                    vpn_endpoint_names: self
                        .rt_vpn_names(&crate::vpn_auth::endpoint_profiles_snapshot()),
                    built_with: String::new(),
                };
                self.rt_send(request, names, true);
            }
            None => self.rt_offline(),
        }
    }

    /// `vpnEndpointProfiles` with each profile's name (`profileName`).
    fn rt_vpn_names(
        &self,
        profiles: &std::collections::BTreeMap<String, i64>,
    ) -> std::collections::HashMap<String, String> {
        let Some(db) = self.db() else {
            return Default::default();
        };
        crate::route_lookup::vpn_endpoint_names(profiles, |id| {
            db.profile(id)
                .ok()
                .flatten()
                .map(|p| throne_model::subscription::display_name(&p.outbound))
                .unwrap_or_default()
        })
    }

    /// `testOffline` with `BuildRuleTestConfig`: the config the chosen routing profile would start with,
    /// built from the selected profile, the remembered one, or the first that builds (four tries).
    fn rt_offline(&self) {
        let (Some(ui), Some(db)) = (self.ui.upgrade(), self.db()) else {
            return;
        };
        let Some(mut request) = self.view.borrow().rt_request.clone() else {
            return;
        };
        let route_id = self
            .view
            .borrow()
            .rt_route_ids
            .get(ui.get_rt_route_index() as usize)
            .copied();
        let Some(route_id) = route_id else {
            return Self::rt_message(&ui, &crate::i18n::tr("Select a routing profile to test."));
        };
        if db.route_profile(route_id).ok().flatten().is_none() {
            let e = crate::i18n::tr("The routing profile no longer exists.");
            return Self::rt_message(
                &ui,
                &crate::i18n::tr("Could not build the configuration: %1").replace("%1", &e),
            );
        }
        let settings = crate::assemble::settings(&db);
        let mut candidates: Vec<i64> = self.current_profile().map(|p| p.id).into_iter().collect();
        candidates.push(settings.remember_id);
        let mut all: Vec<i64> = db
            .all_profiles()
            .unwrap_or_default()
            .iter()
            .map(|p| p.id)
            .collect();
        all.sort_unstable();
        candidates.extend(all);
        let (mut tried, mut attempts, mut error) = (Vec::new(), 0, String::new());
        for id in candidates {
            if id < 0 || tried.contains(&id) {
                continue;
            }
            tried.push(id);
            let Some(p) = db.profile(id).ok().flatten() else {
                continue;
            };
            if p.profile_type == "autoselector"
                || throne_model::autoselector::is_xray_full_config(&p.outbound)
            {
                continue;
            }
            match crate::assemble::build_profile(&db, &settings, &p, Some(route_id), false) {
                Ok(built) => {
                    request.config = Some(built.config.to_string());
                    let names = crate::route_lookup::Names {
                        origins: built.rule_origins.clone(),
                        outbound_names: crate::run::outbound_names(&db, id, &built),
                        vpn_endpoint_names: self.rt_vpn_names(&built.vpn_endpoint_profiles),
                        built_with: throne_model::subscription::display_name(&p.outbound),
                    };
                    return self.rt_send(request, names, false);
                }
                Err(e) => {
                    if error.is_empty() {
                        error = e.to_string();
                    }
                    attempts += 1;
                    if attempts >= 4 {
                        break;
                    }
                }
            }
        }
        if error.is_empty() {
            error = crate::i18n::tr(
                "No profile can be used to build the routing configuration: add a proxy profile first.",
            );
        }
        Self::rt_message(
            &ui,
            &crate::i18n::tr("Could not build the configuration: %1").replace("%1", &error),
        );
    }

    /// `send` and `finish`: the core's answer, or a retry offline when the running instance went away.
    fn rt_send(
        &self,
        request: throne_proto::TestRouteRequest,
        names: crate::route_lookup::Names,
        fall_back: bool,
    ) {
        let Some(ui) = self.ui.upgrade() else { return };
        ui.set_rt_busy(true);
        Self::rt_message(&ui, &crate::i18n::tr("Testing…"));
        let (engine, weak) = (self.engine.clone(), self.ui.clone());
        self.rt.spawn(async move {
            let reply = match engine.client(std::time::Duration::from_secs(2)).await {
                Some(c) => c.test_route(&request).await.map_err(|e| e.to_string()),
                None => Err(crate::i18n::tr("the core did not answer")),
            };
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.set_rt_busy(false);
                let failure = match &reply {
                    Err(e) => e.clone(),
                    Ok(r) => r.error().to_owned(),
                };
                if failure.is_empty() {
                    let Ok(reply) = reply else { return };
                    let shown = crate::route_lookup::show_result(&reply, &names);
                    ui.set_rt_headline(shown.headline.into());
                    ui.set_rt_summary(shown.summary.into());
                    ui.set_rt_skipped(shown.skipped.into());
                    let rows: Vec<ModelRc<StandardListViewItem>> = shown
                        .rows
                        .into_iter()
                        .enumerate()
                        .map(|(i, cells)| {
                            let mut cells = cells.to_vec();
                            // 1.4.5 bolds the deciding step.
                            if shown.deciding == Some(i) {
                                cells[0] = format!("▸ {}", cells[0]);
                            }
                            ModelRc::new(VecModel::from(
                                cells
                                    .into_iter()
                                    .map(|c| StandardListViewItem::from(SharedString::from(c)))
                                    .collect::<Vec<_>>(),
                            ))
                        })
                        .collect();
                    ui.set_rt_steps(ModelRc::new(VecModel::from(rows)));
                } else if fall_back && crate::route_lookup::not_running(&failure) {
                    ui.invoke_action("rt_offline_retry".into());
                } else {
                    Self::rt_message(
                        &ui,
                        &crate::i18n::tr("The test failed: %1").replace("%1", &failure),
                    );
                }
            });
        });
    }

    /// `testPanelSeeded`: the data view follows a new test of `total` profiles.
    fn begin_test(
        &self,
        kind: crate::data_view::TestKind,
        total: usize,
    ) -> crate::testrunner::Control {
        let ctl = crate::testrunner::Control::default();
        self.view.borrow_mut().test = Some(TestRun {
            kind,
            total,
            ctl: ctl.clone(),
            stopping: false,
        });
        self.render_data_view();
        ctl
    }

    /// `UpdateDataView`: the most urgent panel's lines.
    fn render_data_view(&self) {
        use crate::data_view as dv;
        let Some(ui) = self.ui.upgrade() else { return };
        let mut state = dv::State {
            download: dv::current_download(),
            ..Default::default()
        };
        let selector = self.engine.selector_view();
        ui.set_as_available(selector.is_some());
        {
            let view = self.view.borrow();
            state.restart_reasons = view
                .restart_reasons
                .iter()
                .map(|r| crate::i18n::tr(r))
                .collect();
            if let Some(t) = &view.test {
                let speed = t
                    .ctl
                    .speed
                    .lock()
                    .ok()
                    .and_then(|s| s.clone())
                    .map(|(id, r)| dv::SpeedReading {
                        profile: self
                            .db()
                            .and_then(|db| db.profile(id).ok().flatten())
                            .map(|p| p.name().to_owned())
                            .unwrap_or_default(),
                        dl: r.dl_speed().to_owned(),
                        ul: r.ul_speed().to_owned(),
                        server_country: r.server_country().to_owned(),
                        server_name: r.server_name().to_owned(),
                    });
                state.test = Some(dv::Test {
                    kind: t.kind,
                    total: t.total,
                    done: t.ctl.done(),
                    stopping: t.stopping,
                    speed,
                });
            }
        }
        // `refresh_auto_selector_view`.
        if let Some(view) = selector
            && let Some(status) = &view.status
        {
            let db = self.db();
            let name = view
                .info
                .members
                .iter()
                .find(|(t, _)| t == status.selected())
                .and_then(|(_, id)| db.as_ref()?.profile(*id).ok().flatten())
                .map_or_else(|| status.selected().to_owned(), |p| p.name().to_owned());
            let t = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as i64);
            state.auto_selector = Some((
                crate::auto_selector_view::summary(status, view.info.upstream, &name, t),
                crate::auto_selector_view::detail(status),
            ));
        }
        if let Some(m) = &self.scanner {
            state.scanner = m.scanner_panel();
        }
        state.vpn_endpoint = self.vpn.trouble();
        state.kill_switch = crate::kill_switch::data_view_line(
            &self.engine.kill_switch().status(),
            self.engine.tun() && self.rt.block_on(self.engine.running_profile()).is_some(),
        );
        let content = dv::build(&state);
        let lines: Vec<DataLine> = content
            .lines
            .into_iter()
            .map(|l| DataLine {
                dim: l.dim,
                spans: ModelRc::new(VecModel::from(
                    l.spans
                        .into_iter()
                        .map(|s| DataSpan {
                            text: s.text.into(),
                            tone: s.tone as i32,
                            action: s.action.into(),
                        })
                        .collect::<Vec<_>>(),
                )),
            })
            .collect();
        ui.set_data_lines(ModelRc::new(VecModel::from(lines)));
        ui.set_data_tip(content.tool_tip.into());
    }

    /// `runningContextOf`: the VPN exit's state while it reports one, else the exit country.
    fn running_detail(&self) -> String {
        let vpn = self.vpn.exit_state();
        if vpn.is_empty() {
            self.view.borrow().running_detail.clone()
        } else {
            vpn
        }
    }

    fn action(&self, name: &str) {
        if (name.starts_with("vpn_auth_") || name.starts_with("url_test_")) && self.vpn.action(name)
        {
            return;
        }
        if name.starts_with("kill_switch_")
            && let Some(ui) = self.ui.upgrade()
            && crate::kill_switch::gui_action(&ui, &self.engine, &self.rt, &self.db_path, name)
        {
            return;
        }
        if name.starts_with("diag_")
            && let Some(ui) = self.ui.upgrade()
            && crate::diagnostics::gui_action(&ui, &self.engine, &self.rt, &self.db_path, name)
        {
            return;
        }
        if self.move_group_action(name) {
            return;
        }
        if self.profiles_table_action(name) {
            return;
        }
        if self.window_action(name)
            || self.group_tab_action(name)
            || self.import_action(name)
            || self.policy_action(name)
            || self.tray_picker_action(name)
        {
            return;
        }
        match name {
            // Internal refreshes posted from background tasks.
            "refresh_labels" => self.refresh_labels(),
            "reload_groups" => self.reload_groups(),
            "reload_profiles" => self.reload_profiles(),
            "menu_stop" => self.stop(),
            "menu_add_from_input" => self.open_new_profile(),
            "actionAdd_profile_from_File" => {
                self.prompt("import_file", "Import from file", "File path", "")
            }
            "menu_add_from_clipboard" => {
                match arboard::Clipboard::new().and_then(|mut c| c.get_text()) {
                    Ok(text) => self.import_text(&text),
                    Err(e) => self.message(format!("Could not read the clipboard: {e}")),
                }
            }
            "menu_add_subscription" => self.open_group_dialog(Group::default(), true),
            "actionAdd_New_Group" => self.open_group_dialog(Group::default(), false),
            "actionEdit_Group" => {
                let group = self
                    .current_gid()
                    .and_then(|gid| self.db()?.group(gid).ok().flatten());
                if let Some(g) = group {
                    self.open_group_dialog(g, false);
                }
            }
            // The pending-restart banner (`RestartActionUrl`, `DismissRestartActionUrl`).
            "restart_pending" => {
                self.set_restart_reasons(Vec::new());
                if let Some(id) = self.rt.block_on(self.engine.running_profile()) {
                    self.start(id);
                }
            }
            "ignore_restart" => self.set_restart_reasons(Vec::new()),
            // Runtime Stats' Check, and Basic Settings' service list loaded or a service toggled.
            "runtime_service_check" => self.check_current_service(),
            "settings_service_list" => self.refresh_service_list(),
            toggle if toggle.starts_with("settings_service:") => {
                if let Some((on, id)) = toggle["settings_service:".len()..].split_once(':') {
                    self.service_toggled(id, on == "1");
                }
            }
            // `testPanelsCleared`.
            "tests_done" => {
                self.view.borrow_mut().test = None;
                self.render_data_view();
            }
            // `menu_stop_testing`: the Stop link goes; StopTests ends the batch running in the core.
            "menu_stop_testing" => {
                let ctl = {
                    let mut view = self.view.borrow_mut();
                    let Some(t) = view.test.as_mut() else { return };
                    t.stopping = true;
                    t.ctl.clone()
                };
                ctl.request_stop();
                self.render_data_view();
                let engine = self.engine.clone();
                self.rt.spawn(async move {
                    if let Some(client) = engine.client(std::time::Duration::from_secs(1)).await {
                        let _ = client.stop_test(&throne_proto::EmptyReq {}).await;
                    }
                });
            }
            // `ProfileService::RemoveUnavailable` after an auto-clearing URL test.
            ids if ids.starts_with("remove_unavailable:") => {
                let ids: Vec<i64> = ids["remove_unavailable:".len()..]
                    .split(',')
                    .filter_map(|i| i.parse().ok())
                    .collect();
                let Some(mut db) = self.db() else { return };
                let profiles: Vec<Profile> = db
                    .all_profiles()
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|p| ids.contains(&p.id))
                    .collect();
                let doomed = self.unavailable(&profiles);
                if !doomed.is_empty() {
                    self.delete_profiles(&mut db, &doomed);
                }
                self.reload_profiles();
            }
            "actionDelete_Group" => {
                if let Some(gid) = self.current_gid() {
                    self.ask_delete_group(gid);
                }
            }
            "menu_manage_groups" => {
                self.render_manage_groups();
                if let Some(ui) = self.ui.upgrade() {
                    ui.set_manage_groups_open(true);
                }
            }
            "update_all_confirmed" => {
                let gids = self
                    .view
                    .borrow()
                    .groups
                    .iter()
                    .filter(|g| !g.url.is_empty() && !g.archive)
                    .map(|g| g.id)
                    .collect();
                self.refresh_groups(gids, crate::subpost::Surface::Log);
            }
            "geo_download" => {
                let (db_path, assets_dir, weak) = (
                    self.db_path.clone(),
                    self.assets_dir.clone(),
                    self.ui.clone(),
                );
                self.rt.spawn_blocking(move || {
                    let done = crate::geo_assets::gui_download(&db_path, &assets_dir);
                    let _ = weak.upgrade_in_event_loop(move |ui| match done {
                        Some((title, text)) => ui.set_message(format!("{title}\n\n{text}").into()),
                        // An API request may have started a download while the question was open.
                        None => {
                            push_log(&ui, "Geo asset files are already being downloaded.".into())
                        }
                    });
                });
            }
            id if id.starts_with("delete_group:") => {
                if let Ok(gid) = id["delete_group:".len()..].parse() {
                    self.delete_group(gid);
                }
            }
            "menu_update_subscription" => {
                if let Some(gid) = self.current_gid() {
                    self.refresh_groups(vec![gid], crate::subpost::Surface::Diff);
                }
            }
            "actionUpdate_All_Subscriptions" => {
                self.confirm("Update all subscriptions?", "update_all_confirmed")
            }
            "actionSpeedtest_Group" => {
                let ids = self.view.borrow().profiles.iter().map(|p| p.id).collect();
                self.speed_test(ids);
            }
            "actionResolve_Out_IP" => {
                let ids = self.view.borrow().profiles.iter().map(|p| p.id).collect();
                self.ip_test(ids);
            }
            "actionUrl_Test_Group" => {
                let ids = self.view.borrow().profiles.iter().map(|p| p.id).collect();
                self.url_test(ids);
            }
            "menu_clear_test_result" => {
                let ids: Vec<i64> = self.view.borrow().profiles.iter().map(|p| p.id).collect();
                if let Some(db) = self.db() {
                    for id in ids {
                        let _ = db.clear_test_results(id);
                    }
                }
                self.reload_profiles();
            }
            // From a background check: the question (its colons masked) and the ids, stopping the running one.
            q if q.starts_with("confirm_delete:") => {
                let rest = &q["confirm_delete:".len()..];
                if let Some((question, list)) = rest.rsplit_once(':') {
                    let ids: Vec<i64> = list.split(',').filter_map(|i| i.parse().ok()).collect();
                    self.confirm_delete(question.replace('\u{F8FF}', ":"), &ids, true);
                }
            }
            ids if ids.starts_with("delete_ids:") => {
                let mut parts = ids["delete_ids:".len()..].splitn(2, ':');
                let stop = parts.next() == Some("1");
                let ids = parts
                    .next()
                    .unwrap_or_default()
                    .split(',')
                    .filter_map(|i| i.parse().ok())
                    .collect();
                self.delete_ids(stop, ids);
            }
            "menu_delete_repeat" => {
                let profiles = self.view.borrow().profiles.clone();
                let mut doomed = Vec::new();
                let mut seen = std::collections::HashSet::new();
                for p in &profiles {
                    let mut bean = p.outbound.json().clone();
                    bean.remove("tag");
                    if !seen.insert(serde_json::Value::Object(bean).to_string()) {
                        doomed.push(p.clone());
                    }
                }
                if doomed.is_empty() {
                    return;
                }
                let mut preview = String::new();
                for (i, p) in doomed.iter().take(REMOVE_PREVIEW_LIMIT).enumerate() {
                    preview += &format!(
                        "{} \n ",
                        throne_model::subscription::display_type_and_name(p)
                    );
                    if i + 1 == REMOVE_PREVIEW_LIMIT {
                        preview += " ... ";
                    }
                }
                let ids: Vec<i64> = doomed.iter().map(|p| p.id).collect();
                let Some(db) = self.db() else { return };
                let warning = hop_warning(&db, &ids.iter().copied().collect(), -1);
                self.confirm_delete(
                    format!("Remove {} item(s) ?\n{preview}{warning}", ids.len()),
                    &ids,
                    true,
                );
            }
            "menu_remove_unavailable" => {
                let profiles = self.view.borrow().profiles.clone();
                let doomed = self.unavailable(&profiles);
                let mut preview = String::new();
                for (i, id) in doomed.iter().enumerate() {
                    if i + 1 == REMOVE_PREVIEW_LIMIT {
                        preview += "...";
                    } else if i + 1 < REMOVE_PREVIEW_LIMIT
                        && let Some(p) = profiles.iter().find(|p| p.id == *id)
                    {
                        preview +=
                            &format!("{}\n", throne_model::subscription::display_type_and_name(p));
                    }
                }
                let Some(db) = self.db() else { return };
                let warning = hop_warning(&db, &doomed.iter().copied().collect(), -1);
                // Never the running profile, which the delete would refuse.
                self.confirm_delete(
                    format!(
                        "Remove {} Unavailable item(s) ?\n{preview}{warning}",
                        doomed.len()
                    ),
                    &doomed,
                    false,
                );
            }
            "menu_remove_invalid" => self.remove_invalid(),
            // `on_menu_remove_insecure_triggered`.
            "menu_remove_insecure" => {
                let Some(gid) = self.current_gid() else {
                    return;
                };
                let Some(db) = self.db() else { return };
                let Some(group) = db.group(gid).ok().flatten() else {
                    return;
                };
                let settings = crate::assemble::settings(&db);
                let rows: std::collections::HashMap<i64, Profile> = db
                    .profiles_in_group(gid)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|p| (p.id, p))
                    .collect();
                let ids = throne_model::security::insecure_profiles(&group, &rows, &settings);
                if ids.is_empty() {
                    return self.message("Remove insecure profiles\n\nNo insecure profiles found.");
                }
                let mut preview = String::new();
                for (i, id) in ids.iter().enumerate().take(REMOVE_PREVIEW_LIMIT) {
                    if let Some(p) = rows.get(id) {
                        preview +=
                            &format!("{}\n", throne_model::subscription::display_type_and_name(p));
                    }
                    if i + 1 == REMOVE_PREVIEW_LIMIT {
                        preview += "...";
                    }
                }
                let warning = hop_warning(&db, &ids.iter().copied().collect(), -1);
                self.confirm_delete(
                    format!(
                        "Remove {} insecure profile(s)?\n{preview}{warning}",
                        ids.len()
                    ),
                    &ids,
                    true,
                );
            }
            "actionRemember_last_proxy" => {
                if let Some(db) = self.db() {
                    let on = db
                        .setting("remember_enable")
                        .ok()
                        .flatten()
                        .is_some_and(|v| v == "true");
                    let _ = db.set_setting("remember_enable", if on { "false" } else { "true" });
                }
                self.refresh_labels();
            }
            "actionAllow_LAN" => {
                if let Some(db) = self.db() {
                    let lan = matches!(
                        crate::assemble::settings(&db).inbound_address.as_str(),
                        "0.0.0.0" | "::"
                    );
                    let _ = db
                        .set_setting("inbound_address", if lan { "127.0.0.1" } else { "0.0.0.0" });
                    self.log("The inbound address changed; it applies on the next start.".into());
                }
                self.refresh_labels();
            }
            "menu_open_config_folder" => {
                let opener = if cfg!(windows) {
                    "explorer"
                } else if cfg!(target_os = "macos") {
                    "open"
                } else {
                    "xdg-open"
                };
                if let Err(e) = std::process::Command::new(opener)
                    .arg(&self.data_dir)
                    .spawn()
                {
                    self.message(format!("Could not open {}: {e}", self.data_dir.display()));
                }
            }
            "menu_basic_settings" => self.open_settings(crate::settings_dialog::Dialog::Basic),
            "palette_open" => self.palette_open(),
            "ga_edited" => self.render_group_advanced(),
            "group_advanced_debug" if cfg!(debug_assertions) => {
                self.group_dialog_button("advanced")
            }
            // Screenshots: `ga_name_filter_debug:<pattern>`.
            f if cfg!(debug_assertions) && f.starts_with("ga_name_filter_debug:") => {
                if let Some(ui) = self.ui.upgrade() {
                    let mut form = ui.get_ga_form();
                    form.name_filter = f["ga_name_filter_debug:".len()..].into();
                    ui.set_ga_form(form);
                }
                self.render_group_advanced();
            }
            "ga_ok" => self.group_advanced_accepted(),
            // `HandleLaunchLine`: a `throne://` link, or a file to import.
            l if l.starts_with("launch_line:") => {
                let line = &l["launch_line:".len()..];
                if line.starts_with("throne://") {
                    self.import_text(line);
                } else if let Some(path) = url::Url::parse(line)
                    .ok()
                    .and_then(|u| u.to_file_path().ok())
                {
                    self.prompt_accepted("import_file", &path.to_string_lossy(), "");
                }
            }
            "sub_details" => self.show_sub_details(),
            "sub_portal" | "sub_details_website" => self.open_sub_link(false),
            "sub_support" | "sub_details_support" => self.open_sub_link(true),
            "sub_details_close" => {}
            // `ScreenQr::ScanScreens`: the window steps aside while the screens are captured.
            "menu_scan_qr" => {
                let Some(ui) = self.ui.upgrade() else { return };
                let visible = ui.window().is_visible();
                if visible {
                    let _ = ui.hide();
                }
                let (rt, weak) = (self.rt.clone(), self.ui.clone());
                slint::Timer::single_shot(std::time::Duration::from_millis(2500), move || {
                    rt.spawn(async move {
                        let shots = crate::qr_scan::capture_screens().await;
                        let mut texts: Vec<String> = Vec::new();
                        for shot in &shots {
                            for t in crate::qr_scan::decode_luma(shot) {
                                if !texts.contains(&t) {
                                    texts.push(t);
                                }
                            }
                        }
                        let captured = !shots.is_empty();
                        let _ = weak.upgrade_in_event_loop(move |ui| {
                            if visible {
                                let _ = ui.show();
                            }
                            if !captured {
                                ui.set_message(crate::i18n::tr("Unable to capture screen").into());
                            } else if texts.is_empty() {
                                ui.set_message(crate::i18n::tr("QR Code not found").into());
                            } else {
                                for t in texts {
                                    ui.invoke_action(format!("qr_import:{t}").into());
                                }
                            }
                        });
                    });
                });
            }
            t if t.starts_with("qr_import:") => {
                let text = &t["qr_import:".len()..];
                self.log(format!("QR Code Result:\n{text}"));
                self.import_text(text.trim());
            }
            offer if offer.starts_with("update_offer:") => {
                let v: serde_json::Value =
                    serde_json::from_str(&offer["update_offer:".len()..]).unwrap_or_default();
                self.view.borrow_mut().update = Some(crate::update::Release {
                    tag: v["tag"].as_str().unwrap_or_default().to_owned(),
                    html_url: v["html"].as_str().unwrap_or_default().to_owned(),
                    download_url: v["dl"].as_str().unwrap_or_default().to_owned(),
                    prerelease: v["pre"].as_bool().unwrap_or(false),
                });
            }
            "actionCheck_For_Update" => self.check_update(),
            "update_browser" => {
                if let Some(r) = self.view.borrow().update.clone() {
                    let opener = if cfg!(windows) {
                        "explorer"
                    } else if cfg!(target_os = "macos") {
                        "open"
                    } else {
                        "xdg-open"
                    };
                    let _ = std::process::Command::new(opener).arg(&r.html_url).spawn();
                }
            }
            "update_close" => {}
            // Debug builds: the offer with the notes in a file, as if a release came with them.
            demo if cfg!(debug_assertions) && demo.starts_with("update_demo:") => {
                if let Some(ui) = self.ui.upgrade() {
                    let notes =
                        std::fs::read_to_string(&demo["update_demo:".len()..]).unwrap_or_default();
                    ui.set_update_heading("Throne 9.9.9 is available, you are using 1.0.0.".into());
                    ui.set_update_notes(update_note_lines(&notes));
                    ui.set_update_can_update(true);
                    ui.set_update_title("Update".into());
                }
            }
            // `anchorClicked`: only http(s) links open.
            link if link.starts_with("update_link:") => {
                let url = &link["update_link:".len()..];
                let lower = url.to_ascii_lowercase();
                if lower.starts_with("https://") || lower.starts_with("http://") {
                    let opener = if cfg!(windows) {
                        "explorer"
                    } else if cfg!(target_os = "macos") {
                        "open"
                    } else {
                        "xdg-open"
                    };
                    let _ = std::process::Command::new(opener).arg(url).spawn();
                }
            }
            "update_update" => self.download_update(),
            "update_install" => {
                // The updater waits for this process, unpacks the release and starts Throne again.
                let zip = self.data_dir.join("Throne.zip");
                let pid = std::process::id().to_string();
                match std::process::Command::new(updater_path())
                    .arg(&zip)
                    .arg(&pid)
                    .current_dir(updater_path().parent().unwrap_or(std::path::Path::new(".")))
                    .spawn()
                {
                    Ok(_) => self.action("menu_exit"),
                    Err(e) => self.message(format!("Update\n\nCould not start the updater: {e}")),
                }
            }
            // `on_menu_find_warp_endpoint_triggered`.
            "menu_find_warp_endpoint" => {
                let Some(p) = self.current_profile() else {
                    return;
                };
                if self.scanner.is_none()
                    || !throne_model::scanner::profiles::is_warp_scan_profile(&p)
                {
                    return;
                }
                if let Err(e) = throne_model::scanner::profiles::clone_warp_scan_base(&p) {
                    return self.message(format!("Find WARP endpoint\n\n{}", crate::i18n::tr(e)));
                }
                // `OverrideOrigin`.
                let origin = (self.db())
                    .filter(|_| throne_model::endpoint::override_blocker(Some(&p)).is_empty())
                    .map(|db| db.with_endpoints(|e| e.effective(&p)))
                    .filter(|r| !r.address.is_empty())
                    .map(|r| r.origin)
                    .unwrap_or_default();
                self.view.borrow_mut().wf_profile = p.id;
                self.view.borrow_mut().wf_origin = origin;
                if let Some(ui) = self.ui.upgrade() {
                    ui.set_wf_open(true);
                }
                self.warp_finder_start();
            }
            "actionStart_with_system" => {
                let launch = autorun_launch();
                let enable = !throne_sys::autorun::is_enabled(&launch);
                if let Err(e) = throne_sys::autorun::set_enabled(enable, &launch) {
                    self.message(format!(
                        "Start with system\n\nCould not update the autostart entry:\n{e}"
                    ));
                }
                if let Some(ui) = self.ui.upgrade() {
                    ui.set_autorun(throne_sys::autorun::is_enabled(&launch));
                }
            }
            "menu_open_dashboard" => self.open_dashboard(),
            "dashboard_download_confirmed" => self.download_dashboard(),
            // `runSpeedTests` with `testCurrent`: the running connection.
            "actionSpeedtest_Current" => {
                let ctl = self.begin_test(crate::data_view::TestKind::Speed, 1);
                if let Some(id) = self.rt.block_on(self.engine.running_profile()) {
                    self.reveal_test_column(crate::data_view::TestKind::Speed, &[id]);
                }
                let (engine, db_path, weak) =
                    (self.engine.clone(), self.db_path.clone(), self.ui.clone());
                self.rt.spawn(async move {
                    let result =
                        crate::testrunner::speed_test_current(&engine, &db_path, &ctl).await;
                    let _ = weak.upgrade_in_event_loop(move |ui| {
                        match result {
                            Ok(_) => push_log(&ui, "Speed test finished!".into()),
                            Err(e) => push_log(&ui, format!("[ERROR] Speed test failed: {e}")),
                        }
                        ui.invoke_action("tests_done".into());
                        ui.invoke_action("reload_profiles".into());
                    });
                });
            }
            // `actionUpdate_Rule_Sets`.
            "actionUpdate_Rule_Sets" => {
                let (engine, weak) = (self.engine.clone(), self.ui.clone());
                self.rt.spawn(async move {
                    use crate::assets::RuleSets;
                    let result = crate::assets::update_rule_sets(&engine).await;
                    let text = match result {
                        RuleSets::Busy => return,
                        RuleSets::Unreachable(e) => e,
                        RuleSets::NotRunning | RuleSets::Done { .. } => {
                            let (updated, mut problems) = match result {
                                RuleSets::Done { updated, failures } => (updated, failures),
                                _ => (0, vec!["no instance is running".to_owned()]),
                            };
                            let summary = crate::i18n::tr("%n remote rule-set(s) refreshed")
                                .replace("%n", &updated.to_string());
                            if problems.is_empty() {
                                summary
                            } else {
                                problems.insert(0, String::new());
                                format!("{summary}\n{}", problems.join("\n"))
                            }
                        }
                    };
                    let _ = weak.upgrade_in_event_loop(move |ui| {
                        ui.set_message(text.into());
                    });
                });
            }
            "menu_resolve_domain" => {
                if !self.view.borrow().profiles.is_empty() {
                    self.confirm(
                        "Replace domain server addresses with their resolved IPs?",
                        "resolve_group_confirmed",
                    );
                }
            }
            "resolve_done" => {
                self.resolving.set(false);
                self.reload_profiles();
            }
            "resolve_group_confirmed" => {
                let profiles = self.view.borrow().profiles.clone();
                self.resolve_domains(profiles);
            }
            // `on_menu_export_config_triggered`: the selected profile's configs, read-only.
            "menu_export_config" => {
                let (Some(ui), Some(db), Some(p)) =
                    (self.ui.upgrade(), self.db(), self.current_profile())
                else {
                    return;
                };
                let settings = crate::assemble::settings(&db);
                let built = match crate::assemble::build_profile(
                    &db,
                    &settings,
                    &p,
                    None,
                    self.engine.tun(),
                ) {
                    Ok(b) => b,
                    Err(e) => return self.message(format!("Build config error\n\n{e}")),
                };
                // From one build: the bridge ports and credentials are made per build.
                let mut xray: Vec<String> = built
                    .xray_full_configs
                    .iter()
                    .map(|c| c.to_string())
                    .collect();
                if let Some(x) = &built.xray {
                    xray.insert(0, x.to_string());
                }
                let pretty =
                    |v: &serde_json::Value| serde_json::to_string_pretty(v).unwrap_or_default();
                let mut tabs = vec![SharedString::from("sing-box")];
                let mut texts = vec![SharedString::from(pretty(&built.config))];
                for (i, x) in xray.iter().enumerate() {
                    tabs.push(if xray.len() == 1 {
                        "Xray".into()
                    } else {
                        format!("Xray {}", i + 1).into()
                    });
                    let v: serde_json::Value = serde_json::from_str(x).unwrap_or_default();
                    texts.push(pretty(&v).into());
                }
                ui.set_viewer_tabs(ModelRc::new(VecModel::from(tabs)));
                ui.set_viewer_texts(ModelRc::new(VecModel::from(texts)));
                ui.set_viewer_current(0);
                ui.set_viewer_title(crate::i18n::tr("Export Config").into());
            }
            d if cfg!(debug_assertions) && d.starts_with("completion_demo:") => {
                self.completion_demo(&d["completion_demo:".len()..]);
            }
            k if cfg!(debug_assertions) && k.starts_with("completion_key:") => {
                self.completion_key(&k["completion_key:".len()..]);
            }
            "palette_refresh" => {
                if let Some(ui) = self.ui.upgrade()
                    && ui.get_palette_open()
                {
                    self.palette_render_keep(ui.get_palette_query().as_str(), true);
                }
            }
            "palette_enter" if cfg!(debug_assertions) => {
                if let Some(ui) = self.ui.upgrade() {
                    self.palette_activate(ui.get_palette_current());
                }
            }
            q if cfg!(debug_assertions) && q.starts_with("palette_query:") => {
                let q = &q["palette_query:".len()..];
                if let Some(ui) = self.ui.upgrade() {
                    ui.set_palette_query(q.into());
                }
                self.palette_render(q);
            }
            "actionRule_Tester" => {
                if let Some(ui) = self.ui.upgrade() {
                    ui.set_rt_open(true);
                }
                self.rt_header();
            }
            "rt_test" => self.rt_test(),
            "rt_offline_retry" => {
                self.rt_header();
                self.rt_offline();
            }
            "actionAuto_Selector" => {
                self.view.borrow_mut().as_message = None;
                if let Some(ui) = self.ui.upgrade() {
                    ui.set_as_open(true);
                }
                self.render_auto_selector();
            }
            "as_filter" => self.render_auto_selector(),
            sort if sort.starts_with("as_sort:") => {
                if let Some(column) = sort["as_sort:".len()..]
                    .parse()
                    .ok()
                    .and_then(crate::auto_selector_view::Column::from_index)
                {
                    let current = self
                        .view
                        .borrow()
                        .as_sort
                        .unwrap_or((crate::auto_selector_view::Column::Rank, true));
                    self.view.borrow_mut().as_sort =
                        Some(crate::auto_selector_view::header_clicked(current, column));
                    self.render_auto_selector();
                }
            }
            message if message.starts_with("as_message:") => {
                self.view.borrow_mut().as_message = Some((
                    message["as_message:".len()..].to_owned(),
                    std::time::Instant::now(),
                ));
                self.render_auto_selector();
            }
            "as_demo" if cfg!(debug_assertions) => {
                self.view.borrow_mut().as_demo = Some(crate::auto_selector_view::demo(now_ms()));
                if let Some(ui) = self.ui.upgrade() {
                    ui.set_as_open(true);
                }
                self.render_auto_selector();
            }
            // Debug: a key sequence row records `SEQ` as if pressed (`settings_key:ROW:SEQ`).
            set if cfg!(debug_assertions) && set.starts_with("settings_key:") => {
                if let Some((row, seq)) = set["settings_key:".len()..].split_once(':')
                    && let Ok(row) = row.parse::<usize>()
                {
                    self.settings_set(row, crate::shortcuts::normalize(seq));
                }
            }
            set if cfg!(debug_assertions) && set.starts_with("form_set:") => {
                if let Some((row, text)) = set["form_set:".len()..].split_once(':')
                    && let Ok(row) = row.parse::<usize>()
                {
                    self.form_changed(|f| crate::profile_form::edit(&mut f.values, row, text));
                }
            }
            "form_ok" if cfg!(debug_assertions) => self.form_accepted(),
            a if a.starts_with("pf_") => self.form_action(a),
            set if cfg!(debug_assertions) && set.starts_with("rt_set:") => {
                if let (Some(ui), Some((field, value))) =
                    (self.ui.upgrade(), set["rt_set:".len()..].split_once(':'))
                {
                    match field {
                        "process" => ui.set_rt_process(value.into()),
                        "domain" => ui.set_rt_domain(value.into()),
                        "ip" => ui.set_rt_ip(value.into()),
                        "port" => ui.set_rt_port(value.into()),
                        _ => {}
                    }
                }
            }
            row if cfg!(debug_assertions) && row.starts_with("as_row_") => {
                if let (Some(ui), Ok(n)) = (self.ui.upgrade(), row["as_row_".len()..].parse()) {
                    ui.set_as_row(n);
                }
            }
            "as_recheck" => self.auto_selector_action("recheck", String::new()),
            "as_release" => self.auto_selector_action("select", String::new()),
            "as_pin" => {
                let tag = self.ui.upgrade().and_then(|ui| {
                    self.view
                        .borrow()
                        .as_tags
                        .get(ui.get_as_row() as usize)
                        .cloned()
                });
                if let Some(tag) = tag {
                    self.auto_selector_action("select", tag);
                }
            }
            "actionTraffic_Stats" => {
                if let Some(ui) = self.ui.upgrade() {
                    ui.set_stats_open(true);
                }
                self.view.borrow_mut().stats_sort = [None; 2];
                self.render_traffic_stats();
            }
            "traffic_stats_refresh" => {
                self.view.borrow_mut().stats_sort = [None; 2];
                self.render_traffic_stats();
            }
            sort if sort.starts_with("traffic_stats_sort:") => {
                let parts: Vec<&str> = sort["traffic_stats_sort:".len()..].split(':').collect();
                if let [table, column, ascending] = parts[..]
                    && let (Ok(table), Ok(column)) = (table.parse::<usize>(), column.parse())
                    && table < 2
                {
                    self.view.borrow_mut().stats_sort[table] = Some(crate::traffic_view::Sort {
                        column,
                        ascending: ascending == "1",
                    });
                    self.render_traffic_stats();
                }
            }
            "refresh_sort_state" => {
                self.refresh_sort_state();
                // `warpFinderTarget`.
                if let Some(ui) = self.ui.upgrade() {
                    let warp = self
                        .current_profile()
                        .is_some_and(|p| throne_model::scanner::profiles::is_warp_scan_profile(&p));
                    ui.set_warp_finder_available(warp && self.scanner.is_some());
                }
                self.scangui("scan_refresh_menu");
            }
            "scan_changed" => {
                self.render_data_view();
                self.render_warp_finder();
                self.scangui(name);
            }
            // The IP Lists and Find resolvers dialogs (`scanner_gui`).
            n if n.starts_with("ipl_") || n.starts_with("scan_") => self.scangui(n),
            "wf_run" => {
                let running = self.view.borrow().wf_run;
                match (running, &self.scanner) {
                    (Some(id), Some(m)) if m.is_running(id) => {
                        m.pause(id);
                        self.render_warp_finder();
                    }
                    _ => self.warp_finder_start(),
                }
            }
            "wf_use" => self.warp_finder_use(),
            "wf_close" => {
                self.warp_finder_forget();
                if let Some(ui) = self.ui.upgrade() {
                    ui.set_wf_open(false);
                }
            }
            col if col.starts_with("sort_col:") => {
                if let Ok(c) = col["sort_col:".len()..].parse() {
                    self.sort_column(c);
                }
            }
            "restore_original_order" => {
                if let (Some(db), Some(gid)) = (self.db(), self.current_gid()) {
                    let _ = db.restore_original_order(gid);
                }
                self.reload_profiles();
            }
            // The tray's OTP codes (`openTrayOtpCodes`).
            "tray_otp_codes" => self.open_otp_codes(),
            "otp_codes_search" => self.render_otp_codes(),
            copy if copy.starts_with("otp_codes_copy:") => {
                self.copy_otp_code(copy["otp_codes_copy:".len()..].parse().ok());
            }
            "menu_otp_manager" => {
                if let Some(ui) = self.ui.upgrade() {
                    ui.set_otp_editing(false);
                    ui.set_otp_open(true);
                }
                self.render_otp();
            }
            id if id.starts_with("delete_otp:") => {
                if let (Ok(id), Some(db)) = (id["delete_otp:".len()..].parse(), self.db()) {
                    let _ = db.delete_otp_profile(id);
                }
                self.render_otp();
            }
            // Basic Settings' Backup tab: the parts last used (`backup_parts`), every part at first.
            "menu_backup" => {
                let (Some(ui), Some(db)) = (self.ui.upgrade(), self.db()) else {
                    return;
                };
                let saved = db
                    .setting("backup_parts")
                    .ok()
                    .flatten()
                    .and_then(|v| serde_json::from_str::<Vec<String>>(&v).ok())
                    .and_then(|names| throne_db::backup::Parts::from_names(&names).ok())
                    .filter(throne_db::backup::Parts::any)
                    .unwrap_or_else(throne_db::backup::Parts::every);
                ui.set_backup_create_parts(to_slint_parts(saved));
                let home = std::env::var("HOME")
                    .or_else(|_| std::env::var("USERPROFILE"))
                    .unwrap_or_default();
                if ui.get_backup_create_path().is_empty() {
                    ui.set_backup_create_path(format!("{home}/Throne-backup.thrbackup").into());
                }
                ui.set_backup_restore_ready(false);
                ui.set_backup_open(true);
            }
            // `on_backup_create_clicked`.
            "backup_create" => {
                let (Some(ui), Some(db)) = (self.ui.upgrade(), self.db()) else {
                    return;
                };
                let parts = from_slint_parts(&ui.get_backup_create_parts());
                if !parts.any() {
                    return self.message("Select at least one part to include in the backup.");
                }
                let path = PathBuf::from(ui.get_backup_create_path().trim());
                let names = serde_json::to_string(&parts.names()).unwrap_or_default();
                let _ = db.set_setting("backup_parts", &names);
                match crate::backup::build(&self.data_dir, parts, &path) {
                    Err(e) => self.message(format!("Backup failed: {e}")),
                    Ok(_) => {
                        let labels = [
                            (parts.profiles, "Profiles"),
                            (parts.routes, "Routing profiles"),
                            (parts.settings, "Settings"),
                            (parts.otp, "OTP entries"),
                            (parts.ip_lists, "IP lists and scans"),
                            (parts.icons, "Custom icons"),
                        ];
                        let included: Vec<&str> = labels
                            .iter()
                            .filter(|(on, _)| *on)
                            .map(|(_, l)| *l)
                            .collect();
                        self.message(format!(
                            "Backup created successfully:\n{}\n\nIncluded: {}",
                            path.display(),
                            included.join(", ")
                        ));
                    }
                }
            }
            file if file.starts_with("backup_restore_file:") => {
                if let Some(ui) = self.ui.upgrade() {
                    ui.set_backup_restore_path(file["backup_restore_file:".len()..].into());
                }
                self.action("backup_inspect");
            }
            // `restoreBackupFile`: what the file holds, then the parts to restore.
            "backup_inspect" => {
                let Some(ui) = self.ui.upgrade() else { return };
                let path = PathBuf::from(ui.get_backup_restore_path().trim());
                match crate::backup::inspect(&path) {
                    Err(e) => {
                        ui.set_backup_restore_ready(false);
                        self.message(format!("Restore failed: {e}"));
                    }
                    Ok(info) => {
                        let mut header = String::new();
                        if !info.device_name.trim().is_empty() {
                            let name: String = info
                                .device_name
                                .split_whitespace()
                                .collect::<Vec<_>>()
                                .join(" ")
                                .chars()
                                .take(200)
                                .collect();
                            header += &format!("Created by: {name}\n");
                        }
                        let date = if info.created_at.is_empty() {
                            "unknown date".to_owned()
                        } else {
                            info.created_at.clone()
                        };
                        header +=
                            &format!("Backup created on {date}.\nSelect which parts to restore:");
                        ui.set_backup_restore_header(header.into());
                        ui.set_backup_restore_available(to_slint_parts(info.available));
                        ui.set_backup_restore_parts(to_slint_parts(info.available));
                        ui.set_backup_restore_ready(true);
                    }
                }
            }
            // `BackupArchive::Apply` (trusted), then `RestartProgram`.
            "backup_restore" => {
                let Some(ui) = self.ui.upgrade() else { return };
                let available = from_slint_parts(&ui.get_backup_restore_available());
                let chosen = from_slint_parts(&ui.get_backup_restore_parts());
                let parts = throne_db::backup::Parts {
                    profiles: available.profiles && chosen.profiles,
                    routes: available.routes && chosen.routes,
                    settings: available.settings && chosen.settings,
                    otp: available.otp && chosen.otp,
                    ip_lists: available.ip_lists && chosen.ip_lists,
                    icons: available.icons && chosen.icons,
                };
                if !parts.any() {
                    return self.message("Select at least one part to restore.");
                }
                let path = PathBuf::from(ui.get_backup_restore_path().trim());
                self.rt.block_on(self.engine.stop());
                // Scans write to the database being replaced.
                if let Some(m) = &self.scanner {
                    m.stop_all(false);
                }
                match crate::backup::apply(&self.data_dir, &path, parts, &[], false) {
                    Err(
                        crate::backup::ApplyError::Failed(e)
                        | crate::backup::ApplyError::Refused(e),
                    ) => self.message(format!("Restore failed: {e}")),
                    Ok((_, skipped)) => {
                        let mut done = "Backup restored successfully. Throne will now restart for the changes to take effect.".to_owned();
                        if skipped > 0 {
                            done += &format!(
                                "\n\nSkipped {skipped} routing rule(s) that use conditions this version of Throne does not support."
                            );
                        }
                        ui.set_backup_open(false);
                        self.log(done);
                        self.restart.set(true);
                        let _ = slint::quit_event_loop();
                    }
                }
            }
            // The Backup dialog's WebDAV part (`webdav::gui`).
            n if n.starts_with("webdav_") => {
                let Some(ui) = self.ui.upgrade() else { return };
                let state = self.view.borrow().webdav.clone();
                let running = || self.rt.block_on(self.engine.running_profile()).is_some();
                let log = |line: String| self.log(line);
                let env = crate::webdav::gui::Env {
                    ui: &ui,
                    db_path: &self.db_path,
                    data_dir: &self.data_dir,
                    rt: &self.rt,
                    running: &running,
                    system_proxy: self.engine.system_proxy(),
                    tun: self.engine.tun(),
                    log: &log,
                };
                state.action(&env, n);
            }
            "menu_qr" => self.render_qr(false),
            // `Configs::ActiveRouteId()`.
            "menu_edit_route" => {
                if let Some(db) = self.db() {
                    self.routes_clicked("edit", crate::assemble::settings(&db).current_route_id);
                }
            }
            // `actionAdblock`: toggled, then `applyPendingRestart`.
            "actionAdblock" => {
                let Some(db) = self.db() else { return };
                let on = !crate::assemble::settings(&db).adblock_enable;
                let _ = db.set_setting("adblock_enable", if on { "true" } else { "false" });
                self.restart_running();
                self.refresh_labels();
            }
            // `WarpService::Apply`: WARP needs a registered device first.
            "menu_exit_server" | "menu_exit_warp" | "actionWarp" => {
                let Some(db) = self.db() else { return };
                let settings = crate::assemble::settings(&db);
                let was = settings.exit_through == "warp";
                let warp = match name {
                    "menu_exit_warp" => true,
                    "menu_exit_server" => false,
                    _ => !was,
                };
                if warp == was {
                    return;
                }
                if warp && !throne_config::warp_configured(&settings) {
                    return self.message(
                        "WARP has no config yet: click Generate WARP config in Routing Settings > Exit.",
                    );
                }
                let _ = db.set_setting("exit_through", if warp { "warp" } else { "server" });
                self.restart_running();
                self.refresh_labels();
            }
            "menu_routing_profiles" => {
                self.render_routes();
                if let Some(ui) = self.ui.upgrade() {
                    ui.set_routes_selected(-1);
                    ui.set_routes_open(true);
                }
            }
            id if id.starts_with("delete_route:") => {
                let Ok(id) = id["delete_route:".len()..].parse::<i64>() else {
                    return;
                };
                let Some(db) = self.db() else { return };
                let current = crate::assemble::settings(&db).current_route_id;
                let running = self.rt.block_on(self.engine.running_profile());
                if let Err(e) = throne_db::health::notify(
                    "delete_route_draft",
                    db.delete_route_draft(id, current),
                ) {
                    return self.message(e.to_string());
                }
                if running.is_some() && current == id {
                    self.set_restart_reasons(vec!["Routing"]);
                }
                self.render_routes();
                self.refresh_labels();
            }
            "menu_vpn_settings" => self.open_settings(crate::settings_dialog::Dialog::Tun),
            "menu_preset_settings" => self.open_settings(crate::settings_dialog::Dialog::Preset),
            "menu_routing_settings" => self.open_settings(crate::settings_dialog::Dialog::Routing),
            "menu_integration_settings" => {
                self.open_settings(crate::settings_dialog::Dialog::Integration)
            }
            "settings_accept" => self.settings_accepted(),
            // "Graph options" > Time range: 1, 2, 5 or 10 minutes.
            range if range.starts_with("graph_range:") => {
                let Some(seconds) = range["graph_range:".len()..]
                    .parse::<usize>()
                    .ok()
                    .and_then(|i| GRAPH_RANGES.get(i).copied())
                else {
                    return;
                };
                self.graph_seconds.set(seconds);
                if let Some(db) = self.db() {
                    let _ = db.set_setting("traffic_graph_seconds", &seconds.to_string());
                }
                self.render_graph();
            }
            "editor_accept" => self.editor_accepted(),
            cmd if cmd.starts_with("rshare:") => self.route_share_action(&cmd["rshare:".len()..]),
            cmd if cmd.starts_with("chain:") => self.chain_action(&cmd["chain:".len()..]),
            cmd if cmd.starts_with("rts:") => self.runtime_extras_action(&cmd["rts:".len()..]),
            cmd if cmd.starts_with("graph:") => self.graph_action(&cmd["graph:".len()..]),
            cmd if cmd.starts_with("conn:") => self.conn_gui_action(&cmd["conn:".len()..]),
            cmd if cmd.starts_with("log:") => {
                if let Some(ui) = self.ui.upgrade() {
                    log_pane::gui_action(&ui, &cmd["log:".len()..]);
                }
            }
            cmd if cmd.starts_with("pp:") => self.process_picker_action(&cmd["pp:".len()..]),
            cmd if cmd.starts_with("je:") => self.json_edit_action(&cmd["je:".len()..]),
            pick if pick.starts_with("settings_pick:") => {
                if let Some((row, text)) = pick["settings_pick:".len()..].split_once(':') {
                    self.settings_pick(row.parse().unwrap_or(usize::MAX), text);
                }
            }
            "otp_import_scanned" => {
                if let Some(ui) = self.ui.upgrade() {
                    let text = ui.get_otp_import_text().to_string();
                    ui.set_otp_import_text(SharedString::new());
                    self.import_otp(&text);
                }
            }
            "otp_qr_copy" => {
                if let Some(ui) = self.ui.upgrade() {
                    self.copy_text(ui.get_qr_link().as_str());
                }
            }
            // Screenshots: `otp_do:<verb>:<id>` runs a manager button.
            o if cfg!(debug_assertions) && o.starts_with("otp_do:") => {
                if let Some((what, id)) = o["otp_do:".len()..].rsplit_once(':') {
                    self.otp_clicked(what, id.parse().unwrap_or(-1));
                }
            }
            cmd if cmd.starts_with("redit:") => self.route_editor_action(&cmd["redit:".len()..]),
            cmd if cmd.starts_with("routes_clicked:") => {
                if let Some((what, id)) = cmd["routes_clicked:".len()..].split_once(':') {
                    self.routes_clicked(what, id.parse().unwrap_or(-1));
                }
            }
            "editor_json" => {
                if let Some(ui) = self.ui.upgrade() {
                    ui.set_editor_mode(1);
                }
                self.editor_mode(1);
            }
            row if row.starts_with("select_profile_") => {
                if let Ok(i) = row["select_profile_".len()..].parse() {
                    self.select_rows(&[i]);
                }
            }
            detail if detail.starts_with("running_detail:") => {
                let (serial, text) = detail["running_detail:".len()..]
                    .split_once(':')
                    .unwrap_or_default();
                let Ok(serial) = serial.parse::<u64>() else {
                    return;
                };
                {
                    let mut view = self.view.borrow_mut();
                    // A clear starts a run; an answer for an earlier run is dropped.
                    if text.is_empty() {
                        view.run_serial = serial;
                    } else if serial != view.run_serial {
                        return;
                    }
                    view.running_detail = text.to_owned();
                }
                self.refresh_labels();
            }
            // `url_test_current`: "Testing", then the result in place of the running label.
            "label_running_clicked" => {
                if self.rt.block_on(self.engine.running_profile()).is_none() {
                    return;
                }
                self.view.borrow_mut().last_test_time = now();
                if let Some(ui) = self.ui.upgrade() {
                    ui.set_running_label(crate::i18n::tr("Testing").into());
                }
                let url = self
                    .db()
                    .map(|db| crate::assemble::settings(&db).test_latency_url)
                    .unwrap_or_default();
                let (engine, weak, db_path) =
                    (self.engine.clone(), self.ui.clone(), self.db_path.clone());
                self.rt.spawn(async move {
                    let Some(client) = engine
                        .client(throne_engine::supervisor::CONNECT_TIMEOUT)
                        .await
                    else {
                        return;
                    };
                    let req = throne_proto::TestReq {
                        test_current: Some(true),
                        url: Some(url),
                        ..Default::default()
                    };
                    let Ok(resp) = client
                        .call::<_, throne_proto::TestResp>(
                            "Test",
                            &req,
                            std::time::Duration::from_secs(30),
                        )
                        .await
                    else {
                        return;
                    };
                    let Some(r) = resp.results.first() else {
                        return;
                    };
                    if !r.error().is_empty() {
                        crate::logbuf::push(&format!("URL test error: {}", r.error()));
                    }
                    let text = if r.latency_ms() > 0 {
                        format!("{} ms", r.latency_ms())
                    } else {
                        // `LiveVpnStateText`: the VPN exit's state says more than "Unavailable".
                        let vpn = crate::vpn_auth::live_state_text(&engine, &db_path, false).await;
                        if vpn.is_empty() {
                            crate::i18n::tr("Unavailable")
                        } else {
                            vpn
                        }
                    };
                    let _ = weak.upgrade_in_event_loop(move |ui| {
                        ui.invoke_action(format!("running_test_done:{text}").into());
                    });
                });
            }
            done if done.starts_with("running_test_done:") => {
                self.view.borrow_mut().last_test_time = now();
                if let Some(ui) = self.ui.upgrade() {
                    ui.set_running_label(
                        format!(
                            "{}: {}",
                            crate::i18n::tr("Test Result"),
                            &done["running_test_done:".len()..]
                        )
                        .into(),
                    );
                }
            }
            tab if tab.starts_with("bottom_tab_") => {
                if let (Some(ui), Ok(i)) = (self.ui.upgrade(), tab["bottom_tab_".len()..].parse()) {
                    ui.set_bottom_tab(i);
                }
            }
            tab if tab.starts_with("settings_tab_") => {
                if let Ok(i) = tab["settings_tab_".len()..].parse() {
                    self.settings_tab(i);
                }
            }
            "menu_exit" => {
                if let Some(m) = &self.scanner {
                    m.stop_all(true);
                }
                let _ = slint::quit_event_loop();
            }
            "wf_debug_open" if cfg!(debug_assertions) => {
                self.view.borrow_mut().wf_profile = -1;
                if let Some(ui) = self.ui.upgrade() {
                    ui.set_wf_open(true);
                }
                self.warp_finder_start();
            }
            "actionShow_window" => {
                if let Some(ui) = self.ui.upgrade() {
                    let _ = ui.show();
                }
            }
            "actionHide_window" if self.tray.borrow().is_some() => {
                if let Some(ui) = self.ui.upgrade() {
                    let _ = ui.hide();
                }
            }
            "actionHide_window" => self
                .message("There is no tray icon to bring the window back from, so it stays open."),
            "settings_closed" => {
                if self.settings_pop(false) {
                    return;
                }
                let integration = self
                    .view
                    .borrow_mut()
                    .settings
                    .take()
                    .is_some_and(|st| st.dialog == crate::settings_dialog::Dialog::Integration);
                if integration {
                    self.register_hotkeys(false);
                }
            }
            // `HotkeyEvent` for the ones that open a window part: shown first, as it may be in the tray.
            show if show.starts_with("hotkey_show:") => {
                if let Some(ui) = self.ui.upgrade() {
                    let _ = ui.show();
                }
                let action = &show["hotkey_show:".len()..];
                if !action.is_empty() {
                    self.action(action);
                }
            }
            // `trayClickEvent`.
            "tray_toggle_window" => {
                if let Some(ui) = self.ui.upgrade() {
                    let _ = if ui.window().is_visible() {
                        ui.hide()
                    } else {
                        ui.show()
                    };
                }
            }
            // `toggle_connection`: nothing while picking a hop or stopping; a start in progress is stopped.
            "hotkey_toggle_connection" => {
                let state = self.engine.state();
                if self.selecting() || state == throne_engine::ConnectionState::Stopping {
                    return;
                }
                if state == throne_engine::ConnectionState::Connecting
                    || self.rt.block_on(self.engine.running_profile()).is_some()
                {
                    self.stop();
                } else {
                    // `resolveLastProfile`: the last target, else the remembered one, while it exists.
                    let last = self.last_target.load(std::sync::atomic::Ordering::Relaxed);
                    let target = self.db().and_then(|db| {
                        let remembered = db.settings().map_or(-1, |s| s.remember_id);
                        [last, remembered]
                            .into_iter()
                            .find(|id| *id >= 0 && db.profile(*id).ok().flatten().is_some())
                    });
                    self.profile_start(target);
                }
            }
            "tray_connect" => {
                if self.rt.block_on(self.engine.running_profile()).is_some() {
                    self.stop();
                } else {
                    self.profile_start(self.profile_to_start());
                }
            }
            // `ModeChange::save`.
            a if a.starts_with("remember_mode:") => {
                let mut parts = a.splitn(3, ':').skip(1);
                if let (Some(key), Some(on)) = (parts.next(), parts.next()) {
                    crate::session::remember_mode(&self.db_path, key, on == "true");
                }
            }
            // `setSystemProxy(false)`: with `reset_proxy_on_disable_sp`, the running profile restarts, so
            // connections opened through the system proxy are dropped.
            "system_proxy_turned_off" => {
                let reset = self
                    .db()
                    .and_then(|db| db.setting("reset_proxy_on_disable_sp").ok().flatten())
                    .is_some_and(|v| v == "true");
                if reset {
                    self.restart_running();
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
            "actionRefresh_Column_Widths" => self.action("table:header:widths"),
            // Ctrl+F: the filter button's toggle; closing the filter clears it.
            "filter_toggle" => {
                if let Some(ui) = self.ui.upgrade() {
                    let open = !ui.get_filter_open();
                    ui.set_filter_open(open);
                    if !open {
                        for set in [
                            MainWindow::set_filter_type,
                            MainWindow::set_filter_address,
                            MainWindow::set_filter_name,
                            MainWindow::set_filter_test,
                        ] {
                            set(&ui, SharedString::new());
                        }
                        self.reload_profiles();
                    }
                }
            }
            // `CoreSupervisor::resetCore`: the running profile stops, nothing resumes, a new core starts.
            "actionRestart_Proxy" => {
                self.log("[Warn] Restarting the core ...".into());
                self.rt.block_on(self.engine.stop());
                self.engine.supervisor().restart(None);
                self.refresh_labels();
            }
            b if b.starts_with("settings_extra:") => match &b["settings_extra:".len()..] {
                "Restart core" => self.action("actionRestart_Proxy"),
                // `downloadXrayGeoAsset` with the URL as typed (its default when empty).
                d @ ("Download geoip.dat" | "Download geosite.dat") => {
                    let (file, key) = if d.ends_with("geoip.dat") {
                        ("geoip.dat", "xray_geoip_url")
                    } else {
                        ("geosite.dat", "xray_geosite_url")
                    };
                    let url = {
                        let view = self.view.borrow();
                        view.settings.as_ref().and_then(|st| {
                            let i = st.fields.iter().position(|f| f.key == key)?;
                            let v = st.values[i].trim();
                            Some(if v.is_empty() {
                                st.fields[i].default.to_owned()
                            } else {
                                v.to_owned()
                            })
                        })
                    };
                    let Some(url) = url else { return };
                    // `rememberGeoAssetUrl`, saved at once.
                    self.remember_geo_url(&format!("{key}_history"), &url);
                    if !crate::assets::claim_geo(file) {
                        return self.message(
                            "Download geo asset\n\nA geo asset download is already running.",
                        );
                    }
                    self.log(format!("Downloading Xray geo asset: {file}"));
                    let settings = self
                        .db()
                        .map(|db| crate::assemble::settings(&db))
                        .unwrap_or_default();
                    let (path, weak) = (self.assets_dir.join(file), self.ui.clone());
                    self.rt.spawn(async move {
                        let result = tokio::task::spawn_blocking(move || {
                            crate::assets::download_geo(file, &url, &path, &settings)
                        })
                        .await
                        .unwrap_or_else(|e| Err(e.to_string()));
                        crate::assets::release_geo(file);
                        let text = match result {
                            Ok(()) => {
                                format!("Download geo asset\n\n{file} was downloaded successfully.")
                            }
                            Err(e) => {
                                format!("Download geo asset\n\nFailed to download {file}:\n{e}")
                            }
                        };
                        let _ = weak.upgrade_in_event_loop(move |ui| ui.set_message(text.into()));
                    });
                }
                // `on_restore_default_ranges_clicked`.
                "Copy key" => {
                    let key = self.settings_value("remote_api_key").unwrap_or_default();
                    self.copy_text(&key);
                }
                // `regenerateApiKey`: a saved key is replaced only after asking.
                "Regenerate key" => {
                    let key = self.settings_value("remote_api_key").unwrap_or_default();
                    let saved = self
                        .db()
                        .and_then(|db| db.setting("remote_api_key").ok().flatten())
                        .unwrap_or_default();
                    if !saved.is_empty() && key == saved {
                        self.confirm(
                            "Regenerate key\n\nGenerate a new key?\n\nScripts using the current key will stop working.",
                            "settings_extra:regenerate_key_yes",
                        );
                    } else {
                        self.action("settings_extra:regenerate_key_yes");
                    }
                }
                "regenerate_key_yes" => {
                    if let Some(row) = self.settings_row_of("remote_api_key") {
                        let key = throne_api::protocol::key_to_text(
                            &throne_api::protocol::generate_key(),
                        );
                        self.settings_set(row, key);
                    }
                }
                // `copyForScripts`: the LAN address when the API listens on the local network.
                "Copy for scripts" => {
                    let mut host = "127.0.0.1".to_owned();
                    if self.settings_value("remote_api_lan").as_deref() == Some("true") {
                        let lan = crate::lan::lan_address();
                        if !lan.is_empty() {
                            host = lan;
                        }
                    }
                    let port = self.settings_value("remote_api_port").unwrap_or_default();
                    let key = self.settings_value("remote_api_key").unwrap_or_default();
                    self.copy_text(&format!("THRONE_ADDR={host}:{port}\nTHRONE_KEY={key}"));
                }
                "Format" | "Document" => self.dns_object_button(&b["settings_extra:".len()..]),
                // Custom Inbound's Edit: the JSON editor (`C_EDIT_JSON_ALLOW_EMPTY`).
                json if json.starts_with("json:") => {
                    let key = (self.view.borrow().settings.as_ref()).and_then(|st| {
                        let f = (*st.row_fields.get(json[5..].parse::<usize>().ok()?)?)?;
                        Some(st.fields[f].key)
                    });
                    if let Some(key) = key {
                        self.json_edit_action(&format!("settings:{key}"));
                    }
                }
                "Restore default ranges" => {
                    let row = {
                        let view = self.view.borrow();
                        view.settings.as_ref().and_then(|st| {
                            let f = st
                                .fields
                                .iter()
                                .position(|f| f.key == "vpn_private_ranges")?;
                            st.row_fields.iter().position(|r| *r == Some(f))
                        })
                    };
                    if let Some(row) = row {
                        self.settings_set(
                            row,
                            throne_model::settings::default_tun_private_ranges().join("\n"),
                        );
                    }
                }
                other => self.settings_more(other),
            },
            "actionRestart_Program" => {
                self.restart.set(true);
                let _ = slint::quit_event_loop();
            }
            tray if tray.starts_with("tray_profile:") => {
                self.profile_start(tray["tray_profile:".len()..].parse().ok());
            }
            tray if tray.starts_with("tray_route:") => {
                let Ok(id) = tray["tray_route:".len()..].parse::<i64>() else {
                    return;
                };
                // `chooseRoute`: the modeless editor writes current_route_id back on OK.
                if crate::edit_locks::window_is_being_edited(crate::edit_locks::Target::Routes, -1)
                {
                    self.log("Close Routing Settings before switching the routing profile.".into());
                    return;
                }
                if let Some(db) = self.db() {
                    let _ = db.set_setting("current_route_id", &id.to_string());
                }
                // A new routing profile applies by restarting the running profile (`put_active_route`), unless its
                // group keeps its own.
                if let Some(running) = self.rt.block_on(self.engine.running_profile()) {
                    match self.rt.block_on(crate::headless::group_keeps_route(
                        &self.engine,
                        &self.db_path,
                    )) {
                        Some(line) => self.log(line),
                        None => self.start(running),
                    }
                }
                self.render_routes();
                self.refresh_labels();
            }
            other => self.not_ported(unported(other).unwrap_or("This action")),
        }
    }
}

/// `DialogUpdate`'s notes view: the Markdown as lines, or "Release notes are unavailable." as plain text.
fn update_note_lines(notes: &str) -> ModelRc<crate::NoteLine> {
    use crate::markdown::Kind;
    let lines: Vec<crate::NoteLine> = if notes.is_empty() {
        vec![crate::NoteLine {
            kind: "paragraph".into(),
            text: crate::i18n::tr("Release notes are unavailable.").into(),
            ..Default::default()
        }]
    } else {
        crate::markdown::render(notes)
            .into_iter()
            .map(|l| {
                let (kind, level) = match l.kind {
                    Kind::Heading(n) => ("heading", i32::from(n)),
                    Kind::Paragraph => ("paragraph", 0),
                    Kind::Item(depth) => ("item", i32::from(depth)),
                    Kind::Code => ("code", 0),
                    Kind::Quote => ("quote", 0),
                    Kind::Rule => ("rule", 0),
                    Kind::Link(indent) => ("link", i32::from(indent)),
                };
                crate::NoteLine {
                    kind: kind.into(),
                    text: l.text.into(),
                    level,
                    marker: l.marker.into(),
                    bold: l.bold,
                    url: l.url.into(),
                }
            })
            .collect()
    };
    ModelRc::new(VecModel::from(lines))
}

/// The updater shipped beside Throne.
fn updater_path() -> PathBuf {
    let exe = std::env::current_exe().unwrap_or_default();
    exe.with_file_name(if cfg!(windows) {
        "updater.exe"
    } else {
        "updater"
    })
}

/// What an autostart entry starts: this executable, with `-appdata` when it was given.
fn autorun_launch() -> throne_sys::autorun::Launch {
    throne_sys::autorun::Launch {
        exe: std::env::current_exe().unwrap_or_default(),
        use_appdata: crate::paths::USE_APPDATA.load(std::sync::atomic::Ordering::Relaxed),
        elevated: false,
    }
}

/// `removeListPreviewLimit`.
const REMOVE_PREVIEW_LIMIT: usize = 20;

/// `HopReferenceWarning`: the groups that lose a front or landing proxy to this delete.
fn hop_warning(db: &Database, ids: &std::collections::HashSet<i64>, deleted_group: i64) -> String {
    let refs = db.hop_references(ids, deleted_group).unwrap_or_default();
    if refs.is_empty() {
        return String::new();
    }
    let mut text = String::from(
        "\n\nThese groups use a profile being deleted as their front or landing proxy. It will be removed from them, so they will connect without it:",
    );
    for r in refs.iter().take(5) {
        let role = if r.front {
            "front proxy"
        } else {
            "landing proxy"
        };
        text += &format!("\n{} ({role})", r.group_name);
    }
    if refs.len() > 5 {
        text += &format!("\n…and {} more", refs.len() - 5);
    }
    text
}

/// The window actions throne-rs does not do yet, by what each would do.
pub(crate) fn unported(_action: &str) -> Option<&'static str> {
    None
}

/// The group editor's URL rule: http, https or file, required; a local file needs no host.
fn group_url_problem(text: &str) -> Option<String> {
    if url::Url::parse(text.trim()).is_ok_and(|u| u.scheme() == "file") {
        return None;
    }
    throne_model::validation::url(text, &["http", "https", "file"], true)
}

/// `QuotaSize`: binary steps with KB/MB/… names, 2/1/0 decimals by size, trailing zeros dropped.
fn quota_size(bytes: i64) -> String {
    const UNITS: [&str; 7] = ["B", "KB", "MB", "GB", "TB", "PB", "EB"];
    if bytes < 1024 {
        return format!("{} B", bytes.max(0));
    }
    let (mut value, mut unit) = (bytes as f64, 0);
    while value >= 1024.0 && unit < 6 {
        value /= 1024.0;
        unit += 1;
    }
    let mut text;
    loop {
        let decimals = if value < 10.0 {
            2
        } else if value < 100.0 {
            1
        } else {
            0
        };
        text = format!("{value:.decimals$}");
        if unit == 6 || text.parse::<f64>().unwrap_or(0.0) < 1024.0 {
            break;
        }
        value /= 1024.0;
        unit += 1;
    }
    if text.contains('.') {
        text = text.trim_end_matches('0').trim_end_matches('.').to_owned();
    }
    format!("{text} {}", UNITS[unit])
}

/// `DisplayTime`, as UTC `yyyy-MM-dd HH:mm` (throne-rs has no locale formatting yet).
fn display_time(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60
    )
}

use crate::data_view::readable_size;

mod chain;
mod completion_gui;
mod connections_pane;
mod geo_history;
mod group_tabs;
mod import_gui;
mod json_edit_gui;
mod log_pane;
mod move_group;
mod otp_codes;
mod otp_extras;
mod policy;
mod process_picker_gui;
mod profile_forms;
mod profiles_table;
mod route_editor;
mod route_share;
mod runtime_extras;
mod services_gui;
mod settings_gui;
mod traffic_graph_gui;
mod tray_picker_gui;
mod window;

/// `MW_show_log`: into the log buffer, whose sink shows it in the window.
fn push_log(_ui: &MainWindow, line: String) {
    crate::logbuf::push(&line);
}

#[cfg(test)]
mod tests {
    #[test]
    fn quota_and_time() {
        assert_eq!(super::quota_size(512), "512 B");
        assert_eq!(super::quota_size(1536), "1.5 KB");
        assert_eq!(super::quota_size(100 * 1024 * 1024 * 1024), "100 GB");
        assert_eq!(
            super::quota_size(1023 * 1024 * 1024 + 1023 * 1024 * 1024 / 1000),
            "1 GB"
        );
        assert_eq!(super::display_time(0), "1970-01-01 00:00 UTC");
        assert_eq!(super::display_time(1_798_502_400), "2026-12-29 00:00 UTC");
    }
}
