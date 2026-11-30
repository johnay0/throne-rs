// No console window for the GUI on Windows; command-line runs attach to their shell's console.
#![cfg_attr(windows, windows_subsystem = "windows")]
// `SharedString` was Slint's own string type and is `String` now, so the controller's `.into()` calls to it are
// conversions to the same type.
#![allow(clippy::useless_conversion)]
//! Throne (Rust). Ships as `Throne`/`Throne.exe` next to `ThroneCore`: release cores only
//! accept a parent with that name in their own directory.

mod assemble;
mod assets;
mod auto_selector_view;
mod autoselector;
mod backup;
mod backup_api;
mod chain_hops;
mod completer;
mod conn_tree;
mod controller;
mod dashboard;
mod data_dir;
mod data_view;
mod db_notices;
mod diagnostics;
mod dump;
mod edit_locks;
mod endpoint_details;
mod geo_assets;
mod group_advanced;
mod group_tabs;
mod headless;
mod headless_cli;
mod headless_instance;
mod host_presence;
mod hotkeys;
mod i18n;
mod import;
mod import_files;
mod instance;
mod json_edit;
mod kill_switch;
mod lan;
mod live_chart;
mod log_view;
mod logbuf;
mod logfile;
mod logging;
mod markdown;
mod net;
mod otp_view;
mod palette;
mod paths;
mod preflight;
mod process_icon;
mod process_picker;
mod profile_columns;
mod profile_endpoint;
mod profile_filter;
mod profile_form;
mod profile_selection;
mod qr_scan;
mod restart;
mod route_lookup;
mod routes_remote;
mod run;
mod runtime_stats;
mod scanner;
mod scanner_gui;
mod sd_notify;
mod service_view;
mod services;
mod session;
mod settings_api;
mod settings_dialog;
mod settings_states;
mod shortcuts;
mod smoke;
mod startup;
mod stats_guard;
mod sub;
mod sub_card;
mod sub_queue;
mod subpost;
mod testrunner;
mod theme;
mod traffic_graph;
mod traffic_view;
mod tray;
mod tray_picker;
mod update;
mod validity;
mod vpn_auth;
mod webdav;
mod window_state;

use anyhow::{Context, Result};

mod ui;
pub use ui::core::*;
pub use ui::generated::*;

fn main() -> Result<()> {
    throne_sys::console::attach_parent_console();
    // `ExitCode::Usage`: a bad option, option value or environment value.
    let args = match paths::Args::parse(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e:#}");
            std::process::exit(64);
        }
    };
    // Client modes answer on stdout for scripts; stderr carries only problems.
    let client = args.check || args.health || args.print_connection;
    logging::init(args.log_format, if client { "warn" } else { "info" });
    db_notices::install();
    if args.version {
        println!("Throne (throne-rs) {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    // Covers every return before the runtime takes the reload over (`HeadlessInheritedReload`).
    let _reload = sd_notify::ReloadGuard;
    if args.headless {
        restart::set_requested(args.restart_mode);
        sd_notify::inherit_reload(&std::env::var(sd_notify::EXECED_VAR).unwrap_or_default());
    }
    if let Some(code) = headless_cli::early(&args) {
        sd_notify::exit(code);
    }
    if let Some(out) = &args.dump_configs {
        let appdata = args.appdata.as_deref().ok_or_else(|| {
            anyhow::anyhow!("usage: Throne -dump-configs <outdir> -appdata <dir>   (<dir> should be a copy of a data directory)")
        })?;
        return dump::run(out, appdata);
    }
    let data_dir = match args.data_dir() {
        Ok(d) => d,
        // `ResolveDataDir`'s `ExitCode::Config`.
        Err(e) if args.headless => {
            eprintln!("{e:#}");
            sd_notify::exit(78);
        }
        Err(e) => return Err(e),
    };
    paths::USE_APPDATA.store(
        args.use_appdata || args.appdata.is_some(),
        std::sync::atomic::Ordering::Relaxed,
    );
    if args.headless {
        // `headlessCliPrepareDir` on the data dir and its config/.
        let wd = data_dir.parent().unwrap_or(&data_dir);
        for dir in [wd, data_dir.as_path()] {
            if let Err(e) = data_dir::prepare(dir) {
                eprintln!("{e}");
                sd_notify::exit(78);
            }
        }
    } else {
        std::fs::create_dir_all(&data_dir)
            .with_context(|| format!("create data dir {}", data_dir.display()))?;
    }
    let core = args.core_launch(&data_dir)?;
    if args.grant_core {
        throne_sys::privileges::grant_core(&core.core_path).map_err(anyhow::Error::msg)?;
        println!(
            "{} is now setuid root; restart Throne to use Tun mode",
            core.core_path.display()
        );
        return Ok(());
    }
    let mut db = match throne_db::Database::open(&data_dir.join("throne.db")) {
        Ok(db) => db,
        Err(e) if args.headless => sd_notify::exit(headless_cli::database_unusable(&data_dir, &e)),
        Err(e) => return Err(e).context("open throne.db"),
    };
    if let Some(file) = &args.import {
        return import::run(&mut db, file);
    }
    if args.export_links {
        let links: serde_json::Map<String, serde_json::Value> = db
            .all_profiles()?
            .iter()
            .filter_map(|p| {
                throne_model::export_link(&p.outbound).map(|l| (p.id.to_string(), l.into()))
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&links)?);
        return Ok(());
    }
    if let Some(url) = &args.sub_add {
        return sub::add(&mut db, &data_dir, &core, url, &args);
    }
    if let Some(which) = &args.sub_update {
        return sub::update(&mut db, &data_dir, &core, which);
    }

    // `EngineHost`: the dashboards the core serves.
    dashboard::seed_clash_ui(&data_dir);
    dashboard::seed_api(&data_dir);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()?;

    // `ClaimDataDir`: one Throne per data directory; a second window hands its payload to the first.
    let wd = data_dir
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| data_dir.clone());
    let server_name = instance::server_name(&wd);
    let payload = instance::launch_payload(&args.positional);
    let claim_deadline = std::time::Instant::now()
        + std::time::Duration::from_secs(if args.wait_pid.is_some() { 60 } else { 0 });
    let _data_dir_lock = loop {
        match instance::try_acquire(&data_dir, if args.headless { "headless" } else { "gui" }) {
            instance::Claim::Acquired(lock) => break Some(lock),
            instance::Claim::Failed(e) => {
                tracing::warn!("running without the data dir lock: {e}");
                break None;
            }
            // A restart waits for its exiting parent.
            instance::Claim::Busy(_) if std::time::Instant::now() < claim_deadline => {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            instance::Claim::Busy(owner) => {
                let mut pid = owner["pid"].as_i64().unwrap_or(0);
                // The owner record may be unreadable; a headless owner still answers HELLO on its own socket.
                let headless_pid = if owner["mode"] == "headless" {
                    None
                } else {
                    headless_instance::hello(&wd, if args.headless { "headless" } else { "gui" })
                        .filter(|p| *p > 0)
                };
                if let Some(p) = headless_pid {
                    pid = i64::from(p);
                }
                if owner["mode"] == "headless" || headless_pid.is_some() {
                    let text = if pid > 0 {
                        format!(
                            "Throne is running in the background (PID {pid}). Stop the service or use thronectl."
                        )
                    } else {
                        "Throne is running in the background. Stop the service or use thronectl."
                            .to_owned()
                    };
                    eprintln!("{text} Data directory: {}", wd.display());
                    return Ok(());
                }
                if !args.headless {
                    // The owner may still be starting, or exiting and about to let go.
                    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
                    while std::time::Instant::now() < until {
                        if instance::hand_off(&server_name, &payload) {
                            return Ok(());
                        }
                        if let instance::Claim::Acquired(lock) =
                            instance::try_acquire(&data_dir, "gui")
                        {
                            drop(lock);
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(100));
                    }
                }
                let who = if pid > 0 {
                    format!("Another Throne instance (PID {pid})")
                } else {
                    "Another Throne instance".to_owned()
                };
                anyhow::bail!("{who} is using this data directory:\n{}", wd.display());
            }
        }
    };
    // `EngineHost::init`: with `random_inbound_port`, a new mixed inbound port on every run.
    if let Some(line) = settings_states::pick_random_inbound_port(&db) {
        tracing::warn!("{line}");
    }
    if args.headless {
        // `RemoteApi::EffectiveConfig`: the settings' API when they enable it, else the headless default; the
        // flags and their variables over either.
        let setting = |k: &str| db.setting(k).ok().flatten().unwrap_or_default();
        let on = |k: &str| setting(k) == "true";
        let settings_api = on("remote_api_enable");
        let port = setting("remote_api_port")
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|p| *p >= 1)
            .unwrap_or(9095);
        let mut listen = Some(std::net::SocketAddr::from((
            if settings_api && on("remote_api_lan") {
                [0, 0, 0, 0]
            } else {
                [127, 0, 0, 1]
            },
            if settings_api { port } else { 9095 },
        )));
        let mut source = if settings_api { "settings" } else { "default" };
        let explicit = args.api_listen.is_some();
        let mut admin_lan = settings_api && on("remote_api_admin_lan");
        let mut allow = if settings_api {
            headless::parse_allow_list(&setting("remote_api_allow"))
        } else {
            Vec::new()
        };
        let mut key_error = None;
        let mut key = if settings_api {
            match throne_api::protocol::key_from_text(&setting("remote_api_key")) {
                Some(k) => headless::ApiKey::Settings(k),
                None => {
                    key_error = Some("The Throne API key in the settings is not valid".to_owned());
                    headless::ApiKey::Settings([0; 32])
                }
            }
        } else {
            headless::ApiKey::DefaultFile
        };
        if let Some(text) = args.api_listen.as_deref() {
            match headless::parse_listen(text) {
                Ok(l) => {
                    listen = l;
                    source = args.api_source;
                }
                Err(e) => {
                    let origin = match args.api_source {
                        "env" => "THRONE_API_LISTEN",
                        _ => "--api-listen",
                    };
                    let why = preflight::parse_listen(text)
                        .err()
                        .unwrap_or(format!("{e:#}"));
                    eprintln!("{origin}: {why}");
                    sd_notify::exit(64);
                }
            }
        }
        // `CheckExplicitKeyFile`: a named key file must hold a key (`ExitCode::Config`).
        if let Some(f) = &args.api_key_file
            && listen.is_some()
        {
            let path = std::path::absolute(f).unwrap_or_else(|_| f.clone());
            let read = std::fs::read_to_string(&path)
                .map_err(|e| e.to_string())
                .and_then(|t| {
                    throne_api::protocol::key_from_text(&t)
                        .ok_or_else(|| "it holds no Throne API key".to_owned())
                });
            match read {
                Ok(k) => {
                    headless::check_key_file_mode(&path, false);
                    key = headless::ApiKey::File(k, path);
                    key_error = None;
                }
                Err(why) => {
                    eprintln!(
                        "The API key file {0} is not usable: {why}. Create one with: thronectl keygen -o {0}",
                        path.display()
                    );
                    sd_notify::exit(78);
                }
            }
        }
        if listen.is_none() {
            key_error = None;
        }
        if args.api_admin_lan {
            admin_lan = true;
        }
        if let Some(a) = args.api_allow.as_deref() {
            allow = headless::parse_allow_list(a);
        }
        if let Some(e) = &key_error {
            tracing::error!("[API] {e}; the Throne API is not listening");
            listen = None;
        }
        let api = headless::ApiOptions {
            listen,
            admin_lan,
            key,
            key_error,
            allow,
            source,
            explicit,
        };
        // Past the option checks that exit.
        startup::headless(&data_dir, &db, &wd);
        drop(db);
        let code = rt.block_on(headless::run(
            core,
            data_dir,
            api,
            !args.no_resume,
            args.no_kill_switch,
        ));
        // Every exit after the start closes the log file cleanly, or the next start reports a crash.
        logfile::shutdown();
        let code = code?;
        drop(rt);
        if code == headless::runtime::exit_code::RESTART {
            sd_notify::exit(restart::perform(args.restart_mode));
        }
        // A stop that overrode an in-place restart during the teardown.
        sd_notify::exit(code);
    }
    if let Some(id) = args.run {
        drop(db);
        return rt.block_on(run::run(
            core,
            data_dir.join("throne.db"),
            id,
            args.system_proxy,
            args.tun,
        ));
    }
    if let Some(dir) = &args.check_dump {
        return rt.block_on(smoke::check_dump(core, dir));
    }
    if let Some(ids) = args.url_test {
        drop(db);
        let db_path = data_dir.join("throne.db");
        return rt.block_on(async move {
            let engine = throne_engine::Engine::new(
                core,
                std::sync::Arc::new(run::DbBuilder::new(db_path.clone())),
                None,
            );
            let results = testrunner::url_test(&engine, &db_path, &ids).await;
            engine.shutdown().await;
            for (id, r) in results? {
                match r {
                    testrunner::UrlResult::Latency(ms) => println!("profile {id}: {ms} ms"),
                    testrunner::UrlResult::Failed(e) => println!("profile {id}: failed: {e}"),
                    testrunner::UrlResult::Inconclusive => println!("profile {id}: inconclusive"),
                }
            }
            Ok(())
        });
    }
    if let Some(link) = args.smoke_link {
        return rt.block_on(smoke::run(core, db, &link));
    }

    startup::gui(&data_dir, &db, args.appdata.as_ref().map(|_| wd.as_path()));
    drop(db);
    let ui = MainWindow::new()?;
    db_notices::attach_window(&ui);
    {
        // `testsInconclusive`: the window asks about the profiles a URL test could not judge.
        let weak = ui.as_weak();
        testrunner::set_inconclusive_hook(move |ids| {
            let list: Vec<String> = ids.iter().map(i64::to_string).collect();
            let action = format!("policy:inconclusive:{}", list.join(","));
            let _ = weak.upgrade_in_event_loop(move |ui| ui.invoke_action(action.into()));
        });
    }
    let app = controller::App::new(data_dir, core, rt.handle().clone(), &ui)?;
    startup::gui_ready(&ui, rt.handle());
    // `InstanceServer`: a second launch's link and files arrive here, and the window comes forward.
    {
        let weak = ui.as_weak();
        if let Err(e) = instance::serve(rt.handle(), &server_name, move |lines| {
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.invoke_action("actionShow_window".into());
                for line in lines {
                    ui.invoke_action(format!("launch_line:{line}").into());
                }
            });
        }) {
            tracing::warn!("Failed to start the instance server {server_name}: {e}");
        }
    }
    // `GuiStartup::WarnAboutHeadless`.
    ui.invoke_action(format!("startup_headless:{}", u8::from(args.tray)).into());
    // The launch's own payload, as a hand-off would deliver it.
    for line in &payload {
        ui.invoke_action(format!("launch_line:{line}").into());
    }
    // `-tray` (`flag_tray`) and `start_minimal` start in the tray, when there is one.
    if !(app.start_hidden() || (args.tray && app.has_tray())) {
        ui.show()?;
    }
    // The window may hide to the tray; the loop ends on Exit (or on close when there is no tray).
    ui::run::run_until_quit(&ui)?;
    app.save_window_state();
    let _ = ui.hide();
    rt.block_on(app.shutdown());
    logfile::shutdown();
    if app.restart_requested() {
        drop(app);
        drop(ui);
        drop(rt);
        std::process::exit(restart::perform(args.restart_mode));
    }
    Ok(())
}
