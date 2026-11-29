// No console window for the GUI on Windows; command-line runs attach to their shell's console.
#![cfg_attr(windows, windows_subsystem = "windows")]
//! Throne (Rust). Ships as `Throne`/`Throne.exe` next to `ThroneCore`: release cores only
//! accept a parent with that name in their own directory.

mod assemble;
mod assets;
mod auto_selector_view;
mod autoselector;
mod backup;
mod backup_api;
mod controller;
mod dashboard;
mod data_view;
mod dump;
mod headless;
mod i18n;
mod import;
mod logbuf;
mod palette;
mod paths;
mod profile_form;
mod qr_scan;
mod restart;
mod route_lookup;
mod run;
mod runtime_stats;
mod scanner;
mod scanner_gui;
mod sd_notify;
mod services;
mod session;
mod settings_api;
mod settings_dialog;
mod smoke;
mod sub;
mod sub_card;
mod testrunner;
mod theme;
mod traffic_graph;
mod tray;
mod update;
mod validity;

use anyhow::{Context, Result};

slint::include_modules!();

/// `language` (0 System, 1 English, 2 简体中文, 3 فارسی, 4 Русский): 1.4.5's translations; Persian is not
/// translated yet and shows English.
fn select_language(data_dir: &std::path::Path) {
    let index = throne_db::Database::open(&data_dir.join("throne.db"))
        .ok()
        .and_then(|db| db.setting("language").ok().flatten())
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(0);
    let system = || {
        ["LC_ALL", "LC_MESSAGES", "LANG"]
            .iter()
            .find_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty()))
            .unwrap_or_default()
    };
    let lang = match index {
        2 => "zh_CN".to_owned(),
        4 => "ru_RU".to_owned(),
        0 => {
            let s = system();
            if s.starts_with("zh") {
                "zh_CN".into()
            } else if s.starts_with("ru") {
                "ru_RU".into()
            } else {
                String::new()
            }
        }
        _ => String::new(),
    };
    crate::i18n::set_language(&lang);
    if !lang.is_empty()
        && let Err(e) = slint::select_bundled_translation(&lang)
    {
        tracing::warn!("translation {lang}: {e}");
    }
}

fn main() -> Result<()> {
    throne_sys::console::attach_parent_console();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args = paths::Args::parse(std::env::args().skip(1))?;
    if args.version {
        println!("Throne (throne-rs) {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if let Some(out) = &args.dump_configs {
        let appdata = args.appdata.as_deref().ok_or_else(|| {
            anyhow::anyhow!("usage: Throne -dump-configs <outdir> -appdata <dir>   (<dir> should be a copy of a data directory)")
        })?;
        return dump::run(out, appdata);
    }
    let data_dir = args.data_dir()?;
    paths::USE_APPDATA.store(
        args.use_appdata || args.appdata.is_some(),
        std::sync::atomic::Ordering::Relaxed,
    );
    std::fs::create_dir_all(&data_dir)
        .with_context(|| format!("create data dir {}", data_dir.display()))?;
    let core = args.core_launch(&data_dir)?;
    if args.grant_core {
        throne_sys::privileges::grant_core(&core.core_path).map_err(anyhow::Error::msg)?;
        println!(
            "{} is now setuid root; restart Throne to use Tun mode",
            core.core_path.display()
        );
        return Ok(());
    }
    let mut db =
        throne_db::Database::open(&data_dir.join("throne.db")).context("open throne.db")?;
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
        return sub::add(&mut db, &data_dir, url, &args);
    }
    if let Some(which) = &args.sub_update {
        return sub::update(&mut db, &data_dir, which);
    }

    // `EngineHost`: the dashboards the core serves.
    dashboard::seed_clash_ui(&data_dir);
    dashboard::seed_api(&data_dir);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()?;

    if args.print_connection {
        let listen = args
            .api_listen
            .as_deref()
            .unwrap_or(headless::DEFAULT_LISTEN);
        println!("export THRONE_ADDR={listen}");
        println!(
            "export THRONE_KEY_FILE={}",
            data_dir.join("api.key").display()
        );
        return Ok(());
    }
    if args.headless {
        drop(db);
        let listen = headless::parse_listen(
            args.api_listen
                .as_deref()
                .unwrap_or(headless::DEFAULT_LISTEN),
        )?;
        let restart = rt.block_on(headless::run(
            core,
            data_dir,
            listen,
            args.api_admin_lan,
            !args.no_resume,
        ))?;
        if restart {
            drop(rt);
            std::process::exit(restart::perform(args.restart_mode));
        }
        return Ok(());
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

    drop(db);
    let ui = MainWindow::new()?;
    select_language(&data_dir);
    let app = controller::App::new(data_dir, core, rt.handle().clone(), &ui)?;
    // `-tray` (`flag_tray`) and `start_minimal` start in the tray, when there is one.
    if !(app.start_hidden() || (args.tray && app.has_tray())) {
        ui.show()?;
    }
    // The window may hide to the tray; the loop ends on Exit (or on close when there is no tray).
    slint::run_event_loop_until_quit()?;
    let _ = ui.hide();
    rt.block_on(app.shutdown());
    if app.restart_requested() {
        drop(app);
        drop(ui);
        drop(rt);
        std::process::exit(restart::perform(args.restart_mode));
    }
    Ok(())
}
