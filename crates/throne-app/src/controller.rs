//! Glue between the Slint window, the database and the core. UI state lives on the UI thread;
//! core calls run on the tokio runtime and post results back with `invoke_from_event_loop`.

use std::rc::Rc;
use std::sync::{Arc, Mutex};

use anyhow::Result;
use slint::{ComponentHandle, Model, ModelRc, SharedString, StandardListViewItem, VecModel, Weak};
use throne_config::BuildOptions;
use throne_db::Database;
use throne_ipc::{CoreClient, CoreLaunch, CoreProcess};
use throne_model::{Group, Profile};
use throne_proto as pb;
use tokio::runtime::Handle;

use crate::MainWindow;

const MAX_LOG_LINES: usize = 2000;

/// Reads the generator settings with Throne's key names and defaults.
pub fn build_options(db: &Database) -> BuildOptions {
    let mut o = BuildOptions::default();
    let get = |k: &str| db.setting(k).ok().flatten().filter(|v| !v.is_empty());
    if let Some(v) = get("inbound_address") {
        o.inbound_address = v;
    }
    if let Some(v) = get("inbound_socks_port").and_then(|v| v.parse().ok()) {
        o.inbound_port = v;
    }
    if let Some(v) = get("log_level") {
        o.log_level = v;
    }
    if let Some(v) = get("remote_dns") {
        o.remote_dns = v;
    }
    if let Some(v) = get("direct_dns") {
        o.direct_dns = v;
    }
    if let Some(v) = get("enable_stats") {
        o.enable_stats = v == "true" || v == "1";
    }
    match db.ensure_api_secret() {
        Ok(secret) => o.api_secret = secret,
        Err(e) => tracing::error!("api secret: {e}"),
    }
    o
}

struct CoreSession {
    client: CoreClient,
    process: CoreProcess,
}

struct Shared {
    db: Mutex<Database>,
    core_launch: CoreLaunch,
    core: tokio::sync::Mutex<Option<CoreSession>>,
}

pub struct App {
    shared: Arc<Shared>,
}

/// UI-thread-only view state.
struct View {
    groups: Vec<Group>,
    profiles: Vec<Profile>,
}

impl App {
    pub fn new(db: Database, core_launch: CoreLaunch, rt: Handle, ui: &MainWindow) -> Result<Self> {
        let shared = Arc::new(Shared {
            db: Mutex::new(db),
            core_launch,
            core: tokio::sync::Mutex::new(None),
        });
        let view = Rc::new(std::cell::RefCell::new(View {
            groups: Vec::new(),
            profiles: Vec::new(),
        }));
        ui.set_logs(ModelRc::new(VecModel::<SharedString>::default()));

        reload_groups(&shared, &view, ui);
        if !shared.core_launch.core_path.exists() {
            ui.set_status(
                format!(
                    "ThroneCore not found at {} (use --core PATH)",
                    shared.core_launch.core_path.display()
                )
                .into(),
            );
        }

        {
            let (shared, view, weak) = (shared.clone(), view.clone(), ui.as_weak());
            ui.on_group_selected(move |_| {
                if let Some(ui) = weak.upgrade() {
                    reload_profiles(&shared, &view, &ui);
                }
            });
        }
        {
            let (shared, view, weak) = (shared.clone(), view.clone(), ui.as_weak());
            ui.on_import_text(move |text| {
                let Some(ui) = weak.upgrade() else { return };
                let Some(gid) = current_gid(&view, &ui) else {
                    return;
                };
                let (outbounds, errors) = throne_model::parse_subscription(&text);
                let mut added = 0;
                {
                    let mut db = shared.db.lock().expect("db lock");
                    for o in outbounds {
                        match db.add_profile(&mut Profile::new(gid, o)) {
                            Ok(_) => added += 1,
                            Err(e) => push_log(&ui, format!("import: {e}")),
                        }
                    }
                }
                for (line, e) in &errors {
                    push_log(&ui, format!("import: {e}: {}", elide(line, 80)));
                }
                ui.set_status(
                    format!("Imported {added} profile(s), {} skipped", errors.len()).into(),
                );
                reload_profiles(&shared, &view, &ui);
            });
        }
        {
            let (shared, view, weak) = (shared.clone(), view.clone(), ui.as_weak());
            ui.on_delete_profile(move |row| {
                let Some(ui) = weak.upgrade() else { return };
                let Some(id) = view.borrow().profiles.get(row as usize).map(|p| p.id) else {
                    return;
                };
                if let Err(e) = shared.db.lock().expect("db lock").delete_profile(id) {
                    push_log(&ui, format!("delete: {e}"));
                }
                ui.set_current_profile(-1);
                reload_profiles(&shared, &view, &ui);
            });
        }
        {
            let (shared, view, weak, rt) = (shared.clone(), view.clone(), ui.as_weak(), rt.clone());
            ui.on_start_profile(move |row| {
                let Some(ui) = weak.upgrade() else { return };
                let Some(profile) = view.borrow().profiles.get(row as usize).cloned() else {
                    return;
                };
                let opts = build_options(&shared.db.lock().expect("db lock"));
                let config = match throne_config::build(&profile.outbound, &opts) {
                    Ok(c) => c,
                    Err(e) => {
                        ui.set_status(format!("Cannot start {}: {e}", profile.name()).into());
                        return;
                    }
                };
                ui.set_busy(true);
                ui.set_status(format!("Starting {}…", profile.name()).into());
                let (shared, weak) = (shared.clone(), weak.clone());
                rt.spawn(async move {
                    let result = shared.start(config.to_string(), weak.clone()).await;
                    let name = profile.name().to_owned();
                    let _ = weak.upgrade_in_event_loop(move |ui| {
                        ui.set_busy(false);
                        match result {
                            Ok(()) => {
                                ui.set_running(true);
                                ui.set_status(
                                    format!(
                                        "Running {name} — mixed proxy on {}:{}",
                                        opts.inbound_address, opts.inbound_port
                                    )
                                    .into(),
                                );
                            }
                            Err(e) => {
                                ui.set_running(false);
                                ui.set_status(format!("Start failed: {e}").into());
                            }
                        }
                    });
                });
            });
        }
        {
            let (shared, weak) = (shared.clone(), ui.as_weak());
            ui.on_stop(move || {
                let (shared, weak) = (shared.clone(), weak.clone());
                if let Some(ui) = weak.upgrade() {
                    ui.set_busy(true);
                }
                rt.spawn(async move {
                    let result = shared.stop().await;
                    let _ = weak.upgrade_in_event_loop(move |ui| {
                        ui.set_busy(false);
                        ui.set_running(false);
                        ui.set_status(match result {
                            Ok(()) => "Stopped".into(),
                            Err(e) => format!("Stop failed: {e}").into(),
                        });
                    });
                });
            });
        }
        Ok(Self { shared })
    }

    /// Stops the proxy and the core before the runtime goes away.
    pub async fn shutdown(&self) {
        let mut guard = self.shared.core.lock().await;
        if let Some(mut s) = guard.take() {
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                s.client.stop(&pb::EmptyReq {}),
            )
            .await;
            let _ = s.process.kill().await;
        }
    }
}

impl Shared {
    async fn ensure_core(&self, ui: Weak<MainWindow>) -> Result<CoreClient> {
        let mut guard = self.core.lock().await;
        if let Some(s) = guard.as_ref().filter(|s| !s.client.is_closed()) {
            return Ok(s.client.clone());
        }
        let mut running = throne_ipc::launch(&self.core_launch).await?;
        let mut logs =
            std::mem::replace(&mut running.logs, tokio::sync::mpsc::unbounded_channel().1);
        tokio::spawn(async move {
            while let Some(line) = logs.recv().await {
                let ui = ui.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui.upgrade() {
                        push_log(&ui, line.text);
                    }
                });
            }
        });
        let client = running.client.clone();
        *guard = Some(CoreSession {
            client: running.client,
            process: running.process,
        });
        Ok(client)
    }

    async fn start(&self, core_config: String, ui: Weak<MainWindow>) -> Result<()> {
        let client = self.ensure_core(ui).await?;
        // Throne stops the running profile before starting another.
        let _ = client.stop(&pb::EmptyReq {}).await;
        let resp = client
            .start(&pb::LoadConfigReq {
                core_config: Some(core_config),
                ..Default::default()
            })
            .await?;
        if !resp.error().is_empty() {
            anyhow::bail!("{}", resp.error());
        }
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        let guard = self.core.lock().await;
        if let Some(s) = guard.as_ref() {
            let resp = s.client.stop(&pb::EmptyReq {}).await?;
            if !resp.error().is_empty() {
                anyhow::bail!("{}", resp.error());
            }
        }
        Ok(())
    }
}

fn current_gid(view: &Rc<std::cell::RefCell<View>>, ui: &MainWindow) -> Option<i64> {
    view.borrow()
        .groups
        .get(ui.get_current_group() as usize)
        .map(|g| g.id)
}

fn reload_groups(shared: &Shared, view: &Rc<std::cell::RefCell<View>>, ui: &MainWindow) {
    let groups = shared
        .db
        .lock()
        .expect("db lock")
        .groups()
        .unwrap_or_else(|e| {
            push_log(ui, format!("groups: {e}"));
            Vec::new()
        });
    let items: Vec<StandardListViewItem> = groups
        .iter()
        .map(|g| StandardListViewItem::from(SharedString::from(g.name.as_str())))
        .collect();
    ui.set_groups(ModelRc::new(VecModel::from(items)));
    view.borrow_mut().groups = groups;
    if ui.get_current_group() < 0 || ui.get_current_group() as usize >= view.borrow().groups.len() {
        ui.set_current_group(0);
    }
    reload_profiles(shared, view, ui);
}

fn reload_profiles(shared: &Shared, view: &Rc<std::cell::RefCell<View>>, ui: &MainWindow) {
    let Some(gid) = current_gid(view, ui) else {
        return;
    };
    let profiles = shared
        .db
        .lock()
        .expect("db lock")
        .profiles_in_group(gid)
        .unwrap_or_else(|e| {
            push_log(ui, format!("profiles: {e}"));
            Vec::new()
        });
    let rows: Vec<ModelRc<StandardListViewItem>> = profiles
        .iter()
        .map(|p| {
            let latency = match p.latency {
                0 => String::new(),
                l if l < 0 => "Unavailable".into(),
                l => format!("{l} ms"),
            };
            let cells: Vec<StandardListViewItem> = [
                p.kind().to_owned(),
                p.outbound.address(),
                p.name().to_owned(),
                latency,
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
    view.borrow_mut().profiles = profiles;
}

fn push_log(ui: &MainWindow, line: String) {
    let model = ui.get_logs();
    if let Some(vec) = model.as_any().downcast_ref::<VecModel<SharedString>>() {
        if vec.row_count() >= MAX_LOG_LINES {
            vec.remove(0);
        }
        vec.push(line.into());
    }
}

fn elide(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        format!("{}…", s.chars().take(max).collect::<String>())
    }
}
