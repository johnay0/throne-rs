//! `GlobalHotkeysKde.cpp`: under Wayland, KDE's `kglobalaccel` registers the hotkeys and reports their presses.
//!
//! Every call goes out without auto-starting the service (an activated kglobalaccel accepts registrations but never
//! sees Wayland key events) and waits at most 3 s, as 1.4.5's blocking calls do. When the service comes back, the
//! component's leftovers are dropped and the hotkeys registered again.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_lite::StreamExt;
use zbus::Connection;
use zbus::proxy::{CacheProperties, MethodFlags};

const SERVICE: &str = "org.kde.kglobalaccel";
const COMPONENT: &str = "throne";
const COMPONENT_PATH: &str = "/component/throne";
const COMPONENT_INTERFACE: &str = "org.kde.kglobalaccel.Component";
/// `kSetPresent | kNoAutoloading`.
const SET_PRESENT: u32 = 2;
const NO_AUTOLOADING: u32 = 4;
const CALL_TIMEOUT: Duration = Duration::from_secs(3);

/// `KGlobalAccelKey`: a QKeySequence on the wire, `(ai)` with four key codes.
type WireKey = (Vec<i32>,);

fn wire_key(combined: i32) -> WireKey {
    (vec![combined, 0, 0, 0],)
}

/// A registered action: `name` (the action id), `text` (its label) and Qt's combined key code.
#[derive(Clone)]
struct Action {
    name: String,
    text: String,
    key: i32,
}

fn action_id(name: &str, text: &str) -> Vec<String> {
    vec![
        COMPONENT.to_owned(),
        name.to_owned(),
        "Throne".to_owned(),
        text.to_owned(),
    ]
}

/// `serviceError`.
fn service_error(e: impl std::fmt::Display) -> String {
    format!("KDE's shortcut service failed: {e}")
}

async fn call<B, R>(conn: &Connection, method: &str, body: &B) -> Result<R, String>
where
    B: zbus::export::serde::Serialize + zbus::zvariant::DynamicType,
    R: for<'d> zbus::zvariant::DynamicDeserialize<'d>,
{
    let proxy = zbus::proxy::Builder::<zbus::Proxy>::new(conn)
        .destination(SERVICE)
        .and_then(|b| b.path("/kglobalaccel"))
        .and_then(|b| b.interface("org.kde.KGlobalAccel"))
        .map_err(service_error)?
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .map_err(service_error)?;
    let reply = tokio::time::timeout(
        CALL_TIMEOUT,
        proxy.call_with_flags(method, MethodFlags::NoAutoStart.into(), body),
    )
    .await
    .map_err(|_| service_error("Did not receive a reply."))?
    .map_err(|e| match e {
        zbus::Error::MethodError(_, Some(text), _) => service_error(text),
        e => service_error(e),
    })?;
    reply.ok_or_else(|| service_error("Did not receive a reply."))
}

async fn unregister_action(conn: &Connection, name: &str) {
    let _: Result<bool, _> = call(conn, "unregister", &(COMPONENT, name)).await;
}

/// `unregisterComponent`: leftovers (a crashed run's, or reloaded by a restarted daemon) would make
/// `globalShortcutAvailable` refuse our own keys.
async fn unregister_component(conn: &Connection) {
    let Ok(stale) =
        call::<_, Vec<Vec<String>>>(conn, "allActionsForComponent", &(action_id("", ""),)).await
    else {
        return;
    };
    for id in stale {
        if let Some(name) = id.get(1) {
            unregister_action(conn, name).await;
        }
    }
}

/// `registerAction`: `Ok` or why not.
async fn register_action(conn: &Connection, a: &Action) -> Result<(), String> {
    let key = wire_key(a.key);
    // Plasma 6 keeps a key another component holds and Plasma 5 blanks it, so check before and after.
    let available: bool = call(conn, "globalShortcutAvailable", &(key.clone(), COMPONENT)).await?;
    if !available {
        return Err(super::TAKEN.to_owned());
    }
    let id = action_id(&a.name, &a.text);
    let set = async {
        call::<_, ()>(conn, "doRegister", &(id.clone(),)).await?;
        call::<_, Vec<WireKey>>(
            conn,
            "setShortcutKeys",
            &(id.clone(), vec![key], SET_PRESENT | NO_AUTOLOADING),
        )
        .await
    };
    let granted = match set.await {
        Ok(g) => g,
        Err(e) => {
            unregister_action(conn, &a.name).await;
            return Err(e);
        }
    };
    if !granted
        .iter()
        .any(|k| k.0.first().is_some_and(|code| *code != 0))
    {
        unregister_action(conn, &a.name).await;
        return Err(super::TAKEN.to_owned());
    }
    Ok(())
}

/// `KdeBackend`.
pub struct Kde {
    rt: tokio::runtime::Runtime,
    conn: Connection,
    /// slot → action, as `actions` in 1.4.5.
    actions: Arc<Mutex<HashMap<usize, Action>>>,
}

impl Kde {
    /// `GlobalHotkeyBackend_CreateKde`: only on KDE with the service already running. `pressed(slot)` runs on a
    /// background thread for each press.
    pub fn new(pressed: impl Fn(usize) + Send + Sync + 'static) -> Option<Self> {
        let kde = std::env::var("XDG_CURRENT_DESKTOP")
            .unwrap_or_default()
            .split(':')
            .any(|d| d == "KDE");
        if !kde {
            return None;
        }
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("kglobalaccel")
            .enable_all()
            .build()
            .ok()?;
        let actions: Arc<Mutex<HashMap<usize, Action>>> = Arc::default();
        let conn = rt.block_on(async {
            let conn = Connection::session().await.ok()?;
            let bus = zbus::fdo::DBusProxy::new(&conn).await.ok()?;
            let present = bus
                .name_has_owner(SERVICE.try_into().ok()?)
                .await
                .unwrap_or(false);
            if !present {
                return None;
            }
            // `globalShortcutPressed(component, name, timestamp)`.
            let component = zbus::proxy::Builder::<zbus::Proxy>::new(&conn)
                .destination(SERVICE)
                .ok()?
                .path(COMPONENT_PATH)
                .ok()?
                .interface(COMPONENT_INTERFACE)
                .ok()?
                .cache_properties(CacheProperties::No)
                .build()
                .await
                .ok()?;
            let mut presses = component
                .receive_signal("globalShortcutPressed")
                .await
                .ok()?;
            let registered = actions.clone();
            tokio::spawn(async move {
                while let Some(msg) = presses.next().await {
                    let body = msg.body();
                    let Ok((comp, name, _)) = body.deserialize::<(String, String, i64)>() else {
                        continue;
                    };
                    if comp != COMPONENT {
                        continue;
                    }
                    let slots: Vec<usize> = registered
                        .lock()
                        .map(|a| {
                            a.iter()
                                .filter(|(_, a)| a.name == name)
                                .map(|(s, _)| *s)
                                .collect()
                        })
                        .unwrap_or_default();
                    for slot in slots {
                        pressed(slot);
                    }
                }
            });
            // `QDBusServiceWatcher::serviceRegistered`: register again on a restarted daemon.
            let mut owners = bus
                .receive_name_owner_changed_with_args(&[(0, SERVICE)])
                .await
                .ok()?;
            let watch_conn = conn.clone();
            let registered = actions.clone();
            tokio::spawn(async move {
                while let Some(change) = owners.next().await {
                    let Ok(args) = change.args() else { continue };
                    if args.new_owner().is_none() {
                        continue;
                    }
                    unregister_component(&watch_conn).await;
                    let list: Vec<Action> = registered
                        .lock()
                        .map(|a| a.values().cloned().collect())
                        .unwrap_or_default();
                    for action in list {
                        if let Err(e) = register_action(&watch_conn, &action).await {
                            tracing::warn!("global hotkey {} not restored: {e}", action.name);
                        }
                    }
                }
            });
            unregister_component(&conn).await;
            Some(conn)
        })?;
        Some(Self { rt, conn, actions })
    }

    /// `add`: `Ok` or why it was refused.
    pub fn add(&self, slot: usize, name: &str, text: &str, key: i32) -> Result<(), String> {
        let action = Action {
            name: name.to_owned(),
            text: text.to_owned(),
            key,
        };
        self.rt.block_on(register_action(&self.conn, &action))?;
        if let Ok(mut a) = self.actions.lock() {
            a.insert(slot, action);
        }
        Ok(())
    }

    /// `remove`.
    pub fn remove(&self, slot: usize) {
        let action = self.actions.lock().ok().and_then(|mut a| a.remove(&slot));
        if let Some(action) = action {
            self.rt
                .block_on(unregister_action(&self.conn, &action.name));
        }
    }
}

impl Drop for Kde {
    /// `~KdeBackend`: the registered actions go.
    fn drop(&mut self) {
        let names: Vec<String> = self
            .actions
            .lock()
            .map(|a| a.values().map(|a| a.name.clone()).collect())
            .unwrap_or_default();
        for name in names {
            self.rt.block_on(unregister_action(&self.conn, &name));
        }
    }
}
