//! Basic Settings' WebDAV part (`src/ui/setting/dialog_basic_settings.cpp`): the WebDAV group of the Backup
//! dialog (WebDAV Settings, Upload to WebDAV, Restore from WebDAV), the WebDAV Settings dialog with its
//! Test button, the chooser of the server's backups (Restore, Delete) and the busy indicator, as overlays.
//!
//! The controller forwards the window actions starting with `webdav_` to [`State::action`] with an [`Env`].
//! Network work runs on the tokio runtime and leaves its result in a slot, then posts `webdav_done`.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use crate::ui::{ComponentHandle, ModelRc, StandardListViewItem, VecModel};
use throne_db::Database;
use throne_db::backup::Parts;

use super::{Config, Entry};
use crate::MainWindow;
use crate::i18n::tr;

/// What the dialogs need from the controller for one action.
pub struct Env<'a> {
    pub ui: &'a MainWindow,
    pub db_path: &'a Path,
    pub data_dir: &'a Path,
    pub rt: &'a tokio::runtime::Handle,
    /// Whether a profile runs (`RunningProfileId() >= 0`).
    pub running: &'a dyn Fn() -> bool,
    pub system_proxy: bool,
    pub tun: bool,
    /// `MW_show_log`.
    pub log: &'a dyn Fn(String),
}

impl Env<'_> {
    fn db(&self) -> Option<Database> {
        Database::open(self.db_path).ok()
    }

    /// `basicSettingsWebDavMessage`: a message box with its title.
    fn message(&self, title: &str, text: &str) {
        self.ui
            .set_message(format!("{}\n\n{}", tr(title), text).into());
    }

    /// `basicSettingsWebDavProgress`, or none.
    fn busy(&self, text: &str) {
        self.ui.set_webdav_busy(tr(text).into());
    }

    /// `RequestUsesMixedInbound` and `net_insecure` for a request now.
    fn network(&self, config: &mut Config) {
        let Some(db) = self.db() else { return };
        let settings = crate::assemble::settings(&db);
        config.insecure = settings.net_insecure;
        match super::mixed_inbound(&super::ProxyInputs {
            settings: &settings,
            use_proxy: config.use_proxy,
            system_proxy: self.system_proxy,
            tun: self.tun,
            running: (self.running)(),
        }) {
            Ok(proxy) => config.proxy = proxy,
            Err(e) => config.proxy_error = e,
        }
    }

    /// `WebDavBackup::FromSettings` with this request's network.
    fn saved_config(&self) -> Config {
        let mut config = self
            .db()
            .map(|db| super::from_settings(&db))
            .unwrap_or_default();
        self.network(&mut config);
        config
    }
}

/// Work finished on the runtime.
enum Done {
    Tested(Result<(), String>),
    Uploaded {
        built: bool,
        result: Result<super::Uploaded, String>,
    },
    Listed {
        /// The open chooser's reload (after a delete).
        reload: bool,
        notice: String,
        result: Result<super::Listed, String>,
    },
    Downloaded {
        entry: Entry,
        path: PathBuf,
        result: Result<(), String>,
    },
    Deleted(Result<super::Deleted, String>),
}

/// UI-thread state; clones share it.
#[derive(Default, Clone)]
pub struct State(Rc<RefCell<Inner>>);

#[derive(Default)]
struct Inner {
    /// `webDavBusy`: a worker runs; the WebDAV buttons start nothing else meanwhile.
    busy: bool,
    /// The chooser's backups, one per row.
    entries: Vec<Entry>,
    /// The backup a Delete question is about.
    pending_delete: Option<Entry>,
    /// The downloaded archive the Restore Backup part reads; removed once the dialog closes.
    downloaded: Option<PathBuf>,
    /// Leftover downloads of an earlier run were removed (1.4.5 wipes `temp` at each start).
    swept: bool,
    done: Arc<Mutex<Vec<Done>>>,
}

const SETTINGS_TITLE: &str = "WebDAV Settings";
const UPLOAD_TITLE: &str = "Upload to WebDAV";
const RESTORE_TITLE: &str = "Restore from WebDAV";
const DELETE_TITLE: &str = "Delete backup";

impl State {
    /// One window action (`webdav_*`).
    pub fn action(&self, env: &Env, name: &str) {
        self.sweep(env);
        match name {
            "webdav_settings" => {
                if !self.0.borrow().busy {
                    show_settings(env);
                }
            }
            "webdav_upload" => self.upload(env),
            "webdav_restore" => {
                if self.ready(env, RESTORE_TITLE) {
                    self.load(env, false, String::new());
                }
            }
            "webdav_test" => self.test(env),
            "webdav_save" => save(env),
            "webdav_cancel" | "webdav_close" => {
                env.ui.set_webdav_page("".into());
                self.0.borrow_mut().entries.clear();
            }
            "webdav_chooser_restore" => self.restore(env),
            "webdav_chooser_delete" => self.ask_delete(env),
            "webdav_delete_yes" => self.delete(env),
            "webdav_done" => self.drain(env),
            // The Backup dialog closed.
            "webdav_closed" => {
                if let Some(path) = self.0.borrow_mut().downloaded.take() {
                    let _ = std::fs::remove_file(path);
                }
            }
            // Screenshots (`THRONE_GUI_ACTION`): `webdav_set:<field>:<value>`.
            set if cfg!(debug_assertions) && set.starts_with("webdav_set:") => {
                if let Some((field, value)) = set["webdav_set:".len()..].split_once(':') {
                    debug_set(env, field, value);
                }
            }
            _ => {}
        }
    }

    fn sweep(&self, env: &Env) {
        if std::mem::replace(&mut self.0.borrow_mut().swept, true) {
            return;
        }
        if let Ok(dir) = std::fs::read_dir(env.data_dir.join("temp")) {
            for entry in dir.flatten() {
                if entry.file_name().to_string_lossy().starts_with("webdav-") {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
    }

    /// Runs `work` on the runtime; its result arrives as `webdav_done`.
    fn spawn(
        &self,
        env: &Env,
        busy: &str,
        work: impl std::future::Future<Output = Done> + Send + 'static,
    ) {
        self.0.borrow_mut().busy = true;
        env.busy(busy);
        let slot = self.0.borrow().done.clone();
        let weak = env.ui.as_weak();
        env.rt.spawn(async move {
            let done = work.await;
            slot.lock().expect("webdav slot").push(done);
            let _ = weak.upgrade_in_event_loop(|ui| ui.invoke_action("webdav_done".into()));
        });
    }

    /// `webDavReady`.
    fn ready(&self, env: &Env, title: &str) -> bool {
        if self.0.borrow().busy {
            return false;
        }
        let server = env
            .db()
            .and_then(|db| db.setting("webdav_server").ok().flatten())
            .unwrap_or_default();
        if !server.trim().is_empty() {
            return true;
        }
        env.message(
            title,
            &tr("Enter your WebDAV server in WebDAV Settings first."),
        );
        show_settings(env);
        false
    }

    /// The Test button: the dialog's fields, not the saved ones.
    fn test(&self, env: &Env) {
        if self.0.borrow().busy {
            return;
        }
        let mut config = form_config(env);
        env.network(&mut config);
        env.ui.set_webdav_testing(true);
        self.spawn(env, "Testing the connection...", async move {
            Done::Tested(super::test(&config).await)
        });
    }

    /// `on_webdav_upload_clicked`: the parts checked under Create Backup.
    fn upload(&self, env: &Env) {
        if !self.ready(env, UPLOAD_TITLE) {
            return;
        }
        let p = env.ui.get_backup_create_parts();
        let parts = Parts {
            profiles: p.profiles,
            routes: p.routes,
            settings: p.settings,
            otp: p.otp,
            ip_lists: p.ip_lists,
            icons: p.icons,
        };
        if !parts.any() {
            return env.message(
                UPLOAD_TITLE,
                &tr("Select at least one part to include in the backup."),
            );
        }
        if let Some(db) = env.db() {
            let names = serde_json::to_string(&parts.names()).unwrap_or_default();
            let _ = db.set_setting("backup_parts", &names);
        }
        let config = env.saved_config();
        let data_dir = env.data_dir.to_path_buf();
        let temp = crate::backup::temp_path(&data_dir, "webdav-");
        self.spawn(env, "Uploading the backup...", async move {
            let build_path = temp.clone();
            let built = tokio::task::spawn_blocking(move || {
                crate::backup::build(&data_dir, parts, &build_path)
            })
            .await
            .unwrap_or_else(|e| Err(e.to_string()));
            let done = match built {
                Err(e) => Done::Uploaded {
                    built: false,
                    result: Err(e),
                },
                Ok(written) => {
                    let names: Vec<String> =
                        written.names().into_iter().map(str::to_owned).collect();
                    Done::Uploaded {
                        built: true,
                        result: super::upload(&config, &temp, &names).await,
                    }
                }
            };
            let _ = std::fs::remove_file(&temp);
            done
        });
    }

    /// `loadWebDavBackups`.
    fn load(&self, env: &Env, reload: bool, notice: String) {
        let config = env.saved_config();
        self.spawn(env, "Loading the backup list...", async move {
            Done::Listed {
                reload,
                notice,
                result: super::list(&config).await,
            }
        });
    }

    fn selected(&self, env: &Env) -> Option<Entry> {
        if self.0.borrow().busy || env.ui.get_webdav_page() != "list" {
            return None;
        }
        let row = usize::try_from(env.ui.get_webdav_current()).ok()?;
        self.0.borrow().entries.get(row).cloned()
    }

    /// `restoreWebDavBackup`.
    fn restore(&self, env: &Env) {
        let Some(entry) = self.selected(env) else {
            return;
        };
        let config = env.saved_config();
        let path = crate::backup::temp_path(env.data_dir, "webdav-");
        self.spawn(env, "Downloading the backup...", async move {
            let result = super::download(&config, &entry, &path).await;
            Done::Downloaded {
                entry,
                path,
                result,
            }
        });
    }

    /// `deleteWebDavBackup`: asked first.
    fn ask_delete(&self, env: &Env) {
        let Some(entry) = self.selected(env) else {
            return;
        };
        env.ui.set_confirm_action("webdav_delete_yes".into());
        env.ui.set_confirm_text(
            format!(
                "{}\n\n{}",
                tr(DELETE_TITLE),
                tr("Delete this backup from the WebDAV server? This cannot be undone.\n\n%1")
                    .replacen("%1", &remote_text(&entry.file), 1)
            )
            .into(),
        );
        self.0.borrow_mut().pending_delete = Some(entry);
    }

    fn delete(&self, env: &Env) {
        let Some(entry) = self.0.borrow_mut().pending_delete.take() else {
            return;
        };
        if self.0.borrow().busy || env.ui.get_webdav_page() != "list" {
            return;
        }
        let config = env.saved_config();
        self.spawn(env, "Deleting the backup...", async move {
            Done::Deleted(super::delete(&config, &entry).await)
        });
    }

    fn drain(&self, env: &Env) {
        let done = std::mem::take(&mut *self.0.borrow().done.lock().expect("webdav slot"));
        for d in done {
            self.0.borrow_mut().busy = false;
            env.busy("");
            self.finished(env, d);
        }
    }

    fn finished(&self, env: &Env, done: Done) {
        let page = env.ui.get_webdav_page();
        match done {
            Done::Tested(result) => {
                env.ui.set_webdav_testing(false);
                if page != "settings" {
                    return;
                }
                match result {
                    Ok(()) => env.message(
                        SETTINGS_TITLE,
                        &tr("Connected. The backup folder is ready."),
                    ),
                    Err(e) => env.message(
                        SETTINGS_TITLE,
                        &tr("Connection failed:\n%1").replacen("%1", &e, 1),
                    ),
                }
            }
            Done::Uploaded { built, result } => match result {
                Err(e) => env.message(
                    UPLOAD_TITLE,
                    &if built {
                        tr("Upload failed:\n%1").replacen("%1", &e, 1)
                    } else {
                        e
                    },
                ),
                Ok(up) => {
                    for line in up.log {
                        (env.log)(line);
                    }
                    if up.index_warning.is_empty() {
                        env.message(
                            UPLOAD_TITLE,
                            &tr("Backup uploaded:\n%1").replacen("%1", &up.file_name, 1),
                        );
                    } else {
                        env.message(
                            UPLOAD_TITLE,
                            &tr("Backup uploaded, but the backup list could not be updated: %1")
                                .replacen("%1", &up.index_warning, 1),
                        );
                    }
                }
            },
            Done::Listed {
                reload,
                notice,
                result,
            } => {
                if reload && page != "list" {
                    return;
                }
                let listed = match result {
                    Ok(l) => l,
                    Err(e) => {
                        let mut text = tr("Could not list the backups:\n%1").replacen("%1", &e, 1);
                        if !notice.is_empty() {
                            text += &format!("\n\n{notice}");
                        }
                        return env.message(RESTORE_TITLE, &text);
                    }
                };
                if !reload && listed.entries.is_empty() {
                    return env.message(
                        RESTORE_TITLE,
                        &tr("There are no backups in the WebDAV folder yet."),
                    );
                }
                let mut note = Vec::new();
                if !notice.is_empty() {
                    note.push(notice);
                }
                if !listed.index_warning.is_empty() {
                    note.push(tr("The backup list could not be read: %1").replacen(
                        "%1",
                        &listed.index_warning,
                        1,
                    ));
                }
                self.fill(env, listed.entries, &note.join("\n"));
                env.ui.set_webdav_page("list".into());
            }
            Done::Downloaded {
                entry,
                path,
                result,
            } => {
                if let Err(e) = result {
                    return env.message(
                        RESTORE_TITLE,
                        &tr("Could not download the backup:\n%1").replacen("%1", &e, 1),
                    );
                }
                env.ui.set_webdav_page("".into());
                self.0.borrow_mut().entries.clear();
                if let Some(old) = self.0.borrow_mut().downloaded.replace(path.clone()) {
                    let _ = std::fs::remove_file(old);
                }
                let fallback = if entry.indexed {
                    entry.device_name.as_str()
                } else {
                    ""
                };
                restore_file(env, &path, fallback);
            }
            Done::Deleted(result) => {
                let deleted = match result {
                    Ok(d) => d,
                    Err(e) => {
                        if page == "list" {
                            env.message(
                                DELETE_TITLE,
                                &tr("Could not delete the backup:\n%1").replacen("%1", &e, 1),
                            );
                        }
                        return;
                    }
                };
                for line in deleted.log {
                    (env.log)(line);
                }
                if page != "list" {
                    return;
                }
                let notice = if deleted.index_warning.is_empty() {
                    String::new()
                } else {
                    tr("Backup deleted, but the backup list could not be updated: %1").replacen(
                        "%1",
                        &deleted.index_warning,
                        1,
                    )
                };
                self.load(env, true, notice);
            }
        }
    }

    /// `fillWebDavChooser`.
    fn fill(&self, env: &Env, entries: Vec<Entry>, note: &str) {
        let this_device = env
            .db()
            .map(|db| crate::backup::this_device(&db).0)
            .unwrap_or_default();
        let rows: Vec<ModelRc<StandardListViewItem>> = entries
            .iter()
            .map(|e| {
                let mut device = remote_text(&e.device_name);
                if device.is_empty() {
                    device = tr("Unknown device");
                }
                if !e.device_id.is_empty() && e.device_id == this_device {
                    device = tr("%1 (this device)").replacen("%1", &device, 1);
                }
                let cells = [
                    e.created_at.map_or_else(|| tr("Unknown"), local_time),
                    device,
                    platform_name(&e.platform),
                    remote_text(&e.app_version),
                    parts_text(&e.parts),
                    if e.size >= 0 {
                        data_size(e.size)
                    } else {
                        String::new()
                    },
                ];
                let items: Vec<StandardListViewItem> = cells
                    .into_iter()
                    .map(|c| StandardListViewItem::from(crate::ui::SharedString::from(c)))
                    .collect();
                ModelRc::new(VecModel::from(items))
            })
            .collect();
        env.ui
            .set_webdav_current(if entries.is_empty() { -1 } else { 0 });
        env.ui.set_webdav_rows(ModelRc::new(VecModel::from(rows)));
        env.ui.set_webdav_note(note.into());
        self.0.borrow_mut().entries = entries;
    }
}

/// `showWebDavSettings`.
fn show_settings(env: &Env) {
    let get = |k: &str| env.db().and_then(|db| db.setting(k).ok().flatten());
    env.ui.set_webdav_form(crate::WebDavForm {
        server: get("webdav_server").unwrap_or_default().into(),
        user: get("webdav_user").unwrap_or_default().into(),
        pass: get("webdav_pass").unwrap_or_default().into(),
        folder: get("webdav_path")
            .unwrap_or_else(|| "Throne".to_owned())
            .into(),
        device: get("device_name").unwrap_or_default().into(),
        device_placeholder: crate::backup::host_name().into(),
        use_proxy: get("webdav_use_proxy").is_some_and(|v| v == "true"),
    });
    env.ui.set_webdav_testing(false);
    env.ui.set_webdav_page("settings".into());
}

/// The WebDAV Settings dialog's `fields()`.
fn form_config(env: &Env) -> Config {
    let f = env.ui.get_webdav_form();
    Config {
        server: f.server.trim().to_owned(),
        user: f.user.trim().to_owned(),
        pass: f.pass.to_string(),
        path: f.folder.trim().to_owned(),
        use_proxy: f.use_proxy,
        ..Config::default()
    }
}

/// `QUrl(text).scheme().toLower()`.
fn scheme(text: &str) -> String {
    match text.split_once(':') {
        Some((s, _))
            if s.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) =>
        {
            s.to_ascii_lowercase()
        }
        _ => String::new(),
    }
}

/// The WebDAV Settings dialog's Save.
fn save(env: &Env) {
    let config = form_config(env);
    if !config.server.is_empty() && !matches!(scheme(&config.server).as_str(), "http" | "https") {
        return env.message(
            SETTINGS_TITLE,
            &tr("The server URL must start with http:// or https://."),
        );
    }
    let Some(db) = env.db() else { return };
    let device = env.ui.get_webdav_form().device.trim().to_owned();
    for (key, value) in [
        ("webdav_server", config.server.as_str()),
        ("webdav_user", config.user.as_str()),
        ("webdav_pass", config.pass.as_str()),
        ("webdav_path", config.path.as_str()),
        (
            "webdav_use_proxy",
            if config.use_proxy { "true" } else { "false" },
        ),
        ("device_name", device.as_str()),
    ] {
        let _ = db.set_setting(key, value);
    }
    env.ui.set_webdav_page("".into());
}

/// `restoreBackupFile` up to its dialog: what the archive holds, shown in the Backup dialog's Restore part.
fn restore_file(env: &Env, path: &Path, fallback_device: &str) {
    let ui = env.ui;
    match crate::backup::inspect(path) {
        Err(e) => {
            ui.set_backup_restore_ready(false);
            env.message("Restore failed", &e);
        }
        Ok(info) => {
            let device = if info.device_name.is_empty() {
                fallback_device
            } else {
                info.device_name.as_str()
            };
            let mut header = String::new();
            let created_by = remote_text(device);
            if !created_by.is_empty() {
                header += &tr("Created by: %1").replacen("%1", &created_by, 1);
                header.push('\n');
            }
            let date = if info.created_at.is_empty() {
                tr("unknown date")
            } else {
                info.created_at.clone()
            };
            header += &tr("Backup created on %1.\nSelect which parts to restore:")
                .replacen("%1", &date, 1);
            let a = info.available;
            let parts = crate::BackupParts {
                profiles: a.profiles,
                routes: a.routes,
                settings: a.settings,
                otp: a.otp,
                ip_lists: a.ip_lists,
                icons: a.icons,
            };
            ui.set_backup_restore_path(path.display().to_string().into());
            ui.set_backup_restore_header(header.into());
            ui.set_backup_restore_available(parts.clone());
            ui.set_backup_restore_parts(parts);
            ui.set_backup_restore_ready(true);
        }
    }
}

/// `basicSettingsRemoteText`: text a server or another device wrote, simplified and cut to 200 characters.
fn remote_text(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(200)
        .collect()
}

/// `basicSettingsPlatformName`.
fn platform_name(platform: &str) -> String {
    match platform {
        "winnt" => "Windows".into(),
        "linux" => "Linux".into(),
        "darwin" => "macOS".into(),
        "android" => "Android".into(),
        other => remote_text(other),
    }
}

/// `basicSettingsPartsText`.
fn parts_text(parts: &[String]) -> String {
    let mut shown: Vec<String> = Vec::new();
    for part in parts {
        let label = match part.as_str() {
            "profiles" => "Profiles",
            "routes" => "Routing profiles",
            "settings" => "Settings",
            "otp" => "OTP entries",
            "ip_lists" => "IP lists and scans",
            "icons" => "Custom icons",
            _ => continue,
        };
        let label = tr(label);
        if !shown.contains(&label) {
            shown.push(label);
        }
    }
    shown.join(", ")
}

/// `QLocale::toString(createdAt.toLocalTime(), ShortFormat)`.
fn local_time(utc: chrono::DateTime<chrono::Utc>) -> String {
    utc.with_timezone(&chrono::Local)
        .format("%Y-%m-%d %H:%M")
        .to_string()
}

/// `QLocale::formattedDataSize`: IEC units, two decimals.
fn data_size(bytes: i64) -> String {
    if bytes < 1024 {
        return format!("{bytes} bytes");
    }
    let mut value = bytes as f64;
    let mut unit = "bytes";
    for u in ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"] {
        if value < 1024.0 {
            break;
        }
        value /= 1024.0;
        unit = u;
    }
    format!("{value:.2} {unit}")
}

/// Fills a field as if typed (debug builds).
fn debug_set(env: &Env, field: &str, value: &str) {
    let ui = env.ui;
    match field {
        "current" => ui.set_webdav_current(value.parse().unwrap_or(-1)),
        _ => {
            let mut f = ui.get_webdav_form();
            match field {
                "server" => f.server = value.into(),
                "user" => f.user = value.into(),
                "pass" => f.pass = value.into(),
                "folder" => f.folder = value.into(),
                "device" => f.device = value.into(),
                "proxy" => f.use_proxy = value == "1",
                _ => return,
            }
            ui.set_webdav_form(f);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_texts() {
        assert_eq!(remote_text("  a \n b\t"), "a b");
        assert_eq!(remote_text(&"x".repeat(300)).len(), 200);
        assert_eq!(platform_name("winnt"), "Windows");
        assert_eq!(platform_name("haiku  os"), "haiku os");
        assert_eq!(
            parts_text(&[
                "routes".into(),
                "x".into(),
                "profiles".into(),
                "routes".into()
            ]),
            "Routing profiles, Profiles"
        );
        assert_eq!(data_size(512), "512 bytes");
        assert_eq!(data_size(1536), "1.50 KiB");
        assert_eq!(data_size(5 * 1024 * 1024), "5.00 MiB");
        assert_eq!(scheme("HTTPS://x"), "https");
        assert_eq!(scheme("cloud.example.com"), "");
        assert_eq!(scheme("1http://x"), "");
    }
}
