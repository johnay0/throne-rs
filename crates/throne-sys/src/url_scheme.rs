//! `UrlScheme` (`src/sys/*/UrlScheme.cpp`): Throne as the handler of `throne://` links and an "Open with" choice
//! for config files.
//! - Linux: one `throne-url-handler.desktop` in the user's applications folder, its `MimeType` naming both
//!   associations; `update-desktop-database` refreshes the cache, and Uninstall strips the entry from the
//!   `mimeapps.list` files.
//! - Windows: per-user `Software\Classes` keys (the `throne` scheme, the `Throne.Config` ProgID with the
//!   extensions' `OpenWithProgids`, and `Applications\<exe>`).
//! - macOS: the bundle's Info.plist declares both; registering re-runs `lsregister -f` on the bundle.
//!
//! The settings side (`UrlScheme_RegisterIfNeeded`, Install, Uninstall and their mirrors) is the caller's.

#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};

/// `Association`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Association {
    Links,
    ConfigFiles,
}

/// `UrlScheme_IsSupported`: a desired state exists.
pub fn is_supported(a: Association) -> bool {
    !desired_state(a).is_empty()
}

// ---- Linux ----------------------------------------------------------------------------------------------

/// Both associations live in this one entry, told apart by its MimeType list.
#[cfg(target_os = "linux")]
const DESKTOP_ID: &str = "throne-url-handler.desktop";
const LINK_TYPES: &[&str] = &["x-scheme-handler/throne"];
const CONFIG_TYPES: &[&str] = &["application/json", "application/yaml", "text/yaml"];

#[cfg(target_os = "linux")]
fn types_of(a: Association) -> &'static [&'static str] {
    match a {
        Association::Links => LINK_TYPES,
        Association::ConfigFiles => CONFIG_TYPES,
    }
}

/// AppImage: the outer image (`$APPIMAGE`), not the extracted binary, which disappears after exit. A package
/// build names its launcher at compile time (`NKR_DESKTOP_EXEC`).
#[cfg(target_os = "linux")]
fn exec_target() -> String {
    if let Some(exec) = option_env!("THRONE_DESKTOP_EXEC") {
        return exec.to_owned();
    }
    if let Some(image) = std::env::var_os("APPIMAGE").filter(|a| !a.is_empty()) {
        return image.to_string_lossy().into_owned();
    }
    std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_default()
}

/// The entry's `Exec=` line.
pub fn exec_line(target: &str) -> String {
    format!("Exec=\"{target}\" %U")
}

#[cfg(target_os = "linux")]
fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

/// `QStandardPaths::GenericDataLocation` (writable).
#[cfg(target_os = "linux")]
fn data_home() -> Option<PathBuf> {
    std::env::var_os("XDG_DATA_HOME")
        .filter(|d| !d.is_empty())
        .map(PathBuf::from)
        .or_else(|| home_dir().map(|h| h.join(".local/share")))
}

#[cfg(target_os = "linux")]
fn apps_dir() -> Option<PathBuf> {
    data_home().map(|d| d.join("applications"))
}

/// `QStandardPaths::AppDataLocation`, where the icon copy goes.
#[cfg(target_os = "linux")]
fn app_data_dir() -> Option<PathBuf> {
    data_home().map(|d| d.join("Throne"))
}

/// What the entry claims and whether it starts this install (`readEntry`); types no longer claimed are dropped.
#[derive(Debug, Default, PartialEq)]
pub struct DesktopEntry {
    pub current: bool,
    pub types: Vec<String>,
}

/// `readEntry` on the entry's text.
pub fn parse_entry(text: &str, target: &str) -> DesktopEntry {
    let mut entry = DesktopEntry::default();
    let exec = exec_line(target);
    for line in text.lines().map(str::trim) {
        if line == exec {
            entry.current = true;
        }
        let Some(types) = line.strip_prefix("MimeType=") else {
            continue;
        };
        for t in types.split(';').filter(|t| !t.is_empty()) {
            if LINK_TYPES.contains(&t) || CONFIG_TYPES.contains(&t) {
                entry.types.push(t.to_owned());
            }
        }
    }
    entry
}

/// `writeEntry`'s text.
pub fn entry_text(target: &str, icon: &str, types: &[String]) -> String {
    format!(
        "[Desktop Entry]\nType=Application\nName=Throne\nIcon={icon}\n{}\nMimeType={};\nTerminal=false\nNoDisplay=true\n",
        exec_line(target),
        types.join(";")
    )
}

#[cfg(target_os = "linux")]
fn read_entry() -> DesktopEntry {
    let text = apps_dir()
        .and_then(|d| std::fs::read_to_string(d.join(DESKTOP_ID)).ok())
        .unwrap_or_default();
    parse_entry(&text, &exec_target())
}

/// "throne" is in no icon theme for the zip and AppImage layouts, so a copy is unpacked and named by path.
#[cfg(target_os = "linux")]
fn icon_target(icon_png: &[u8]) -> String {
    let Some(dir) = app_data_dir() else {
        return "throne".into();
    };
    let path = dir.join("throne.png");
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::remove_file(&path);
    if std::fs::write(&path, icon_png).is_ok() {
        path.display().to_string()
    } else {
        "throne".into()
    }
}

#[cfg(target_os = "linux")]
fn write_entry(types: &[String], icon_png: &[u8]) {
    let Some(apps) = apps_dir() else { return };
    let path = apps.join(DESKTOP_ID);
    if types.is_empty() {
        let _ = std::fs::remove_file(&path);
        if let Some(dir) = app_data_dir() {
            let _ = std::fs::remove_file(dir.join("throne.png"));
            let _ = std::fs::remove_dir(&dir);
        }
    } else {
        let _ = std::fs::create_dir_all(&apps);
        let text = entry_text(&exec_target(), &icon_target(icon_png), types);
        let _ = std::fs::write(&path, text);
    }
    // mimeinfo.cache alone makes the association resolve; absent on minimal systems.
    let _ = std::process::Command::new("update-desktop-database")
        .arg(&apps)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

/// `UrlScheme_DesiredState`: revision-prefixed, so new entries re-register installs that never moved.
#[cfg(target_os = "linux")]
pub fn desired_state(a: Association) -> String {
    let target = exec_target();
    if target.is_empty() {
        return String::new();
    }
    let rev = match a {
        Association::Links => "v4|",
        Association::ConfigFiles => "v1|",
    };
    format!("{rev}{target}")
}

/// `UrlScheme_AutoRegisterByDefault`: a package (or install script) installs a `Throne.desktop` that launches
/// this binary; a zip copy has none pointing at itself, and its entries would outlive its folder.
#[cfg(target_os = "linux")]
pub fn auto_register_by_default() -> bool {
    if option_env!("THRONE_DESKTOP_EXEC").is_some() {
        return true;
    }
    let target = exec_target();
    let mut dirs: Vec<PathBuf> = apps_dir().into_iter().collect();
    let system = std::env::var("XDG_DATA_DIRS")
        .ok()
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| "/usr/local/share:/usr/share".into());
    dirs.extend(
        system
            .split(':')
            .filter(|d| !d.is_empty())
            .map(|d| Path::new(d).join("applications")),
    );
    dirs.iter().any(|d| {
        std::fs::read_to_string(d.join("Throne.desktop")).is_ok_and(|text| {
            text.lines()
                .map(str::trim)
                .any(|l| l.starts_with("Exec=") && l.contains(&target))
        })
    })
}

/// `UrlScheme_IsCurrent`: the entry starts this install and claims the association.
#[cfg(target_os = "linux")]
pub fn is_current(a: Association) -> bool {
    let entry = read_entry();
    entry.current && entry.types.iter().any(|t| t == types_of(a)[0])
}

/// `UrlScheme_Apply`: the association's types added to the entry. `icon_png`: Throne's icon, copied beside it.
#[cfg(target_os = "linux")]
pub fn apply(a: Association, icon_png: &[u8]) {
    let mut types = read_entry().types;
    for t in types_of(a) {
        if !types.iter().any(|x| x == t) {
            types.push((*t).to_owned());
        }
    }
    write_entry(&types, icon_png);
}

/// The `mimeapps.list` files xdg-mime may have written to, desktop-prefixed first.
#[cfg(target_os = "linux")]
fn mimeapps_lists() -> Vec<PathBuf> {
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|d| !d.is_empty())
        .map(PathBuf::from)
        .or_else(|| home_dir().map(|h| h.join(".config")));
    let apps = apps_dir();
    let mut out = Vec::new();
    let desktops = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
    for de in desktops.split(':').filter(|d| !d.is_empty()) {
        let name = format!("{}-mimeapps.list", de.to_lowercase());
        out.extend(config.iter().map(|c| c.join(&name)));
        out.extend(apps.iter().map(|a| a.join(&name)));
    }
    out.extend(config.iter().map(|c| c.join("mimeapps.list")));
    out.extend(apps.iter().map(|a| a.join("mimeapps.list")));
    out
}

/// `stripFromMimeapps`: our entry dropped from the lines of `types`, other handlers on them kept; `None` when
/// nothing changed.
pub fn strip_mimeapps(text: &str, types: &[&str], desktop_id: &str) -> Option<String> {
    let mut out: Vec<String> = Vec::new();
    let mut changed = false;
    for line in text.split('\n') {
        let Some(eq) = line.find('=') else {
            out.push(line.to_owned());
            continue;
        };
        if line.trim().starts_with('[')
            || !types.contains(&line[..eq].trim())
            || !line.contains(desktop_id)
        {
            out.push(line.to_owned());
            continue;
        }
        let mut kept = Vec::new();
        let mut hit = false;
        for app in line[eq + 1..].split(';').filter(|a| !a.is_empty()) {
            if app.trim() == desktop_id {
                hit = true;
            } else {
                kept.push(app);
            }
        }
        if !hit {
            out.push(line.to_owned());
            continue;
        }
        changed = true;
        if !kept.is_empty() {
            out.push(format!("{}{};", &line[..=eq], kept.join(";")));
        }
    }
    changed.then(|| out.join("\n"))
}

/// `UrlScheme_Remove`: the association's types dropped from the entry and from the `mimeapps.list` files.
#[cfg(target_os = "linux")]
pub fn remove(a: Association) {
    let mut types = read_entry().types;
    types.retain(|t| !types_of(a).contains(&t.as_str()));
    write_entry(&types, &[]);
    for path in mimeapps_lists() {
        if let Ok(text) = std::fs::read_to_string(&path)
            && let Some(stripped) = strip_mimeapps(&text, types_of(a), DESKTOP_ID)
        {
            let _ = std::fs::write(&path, stripped);
        }
    }
}

// ---- Windows --------------------------------------------------------------------------------------------

#[cfg(windows)]
#[allow(unsafe_code)] // The registry has no safe binding; every call below is a plain FFI call on owned buffers.
mod win {
    use super::Association;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, REG_OPTION_NON_VOLATILE,
        REG_SZ, RRF_RT_REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteKeyValueW, RegDeleteTreeW,
        RegGetValueW, RegSetValueExW,
    };

    const CLASSES: &str = "Software\\Classes";
    const PROG_ID: &str = "Throne.Config";
    const CONFIG_EXTENSIONS: &[&str] = &[".json", ".conf", ".yaml", ".yml"];
    /// Claimed before 1.3; never registered again, only taken back.
    const RETIRED_EXTENSIONS: &[&str] = &[".ini", ".txt"];

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn exe() -> std::path::PathBuf {
        std::env::current_exe().unwrap_or_default()
    }

    pub fn open_command() -> String {
        format!("\"{}\" \"%1\"", exe().display())
    }

    fn exe_name() -> String {
        exe()
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    /// None of these is keyed by install path, so two portable copies share them and the last one wins.
    fn command_keys(a: Association) -> Vec<String> {
        match a {
            Association::Links => vec![format!("{CLASSES}\\throne")],
            Association::ConfigFiles => vec![
                format!("{CLASSES}\\{PROG_ID}"),
                format!("{CLASSES}\\Applications\\{}", exe_name()),
            ],
        }
    }

    fn read(root: HKEY, key: &str, value: &str) -> Option<String> {
        let (key, value) = (wide(key), wide(value));
        let mut buf = vec![0u16; 2048];
        let mut size = (buf.len() * 2) as u32;
        // SAFETY: the buffers outlive the call, and `size` is the buffer's length in bytes.
        let rc = unsafe {
            RegGetValueW(
                root,
                key.as_ptr(),
                if value.len() > 1 {
                    value.as_ptr()
                } else {
                    std::ptr::null()
                },
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if rc != 0 {
            return None;
        }
        let len = (size as usize / 2).saturating_sub(1);
        Some(String::from_utf16_lossy(&buf[..len.min(buf.len())]))
    }

    /// Sets a string value (`""`: the key's default) under HKCU, creating the key.
    fn write(key: &str, value: &str, data: &str) {
        let key = wide(key);
        let mut h: HKEY = std::ptr::null_mut();
        // SAFETY: plain Win32 calls on owned, NUL-terminated buffers; the key is closed after use.
        unsafe {
            if RegCreateKeyExW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_ALL_ACCESS,
                std::ptr::null(),
                &mut h,
                std::ptr::null_mut(),
            ) != 0
            {
                return;
            }
            let name = wide(value);
            let data = wide(data);
            RegSetValueExW(
                h,
                if value.is_empty() {
                    std::ptr::null()
                } else {
                    name.as_ptr()
                },
                0,
                REG_SZ,
                data.as_ptr().cast(),
                (data.len() * 2) as u32,
            );
            RegCloseKey(h);
        }
    }

    fn delete_tree(key: &str) {
        let key = wide(key);
        // SAFETY: a NUL-terminated buffer that outlives the call.
        unsafe {
            RegDeleteTreeW(HKEY_CURRENT_USER, key.as_ptr());
        }
    }

    fn delete_value(key: &str, value: &str) {
        let (key, value) = (wide(key), wide(value));
        // SAFETY: NUL-terminated buffers that outlive the call.
        unsafe {
            RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), value.as_ptr());
        }
    }

    fn notify() {
        use windows_sys::Win32::UI::Shell::{SHCNE_ASSOCCHANGED, SHCNF_IDLIST, SHChangeNotify};
        // SAFETY: no items are passed for an association change.
        unsafe {
            SHChangeNotify(
                SHCNE_ASSOCCHANGED as i32,
                SHCNF_IDLIST,
                std::ptr::null(),
                std::ptr::null(),
            )
        };
    }

    pub fn desired_state(a: Association) -> String {
        let rev = match a {
            Association::Links => "v2|",
            Association::ConfigFiles => "v1|",
        };
        format!("{rev}{}", open_command())
    }

    /// The installer records its folder under HKCU or HKLM; a zip copy has no entry pointing at itself.
    pub fn auto_register_by_default() -> bool {
        let dir = exe()
            .parent()
            .map(std::path::Path::to_path_buf)
            .unwrap_or_default();
        let canon = |p: &std::path::Path| {
            std::fs::canonicalize(p)
                .unwrap_or_else(|_| p.to_path_buf())
                .display()
                .to_string()
                .to_lowercase()
        };
        let here = canon(&dir);
        [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE]
            .into_iter()
            .any(|root| {
                read(root, "Software\\Throne", "InstallPath")
                    .filter(|p| !p.is_empty())
                    .is_some_and(|p| canon(std::path::Path::new(&p)) == here)
            })
    }

    pub fn is_current(a: Association) -> bool {
        let command = open_command();
        command_keys(a).iter().all(|key| {
            read(
                HKEY_CURRENT_USER,
                &format!("{key}\\shell\\open\\command"),
                "",
            )
            .as_deref()
                == Some(command.as_str())
        })
    }

    pub fn apply(a: Association) {
        let command = open_command();
        match a {
            Association::Links => {
                let key = format!("{CLASSES}\\throne");
                write(&key, "", "URL:Throne Protocol");
                write(&key, "URL Protocol", "");
                write(&format!("{key}\\shell\\open\\command"), "", &command);
            }
            Association::ConfigFiles => {
                let prog = format!("{CLASSES}\\{PROG_ID}");
                write(&prog, "", "Throne profile");
                write(
                    &format!("{prog}\\DefaultIcon"),
                    "",
                    &format!("{},0", exe().display()),
                );
                write(&format!("{prog}\\shell\\open\\command"), "", &command);
                // OpenWithProgids is the additive half of an association: the extension's default stays.
                for ext in CONFIG_EXTENSIONS {
                    write(&format!("{CLASSES}\\{ext}\\OpenWithProgids"), PROG_ID, "");
                }
                for ext in RETIRED_EXTENSIONS {
                    delete_value(&format!("{CLASSES}\\{ext}\\OpenWithProgids"), PROG_ID);
                }
                // What "Open with > Choose another app" reads, the only route for an extensionless file.
                let app = format!("{CLASSES}\\Applications\\{}", exe_name());
                write(&app, "FriendlyAppName", "Throne");
                write(&format!("{app}\\shell\\open\\command"), "", &command);
                delete_tree(&format!("{app}\\SupportedTypes"));
                for ext in CONFIG_EXTENSIONS {
                    write(&format!("{app}\\SupportedTypes"), ext, "");
                }
            }
        }
        notify();
    }

    pub fn remove(a: Association) {
        match a {
            Association::Links => delete_tree(&format!("{CLASSES}\\throne")),
            Association::ConfigFiles => {
                delete_tree(&format!("{CLASSES}\\{PROG_ID}"));
                delete_tree(&format!("{CLASSES}\\Applications\\{}", exe_name()));
                for ext in CONFIG_EXTENSIONS.iter().chain(RETIRED_EXTENSIONS) {
                    delete_value(&format!("{CLASSES}\\{ext}\\OpenWithProgids"), PROG_ID);
                }
            }
        }
        notify();
    }
}

#[cfg(windows)]
pub fn desired_state(a: Association) -> String {
    win::desired_state(a)
}

#[cfg(windows)]
pub fn auto_register_by_default() -> bool {
    win::auto_register_by_default()
}

#[cfg(windows)]
pub fn is_current(a: Association) -> bool {
    win::is_current(a)
}

#[cfg(windows)]
pub fn apply(a: Association, _icon_png: &[u8]) {
    win::apply(a)
}

#[cfg(windows)]
pub fn remove(a: Association) {
    win::remove(a)
}

// ---- macOS ----------------------------------------------------------------------------------------------

/// `<Bundle>.app`, two folders up from the executable.
#[cfg(target_os = "macos")]
fn bundle_path() -> Option<std::path::PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let bundle = exe.parent()?.parent()?.parent()?.to_path_buf();
    bundle
        .extension()
        .is_some_and(|e| e == "app")
        .then_some(bundle)
}

/// Config files are Info.plist document types at the Alternate rank, so only links can be registered.
#[cfg(target_os = "macos")]
pub fn desired_state(a: Association) -> String {
    match (a, bundle_path()) {
        (Association::Links, Some(b)) => format!("v2|{}", b.display()),
        _ => String::new(),
    }
}

#[cfg(target_os = "macos")]
pub fn auto_register_by_default() -> bool {
    true
}

/// LaunchServices keys handlers by bundle path, so a second copy cannot take ours over.
#[cfg(target_os = "macos")]
pub fn is_current(_a: Association) -> bool {
    true
}

#[cfg(target_os = "macos")]
pub fn apply(_a: Association, _icon_png: &[u8]) {
    const LSREGISTER: &str = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister";
    if let Some(bundle) = bundle_path() {
        let _ = std::process::Command::new(LSREGISTER)
            .arg("-f")
            .arg(bundle)
            .status();
    }
}

/// The scheme comes from the bundle's Info.plist, so there is nothing of ours to take back.
#[cfg(target_os = "macos")]
pub fn remove(_a: Association) {}

// ---- Elsewhere ------------------------------------------------------------------------------------------

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
pub fn desired_state(_a: Association) -> String {
    String::new()
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
pub fn auto_register_by_default() -> bool {
    false
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
pub fn is_current(_a: Association) -> bool {
    false
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
pub fn apply(_a: Association, _icon_png: &[u8]) {}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
pub fn remove(_a: Association) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_entry_round_trip() {
        let types = vec![
            "x-scheme-handler/throne".to_owned(),
            "application/json".to_owned(),
        ];
        let text = entry_text(
            "/opt/throne/Throne",
            "/home/u/.local/share/Throne/throne.png",
            &types,
        );
        assert!(text.contains("Exec=\"/opt/throne/Throne\" %U\n"));
        assert!(text.contains("MimeType=x-scheme-handler/throne;application/json;\n"));
        let parsed = parse_entry(&text, "/opt/throne/Throne");
        assert_eq!(
            parsed,
            DesktopEntry {
                current: true,
                types
            }
        );
        // Another install's entry, and a type we no longer claim.
        let other = parse_entry(
            "Exec=\"/tmp/x/Throne\" %U\nMimeType=x-scheme-handler/throne;text/plain;",
            "/opt/throne/Throne",
        );
        assert!(!other.current);
        assert_eq!(other.types, ["x-scheme-handler/throne"]);
    }

    #[test]
    fn mimeapps_stripped() {
        let text = "[Default Applications]\nx-scheme-handler/throne=throne-url-handler.desktop;\napplication/json=code.desktop;throne-url-handler.desktop;\ntext/plain=throne-url-handler.desktop;\n[Added Associations]\napplication/json=throne-url-handler.desktop;";
        let out = strip_mimeapps(
            text,
            &["application/json", "application/yaml", "text/yaml"],
            "throne-url-handler.desktop",
        )
        .unwrap();
        assert_eq!(
            out,
            "[Default Applications]\nx-scheme-handler/throne=throne-url-handler.desktop;\napplication/json=code.desktop;\ntext/plain=throne-url-handler.desktop;\n[Added Associations]"
        );
        assert!(strip_mimeapps("a=b.desktop;", &["a"], "throne-url-handler.desktop").is_none());
    }
}
