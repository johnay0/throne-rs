//! GNOME's settings (read by GTK apps and Firefox everywhere) and, in KDE sessions, KDE's.

use std::sync::Mutex;

use super::run_tool;

static APPLIED: Mutex<bool> = Mutex::new(false);

const REPARSE_KIO: &[&str] = &[
    "--type=signal",
    "/KIO/Scheduler",
    "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
    "string:''",
];

fn find(program: &str) -> Option<String> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(program))
        .find(|p| p.is_file())
        .map(|p| p.to_string_lossy().into_owned())
}

struct Tools {
    gsettings: Option<String>,
    kwriteconfig: Option<String>,
}

impl Tools {
    fn detect() -> Self {
        let desktops = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
        let kde = desktops.split(':').any(|d| d == "KDE" || d == "Trinity");
        Self {
            gsettings: find("gsettings"),
            kwriteconfig: if kde {
                ["kwriteconfig6", "kwriteconfig5", "kwriteconfig"]
                    .into_iter()
                    .find_map(find)
            } else {
                None
            },
        }
    }
}

fn kioslaverc(key: &str, value: &str) -> Vec<String> {
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config")))
        .unwrap_or_default();
    vec![
        "--file".into(),
        config.join("kioslaverc").to_string_lossy().into_owned(),
        "--group".into(),
        "Proxy Settings".into(),
        "--key".into(),
        key.into(),
        value.into(),
    ]
}

fn run(errors: &mut Vec<String>, program: &str, args: &[&str]) {
    if let Err(e) = run_tool(program, args) {
        errors.push(e);
    }
}

fn run_owned(errors: &mut Vec<String>, program: &str, args: Vec<String>) {
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run(errors, program, &refs);
}

pub fn apply(host: &str, port: u16, _format: &str) -> Result<(), String> {
    let mut applied = APPLIED.lock().map_err(|e| e.to_string())?;
    let tools = Tools::detect();
    if tools.gsettings.is_none() && tools.kwriteconfig.is_none() {
        return Err(
            "no proxy settings tool was found (gsettings, or kwriteconfig under KDE)".into(),
        );
    }
    *applied = true;
    let mut errors = Vec::new();
    let port = port.to_string();
    if let Some(g) = &tools.gsettings {
        for protocol in ["http", "https", "ftp", "socks"] {
            let schema = format!("org.gnome.system.proxy.{protocol}");
            run(&mut errors, g, &["set", &schema, "host", host]);
            run(&mut errors, g, &["set", &schema, "port", &port]);
        }
        run(
            &mut errors,
            g,
            &["set", "org.gnome.system.proxy", "mode", "manual"],
        );
    }
    if let Some(k) = &tools.kwriteconfig {
        let address = format!(
            "{} {port}",
            if host.contains(':') {
                format!("[{host}]")
            } else {
                host.to_owned()
            }
        );
        for protocol in ["http", "https", "ftp"] {
            run_owned(
                &mut errors,
                k,
                kioslaverc(&format!("{protocol}Proxy"), &format!("http://{address}")),
            );
        }
        run_owned(
            &mut errors,
            k,
            kioslaverc("socksProxy", &format!("socks://{address}")),
        );
        run_owned(&mut errors, k, kioslaverc("ProxyType", "1"));
        run(&mut errors, "dbus-send", REPARSE_KIO);
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

pub fn clear() -> Result<(), String> {
    let mut applied = APPLIED.lock().map_err(|e| e.to_string())?;
    if !*applied {
        return Ok(());
    }
    let tools = Tools::detect();
    let mut errors = Vec::new();
    if let Some(g) = &tools.gsettings {
        run(
            &mut errors,
            g,
            &["set", "org.gnome.system.proxy", "mode", "none"],
        );
    }
    if let Some(k) = &tools.kwriteconfig {
        run_owned(&mut errors, k, kioslaverc("ProxyType", "0"));
        run(&mut errors, "dbus-send", REPARSE_KIO);
    }
    if errors.is_empty() {
        *applied = false;
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}
