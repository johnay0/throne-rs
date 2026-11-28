//! `networksetup` on every enabled network service.

use std::sync::Mutex;

use super::run_tool;

static APPLIED: Mutex<bool> = Mutex::new(false);
const NETWORKSETUP: &str = "/usr/sbin/networksetup";

/// The first line is a legend; a leading `*` marks a disabled service.
fn enabled_services() -> Result<Vec<String>, String> {
    let out = run_tool(NETWORKSETUP, &["-listallnetworkservices"])?;
    Ok(String::from_utf8_lossy(&out)
        .lines()
        .skip(1)
        .filter(|l| !l.is_empty() && !l.starts_with('*'))
        .map(str::to_owned)
        .collect())
}

pub fn apply(host: &str, port: u16, _format: &str) -> Result<(), String> {
    let mut applied = APPLIED.lock().map_err(|e| e.to_string())?;
    let services = enabled_services()?;
    *applied = true;
    let port = port.to_string();
    let mut errors = Vec::new();
    for service in &services {
        // Each of these also switches its proxy on.
        for command in [
            "-setwebproxy",
            "-setsecurewebproxy",
            "-setsocksfirewallproxy",
        ] {
            if let Err(e) = run_tool(NETWORKSETUP, &[command, service, host, &port]) {
                errors.push(e);
            }
        }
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
    let services = enabled_services()?;
    let mut errors = Vec::new();
    for service in &services {
        for command in [
            "-setwebproxystate",
            "-setsecurewebproxystate",
            "-setsocksfirewallproxystate",
        ] {
            if let Err(e) = run_tool(NETWORKSETUP, &[command, service, "off"]) {
                errors.push(e);
            }
        }
    }
    if errors.is_empty() {
        *applied = false;
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}
