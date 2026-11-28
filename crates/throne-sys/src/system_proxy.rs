//! `SystemProxy_Apply` / `SystemProxy_Clear` (`src/sys/{linux,macos,windows}/SystemProxy.cpp`): point the
//! desktop's proxy settings at the mixed inbound, and undo only what this process applied, so proxies set
//! by other apps survive. Both return what failed; callable from any thread.

#[cfg(target_os = "linux")]
#[path = "system_proxy_linux.rs"]
mod imp;
#[cfg(target_os = "macos")]
#[path = "system_proxy_macos.rs"]
mod imp;
#[cfg(windows)]
#[path = "system_proxy_windows.rs"]
mod imp;
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod imp {
    pub fn apply(_host: &str, _port: u16, _format: &str) -> Result<(), String> {
        Err("the system proxy is not supported on this platform".into())
    }
    pub fn clear() -> Result<(), String> {
        Ok(())
    }
}

/// Sets the system proxy to `host:port`; `windows_format` is the Proxy Format setting (`{ip}:{port}`,
/// `socks={ip}:{port}`, …), ignored elsewhere.
pub fn apply(host: &str, port: u16, windows_format: &str) -> Result<(), String> {
    imp::apply(host, port, windows_format)
}

/// Undoes [`apply`]; does nothing unless this process applied a proxy.
pub fn clear() -> Result<(), String> {
    imp::clear()
}

/// Runs a settings tool, returning what failed (`runSettingsTool`).
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn run_tool(program: &str, args: &[&str]) -> Result<Vec<u8>, String> {
    use std::process::{Command, Stdio};
    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    if out.status.success() {
        return Ok(out.stdout);
    }
    let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    Err(format!(
        "{program} {}: {}",
        args.join(" "),
        if err.is_empty() {
            format!("exit code {}", out.status.code().unwrap_or(-1))
        } else {
            err
        }
    ))
}
