//! `Sys::ServiceManager` and `SupervisorLink` (systemd's notify protocol): READY once the headless runtime
//! is up, STATUS, STOPPING or RELOADING at exit, EXTEND_TIMEOUT while starting, and the watchdog.

#[cfg(target_os = "linux")]
mod imp {
    use std::os::unix::net::UnixDatagram;

    fn send(message: &str) {
        let Some(target) = std::env::var_os("NOTIFY_SOCKET").filter(|t| !t.is_empty()) else {
            return;
        };
        let Ok(socket) = UnixDatagram::unbound() else {
            return;
        };
        let target = target.to_string_lossy().into_owned();
        let sent = if let Some(name) = target.strip_prefix('@') {
            use std::os::linux::net::SocketAddrExt;
            std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())
                .and_then(|addr| socket.send_to_addr(message.as_bytes(), &addr))
        } else if target.starts_with('/') {
            socket.send_to(message.as_bytes(), &target)
        } else {
            tracing::warn!(
                "NOTIFY_SOCKET={target} is not supported (only /path and @abstract); readiness is not reported"
            );
            return;
        };
        if let Err(e) = sent {
            tracing::warn!("sd_notify: {e}");
        }
    }

    pub fn enabled() -> bool {
        std::env::var_os("NOTIFY_SOCKET").is_some_and(|t| !t.is_empty())
    }

    fn one_line(s: &str) -> String {
        s.replace(['\r', '\n'], " ")
    }

    pub fn ready(status: &str) {
        send(&format!("READY=1\nSTATUS={}", one_line(status)));
    }

    pub fn stopping(status: &str) {
        send(&format!("STOPPING=1\nSTATUS={}", one_line(status)));
    }

    /// `NotifyStatus`: the one-line summary, whenever it changes.
    pub fn status(status: &str) {
        send(&format!("STATUS={}", one_line(status)));
    }

    pub fn watchdog() {
        send("WATCHDOG=1");
    }

    pub fn extend_timeout(usec: u64) {
        send(&format!("EXTEND_TIMEOUT_USEC={usec}"));
    }

    /// `WatchdogUsec`: only when WATCHDOG_PID (if set) is this process.
    pub fn watchdog_usec() -> u64 {
        let Some(usec) = std::env::var("WATCHDOG_USEC")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|u| *u > 0)
        else {
            return 0;
        };
        match std::env::var("WATCHDOG_PID")
            .ok()
            .filter(|p| !p.trim().is_empty())
        {
            None => usec,
            Some(p) if p.trim().parse::<u32>().ok() == Some(std::process::id()) => usec,
            Some(p) => {
                tracing::warn!(
                    "WATCHDOG_PID={p} is not this process; the systemd watchdog is not fed"
                );
                0
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    pub fn enabled() -> bool {
        false
    }
    pub fn ready(_: &str) {}
    pub fn stopping(_: &str) {}
    pub fn status(_: &str) {}
    pub fn watchdog() {}
    pub fn extend_timeout(_: u64) {}
    pub fn watchdog_usec() -> u64 {
        0
    }
}

pub use imp::*;

/// `SupervisorLink::start`: the watchdog pinged at a third of its period (at least every second), and the
/// start timeout extended every 20 s until `ready` turns true.
pub fn start(ready: tokio::sync::watch::Receiver<bool>) {
    let usec = watchdog_usec();
    if usec > 0 {
        let every = std::time::Duration::from_millis((usec / 3000).max(1000));
        tracing::info!(
            "[systemd] Watchdog of {} ms; pinging every {} ms.",
            usec / 1000,
            every.as_millis()
        );
        tokio::spawn(async move {
            loop {
                watchdog();
                tokio::time::sleep(every).await;
            }
        });
    }
    if enabled() && !*ready.borrow() {
        let mut ready = ready;
        tokio::spawn(async move {
            loop {
                extend_timeout(60_000_000);
                tokio::select! {
                    _ = tokio::time::sleep(std::time::Duration::from_secs(20)) => {}
                    _ = ready.wait_for(|r| *r) => break,
                }
            }
        });
    }
}
