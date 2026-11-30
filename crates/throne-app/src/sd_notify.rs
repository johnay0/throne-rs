//! `Sys::ServiceManager` and `SupervisorLink` (systemd's notify protocol): READY once the headless runtime
//! is up, STATUS, STOPPING or RELOADING at exit, EXTEND_TIMEOUT while starting, and the watchdog.

/// `headlessMainExecedVar`: set on an exec'd image, `reload` when its predecessor left the unit reloading.
pub const EXECED_VAR: &str = "THRONE_RESTART_EXECED";

/// `HeadlessInheritedReload`: ends a reload this process owns when `main` returns.
pub struct ReloadGuard;

impl Drop for ReloadGuard {
    fn drop(&mut self) {
        abandon_reload();
    }
}

/// `std::process::exit` for the headless paths: a reload this process owns is ended first.
pub fn exit(code: i32) -> ! {
    abandon_reload();
    std::process::exit(code)
}

#[cfg(target_os = "linux")]
mod imp {
    use std::os::unix::net::UnixDatagram;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// `SupervisorLink::m_reloadSent`: the unit is in systemd's reloading state on this process's account (its
    /// RELOADING, or the one an exec'd predecessor sent); READY or `abandon_reload` ends it.
    static RELOAD_SENT: AtomicBool = AtomicBool::new(false);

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
        // READY ends a reload this image inherited.
        RELOAD_SENT.store(false, Ordering::SeqCst);
    }

    /// `serviceManagerMonotonicUsec`: CLOCK_MONOTONIC in microseconds, as systemd wants it with RELOADING.
    fn monotonic_usec() -> i64 {
        let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
        now.tv_sec * 1_000_000 + now.tv_nsec / 1000
    }

    /// `NotifyReloading` (`SupervisorLink::onStopping` of an exec restart): the unit stays up while the image is
    /// replaced. `was_ready`: systemd ignores RELOADING while the unit is still starting.
    pub fn reloading(status: &str, was_ready: bool) {
        let usec = monotonic_usec();
        let monotonic = if usec > 0 {
            format!("MONOTONIC_USEC={usec}\n")
        } else {
            String::new()
        };
        send(&format!(
            "RELOADING=1\n{monotonic}STATUS={}",
            one_line(status)
        ));
        if was_ready && enabled() {
            RELOAD_SENT.store(true, Ordering::SeqCst);
        }
    }

    /// `reloadPending`: what the next image is told (`THRONE_RESTART_EXECED=reload`).
    pub fn reload_sent() -> bool {
        RELOAD_SENT.load(Ordering::SeqCst)
    }

    /// `HeadlessInheritedReload` / `inheritReload`: an exec'd image whose predecessor left the unit reloading.
    pub fn inherit_reload(execed: &str) {
        if execed == "reload" && enabled() {
            RELOAD_SENT.store(true, Ordering::SeqCst);
        }
    }

    /// `abandonReload`: an exit without the exec ends the reload; systemd <= 248 handles a main-process exit in
    /// the reload state only at the reload timeout. Two datagrams: within one, the last of READY/STOPPING wins.
    pub fn abandon_reload() {
        if !RELOAD_SENT.swap(false, Ordering::SeqCst) {
            return;
        }
        ready("Stopping");
        stopping("Stopping");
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
    pub fn reloading(_: &str, _: bool) {}
    // Read only by the exec restart, which Windows has not.
    #[cfg_attr(windows, allow(dead_code))]
    pub fn reload_sent() -> bool {
        false
    }
    pub fn inherit_reload(_: &str) {}
    pub fn abandon_reload() {}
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
