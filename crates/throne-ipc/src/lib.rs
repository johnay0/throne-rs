//! IPC with ThroneCore, the Go sidecar that runs sing-box/xray.
//!
//! Wire-compatible with Throne 1.4.5: the app listens, spawns the core, and the core dials
//! back over a Unix socket (named pipe on Windows) using the framing in [`frame`].

pub mod child_env;
pub mod client;
pub mod frame;
pub mod listener;
pub mod process;

use std::time::Duration;

pub use client::{CoreClient, DEFAULT_TIMEOUT, FailureLog, METHODS};
pub use listener::IpcListener;
pub use process::{CoreLaunch, CoreProcess, LogLine, Stream};
use tokio::sync::mpsc;

#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("core error: {0}")]
    Core(String),
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("core connection closed")]
    Closed,
    #[error("{0} timed out")]
    Timeout(String),
}

/// The core dials 10 times, 500 ms apart (`core/main.go`); leave room for a slow first exec.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// A started core with its connection established.
pub struct RunningCore {
    pub client: CoreClient,
    pub process: CoreProcess,
    pub logs: mpsc::UnboundedReceiver<LogLine>,
    // Held so the socket file lives as long as the core.
    _listener: IpcListener,
}

/// Listens, spawns the core and waits for it to connect back from its own PID.
pub async fn launch(opts: &CoreLaunch) -> Result<RunningCore, IpcError> {
    let listener = IpcListener::bind()?;
    let (mut process, logs) = CoreProcess::spawn(opts, &listener.full_name())?;
    let pid = process.pid();
    let accepted = tokio::select! {
        r = tokio::time::timeout(CONNECT_TIMEOUT, listener.accept_from(pid)) => r,
        status = process.wait() => {
            return Err(IpcError::Protocol(format!("core exited before connecting: {}", status?)));
        }
    };
    let stream = match accepted {
        Ok(stream) => stream?,
        Err(_) => {
            let _ = process.kill().await;
            return Err(IpcError::Timeout("core connect".into()));
        }
    };
    Ok(RunningCore {
        client: CoreClient::new(stream),
        process,
        logs,
        _listener: listener,
    })
}
