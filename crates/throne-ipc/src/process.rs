//! Spawning ThroneCore, mirroring `Configs_sys::CoreProcess` (`src/sys/Process.cpp`).

use std::path::PathBuf;
use std::process::Stdio;

use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::mpsc;

/// Release cores refuse any parent not named this and not in their own directory
/// (`core/internal/parentcheck/parentcheck.go`).
#[cfg(windows)]
pub const APP_EXE_NAME: &str = "Throne.exe";
#[cfg(not(windows))]
pub const APP_EXE_NAME: &str = "Throne";

#[cfg(windows)]
pub const CORE_EXE_NAME: &str = "ThroneCore.exe";
#[cfg(not(windows))]
pub const CORE_EXE_NAME: &str = "ThroneCore";

#[derive(Debug, Clone)]
pub struct CoreLaunch {
    pub core_path: PathBuf,
    /// Exported as `XRAY_LOCATION_ASSET` so xray finds the geo files in the config dir.
    pub asset_dir: PathBuf,
    /// `THRONE_CORE_DEBUG=1`; set when the log level is debug.
    pub debug: bool,
    /// `THRONE_GUARD=1`; set while the kill switch is on.
    pub kill_switch: bool,
    /// The core's working directory: 1.4.5 runs it in the config directory (`OpenDataDir` sets the
    /// current directory), where sing-box keeps `cache.db` and the dashboards. `None`: the core's own.
    pub work_dir: Option<PathBuf>,
}

impl CoreLaunch {
    /// The core shipped next to the running executable.
    pub fn beside_current_exe() -> std::io::Result<Self> {
        let exe = std::env::current_exe()?;
        let dir = exe.parent().map(PathBuf::from).unwrap_or_default();
        Ok(Self {
            core_path: dir.join(CORE_EXE_NAME),
            asset_dir: dir.join("config"),
            debug: false,
            kill_switch: false,
            work_dir: None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    Stdout,
    Stderr,
}

#[derive(Debug, Clone)]
pub struct LogLine {
    pub stream: Stream,
    pub text: String,
}

pub struct CoreProcess {
    child: Child,
    pid: u32,
}

impl CoreProcess {
    /// Starts the core with no arguments; everything it needs travels through the environment.
    pub fn spawn(
        launch: &CoreLaunch,
        socket_full_name: &str,
    ) -> std::io::Result<(Self, mpsc::UnboundedReceiver<LogLine>)> {
        let mut cmd = Command::new(&launch.core_path);
        for name in crate::child_env::removals() {
            cmd.env_remove(name);
        }
        cmd.env("THRONE_CORE_SOCKET", socket_full_name)
            .env("GOTRACEBACK", "crash")
            .env("XRAY_LOCATION_ASSET", &launch.asset_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if launch.debug {
            cmd.env("THRONE_CORE_DEBUG", "1");
        }
        if launch.kill_switch {
            cmd.env("THRONE_GUARD", "1");
        }
        if let Some(dir) = launch.work_dir.as_deref().or(launch.core_path.parent()) {
            cmd.current_dir(dir);
        }
        // Keep terminal signals aimed at the app away from the core; the app stops it explicitly.
        #[cfg(unix)]
        cmd.process_group(0);
        #[cfg(windows)]
        {
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
        }

        let mut child = cmd.spawn()?;
        let pid = child
            .id()
            .ok_or_else(|| std::io::Error::other("core exited before it could be tracked"))?;
        let (tx, rx) = mpsc::unbounded_channel();
        if let Some(out) = child.stdout.take() {
            forward_lines(out, Stream::Stdout, tx.clone());
        }
        if let Some(err) = child.stderr.take() {
            forward_lines(err, Stream::Stderr, tx);
        }
        Ok((Self { child, pid }, rx))
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Resolves when the core exits; exit code 2 is a Go panic (`GOTRACEBACK=crash`).
    pub async fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        self.child.wait().await
    }

    pub async fn kill(&mut self) -> std::io::Result<()> {
        self.child.kill().await
    }
}

fn forward_lines<R: AsyncRead + Unpin + Send + 'static>(
    r: R,
    stream: Stream,
    tx: mpsc::UnboundedSender<LogLine>,
) {
    tokio::spawn(async move {
        let mut lines = BufReader::new(r).lines();
        while let Ok(Some(text)) = lines.next_line().await {
            if tx.send(LogLine { stream, text }).is_err() {
                break;
            }
        }
    });
}
