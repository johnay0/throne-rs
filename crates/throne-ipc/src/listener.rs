//! The app side of the IPC is the *server*: ThroneCore dials back to the name in
//! `THRONE_CORE_SOCKET` and refuses to talk unless the server's PID is its parent.
//! Mirrors `CoreSupervisor::listen()` (a `QLocalServer` named `throneIPC-<uuid>`).

use std::io;

#[cfg(unix)]
pub use unix::{IpcListener, IpcStream};
#[cfg(windows)]
pub use windows::{IpcListener, IpcStream};

fn socket_name() -> String {
    format!("throneIPC-{}", uuid::Uuid::new_v4())
}

fn peer_mismatch(expected: u32, actual: Option<u32>) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("IPC peer pid {actual:?} is not the core we started (pid {expected})"),
    )
}

#[cfg(unix)]
mod unix {
    use std::io;
    use std::path::PathBuf;

    use tokio::net::{UnixListener, UnixStream};

    pub type IpcStream = UnixStream;

    pub struct IpcListener {
        listener: UnixListener,
        path: PathBuf,
    }

    impl IpcListener {
        /// Binds a fresh socket in the temp dir, like `QLocalServer` does for a bare name.
        pub fn bind() -> io::Result<Self> {
            let path = std::env::temp_dir().join(super::socket_name());
            let listener = UnixListener::bind(&path)?;
            // QLocalServer::UserAccessOption: only the owning user may connect.
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            Ok(Self { listener, path })
        }

        /// The value passed to the core as `THRONE_CORE_SOCKET`.
        pub fn full_name(&self) -> String {
            self.path.to_string_lossy().into_owned()
        }

        /// Accepts connections until one comes from `expected_pid`; others are dropped.
        pub async fn accept_from(&self, expected_pid: u32) -> io::Result<UnixStream> {
            loop {
                let (stream, _) = self.listener.accept().await?;
                let pid = stream
                    .peer_cred()?
                    .pid()
                    .and_then(|p| u32::try_from(p).ok());
                if pid == Some(expected_pid) {
                    return Ok(stream);
                }
                tracing::warn!("{}", super::peer_mismatch(expected_pid, pid));
            }
        }
    }

    impl Drop for IpcListener {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(windows)]
mod windows {
    use std::io;
    use std::os::windows::io::AsRawHandle;

    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};

    pub type IpcStream = NamedPipeServer;

    pub struct IpcListener {
        name: String,
        first: std::sync::Mutex<Option<NamedPipeServer>>,
    }

    impl IpcListener {
        pub fn bind() -> io::Result<Self> {
            let name = format!(r"\\.\pipe\{}", super::socket_name());
            let first = ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .create(&name)?;
            Ok(Self {
                name,
                first: std::sync::Mutex::new(Some(first)),
            })
        }

        pub fn full_name(&self) -> String {
            self.name.clone()
        }

        pub async fn accept_from(&self, expected_pid: u32) -> io::Result<NamedPipeServer> {
            loop {
                let server = match self.first.lock().expect("pipe lock").take() {
                    Some(s) => s,
                    None => ServerOptions::new()
                        .reject_remote_clients(true)
                        .create(&self.name)?,
                };
                server.connect().await?;
                let pid = client_pid(&server);
                if pid == Some(expected_pid) {
                    return Ok(server);
                }
                tracing::warn!("{}", super::peer_mismatch(expected_pid, pid));
            }
        }
    }

    #[allow(unsafe_code)]
    fn client_pid(pipe: &NamedPipeServer) -> Option<u32> {
        let mut pid = 0u32;
        // SAFETY: the handle is a live pipe owned by `pipe`; `pid` is a valid out pointer.
        let ok = unsafe {
            windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId(
                pipe.as_raw_handle() as _,
                &mut pid,
            )
        };
        (ok != 0).then_some(pid)
    }
}
