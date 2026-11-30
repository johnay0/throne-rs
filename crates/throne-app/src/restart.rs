//! How headless Throne restarts itself (`EffectiveRestartMode`, `src/engine/headless/HeadlessCli.cpp`):
//! under a supervisor it exits with code 75 and is started again; otherwise it replaces itself.

/// `ExitCode::Restart`.
pub const EXIT_RESTART: i32 = 75;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    #[default]
    Auto,
    Exit,
    Exec,
}

pub fn parse(text: &str) -> Option<Mode> {
    match text.trim().to_ascii_lowercase().as_str() {
        "auto" => Some(Mode::Auto),
        "exit" => Some(Mode::Exit),
        "exec" => Some(Mode::Exec),
        _ => None,
    }
}

/// `Bootstrap::ProcessName`: the program name of a running process, empty when the OS does not tell.
#[cfg(target_os = "linux")]
pub fn process_name(pid: u32) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|c| c.trim().to_owned())
        .unwrap_or_default()
}

/// `Bootstrap::ProcessName` through `proc_name`, which libc offers only unsafe.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn process_name(pid: u32) -> String {
    let mut name = [0u8; 64];
    // SAFETY: proc_name writes at most `name.len()` bytes into the buffer.
    let n = unsafe {
        libc::proc_name(
            pid as libc::c_int,
            name.as_mut_ptr().cast(),
            name.len() as u32,
        )
    };
    if n <= 0 {
        return String::new();
    }
    String::from_utf8_lossy(&name[..n as usize])
        .trim()
        .to_owned()
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
pub fn process_name(_pid: u32) -> String {
    String::new()
}

/// `--restart-mode` as given, for the teardown's in-place decision (`setInPlaceRestart`).
static REQUESTED: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

pub fn set_requested(mode: Mode) {
    REQUESTED.store(mode as u8, std::sync::atomic::Ordering::SeqCst);
}

pub fn requested() -> Mode {
    match REQUESTED.load(std::sync::atomic::Ordering::SeqCst) {
        1 => Mode::Exit,
        2 => Mode::Exec,
        _ => Mode::Auto,
    }
}

/// `setInPlaceRestart`: a restart replaces this image (and the unit stays up) rather than exiting with 75.
pub fn in_place() -> bool {
    effective(requested()).0 == Mode::Exec
}

/// `EffectiveRestartMode`: the mode and why.
pub fn effective(requested: Mode) -> (Mode, String) {
    if requested != Mode::Auto {
        return (requested, "requested".into());
    }
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    if !env("NOTIFY_SOCKET").is_empty() {
        return (Mode::Exit, "systemd notify socket".into());
    }
    #[cfg(unix)]
    {
        if env("THRONE_RESTART_INHERITED") == "exec" {
            return (Mode::Exec, "inherited from the previous image".into());
        }
        let parent = std::os::unix::process::parent_id();
        if parent <= 1 {
            return (
                Mode::Exit,
                "parent is PID 1 (system manager, container init) or we are PID 1".into(),
            );
        }
        let comm = process_name(parent);
        if !env("INVOCATION_ID").is_empty() && comm == "systemd" {
            return (Mode::Exit, "systemd user manager".into());
        }
        let why = if comm.is_empty() {
            format!("launched by PID {parent}")
        } else {
            format!("launched by {comm}")
        };
        (Mode::Exec, why)
    }
    #[cfg(not(unix))]
    {
        (
            Mode::Exec,
            "not a Windows service; a new Throne process starts".into(),
        )
    }
}

/// `RestartModeName`.
pub fn name(mode: Mode) -> &'static str {
    match mode {
        Mode::Auto => "auto",
        Mode::Exit => "exit",
        Mode::Exec => "exec",
    }
}

/// Carries out a restart after the runtime has shut down; returns only when replacing the image failed.
pub fn perform(requested: Mode) -> i32 {
    let (mode, why) = effective(requested);
    tracing::info!("[Restart] mode {mode:?} ({why})");
    if mode == Mode::Exit {
        return EXIT_RESTART;
    }
    let Ok(exe) = std::env::current_exe() else {
        return EXIT_RESTART;
    };
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let mut cmd = std::process::Command::new(&exe);
        cmd.args(&args).env(
            crate::sd_notify::EXECED_VAR,
            if crate::sd_notify::reload_sent() {
                "reload"
            } else {
                "1"
            },
        );
        // Only an automatic choice is inherited; an explicit one is in the arguments.
        if requested == Mode::Auto {
            cmd.env("THRONE_RESTART_INHERITED", "exec");
        }
        let err = cmd.exec();
        tracing::error!("exec restart refused: {err}");
        crate::sd_notify::abandon_reload();
        EXIT_RESTART
    }
    #[cfg(not(unix))]
    {
        // Until this process exits it holds the data directory lock and answers on the instance socket.
        let wait = format!("-wait_pid={}", std::process::id());
        let args: Vec<std::ffi::OsString> = args
            .into_iter()
            .filter(|a| !a.to_string_lossy().starts_with("-wait_pid="))
            .chain(std::iter::once(wait.into()))
            .collect();
        match std::process::Command::new(&exe).args(&args).spawn() {
            Ok(_) => 0,
            Err(e) => {
                tracing::error!("restart refused: {e}");
                EXIT_RESTART
            }
        }
    }
}
