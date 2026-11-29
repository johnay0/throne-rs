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

/// `EffectiveRestartMode`: the mode and why.
pub fn effective(requested: Mode) -> (Mode, &'static str) {
    if requested != Mode::Auto {
        return (requested, "requested");
    }
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    if !env("NOTIFY_SOCKET").is_empty() {
        return (Mode::Exit, "systemd notify socket");
    }
    #[cfg(unix)]
    {
        if env("THRONE_RESTART_INHERITED") == "exec" {
            return (Mode::Exec, "inherited from the previous image");
        }
        let parent = std::os::unix::process::parent_id();
        if parent <= 1 {
            return (
                Mode::Exit,
                "parent is PID 1 (system manager, container init) or we are PID 1",
            );
        }
        let comm = std::fs::read_to_string(format!("/proc/{parent}/comm")).unwrap_or_default();
        if !env("INVOCATION_ID").is_empty() && comm.trim() == "systemd" {
            return (Mode::Exit, "systemd user manager");
        }
        (Mode::Exec, "launched by a shell or another program")
    }
    #[cfg(not(unix))]
    {
        (
            Mode::Exec,
            "not a Windows service; a new Throne process starts",
        )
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
        let err = std::process::Command::new(&exe)
            .args(&args)
            .env("THRONE_RESTART_INHERITED", "exec")
            .exec();
        tracing::error!("exec restart refused: {err}");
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
