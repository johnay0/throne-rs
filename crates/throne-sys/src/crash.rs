//! Crash dumps (`src/sys/linux/coreDump.cpp`, `src/sys/windows/MiniDump.cpp`).
//!
//! Linux: the GUI raises `RLIMIT_CORE` so the kernel may write a core dump. Windows: an unhandled exception
//! leaves `Throne_<version>_<arch>_<stamp>.dmp` and a `.txt` report with the recent log in the crash
//! directory, then a message box (or, unattended, a line on stderr). Elsewhere there is nothing to do.

/// `enable_core_dumps`: lifts the core dump size limit as far as the hard limit allows.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn enable_core_dumps() {
    let rl = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    // SAFETY: setrlimit reads one initialized struct.
    let ok = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &rl) } == 0;
    if !ok {
        // Unprivileged: the hard limit stays, the soft one rises to it.
        let mut current = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit writes one struct we own; setrlimit reads it.
        unsafe {
            if libc::getrlimit(libc::RLIMIT_CORE, &mut current) == 0 {
                current.rlim_cur = current.rlim_max;
                libc::setrlimit(libc::RLIMIT_CORE, &current);
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn enable_core_dumps() {}

/// `Windows_SetCrashHandler` and `Windows_SetCrashDumpPath`: from now on an unhandled exception writes its
/// dump and report into `dir`. `interactive` false (headless, a service): no message box, the system's own
/// fault dialogs off, a line on stderr instead. `recent` gives the log lines for the report.
#[cfg(windows)]
pub fn install(
    dir: &std::path::Path,
    version: &str,
    interactive: bool,
    recent: fn() -> Vec<String>,
) {
    win::install(dir, version, interactive, recent);
}

#[cfg(not(windows))]
pub fn install(
    _dir: &std::path::Path,
    _version: &str,
    _interactive: bool,
    _recent: fn() -> Vec<String>,
) {
}

/// `THRONE_ARCH`.
pub fn arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        _ => "unknown",
    }
}

/// `ExceptionName`.
pub fn exception_name(code: u32) -> &'static str {
    match code {
        0xC000_0005 => "ACCESS_VIOLATION",
        0xC000_008C => "ARRAY_BOUNDS_EXCEEDED",
        0x8000_0002 => "DATATYPE_MISALIGNMENT",
        0xC000_008E => "FLT_DIVIDE_BY_ZERO",
        0xC000_001D => "ILLEGAL_INSTRUCTION",
        0xC000_0006 => "IN_PAGE_ERROR",
        0xC000_0094 => "INT_DIVIDE_BY_ZERO",
        0xC000_0026 => "INVALID_DISPOSITION",
        0xC000_0025 => "NONCONTINUABLE_EXCEPTION",
        0xC000_0096 => "PRIV_INSTRUCTION",
        0xC000_00FD => "STACK_OVERFLOW",
        0xE06D_7363 => "C++ exception (unhandled)",
        0xC000_0409 => "STACK_BUFFER_OVERRUN / __fastfail",
        0xC000_0374 => "HEAP_CORRUPTION",
        _ => "unknown",
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod win {
    use std::io::Write;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::PathBuf;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicBool, Ordering};
    use windows_sys::Win32::System::Diagnostics::Debug::{
        EXCEPTION_POINTERS, MINIDUMP_EXCEPTION_INFORMATION, MiniDumpWithDataSegs,
        MiniDumpWithHandleData, MiniDumpWithIndirectlyReferencedMemory,
        MiniDumpWithProcessThreadData, MiniDumpWithThreadInfo, MiniDumpWithUnloadedModules,
        MiniDumpWriteDump, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX,
        SetErrorMode, SetUnhandledExceptionFilter,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadId, SetThreadStackGuarantee,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MB_ICONERROR, MB_OK, MB_SETFOREGROUND, MessageBoxW,
    };

    struct Setup {
        dir: PathBuf,
        version: String,
        interactive: bool,
        recent: fn() -> Vec<String>,
    }

    static SETUP: OnceLock<Setup> = OnceLock::new();
    static REPORTING: AtomicBool = AtomicBool::new(false);
    const EXCEPTION_EXECUTE_HANDLER: i32 = 1;

    pub fn install(
        dir: &std::path::Path,
        version: &str,
        interactive: bool,
        recent: fn() -> Vec<String>,
    ) {
        let _ = SETUP.set(Setup {
            dir: dir.to_path_buf(),
            version: version.to_owned(),
            interactive,
            recent,
        });
        let mode = if interactive {
            SEM_FAILCRITICALERRORS
        } else {
            SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX
        };
        // SAFETY: plain Win32 calls; the filter is a function with the expected signature.
        unsafe {
            SetErrorMode(mode);
            SetUnhandledExceptionFilter(Some(filter));
            // STATUS_STACK_OVERFLOW reaches the filter with one guard page left, not enough for a dump.
            let mut guarantee: u32 = 64 * 1024;
            SetThreadStackGuarantee(&mut guarantee);
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        std::ffi::OsStr::new(text)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    unsafe extern "system" fn filter(pointers: *const EXCEPTION_POINTERS) -> i32 {
        // A fault inside this path would re-enter through the filter forever.
        if REPORTING.swap(true, Ordering::SeqCst) {
            return EXCEPTION_EXECUTE_HANDLER;
        }
        if let Some(setup) = SETUP.get() {
            // SAFETY: the system passes valid pointers for the faulting thread, or null.
            unsafe { report(setup, pointers) };
        }
        EXCEPTION_EXECUTE_HANDLER
    }

    /// `WriteCrashArtifacts`.
    unsafe fn report(setup: &Setup, pointers: *const EXCEPTION_POINTERS) {
        let stamp = stamp();
        let stem = format!("Throne_{}_{}_{stamp}", setup.version, super::arch());
        let dump_path = setup.dir.join(format!("{stem}.dmp"));
        let text_path = setup.dir.join(format!("{stem}.txt"));

        let mut dump_written = false;
        if let Ok(file) = std::fs::File::create(&dump_path) {
            let mut info = MINIDUMP_EXCEPTION_INFORMATION {
                // SAFETY: no arguments.
                ThreadId: unsafe { GetCurrentThreadId() },
                ExceptionPointers: pointers.cast_mut(),
                ClientPointers: 0,
            };
            let kind = MiniDumpWithIndirectlyReferencedMemory
                | MiniDumpWithDataSegs
                | MiniDumpWithHandleData
                | MiniDumpWithThreadInfo
                | MiniDumpWithUnloadedModules
                | MiniDumpWithProcessThreadData;
            // SAFETY: an in-process dump of ourselves into a file we hold open.
            dump_written = unsafe {
                MiniDumpWriteDump(
                    GetCurrentProcess(),
                    GetCurrentProcessId(),
                    file.as_raw_handle(),
                    kind,
                    if pointers.is_null() {
                        std::ptr::null()
                    } else {
                        &mut info
                    },
                    std::ptr::null(),
                    std::ptr::null(),
                )
            } != 0;
        }

        // SAFETY: the record, when there is one, belongs to the faulting thread and is still alive.
        let record = unsafe { pointers.as_ref().and_then(|p| p.ExceptionRecord.as_ref()) };
        let mut out = String::new();
        out += "Throne crash report\r\n===================\r\n";
        out += &format!("time      : {stamp}\r\n");
        out += &format!("version   : {}\r\n", setup.version);
        out += &format!("arch      : {}\r\n", super::arch());
        // SAFETY: no arguments.
        let (pid, tid) = unsafe { (GetCurrentProcessId(), GetCurrentThreadId()) };
        out += &format!("pid/tid   : {pid} / {tid}\r\n");
        let code = record.map_or(0, |r| r.ExceptionCode as u32);
        if let Some(r) = record {
            out += &format!(
                "exception : 0x{code:08X} ({})\r\n",
                super::exception_name(code)
            );
            out += &format!(
                "address   : 0x{:016X}\r\nflags     : 0x{:08X}\r\nparams    : {}\r\n",
                r.ExceptionAddress as usize, r.ExceptionFlags, r.NumberParameters
            );
            if code == 0xC000_0005 && r.NumberParameters >= 2 {
                let op = match r.ExceptionInformation[0] {
                    0 => "read",
                    1 => "write",
                    _ => "execute",
                };
                out += &format!(
                    "av        : {op} at 0x{:016X}\r\n",
                    r.ExceptionInformation[1]
                );
            }
        }
        out += if dump_written {
            "minidump  : written alongside this file\r\n"
        } else {
            "minidump  : FAILED to write\r\n"
        };
        out += "\r\n--- recent log ---\r\n";
        let lines = (setup.recent)();
        for l in lines.iter().filter(|l| !l.is_empty()) {
            out += l;
            out += "\r\n";
        }
        if lines.is_empty() {
            out += "(no log lines captured)\r\n";
        }
        if let Ok(mut f) = std::fs::File::create(&text_path) {
            let _ = f.write_all(out.as_bytes());
            let _ = f.sync_all();
        }

        if !setup.interactive {
            // Nobody may be there to dismiss a box, and it would hold the process forever.
            eprintln!(
                "Throne crashed; a crash report was saved to {}",
                setup.dir.display()
            );
            return;
        }
        let text = wide(&format!(
            "Throne {} ({}) crashed.\n\nException: 0x{code:08X}\nAddress: 0x{:016X}\n\nA crash report was saved to:\n{}\n\nPlease attach the .txt file (and the .dmp if you can) to a bug report.",
            setup.version,
            super::arch(),
            record.map_or(0, |r| r.ExceptionAddress as usize),
            setup.dir.display()
        ));
        let title = wide("Throne crashed");
        // SAFETY: two NUL-terminated wide strings that outlive the call.
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                text.as_ptr(),
                title.as_ptr(),
                MB_OK | MB_ICONERROR | MB_SETFOREGROUND,
            );
        }
    }

    /// `yyyyMMdd-HHmmss`, local time (`GetLocalTime`).
    fn stamp() -> String {
        // SAFETY: GetLocalTime fills the struct we own.
        let t = unsafe {
            let mut t: windows_sys::Win32::Foundation::SYSTEMTIME = std::mem::zeroed();
            windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut t);
            t
        };
        super::stamp_of(t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond)
    }
}

/// `yyyyMMdd-HHmmss`.
pub fn stamp_of(y: u16, mo: u16, d: u16, h: u16, mi: u16, s: u16) -> String {
    format!("{y:04}{mo:02}{d:02}-{h:02}{mi:02}{s:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamps_and_names() {
        assert_eq!(stamp_of(2026, 1, 2, 3, 4, 5), "20260102-030405");
        assert_eq!(exception_name(0xC000_0005), "ACCESS_VIOLATION");
        assert_eq!(exception_name(1), "unknown");
        assert!(["amd64", "arm64", "386", "unknown"].contains(&arch()));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn raises_the_soft_core_limit() {
        enable_core_dumps();
        let mut rl = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        #[allow(unsafe_code)]
        // SAFETY: getrlimit writes one struct we own.
        let ok = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut rl) } == 0;
        assert!(ok && rl.rlim_cur == rl.rlim_max);
    }
}
