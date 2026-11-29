//! `Bootstrap::AttachConsole`: Throne.exe is a GUI program, so command-line runs borrow the console of the
//! shell that started them for their output. Elsewhere there is nothing to do.

/// Attaches to the parent process's console, if it has one (Windows only).
#[cfg(windows)]
#[allow(unsafe_code)] // One plain Win32 call with no pointers.
pub fn attach_parent_console() {
    use windows_sys::Win32::System::Console::{ATTACH_PARENT_PROCESS, AttachConsole};
    // SAFETY: AttachConsole takes a process id and touches no memory of ours.
    unsafe {
        AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

#[cfg(not(windows))]
pub fn attach_parent_console() {}
