//! WinINet per-connection settings: the LAN settings and every RAS connectoid (dial-up, PPPoE, VPN),
//! remembering each one's auto-detect/PAC flags to give back.
#![allow(unsafe_code)] // WinINet and RAS have no safe binding; every call below is a plain FFI call on owned buffers.

use std::collections::BTreeMap;
use std::sync::Mutex;

use windows_sys::Win32::NetworkManagement::Rras::{RASENTRYNAMEW, RasEnumEntriesW};
use windows_sys::Win32::Networking::WinInet::{
    INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_OPTION_PROXY_SETTINGS_CHANGED,
    INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_PER_CONN_FLAGS,
    INTERNET_PER_CONN_FLAGS_UI, INTERNET_PER_CONN_OPTION_LISTW, INTERNET_PER_CONN_OPTIONW,
    INTERNET_PER_CONN_PROXY_SERVER, InternetQueryOptionW, InternetSetOptionW,
    PROXY_TYPE_AUTO_DETECT, PROXY_TYPE_AUTO_PROXY_URL, PROXY_TYPE_DIRECT, PROXY_TYPE_PROXY,
};

/// Connections switched to our proxy ("" is the LAN settings), each with the user's auto flags.
static PROXIED: Mutex<BTreeMap<Vec<u16>, u32>> = Mutex::new(BTreeMap::new());

const ERROR_BUFFER_TOO_SMALL: u32 = 603;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn label(connection: &[u16]) -> String {
    if connection.is_empty() {
        "LAN".into()
    } else {
        String::from_utf16_lossy(connection.split(|c| *c == 0).next().unwrap_or_default())
    }
}

/// WinINet keeps separate settings for the LAN and for every RAS connectoid.
fn connection_names(errors: &mut Vec<String>) -> Vec<Vec<u16>> {
    let mut names = vec![Vec::new()];
    let mut bytes: u32 = 0;
    let mut count: u32 = 0;
    // SAFETY: a size query with a null buffer, as RasEnumEntriesW documents.
    let mut ret = unsafe {
        RasEnumEntriesW(
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            &mut bytes,
            &mut count,
        )
    };
    let mut entries: Vec<RASENTRYNAMEW> = Vec::new();
    if ret == ERROR_BUFFER_TOO_SMALL {
        let n = bytes as usize / std::mem::size_of::<RASENTRYNAMEW>() + 1;
        // SAFETY: RASENTRYNAMEW is plain data; zeroed is a valid value.
        entries = (0..n).map(|_| unsafe { std::mem::zeroed() }).collect();
        entries[0].dwSize = std::mem::size_of::<RASENTRYNAMEW>() as u32;
        bytes = (entries.len() * std::mem::size_of::<RASENTRYNAMEW>()) as u32;
        // SAFETY: the buffer holds `bytes` bytes and its first entry's dwSize is set.
        ret = unsafe {
            RasEnumEntriesW(
                std::ptr::null(),
                std::ptr::null(),
                entries.as_mut_ptr(),
                &mut bytes,
                &mut count,
            )
        };
    }
    if ret != 0 {
        errors.push(format!(
            "RasEnumEntries failed ({ret}), only the LAN settings were changed"
        ));
        return names;
    }
    for e in entries.iter().take(count as usize) {
        let len = e
            .szEntryName
            .iter()
            .position(|c| *c == 0)
            .unwrap_or(e.szEntryName.len());
        let mut name = e.szEntryName[..len].to_vec();
        name.push(0);
        names.push(name);
    }
    names
}

fn set_options(connection: &mut Vec<u16>, options: &mut [INTERNET_PER_CONN_OPTIONW]) -> bool {
    let list = INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        pszConnection: if connection.is_empty() {
            std::ptr::null_mut()
        } else {
            connection.as_mut_ptr()
        },
        dwOptionCount: options.len() as u32,
        dwOptionError: 0,
        pOptions: options.as_mut_ptr(),
    };
    // SAFETY: `list` and the buffers it points to outlive the call.
    unsafe {
        InternetSetOptionW(
            std::ptr::null(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            (&list as *const INTERNET_PER_CONN_OPTION_LISTW).cast(),
            std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        ) != 0
    }
}

/// Microsoft's rule: read FLAGS_UI (IE8+), fall back to FLAGS; keep only the auto-detect and PAC bits.
fn user_auto_flags(connection: &mut Vec<u16>) -> u32 {
    for which in [INTERNET_PER_CONN_FLAGS_UI, INTERNET_PER_CONN_FLAGS] {
        // SAFETY: plain data; zeroed is valid.
        let mut option: INTERNET_PER_CONN_OPTIONW = unsafe { std::mem::zeroed() };
        option.dwOption = which;
        let mut list = INTERNET_PER_CONN_OPTION_LISTW {
            dwSize: std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
            pszConnection: if connection.is_empty() {
                std::ptr::null_mut()
            } else {
                connection.as_mut_ptr()
            },
            dwOptionCount: 1,
            dwOptionError: 0,
            pOptions: &mut option,
        };
        let mut size = std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32;
        // SAFETY: `list` points at `option`, both alive for the call.
        let ok = unsafe {
            InternetQueryOptionW(
                std::ptr::null(),
                INTERNET_OPTION_PER_CONNECTION_OPTION,
                (&mut list as *mut INTERNET_PER_CONN_OPTION_LISTW).cast(),
                &mut size,
            )
        } != 0;
        if ok {
            // SAFETY: a FLAGS query fills dwValue.
            return unsafe { option.Value.dwValue }
                & (PROXY_TYPE_AUTO_DETECT | PROXY_TYPE_AUTO_PROXY_URL);
        }
    }
    0
}

fn announce() {
    for option in [
        INTERNET_OPTION_SETTINGS_CHANGED,
        INTERNET_OPTION_PROXY_SETTINGS_CHANGED,
        INTERNET_OPTION_REFRESH,
    ] {
        // SAFETY: notification options take no buffer.
        unsafe { InternetSetOptionW(std::ptr::null(), option, std::ptr::null(), 0) };
    }
}

/// `proxyServerString`: the Proxy Format template with `{ip}` and `{port}`.
fn server_string(host: &str, port: u16, format: &str) -> String {
    let format = match format {
        "http" => "http://{ip}:{port}",
        "socks" => "socks={ip}:{port}",
        f if !f.contains("{port}") => "{ip}:{port}",
        f => f,
    };
    let ip = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    format
        .replace("{ip}", &ip)
        .replace("{port}", &port.to_string())
}

pub fn apply(host: &str, port: u16, format: &str) -> Result<(), String> {
    let mut proxied = PROXIED.lock().map_err(|e| e.to_string())?;
    let mut errors = Vec::new();
    let mut server = wide(&server_string(host, port, format));
    for mut connection in connection_names(&mut errors) {
        // Only the first apply still sees the user's flags; a later one would record ours.
        if !proxied.contains_key(&connection) {
            let flags = user_auto_flags(&mut connection);
            proxied.insert(connection.clone(), flags);
        }
        // SAFETY: plain data; zeroed is valid.
        let mut options: [INTERNET_PER_CONN_OPTIONW; 2] = unsafe { std::mem::zeroed() };
        options[0].dwOption = INTERNET_PER_CONN_FLAGS;
        options[0].Value.dwValue = PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY;
        options[1].dwOption = INTERNET_PER_CONN_PROXY_SERVER;
        options[1].Value.pszValue = server.as_mut_ptr();
        if !set_options(&mut connection, &mut options) {
            errors.push(format!(
                "{}: InternetSetOption failed ({})",
                label(&connection),
                std::io::Error::last_os_error()
            ));
        }
    }
    announce();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

pub fn clear() -> Result<(), String> {
    let mut proxied = PROXIED.lock().map_err(|e| e.to_string())?;
    if proxied.is_empty() {
        return Ok(());
    }
    let mut errors = Vec::new();
    let entries: Vec<(Vec<u16>, u32)> = proxied.iter().map(|(k, v)| (k.clone(), *v)).collect();
    for (mut connection, flags) in entries {
        // SAFETY: plain data; zeroed is valid.
        let mut option: [INTERNET_PER_CONN_OPTIONW; 1] = unsafe { std::mem::zeroed() };
        option[0].dwOption = INTERNET_PER_CONN_FLAGS;
        option[0].Value.dwValue = PROXY_TYPE_DIRECT | flags;
        if set_options(&mut connection, &mut option) {
            proxied.remove(&connection);
        } else {
            errors.push(format!(
                "{}: InternetSetOption failed ({})",
                label(&connection),
                std::io::Error::last_os_error()
            ));
        }
    }
    announce();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}
