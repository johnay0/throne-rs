//! What the settings dialogs do beside reading and writing their fields: which fields their switches enable
//! (`setEnabled` in the dialogs' constructors), which ones a platform or a mode hides, the values a switch
//! changes with it, the DNS server lists (`DnsServerListEdit`, `DnsServerHistory`), Routing Settings' WARP
//! (`generate_warp_config`, `show_warp_advanced_editor`), the custom icons (`select_custom_icon`, `Icon`), Links
//! and Files (`UrlScheme`), the Throne API's status line and the random inbound port (`MkPort`).

use crate::settings_dialog::{Field, Kind, Rule, value};
use throne_sys::url_scheme::Association;

// ---- Platform ---------------------------------------------------------------------------------------------

/// `UnavailableWidgets`: fields this platform does not have.
pub fn available(key: &str) -> bool {
    match key {
        "proxy_scheme" | "disable_win_admin" => cfg!(windows),
        "file_assoc_auto_register" | "file_assoc_status" => {
            throne_sys::url_scheme::is_supported(Association::ConfigFiles)
        }
        _ => true,
    }
}

/// macOS registers the scheme from the bundle's Info.plist, so there is nothing to install or take back.
pub const ASSOCIATION_BUTTONS: &[&str] = if cfg!(target_os = "macos") {
    &[]
} else {
    &["Install", "Uninstall"]
};

/// `warp_autogen` and `warp_advanced_btn`.
pub const WARP_BUTTONS: &[&str] = &["Generate WARP config", "Advanced"];

// ---- Dependent states -------------------------------------------------------------------------------------

/// The simple DNS settings a custom DNS object replaces (`simple_dns_box`, `dns_resolution_box`, `dns_advanced`).
const SIMPLE_DNS: &[&str] = &[
    "remote_dns",
    "remote_dns_disable_ipv6",
    "direct_dns",
    "direct_dns_disable_ipv6",
    "dns_final_out",
    "core_box_underlying_dns",
    "enable_dns_routing",
    "dns_use_hosts",
    "dns_predefined_enable",
    "dns_predefined_rules",
    "fakedns",
    "dns_cache_capacity",
    "dns_query_timeout",
    "dns_reverse_mapping",
];

/// Whether each field can be edited, by the switches it depends on.
pub fn enabled(fields: &[Field], values: &[String]) -> Vec<bool> {
    let v = |key| value(fields, values, key);
    let on = |key| v(key) == "true";
    let dns_object = on("use_dns_object");
    let api = on("remote_api_enable");
    let lan = api && on("remote_api_lan");
    fields
        .iter()
        .map(|f| match f.key {
            "inbound_socks_port" => !on("random_inbound_port"),
            "exit_lookup_provider" => on("exit_country_lookup"),
            "follow_status_in_taskbar" => on("use_custom_icons"),
            "ntp_server_address" | "ntp_server_port" | "ntp_interval" | "ntp_outbound" => {
                on("enable_ntp")
            }
            "url_scheme_auto_register" | "url_scheme_status" => {
                throne_sys::url_scheme::is_supported(Association::Links)
            }
            // `updateApiControls`.
            "remote_api_lan" | "remote_api_port" | "remote_api_key" => api,
            "remote_api_allow" | "remote_api_admin_lan" => lan,
            // `syncConflicts`: the core refuses optimistic beside either cache switch.
            "dns_optimistic" => {
                !dns_object && !on("dns_disable_cache") && !on("dns_disable_expire")
            }
            "dns_optimistic_timeout" => !dns_object && on("dns_optimistic"),
            "dns_disable_cache" | "dns_disable_expire" => !dns_object && !on("dns_optimistic"),
            "dns_persist_cache" => !dns_object && !on("dns_disable_cache"),
            "fakeip_disable_ipv6" => !dns_object && on("fakedns"),
            key if SIMPLE_DNS.contains(&key) => !dns_object,
            "dns_object" => dns_object,
            "vpn_private_ranges" => v("private_range_bypass") != "false",
            // `syncFragParams`: size and sleep are the custom implementation's.
            "fragment_size" | "fragment_sleep" => v("fragment_implementation") == "custom",
            // `syncSpoofFields`: nothing to spoof without an SNI.
            "tls_spoof_method" | "tls_spoof_default_on" => !v("tls_spoof").is_empty(),
            // `MuxSettingsWidget::updateControls`: with TCP Brutal the core sends every stream over one
            // connection.
            "mux_mode" | "mux_concurrency" | "mux_max_connections" | "mux_min_streams" => {
                !on("mux_brutal")
            }
            "mux_brutal_up_mbps" | "mux_brutal_down_mbps" => on("mux_brutal"),
            "warp_api_tls_fragment_fallback_delay" => {
                v("warp_api_fragment").parse::<u8>().unwrap_or(0) & WARP_FRAGMENT_HANDSHAKE != 0
            }
            _ => true,
        })
        .collect()
}

/// Whether each field shows: WARP's endpoint and addresses are the chosen mode's (`showWarpMode`); the mux
/// limit is the chosen mode's (`MuxSettingsWidget::updateControls`).
pub fn visible(fields: &[Field], values: &[String]) -> Vec<bool> {
    let masque = value(fields, values, "warp_mode") == "masque";
    let connections = value(fields, values, "mux_mode") == "max_connections";
    fields
        .iter()
        .map(|f| match f.key {
            "warp_ep" | "warp_ifc_addrs" => !masque,
            "warp_masque_ep" | "warp_masque_ifc_addrs" => masque,
            "mux_concurrency" => !connections,
            "mux_max_connections" | "mux_min_streams" => connections,
            _ => true,
        })
        .collect()
}

/// Whether a change of `key` shows or hides other fields, so the tab is laid out again.
pub fn relayout(key: &str) -> bool {
    matches!(key, "warp_mode" | "mux_mode")
}

/// The fields a change of field `changed` changes too (their indexes): optimistic cache off once either cache
/// switch is on; a key made when the Throne API is turned on without one.
pub fn coerce(fields: &[Field], values: &mut [String], changed: usize) -> Vec<usize> {
    let index = |key: &str| fields.iter().position(|f| f.key == key);
    let mut out = Vec::new();
    let mut set = |values: &mut [String], key: &str, v: String| {
        if let Some(i) = index(key)
            && values[i] != v
        {
            values[i] = v;
            out.push(i);
        }
    };
    match fields[changed].key {
        "dns_disable_cache" | "dns_disable_expire" if values[changed] == "true" => {
            set(values, "dns_optimistic", "false".into());
        }
        "remote_api_enable"
            if values[changed] == "true"
                && index("remote_api_key").is_some_and(|i| values[i].trim().is_empty()) =>
        {
            let key = throne_api::protocol::key_to_text(&throne_api::protocol::generate_key());
            set(values, "remote_api_key", key);
        }
        _ => {}
    }
    out
}

/// The warning shown under `remote_api_lan` while the API listens on the network (`api_lan_warning`).
pub const API_LAN_WARNING: &str = "Devices on your network can control Throne with this key. Your firewall may ask to allow Throne.";

// ---- DNS server lists -------------------------------------------------------------------------------------

/// `DnsServerHistory::RemotePresets`.
pub const REMOTE_DNS_PRESETS: &[&str] = &[
    "https://8.8.8.8/dns-query",
    "tls://8.8.8.8",
    "tls://1.1.1.1",
    "8.8.8.8",
    "1.1.1.1",
    "https://1.1.1.1/dns-query, https://8.8.8.8/dns-query",
];

/// `DnsServerHistory::DirectPresets`.
pub const DIRECT_DNS_PRESETS: &[&str] = &[
    "localhost",
    "223.5.5.5",
    "119.29.29.29",
    "178.22.122.100",
    "77.88.8.8",
];

/// `dnsListRecentLimit`.
const RECENT_LIMIT: usize = 8;
/// `DnsServerHistory::maxEntries`.
const HISTORY_LIMIT: usize = 8;

/// `NormalizeDnsAddressList`.
pub fn normalize_dns_list(text: &str) -> String {
    throne_config::split_dns_addresses(text).join(", ")
}

/// `fillAddMenu`: the presets not in the list, then up to eight recent servers that are neither in the list nor
/// offered already and that parse.
pub fn dns_add_menu(
    presets: &[&str],
    history: &[String],
    current: &str,
) -> (Vec<String>, Vec<String>) {
    let current = throne_config::split_dns_addresses(current);
    let offered: Vec<String> = throne_config::split_dns_addresses(&presets.join(","))
        .into_iter()
        .filter(|p| !current.contains(p))
        .collect();
    let recent = throne_config::split_dns_addresses(&history.join(","))
        .into_iter()
        .filter(|a| {
            !current.contains(a)
                && !offered.contains(a)
                && throne_config::parse_dns_address(a).is_ok()
        })
        .take(RECENT_LIMIT)
        .collect();
    (offered, recent)
}

/// `addServers`: the list with `entered`'s servers appended, each once.
pub fn dns_add(current: &str, entered: &str) -> String {
    let mut list = throne_config::split_dns_addresses(current);
    for a in throne_config::split_dns_addresses(entered) {
        if !list.contains(&a) {
            list.push(a);
        }
    }
    list.join(", ")
}

/// `removeAddress`.
pub fn dns_remove(current: &str, index: usize) -> String {
    let mut list = throne_config::split_dns_addresses(current);
    if index < list.len() {
        list.remove(index);
    }
    list.join(", ")
}

/// `commitRowEdit`: the server at `index` replaced by what was typed (several servers in its place).
pub fn dns_edit(current: &str, index: usize, typed: &str) -> String {
    let list = throne_config::split_dns_addresses(current);
    let mut out: Vec<String> = Vec::new();
    for (i, a) in list.into_iter().enumerate() {
        if i == index {
            out.extend(throne_config::split_dns_addresses(typed));
        } else {
            out.push(a);
        }
    }
    throne_config::split_dns_addresses(&out.join(",")).join(", ")
}

/// `moveServer` from a drop in gap `gap` (0 above the first row … the count below the last).
pub fn dns_move(current: &str, from: usize, gap: usize) -> String {
    let mut list = throne_config::split_dns_addresses(current);
    if let Some(to) = drop_index(from, gap, list.len()) {
        let a = list.remove(from);
        list.insert(to, a);
    }
    list.join(", ")
}

/// A row dropped in gap `gap`: the index it takes, `None` when it stays.
pub fn drop_index(from: usize, gap: usize, count: usize) -> Option<usize> {
    let mut to = gap.min(count);
    // Lifting the row out shifts everything below it up by one.
    if from < to {
        to -= 1;
    }
    let to = to.min(count.saturating_sub(1));
    (from < count && from != to).then_some(to)
}

/// `DnsServerHistory::Remember`: the history with the list first, eight at most; `None` when unchanged (an empty
/// list, a preset, or already first).
pub fn remember_dns(history: &[String], presets: &[&str], servers: &str) -> Option<Vec<String>> {
    let value = servers.trim();
    if value.is_empty() || presets.contains(&value) || history.first().is_some_and(|h| h == value) {
        return None;
    }
    let mut out: Vec<String> = std::iter::once(value.to_owned())
        .chain(history.iter().filter(|h| *h != value).cloned())
        .collect();
    out.truncate(HISTORY_LIMIT);
    Some(out)
}

// ---- WARP -------------------------------------------------------------------------------------------------

/// The core's `defaultAPIHosts`.
pub const DEFAULT_WARP_API_HOSTS: &[&str] =
    &["api.cloudflareclient.com", "api.devices.cloudflare.com"];
pub const WARP_FRAGMENT_HANDSHAKE: u8 = 1;
pub const WARP_FRAGMENT_RECORDS: u8 = 2;
pub const WARP_MISSING: &str =
    "Required while WARP is on: click Generate WARP config, or fill it in.";

/// `normalizeWarpApiHost`: the core's `normalizeHosts` trimming.
pub fn normalize_warp_api_host(line: &str) -> String {
    let mut host = line.trim().to_lowercase();
    for scheme in ["https://", "http://"] {
        if let Some(rest) = host.strip_prefix(scheme) {
            host = rest.to_owned();
            break;
        }
    }
    if let Some(end) = host.find(['/', '?', '#']) {
        host.truncate(end);
    }
    host
}

/// `normalizeWarpApiHosts`: each line's host, once.
pub fn normalize_warp_api_hosts(text: &str) -> Vec<String> {
    let mut hosts: Vec<String> = Vec::new();
    for line in text.split('\n') {
        let host = normalize_warp_api_host(line);
        if !host.is_empty() && !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    hosts
}

/// One Registration Domains line.
pub fn warp_api_host_problem(line: &str) -> Option<String> {
    let host = normalize_warp_api_host(line);
    if host.is_empty() {
        return None;
    }
    // The core requests "https://" + host, where a bare IPv6 address reads as host:port.
    if host.matches(':').count() > 1 && !host.starts_with('[') {
        return Some("Put an IPv6 address in brackets, for example [2606:4700::1].".into());
    }
    throne_model::validation::host_port(&host, false)
}

/// `manageRoutesReservedProblem`.
pub fn reserved_problem(text: &str) -> Option<String> {
    let items: Vec<&str> = text
        .split(',')
        .map(str::trim)
        .filter(|i| !i.is_empty())
        .collect();
    if items.is_empty() {
        return None;
    }
    let bytes = items.len() == 3
        && items
            .iter()
            .all(|i| i.parse::<i64>().is_ok_and(|n| (0..=255).contains(&n)));
    (!bytes).then(|| "Use three numbers from 0 to 255, for example 12,34,56.".into())
}

/// `Base64Key(32, false, true, Empty::Allowed)`.
pub fn warp_key_problem(text: &str) -> Option<String> {
    throne_model::validation::base64_key(text, 32, false, true)
}

/// The value the WARP buttons' row holds while AmneziaWG's packets are being made, or why they failed.
pub const AMNEZIA_PENDING: &str = "pending";
pub const AMNEZIA_ERROR: &str = "error:";

/// The Exit tab's problems that are not a shown field's: the Advanced values (`warpAdvancedRule`, rechecked so a
/// bad stored value blocks OK even if Advanced is never opened), as (field key, problem).
pub fn warp_problems(fields: &[Field], values: &[String]) -> Vec<(&'static str, String)> {
    let v = |key| value(fields, values, key);
    let mut out = Vec::new();
    if v("exit_through") != "warp" {
        return out;
    }
    let mode = v("warp_mode");
    let required = |text: &str, rule: Option<fn(&str) -> Option<String>>| {
        let t = text.trim();
        if t.is_empty() {
            Some(WARP_MISSING.to_owned())
        } else {
            rule.and_then(|r| r(t))
        }
    };
    let advanced: Vec<(&str, Option<String>)> = if mode == "masque" {
        vec![
            ("Private Key", required(v("warp_masque_private_key"), None)),
            (
                "Peer Public Key",
                required(v("warp_masque_peer_public_key"), None),
            ),
        ]
    } else {
        vec![
            (
                "Private Key",
                required(v("warp_private_key"), Some(warp_key_problem)),
            ),
            (
                "Public Key",
                required(v("warp_public_key"), Some(warp_key_problem)),
            ),
            ("Reserved", reserved_problem(v("warp_reserved"))),
        ]
    };
    if let Some((label, problem)) = advanced.into_iter().find_map(|(l, p)| p.map(|p| (l, p))) {
        out.push(("warp_buttons", format!("{label} in Advanced: {problem}")));
    }
    let packets: Vec<String> = serde_json::from_str(v("warp_amnezia_packets")).unwrap_or_default();
    if mode == "amnezia" && packets.is_empty() {
        let state = v("warp_buttons");
        let text = if state == AMNEZIA_PENDING {
            "Generating the AmneziaWG QUIC signature...".to_owned()
        } else if let Some(e) = state.strip_prefix(AMNEZIA_ERROR) {
            e.to_owned()
        } else {
            "AmneziaWG has no QUIC signature yet: click Generate WARP config.".to_owned()
        };
        out.push(("warp_mode", text));
    }
    out
}

/// `show_warp_advanced_editor`'s fields: the mode's keys (the draft Routing Settings saves), then Registration,
/// which is saved at once. `exit_through` rides along hidden, as the rules apply only while WARP is on.
pub fn warp_advanced_fields(masque: bool) -> Vec<Field> {
    use Kind::*;
    let f = |section, label, key, kind, default, tip| Field {
        tab: "WARP",
        section,
        label,
        key,
        kind,
        default,
        restart: false,
        tip,
    };
    let mut list = if masque {
        vec![
            f(
                "MASQUE",
                "Private Key",
                "warp_masque_private_key",
                Text(Rule::Any),
                "",
                "",
            ),
            f(
                "MASQUE",
                "Peer Public Key",
                "warp_masque_peer_public_key",
                Text(Rule::Any),
                "",
                "Base64 DER of the server's public key. When set, it pins the server certificate.",
            ),
            f(
                "MASQUE",
                "SNI",
                "warp_masque_sni",
                Text(Rule::Any),
                "consumer-masque.cloudflareclient.com",
                "",
            ),
            f(
                "MASQUE",
                "HTTP Version",
                "warp_masque_http_mode",
                Choice(
                    &["HTTP/3 (fallback to HTTP/2)", "HTTP/3 only", "HTTP/2"],
                    None,
                ),
                "0",
                "HTTP/3 runs over UDP; HTTP/2 runs over TLS on TCP and works where UDP is blocked.",
            ),
        ]
    } else {
        vec![
            f(
                "WireGuard",
                "Private Key",
                "warp_private_key",
                Text(Rule::WarpKey),
                "",
                "",
            ),
            f(
                "WireGuard",
                "Public Key",
                "warp_public_key",
                Text(Rule::WarpKey),
                "",
                "",
            ),
            f(
                "WireGuard",
                "Reserved",
                "warp_reserved",
                Text(Rule::Reserved),
                "",
                "",
            ),
        ]
    };
    list.extend([
        f(
            "Registration",
            "Registration Domains",
            "warp_api_hosts",
            Lines(Rule::WarpApiHost),
            "",
            "One domain per line. They are tried in order and the first one that accepts the registration is used. Leave empty to use api.cloudflareclient.com, api.devices.cloudflare.com.",
        ),
        f(
            "Registration",
            "Fragment TLS",
            "warp_api_fragment",
            Choice(&["Off", "Handshake", "Records", "Handshake + Records"], None),
            "0",
            "",
        ),
        f(
            "Registration",
            "Fallback delay",
            "warp_api_tls_fragment_fallback_delay",
            Text(Rule::Duration),
            "",
            "Applies only when registration connects directly, not through a running profile. Empty: 500ms.",
        ),
        Field {
            tab: "",
            ..f("", "", "exit_through", Text(Rule::Any), "server", "")
        },
    ]);
    list
}

/// The draft keys Advanced edits; OK copies the edited ones back into Routing Settings.
pub const WARP_DRAFT_KEYS: &[&str] = &[
    "warp_private_key",
    "warp_public_key",
    "warp_reserved",
    "warp_masque_private_key",
    "warp_masque_peer_public_key",
    "warp_masque_sni",
    "warp_masque_http_mode",
];

/// Registration's values as Advanced shows them: the hosts (the defaults when none are saved), the fragment
/// choice (`warpFragmentHandshake | warpFragmentRecords`) and the delay.
pub fn warp_registration_values(
    hosts_json: &str,
    fragment: bool,
    record_fragment: bool,
    delay: &str,
) -> (String, String, String) {
    let hosts: Vec<String> = serde_json::from_str(hosts_json).unwrap_or_default();
    let hosts = if hosts.is_empty() {
        DEFAULT_WARP_API_HOSTS.join("\n")
    } else {
        hosts.join("\n")
    };
    let bits = if fragment { WARP_FRAGMENT_HANDSHAKE } else { 0 }
        | if record_fragment {
            WARP_FRAGMENT_RECORDS
        } else {
            0
        };
    (hosts, bits.to_string(), delay.to_owned())
}

/// What Advanced's OK saves at once: `warp_api_hosts` (empty when it is the built-in list, so later changes to it
/// still apply), the two fragment switches and the delay.
pub fn warp_registration_settings(
    hosts_text: &str,
    fragment: &str,
    delay: &str,
) -> Vec<(&'static str, String)> {
    let mut hosts = normalize_warp_api_hosts(hosts_text);
    if hosts == DEFAULT_WARP_API_HOSTS {
        hosts.clear();
    }
    let bits = fragment.parse::<u8>().unwrap_or(0);
    vec![
        (
            "warp_api_hosts",
            serde_json::to_string(&hosts).unwrap_or_default(),
        ),
        (
            "warp_api_tls_fragment",
            (bits & WARP_FRAGMENT_HANDSHAKE != 0).to_string(),
        ),
        (
            "warp_api_tls_record_fragment",
            (bits & WARP_FRAGMENT_RECORDS != 0).to_string(),
        ),
        (
            "warp_api_tls_fragment_fallback_delay",
            delay.trim().to_owned(),
        ),
    ]
}

/// What a WARP registration fills in (`generate_warp_config`): the endpoint and addresses of the mode, and its
/// keys (and reserved bytes) in the Advanced draft.
pub fn warp_registration_fill(
    masque: bool,
    endpoint: &str,
    ipv4: &str,
    ipv6: &str,
    private_key: &str,
    peer_public_key: &str,
    reserved: &[i32],
) -> Vec<(&'static str, String)> {
    let mut addrs = Vec::new();
    if !ipv4.is_empty() {
        addrs.push(format!("{ipv4}/32"));
    }
    if !ipv6.is_empty() {
        addrs.push(format!("{ipv6}/128"));
    }
    if masque {
        vec![
            ("warp_masque_private_key", private_key.to_owned()),
            ("warp_masque_peer_public_key", peer_public_key.to_owned()),
            ("warp_masque_ep", endpoint.to_owned()),
            ("warp_masque_ifc_addrs", addrs.join(",")),
        ]
    } else {
        vec![
            ("warp_private_key", private_key.to_owned()),
            ("warp_public_key", peer_public_key.to_owned()),
            (
                "warp_reserved",
                reserved
                    .iter()
                    .map(i32::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            ),
            ("warp_ep", endpoint.to_owned()),
            ("warp_ifc_addrs", addrs.join(",")),
        ]
    }
}

/// `GenerateWarpCamouflage`'s checks of the core's answer.
pub fn warp_camouflage(error: &str, packets: Vec<String>) -> Result<Vec<String>, String> {
    let mut error = error.to_owned();
    if error.is_empty()
        && (packets.is_empty() || packets.len() > 5 || packets.iter().any(String::is_empty))
    {
        error = "The core returned an invalid QUIC signature.".into();
    }
    if error.is_empty() {
        Ok(packets)
    } else {
        Err(format!("Failed to generate WARP QUIC signature: {error}"))
    }
}

// ---- Custom icons -----------------------------------------------------------------------------------------

/// `Configs::Information::iconNames`.
pub const ICON_NAMES: &[&str] = &["Off.png", "Proxy.png", "Throne.png", "Tun.png"];

/// `Configs::Information::CustomIconManual`.
pub const CUSTOM_ICON_MANUAL: &str = "To choose custom icons, you need to choose png images with an equal width and height (eg 512*512). Their names should be of \n(Off.png, Proxy.png, Throne.png, Tun.png) So that each will be used in the appropriate state of the app. \nYou can provide a subset of the said images and only the corresponding states will be using them.\nIt is suggested that each image's size be less than 100KB.";

/// The Select dialog: the manual, and the files (one path a line, standing in for the file dialog).
pub fn custom_icon_fields() -> Vec<Field> {
    vec![Field {
        tab: "Icons",
        section: "",
        label: "Select png icons",
        key: "custom_icon_files",
        kind: Kind::Lines(Rule::Any),
        default: "",
        restart: false,
        tip: CUSTOM_ICON_MANUAL,
    }]
}

/// `select_custom_icon`: each file checked and copied into `icons_dir`; the error lines, in 1.4.5's words.
pub fn copy_custom_icons(paths: &str, icons_dir: &std::path::Path) -> (usize, String) {
    let mut errors = String::new();
    let mut copied = 0;
    for path in paths.lines().map(str::trim).filter(|p| !p.is_empty()) {
        let file = std::path::Path::new(path);
        let name = file
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        match image::open(file) {
            Err(_) => errors += &format!("Failed to load {path}\n"),
            Ok(img) if img.width() != img.height() => {
                errors += &format!("Image does not have equal width and height: {path}\n");
            }
            Ok(_) if !ICON_NAMES.contains(&name.as_str()) => {
                errors += &format!("Icon name is not valid: {name}\n");
            }
            Ok(_) => {
                let target = icons_dir.join(&name);
                let _ = std::fs::create_dir_all(icons_dir);
                let _ = std::fs::remove_file(&target);
                if std::fs::copy(file, &target).is_ok() {
                    copied += 1;
                } else {
                    errors += &format!("Failed to copy {path}\n");
                }
            }
        }
    }
    (copied, errors)
}

// ---- Status lines -----------------------------------------------------------------------------------------

/// `refreshUrlSchemeStatus`: the text and whether it reads as installed.
pub fn association_status(a: Association) -> (&'static str, bool) {
    if !throne_sys::url_scheme::is_supported(a) {
        return ("Not available for this installation", false);
    }
    if throne_sys::url_scheme::is_current(a) {
        ("Installed", true)
    } else {
        ("Not installed", false)
    }
}

/// How the window's Throne API last applied its settings.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum ApiOutcome {
    #[default]
    Off,
    Listening {
        lan: bool,
        port: u16,
    },
    KeyInvalid,
    Failed {
        port: u16,
        error: String,
    },
}

/// `Server::statusText`.
pub fn api_status_text(outcome: &ApiOutcome) -> String {
    match outcome {
        ApiOutcome::Off => "Off".into(),
        ApiOutcome::KeyInvalid => "Not listening: the key is missing or invalid".into(),
        ApiOutcome::Listening { lan: true, port } => {
            format!("Listening on port {port} (local network)")
        }
        ApiOutcome::Listening { lan: false, port } => format!("Listening on 127.0.0.1:{port}"),
        ApiOutcome::Failed { port, error } => {
            let lower = error.to_lowercase();
            if lower.contains("address already in use")
                || lower.contains("os error 98")
                || lower.contains("os error 10048")
                || lower.contains("os error 48")
            {
                format!("Port {port} is in use")
            } else {
                format!("Cannot listen on port {port}: {error}")
            }
        }
    }
}

/// The `sub_send_hwid` tool tip: what the headers would send.
pub fn hwid_tip(d: &throne_model::subscription::DeviceDetails) -> String {
    let or_na = |s: &str| {
        if s.is_empty() {
            "N/A".to_owned()
        } else {
            s.to_owned()
        }
    };
    format!(
        "HWID={}\nOS={}\nOS Version={}\nModel={}",
        or_na(&d.hwid),
        or_na(&d.os),
        or_na(&d.os_version),
        or_na(&d.model)
    )
}

// ---- Random inbound port ----------------------------------------------------------------------------------

/// `MkPort`: a free TCP port on `address` (any interface when it is empty or not an address), three tries; 0
/// with the reason when none could be reserved.
pub fn mk_port(address: &str) -> Result<u16, String> {
    let ip: Option<std::net::IpAddr> = address.trim().parse().ok();
    let mut last = String::new();
    for _ in 0..3 {
        let bound = match ip {
            Some(ip) => std::net::TcpListener::bind((ip, 0)),
            None => std::net::TcpListener::bind((std::net::Ipv6Addr::UNSPECIFIED, 0))
                .or_else(|_| std::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, 0))),
        };
        match bound.and_then(|l| l.local_addr()) {
            Ok(a) => return Ok(a.port()),
            Err(e) => last = e.to_string(),
        }
    }
    Err(format!(
        "[Ports] could not reserve a local port on {}: {last}",
        if ip.is_some() {
            address.trim()
        } else {
            "any interface"
        }
    ))
}

/// `EngineHost::init`: with `random_inbound_port`, a new port for the mixed inbound on every run, kept as
/// `inbound_socks_port`; the failure's log line otherwise.
pub fn pick_random_inbound_port(db: &throne_db::Database) -> Option<String> {
    if db.setting("random_inbound_port").ok().flatten().as_deref() != Some("true") {
        return None;
    }
    let address = db
        .setting("inbound_address")
        .ok()
        .flatten()
        .unwrap_or_else(|| "127.0.0.1".into());
    match mk_port(&address) {
        Ok(port) => {
            let _ = db.set_setting("inbound_socks_port", &port.to_string());
            None
        }
        Err(e) => {
            let _ = db.set_setting("inbound_socks_port", "0");
            Some(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings_dialog::Dialog;

    fn routing() -> (Vec<Field>, Vec<String>) {
        let fields = Dialog::Routing.fields();
        let values = fields.iter().map(|f| f.default.to_owned()).collect();
        (fields, values)
    }

    fn set(fields: &[Field], values: &mut [String], key: &str, v: &str) {
        let i = fields.iter().position(|f| f.key == key).unwrap();
        values[i] = v.to_owned();
    }

    fn at<'a>(fields: &[Field], list: &'a [bool], key: &str) -> &'a bool {
        &list[fields.iter().position(|f| f.key == key).unwrap()]
    }

    #[test]
    fn dns_lists() {
        let (offered, recent) = dns_add_menu(
            REMOTE_DNS_PRESETS,
            &[
                "tls://9.9.9.9, 8.8.8.8".into(),
                "bad://x".into(),
                "tls://1.1.1.1".into(),
            ],
            "tls://8.8.8.8",
        );
        // The two-server preset offers each server; the list's own and the presets' are not repeated.
        assert_eq!(
            offered,
            [
                "https://8.8.8.8/dns-query",
                "tls://1.1.1.1",
                "8.8.8.8",
                "1.1.1.1",
                "https://1.1.1.1/dns-query"
            ]
        );
        assert_eq!(recent, ["tls://9.9.9.9"]);
        assert_eq!(dns_add("a, b", "b,c"), "a, b, c");
        assert_eq!(dns_remove("a, b, c", 1), "a, c");
        assert_eq!(dns_edit("a, b, c", 1, "x, a"), "a, x, c");
        assert_eq!(dns_move("a, b, c", 0, 3), "b, c, a");
        assert_eq!(dns_move("a, b, c", 2, 0), "c, a, b");
        assert_eq!(dns_move("a, b, c", 1, 1), "a, b, c");
        assert_eq!(dns_move("a, b, c", 1, 2), "a, b, c");
        // A preset or the first entry is not remembered; eight at most.
        assert_eq!(remember_dns(&[], DIRECT_DNS_PRESETS, "localhost"), None);
        let h: Vec<String> = (0..8).map(|i| format!("10.0.0.{i}")).collect();
        let r = remember_dns(&h, DIRECT_DNS_PRESETS, "1.2.3.4, 5.6.7.8").unwrap();
        assert_eq!(r.len(), 8);
        assert_eq!(r[0], "1.2.3.4, 5.6.7.8");
        assert_eq!(
            remember_dns(&r, DIRECT_DNS_PRESETS, "1.2.3.4, 5.6.7.8"),
            None
        );
    }

    #[test]
    fn dependent_states() {
        let (fields, mut values) = routing();
        let e = enabled(&fields, &values);
        assert!(*at(&fields, &e, "dns_optimistic") && !at(&fields, &e, "dns_optimistic_timeout"));
        assert!(!at(&fields, &e, "fakeip_disable_ipv6") && !at(&fields, &e, "dns_object"));
        set(&fields, &mut values, "dns_optimistic", "true");
        let e = enabled(&fields, &values);
        assert!(
            !at(&fields, &e, "dns_disable_cache") && *at(&fields, &e, "dns_optimistic_timeout")
        );
        // Turning a cache switch on clears optimistic.
        set(&fields, &mut values, "dns_disable_expire", "true");
        let i = fields
            .iter()
            .position(|f| f.key == "dns_disable_expire")
            .unwrap();
        let changed = coerce(&fields, &mut values, i);
        assert_eq!(changed.len(), 1);
        assert_eq!(value(&fields, &values, "dns_optimistic"), "false");
        set(&fields, &mut values, "use_dns_object", "true");
        let e = enabled(&fields, &values);
        assert!(!at(&fields, &e, "remote_dns") && !at(&fields, &e, "dns_cache_capacity"));
        assert!(*at(&fields, &e, "dns_object"));
        // The mode's WARP fields show.
        let v = visible(&fields, &values);
        assert!(*at(&fields, &v, "warp_ep") && !at(&fields, &v, "warp_masque_ep"));
        set(&fields, &mut values, "warp_mode", "masque");
        let v = visible(&fields, &values);
        assert!(!at(&fields, &v, "warp_ifc_addrs") && *at(&fields, &v, "warp_masque_ifc_addrs"));

        let fields = Dialog::Basic.fields();
        let mut values: Vec<String> = fields.iter().map(|f| f.default.to_owned()).collect();
        let e = enabled(&fields, &values);
        assert!(*at(&fields, &e, "inbound_socks_port") && !at(&fields, &e, "ntp_server_address"));
        assert!(!at(&fields, &e, "follow_status_in_taskbar"));
        set(&fields, &mut values, "random_inbound_port", "true");
        set(&fields, &mut values, "exit_country_lookup", "false");
        let e = enabled(&fields, &values);
        assert!(!at(&fields, &e, "inbound_socks_port") && !at(&fields, &e, "exit_lookup_provider"));
        assert_eq!(
            fields.iter().any(|f| f.key == "proxy_scheme"),
            cfg!(windows)
        );

        // Preset Settings: `syncFragParams`, `syncSpoofFields`, `MuxSettingsWidget::updateControls`.
        let fields = Dialog::Preset.fields();
        let mut values: Vec<String> = fields.iter().map(|f| f.default.to_owned()).collect();
        let e = enabled(&fields, &values);
        assert!(!at(&fields, &e, "fragment_size") && !at(&fields, &e, "fragment_sleep"));
        assert!(!at(&fields, &e, "tls_spoof_method") && !at(&fields, &e, "tls_spoof_default_on"));
        assert!(*at(&fields, &e, "mux_mode") && !at(&fields, &e, "mux_brutal_up_mbps"));
        let v = visible(&fields, &values);
        assert!(*at(&fields, &v, "mux_concurrency") && !at(&fields, &v, "mux_min_streams"));
        set(&fields, &mut values, "fragment_implementation", "custom");
        set(&fields, &mut values, "tls_spoof", "example.com");
        set(&fields, &mut values, "mux_brutal", "true");
        set(&fields, &mut values, "mux_mode", "max_connections");
        let e = enabled(&fields, &values);
        assert!(*at(&fields, &e, "fragment_size") && *at(&fields, &e, "tls_spoof_method"));
        assert!(!at(&fields, &e, "mux_mode") && !at(&fields, &e, "mux_max_connections"));
        assert!(*at(&fields, &e, "mux_brutal_down_mbps"));
        let v = visible(&fields, &values);
        assert!(!at(&fields, &v, "mux_concurrency") && *at(&fields, &v, "mux_max_connections"));
        assert!(relayout("mux_mode") && !relayout("mux_brutal"));

        let fields = Dialog::Integration.fields();
        let mut values: Vec<String> = fields.iter().map(|f| f.default.to_owned()).collect();
        let e = enabled(&fields, &values);
        assert!(!at(&fields, &e, "remote_api_port") && !at(&fields, &e, "remote_api_allow"));
        set(&fields, &mut values, "remote_api_enable", "true");
        let i = fields
            .iter()
            .position(|f| f.key == "remote_api_enable")
            .unwrap();
        coerce(&fields, &mut values, i);
        assert!(!value(&fields, &values, "remote_api_key").is_empty());
        let e = enabled(&fields, &values);
        assert!(*at(&fields, &e, "remote_api_port") && !at(&fields, &e, "remote_api_allow"));
    }

    #[test]
    fn warp() {
        assert_eq!(
            normalize_warp_api_host(" HTTPS://Api.Example.com/path?q "),
            "api.example.com"
        );
        assert_eq!(
            normalize_warp_api_hosts("a.com\nhttps://a.com/x\n\nb.com"),
            ["a.com", "b.com"]
        );
        assert!(warp_api_host_problem("2606:4700::1").is_some());
        assert!(warp_api_host_problem("[2606:4700::1]:443").is_none());
        assert!(warp_api_host_problem("api.example.com").is_none());
        assert!(reserved_problem("").is_none() && reserved_problem("1, 2,255").is_none());
        assert!(reserved_problem("1,2").is_some() && reserved_problem("1,2,256").is_some());
        assert!(warp_key_problem("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=").is_none());
        assert!(warp_key_problem("short").is_some());

        let (hosts, bits, delay) = warp_registration_values("[]", true, true, "");
        assert_eq!(
            hosts,
            "api.cloudflareclient.com\napi.devices.cloudflare.com"
        );
        assert_eq!((bits.as_str(), delay.as_str()), ("3", ""));
        let saved = warp_registration_settings(&hosts, "2", " 1s ");
        assert_eq!(
            saved,
            [
                ("warp_api_hosts", "[]".to_owned()),
                ("warp_api_tls_fragment", "false".to_owned()),
                ("warp_api_tls_record_fragment", "true".to_owned()),
                ("warp_api_tls_fragment_fallback_delay", "1s".to_owned()),
            ]
        );
        assert_eq!(
            warp_registration_settings("https://x.example/", "0", "")[0].1,
            "[\"x.example\"]"
        );

        let fill = warp_registration_fill(
            false,
            "162.159.192.1:2408",
            "172.16.0.2",
            "2606::1",
            "k",
            "p",
            &[1, 2, 3],
        );
        assert!(fill.contains(&("warp_reserved", "1,2,3".to_owned())));
        assert!(fill.contains(&("warp_ifc_addrs", "172.16.0.2/32,2606::1/128".to_owned())));
        let fill = warp_registration_fill(true, "e:443", "", "2606::1", "k", "p", &[]);
        assert!(fill.contains(&("warp_masque_ifc_addrs", "2606::1/128".to_owned())));
        assert!(fill.contains(&("warp_masque_peer_public_key", "p".to_owned())));
        assert!(warp_camouflage("", vec!["a".into()]).is_ok());
        assert_eq!(
            warp_camouflage("", vec![]).unwrap_err(),
            "Failed to generate WARP QUIC signature: The core returned an invalid QUIC signature."
        );

        // The Exit tab's rules on the Advanced values, only while WARP is on.
        let (fields, mut values) = routing();
        assert!(warp_problems(&fields, &values).is_empty());
        set(&fields, &mut values, "exit_through", "warp");
        let p = warp_problems(&fields, &values);
        assert_eq!(
            p,
            [(
                "warp_buttons",
                format!("Private Key in Advanced: {WARP_MISSING}")
            )]
        );
        set(
            &fields,
            &mut values,
            "warp_private_key",
            "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=",
        );
        set(
            &fields,
            &mut values,
            "warp_public_key",
            "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
        );
        set(&fields, &mut values, "warp_reserved", "1,2");
        assert_eq!(
            warp_problems(&fields, &values)[0].1,
            "Reserved in Advanced: Use three numbers from 0 to 255, for example 12,34,56."
        );
        set(&fields, &mut values, "warp_reserved", "");
        set(&fields, &mut values, "warp_mode", "amnezia");
        assert_eq!(
            warp_problems(&fields, &values),
            [(
                "warp_mode",
                "AmneziaWG has no QUIC signature yet: click Generate WARP config.".to_owned()
            )]
        );
        set(&fields, &mut values, "warp_buttons", AMNEZIA_PENDING);
        assert_eq!(
            warp_problems(&fields, &values)[0].1,
            "Generating the AmneziaWG QUIC signature..."
        );
        set(&fields, &mut values, "warp_amnezia_packets", "[\"x\"]");
        assert!(warp_problems(&fields, &values).is_empty());
    }

    #[test]
    fn status_texts() {
        assert_eq!(api_status_text(&ApiOutcome::Off), "Off");
        assert_eq!(
            api_status_text(&ApiOutcome::Listening {
                lan: false,
                port: 9095
            }),
            "Listening on 127.0.0.1:9095"
        );
        assert_eq!(
            api_status_text(&ApiOutcome::Listening {
                lan: true,
                port: 9095
            }),
            "Listening on port 9095 (local network)"
        );
        assert_eq!(
            api_status_text(&ApiOutcome::Failed {
                port: 9095,
                error: "[API] bind: Address already in use (os error 98)".into()
            }),
            "Port 9095 is in use"
        );
        let d = throne_model::subscription::DeviceDetails {
            hwid: "abc".into(),
            os: String::new(),
            os_version: "6.8".into(),
            model: String::new(),
        };
        assert_eq!(hwid_tip(&d), "HWID=abc\nOS=N/A\nOS Version=6.8\nModel=N/A");
    }

    #[test]
    fn random_port_and_icons() {
        let port = mk_port("127.0.0.1").unwrap();
        assert!(port > 0);
        assert!(mk_port("").unwrap() > 0);

        let dir = std::env::temp_dir().join(format!("throne-icons-{}", std::process::id()));
        let src = dir.join("src");
        std::fs::create_dir_all(&src).unwrap();
        image::RgbaImage::new(4, 4)
            .save(src.join("Tun.png"))
            .unwrap();
        image::RgbaImage::new(4, 2)
            .save(src.join("Off.png"))
            .unwrap();
        image::RgbaImage::new(4, 4)
            .save(src.join("Other.png"))
            .unwrap();
        let paths = ["Tun.png", "Off.png", "Other.png", "missing.png"]
            .map(|n| src.join(n).display().to_string())
            .join("\n");
        let (copied, errors) = copy_custom_icons(&paths, &dir.join("icons"));
        assert_eq!(copied, 1);
        assert!(dir.join("icons/Tun.png").is_file());
        let lines: Vec<&str> = errors.lines().collect();
        assert!(lines[0].starts_with("Image does not have equal width and height: "));
        assert_eq!(lines[1], "Icon name is not valid: Other.png");
        assert!(lines[2].starts_with("Failed to load "));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
