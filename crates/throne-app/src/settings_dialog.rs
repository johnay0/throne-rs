//! Basic Settings (`DialogBasicSettings`, include/ui/setting/dialog_basic_settings.ui): each widget as a
//! field over its stored settings key (`SettingsSchema`), with the dialog's validation rules and texts.
//! Appearance (themes, fonts) and Backup are left to their own work; settings throne-rs stores but does
//! not act on yet say so in their tooltip.

use throne_db::Database;
use throne_model::validation;

/// How a field reads and writes its key.
#[derive(Clone, Copy)]
pub enum Kind {
    /// "true" / "false".
    Check,
    Text(Rule),
    /// A combo box: the shown options, and what is stored for each (the index when `None`).
    Choice(&'static [&'static str], Option<&'static [&'static str]>),
    /// A list, one item per line (`bindLines`), each checked by the rule.
    Lines(Rule),
    /// A key sequence (`QtExtKeySequenceEdit`); a global hotkey needs Ctrl, Alt or Meta (or an F key).
    KeySeq {
        global: bool,
    },
    /// `ServiceCheckSelector`: the services to check, kept as the JSON array of the ones turned off.
    ServiceChecks,
    /// An editable combo box (`xray_geoip_url`, `xray_geosite_url`): typed text checked by the rule, the
    /// geo asset providers' URLs to pick, then the URLs downloaded before, kept under the history key.
    GeoUrl {
        rule: Rule,
        geoip: bool,
        history_key: &'static str,
    },
    /// `DnsServerListEdit`: the servers as a list (stored comma-separated, checked as `DnsList`), Add server
    /// offering the presets and the recent servers kept under `history_key`; `primary_note` marks the first
    /// server as the one that also resolves the proxies' addresses.
    DnsServers {
        presets: &'static [&'static str],
        history_key: &'static str,
        primary_note: bool,
    },
    /// Not a setting: a status the controller fills in and the buttons beside it (Links and Files, custom
    /// icons, the Throne API's status, the WARP buttons).
    Status(&'static [&'static str]),
}

/// `XrayGeoAssetProviders`: name, geoip URL, geosite URL. Both files must come from one provider; v2fly publishes
/// its geosite as dlc.dat.
pub const GEO_PROVIDERS: [(&str, &str, &str); 4] = [
    (
        "Loyalsoldier (global / China)",
        "https://github.com/Loyalsoldier/v2ray-rules-dat/raw/release/geoip.dat",
        "https://github.com/Loyalsoldier/v2ray-rules-dat/raw/release/geosite.dat",
    ),
    (
        "Chocolate4U (Iran)",
        "https://github.com/Chocolate4U/Iran-v2ray-rules/raw/release/geoip.dat",
        "https://github.com/Chocolate4U/Iran-v2ray-rules/raw/release/geosite.dat",
    ),
    (
        "runetfreedom (Russia)",
        "https://github.com/runetfreedom/russia-v2ray-rules-dat/raw/release/geoip.dat",
        "https://github.com/runetfreedom/russia-v2ray-rules-dat/raw/release/geosite.dat",
    ),
    (
        "v2fly (upstream)",
        "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat",
        "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat",
    ),
];

/// `populateGeoAssetCombo`: the providers' URLs with their names, then the history's other URLs.
pub fn geo_url_options(geoip: bool, history: &[String]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = GEO_PROVIDERS
        .iter()
        .map(|(name, ip, site)| {
            (
                (if geoip { *ip } else { *site }).to_owned(),
                (*name).to_owned(),
            )
        })
        .collect();
    for h in history {
        if !out.iter().any(|(u, _)| u == h) {
            out.push((h.clone(), String::new()));
        }
    }
    out
}

/// `rememberGeoAssetUrl`: the history with `url` first, five at most; `None` when it is unchanged (an empty
/// URL or a provider's).
pub fn remember_geo_url(history: &[String], url: &str) -> Option<Vec<String>> {
    if url.is_empty()
        || GEO_PROVIDERS
            .iter()
            .any(|(_, ip, site)| url == *ip || url == *site)
    {
        return None;
    }
    let mut out: Vec<String> = std::iter::once(url.to_owned())
        .chain(history.iter().filter(|h| *h != url).cloned())
        .collect();
    out.truncate(5);
    Some(out)
}

/// Which dialog a field list belongs to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dialog {
    /// `DialogBasicSettings`.
    Basic,
    /// `DialogVPNSettings`.
    Tun,
    /// `DialogPresetSettings`.
    Preset,
    /// `DialogManageRoutes`' Routing and DNS settings.
    Routing,
    /// `DialogIntegration`.
    Integration,
    /// `DialogManageRoutes::show_warp_advanced_editor`: the keys of the mode shown (MASQUE or WireGuard), and
    /// the registration settings.
    WarpAdvanced { masque: bool },
    /// Basic Settings' custom icon Select (`select_custom_icon`): the PNG files to copy, typed one a line.
    CustomIcons,
}

impl Dialog {
    pub fn title(self) -> &'static str {
        match self {
            Dialog::Basic => "Basic Settings",
            Dialog::Tun => "Tun Settings",
            Dialog::Preset => "Preset Settings",
            Dialog::Routing => "Routing Settings",
            Dialog::Integration => "Integration Settings",
            Dialog::WarpAdvanced { .. } => "Advanced WARP Settings",
            Dialog::CustomIcons => "Custom Icon Manual",
        }
    }

    pub fn tabs(self) -> &'static [&'static str] {
        match self {
            Dialog::Basic => TABS,
            Dialog::Tun => &["Tun"],
            Dialog::Preset => &["Multiplex", "TLS", "HTTP/2 & QUIC"],
            Dialog::Routing => &["Routing", "DNS", "Exit"],
            Dialog::Integration => &["Global Hotkeys", "Shortcuts", "Throne API", "Core APIs"],
            Dialog::WarpAdvanced { .. } => &["WARP"],
            Dialog::CustomIcons => &["Icons"],
        }
    }

    pub fn fields(self) -> Vec<Field> {
        match self {
            Dialog::Basic => fields(),
            Dialog::Tun => tun_fields(),
            Dialog::Preset => preset_fields(),
            Dialog::Routing => routing_fields(),
            Dialog::Integration => integration_fields(),
            Dialog::WarpAdvanced { masque } => crate::settings_states::warp_advanced_fields(masque),
            Dialog::CustomIcons => crate::settings_states::custom_icon_fields(),
        }
    }
}

/// A field's validation (`bindValidation`).
#[derive(Clone, Copy)]
pub enum Rule {
    Any,
    Ip,
    /// `Rules::Port()` and `Rules::Int(1, 65535, Required)`.
    Port,
    Int(i64, i64),
    Url {
        required: bool,
    },
    /// Milliseconds, with an example; 0 allowed as the default.
    Millis {
        example: i64,
        zero_default: bool,
    },
    Regex,
    HeaderValue,
    HwidParams,
    Host,
    /// 0 means 123.
    NtpPort,
    /// `Rules::Cidr(family)`: 4, 6, or 0 for either.
    Cidr(u8),
    /// A private range to bypass: a CIDR that is not a default route.
    PrivateRange,
    /// `Rules::Int(min, max)` with an empty value allowed.
    IntOptional(i64, i64),
    /// `Checks::TlsFragmentSize`.
    FragmentSize,
    /// `Checks::TlsFragmentSleep`.
    FragmentSleep,
    /// `Rules::Duration()`.
    Duration,
    /// `Rules::MemoryBytes(true)`.
    MemoryBytes,
    /// `Checks::QuicInitialPacketSize`.
    QuicInitialPacketSize,
    /// `Base64Key(32, false, true, Empty::Allowed)` (WARP's WireGuard keys).
    WarpKey,
    /// `manageRoutesReservedProblem`: three bytes, or nothing.
    Reserved,
    /// One line of Registration Domains (`normalizeWarpApiHost`, then `HostPort(false)`).
    WarpApiHost,
    /// `DnsAddressListProblem`: one or more DNS addresses.
    DnsList,
    /// `manageRoutesLocalDnsProblem`: the resolver for DNS server names must be an IP.
    LocalDns,
    /// `Rules::Port(Empty::Allowed)`.
    PortOptional,
    /// `integrationAllowEntryError` for each address or range.
    AllowList,
    /// `manageRoutesWarpField(HostPort(false))`: required while WARP is on.
    WarpEndpoint,
    /// `manageRoutesWarpField(List(Comma, Cidr(Any, bare IP allowed)))`.
    WarpAddresses,
    /// `C_EDIT_JSON_ALLOW_EMPTY`: a JSON object, or nothing.
    JsonObjectOptional,
    /// `manageRoutesPredefinedError`: one hosts-file line of the predefined answers.
    Predefined,
}

pub struct Field {
    pub tab: &'static str,
    pub section: &'static str,
    pub label: &'static str,
    /// The stored key; `sub_auto_update_enable` is the sign of `sub_auto_update`.
    pub key: &'static str,
    pub kind: Kind,
    pub default: &'static str,
    /// `RestartProfile` / `RestartRouting`: a running profile needs a restart.
    pub restart: bool,
    pub tip: &'static str,
}

/// The field's `placeholderText` in 1.4.5's `.ui` files.
pub fn placeholder(key: &str) -> &'static str {
    match key {
        "direct_test_url" => "optional — use the OS network state",
        "sub_custom_hwid_params" => {
            "hwid=custom_value,os=custom_os,osVersion=custom_version,model=custom_model"
        }
        "remote_api_allow" => "Any address, or e.g. 192.168.1.0/24, 10.0.0.5",
        "tls_spoof" => "Allowed SNI to forge",
        "h2_idle_timeout" => "30s",
        "h2_keep_alive_period" => "15s",
        "h2_stream_receive_window" => "8 MB",
        "h2_connection_receive_window" => "64 MB",
        "vpn_tun_ipv4_cidr" => "172.19.0.1/24",
        "vpn_tun_ipv6_cidr" => "fdfe:dcba:9876::1/96",
        "vpn_private_ranges" => "10.0.0.0/8",
        _ => "",
    }
}

/// An editable combo box's items for a text field (`vpn_mtu`'s presets in dialog_vpn_settings.ui).
pub fn presets(key: &str) -> &'static [&'static str] {
    match key {
        "vpn_mtu" => &["9000", "1500"],
        _ => &[],
    }
}

/// The tool tip of the group box or button a section stands for (`ntp_box`, `dns_advanced`).
pub fn section_tip(dialog: Dialog, section: &str) -> &'static str {
    match (dialog, section) {
        (Dialog::Basic, "NTP Settings") => "Settings for sing-box's built-in NTP client.",
        (Dialog::Routing, "Advanced DNS Settings") => {
            "Cache behaviour, optimistic cache and query timeout."
        }
        _ => "",
    }
}

const LOG_LEVELS: &[&str] = &["trace", "debug", "info", "warn", "error", "fatal", "panic"];
const XRAY_LOG_LEVELS: &[&str] = &["debug", "info", "warning", "error", "none"];
const EXIT_PROVIDERS: &[&str] = &[
    "Automatic",
    "ip-api.com",
    "ipwho.is",
    "ipinfo.io",
    "ipapi.co",
    "IP2Location.io",
    "FreeIPAPI",
    "Cloudflare",
];
const EXIT_PROVIDER_IDS: &[&str] = &[
    "auto",
    "ip-api",
    "ipwho",
    "ipinfo",
    "ipapi-co",
    "ip2location",
    "freeipapi",
    "cloudflare",
];

/// `font_size`: 0 keeps the default, else 7–26 points as 1.4.5 lists them.
const FONT_SIZES: &[&str] = &[
    "0", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "20", "21",
    "22", "23", "24", "25", "26",
];
const FONT_SIZES_SHOWN: &[&str] = &[
    "Default", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "20",
    "21", "22", "23", "24", "25", "26",
];

pub const TABS: &[&str] = &[
    "General",
    "Appearance",
    "Connection",
    "Testing",
    "Subscriptions",
    "Core",
    "Logs",
    "Security",
    // `DiagnosticsTab`: no settings, its own controls (`crate::diagnostics`).
    "Diagnostics",
];

pub fn fields() -> Vec<Field> {
    use Kind::*;
    use Rule::*;
    let f = |tab, section, label, key, kind, default, restart, tip| Field {
        tab,
        section,
        label,
        key,
        kind,
        default,
        restart,
        tip,
    };
    let list = vec![
        f(
            "General",
            "Interface",
            "Language",
            "language",
            Choice(&["System", "English", "简体中文", "فارسی", "Русский"], None),
            "0",
            false,
            "Stored for Throne 1.4.5; throne-rs shows English until its translations are ported.",
        ),
        f(
            "General",
            "Window",
            "Hide main window at startup",
            "start_minimal",
            Check,
            "false",
            false,
            "",
        ),
        f(
            "General",
            "Window",
            "Disable tray",
            "disable_tray",
            Check,
            "false",
            false,
            "Exit when the window is closed instead of minimizing to the tray.",
        ),
        f(
            "General",
            "Window",
            "Skip confirmation when deleting profiles",
            "skip_delete_confirmation",
            Check,
            "false",
            false,
            "",
        ),
        f(
            "General",
            "Updates and Downloads",
            "Allow updating to beta versions",
            "allow_beta_update",
            Check,
            "false",
            false,
            "",
        ),
        f(
            "General",
            "Updates and Downloads",
            "Send Throne's own requests through the proxy",
            "net_use_proxy",
            Check,
            "false",
            false,
            "Send subscription updates and downloads through the proxy.",
        ),
        f(
            "General",
            "Updates and Downloads",
            "Ignore TLS errors in Throne's own requests",
            "net_insecure",
            Check,
            "false",
            false,
            "",
        ),
        f(
            "General",
            "Links and Files",
            "Register throne:// links at startup",
            "url_scheme_auto_register",
            Check,
            "false",
            false,
            "Make Throne the throne:// link handler at every start.",
        ),
        f(
            "General",
            "Links and Files",
            "throne:// links",
            "url_scheme_status",
            Status(crate::settings_states::ASSOCIATION_BUTTONS),
            "",
            false,
            "Install registers the handler now, without waiting for the next start; Uninstall removes the handler Throne registered.",
        ),
        f(
            "General",
            "Links and Files",
            "Register config files at startup",
            "file_assoc_auto_register",
            Check,
            "false",
            false,
            "Add Throne to Open with for JSON and YAML config files at every start.",
        ),
        f(
            "General",
            "Links and Files",
            "Config files",
            "file_assoc_status",
            Status(crate::settings_states::ASSOCIATION_BUTTONS),
            "",
            false,
            "Install registers the associations now, without waiting for the next start; Uninstall removes the config file associations Throne added.",
        ),
        f(
            "Appearance",
            "Theme",
            "Theme",
            "theme",
            Choice(crate::theme::choices(), Some(crate::theme::choices())),
            "0",
            false,
            "throne-rs draws one widget style: the Qt styles keep the system colours, QDarkStyle and the custom themes change them.",
        ),
        f(
            "Appearance",
            "Theme",
            "Enable custom icons",
            "use_custom_icons",
            Check,
            "false",
            false,
            "Use the icons in the config folder's icons directory for the tray.",
        ),
        f(
            "Appearance",
            "Theme",
            "Custom icons",
            "custom_icon_select",
            Status(&["Select"]),
            "",
            false,
            "",
        ),
        f(
            "Appearance",
            "Theme",
            "Follow status icon in taskbar",
            "follow_status_in_taskbar",
            Check,
            "true",
            false,
            "Show the connection status icon in the dock or taskbar.",
        ),
        f(
            "Appearance",
            "Font",
            "Font",
            "font",
            Text(Any),
            "",
            false,
            "A font family installed on this system; empty for the default.",
        ),
        f(
            "Appearance",
            "Font",
            "Font Size",
            "font_size",
            Choice(FONT_SIZES_SHOWN, Some(FONT_SIZES)),
            "0",
            false,
            "",
        ),
        f(
            "Appearance",
            "Profile List",
            "Show profile security",
            "show_config_security",
            Check,
            "false",
            false,
            "Show each profile's security next to its type, e.g. Trojan (WebSocket+TLS).",
        ),
        f(
            "Connection",
            "Local Proxy",
            "Listen Address",
            "inbound_address",
            Text(Ip),
            "127.0.0.1",
            true,
            "",
        ),
        f(
            "Connection",
            "Local Proxy",
            "Listen Port",
            "inbound_socks_port",
            Text(Port),
            "2080",
            true,
            "Port of the local SOCKS and HTTP proxy.",
        ),
        f(
            "Connection",
            "Local Proxy",
            "Random port",
            "random_inbound_port",
            Check,
            "false",
            true,
            "Selects a random available port on every run",
        ),
        f(
            "Connection",
            "Local Proxy",
            "Proxy Format",
            "proxy_scheme",
            Choice(
                &["{ip}:{port}", "http://{ip}:{port}", "socks={ip}:{port}"],
                Some(&["{ip}:{port}", "http://{ip}:{port}", "socks={ip}:{port}"]),
            ),
            "{ip}:{port}",
            true,
            "",
        ),
        f(
            "Connection",
            "Local Proxy",
            "Disable mixed inbound",
            "disable_mixed_inbound",
            Check,
            "false",
            true,
            "",
        ),
        f(
            "Connection",
            "Local Proxy",
            "Custom Inbound",
            "custom_inbound",
            Lines(JsonObjectOptional),
            "{\"inbounds\": []}",
            true,
            "A sing-box config whose \"inbounds\" are added to the core's own.",
        ),
        f(
            "Connection",
            "Local Proxy",
            "Restart proxy when the system proxy is turned off",
            "reset_proxy_on_disable_sp",
            Check,
            "false",
            false,
            "",
        ),
        f(
            "Connection",
            "Authentication",
            "Enable authorization",
            "inbound_auth",
            Check,
            "false",
            true,
            "",
        ),
        f(
            "Connection",
            "Authentication",
            "Inbound Username",
            "inbound_user",
            Text(Any),
            "",
            true,
            "",
        ),
        f(
            "Connection",
            "Authentication",
            "Inbound Password",
            "inbound_pass",
            Text(Any),
            "",
            true,
            "",
        ),
        f(
            "Connection",
            "Local DNS Server",
            "Listen Port",
            "core_dns_in_port",
            Text(Port),
            "5533",
            true,
            "Port of the local DNS server.",
        ),
        f(
            "Connection",
            "Local DNS Server",
            "Allow other devices to use this DNS server",
            "core_dns_in_lan",
            Check,
            "false",
            true,
            "Let other devices on your network use this DNS server.",
        ),
        f(
            "Testing",
            "Latency",
            "Latency Test URL",
            "test_url",
            Text(Url { required: true }),
            "http://cp.cloudflare.com/",
            false,
            "",
        ),
        f(
            "Testing",
            "Latency",
            "Concurrency",
            "test_concurrent",
            Text(Int(0, 499)),
            "10",
            false,
            "",
        ),
        f(
            "Testing",
            "Latency",
            "Timeout",
            "url_test_timeout_ms",
            Text(Millis {
                example: 3000,
                zero_default: true,
            }),
            "3000",
            false,
            "URL test timeout in ms; multiplexed profiles need more time.",
        ),
        f(
            "Testing",
            "Latency",
            "Direct Test URL",
            "direct_test_url",
            Text(Url { required: false }),
            "",
            true,
            "Fetched without proxy to check internet access. Empty: OS network state.",
        ),
        f(
            "Testing",
            "Speed Test",
            "Speed test mode",
            "speed_test_mode",
            Choice(
                &[
                    "Download + upload",
                    "Only download",
                    "Only upload",
                    "Simple download",
                ],
                None,
            ),
            "0",
            false,
            "",
        ),
        f(
            "Testing",
            "Speed Test",
            "Timeout",
            "speed_test_timeout_ms",
            Text(Millis {
                example: 5000,
                zero_default: false,
            }),
            "5000",
            false,
            "Timeout for each speed test, in milliseconds.",
        ),
        f(
            "Testing",
            "Speed Test",
            "Simple Download URL",
            "simple_dl_url",
            Text(Url { required: true }),
            "http://cachefly.cachefly.net/5mb.test",
            false,
            "",
        ),
        f(
            "Testing",
            "Exit Country",
            "Look up exit country",
            "exit_country_lookup",
            Check,
            "true",
            false,
            "After connecting, look up the exit IP and country through the proxy.",
        ),
        f(
            "Testing",
            "Exit Country",
            "Lookup service",
            "exit_lookup_provider",
            Choice(EXIT_PROVIDERS, Some(EXIT_PROVIDER_IDS)),
            "auto",
            false,
            "",
        ),
        f(
            "Testing",
            "Service Check",
            "Services to check",
            "service_check_disabled",
            ServiceChecks,
            "[]",
            false,
            "",
        ),
        f(
            "Subscriptions",
            "Auto Update",
            "Enable",
            "sub_auto_update_enable",
            Check,
            "false",
            false,
            "",
        ),
        f(
            "Subscriptions",
            "Auto Update",
            "Interval (minute, invalid if less than 30)",
            "sub_auto_update",
            Text(Int(30, 525_600)),
            "30",
            false,
            "",
        ),
        f(
            "Subscriptions",
            "Auto Update",
            "Use the update interval sent by the server",
            "sub_respect_server_interval",
            Check,
            "false",
            false,
            "Use the update interval a subscription server sends, if any.",
        ),
        f(
            "Subscriptions",
            "When Updating",
            "Clear profiles before updating subscription",
            "sub_clear",
            Check,
            "false",
            false,
            "",
        ),
        f(
            "Subscriptions",
            "When Updating",
            "Show the changes window after a manual subscription update",
            "sub_show_change_popup",
            Check,
            "true",
            false,
            "List the added, updated and deleted profiles after a manual update.",
        ),
        f(
            "Subscriptions",
            "When Updating",
            "Allow stopping the active profile",
            "allow_stopping_active_profile",
            Check,
            "false",
            false,
            "Let subscription updates stop the running profile to remove or update it.",
        ),
        f(
            "Subscriptions",
            "Requests",
            "User Agent",
            "user_agent2",
            Text(HeaderValue),
            "",
            false,
            "",
        ),
        f(
            "Subscriptions",
            "Requests",
            "TLS Version",
            "sub_tls_version",
            Choice(&["Auto", "TLS 1.2", "TLS 1.3"], None),
            "0",
            false,
            "TLS versions offered when fetching; TLS 1.2 often gets past blocks.",
        ),
        f(
            "Subscriptions",
            "Requests",
            "HTTP Version",
            "sub_http_version",
            Choice(&["Auto", "HTTP/1.1"], None),
            "0",
            false,
            "Auto uses HTTP/2 when the server offers it.",
        ),
        f(
            "Subscriptions",
            "Requests",
            "Enable sending HWID, device model, and OS version when updating subscription",
            "sub_send_hwid",
            Check,
            "false",
            false,
            "",
        ),
        f(
            "Subscriptions",
            "Requests",
            "Custom System Parameters (optional)",
            "sub_custom_hwid_params",
            Text(HwidParams),
            "",
            false,
            "Overrides, e.g. hwid=value,os=value,model=value. Empty: defaults.",
        ),
        f(
            "Core",
            "Statistics",
            "Enable connection statistics",
            "enable_stats",
            Check,
            "true",
            true,
            "",
        ),
        f(
            "Core",
            "Statistics",
            "Disable traffic statistics",
            "disable_traffic_aggregation",
            Check,
            "false",
            false,
            "Stop recording per-profile and per-app usage history for Traffic Statistics.",
        ),
        f(
            "Core",
            "NTP Settings",
            "Enable",
            "enable_ntp",
            Check,
            "false",
            true,
            "",
        ),
        f(
            "Core",
            "NTP Settings",
            "server",
            "ntp_server_address",
            Text(Host),
            "",
            true,
            "",
        ),
        f(
            "Core",
            "NTP Settings",
            "Port",
            "ntp_server_port",
            Text(NtpPort),
            "0",
            true,
            "",
        ),
        f(
            "Core",
            "NTP Settings",
            "sync interval",
            "ntp_interval",
            Choice(&["5m", "10m", "30m"], Some(&["5m", "10m", "30m"])),
            "",
            true,
            "In minutes",
        ),
        f(
            "Core",
            "NTP Settings",
            "outbound",
            "ntp_outbound",
            Choice(&["direct", "proxy"], Some(&["direct", "proxy"])),
            "direct",
            true,
            "Outbound the NTP query goes through.",
        ),
        f(
            "Core",
            "Xray Core",
            "Xray VLESS Preference",
            "xray_vless_preference",
            Choice(&["XHTTP Only", "XHTTP And Reality", "All VLESS"], None),
            "1",
            true,
            "When imported VLESS profiles use Xray.",
        ),
        f(
            "Core",
            "Xray Core",
            "GeoIP Asset URL",
            "xray_geoip_url",
            GeoUrl {
                rule: Url { required: false },
                geoip: true,
                history_key: "xray_geoip_url_history",
            },
            "https://github.com/Loyalsoldier/v2ray-rules-dat/raw/release/geoip.dat",
            false,
            "Where to get geoip.dat for Xray configs with geoip: rules.",
        ),
        f(
            "Core",
            "Xray Core",
            "GeoSite Asset URL",
            "xray_geosite_url",
            GeoUrl {
                rule: Url { required: false },
                geoip: false,
                history_key: "xray_geosite_url_history",
            },
            "https://github.com/Loyalsoldier/v2ray-rules-dat/raw/release/geosite.dat",
            false,
            "Where to get geosite.dat for Xray configs with geosite: rules.",
        ),
        f(
            "Logs",
            "Logs Tab",
            "Max log lines",
            "max_log_line",
            Text(Int(1, i64::from(i32::MAX))),
            "500",
            false,
            "",
        ),
        f(
            "Logs",
            "Logs Tab",
            "Font",
            "log_font_family",
            Text(Any),
            "",
            false,
            "Monospaced font for the log view; empty for the system's monospace font.",
        ),
        f(
            "Logs",
            "Logs Tab",
            "Font size",
            "log_font_size",
            Choice(FONT_SIZES_SHOWN, Some(FONT_SIZES)),
            "0",
            false,
            "",
        ),
        f(
            "Logs",
            "Log Level",
            "sing-box Log level",
            "log_level",
            Choice(LOG_LEVELS, Some(LOG_LEVELS)),
            "info",
            true,
            "",
        ),
        f(
            "Logs",
            "Log Level",
            "Xray Log level",
            "xray_log_level",
            Choice(XRAY_LOG_LEVELS, Some(XRAY_LOG_LEVELS)),
            "warning",
            true,
            "",
        ),
        f(
            "Logs",
            "Log Filtering",
            "Hide lines matching",
            "log_exclude_regex",
            Text(Regex),
            "[]",
            false,
            "Log lines matching this regular expression are dropped before they reach the log.",
        ),
        f(
            "Security",
            "Protection",
            "Kill switch",
            "kill_switch",
            Check,
            "false",
            true,
            "Block all traffic outside Throne while it runs, even with no profile on.",
        ),
        f(
            "Security",
            "Certificates",
            "Use Mozilla certificate store",
            "use_mozilla_certs",
            Check,
            "false",
            true,
            "",
        ),
        f(
            "Security",
            "Certificates",
            "Trust system certificates in Xray",
            "xray_use_system_ca",
            Check,
            "false",
            true,
            "Let Xray also trust the root certificates installed in the system.",
        ),
        f(
            "Security",
            "Certificates",
            "Skip TLS certificate authentication by default (allowInsecure)",
            "skip_cert",
            Check,
            "false",
            true,
            "",
        ),
        f(
            "Security",
            "Privileges",
            "Disable privilege request",
            "disable_privilege_req",
            Check,
            "false",
            false,
            "",
        ),
        f(
            "Security",
            "Privileges",
            "Always start as standard user",
            "disable_win_admin",
            Check,
            "false",
            false,
            "Never start as administrator unless you ask for it. Stored for Throne 1.4.5; throne-rs does not act on this setting yet.",
        ),
    ];
    list.into_iter()
        .filter(|f| crate::settings_states::available(f.key))
        .collect()
}

/// `DialogVPNSettings`: MTU, the Tun switches, its addresses and the private ranges it bypasses.
pub fn tun_fields() -> Vec<Field> {
    use Kind::*;
    use Rule::*;
    let f = |section, label, key, kind, default, tip| Field {
        tab: "Tun",
        section,
        label,
        key,
        kind,
        default,
        restart: true,
        tip,
    };
    let mut list = vec![
        f("Tun", "MTU", "vpn_mtu", Text(Int(1000, 10000)), "1500", ""),
        f("Tun", "Enable IPv6", "vpn_ipv6", Check, "false", ""),
        f(
            "Tun",
            "Strict route",
            "vpn_strict_route",
            Check,
            if cfg!(windows) { "true" } else { "false" },
            "",
        ),
        f(
            "Tun",
            "Enable Tun routing",
            "enable_tun_routing",
            Check,
            "false",
            "Also exclude direct IPs and rule-sets in OS routing; big rule-sets cost CPU.",
        ),
    ];
    // `UnavailableWidgets`: auto redirect is Linux-only.
    if cfg!(target_os = "linux") {
        list.push(f(
            "Tun",
            "Auto redirect",
            "vpn_auto_redirect",
            Check,
            "true",
            "Faster Tun routing with nftables; this machine can't act as a gateway.",
        ));
    }
    list.extend([
        f(
            "Tun",
            "L3 bridge bypass",
            "vpn_l3_bridge",
            Check,
            "false",
            "Forward bypassed UDP and ICMP straight out, keeping NAT intact for games.",
        ),
        f(
            "Tun Address",
            "IPv4 CIDR",
            "vpn_tun_ipv4_cidr",
            Text(Cidr(4)),
            "172.19.0.1/24",
            "",
        ),
        f(
            "Tun Address",
            "IPv6 CIDR",
            "vpn_tun_ipv6_cidr",
            Text(Cidr(6)),
            "fdfe:dcba:9876::1/96",
            "",
        ),
        f(
            "Private Range Bypass",
            "Private Range Bypass",
            "private_range_bypass",
            Check,
            "true",
            "CIDRs that skip the core and go straight to the network card, one per line.",
        ),
        f(
            "Private Range Bypass",
            "",
            "vpn_private_ranges",
            Lines(PrivateRange),
            DEFAULT_PRIVATE_RANGES,
            "",
        ),
    ]);
    list
}

/// `DialogPresetSettings`: the multiplex, TLS and HTTP/2 / QUIC presets profiles fall back to.
pub fn preset_fields() -> Vec<Field> {
    use Kind::*;
    use Rule::*;
    const MAX: i64 = i32::MAX as i64;
    let f = |tab, section, label, key, kind, default, tip| Field {
        tab,
        section,
        label,
        key,
        kind,
        default,
        restart: true,
        tip,
    };
    let fingerprints: &'static [&'static str] = &[
        "",
        "chrome",
        "firefox",
        "edge",
        "safari",
        "360",
        "qq",
        "ios",
        "android",
        "random",
        "randomized",
        "unsafe",
    ];
    let spoof_methods: &'static [&'static str] = &[
        "",
        "wrong-sequence",
        "wrong-checksum",
        "wrong-ack",
        "wrong-md5",
        "wrong-timestamp",
    ];
    vec![
        f(
            "Multiplex",
            "Sing-box",
            "Protocol",
            "mux_protocol",
            Choice(
                &["smux", "yamux", "h2mux"],
                Some(&["smux", "yamux", "h2mux"]),
            ),
            "smux",
            "",
        ),
        f(
            "Multiplex",
            "Sing-box",
            "Mode",
            "mux_mode",
            Choice(
                &["Max streams", "Max connections"],
                Some(&["max_streams", "max_connections"]),
            ),
            "max_streams",
            "Cap streams per connection, or the number of connections.",
        ),
        f(
            "Multiplex",
            "Sing-box",
            "Max Streams",
            "mux_concurrency",
            Text(Int(1, MAX)),
            "8",
            "",
        ),
        f(
            "Multiplex",
            "Sing-box",
            "Max Connections",
            "mux_max_connections",
            Text(Int(1, MAX)),
            "4",
            "",
        ),
        f(
            "Multiplex",
            "Sing-box",
            "Min Streams",
            "mux_min_streams",
            Text(IntOptional(0, MAX)),
            "4",
            "",
        ),
        f(
            "Multiplex",
            "Sing-box",
            "Padding",
            "mux_padding",
            Check,
            "false",
            "",
        ),
        f(
            "Multiplex",
            "Sing-box",
            "TCP Brutal",
            "mux_brutal",
            Check,
            "false",
            "Use TCP Brutal at the speeds below; the server must support it.",
        ),
        f(
            "Multiplex",
            "Sing-box",
            "Upload (Mb/s)",
            "mux_brutal_up_mbps",
            Text(Int(1, MAX)),
            "0",
            "",
        ),
        f(
            "Multiplex",
            "Sing-box",
            "Download (Mb/s)",
            "mux_brutal_down_mbps",
            Text(Int(1, MAX)),
            "0",
            "",
        ),
        f(
            "Multiplex",
            "Sing-box",
            "Default on",
            "mux_default_on",
            Check,
            "false",
            "",
        ),
        f(
            "Multiplex",
            "Xray",
            "Concurrency",
            "xray_mux_concurrency",
            Text(Int(-1, 32767)),
            "8",
            "Streams per connection. 0: Xray's default 8; -1: TCP skips the mux.",
        ),
        f(
            "Multiplex",
            "Xray",
            "Max Connections",
            "xray_mux_max_connections",
            Text(IntOptional(0, 32767)),
            "0",
            "Most connections for TCP and for XUDP each. Empty: no limit.",
        ),
        f(
            "Multiplex",
            "Xray",
            "XUDP Concurrency",
            "xray_mux_xudp_concurrency",
            Text(Int(-1, 32767)),
            "16",
            "UDP streams per XUDP connection. 0: use TCP connections; -1: skip the mux.",
        ),
        f(
            "Multiplex",
            "Xray",
            "UDP/443",
            "xray_mux_xudp_proxy_udp443",
            Choice(
                &["Reject", "Allow", "Skip"],
                Some(&["reject", "allow", "skip"]),
            ),
            "reject",
            "How the mux handles UDP to port 443 (QUIC). Default: Reject.",
        ),
        f(
            "Multiplex",
            "Xray",
            "Multiplex by default",
            "xray_mux_default_on",
            Check,
            "false",
            "",
        ),
        f(
            "TLS",
            "TLS Fragment",
            "Implementation",
            "fragment_implementation",
            Choice(&["built-in", "custom"], Some(&["built-in", "custom"])),
            "built-in",
            "TLS fragmentation used by profiles: built-in (sing-box) or custom (Hiddify).",
        ),
        f(
            "TLS",
            "TLS Fragment",
            "Size",
            "fragment_size",
            Text(FragmentSize),
            "10-100",
            "Custom only: bytes per ClientHello fragment, as min-max (e.g. 10-100).",
        ),
        f(
            "TLS",
            "TLS Fragment",
            "Sleep",
            "fragment_sleep",
            Text(FragmentSleep),
            "2-5",
            "Custom only: milliseconds between fragment bursts, as min-max (e.g. 2-5).",
        ),
        f(
            "TLS",
            "TLS Fragment",
            "Default on",
            "fragment_default_on",
            Check,
            "false",
            "Fragment profiles whose Fragment setting is left on \"Keep default\".",
        ),
        f(
            "TLS",
            "TLS Tricks",
            "Default on",
            "tls_tricks_default_on",
            Check,
            "false",
            "Use mixed-case SNI where TLS Tricks is left on \"Keep default\".",
        ),
        f(
            "TLS",
            "uTLS",
            "Default Fingerprint",
            "utlsFingerprint",
            Choice(fingerprints, Some(fingerprints)),
            "",
            "",
        ),
        f(
            "TLS",
            "TLS Spoof",
            "Spoof SNI",
            "tls_spoof",
            Text(Any),
            "",
            "SNI for a forged ClientHello sent before the real one; needs admin.",
        ),
        f(
            "TLS",
            "TLS Spoof",
            "Method",
            "tls_spoof_method",
            Choice(spoof_methods, Some(spoof_methods)),
            "",
            "How the forged ClientHello is made invalid. Empty: core default.",
        ),
        f(
            "TLS",
            "TLS Spoof",
            "Default on",
            "tls_spoof_default_on",
            Check,
            "false",
            "Spoof profiles whose TLS Spoof setting is left on \"Keep default\".",
        ),
        f(
            "HTTP/2 & QUIC",
            "HTTP/2 Parameters",
            "Idle Timeout",
            "h2_idle_timeout",
            Text(Duration),
            "",
            "HTTP/2 parameters also apply to Hysteria, Hysteria2 and TUIC. Empty keeps the core's default.",
        ),
        f(
            "HTTP/2 & QUIC",
            "HTTP/2 Parameters",
            "Keep Alive Period",
            "h2_keep_alive_period",
            Text(Duration),
            "",
            "",
        ),
        f(
            "HTTP/2 & QUIC",
            "HTTP/2 Parameters",
            "Stream Receive Window",
            "h2_stream_receive_window",
            Text(MemoryBytes),
            "",
            "",
        ),
        f(
            "HTTP/2 & QUIC",
            "HTTP/2 Parameters",
            "Connection Receive Window",
            "h2_connection_receive_window",
            Text(MemoryBytes),
            "",
            "",
        ),
        f(
            "HTTP/2 & QUIC",
            "HTTP/2 Parameters",
            "Max Concurrent Streams",
            "h2_max_concurrent_streams",
            Text(IntOptional(0, MAX)),
            "0",
            "",
        ),
        f(
            "HTTP/2 & QUIC",
            "QUIC Parameters",
            "Initial Packet Size",
            "quic_initial_packet_size",
            Text(QuicInitialPacketSize),
            "0",
            "",
        ),
        f(
            "HTTP/2 & QUIC",
            "QUIC Parameters",
            "Disable Path MTU Discovery",
            "quic_disable_path_mtu_discovery",
            Check,
            "false",
            "",
        ),
    ]
}

/// `DialogManageRoutes`: domain strategies, routing-profile updates, the rule-set mirror and the DNS tab
/// with its Advanced DNS Settings.
pub fn routing_fields() -> Vec<Field> {
    use Kind::*;
    use Rule::*;
    const MAX: i64 = i32::MAX as i64;
    const STRATEGIES: &[&str] = &["", "ipv4_only", "ipv6_only", "prefer_ipv4", "prefer_ipv6"];
    const MIRRORS: &[&str] = &[
        "GitHub",
        "jsDelivr(Cloudflare)",
        "jsDelivr(Gcore)",
        "jsDelivr(Quantil)",
        "jsDelivr(Fastly)",
        "jsDelivr(CDN)",
    ];
    let f = |tab, section, label, key, kind, default, restart, tip| Field {
        tab,
        section,
        label,
        key,
        kind,
        default,
        restart,
        tip,
    };
    vec![
        f(
            "Routing",
            "Domain Strategy",
            "Default Domain Strategy",
            "outbound_domain_strategy",
            Choice(STRATEGIES, Some(STRATEGIES)),
            "",
            true,
            "Strategy for resolving the domains of servers and DNS servers.",
        ),
        f(
            "Routing",
            "Domain Strategy",
            "Resolve Domain Strategy",
            "domain_strategy",
            Choice(STRATEGIES, Some(STRATEGIES)),
            "",
            true,
            "Resolve request domains with this strategy. Empty: off.",
        ),
        f(
            "Routing",
            "Updates",
            "Routing profiles auto update",
            "route_auto_update_enable",
            Check,
            "false",
            false,
            "",
        ),
        f(
            "Routing",
            "Updates",
            "Interval (minute, invalid if less than 30)",
            "route_auto_update",
            Text(Int(30, 525_600)),
            "1440",
            false,
            "",
        ),
        f(
            "Routing",
            "Updates",
            "Remote Rule-set Mirror",
            "ruleset_mirror",
            Choice(MIRRORS, None),
            "1",
            true,
            "",
        ),
        f(
            "DNS",
            "Servers",
            "Remote DNS",
            "remote_dns",
            DnsServers {
                presets: crate::settings_states::REMOTE_DNS_PRESETS,
                history_key: "remote_dns_history",
                primary_note: false,
            },
            "https://8.8.8.8/dns-query",
            true,
            "Remote DNS servers, e.g. tls://8.8.8.8 or https://domain/path.",
        ),
        f(
            "DNS",
            "Servers",
            "Disable IPv6 for Remote DNS",
            "remote_dns_disable_ipv6",
            Check,
            "false",
            true,
            "Answer AAAA queries sent to this server with an empty result.",
        ),
        f(
            "DNS",
            "Servers",
            "Direct DNS",
            "direct_dns",
            DnsServers {
                presets: crate::settings_states::DIRECT_DNS_PRESETS,
                history_key: "direct_dns_history",
                primary_note: true,
            },
            "localhost",
            true,
            "DNS servers for direct traffic. Default: localhost.",
        ),
        f(
            "DNS",
            "Servers",
            "Disable IPv6 for Direct DNS",
            "direct_dns_disable_ipv6",
            Check,
            "false",
            true,
            "Answer AAAA queries sent to this server with an empty result.",
        ),
        f(
            "DNS",
            "Servers",
            "Default DNS server",
            "dns_final_out",
            Choice(&["remote", "direct"], Some(&["remote", "direct"])),
            "remote",
            true,
            "",
        ),
        f(
            "DNS",
            "Servers",
            "Resolver for DNS server names",
            "core_box_underlying_dns",
            Text(LocalDns),
            "",
            true,
            "IP of the DNS server that resolves DNS server hostnames.",
        ),
        f(
            "DNS",
            "Resolution",
            "Enable DNS routing",
            "enable_dns_routing",
            Check,
            "true",
            true,
            "Domains sent direct are resolved with the direct DNS too.",
        ),
        f(
            "DNS",
            "Resolution",
            "Respect hosts file",
            "dns_use_hosts",
            Check,
            "false",
            true,
            "Answer A/AAAA queries from the system hosts file first.",
        ),
        f(
            "DNS",
            "FakeIP",
            "Enable FakeIP",
            "fakedns",
            Check,
            "false",
            true,
            "",
        ),
        f(
            "DNS",
            "FakeIP",
            "Disable IPv6 for FakeIP",
            "fakeip_disable_ipv6",
            Check,
            "false",
            true,
            "Hand out no fake IPv6 addresses; AAAA queries are answered empty.",
        ),
        f(
            "DNS",
            "Advanced DNS Settings",
            "Cache Capacity",
            "dns_cache_capacity",
            Text(IntOptional(0, MAX)),
            "65536",
            true,
            "Empty or 0: the default, 65536.",
        ),
        f(
            "DNS",
            "Advanced DNS Settings",
            "Query Timeout",
            "dns_query_timeout",
            Text(Duration),
            "",
            true,
            "Empty: 10s (the default).",
        ),
        f(
            "DNS",
            "Advanced DNS Settings",
            "Optimistic cache",
            "dns_optimistic",
            Check,
            "false",
            true,
            "Serve expired answers while refreshing them in the background.",
        ),
        f(
            "DNS",
            "Advanced DNS Settings",
            "Optimistic Timeout",
            "dns_optimistic_timeout",
            Text(Duration),
            "",
            true,
            "Empty: 3d (the default).",
        ),
        f(
            "DNS",
            "Advanced DNS Settings",
            "Disable cache",
            "dns_disable_cache",
            Check,
            "false",
            true,
            "",
        ),
        f(
            "DNS",
            "Advanced DNS Settings",
            "Disable expire",
            "dns_disable_expire",
            Check,
            "false",
            true,
            "",
        ),
        f(
            "DNS",
            "Advanced DNS Settings",
            "Save cache to file",
            "dns_persist_cache",
            Check,
            "false",
            true,
            "Keep cached DNS answers and FakeIP mappings across restarts.",
        ),
        f(
            "DNS",
            "Advanced DNS Settings",
            "Reverse mapping",
            "dns_reverse_mapping",
            Check,
            "false",
            true,
            "",
        ),
        // `show_predefined_dns_editor`.
        f(
            "DNS",
            "Predefined Answers",
            "Enable predefined answers",
            "dns_predefined_enable",
            Check,
            "true",
            true,
            "",
        ),
        f(
            "DNS",
            "Predefined Answers",
            "Predefined Answers",
            "dns_predefined_rules",
            Lines(Predefined),
            "127.0.0.1 localhost",
            true,
            "One entry per line, hosts-file syntax:\n\n127.0.0.1 localhost\n10.0.0.5 nas.lan files.lan\n::1 localhost6\n\nA domain listed with only one address family is answered NXDOMAIN for the other, so the override cannot be bypassed.",
        ),
        // `use_dns_object` with `show_dns_object_editor`.
        f(
            "DNS",
            "DNS Object",
            "Use custom DNS object",
            "use_dns_object",
            Check,
            "false",
            true,
            "",
        ),
        f(
            "DNS",
            "DNS Object",
            "Edit DNS Object",
            "dns_object",
            Lines(JsonObjectOptional),
            "",
            true,
            "https://sing-box.sagernet.org/configuration/dns/",
        ),
        f(
            "Exit",
            "Exit Through",
            "Exit Through",
            "exit_through",
            Choice(&["Selected profile", "WARP"], Some(&["server", "warp"])),
            "server",
            true,
            "Selected profile: traffic leaves through the profile you started. WARP: send traffic out through WARP, for services that block other VPNs; WARP runs over the selected profile.",
        ),
        f(
            "Exit",
            "WARP",
            "Mode",
            "warp_mode",
            Choice(
                &["WireGuard", "MASQUE", "AmneziaWG"],
                Some(&["wireguard", "masque", "amnezia"]),
            ),
            "wireguard",
            true,
            "WireGuard, AmneziaWG (adds junk packets) or MASQUE (HTTP/3 or HTTP/2).",
        ),
        // Each mode's fields share one place and its label (`showWarpMode`).
        f(
            "Exit",
            "WARP",
            "Endpoint",
            "warp_ep",
            Text(WarpEndpoint),
            "",
            true,
            "",
        ),
        f(
            "Exit",
            "WARP",
            "Endpoint",
            "warp_masque_ep",
            Text(WarpEndpoint),
            "",
            true,
            "",
        ),
        f(
            "Exit",
            "WARP",
            "Interface Addresses",
            "warp_ifc_addrs",
            Text(WarpAddresses),
            "[]",
            true,
            "",
        ),
        f(
            "Exit",
            "WARP",
            "Interface Addresses",
            "warp_masque_ifc_addrs",
            Text(WarpAddresses),
            "[]",
            true,
            "",
        ),
        // `warp_autogen` and `warp_advanced_btn`; the problems of the Advanced values show here.
        f(
            "Exit",
            "WARP",
            "",
            "warp_buttons",
            Status(crate::settings_states::WARP_BUTTONS),
            "",
            false,
            "Generate WARP config gets a new config from the Cloudflare API; Advanced has the keys, MASQUE options, registration domains and TLS fragmentation.",
        ),
        // `WarpAdvancedDraft` and the AmneziaWG packets: no row of their own, saved with the dialog.
        f(
            "",
            "",
            "Private Key",
            "warp_private_key",
            Text(WarpKey),
            "",
            true,
            "",
        ),
        f(
            "",
            "",
            "Public Key",
            "warp_public_key",
            Text(WarpKey),
            "",
            true,
            "",
        ),
        f(
            "",
            "",
            "Reserved",
            "warp_reserved",
            Text(Reserved),
            "[]",
            true,
            "",
        ),
        f(
            "",
            "",
            "Private Key",
            "warp_masque_private_key",
            Text(Any),
            "",
            true,
            "",
        ),
        f(
            "",
            "",
            "Peer Public Key",
            "warp_masque_peer_public_key",
            Text(Any),
            "",
            true,
            "",
        ),
        f(
            "",
            "",
            "SNI",
            "warp_masque_sni",
            Text(Any),
            "consumer-masque.cloudflareclient.com",
            true,
            "",
        ),
        f(
            "",
            "",
            "HTTP Version",
            "warp_masque_http_mode",
            Text(Any),
            "0",
            true,
            "",
        ),
        f(
            "",
            "",
            "",
            "warp_amnezia_packets",
            Text(Any),
            "[]",
            true,
            "",
        ),
    ]
}

/// `DialogIntegration`'s Global Hotkeys: label and stored key (`hk_*`).
const GLOBAL_HOTKEYS: &[(&str, &str)] = &[
    ("Trigger main window", "hk_mw"),
    ("Manage groups", "hk_group"),
    ("Open Routing Settings", "hk_route"),
    ("Proxy mode", "hk_spmenu"),
    ("Toggle system proxy", "hk_toggle"),
    ("Start/Stop Profile", "hk_startstop"),
    ("Toggle Tun mode", "hk_tun"),
];

/// The Shortcuts tab's keys: `shortcut:<id>`, kept in the `shortcuts` setting's JSON object.
const SHORTCUT_PREFIX: &str = "shortcut:";

/// `generateShortcutItems`: one field per action with a shortcut id, labelled with its menu path.
fn shortcut_fields() -> &'static [(String, String)] {
    static FIELDS: std::sync::OnceLock<Vec<(String, String)>> = std::sync::OnceLock::new();
    FIELDS.get_or_init(|| {
        let commands = crate::palette::commands(include_str!("../ui/main.slint"), "");
        crate::shortcuts::ids()
            .iter()
            .map(|(action, id)| {
                // `collectShortcutMenuPaths` walks the toolbar menus before the profile menus.
                let found = commands
                    .iter()
                    .filter(|c| c.action == *action)
                    .min_by_key(|c| c.section == "Profile");
                let label = found
                    .map(|c| format!("{} › {}", c.path, c.label))
                    .unwrap_or_else(|| match *action {
                        "palette_open" => "Search Settings".to_owned(),
                        // The hidden menu's, by their own text.
                        "actionRefresh_Column_Widths" => "Refresh column widths".to_owned(),
                        "actionRestart_Proxy" => "Restart core".to_owned(),
                        "actionWarp" => "Toggle WARP".to_owned(),
                        a => crate::palette::keywords_for(a),
                    });
                (label, format!("{SHORTCUT_PREFIX}{id}"))
            })
            .collect()
    })
}

fn hotkey_fields() -> Vec<Field> {
    let leak = |s: &String| -> &'static str { Box::leak(s.clone().into_boxed_str()) };
    static SHORTCUTS: std::sync::OnceLock<Vec<(&'static str, &'static str)>> =
        std::sync::OnceLock::new();
    let shortcuts = SHORTCUTS.get_or_init(|| {
        shortcut_fields()
            .iter()
            .map(|(label, key)| (leak(label), leak(key)))
            .collect()
    });
    let field = |tab, label, key, global| Field {
        tab,
        section: "",
        label,
        key,
        kind: Kind::KeySeq { global },
        default: "",
        restart: false,
        tip: "",
    };
    GLOBAL_HOTKEYS
        .iter()
        .map(|(label, key)| field("Global Hotkeys", *label, *key, true))
        .chain(
            shortcuts
                .iter()
                .map(|(label, key)| field("Shortcuts", *label, *key, false)),
        )
        .collect()
}

/// `integrationGlobalHotkeyError`.
pub(crate) fn global_hotkey_problem(seq: &str) -> Option<String> {
    if seq.is_empty() {
        return None;
    }
    let normalized = crate::shortcuts::normalize(seq);
    let key = normalized.rsplit('+').next().unwrap_or_default();
    let has = |m: &str| normalized.split('+').rev().skip(1).any(|p| p == m);
    // Qt::Key_F1 and above: function and media keys need no modifier.
    let function_key =
        key.len() > 1 && key.starts_with('F') && key[1..].bytes().all(|b| b.is_ascii_digit());
    if !(has("Ctrl") || has("Alt") || has("Meta")) && !function_key {
        return Some(format!(
            "\"{seq}\" needs Ctrl, Alt or Meta, otherwise it would block typing in other applications."
        ));
    }
    None
}

/// `DialogIntegration`: global hotkeys, the window's shortcuts, the Throne API the window serves, and the
/// core's Clash and sing-box APIs.
pub fn integration_fields() -> Vec<Field> {
    use Kind::*;
    use Rule::*;
    let f = |tab, section, label, key, kind, default, restart, tip| Field {
        tab,
        section,
        label,
        key,
        kind,
        default,
        restart,
        tip,
    };
    hotkey_fields().into_iter().chain(vec![
        f(
            "Throne API",
            "Throne API",
            "Enable the Throne API",
            "remote_api_enable",
            Check,
            "false",
            false,
            "Scripts connect with thronectl or the Throne API library.",
        ),
        f(
            "Throne API",
            "Throne API",
            "Listen on",
            "remote_api_lan",
            Choice(
                &["This computer only", "Local network"],
                Some(&["false", "true"]),
            ),
            "false",
            false,
            "",
        ),
        f(
            "Throne API",
            "Throne API",
            "Port",
            "remote_api_port",
            Text(Port),
            "9095",
            false,
            "",
        ),
        f(
            "Throne API",
            "Throne API",
            "Allowed addresses",
            "remote_api_allow",
            Text(AllowList),
            "",
            false,
            "Local network only: addresses or ranges such as 192.168.1.0/24; empty allows every address.",
        ),
        f(
            "Throne API",
            "Throne API",
            "Allow management from the local network",
            "remote_api_admin_lan",
            Check,
            "false",
            false,
            "Let local devices import, delete, change settings, back up and restore.",
        ),
        f(
            "Throne API",
            "Throne API",
            "Key",
            "remote_api_key",
            Text(Any),
            "",
            false,
            "Generated when the API is turned on.",
        ),
        // `api_status`: what the window's API server is doing now.
        f(
            "Throne API",
            "Throne API",
            "Status",
            "remote_api_status",
            Status(&[]),
            "",
            false,
            "",
        ),
        f(
            "Core APIs",
            "Clash API",
            "Listen Address",
            "core_box_clash_listen_addr",
            Text(Host),
            "127.0.0.1",
            true,
            "Empty: 127.0.0.1 (default).",
        ),
        f(
            "Core APIs",
            "Clash API",
            "Listen Port",
            "core_box_clash_api",
            Text(PortOptional),
            "-9090",
            true,
            "Empty: off.",
        ),
        f(
            "Core APIs",
            "Clash API",
            "Secret",
            "core_box_clash_api_secret",
            Text(Any),
            "",
            true,
            "",
        ),
        f(
            "Core APIs",
            "sing-box API / Dashboard",
            "Listen Port",
            "core_box_api_port",
            Text(PortOptional),
            "-9091",
            true,
            "Loopback only. Leave the port empty to keep the web dashboard off.",
        ),
        f(
            "Core APIs",
            "sing-box API / Dashboard",
            "Secret",
            "core_box_api_secret",
            Text(Any),
            "",
            true,
            "Empty keeps the current secret.",
        ),
        f(
            "Core APIs",
            "sing-box API / Dashboard",
            "",
            "core_box_api_regen",
            Status(&["Regenerate secret"]),
            "",
            false,
            "",
        ),
    ])
    .collect()
}

/// Ports stored negative while off (`portOrOff`): shown blank, and a blank field keeps an off port as stored.
const PORT_OR_OFF: &[&str] = &["core_box_clash_api", "core_box_api_port"];

/// Lists stored as JSON arrays and edited as comma-separated text (`join(",")`, `SplitAndTrim`).
const COMMA_LISTS: &[&str] = &["warp_ifc_addrs", "warp_masque_ifc_addrs", "warp_reserved"];

/// `manageRoutesWithPrefix`: the core takes interface addresses as prefixes only.
fn with_prefix(address: &str) -> String {
    if address.contains('/') {
        address.to_owned()
    } else if validation::is_ipv4(address) {
        format!("{address}/32")
    } else if validation::is_ipv6(address) {
        format!("{address}/128")
    } else {
        address.to_owned()
    }
}

/// Intervals stored as minutes, negative while off (`S_LOAD_INT_ENABLE`): (switch, interval, stored default).
const SIGNED_INTERVALS: &[(&str, &str, &str)] = &[
    ("sub_auto_update_enable", "sub_auto_update", "-30"),
    ("route_auto_update_enable", "route_auto_update", "-1440"),
];

/// Numbers shown blank when not positive (`muxPositiveText`, `LoadOptionalInt`), and stored as 0 when blank.
const POSITIVE_TEXT: &[&str] = &[
    "mux_concurrency",
    "mux_max_connections",
    "mux_brutal_up_mbps",
    "mux_brutal_down_mbps",
    "xray_mux_max_connections",
    "h2_max_concurrent_streams",
    "quic_initial_packet_size",
];

/// `defaultTunPrivateRanges`, as stored.
const DEFAULT_PRIVATE_RANGES: &str = r#"["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","169.254.0.0/16","224.0.0.0/4","fc00::/7","fe80::/10","ff00::/8"]"#;

/// `WithPrefixLength`: older builds saved bare addresses.
fn with_prefix_length(saved: &str) -> String {
    let range = saved.trim();
    if range.contains('/') {
        range.to_owned()
    } else if validation::is_ipv4(range) {
        format!("{range}/32")
    } else if validation::is_ipv6(range) && !range.contains('%') {
        format!("{range}/128")
    } else {
        range.to_owned()
    }
}

/// The values as the widgets show them: text fields their text, checks "true"/"false", choices the
/// stored value. `log_exclude_regex` shows its patterns joined by `|`; `sub_auto_update` its magnitude.
pub fn load(db: &Database, fields: &[Field]) -> Vec<String> {
    let stored = |key: &str, default: &str| {
        db.setting(key)
            .ok()
            .flatten()
            .unwrap_or_else(|| default.to_owned())
    };
    let signed = |key: &str| {
        SIGNED_INTERVALS
            .iter()
            .find(|(sw, iv, _)| *sw == key || *iv == key)
            .map(|(_, iv, default)| {
                let d: i64 = default.parse().unwrap_or(0);
                stored(iv, default).trim().parse::<i64>().unwrap_or(d)
            })
    };
    fields
        .iter()
        .map(|f| match f.key {
            key if SIGNED_INTERVALS.iter().any(|(sw, _, _)| *sw == key) => {
                (signed(key).unwrap_or(0) > 0).to_string()
            }
            key if SIGNED_INTERVALS.iter().any(|(_, iv, _)| *iv == key) => {
                signed(key).unwrap_or(0).abs().to_string()
            }
            "log_exclude_regex" => serde_json::from_str::<Vec<String>>(&stored(f.key, "[]"))
                .unwrap_or_default()
                .join("|"),
            "private_range_bypass" => {
                (stored("disable_private_range_bypass", "false") != "true").to_string()
            }
            "dns_predefined_rules" => {
                serde_json::from_str::<Vec<String>>(&stored(f.key, r#"["127.0.0.1 localhost"]"#))
                    .map(|l| l.join("\n"))
                    .unwrap_or_else(|_| f.default.to_owned())
            }
            "vpn_private_ranges" => serde_json::from_str::<Vec<String>>(&stored(f.key, f.default))
                .unwrap_or_default()
                .iter()
                .map(|r| with_prefix_length(r))
                .collect::<Vec<_>>()
                .join("\n"),
            key if COMMA_LISTS.contains(&key) => {
                serde_json::from_str::<Vec<String>>(&stored(key, "[]"))
                    .unwrap_or_default()
                    .join(",")
            }
            key if PORT_OR_OFF.contains(&key) => {
                let v = stored(key, f.default).trim().parse::<i64>().unwrap_or(0);
                if v > 0 { v.to_string() } else { String::new() }
            }
            key if POSITIVE_TEXT.contains(&key) => {
                let v = stored(key, f.default).trim().parse::<i64>().unwrap_or(0);
                if v > 0 { v.to_string() } else { String::new() }
            }
            key if key.starts_with(SHORTCUT_PREFIX) => {
                // The action's shortcut now: its entry in `shortcuts`, else its default.
                let id = &key[SHORTCUT_PREFIX.len()..];
                let custom: std::collections::HashMap<String, String> =
                    serde_json::from_str(&stored("shortcuts", "{}")).unwrap_or_default();
                custom
                    .get(id)
                    .cloned()
                    .or_else(|| crate::shortcuts::default_for_id(id).map(str::to_owned))
                    .unwrap_or_default()
            }
            _ if matches!(f.kind, Kind::Status(_)) => String::new(),
            // `UrlScheme_AutoRegisterByDefault` until it is saved.
            "url_scheme_auto_register" => db
                .setting(f.key)
                .ok()
                .flatten()
                .map(|v| v == "true")
                .unwrap_or_else(throne_sys::url_scheme::auto_register_by_default)
                .to_string(),
            _ if matches!(f.kind, Kind::DnsServers { .. }) => {
                crate::settings_states::normalize_dns_list(&stored(f.key, f.default))
            }
            "warp_masque_http_mode" => stored(f.key, f.default)
                .trim()
                .parse::<i64>()
                .unwrap_or(0)
                .clamp(0, 2)
                .to_string(),
            "mux_min_streams" => stored(f.key, f.default)
                .trim()
                .parse::<i64>()
                .unwrap_or(0)
                .max(0)
                .to_string(),
            key => {
                let v = stored(key, f.default);
                match f.kind {
                    Kind::Check => (v == "true").to_string(),
                    // A combo box shows its first entry for a value it does not list (`setCurrentText`).
                    Kind::Choice(_, Some(stored)) if !stored.contains(&v.as_str()) => {
                        stored[0].to_owned()
                    }
                    Kind::Choice(shown, None)
                        if !v.parse::<usize>().is_ok_and(|i| i < shown.len()) =>
                    {
                        "0".to_owned()
                    }
                    _ => v,
                }
            }
        })
        .collect()
}

/// The stored text of each field (`accept`): trimmed text, the auto-update sign, the regex list. The
/// private ranges are left out while their bypass is off (the list is disabled, so neither checked nor saved).
pub fn stored(fields: &[Field], values: &[String]) -> Vec<(&'static str, String)> {
    let bypass_off = value(fields, values, "private_range_bypass") == "false";
    // `proposed.shortcuts[actionID] = kseq->keySequence()` for every shown action.
    let shortcuts: serde_json::Map<String, serde_json::Value> = fields
        .iter()
        .zip(values)
        .filter_map(|(f, v)| {
            let id = f.key.strip_prefix(SHORTCUT_PREFIX)?;
            Some((id.to_owned(), serde_json::Value::from(v.trim())))
        })
        .collect();
    let mut out: Vec<(&'static str, String)> = fields
        .iter()
        .zip(values)
        .filter(|(f, _)| !f.key.starts_with(SHORTCUT_PREFIX))
        .filter(|(f, _)| !matches!(f.kind, Kind::Status(_)))
        .filter(|(f, _)| !SIGNED_INTERVALS.iter().any(|(sw, _, _)| *sw == f.key))
        .filter(|(f, _)| !(bypass_off && f.key == "vpn_private_ranges"))
        // A blank sing-box API secret means no authentication, so the field never clears it.
        .filter(|(f, v)| !(f.key == "core_box_api_secret" && v.trim().is_empty()))
        .map(|(f, raw)| {
            let v = raw.trim();
            let text = match f.key {
                // `proposed.dns_object = dns_object_text`: as typed.
                "dns_object" => raw.clone(),
                _ if matches!(f.kind, Kind::DnsServers { .. }) => {
                    crate::settings_states::normalize_dns_list(v)
                }
                // Each non-blank line, trimmed.
                "dns_predefined_rules" => serde_json::to_string(
                    &v.lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .collect::<Vec<_>>(),
                )
                .unwrap_or_default(),
                key if SIGNED_INTERVALS.iter().any(|(_, iv, _)| *iv == key) => {
                    let switch = SIGNED_INTERVALS
                        .iter()
                        .find(|(_, iv, _)| *iv == key)
                        .map_or("", |(sw, _, _)| *sw);
                    let n: i64 = v.parse().unwrap_or(30);
                    let on = value(fields, values, switch) == "true";
                    (if on { n } else { -n }).to_string()
                }
                key if COMMA_LISTS.contains(&key) => serde_json::to_string(
                    &v.split(',')
                        .map(str::trim)
                        .filter(|a| !a.is_empty())
                        .map(with_prefix)
                        .collect::<Vec<_>>(),
                )
                .unwrap_or_default(),
                // Turning the API on without a key makes one.
                "remote_api_key"
                    if v.is_empty() && value(fields, values, "remote_api_enable") == "true" =>
                {
                    throne_api::protocol::key_to_text(&throne_api::protocol::generate_key())
                }
                // `cache_capacity`: empty and 0 mean the default.
                "dns_cache_capacity" => match v.parse::<i64>().unwrap_or(0) {
                    0 => "65536".to_owned(),
                    n => n.to_string(),
                },
                "log_exclude_regex" if v.is_empty() => "[]".to_owned(),
                key if POSITIVE_TEXT.contains(&key) || key == "mux_min_streams" => {
                    v.parse::<i64>().unwrap_or(0).to_string()
                }
                "log_exclude_regex" => serde_json::to_string(&[v]).unwrap_or_default(),
                "vpn_private_ranges" => serde_json::to_string(
                    &v.lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .collect::<Vec<_>>(),
                )
                .unwrap_or_default(),
                _ => v.to_owned(),
            };
            let key = match f.key {
                "private_range_bypass" => {
                    return ("disable_private_range_bypass", (v != "true").to_string());
                }
                key => key,
            };
            (key, text)
        })
        .collect();
    if !shortcuts.is_empty() {
        out.push((
            "shortcuts",
            serde_json::Value::Object(shortcuts).to_string(),
        ));
    }
    out
}

/// `Validation::Cidr(text, family)` on a non-empty value.
fn cidr_problem(t: &str, family: u8) -> Option<String> {
    let need_prefix =
        || "Use an address with a prefix length, for example 10.0.0.0/8 or fd00::/8.".to_owned();
    let Some((ip, bits)) = t.rsplit_once('/') else {
        return Some(need_prefix());
    };
    let (v4, v6) = (validation::is_ipv4(ip), validation::is_ipv6(ip));
    let ip_message = match family {
        4 => "Not a valid IPv4 address (four numbers from 0 to 255 separated by dots).",
        6 => "Not a valid IPv6 address.",
        _ => "Not a valid IP address.",
    };
    if !(v4 || v6) || (family == 4 && !v4) || (family == 6 && !v6) {
        return Some(ip_message.into());
    }
    if ip.contains('%') {
        return Some("An IPv6 zone (the part starting with %) is not allowed here.".into());
    }
    if bits.contains('.') {
        return Some("Use a prefix length instead of a netmask, for example 10.0.0.0/8.".into());
    }
    if bits.is_empty() || !bits.chars().all(|c| c.is_ascii_digit()) {
        return Some(need_prefix());
    }
    if bits.len() > 1 && bits.starts_with('0') {
        return Some("Write the prefix length without leading zeros.".into());
    }
    let max = if v4 { 32 } else { 128 };
    if bits.len() > 3 || bits.parse::<u32>().unwrap_or(u32::MAX) > max {
        return Some(format!("The prefix length must be from 0 to {max}."));
    }
    None
}

/// `outboundFragmentMax`: the upper end of a fragment size or range.
fn fragment_max(spec: &str) -> i64 {
    let t = spec.trim();
    to_int(t.split_once('-').map_or(t, |(_, hi)| hi)).unwrap_or(0)
}

/// `formElide`.
fn elide(text: &str, max: usize) -> String {
    if text.chars().count() > max {
        format!("{}…", text.chars().take(max - 1).collect::<String>())
    } else {
        text.to_owned()
    }
}

/// `linesMessage`: the first bad line, and how many more there are.
fn lines_problem(rule: Rule, text: &str) -> Option<String> {
    // The whole text is one document.
    if let Rule::JsonObjectOptional = rule {
        return (!text.trim().is_empty())
            .then(|| throne_model::qtjson::object_problem(text))
            .flatten();
    }
    let mut first = None;
    let mut count = 0;
    for (n, line) in text.split('\n').enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(message) = rule_problem(rule, line) {
            count += 1;
            if first.is_none() {
                first = Some(format!(
                    "Line {} (\"{}\"): {message}",
                    n + 1,
                    elide(line, 40)
                ));
            }
        }
    }
    first.map(|f| {
        if count > 1 {
            format!("{f} {} more line(s) have problems.", count - 1)
        } else {
            f
        }
    })
}

/// Problems that do not stop OK (`Severity::Warning`).
pub fn warnings(fields: &[Field], values: &[String]) -> Vec<Option<String>> {
    let v = |key| value(fields, values, key);
    fields
        .iter()
        .map(|f| match f.key {
            "vpn_mtu" if v("vpn_ipv6") == "true" => to_int(v("vpn_mtu"))
                .filter(|m| (1000..1280).contains(m))
                .map(|_| "IPv6 needs an MTU of at least 1280; below that the system may drop IPv6 from the Tun.".into()),
            // `TlsFragmentSizeLarge` (`kFragmentSafeChunk`), only where the size is checked.
            "fragment_size" if v("fragment_implementation") == "custom" => {
                let t = v("fragment_size");
                (rule_problem(Rule::FragmentSize, t).is_none() && fragment_max(t) > 400).then(|| {
                    "Fragments above 400 bytes can fail the connection when the ClientHello is very large; a maximum of 400 or less is always safe.".into()
                })
            }
                        "dns_cache_capacity" => to_int(v("dns_cache_capacity"))
                .filter(|n| (1..1024).contains(n))
                .map(|_| "The core raises values below 1024 to 1024.".into()),
            // `Rules::Host(Empty::Allowed)` as a warning.
            "tls_spoof" => host_problem(v("tls_spoof")),
            "dns_predefined_rules"
                if v("dns_predefined_enable") == "true" && v("use_dns_object") != "true" =>
            {
                predefined_warning(v("dns_predefined_rules"))
            }
            "remote_api_lan" if v("remote_api_enable") == "true" && v("remote_api_lan") == "true" => {
                Some(crate::settings_states::API_LAN_WARNING.into())
            }
            // Advanced WARP Settings: missing values only warn, so registration can be set up first.
            "warp_private_key"
            | "warp_public_key"
            | "warp_masque_private_key"
            | "warp_masque_peer_public_key"
                if !f.tab.is_empty()
                    && v("exit_through") == "warp"
                    && v(f.key).trim().is_empty() =>
            {
                Some(crate::settings_states::WARP_MISSING.into())
            }
            _ => None,
        })
        .collect()
}

pub fn value<'a>(fields: &[Field], values: &'a [String], key: &str) -> &'a str {
    fields
        .iter()
        .position(|f| f.key == key)
        .map_or("", |i| values[i].as_str())
}

/// `Validation::ToInt`.
fn to_int(text: &str) -> Option<i64> {
    text.trim().parse().ok()
}

fn int_problem(text: &str, min: i64, max: i64) -> Option<String> {
    let t = text.trim();
    if t.is_empty() {
        return Some(validation::REQUIRED.into());
    }
    let signed_digits = {
        let d = t.strip_prefix(['+', '-']).unwrap_or(t);
        !d.is_empty() && d.chars().all(|c| c.is_ascii_digit())
    };
    match t.parse::<i64>() {
        Ok(v) if (min..=max).contains(&v) => None,
        Ok(_) => Some(format!("Must be from {min} to {max}.")),
        Err(_) if signed_digits => Some(format!("Must be from {min} to {max}.")),
        Err(_) => Some("Must be a whole number.".into()),
    }
}

fn port_problem(text: &str, required: bool) -> Option<String> {
    let t = text.trim();
    if t.is_empty() {
        return required.then(|| validation::REQUIRED.into());
    }
    match t.parse::<i64>() {
        Ok(v) if (1..=65535).contains(&v) => None,
        _ => Some("Must be a port number from 1 to 65535.".into()),
    }
}

fn host_problem(text: &str) -> Option<String> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    if t.contains("://") {
        return Some("Enter only the host name, without a scheme such as https://.".into());
    }
    if t.chars().any(char::is_whitespace) {
        return Some("Must not contain spaces.".into());
    }
    if t.contains(['/', '?', '#', '@']) {
        return Some("Enter only the host name, without a path or user name.".into());
    }
    validation::host_problem(t).map(str::to_owned)
}

fn header_value_problem(text: &str) -> Option<String> {
    (text.chars().count() >= 1000 || text.contains(['\n', '\r']))
        .then(|| "Must be shorter than 1000 characters, on a single line.".into())
}

/// The fields of a predefined-answers line, its comment cut off.
fn predefined_fields(line: &str) -> Vec<&str> {
    line.split('#')
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .collect()
}

/// `manageRoutesPredefinedError`: `ParsePredefinedDNS`'s grammar, an address and one or more host names.
fn predefined_problem(line: &str) -> Option<String> {
    let fields = predefined_fields(line);
    let first = fields.first()?;
    let bare = first.split('%').next().unwrap_or_default();
    if bare.parse::<std::net::IpAddr>().is_err() {
        return Some(
            rule_problem(Rule::Ip, first)
                .unwrap_or_else(|| format!("\"{first}\" is not an IP address.")),
        );
    }
    if fields.len() < 2 {
        return Some(
            "Add at least one host name after the address, for example 10.0.0.5 nas.lan.".into(),
        );
    }
    fields
        .iter()
        .skip(1)
        .find(|d| d.trim_end_matches('.').is_empty())
        .map(|d| format!("\"{d}\" is not a host name."))
}

/// `manageRoutesPredefinedWarning`: the first host name of a valid line that never matches.
fn predefined_warning(text: &str) -> Option<String> {
    for (n, line) in text.split('\n').enumerate() {
        if predefined_problem(line).is_some() {
            continue;
        }
        for field in predefined_fields(line).iter().skip(1) {
            let domain = field.trim_end_matches('.');
            if let Some(problem) = host_problem(domain) {
                return Some(format!(
                    "Line {}: \"{domain}\" never matches: {problem}",
                    n + 1
                ));
            }
        }
    }
    None
}

/// The DNS object's rule: on, it must be a JSON object with something in it.
fn dns_object_problem(on: &str, object: &str) -> Option<String> {
    if on != "true" {
        return None;
    }
    if object.trim().is_empty() {
        return Some(
            "It is on but empty: click Edit DNS Object to write one, or turn it off.".into(),
        );
    }
    if let Some(problem) = throne_model::qtjson::object_problem(object) {
        return Some(problem);
    }
    match throne_model::qtjson::parse(object) {
        Ok(serde_json::Value::Object(o)) if !o.is_empty() => None,
        _ => Some("The object is empty: add at least its \"servers\", or turn it off.".into()),
    }
}

fn rule_problem(rule: Rule, text: &str) -> Option<String> {
    let t = text.trim();
    match rule {
        Rule::Any => None,
        Rule::JsonObjectOptional => lines_problem(rule, text),
        Rule::Ip if t.is_empty() => Some(validation::REQUIRED.into()),
        Rule::Ip if t.contains('%') && validation::is_ipv6(t) => {
            Some("An IPv6 zone (the part starting with %) is not allowed here.".into())
        }
        Rule::Ip if validation::is_ipv4(t) || validation::is_ipv6(t) => None,
        Rule::Ip => Some("Not a valid IP address.".into()),
        Rule::Predefined => predefined_problem(text),
        Rule::Port => port_problem(t, true),
        Rule::Int(min, max) => int_problem(t, min, max),
        Rule::Url { required } => validation::url(t, &["http", "https"], required),
        Rule::Millis {
            example,
            zero_default,
        } => {
            let min = i64::from(!zero_default);
            if to_int(t).is_some_and(|ms| ms >= min && ms <= i64::from(i32::MAX)) {
                return None;
            }
            Some(if zero_default {
                format!("Enter a whole number of milliseconds, for example {example} (without a unit), or 0 for the default.")
            } else {
                format!("Enter a whole number of milliseconds, for example {example} (without a unit).")
            })
        }
        Rule::Regex if t.is_empty() => None,
        Rule::Regex => fancy_regex::Regex::new(t)
            .err()
            .map(|e| format!("Invalid regular expression: {e}.")),
        Rule::HeaderValue => header_value_problem(text),
        Rule::HwidParams => text
            .split(',')
            .map(str::trim)
            .filter(|i| !i.is_empty())
            .find(|item| {
                let Some((k, v)) = item.split_once('=') else {
                    return true;
                };
                let v = v.trim();
                k.trim().is_empty()
                    || !["hwid", "os", "osversion", "model"]
                        .contains(&k.trim().to_lowercase().as_str())
                    || v.is_empty()
                    || header_value_problem(v).is_some()
            })
            .map(|item| {
                let shown = if item.chars().count() > 40 {
                    format!("{}…", item.chars().take(39).collect::<String>())
                } else {
                    item.to_owned()
                };
                format!("Unknown or malformed parameter \"{shown}\". Use hwid=…, os=…, osVersion=…, model=… separated by commas.")
            }),
        Rule::Host => host_problem(t),
        Rule::NtpPort if to_int(t) == Some(0) => None,
        Rule::NtpPort => port_problem(t, false),
        Rule::IntOptional(_, _) if t.is_empty() => None,
        Rule::IntOptional(min, max) => int_problem(t, min, max),
        // `kFragmentMaxChunk`.
        Rule::FragmentSize => validation::int_or_range(t, 0, 1019).or_else(|| {
            (!t.is_empty() && fragment_max(t) == 0)
                .then(|| "The largest fragment must be at least 1 byte, for example 10-100.".into())
        }),
        Rule::FragmentSleep => validation::int_or_range(t, 0, i64::MAX),
        Rule::Duration => validation::duration(t),
        Rule::MemoryBytes => validation::memory_bytes(t, true),
        Rule::QuicInitialPacketSize => {
            let v = to_int(t);
            (!(t.is_empty() || v == Some(0) || v.is_some_and(|v| (1200..=1452).contains(&v))))
                .then(|| "Must be 0 (the default) or from 1200 to 1452.".into())
        }
                Rule::DnsList => {
            let addresses = throne_config::split_dns_addresses(t);
            if addresses.is_empty() {
                return Some("The DNS address is empty.".into());
            }
            addresses.iter().enumerate().find_map(|(i, a)| {
                let why = throne_config::parse_dns_address(a).err()?;
                Some(if addresses.len() == 1 {
                    why
                } else {
                    format!("Server {} (\"{a}\"): {why}", i + 1)
                })
            })
        }
        Rule::LocalDns if text.is_empty() => None,
        Rule::LocalDns => match throne_config::parse_dns_address(text) {
            Err(why) => Some(why),
            Ok(a) if a.kind == "local" || a.kind == "dhcp" || validation::is_ipv4(&a.server) || validation::is_ipv6(&a.server) => None,
            Ok(_) => Some(
                "Use an IP address, for example 223.5.5.5 or tls://1.1.1.1: this server resolves the names of the others.".into(),
            ),
        },
                        Rule::PortOptional => port_problem(t, false),
        Rule::WarpKey => crate::settings_states::warp_key_problem(t),
        Rule::Reserved => crate::settings_states::reserved_problem(t),
        Rule::WarpApiHost => crate::settings_states::warp_api_host_problem(t),
        Rule::WarpEndpoint if text.is_empty() => {
            Some("Required while WARP is on: click Generate WARP config, or fill it in.".into())
        }
        Rule::WarpEndpoint => validation::host_port(text, false),
        Rule::WarpAddresses if text.is_empty() => {
            Some("Required while WARP is on: click Generate WARP config, or fill it in.".into())
        }
        Rule::WarpAddresses => text.split(',').map(str::trim).filter(|a| !a.is_empty()).find_map(|a| {
            if a.contains('/') {
                cidr_problem(a, 0)
            } else if validation::is_ipv4(a) || (validation::is_ipv6(a) && !a.contains('%')) {
                None
            } else {
                Some("Not a valid IP address.".into())
            }
        }),
        Rule::AllowList => text
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|e| !e.is_empty())
            .find_map(|entry| {
                let host = entry.split('/').next().unwrap_or(entry);
                if host.contains(':') || host.matches('.').count() == 3 {
                    let ok = match entry.split_once('/') {
                        None => validation::is_ipv4(host) || (validation::is_ipv6(host) && !host.contains('%')),
                        Some(_) => cidr_problem(entry, 0).is_none(),
                    };
                    if ok {
                        return None;
                    }
                }
                Some(match cidr_problem(entry, 0) {
                    Some(m) if entry.contains('/') => m,
                    _ => "Enter an IP address or a range such as 192.168.1.0/24 or fd00::/8.".into(),
                })
            }),
        Rule::Cidr(_) if t.is_empty() => Some(validation::REQUIRED.into()),
        Rule::Cidr(family) => cidr_problem(t, family),
        Rule::PrivateRange => cidr_problem(t, 0).or_else(|| {
            // Excluding a default route leaves the Tun with no routes at all.
            t.rsplit_once('/')
                .filter(|(_, bits)| *bits == "0")
                .map(|_| "This covers every address, which would stop Tun from routing anything.".into())
        }),
    }
}

/// Every field's problem (`form->validateAll()`), including the port clashes.
pub fn problems(
    fields: &[Field],
    values: &[String],
    saved_ports: &[(i64, &str)],
) -> Vec<Option<String>> {
    let v = |key| value(fields, values, key);
    let warp = crate::settings_states::warp_problems(fields, values);
    let mut out: Vec<Option<String>> = fields
        .iter()
        .zip(values)
        .map(|(f, text)| match (f.key, f.kind) {
            // Rows of their own carry the problems of values without one (`warpAdvancedRule`).
            (key, _) if warp.iter().any(|(k, _)| *k == key) => {
                warp.iter().find(|(k, _)| *k == key).map(|(_, p)| p.clone())
            }
            (_, Kind::Status(_)) => None,
            _ if f.tab.is_empty() => None,
            // `refreshOn(random_listen_port)`: a random port is not checked.
            ("inbound_socks_port", _) if v("random_inbound_port") == "true" => None,
            // Advanced: while WARP is off nothing is checked; missing keys only warn.
            (
                "warp_private_key"
                | "warp_public_key"
                | "warp_reserved"
                | "warp_masque_private_key"
                | "warp_masque_peer_public_key",
                _,
            ) if v("exit_through") != "warp" || text.trim().is_empty() => None,
            ("warp_api_tls_fragment_fallback_delay", _)
                if v("warp_api_fragment").parse::<u8>().unwrap_or(0)
                    & crate::settings_states::WARP_FRAGMENT_HANDSHAKE
                    == 0 =>
            {
                None
            }
            (_, Kind::DnsServers { .. }) if v("use_dns_object") == "true" => None,
            (_, Kind::DnsServers { .. }) => rule_problem(Rule::DnsList, text),
            ("simple_dl_url", _) if v("speed_test_mode") != "3" => None,
            ("sub_auto_update", _) if v("sub_auto_update_enable") != "true" => None,
            ("route_auto_update", _) if v("route_auto_update_enable") != "true" => None,
            // `updateApiControls`: the LAN fields only matter while the API listens on the network.
            ("remote_api_allow", _)
                if v("remote_api_enable") != "true" || v("remote_api_lan") != "true" =>
            {
                None
            }
            ("remote_api_port", _) if v("remote_api_enable") != "true" => None,
            // The build ignores the WARP fields while WARP is off, and the other mode's fields always.
            ("warp_ep" | "warp_ifc_addrs", _)
                if v("exit_through") != "warp" || v("warp_mode") == "masque" =>
            {
                None
            }
            ("warp_masque_ep" | "warp_masque_ifc_addrs", _)
                if v("exit_through") != "warp" || v("warp_mode") != "masque" =>
            {
                None
            }
            ("vpn_private_ranges", _) if v("private_range_bypass") == "false" => None,
            // Hidden or disabled widgets are not checked (`updateControls`, `syncFragParams`).
            ("mux_concurrency" | "mux_max_connections" | "mux_min_streams", _)
                if v("mux_brutal") == "true" =>
            {
                None
            }
            ("mux_concurrency", _) if v("mux_mode") == "max_connections" => None,
            ("mux_max_connections" | "mux_min_streams", _)
                if v("mux_mode") != "max_connections" =>
            {
                None
            }
            ("mux_brutal_up_mbps" | "mux_brutal_down_mbps", _) if v("mux_brutal") != "true" => None,
            ("fragment_size" | "fragment_sleep", _) if v("fragment_implementation") != "custom" => {
                None
            }
            // `use_dns_object` disables the boxes of the simple DNS settings.
            (
                "remote_dns"
                | "direct_dns"
                | "core_box_underlying_dns"
                | "dns_cache_capacity"
                | "dns_query_timeout"
                | "dns_optimistic_timeout",
                _,
            ) if v("use_dns_object") == "true" => None,
            ("dns_predefined_rules", _)
                if v("dns_predefined_enable") != "true" || v("use_dns_object") == "true" =>
            {
                None
            }
            ("dns_object", _) if v("use_dns_object") != "true" => None,
            // buildDNSSection would emit an unparsable object as "dns": {}, dropping every DNS setting.
            ("use_dns_object", _) => dns_object_problem(v("use_dns_object"), v("dns_object")),
            (_, Kind::Text(rule) | Kind::GeoUrl { rule, .. }) => rule_problem(rule, text),
            (_, Kind::Lines(rule)) => lines_problem(rule, text),
            (_, Kind::KeySeq { global: true }) => global_hotkey_problem(text.trim()),
            _ => None,
        })
        .collect();
    // `bindHotkeyValidation`: no two hotkeys or shortcuts share a key.
    for (i, (f, text)) in fields.iter().zip(values).enumerate() {
        let seq = text.trim();
        if out[i].is_some() || seq.is_empty() || !matches!(f.kind, Kind::KeySeq { .. }) {
            continue;
        }
        let normalized = crate::shortcuts::normalize(seq);
        if let Some(other) = fields
            .iter()
            .zip(values)
            .enumerate()
            .find_map(|(j, (o, ov))| {
                (j != i
                    && matches!(o.kind, Kind::KeySeq { .. })
                    && !ov.trim().is_empty()
                    && crate::shortcuts::normalize(ov.trim()) == normalized)
                    .then_some(o.label)
            })
        {
            out[i] = Some(format!("\"{seq}\" is also assigned to \"{other}\"."));
        }
    }
    // The mixed inbound and the DNS server, and the API ports saved in Integration Settings.
    let mixed_used = v("disable_mixed_inbound") != "true" && v("random_inbound_port") != "true";
    let api_on = v("remote_api_enable") == "true";
    let ports = [
        ("inbound_socks_port", "Mixed inbound", mixed_used),
        ("core_dns_in_port", "DNS server", true),
        ("core_box_clash_api", "Clash API", true),
        ("core_box_api_port", "sing-box API", true),
        ("remote_api_port", "Throne API", api_on),
    ];
    let index = |key: &str| fields.iter().position(|f| f.key == key);
    for (i, (key, _, used)) in ports.iter().enumerate() {
        let Some(at) = index(key) else { continue };
        if !used || out[at].is_some() {
            continue;
        }
        let Some(port) = to_int(v(key)).filter(|p| *p > 0) else {
            continue;
        };
        for (other, name, other_used) in ports.iter().skip(i + 1) {
            if *other_used && to_int(v(other)) == Some(port) {
                out[at] = Some(format!(
                    "Port {port} is already used by: {name}. Choose a different port."
                ));
            }
        }
        if out[at].is_none()
            && let Some((_, name)) = saved_ports.iter().find(|(p, _)| *p == port)
        {
            out[at] = Some(format!(
                "Port {port} is already used by: {name}. Choose a different port."
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geo_url_history() {
        let own = "https://example.com/geoip.dat";
        // Providers are never remembered; the newest is first, five at most, each once.
        assert_eq!(remember_geo_url(&[], GEO_PROVIDERS[1].1), None);
        assert_eq!(remember_geo_url(&[], ""), None);
        let h: Vec<String> = (0..5).map(|i| format!("https://h{i}/g.dat")).collect();
        let r = remember_geo_url(&h, own).unwrap();
        assert_eq!(r.len(), 5);
        assert_eq!(r[0], own);
        assert_eq!(r[4], "https://h3/g.dat");
        let r = remember_geo_url(&r, "https://h2/g.dat").unwrap();
        assert_eq!(&r[..2], ["https://h2/g.dat", own]);
        let options = geo_url_options(false, &[own.into(), GEO_PROVIDERS[0].2.into()]);
        assert_eq!(options.len(), 5);
        assert_eq!(options[3].1, "v2fly (upstream)");
        assert!(options[3].0.ends_with("dlc.dat"));
        assert_eq!(options[4], (own.to_owned(), String::new()));
    }

    #[test]
    fn rules() {
        assert_eq!(
            rule_problem(Rule::Port, "70000").as_deref(),
            Some("Must be a port number from 1 to 65535.")
        );
        assert_eq!(
            rule_problem(Rule::Int(0, 499), "500").as_deref(),
            Some("Must be from 0 to 499.")
        );
        assert_eq!(
            rule_problem(Rule::Int(0, 499), "x").as_deref(),
            Some("Must be a whole number.")
        );
        assert_eq!(
            rule_problem(
                Rule::Millis {
                    example: 3000,
                    zero_default: true
                },
                "3s"
            )
            .as_deref(),
            Some(
                "Enter a whole number of milliseconds, for example 3000 (without a unit), or 0 for the default."
            )
        );
        assert_eq!(rule_problem(Rule::Ip, "::1"), None);
        assert_eq!(
            rule_problem(Rule::HwidParams, "hwid=1, foo=2").as_deref(),
            Some(
                "Unknown or malformed parameter \"foo=2\". Use hwid=…, os=…, osVersion=…, model=… separated by commas."
            )
        );
        assert_eq!(rule_problem(Rule::HwidParams, "hwid=1,osVersion=14"), None);
        assert_eq!(rule_problem(Rule::NtpPort, "0"), None);
    }

    #[test]
    fn tun_rules() {
        assert_eq!(
            cidr_problem("10.0.0.1", 4).as_deref(),
            Some("Use an address with a prefix length, for example 10.0.0.0/8 or fd00::/8.")
        );
        assert_eq!(
            cidr_problem("fd00::/8", 4).as_deref(),
            Some("Not a valid IPv4 address (four numbers from 0 to 255 separated by dots).")
        );
        assert_eq!(
            cidr_problem("10.0.0.0/255.0.0.0", 0).as_deref(),
            Some("Use a prefix length instead of a netmask, for example 10.0.0.0/8.")
        );
        assert_eq!(
            cidr_problem("10.0.0.0/08", 0).as_deref(),
            Some("Write the prefix length without leading zeros.")
        );
        assert_eq!(
            cidr_problem("10.0.0.0/33", 0).as_deref(),
            Some("The prefix length must be from 0 to 32.")
        );
        assert_eq!(
            lines_problem(Rule::PrivateRange, "10.0.0.0/8\n\n0.0.0.0/0\nbad"),
            Some("Line 3 (\"0.0.0.0/0\"): This covers every address, which would stop Tun from routing anything. 1 more line(s) have problems.".into())
        );
        let fields = tun_fields();
        let mut values: Vec<String> = fields.iter().map(|f| f.default.to_owned()).collect();
        let at = |k: &str| fields.iter().position(|f| f.key == k).unwrap();
        values[at("vpn_ipv6")] = "true".into();
        values[at("vpn_mtu")] = "1200".into();
        assert!(warnings(&fields, &values)[at("vpn_mtu")].is_some());
        values[at("private_range_bypass")] = "false".into();
        values[at("vpn_private_ranges")] = "10.0.0.0/8\nfd00::/8".into();
        let s = stored(&fields, &values);
        assert!(s.iter().all(|(k, _)| *k != "vpn_private_ranges"));
        assert!(s.contains(&("disable_private_range_bypass", "true".into())));
        values[at("private_range_bypass")] = "true".into();
        let s = stored(&fields, &values);
        assert!(s.contains(&("vpn_private_ranges", "[\"10.0.0.0/8\",\"fd00::/8\"]".into())));
    }

    #[test]
    fn preset_rules() {
        let fields = preset_fields();
        let mut values: Vec<String> = fields.iter().map(|f| f.default.to_owned()).collect();
        let at = |k: &str| fields.iter().position(|f| f.key == k).unwrap();
        // Brutal speeds are hidden (and unchecked) until TCP Brutal is on.
        values[at("mux_brutal_up_mbps")] = String::new();
        assert!(problems(&fields, &values, &[])[at("mux_brutal_up_mbps")].is_none());
        values[at("mux_brutal")] = "true".into();
        assert_eq!(
            problems(&fields, &values, &[])[at("mux_brutal_up_mbps")].as_deref(),
            Some(validation::REQUIRED)
        );
        values[at("fragment_implementation")] = "custom".into();
        values[at("fragment_size")] = "10-1020".into();
        assert!(problems(&fields, &values, &[])[at("fragment_size")].is_some());
        values[at("fragment_size")] = "10-500".into();
        assert!(problems(&fields, &values, &[])[at("fragment_size")].is_none());
        assert!(warnings(&fields, &values)[at("fragment_size")].is_some());
        values[at("fragment_size")] = "0-0".into();
        assert_eq!(
            problems(&fields, &values, &[])[at("fragment_size")].as_deref(),
            Some("The largest fragment must be at least 1 byte, for example 10-100.")
        );
        values[at("quic_initial_packet_size")] = "1000".into();
        assert_eq!(
            problems(&fields, &values, &[])[at("quic_initial_packet_size")].as_deref(),
            Some("Must be 0 (the default) or from 1200 to 1452.")
        );
        // Blank positives store as 0.
        values[at("xray_mux_max_connections")] = String::new();
        let s = stored(&fields, &values);
        assert!(s.contains(&("xray_mux_max_connections", "0".into())));
    }

    #[test]
    fn routing_rules() {
        let fields = routing_fields();
        let mut values: Vec<String> = fields.iter().map(|f| f.default.to_owned()).collect();
        let at = |k: &str| fields.iter().position(|f| f.key == k).unwrap();
        assert!(problems(&fields, &values, &[]).iter().all(Option::is_none));
        values[at("core_box_underlying_dns")] = "tls://dns.google".into();
        assert_eq!(
            problems(&fields, &values, &[])[at("core_box_underlying_dns")].as_deref(),
            Some(
                "Use an IP address, for example 223.5.5.5 or tls://1.1.1.1: this server resolves the names of the others."
            )
        );
        values[at("remote_dns")] = "".into();
        assert_eq!(
            problems(&fields, &values, &[])[at("remote_dns")].as_deref(),
            Some("The DNS address is empty.")
        );
        values[at("dns_cache_capacity")] = "".into();
        values[at("route_auto_update_enable")] = "true".into();
        values[at("route_auto_update")] = "60".into();
        let s = stored(&fields, &values);
        assert!(s.contains(&("dns_cache_capacity", "65536".into())));
        assert!(s.contains(&("route_auto_update", "60".into())));
    }

    #[test]
    fn dns_object_and_predefined_answers() {
        let fields = routing_fields();
        let mut values: Vec<String> = fields.iter().map(|f| f.default.to_owned()).collect();
        let at = |k: &str| fields.iter().position(|f| f.key == k).unwrap();
        let problem = |values: &[String], k: &str| problems(&fields, values, &[])[at(k)].clone();
        let warning = |values: &[String], k: &str| warnings(&fields, values)[at(k)].clone();
        // `manageRoutesPredefinedError`, line by line, and the warning for a name that never matches.
        values[at("dns_predefined_rules")] =
            "127.0.0.1 localhost # loopback\n10.0.0.5\nnope nas.lan\n::1 a.lan ..".into();
        assert_eq!(
            problem(&values, "dns_predefined_rules").as_deref(),
            Some(
                "Line 2 (\"10.0.0.5\"): Add at least one host name after the address, for example 10.0.0.5 nas.lan. 2 more line(s) have problems."
            )
        );
        values[at("dns_predefined_rules")] = "10.0.0.5 nas.lan\n10.0.0.6 bad_name!".into();
        assert!(problem(&values, "dns_predefined_rules").is_none());
        assert!(
            warning(&values, "dns_predefined_rules")
                .unwrap()
                .starts_with("Line 2: \"bad_name!\" never matches: ")
        );
        values[at("dns_predefined_rules")] = "nope".into();
        values[at("dns_predefined_enable")] = "false".into();
        assert!(
            problem(&values, "dns_predefined_rules").is_none(),
            "off: not checked"
        );
        values[at("dns_predefined_enable")] = "true".into();
        values[at("dns_predefined_rules")] = " 10.0.0.5 nas.lan \n\n::1 v6.lan".into();
        let s = stored(&fields, &values);
        assert!(s.contains(&(
            "dns_predefined_rules",
            r#"["10.0.0.5 nas.lan","::1 v6.lan"]"#.into()
        )));
        // The DNS object: required while on, a non-empty object, kept as typed.
        values[at("use_dns_object")] = "true".into();
        assert_eq!(
            problem(&values, "use_dns_object").as_deref(),
            Some("It is on but empty: click Edit DNS Object to write one, or turn it off.")
        );
        values[at("dns_object")] = "{}".into();
        assert_eq!(
            problem(&values, "use_dns_object").as_deref(),
            Some("The object is empty: add at least its \"servers\", or turn it off.")
        );
        values[at("dns_object")] = "[1]".into();
        assert_eq!(
            problem(&values, "dns_object").as_deref(),
            Some("Must be a JSON object.")
        );
        values[at("dns_object")] = "{\"servers\": []}\n".into();
        values[at("remote_dns")] = "".into();
        assert!(
            problems(&fields, &values, &[]).iter().all(Option::is_none),
            "the simple DNS boxes are off"
        );
        let s = stored(&fields, &values);
        assert!(s.contains(&("dns_object", "{\"servers\": []}\n".into())));
        assert!(s.contains(&("use_dns_object", "true".into())));
    }

    #[test]
    fn integration_rules() {
        let fields = integration_fields();
        let mut values = load_defaults(&fields);
        let at = |k: &str| fields.iter().position(|f| f.key == k).unwrap();
        // Off ports show blank and stay as stored; turning the API on makes a key.
        assert_eq!(values[at("core_box_clash_api")], "");
        let before: std::collections::HashMap<_, _> =
            stored(&fields, &values).into_iter().collect();
        values[at("remote_api_enable")] = "true".into();
        let after: std::collections::HashMap<_, _> = stored(&fields, &values).into_iter().collect();
        assert_eq!(before["core_box_clash_api"], after["core_box_clash_api"]);
        assert!(throne_api::protocol::key_from_text(&after["remote_api_key"]).is_some());
        assert!(!after.contains_key("core_box_api_secret"));
        // The allow list only counts on the local network.
        values[at("remote_api_allow")] = "nonsense".into();
        assert!(problems(&fields, &values, &[])[at("remote_api_allow")].is_none());
        values[at("remote_api_lan")] = "true".into();
        assert_eq!(
            problems(&fields, &values, &[])[at("remote_api_allow")].as_deref(),
            Some("Enter an IP address or a range such as 192.168.1.0/24 or fd00::/8.")
        );
        values[at("remote_api_allow")] = "192.168.1.0/24, 10.0.0.5 fd00::/8".into();
        assert!(problems(&fields, &values, &[])[at("remote_api_allow")].is_none());
        // The Throne API's port against the saved mixed inbound.
        values[at("remote_api_port")] = "2080".into();
        assert_eq!(
            problems(&fields, &values, &[(2080, "Mixed inbound")])[at("remote_api_port")]
                .as_deref(),
            Some("Port 2080 is already used by: Mixed inbound. Choose a different port.")
        );
    }

    /// The values `load` gives an empty settings table.
    fn load_defaults(fields: &[Field]) -> Vec<String> {
        let dir = std::env::temp_dir().join(format!("throne-settings-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let db = throne_db::Database::open(&dir.join("t.db")).unwrap();
        let v = load(&db, fields);
        let _ = std::fs::remove_dir_all(&dir);
        v
    }

    #[test]
    fn exit_rules() {
        let fields = routing_fields();
        let mut values = load_defaults(&fields);
        let at = |k: &str| fields.iter().position(|f| f.key == k).unwrap();
        assert!(problems(&fields, &values, &[]).iter().all(Option::is_none));
        values[at("exit_through")] = "warp".into();
        assert_eq!(
            problems(&fields, &values, &[])[at("warp_ep")].as_deref(),
            Some("Required while WARP is on: click Generate WARP config, or fill it in.")
        );
        assert!(problems(&fields, &values, &[])[at("warp_masque_ep")].is_none());
        values[at("warp_ep")] = "162.159.192.1:2408".into();
        values[at("warp_ifc_addrs")] = "172.16.0.2, 2606:4700:110::1".into();
        // The Advanced keys are checked on the WARP buttons' row.
        assert_eq!(
            problems(&fields, &values, &[])[at("warp_buttons")].as_deref(),
            Some(
                "Private Key in Advanced: Required while WARP is on: click Generate WARP config, or fill it in."
            )
        );
        values[at("warp_private_key")] = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=".into();
        values[at("warp_public_key")] = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=".into();
        values[at("warp_reserved")] = "1, 2, 3".into();
        assert!(problems(&fields, &values, &[]).iter().all(Option::is_none));
        let s = stored(&fields, &values);
        assert!(s.contains(&(
            "warp_ifc_addrs",
            "[\"172.16.0.2/32\",\"2606:4700:110::1/128\"]".into()
        )));
        assert!(s.contains(&("warp_reserved", "[\"1\",\"2\",\"3\"]".into())));
        // Status rows are never stored.
        assert!(!s.iter().any(|(k, _)| *k == "warp_buttons"));
    }

    #[test]
    fn port_clash() {
        let fields = fields();
        let mut values: Vec<String> = fields.iter().map(|f| f.default.to_owned()).collect();
        let at = |k: &str| fields.iter().position(|f| f.key == k).unwrap();
        values[at("core_dns_in_port")] = "2080".into();
        let p = problems(&fields, &values, &[]);
        assert_eq!(
            p[at("inbound_socks_port")].as_deref(),
            Some("Port 2080 is already used by: DNS server. Choose a different port.")
        );
        values[at("disable_mixed_inbound")] = "true".into();
        assert!(problems(&fields, &values, &[])[at("inbound_socks_port")].is_none());
    }

    #[test]
    fn auto_update_sign_and_regex_list() {
        let fields = fields();
        let mut values: Vec<String> = fields.iter().map(|f| f.default.to_owned()).collect();
        let at = |k: &str| fields.iter().position(|f| f.key == k).unwrap();
        values[at("sub_auto_update")] = "60".into();
        values[at("log_exclude_regex")] = "foo|bar".into();
        let s = stored(&fields, &values);
        let get = |k| s.iter().find(|(key, _)| *key == k).unwrap().1.clone();
        assert_eq!(get("sub_auto_update"), "-60");
        assert_eq!(get("log_exclude_regex"), "[\"foo|bar\"]");
    }

    #[test]
    fn hotkeys_and_shortcuts() {
        let fields = integration_fields();
        let mut values: Vec<String> = fields.iter().map(|f| f.default.to_owned()).collect();
        let at = |key: &str| fields.iter().position(|f| f.key == key).unwrap();
        // The URL test of the selection keeps its mainwindow.ui default until changed.
        let url = at("shortcut:m22");
        assert!(
            fields[url].label.ends_with("URL test"),
            "{}",
            fields[url].label
        );
        values[url] = "Ctrl+Shift+S".into();
        values[at("hk_mw")] = "A".into();
        values[at("hk_tun")] = "F7".into();
        values[at("hk_startstop")] = "Ctrl+Shift+S".into();
        let problems = problems(&fields, &values, &[]);
        assert_eq!(
            problems[at("hk_mw")].as_deref(),
            Some(
                "\"A\" needs Ctrl, Alt or Meta, otherwise it would block typing in other applications."
            )
        );
        assert_eq!(problems[at("hk_tun")], None);
        assert_eq!(
            problems[at("hk_startstop")].as_deref(),
            Some("\"Ctrl+Shift+S\" is also assigned to \"Profile › Test › URL test\".")
        );
        values[at("hk_startstop")] = "Ctrl+Alt+T".into();
        values[url] = "Ctrl+Shift+U".into();
        let saved = stored(&fields, &values);
        let map: serde_json::Value =
            serde_json::from_str(&saved.iter().find(|(k, _)| *k == "shortcuts").unwrap().1)
                .unwrap();
        assert_eq!(map["m22"], "Ctrl+Shift+U");
        assert!(
            saved
                .iter()
                .any(|(k, v)| *k == "hk_startstop" && v == "Ctrl+Alt+T")
        );
        assert!(!saved.iter().any(|(k, _)| k.starts_with("shortcut:")));
    }

    #[test]
    fn custom_inbound() {
        let fields = fields();
        let mut values: Vec<String> = fields.iter().map(|f| f.default.to_owned()).collect();
        let at = fields
            .iter()
            .position(|f| f.key == "custom_inbound")
            .unwrap();
        assert_eq!(problems(&fields, &values, &[])[at], None);
        values[at] = String::new();
        assert_eq!(problems(&fields, &values, &[])[at], None);
        values[at] = "{\n  \"inbounds\": [1,]\n}".into();
        assert!(
            problems(&fields, &values, &[])[at]
                .as_deref()
                .is_some_and(|p| p.starts_with("Not valid JSON:") && p.contains("(line 2,"))
        );
        values[at] = "[]".into();
        assert_eq!(
            problems(&fields, &values, &[])[at].as_deref(),
            Some("Must be a JSON object.")
        );
    }
}
