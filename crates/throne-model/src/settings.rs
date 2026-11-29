//! The persisted settings the generator reads, with Throne 1.4.5's defaults
//! (`include/database/SettingsValues.h`) and its text encoding (`SettingsSchema::Parse`):
//! bools are `true`/`1`, ints parse like `QString::toInt` (0 when invalid), string lists are JSON arrays.
//!
//! Only the keys config generation needs are here so far; the full schema (~222 keys, scopes,
//! effects, ranges) is tracked in docs/PARITY.md.

use std::collections::HashMap;

/// `defaultTunPrivateRanges()`: loopback and broadcast are deliberately absent.
pub fn default_tun_private_ranges() -> Vec<String> {
    [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "224.0.0.0/4",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    ]
    .map(String::from)
    .to_vec()
}

/// `Mirrors::Mirrors`, the `ruleset_mirror` values.
pub mod mirrors {
    pub const GITHUB: i64 = 0;
    pub const CLOUDFLARE: i64 = 1;
    pub const GCORE: i64 = 2;
    pub const QUANTIL: i64 = 3;
    pub const FASTLY: i64 = 4;
    pub const CDN: i64 = 5;
}

#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    pub log_level: String,
    /// URL tests (`test_url` in the database).
    pub test_latency_url: String,
    /// A URL fetched directly (not through a proxy) to tell a local outage from a broken server.
    pub direct_test_url: String,
    pub url_test_timeout_ms: i64,
    pub test_concurrent: i64,

    // TLS presets (Preset Settings > TLS) and per-profile defaults.
    pub skip_cert: bool,
    /// `utlsFingerprint` in the database.
    pub utls_fingerprint: String,
    pub fragment_implementation: String,
    pub fragment_default_on: bool,
    pub fragment_size: String,
    pub fragment_sleep: String,
    pub tls_tricks_default_on: bool,
    pub tls_spoof: String,
    pub tls_spoof_method: String,
    pub tls_spoof_default_on: bool,

    // Multiplex preset.
    pub mux_protocol: String,
    pub mux_padding: bool,
    pub mux_mode: String,
    pub mux_concurrency: i64,
    pub mux_max_connections: i64,
    pub mux_min_streams: i64,
    pub mux_brutal: bool,
    pub mux_brutal_up_mbps: i64,
    pub mux_brutal_down_mbps: i64,
    pub mux_default_on: bool,

    // HTTP/2 & QUIC preset.
    pub h2_idle_timeout: String,
    pub h2_keep_alive_period: String,
    pub h2_stream_receive_window: String,
    pub h2_connection_receive_window: String,
    pub h2_max_concurrent_streams: i64,
    pub quic_initial_packet_size: i64,
    pub quic_disable_path_mtu_discovery: bool,
    pub enable_stats: bool,
    pub use_mozilla_certs: bool,
    pub kill_switch: bool,
    pub remember_id: i64,
    pub current_route_id: i64,

    // DNS
    pub remote_dns: String,
    pub remote_dns_disable_ipv6: bool,
    pub direct_dns: String,
    pub direct_dns_disable_ipv6: bool,
    pub dns_cache_capacity: i64,
    pub dns_disable_cache: bool,
    pub dns_disable_expire: bool,
    pub dns_persist_cache: bool,
    pub dns_reverse_mapping: bool,
    pub enable_dns_routing: bool,
    pub use_dns_object: bool,
    pub dns_object: String,
    pub dns_final_out: String,
    pub dns_optimistic: bool,
    pub dns_optimistic_timeout: String,
    pub dns_query_timeout: String,
    pub dns_use_hosts: bool,
    pub dns_predefined_enable: bool,
    pub dns_predefined_rules: Vec<String>,
    pub resolve_domain_strategy: String,
    pub default_domain_strategy: String,
    pub ruleset_mirror: i64,

    // Inbounds
    pub disable_mixed_inbound: bool,
    pub inbound_address: String,
    pub inbound_socks_port: i64,
    pub random_inbound_port: bool,
    pub custom_inbound: String,
    pub inbound_auth: bool,
    pub inbound_user: String,
    pub inbound_pass: String,

    pub adblock_enable: bool,

    // Tun
    pub fake_dns: bool,
    pub fakeip_disable_ipv6: bool,
    pub enable_tun_routing: bool,
    pub vpn_strict_route: bool,
    pub vpn_auto_redirect: bool,
    pub vpn_l3_bridge: bool,
    pub vpn_mtu: i64,
    pub disable_private_range_bypass: bool,
    pub vpn_private_ranges: Vec<String>,
    pub vpn_ipv6: bool,
    pub vpn_tun_ipv4_cidr: String,
    pub vpn_tun_ipv6_cidr: String,

    // NTP
    pub enable_ntp: bool,
    pub ntp_server_address: String,
    pub ntp_server_port: i64,
    pub ntp_interval: String,
    pub ntp_outbound: String,

    pub exit_through: String,

    // WARP identity (Routing Settings > Exit).
    pub warp_mode: String,
    pub warp_private_key: String,
    pub warp_public_key: String,
    pub warp_ifc_addrs: Vec<String>,
    pub warp_ep: String,
    pub warp_reserved: Vec<String>,
    pub warp_amnezia_packets: Vec<String>,
    pub warp_masque_private_key: String,
    pub warp_masque_peer_public_key: String,
    pub warp_masque_ep: String,
    pub warp_masque_ifc_addrs: Vec<String>,
    pub warp_masque_sni: String,
    /// 0 = HTTP/3 with fallback, 1 = HTTP/3 only, 2 = HTTP/2.
    pub warp_masque_http_mode: i64,

    // Core APIs
    pub core_box_clash_api: i64,
    pub core_box_clash_listen_addr: String,
    pub core_box_clash_api_secret: String,
    pub core_box_api_port: i64,
    pub core_box_api_secret: String,
    pub core_box_underlying_dns: String,
    pub core_dns_in_port: i64,
    pub core_dns_in_lan: bool,

    // Subscriptions and downloads (Basic Settings > Subscription, Security).
    pub net_use_proxy: bool,
    pub net_insecure: bool,
    /// Empty = `Throne/<version>`.
    pub user_agent: String,
    pub sub_tls_version: i64,
    pub sub_http_version: i64,
    /// Minutes; negative = off, keeping the last interval (sign-encoded, as 1.4.5).
    pub sub_auto_update: i64,
    pub sub_respect_server_interval: bool,
    pub sub_clear: bool,
    pub sub_show_change_popup: bool,
    pub sub_send_hwid: bool,
    pub sub_custom_hwid_params: String,

    // Xray (Basic Settings > Core, Preset Settings > Xray mux).
    pub xray_log_level: String,
    pub xray_mux_concurrency: i64,
    pub xray_mux_max_connections: i64,
    pub xray_mux_xudp_concurrency: i64,
    pub xray_mux_xudp_proxy_udp443: String,
    pub xray_mux_default_on: bool,
    pub xray_use_system_ca: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            log_level: "info".into(),
            test_latency_url: "http://cp.cloudflare.com/".into(),
            direct_test_url: String::new(),
            url_test_timeout_ms: 3000,
            test_concurrent: 10,
            skip_cert: false,
            utls_fingerprint: String::new(),
            fragment_implementation: "built-in".into(),
            fragment_default_on: false,
            fragment_size: "10-100".into(),
            fragment_sleep: "2-5".into(),
            tls_tricks_default_on: false,
            tls_spoof: String::new(),
            tls_spoof_method: String::new(),
            tls_spoof_default_on: false,
            mux_protocol: "smux".into(),
            mux_padding: false,
            mux_mode: "max_streams".into(),
            mux_concurrency: 8,
            mux_max_connections: 4,
            mux_min_streams: 4,
            mux_brutal: false,
            mux_brutal_up_mbps: 0,
            mux_brutal_down_mbps: 0,
            mux_default_on: false,
            h2_idle_timeout: String::new(),
            h2_keep_alive_period: String::new(),
            h2_stream_receive_window: String::new(),
            h2_connection_receive_window: String::new(),
            h2_max_concurrent_streams: 0,
            quic_initial_packet_size: 0,
            quic_disable_path_mtu_discovery: false,
            enable_stats: true,
            use_mozilla_certs: false,
            kill_switch: false,
            remember_id: -1,
            current_route_id: 1,
            remote_dns: "https://8.8.8.8/dns-query".into(),
            remote_dns_disable_ipv6: false,
            direct_dns: "localhost".into(),
            direct_dns_disable_ipv6: false,
            dns_cache_capacity: 65536,
            dns_disable_cache: false,
            dns_disable_expire: false,
            dns_persist_cache: false,
            dns_reverse_mapping: false,
            enable_dns_routing: true,
            use_dns_object: false,
            dns_object: String::new(),
            dns_final_out: "remote".into(),
            dns_optimistic: false,
            dns_optimistic_timeout: String::new(),
            dns_query_timeout: String::new(),
            dns_use_hosts: false,
            dns_predefined_enable: true,
            dns_predefined_rules: vec!["127.0.0.1 localhost".into()],
            resolve_domain_strategy: String::new(),
            default_domain_strategy: String::new(),
            ruleset_mirror: mirrors::CLOUDFLARE,
            disable_mixed_inbound: false,
            inbound_address: "127.0.0.1".into(),
            inbound_socks_port: 2080,
            random_inbound_port: false,
            custom_inbound: "{\"inbounds\": []}".into(),
            inbound_auth: false,
            inbound_user: String::new(),
            inbound_pass: String::new(),
            adblock_enable: false,
            fake_dns: false,
            fakeip_disable_ipv6: false,
            enable_tun_routing: false,
            // Throne defaults this to true on Windows 10 1507+, which every supported Windows is.
            vpn_strict_route: cfg!(windows),
            vpn_auto_redirect: true,
            vpn_l3_bridge: false,
            vpn_mtu: 1500,
            disable_private_range_bypass: false,
            vpn_private_ranges: default_tun_private_ranges(),
            vpn_ipv6: false,
            vpn_tun_ipv4_cidr: "172.19.0.1/24".into(),
            vpn_tun_ipv6_cidr: "fdfe:dcba:9876::1/96".into(),
            enable_ntp: false,
            ntp_server_address: String::new(),
            ntp_server_port: 0,
            ntp_interval: String::new(),
            ntp_outbound: "direct".into(),
            exit_through: "server".into(),
            warp_mode: "wireguard".into(),
            warp_private_key: String::new(),
            warp_public_key: String::new(),
            warp_ifc_addrs: Vec::new(),
            warp_ep: String::new(),
            warp_reserved: Vec::new(),
            warp_amnezia_packets: Vec::new(),
            warp_masque_private_key: String::new(),
            warp_masque_peer_public_key: String::new(),
            warp_masque_ep: String::new(),
            warp_masque_ifc_addrs: Vec::new(),
            warp_masque_sni: "consumer-masque.cloudflareclient.com".into(),
            warp_masque_http_mode: 0,
            core_box_clash_api: -9090,
            core_box_clash_listen_addr: "127.0.0.1".into(),
            core_box_clash_api_secret: String::new(),
            core_box_api_port: -9091,
            core_box_api_secret: String::new(),
            core_box_underlying_dns: String::new(),
            core_dns_in_port: 5533,
            core_dns_in_lan: false,
            net_use_proxy: false,
            net_insecure: false,
            user_agent: String::new(),
            sub_tls_version: 0,
            sub_http_version: 0,
            sub_auto_update: -30,
            sub_respect_server_interval: false,
            sub_clear: false,
            sub_show_change_popup: true,
            sub_send_hwid: false,
            sub_custom_hwid_params: String::new(),
            xray_log_level: "warning".into(),
            xray_mux_concurrency: 8,
            xray_mux_max_connections: 0,
            xray_mux_xudp_concurrency: 16,
            xray_mux_xudp_proxy_udp443: "reject".into(),
            xray_mux_default_on: false,
            xray_use_system_ca: false,
        }
    }
}

fn parse_bool(raw: &str) -> bool {
    raw == "true" || raw == "1"
}

/// `QString::toInt`: optional surrounding whitespace and sign, decimal digits, 0 on any error or overflow.
pub(crate) fn parse_int(raw: &str) -> i64 {
    raw.trim().parse::<i32>().map(i64::from).unwrap_or(0)
}

/// A JSON array of strings; anything else leaves the default in place, as Throne does.
fn parse_list(raw: &str) -> Option<Vec<String>> {
    let serde_json::Value::Array(items) = serde_json::from_str(raw).ok()? else {
        return None;
    };
    Some(
        items
            .iter()
            .map(|v| v.as_str().unwrap_or_default().to_owned())
            .collect(),
    )
}

impl Settings {
    /// Applies the raw `settings` rows the way `SettingsRepo::loadAllSettings` does.
    pub fn from_rows(rows: &HashMap<String, String>) -> Self {
        let mut s = Self::default();
        let get = |k: &str| rows.get(k).map(String::as_str);
        // Pre-1.14 DNS strategies: only ipv4_only survives, as the disable-IPv6 switch.
        if let Some(v) = get("direct_dns_strategy") {
            s.direct_dns_disable_ipv6 = v == "ipv4_only";
        }
        if let Some(v) = get("remote_dns_strategy") {
            s.remote_dns_disable_ipv6 = v == "ipv4_only";
        }
        // Before exit_through, WARP had a switch of its own.
        let legacy_warp = get("enable_warp").is_some_and(parse_bool);

        macro_rules! load {
            ($($kind:ident $field:ident),* $(,)?) => {$(
                if let Some(raw) = get(stringify!($field)) {
                    load!(@ $kind s.$field, raw);
                }
            )*};
            (@ bool $t:expr, $raw:expr) => { $t = parse_bool($raw) };
            (@ int $t:expr, $raw:expr) => { $t = parse_int($raw) };
            (@ str $t:expr, $raw:expr) => { $t = $raw.to_owned() };
            (@ list $t:expr, $raw:expr) => { if let Some(v) = parse_list($raw) { $t = v } };
        }
        load! {
            str log_level, str direct_test_url, int url_test_timeout_ms, int test_concurrent, bool enable_stats,
            bool skip_cert, str fragment_implementation, bool fragment_default_on, str fragment_size, str fragment_sleep,
            bool tls_tricks_default_on, str tls_spoof, str tls_spoof_method, bool tls_spoof_default_on,
            str mux_protocol, bool mux_padding, str mux_mode, int mux_concurrency, int mux_max_connections, int mux_min_streams,
            bool mux_brutal, int mux_brutal_up_mbps, int mux_brutal_down_mbps, bool mux_default_on,
            str h2_idle_timeout, str h2_keep_alive_period, str h2_stream_receive_window, str h2_connection_receive_window,
            int h2_max_concurrent_streams, int quic_initial_packet_size, bool quic_disable_path_mtu_discovery, bool use_mozilla_certs, bool kill_switch, int remember_id, int current_route_id,
            str remote_dns, bool remote_dns_disable_ipv6, str direct_dns, bool direct_dns_disable_ipv6,
            int dns_cache_capacity, bool dns_disable_cache, bool dns_disable_expire, bool dns_persist_cache,
            bool dns_reverse_mapping, bool enable_dns_routing, bool use_dns_object, str dns_object, str dns_final_out,
            bool dns_optimistic, str dns_optimistic_timeout, str dns_query_timeout, bool dns_use_hosts,
            bool dns_predefined_enable, list dns_predefined_rules, int ruleset_mirror,
            bool disable_mixed_inbound, str inbound_address, int inbound_socks_port, bool random_inbound_port,
            str custom_inbound, bool inbound_auth, str inbound_user, str inbound_pass, bool adblock_enable,
            bool fakeip_disable_ipv6, bool enable_tun_routing, bool vpn_strict_route,
            bool vpn_auto_redirect, bool vpn_l3_bridge, int vpn_mtu, bool disable_private_range_bypass,
            list vpn_private_ranges, bool vpn_ipv6, str vpn_tun_ipv4_cidr, str vpn_tun_ipv6_cidr,
            bool enable_ntp, str ntp_server_address, int ntp_server_port, str ntp_interval, str ntp_outbound,
            str exit_through, str warp_mode, str warp_private_key, str warp_public_key, list warp_ifc_addrs, str warp_ep,
            list warp_reserved, list warp_amnezia_packets, str warp_masque_private_key, str warp_masque_peer_public_key,
            str warp_masque_ep, list warp_masque_ifc_addrs, str warp_masque_sni, int warp_masque_http_mode,
            int core_box_clash_api, str core_box_clash_listen_addr, str core_box_clash_api_secret,
            int core_box_api_port, str core_box_api_secret, str core_box_underlying_dns,
            int core_dns_in_port, bool core_dns_in_lan,
            bool net_use_proxy, bool net_insecure, str user_agent, int sub_tls_version, int sub_http_version,
            int sub_auto_update, bool sub_respect_server_interval, bool sub_clear, bool sub_show_change_popup,
            bool sub_send_hwid, str sub_custom_hwid_params,
            str xray_log_level, int xray_mux_concurrency, int xray_mux_max_connections, int xray_mux_xudp_concurrency,
            str xray_mux_xudp_proxy_udp443, bool xray_mux_default_on, bool xray_use_system_ca,
        }
        // Members whose database key differs from their name (`SettingsSchema.cpp`).
        if let Some(v) = get("domain_strategy") {
            s.resolve_domain_strategy = v.to_owned();
        }
        if let Some(v) = get("outbound_domain_strategy") {
            s.default_domain_strategy = v.to_owned();
        }
        if let Some(v) = get("utlsFingerprint") {
            s.utls_fingerprint = v.to_owned();
        }
        if let Some(v) = get("test_url") {
            s.test_latency_url = v.to_owned();
        }
        if let Some(v) = get("fakedns") {
            s.fake_dns = parse_bool(v);
        }
        if get("exit_through").is_none() && legacy_warp {
            s.exit_through = "warp".into();
        }
        // An exit this version lacks reads as the selected profile.
        if s.exit_through != "warp" {
            s.exit_through = "server".into();
        }
        // Builds before 1.2.1 saved the translated interval label ("5 мин."), which the core rejects.
        if !is_valid_duration(&s.ntp_interval) {
            let minutes: String = s
                .ntp_interval
                .chars()
                .filter_map(|c| c.to_digit(10))
                .map(|d| char::from(b'0' + d as u8))
                .collect();
            s.ntp_interval = if minutes.is_empty() {
                "30m".into()
            } else {
                format!("{minutes}m")
            };
        }
        s
    }
}

/// `Validation::Duration` with the default rule: empty is fine, otherwise a non-negative Go duration
/// (units ns, us, µs, ms, s, m, h, d).
pub fn is_valid_duration(text: &str) -> bool {
    let t = text.trim();
    if t.is_empty() || t == "0" || t == "+0" {
        return true;
    }
    let mut rest = t.strip_prefix('+').unwrap_or(t);
    if rest.is_empty() || rest.starts_with('-') {
        return false;
    }
    while !rest.is_empty() {
        let num_len = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        let num = &rest[..num_len];
        if num.is_empty() || num == "." || num.matches('.').count() > 1 {
            return false;
        }
        rest = &rest[num_len..];
        let unit_len = rest
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(rest.len());
        if !matches!(
            &rest[..unit_len],
            "ns" | "us" | "µs" | "μs" | "ms" | "s" | "m" | "h" | "d"
        ) {
            return false;
        }
        rest = &rest[unit_len..];
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn parses_like_settings_schema() {
        let s = Settings::from_rows(&rows(&[
            ("enable_stats", "false"),
            ("dns_use_hosts", "1"),
            ("inbound_socks_port", "7890"),
            ("vpn_mtu", "junk"),
            ("vpn_private_ranges", "[\"10.0.0.0/8\"]"),
            ("dns_predefined_rules", "not json"),
            ("exit_through", "tor"),
            ("ntp_interval", "5 мин."),
        ]));
        assert!(!s.enable_stats && s.dns_use_hosts);
        assert_eq!((s.inbound_socks_port, s.vpn_mtu), (7890, 0));
        assert_eq!(s.vpn_private_ranges, ["10.0.0.0/8"]);
        assert_eq!(
            s.dns_predefined_rules,
            ["127.0.0.1 localhost"],
            "an unparsable list keeps the default"
        );
        assert_eq!(s.exit_through, "server");
        assert_eq!(s.ntp_interval, "5m");
    }

    #[test]
    fn keys_that_differ_from_member_names() {
        let s = Settings::from_rows(&rows(&[
            ("domain_strategy", "ipv4_only"),
            ("outbound_domain_strategy", "prefer_ipv6"),
            ("fakedns", "true"),
            ("fake_dns", "false"),
        ]));
        assert_eq!(
            (
                s.resolve_domain_strategy.as_str(),
                s.default_domain_strategy.as_str(),
                s.fake_dns
            ),
            ("ipv4_only", "prefer_ipv6", true)
        );
    }

    #[test]
    fn legacy_keys() {
        let s = Settings::from_rows(&rows(&[
            ("direct_dns_strategy", "ipv4_only"),
            ("enable_warp", "true"),
        ]));
        assert!(s.direct_dns_disable_ipv6);
        assert_eq!(s.exit_through, "warp");
    }

    #[test]
    fn durations() {
        for ok in ["", "0", "30m", "1h30m", "1.5s", "500ms", "2d"] {
            assert!(is_valid_duration(ok), "{ok}");
        }
        for bad in ["5", "-1s", "1x", "m", "1..2s"] {
            assert!(!is_valid_duration(bad), "{bad}");
        }
    }
}
