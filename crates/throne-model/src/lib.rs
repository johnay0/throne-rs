//! Domain model shared by the database, config generator and UI.
//!
//! A profile's protocol settings ("bean") are stored exactly as Throne 1.4.5 stores them in
//! `profiles.outbound_json`: a sing-box outbound object whose `tag` is the profile name.
//! Keeping that shape lets throne-rs open an existing `throne.db` unchanged.

pub mod autoselector;
mod clash;
pub mod country;
pub(crate) mod custom;
pub mod diag;
pub mod dnstunnel;
pub mod endpoint;
pub mod export;
pub mod group_order;
pub mod import;
pub mod links;
mod links2;
pub mod qtjson;
mod singbox;
pub(crate) mod tailscale;
mod tls;
pub mod vpn;
pub mod vpn_auth;
mod wireguard;
pub mod xray;
pub use singbox::to_ace_host;

/// `Validation` rules other crates need (`src/global/Validation.cpp`).
pub mod validation {
    /// `Validation::Regex`: why a pattern is not a valid (Qt PCRE) regular expression.
    pub fn regex(pattern: &str) -> Option<String> {
        crate::route_edit::regex::regex(pattern)
    }

    /// `QRegularExpression::errorString()` and `patternErrorOffset()` of the trimmed pattern (UTF-16 units).
    pub fn regex_error(pattern: &str) -> Option<(String, usize)> {
        crate::route_edit::regex::regex_error(pattern)
    }

    /// `Validation::Host` on a non-empty value: the problem, if any.
    pub fn host_problem(text: &str) -> Option<&'static str> {
        crate::singbox::host_problem(text)
    }
    /// `Validation::Cidr`.
    pub fn cidr_ok(text: &str) -> bool {
        crate::singbox::cidr_ok(text)
    }
    pub fn is_ipv4(text: &str) -> bool {
        crate::singbox::is_ipv4(text)
    }
    /// An IPv6 address, a zone allowed.
    pub fn is_ipv6(text: &str) -> bool {
        crate::singbox::is_ipv6(text)
    }

    /// `Validation::Required`.
    pub const REQUIRED: &str = "This field is required.";

    /// `Validation::IntOrRange(text, min, max)`: empty allowed, no reversed ranges.
    pub fn int_or_range(text: &str, min: i64, max: i64) -> Option<String> {
        crate::diag::rules::int_or_range(text, min, max, crate::diag::rules::Empty::Allowed, false)
    }

    /// `Validation::Duration(text)` with the default rule.
    pub fn duration(text: &str) -> Option<String> {
        crate::diag::rules::duration(text)
    }

    /// `Validation::MemoryBytes(text, allow_bare_integer)`, empty allowed.
    pub fn memory_bytes(text: &str, allow_bare_integer: bool) -> Option<String> {
        crate::diag::rules::memory_bytes(
            text,
            allow_bare_integer,
            crate::diag::rules::Empty::Allowed,
        )
    }

    /// `Validation::Host(text)`, empty allowed.
    pub fn host(text: &str) -> Option<String> {
        crate::diag::rules::host(text, crate::diag::rules::Empty::Allowed)
    }

    /// `Validation::HostPort(text, port_required)`, empty allowed.
    pub fn host_port(text: &str, port_required: bool) -> Option<String> {
        crate::diag::rules::host_port(text, port_required, crate::diag::rules::Empty::Allowed)
    }

    /// `Validation::Base64Key(text, bytes, url_alphabet, padded)`, empty allowed.
    pub fn base64_key(text: &str, bytes: usize, url: bool, padded: bool) -> Option<String> {
        crate::diag::rules::base64_key(text, bytes, url, padded, crate::diag::rules::Empty::Allowed)
    }

    /// `Validation::OneOf(text, allowed)`.
    pub fn one_of(text: &str, allowed: &[&str]) -> Option<String> {
        crate::diag::rules::one_of(text, allowed)
    }

    /// `validationUrlPort`: the port text of `scheme://[user@]host:port/…`, empty when none.
    fn url_port(t: &str) -> &str {
        let Some(sep) = t.find("://") else { return "" };
        let scheme = &t[..sep];
        let first = scheme.chars().next();
        if !first.is_some_and(|c| c.is_ascii_alphabetic())
            || !scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        {
            return "";
        }
        let rest = &t[sep + 3..];
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let host = &rest[..end];
        let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
        if let Some(bracketed) = host.strip_prefix('[') {
            return match bracketed.find(']') {
                Some(close) if bracketed[close + 1..].starts_with(':') => &bracketed[close + 2..],
                _ => "",
            };
        }
        host.rsplit_once(':').map_or("", |(_, p)| p)
    }

    /// `Validation::Url(text, schemes, empty)`: the problem, if any.
    pub fn url(text: &str, schemes: &[&str], required: bool) -> Option<String> {
        let t = text.trim();
        if t.is_empty() {
            return required.then(|| REQUIRED.to_owned());
        }
        if t.chars().any(char::is_whitespace) {
            return Some("Must not contain spaces.".into());
        }
        // QUrl keeps the scheme of a URL it cannot otherwise parse.
        let scheme = t
            .split_once(':')
            .map(|(s, _)| s)
            .filter(|s| {
                s.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                    && s.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
            })
            .unwrap_or("");
        if !schemes.is_empty() && !schemes.iter().any(|s| s.eq_ignore_ascii_case(scheme)) {
            let shown: Vec<String> = schemes
                .iter()
                .map(|s| format!("{}://", s.to_lowercase()))
                .collect();
            let list = match shown.as_slice() {
                [one] => one.clone(),
                [init @ .., last] => format!("{} or {last}", init.join(", ")),
                [] => String::new(),
            };
            return Some(format!("Must be a URL starting with {list}."));
        }
        let port = url_port(t);
        if !port.is_empty() && !port.parse::<i64>().is_ok_and(|p| (1..=65535).contains(&p)) {
            return Some("Must be a port number from 1 to 65535.".into());
        }
        match url::Url::parse(t).ok() {
            Some(u) if u.host_str().is_some_and(|h| !h.is_empty()) => None,
            _ => Some("Not a valid URL.".into()),
        }
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn url_texts() {
            let web = ["http", "https", "file"];
            assert_eq!(
                super::url(" ", &web, true).as_deref(),
                Some(super::REQUIRED)
            );
            assert_eq!(super::url("", &web, false), None);
            assert_eq!(
                super::url("https://a b", &web, true).as_deref(),
                Some("Must not contain spaces.")
            );
            assert_eq!(
                super::url("example.com/sub", &web, true).as_deref(),
                Some("Must be a URL starting with http://, https:// or file://.")
            );
            assert_eq!(
                super::url("ftp://x", &["https"], true).as_deref(),
                Some("Must be a URL starting with https://.")
            );
            assert_eq!(
                super::url("https://x.com:70000/a", &web, true).as_deref(),
                Some("Must be a port number from 1 to 65535.")
            );
            assert_eq!(super::url("https://[::1]:443/a", &web, true), None);
            assert_eq!(
                super::url("https://sub.example.com/x?y=1", &web, true),
                None
            );
        }
    }
}
pub mod otp;
pub mod route;
pub mod route_edit;
pub mod route_remote;
pub mod route_share;
pub mod scanner;
pub mod security;
pub mod setting_scopes;
pub mod settings;
pub mod subscription;

use serde_json::{Map, Value};

pub use export::{export_json_link, export_link};
pub use links::{LinkError, parse_link, parse_subscription};
pub use route::{RouteDns, RouteProfile, RouteRule};
pub use settings::Settings;

/// The protocol bean of a profile, in sing-box outbound shape.
#[derive(Debug, Clone, PartialEq)]
pub struct Outbound {
    json: Map<String, Value>,
}

impl Outbound {
    pub fn from_json(json: Map<String, Value>) -> Self {
        Self { json }
    }

    pub fn new(kind: &str) -> Self {
        let mut json = Map::new();
        json.insert("type".into(), kind.into());
        Self { json }
    }

    /// The bean's own type (`hysteria2`, `vless`, …); empty for beans stored in another format (xrayvless).
    pub fn kind(&self) -> &str {
        self.str("type")
    }

    /// The profile name: `tag`, or `name` for beans that store it there (chain).
    pub fn name(&self) -> &str {
        match self.json.get("tag").and_then(Value::as_str) {
            Some(tag) => tag,
            None => self.str("name"),
        }
    }

    pub fn server(&self) -> &str {
        self.str("server")
    }

    pub fn server_port(&self) -> u16 {
        self.json
            .get("server_port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(0)
    }

    pub fn str(&self, key: &str) -> &str {
        self.json
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
    }

    pub fn json(&self) -> &Map<String, Value> {
        &self.json
    }

    /// Raw access for values that must be stored even when empty.
    pub fn json_mut(&mut self) -> &mut Map<String, Value> {
        &mut self.json
    }

    pub fn into_json(self) -> Map<String, Value> {
        self.json
    }

    /// Sets a key, dropping empty strings, empty objects/arrays and nulls the way the C++ exporters do.
    pub fn set(&mut self, key: &str, value: impl Into<Value>) {
        let value = value.into();
        let empty = match &value {
            Value::Null => true,
            Value::String(s) => s.is_empty(),
            Value::Object(o) => o.is_empty(),
            Value::Array(a) => a.is_empty(),
            _ => false,
        };
        if empty {
            self.json.remove(key);
        } else {
            self.json.insert(key.to_owned(), value);
        }
    }

    pub fn set_name(&mut self, name: &str) {
        self.set("tag", name);
    }

    /// `GetAddress`: the server host (a WireGuard peer's, a Tailscale control URL, a custom outbound's).
    pub fn get_address(&self) -> String {
        let str_of = |o: &Map<String, Value>, k: &str| {
            o.get(k)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        match self.kind() {
            "wireguard" => self
                .json
                .get("peers")
                .and_then(Value::as_array)
                .and_then(|p| p.first())
                .and_then(Value::as_object)
                .map(|p| str_of(p, "address"))
                .unwrap_or_default(),
            "tailscale" => str_of(&self.json, "control_url"),
            // Only a plain custom outbound has a server of its own to rewrite.
            "custom" => String::new(),
            _ => str_of(&self.json, "server"),
        }
    }

    /// `SetAddress`: the field `get_address` reads.
    pub fn set_address(&mut self, address: &str) {
        match self.kind() {
            "wireguard" => {
                if let Some(peer) = self
                    .json
                    .get_mut("peers")
                    .and_then(Value::as_array_mut)
                    .and_then(|p| p.first_mut())
                    .and_then(Value::as_object_mut)
                {
                    peer.insert("address".into(), address.into());
                }
            }
            "tailscale" => self.set("control_url", address),
            "custom" => {}
            _ => self.set("server", address),
        }
    }

    /// `host:port`, bracketing IPv6 literals.
    /// `DisplayAddress()`: `host:port` (IPv6 in brackets), empty without either; per type where 1.4.5 overrides it.
    pub fn address(&self) -> String {
        fn display(host: &str, port: i64) -> String {
            if host.is_empty() && port == 0 {
                return String::new();
            }
            let unwrapped = host.trim_start_matches('[').trim_end_matches(']');
            if unwrapped.parse::<std::net::Ipv6Addr>().is_ok() {
                format!("[{unwrapped}]:{port}")
            } else {
                format!("{host}:{port}")
            }
        }
        let int = |o: &Map<String, Value>, k: &str| o.get(k).and_then(Value::as_i64).unwrap_or(0);
        match self.kind() {
            "wireguard" => {
                let peer = self
                    .json
                    .get("peers")
                    .and_then(Value::as_array)
                    .and_then(|p| p.first())
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                display(
                    peer.get("address")
                        .and_then(Value::as_str)
                        .unwrap_or_default(),
                    int(&peer, "port"),
                )
            }
            "tailscale" => match self.json.get("control_url").and_then(Value::as_str) {
                Some(url) => url.to_owned(),
                None => "https://controlplane.tailscale.com".to_owned(),
            },
            "chain" => String::new(),
            // `direct::DisplayAddress`: the bound interface or address, else "Empty".
            "direct" => {
                let (nic, addr4, addr6) = (
                    self.str("bind_interface"),
                    self.str("inet4_bind_address"),
                    self.str("inet6_bind_address"),
                );
                if !nic.is_empty() {
                    format!("Bind NIC: {nic}")
                } else if !addr4.is_empty() {
                    format!("Bind Addr4: {addr4}")
                } else if !addr6.is_empty() {
                    format!("Bind Addr6{addr6}")
                } else {
                    "Empty".into()
                }
            }
            "dnstt" | "masterdns" => crate::dnstunnel::display_address(&self.json),
            "openconnect" => crate::vpn::openconnect_display_address(&self.json),
            "custom" => match self.str("subtype") {
                "outbound" => {
                    let config: Map<String, Value> =
                        serde_json::from_str(self.str("config")).unwrap_or_default();
                    display(
                        config
                            .get("server")
                            .and_then(Value::as_str)
                            .unwrap_or_default(),
                        int(&config, "server_port"),
                    )
                }
                "xrayoutbound" => match crate::custom::xray_peer_address(self.str("config")) {
                    Some((host, port)) => display(&host, port),
                    None => String::new(),
                },
                _ => String::new(),
            },
            _ if crate::xray::is_xray_bean(&self.json) => {
                let v = crate::xray::XrayVless::load(&self.json);
                display(&v.server, v.server_port)
            }
            _ => display(self.server(), i64::from(self.server_port())),
        }
    }
}

/// A row of the `profiles` table.
#[derive(Debug, Clone, PartialEq)]
pub struct Profile {
    /// -1 until the database assigns one.
    pub id: i64,
    pub gid: i64,
    /// `profiles.type`: the protocol registry id (`hysteria` holds both Hysteria versions).
    pub profile_type: String,
    pub outbound: Outbound,
    /// Milliseconds; 0 = untested, negative = failed (Throne's convention).
    pub latency: i64,
    /// Epoch seconds of the latency result; 0 when never measured.
    pub latency_at: i64,
    pub dl_speed: String,
    pub ul_speed: String,
    pub test_country: String,
    pub ip_out: String,
    pub traffic_dl: i64,
    pub traffic_up: i64,
    /// `service_checks`: the last service check's result as compact JSON (`ServiceChecks::ResultJson`).
    pub service_checks: String,
    /// `endpoint_json`: where the server address comes from when the config is built.
    pub endpoint: endpoint::EndpointSource,
}

impl Profile {
    /// `DisplayLatency` (English; the window translates it).
    pub fn display_latency(&self) -> String {
        match self.latency {
            -2 => "Connect OK".into(),
            l if l < 0 => "Unavailable".into(),
            0 => String::new(),
            l => format!("{l} ms"),
        }
    }

    /// `DisplayExitIP`: flag, then address, behind a left-to-right override.
    pub fn display_exit_ip(&self) -> String {
        let mut out = String::new();
        if !self.test_country.is_empty() {
            out = country::code_to_flag(&self.test_country);
        }
        if !self.ip_out.is_empty() {
            if !out.is_empty() {
                out.push(' ');
            }
            out += &self.ip_out;
        }
        if out.is_empty() {
            out
        } else {
            format!("\u{202D}{out}")
        }
    }

    /// `DisplaySpeed`: "↓dl ↑ul".
    pub fn display_speed(&self) -> String {
        let mut out = String::new();
        if !self.dl_speed.is_empty() {
            out = format!("↓{}", self.dl_speed);
        }
        if !self.ul_speed.is_empty() {
            if !out.is_empty() {
                out.push(' ');
            }
            out += &format!("↑{}", self.ul_speed);
        }
        out
    }

    /// `DisplayTestResult`: latency, exit IP and speed, space-separated.
    pub fn display_test_result(&self) -> String {
        [
            self.display_latency(),
            self.display_exit_ip(),
            self.display_speed(),
        ]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
    }

    pub fn new(gid: i64, outbound: Outbound) -> Self {
        Self {
            id: -1,
            gid,
            profile_type: if xray::is_xray_bean(outbound.json()) {
                "xrayvless".to_owned()
            } else {
                registry_id(outbound.kind()).to_owned()
            },
            outbound,
            latency: 0,
            latency_at: 0,
            dl_speed: String::new(),
            ul_speed: String::new(),
            test_country: String::new(),
            ip_out: String::new(),
            traffic_dl: 0,
            traffic_up: 0,
            service_checks: String::new(),
            endpoint: endpoint::EndpointSource::default(),
        }
    }

    pub fn name(&self) -> &str {
        self.outbound.name()
    }

    /// `profiles.type`.
    pub fn kind(&self) -> &str {
        &self.profile_type
    }
}

/// The protocol registry id a bean type is stored under (`Protocols.cpp`: hysteria2 is an alias of hysteria).
pub fn registry_id(bean_type: &str) -> &str {
    match bean_type {
        "hysteria2" => "hysteria",
        other => other,
    }
}

/// A row of the `groups` table (the columns the app uses so far; the DB layer leaves the rest untouched).
#[derive(Debug, Clone, PartialEq)]
pub struct Group {
    pub id: i64,
    pub name: String,
    /// Subscription URL; empty for a plain group.
    pub url: String,
    pub archive: bool,
    /// Profile ids in display order (`profiles_json`).
    pub profile_order: Vec<i64>,
    /// The group's routing profile, -1 for the global one (`ResolveRouteId`).
    pub route_id: i64,
    /// Proxies chained in front of / behind every profile of the group; -1 for none.
    pub front_proxy_id: i64,
    pub landing_proxy_id: i64,
    /// Legacy raw Subscription-UserInfo header, cleared by every refresh.
    pub info: String,
    pub sub_info: subscription::SubUserInfo,
    pub sub_options: subscription::SubscriptionOptions,
    /// Epoch seconds of the last successful refresh.
    pub sub_last_update: i64,
    pub skip_auto_update: bool,
    pub import_sub_route: bool,
    /// Remove the profiles a URL test finds unavailable (`auto_clear_unavailable`).
    pub auto_clear_unavailable: bool,
    /// Shown first, in this order, whatever the sort (`pinned_json`); see [`group_order`].
    pub pinned: Vec<i64>,
    /// The manual arrangement of the members (`custom_order_json`), saved when a kept sort starts.
    pub custom_order: Vec<i64>,
    /// `GroupSortMethod` (`sort_method`): 0 raw keeps no sort; read it through [`Group::sort_method`].
    pub sort_method: i64,
    /// `sort_descending`; false whenever the method is Raw.
    pub sort_descending: bool,
    /// `testBy` (`test_sort_by`): what a test-result sort reads.
    pub test_sort_by: i64,
    /// `trafficBy` (`traffic_sort_by`).
    pub traffic_sort_by: i64,
    /// `typeBy` (`type_sort_by`).
    pub type_sort_by: i64,
    /// `endpoint_json`: the address the group's profiles dial while they inherit it.
    pub endpoint: endpoint::EndpointSource,
}

impl Group {
    /// The kept sort (`GroupSortAction::method`).
    pub fn sort_method(&self) -> group_order::SortMethod {
        group_order::SortMethod::from_i64(self.sort_method)
    }
}

impl Default for Group {
    fn default() -> Self {
        Self {
            id: -1,
            name: String::new(),
            url: String::new(),
            archive: false,
            profile_order: Vec::new(),
            route_id: -1,
            front_proxy_id: -1,
            landing_proxy_id: -1,
            info: String::new(),
            sub_info: subscription::SubUserInfo::default(),
            sub_options: subscription::SubscriptionOptions::default(),
            sub_last_update: 0,
            skip_auto_update: false,
            import_sub_route: false,
            auto_clear_unavailable: false,
            pinned: Vec::new(),
            custom_order: Vec::new(),
            sort_method: 0,
            sort_descending: false,
            test_sort_by: 0,
            traffic_sort_by: 0,
            type_sort_by: 0,
            endpoint: endpoint::EndpointSource::default(),
        }
    }
}

impl Group {
    pub fn is_subscription(&self) -> bool {
        !self.url.is_empty()
    }
}

#[cfg(test)]
mod display_tests {
    #[test]
    fn test_results() {
        let mut p = super::Profile::new(1, super::Outbound::new("socks"));
        assert_eq!(p.display_test_result(), "");
        p.latency = 120;
        p.test_country = "DE".into();
        p.ip_out = "203.0.113.5".into();
        p.dl_speed = "12 Mbps".into();
        assert_eq!(
            p.display_test_result(),
            "120 ms \u{202D}\u{1F1E9}\u{1F1EA} 203.0.113.5 ↓12 Mbps"
        );
        p.latency = -2;
        assert_eq!(p.display_latency(), "Connect OK");
        p.latency = -3;
        assert_eq!(p.display_latency(), "Unavailable");
        let mut direct = super::Outbound::new("direct");
        assert_eq!(direct.address(), "Empty");
        direct.set("inet6_bind_address", "::1");
        assert_eq!(direct.address(), "Bind Addr6::1");
        direct.set("bind_interface", "eth0");
        assert_eq!(direct.address(), "Bind NIC: eth0");
    }
}
