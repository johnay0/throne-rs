//! Domain model shared by the database, config generator and UI.
//!
//! A profile's protocol settings ("bean") are stored exactly as Throne 1.4.5 stores them in
//! `profiles.outbound_json`: a sing-box outbound object whose `tag` is the profile name.
//! Keeping that shape lets throne-rs open an existing `throne.db` unchanged.

mod clash;
pub mod dnstunnel;
pub mod export;
pub mod import;
pub mod links;
mod links2;
mod singbox;
mod tls;
pub mod vpn;
mod wireguard;
pub mod xray;
pub use singbox::to_ace_host;

/// `Validation` rules other crates need (`src/global/Validation.cpp`).
pub mod validation {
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
}
pub mod route;
pub mod route_edit;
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
            "dnstt" | "masterdns" => crate::dnstunnel::display_address(&self.json),
            "openconnect" => crate::vpn::openconnect_display_address(&self.json),
            "custom" => {
                if self.str("subtype") == "outbound" {
                    let config: Map<String, Value> =
                        serde_json::from_str(self.str("config")).unwrap_or_default();
                    display(
                        config
                            .get("server")
                            .and_then(Value::as_str)
                            .unwrap_or_default(),
                        int(&config, "server_port"),
                    )
                } else {
                    String::new()
                }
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
}

impl Profile {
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
    pub pinned: Vec<i64>,
    pub custom_order: Vec<i64>,
    /// `GroupSortMethod`: 0 raw (subscription order) keeps no sort.
    pub sort_method: i64,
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
            pinned: Vec::new(),
            custom_order: Vec::new(),
            sort_method: 0,
        }
    }
}

impl Group {
    pub fn is_subscription(&self) -> bool {
        !self.url.is_empty()
    }
}
