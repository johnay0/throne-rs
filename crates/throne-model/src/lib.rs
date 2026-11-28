//! Domain model shared by the database, config generator and UI.
//!
//! A profile's protocol settings ("bean") are stored exactly as Throne 1.4.5 stores them in
//! `profiles.outbound_json`: a sing-box outbound object whose `tag` is the profile name.
//! Keeping that shape lets throne-rs open an existing `throne.db` unchanged.

pub mod links;
pub mod route;
pub mod settings;

use serde_json::{Map, Value};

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

    /// The profile type as stored in `profiles.type` (e.g. `shadowsocks`, `vless`).
    pub fn kind(&self) -> &str {
        self.str("type")
    }

    pub fn name(&self) -> &str {
        self.str("tag")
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
    pub fn address(&self) -> String {
        let host = self.server();
        if host.contains(':') {
            format!("[{host}]:{}", self.server_port())
        } else {
            format!("{host}:{}", self.server_port())
        }
    }
}

/// A row of the `profiles` table.
#[derive(Debug, Clone, PartialEq)]
pub struct Profile {
    /// -1 until the database assigns one.
    pub id: i64,
    pub gid: i64,
    pub outbound: Outbound,
    /// Milliseconds; 0 = untested, negative = failed (Throne's convention).
    pub latency: i64,
    pub dl_speed: String,
    pub ul_speed: String,
    pub test_country: String,
    pub ip_out: String,
    pub traffic_dl: i64,
    pub traffic_up: i64,
}

impl Profile {
    pub fn new(gid: i64, outbound: Outbound) -> Self {
        Self {
            id: -1,
            gid,
            outbound,
            latency: 0,
            dl_speed: String::new(),
            ul_speed: String::new(),
            test_country: String::new(),
            ip_out: String::new(),
            traffic_dl: 0,
            traffic_up: 0,
        }
    }

    pub fn name(&self) -> &str {
        self.outbound.name()
    }

    pub fn kind(&self) -> &str {
        self.outbound.kind()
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
        }
    }
}

impl Group {
    pub fn is_subscription(&self) -> bool {
        !self.url.is_empty()
    }
}
