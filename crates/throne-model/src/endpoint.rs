//! Endpoint sources (`include/database/entities/EndpointSource.h`, `include/configs/EndpointOverride.h` and
//! their part of `src/configs/generate_profiles.cpp`): a group or a profile can make profiles dial a fixed
//! address, or the best entry of an IP list, instead of their own server. The original domain stays the
//! SNI / Host.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value};

use crate::xray::{XrayVless, is_xray_bean};
use crate::{Outbound, Profile};

type Obj = Map<String, Value>;

/// `EndpointSource::Mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EndpointMode {
    /// A profile follows its group; on a group it changes nothing.
    #[default]
    Inherit,
    Own,
    Address,
    IpList,
}

/// `EndpointSource`: where a profile's server address comes from when its config is built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointSource {
    pub mode: EndpointMode,
    /// `Mode::Address` only (groups); a host without a port.
    pub address: String,
    /// `Mode::IpList` only.
    pub ip_list_id: i64,
}

impl Default for EndpointSource {
    fn default() -> Self {
        Self {
            mode: EndpointMode::Inherit,
            address: String::new(),
            ip_list_id: -1,
        }
    }
}

impl EndpointSource {
    pub fn own() -> Self {
        Self {
            mode: EndpointMode::Own,
            ..Self::default()
        }
    }

    pub fn fixed(address: &str) -> Self {
        Self {
            mode: EndpointMode::Address,
            address: address.to_owned(),
            ..Self::default()
        }
    }

    pub fn ip_list(id: i64) -> Self {
        Self {
            mode: EndpointMode::IpList,
            ip_list_id: id,
            ..Self::default()
        }
    }

    /// `EndpointSource::ToJson`.
    pub fn to_json(&self) -> Obj {
        let mut o = Obj::new();
        match self.mode {
            EndpointMode::Inherit => {}
            EndpointMode::Own => {
                o.insert("mode".into(), "own".into());
            }
            EndpointMode::Address => {
                o.insert("mode".into(), "address".into());
                o.insert("address".into(), self.address.clone().into());
            }
            EndpointMode::IpList => {
                o.insert("mode".into(), "list".into());
                o.insert("list".into(), self.ip_list_id.into());
            }
        }
        o
    }

    /// The stored `endpoint_json` column (`QJsonDocument::Compact`).
    pub fn to_json_text(&self) -> String {
        Value::Object(self.to_json()).to_string()
    }

    /// `EndpointSource::FromJson`: an unknown mode, an empty address or a negative list id inherit.
    pub fn from_json(json: &Value) -> Self {
        let mut source = Self::default();
        let text = |k: &str| json.get(k).and_then(Value::as_str).unwrap_or_default();
        match text("mode") {
            "own" => source.mode = EndpointMode::Own,
            "address" => {
                source.address = text("address").trim().to_owned();
                if !source.address.is_empty() {
                    source.mode = EndpointMode::Address;
                }
            }
            "list" => {
                // `QJsonValue::toInt(-1)`: only a whole number in int range counts.
                source.ip_list_id = json
                    .get("list")
                    .and_then(Value::as_f64)
                    .filter(|f| {
                        f.fract() == 0.0 && *f >= f64::from(i32::MIN) && *f <= f64::from(i32::MAX)
                    })
                    .map_or(-1, |f| f as i64);
                if source.ip_list_id >= 0 {
                    source.mode = EndpointMode::IpList;
                }
            }
            _ => {}
        }
        source
    }

    /// The `endpoint_json` column as `FromJson` reads it; anything but an object inherits.
    pub fn from_json_text(text: &str) -> Self {
        match serde_json::from_str::<Value>(text) {
            Ok(v @ Value::Object(_)) => Self::from_json(&v),
            _ => Self::default(),
        }
    }
}

/// `GenerateServerless`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Serverless {
    None,
    Missing,
    NoServer,
    Realm,
}

/// `Protocols::Serverless`: the registry ids without a single server of their own.
const SERVERLESS: &[&str] = &[
    "autoselector",
    "tailscale",
    "dnstt",
    "masterdns",
    "direct",
    "custom",
    "extracore",
    "chain",
];

fn registry_type(profile: &Profile) -> &str {
    if profile.profile_type.is_empty() {
        crate::registry_id(profile.outbound.kind())
    } else {
        &profile.profile_type
    }
}

/// `generateServerlessReason`.
pub fn serverless_reason(profile: Option<&Profile>) -> Serverless {
    let Some(profile) = profile else {
        return Serverless::Missing;
    };
    if SERVERLESS.contains(&registry_type(profile)) {
        return Serverless::NoServer;
    }
    let o = &profile.outbound;
    if o.kind() == "hysteria2" && o.json().get("realm").is_some_and(Value::is_object) {
        return Serverless::Realm;
    }
    Serverless::None
}

/// `EndpointOverrideBlocker`: why the profile has no single server address an endpoint source could
/// replace; empty when it has one.
pub fn override_blocker(profile: Option<&Profile>) -> String {
    match serverless_reason(profile) {
        Serverless::Missing => tr("The profile no longer exists"),
        Serverless::NoServer => tr("%1 profiles have no single server address to replace")
            .replace("%1", profile.map(registry_type).unwrap_or_default()),
        Serverless::Realm => tr("Hysteria2 realm profiles have no fixed server address to replace"),
        Serverless::None => String::new(),
    }
}

/// Text translated where the window shows it (throne-rs passes English through).
fn tr(s: &str) -> String {
    s.to_owned()
}

/// `IsIpAddress`: what `QHostAddress` reads as an IPv4 or IPv6 address.
fn is_ip_address(text: &str) -> bool {
    crate::security::qt_host_address(text).is_some()
}

/// `UnwrapIPV6Host`: every bracket removed.
fn unwrap_ipv6_host(text: &str) -> String {
    text.replace(['[', ']'], "")
}

/// `::DisplayAddress(host, port)`: `host:port`, an IPv6 address in brackets; empty without either.
pub fn display_address(host: &str, port: i64) -> String {
    if host.is_empty() && port == 0 {
        return String::new();
    }
    let unwrapped = unwrap_ipv6_host(host);
    if crate::security::qt_host_address(host).is_some_and(|ip| ip.is_ipv6()) {
        format!("[{unwrapped}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn str_of<'a>(o: &'a Obj, key: &str) -> &'a str {
    o.get(key).and_then(Value::as_str).unwrap_or_default()
}

/// `HasTLS()` of the sing-box beans: their `tls` object is the one `GetTLS()` hands out.
const TLS_TYPES: &[&str] = &[
    "anytls",
    "http",
    "hysteria",
    "hysteria2",
    "masque",
    "naive",
    "shadowtls",
    "trojan",
    "trusttunnel",
    "tuic",
    "vless",
    "vmess",
];

/// `HasTransport()`.
const TRANSPORT_TYPES: &[&str] = &["trojan", "vless", "vmess"];

/// Sets `tls.server_name` when it is empty (the TLS object made when there is none, as a parsed bean has one).
fn keep_server_name(bean: &mut Obj, original: &str) {
    let tls = bean
        .entry("tls")
        .or_insert_with(|| Value::Object(Obj::new()));
    if !tls.is_object() {
        *tls = Value::Object(Obj::new());
    }
    let tls = tls.as_object_mut().expect("an object");
    if str_of(tls, "server_name").is_empty() {
        tls.insert("server_name".into(), original.into());
    }
}

/// `Transport::ParseFromJson`'s type and host: `websocket` reads as ws, a host list is joined, and a
/// WebSocket `Host` header is the host.
fn transport_host(t: &Obj) -> (String, String) {
    let kind = str_of(t, "type").trim().to_lowercase();
    let kind = if kind == "websocket" {
        "ws".to_owned()
    } else {
        kind
    };
    let mut host = match t.get("host") {
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| v.as_str().unwrap_or_default())
            .collect::<Vec<_>>()
            .join(","),
        Some(v) => v.as_str().unwrap_or_default().to_owned(),
        None => String::new(),
    };
    if kind == "ws"
        && let Some(Value::Object(headers)) = t.get("headers")
    {
        match headers.get("Host") {
            Some(Value::String(h)) => host = h.clone(),
            Some(Value::Array(a)) => {
                if let Some(h) = a.iter().find_map(Value::as_str) {
                    host = h.to_owned();
                }
            }
            _ => {}
        }
    }
    (kind, host)
}

/// The first `peers` entry of a WireGuard bean, made when there is none (1.4.5's bean always has a peer).
fn first_peer_mut(bean: &mut Obj) -> &mut Obj {
    let peers = bean
        .entry("peers")
        .or_insert_with(|| Value::Array(Vec::new()));
    if !peers.is_array() {
        *peers = Value::Array(Vec::new());
    }
    let list = peers.as_array_mut().expect("an array");
    if !list.first().is_some_and(Value::is_object) {
        if list.is_empty() {
            list.push(Value::Object(Obj::new()));
        } else {
            list[0] = Value::Object(Obj::new());
        }
    }
    list[0].as_object_mut().expect("an object")
}

/// `CloneProfileWithServer` for an Xray bean: the stream's SNI and hosts keep the original domain.
fn clone_xray(outbound: &Outbound, address: &str, port: i64) -> Outbound {
    let mut v = XrayVless::load(outbound.json());
    let original = unwrap_ipv6_host(v.server.trim());
    if !original.is_empty() && !is_ip_address(&original) {
        let s = &mut v.stream;
        if s.security == "tls" && s.tls.server_name.is_empty() {
            s.tls.server_name = original.clone();
        }
        if s.security == "reality" && s.reality.server_name.is_empty() {
            s.reality.server_name = original.clone();
        }
        if s.network == "ws" && s.ws.host.is_empty() {
            s.ws.host = original.clone();
        }
        if s.network == "httpupgrade" && s.httpupgrade.host.is_empty() {
            s.httpupgrade.host = original.clone();
        }
        if s.network == "xhttp" && s.xhttp.host.is_empty() {
            s.xhttp.host = original;
        }
    }
    v.server = unwrap_ipv6_host(address.trim());
    if port > 0 {
        v.server_port = port;
    }
    Outbound::from_json(v.export())
}

/// `CloneProfileWithServer`: a copy dialing `address` (and `port` when above 0) that keeps the original
/// domain as SNI / Host; `None` when the type has no single dialable server. The copy has id -1, the
/// original's name and group, and no test results.
pub fn clone_with_server(base: &Profile, address: &str, port: i64) -> Option<Profile> {
    if serverless_reason(Some(base)) != Serverless::None {
        return None;
    }
    let outbound = if is_xray_bean(base.outbound.json()) {
        clone_xray(&base.outbound, address, port)
    } else {
        clone_singbox(&base.outbound, address, port)
    };
    let mut clone = Profile::new(base.gid, outbound);
    clone.profile_type = base.profile_type.clone();
    Some(clone)
}

fn clone_singbox(outbound: &Outbound, address: &str, port: i64) -> Outbound {
    let kind = outbound.kind().to_owned();
    let mut bean = outbound.json().clone();
    let mut original = outbound.get_address().trim().to_owned();
    if kind == "openvpn" {
        // server/server_port and servers are mutually exclusive; the first remote supplies what is kept.
        let first = bean
            .get("servers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
            .find(|o| !o.is_empty())
            .cloned();
        if let Some(first) = first {
            if original.is_empty() {
                original = str_of(&first, "server").trim().to_owned();
            }
            let remote_port = first
                .get("server_port")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            if remote_port > 0 {
                bean.insert("server_port".into(), remote_port.into());
            }
            let network = str_of(&first, "network").trim().to_owned();
            if !network.is_empty() {
                bean.insert("network".into(), network.into());
            }
        }
        bean.remove("servers");
        bean.remove("remote_random");
    }
    let original = unwrap_ipv6_host(&original);

    if !original.is_empty() && !is_ip_address(&original) {
        if TLS_TYPES.contains(&kind.as_str()) {
            keep_server_name(&mut bean, &original);
        }
        if TRANSPORT_TYPES.contains(&kind.as_str())
            && let Some(Value::Object(t)) = bean.get_mut("transport")
            && !t.is_empty()
        {
            let (transport, host) = transport_host(t);
            if host.is_empty() && matches!(transport.as_str(), "ws" | "httpupgrade" | "http") {
                t.insert("host".into(), original.clone().into());
                // The bean's own empty Host header would win over the host on a WebSocket.
                if let Some(Value::Object(headers)) = t.get_mut("headers") {
                    headers.remove("Host");
                }
            }
        }
        if kind == "openconnect" {
            keep_server_name(&mut bean, &original);
        }
    }

    if port > 0 {
        match kind.as_str() {
            "hysteria" | "hysteria2" => {
                bean.remove("server_ports");
                bean.remove("hop_interval");
                bean.remove("hop_interval_max");
            }
            "mieru" => {
                bean.remove("server_ports");
            }
            _ => {}
        }
    }

    let host = unwrap_ipv6_host(address.trim());
    if kind == "wireguard" {
        let peer = first_peer_mut(&mut bean);
        peer.insert("address".into(), host.into());
        if port > 0 {
            peer.insert("port".into(), port.into());
        }
    } else {
        bean.insert("server".into(), host.into());
        if port > 0 {
            bean.insert("server_port".into(), port.into());
        }
    }
    Outbound::from_json(bean)
}

/// `groupEndpointHost`: the host a group's fixed address keeps (an IPv6 address canonical, a name in its ACE
/// form); empty unless the text is a bare IP address or host name, without a scheme, port or path.
pub fn group_endpoint_host(text: &str) -> String {
    let mut text = text.trim();
    if text.len() >= 2 && text.starts_with('[') && text.ends_with(']') {
        text = &text[1..text.len() - 1];
    }
    match crate::security::qt_host_address(text) {
        Some(std::net::IpAddr::V6(v6)) => {
            let scope = text.split_once('%').map(|(_, s)| s.trim());
            let mut out = crate::dnstunnel::qt_ipv6(v6);
            if let Some(scope) = scope.filter(|s| !s.is_empty()) {
                out = format!("{out}%{scope}");
            }
            return out;
        }
        // Qt reads "1.2.3" as IPv4 and "999.1.1.1" would pass as a name; both are typos, so neither is accepted.
        Some(std::net::IpAddr::V4(v4)) => {
            return if v4.to_string() == text {
                text.to_owned()
            } else {
                String::new()
            };
        }
        None => {}
    }
    let ace = crate::to_ace_host(text);
    let labels: Vec<&str> = ace.split('.').collect();
    let label_ok = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    };
    let last_numeric = labels
        .last()
        .is_some_and(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_digit()));
    if ace.len() <= 253 && labels.iter().all(|l| label_ok(l)) && !last_numeric {
        ace
    } else {
        String::new()
    }
}

/// `EndpointResolution`: what an endpoint source makes a profile dial.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EndpointResolution {
    /// Empty: the profile dials its own address.
    pub address: String,
    /// 0: the profile keeps its own port.
    pub port: i64,
    /// Where the address comes from, for hints and logs, e.g. IP list "Scan CF Result".
    pub origin: String,
    /// Why a configured source supplied no address: a missing or empty IP list.
    pub problem: String,
}

impl EndpointResolution {
    /// `DisplayTarget`.
    pub fn display_target(&self) -> String {
        if self.port > 0 {
            display_address(&self.address, self.port)
        } else {
            self.address.clone()
        }
    }
}

/// What an IP list holds for an endpoint source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListState {
    /// Gone, or a hidden scan snapshot.
    Missing,
    /// Its name and best entry (CIDR and port), if any.
    Present {
        name: String,
        best: Option<(String, i64)>,
    },
}

/// `ResolveEndpointSource` without a cache: what `source` makes a profile dial; Inherit and Own supply nothing.
pub fn resolve(source: &EndpointSource, list: &dyn Fn(i64) -> ListState) -> EndpointResolution {
    match source.mode {
        EndpointMode::Address => EndpointResolution {
            address: source.address.trim().to_owned(),
            origin: tr("the group's fixed address"),
            ..Default::default()
        },
        EndpointMode::IpList => {
            let mut res = EndpointResolution::default();
            match list(source.ip_list_id) {
                ListState::Missing => res.problem = tr("The IP list no longer exists"),
                ListState::Present { name, best } => {
                    res.origin = tr("IP list \"%1\"").replace("%1", &name);
                    match best {
                        Some((cidr, port)) => {
                            res.address = cidr.split('/').next().unwrap_or_default().to_owned();
                            res.port = port;
                        }
                        None => {
                            res.problem = tr("The IP list \"%1\" is empty").replace("%1", &name);
                        }
                    }
                }
            }
            res
        }
        EndpointMode::Inherit | EndpointMode::Own => EndpointResolution::default(),
    }
}

/// `EffectiveEndpointSource`: the profile's own source, or its group's while it inherits.
pub fn effective_source(profile: &Profile, group: Option<&EndpointSource>) -> EndpointSource {
    if profile.endpoint.mode != EndpointMode::Inherit {
        return profile.endpoint.clone();
    }
    group.cloned().unwrap_or_default()
}

/// `DisplayTypeAndName`: `[Type] Name`, the address standing in for an empty name.
pub fn display_type_and_name(profile: &Profile) -> String {
    let name = if profile.name().is_empty() {
        profile.outbound.address()
    } else {
        profile.name().to_owned()
    };
    format!("[{}] {name}", crate::group_order::display_type(profile))
}

/// Resolves endpoint sources against the database's groups and IP lists, each IP list once per resolver
/// (the build's `GenerateEndpointCache::lists`, the display cache).
pub struct Resolver<'a> {
    lists: &'a dyn Fn(i64) -> ListState,
    group_source: &'a dyn Fn(i64) -> Option<EndpointSource>,
    cache: RefCell<HashMap<i64, EndpointResolution>>,
}

impl<'a> Resolver<'a> {
    pub fn new(
        lists: &'a dyn Fn(i64) -> ListState,
        group_source: &'a dyn Fn(i64) -> Option<EndpointSource>,
    ) -> Self {
        Self {
            lists,
            group_source,
            cache: RefCell::default(),
        }
    }

    /// `ResolveEndpointSource`.
    pub fn resolve(&self, source: &EndpointSource) -> EndpointResolution {
        if source.mode != EndpointMode::IpList {
            return resolve(source, self.lists);
        }
        if let Some(hit) = self.cache.borrow().get(&source.ip_list_id) {
            return hit.clone();
        }
        let res = resolve(source, self.lists);
        self.cache
            .borrow_mut()
            .insert(source.ip_list_id, res.clone());
        res
    }

    /// `EffectiveEndpointSource`.
    pub fn effective_source(&self, profile: &Profile) -> EndpointSource {
        if profile.endpoint.mode != EndpointMode::Inherit {
            return profile.endpoint.clone();
        }
        (self.group_source)(profile.gid).unwrap_or_default()
    }

    /// `ResolveEndpointSource(EffectiveEndpointSource(profile))`.
    pub fn effective(&self, profile: &Profile) -> EndpointResolution {
        self.resolve(&self.effective_source(profile))
    }

    /// `generateDisplayEndpoint`: the host (and port) a profile shows instead of its own.
    pub fn display_endpoint(&self, profile: &Profile) -> EndpointResolution {
        if serverless_reason(Some(profile)) != Serverless::None {
            return EndpointResolution::default();
        }
        let source = self.effective_source(profile);
        match source.mode {
            EndpointMode::Address => EndpointResolution {
                address: source.address.trim().to_owned(),
                ..Default::default()
            },
            EndpointMode::IpList => self.resolve(&source),
            _ => EndpointResolution::default(),
        }
    }

    /// `EffectiveEndpointHost`: the host the profile dials instead of its own, or empty.
    pub fn effective_host(&self, profile: &Profile) -> String {
        self.display_endpoint(profile).address
    }

    /// `DisplayEffectiveAddress`: the profile's address as its type shows it, with the effective host in
    /// place of its own (an auto selector shows the groups it tracks).
    pub fn display_effective_address(
        &self,
        profile: &Profile,
        group_name: &dyn Fn(i64) -> Option<String>,
    ) -> String {
        let endpoint = self.display_endpoint(profile);
        if !endpoint.address.is_empty()
            && let Some(clone) = clone_with_server(profile, &endpoint.address, endpoint.port)
        {
            return clone.outbound.address();
        }
        crate::group_order::display_effective_address(profile, group_name)
    }
}

/// `GenerateEndpointCache` and `generateEndpointApply`: one build's profiles with their endpoint sources
/// applied, each profile cloned once and each problem list logged once.
pub struct BuildEndpoints<'a> {
    resolver: Resolver<'a>,
    profiles: RefCell<HashMap<i64, Option<Outbound>>>,
    logged: RefCell<HashSet<i64>>,
    log: &'a dyn Fn(&str),
}

impl<'a> BuildEndpoints<'a> {
    pub fn new(
        lists: &'a dyn Fn(i64) -> ListState,
        group_source: &'a dyn Fn(i64) -> Option<EndpointSource>,
        log: &'a dyn Fn(&str),
    ) -> Self {
        Self {
            resolver: Resolver::new(lists, group_source),
            profiles: RefCell::default(),
            logged: RefCell::default(),
            log,
        }
    }

    /// `generateEndpointApply`: the outbound the build uses for `live`. The clone keeps the live profile's id,
    /// so traffic is credited to the live profile (`generateEndpointLive`).
    pub fn apply(&self, live: &Profile) -> Outbound {
        if let Some(hit) = self.profiles.borrow().get(&live.id) {
            return hit.clone().unwrap_or_else(|| live.outbound.clone());
        }
        let mut clone = None;
        if serverless_reason(Some(live)) == Serverless::None {
            let source = self.resolver.effective_source(live);
            let res = self.resolver.resolve(&source);
            if !res.address.is_empty() {
                clone = clone_with_server(live, &res.address, res.port).map(|p| p.outbound);
            } else if !res.problem.is_empty() && self.logged.borrow_mut().insert(source.ip_list_id)
            {
                (self.log)(
                    &tr("%1 dials its own address: %2")
                        .replacen("%1", &display_type_and_name(live), 1)
                        .replacen("%2", &res.problem, 1),
                );
            }
        }
        self.profiles.borrow_mut().insert(live.id, clone.clone());
        clone.unwrap_or_else(|| live.outbound.clone())
    }

    /// The live profile with the build's outbound in place of its own (test results kept).
    pub fn applied(&self, mut live: Profile) -> Profile {
        live.outbound = self.apply(&live);
        live
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn profile(kind: &str, bean: Value) -> Profile {
        let mut p = Profile::new(1, Outbound::from_json(bean.as_object().unwrap().clone()));
        p.id = 7;
        if !kind.is_empty() {
            p.profile_type = kind.into();
        }
        p
    }

    #[test]
    fn source_json_round_trip() {
        for (text, source) in [
            ("{}", EndpointSource::default()),
            (r#"{"mode":"own"}"#, EndpointSource::own()),
            (
                r#"{"address":"1.2.3.4","mode":"address"}"#,
                EndpointSource::fixed("1.2.3.4"),
            ),
            (r#"{"list":5,"mode":"list"}"#, EndpointSource::ip_list(5)),
        ] {
            assert_eq!(EndpointSource::from_json_text(text), source);
            assert_eq!(source.to_json_text(), text);
        }
        assert_eq!(
            EndpointSource::from_json_text(r#"{"mode":"address","address":"  "}"#),
            EndpointSource::default()
        );
        assert_eq!(
            EndpointSource::from_json_text(r#"{"mode":"list","list":-1}"#).mode,
            EndpointMode::Inherit
        );
        assert_eq!(
            EndpointSource::from_json_text(r#"{"mode":"list","list":"3"}"#).mode,
            EndpointMode::Inherit
        );
        assert_eq!(
            EndpointSource::from_json_text("[]"),
            EndpointSource::default()
        );
    }

    #[test]
    fn clone_keeps_the_domain_as_sni_and_host() {
        let vless = profile(
            "vless",
            json!({"type": "vless", "tag": "v", "server": "a.example.com", "server_port": 443,
                   "tls": {"enabled": true}, "transport": {"type": "ws", "path": "/x"}}),
        );
        let c = clone_with_server(&vless, "1.2.3.4", 0).unwrap();
        let o = c.outbound.json();
        assert_eq!(o["server"], "1.2.3.4");
        assert_eq!(o["server_port"], 443);
        assert_eq!(o["tls"]["server_name"], "a.example.com");
        assert_eq!(o["transport"]["host"], "a.example.com");
        assert_eq!(c.id, -1);

        let ip = profile(
            "trojan",
            json!({"type": "trojan", "server": "9.9.9.9", "server_port": 1}),
        );
        let c = clone_with_server(&ip, "[2001:db8::1]", 8443).unwrap();
        assert!(c.outbound.json().get("tls").is_none());
        assert_eq!(c.outbound.address(), "[2001:db8::1]:8443");

        let hy = profile(
            "hysteria",
            json!({"type": "hysteria2", "server": "h.example", "server_ports": ["2000:3000"],
                   "hop_interval": "10s"}),
        );
        let kept = clone_with_server(&hy, "1.1.1.1", 0).unwrap();
        assert!(kept.outbound.json().contains_key("server_ports"));
        let moved = clone_with_server(&hy, "1.1.1.1", 443).unwrap();
        assert!(!moved.outbound.json().contains_key("server_ports"));
        assert!(!moved.outbound.json().contains_key("hop_interval"));

        let wg = profile(
            "wireguard",
            json!({"type": "wireguard", "peers": [{"address": "engage.cloudflareclient.com", "port": 2408}]}),
        );
        let c = clone_with_server(&wg, "162.159.192.1", 500).unwrap();
        assert_eq!(c.outbound.address(), "162.159.192.1:500");

        let realm = profile(
            "hysteria",
            json!({"type": "hysteria2", "realm": {"server_url": "https://r.example"}}),
        );
        assert!(clone_with_server(&realm, "1.1.1.1", 0).is_none());
        assert_eq!(
            override_blocker(Some(&realm)),
            "Hysteria2 realm profiles have no fixed server address to replace"
        );
        let chain = profile("chain", json!({"type": "chain", "list": [1]}));
        assert_eq!(
            override_blocker(Some(&chain)),
            "chain profiles have no single server address to replace"
        );
    }

    #[test]
    fn group_hosts() {
        assert_eq!(group_endpoint_host(" [2001:DB8::1] "), "2001:db8::1");
        assert_eq!(group_endpoint_host("1.2.3.4"), "1.2.3.4");
        assert_eq!(group_endpoint_host("1.2.3"), "");
        assert_eq!(group_endpoint_host("cdn.Example.com"), "cdn.Example.com");
        assert_eq!(group_endpoint_host("a.example.com:443"), "");
        assert_eq!(group_endpoint_host("-a.example"), "");
        assert_eq!(group_endpoint_host("example.123"), "");
        assert_eq!(group_endpoint_host(""), "");
    }

    #[test]
    fn openvpn_takes_its_first_remote() {
        let ovpn = profile(
            "openvpn",
            json!({"type": "openvpn", "servers": [{}, {"server": "vpn.example", "server_port": 1194, "network": "tcp"}],
                   "remote_random": true}),
        );
        let c = clone_with_server(&ovpn, "1.2.3.4", 0).unwrap();
        let o = c.outbound.json();
        assert_eq!(o["server"], "1.2.3.4");
        assert_eq!(o["server_port"], 1194);
        assert_eq!(o["network"], "tcp");
        assert!(!o.contains_key("servers") && !o.contains_key("remote_random"));
    }

    #[test]
    fn resolution_and_build_cache() {
        let lists = |id: i64| match id {
            1 => ListState::Present {
                name: "Scan".into(),
                best: Some(("104.16.0.1".into(), 2053)),
            },
            2 => ListState::Present {
                name: "Empty".into(),
                best: None,
            },
            _ => ListState::Missing,
        };
        let groups = |gid: i64| (gid == 1).then(|| EndpointSource::ip_list(2));
        let logs = RefCell::new(Vec::<String>::new());
        let log = |l: &str| logs.borrow_mut().push(l.to_owned());
        let build = BuildEndpoints::new(&lists, &groups, &log);
        let mut p = profile(
            "socks",
            json!({"type": "socks", "tag": "s", "server": "s.example", "server_port": 1080}),
        );
        // Inherits the group's empty list: its own address, logged once.
        assert_eq!(build.apply(&p).server(), "s.example");
        let mut q = p.clone();
        q.id = 8;
        build.apply(&q);
        assert_eq!(
            logs.borrow().as_slice(),
            ["[Socks] s dials its own address: The IP list \"Empty\" is empty"]
        );
        p.id = 9;
        p.endpoint = EndpointSource::ip_list(1);
        let o = build.apply(&p);
        assert_eq!((o.server(), o.server_port()), ("104.16.0.1", 2053));

        let r = Resolver::new(&lists, &groups);
        assert_eq!(
            r.display_effective_address(&p, &|_| None),
            "104.16.0.1:2053"
        );
        p.endpoint = EndpointSource::ip_list(3);
        assert_eq!(r.effective(&p).problem, "The IP list no longer exists");
        assert_eq!(r.display_effective_address(&p, &|_| None), "s.example:1080");
        p.endpoint = EndpointSource::own();
        assert_eq!(r.effective_host(&p), "");
        assert_eq!(
            r.resolve(&EndpointSource::ip_list(1)).display_target(),
            "104.16.0.1:2053"
        );
        assert_eq!(
            r.resolve(&EndpointSource::ip_list(1)).origin,
            "IP list \"Scan\""
        );
    }
}
