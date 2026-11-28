//! sing-box config generation, porting `src/configs/generate*.cpp`.
//!
//! Status: first slice. One profile behind a mixed inbound, with a direct and a remote DNS
//! server, matching the tags the C++ generator uses (`proxy`, `direct`, `dns-direct`,
//! `dns-remote`). Routing profiles, chains, Tun, xray bridging, auto-selector and the rest
//! are tracked in docs/PARITY.md.

use serde_json::{Map, Value, json};
use throne_model::Outbound;

/// Tags shared with `include/configs/generate_internal.h`.
pub mod tags {
    pub const PROXY: &str = "proxy";
    pub const DIRECT: &str = "direct";
    pub const MIXED_IN: &str = "mixed-in";
    pub const DNS_DIRECT: &str = "dns-direct";
    pub const DNS_REMOTE: &str = "dns-remote";
}

/// Outbound types this generator passes to sing-box as stored.
pub const SUPPORTED_TYPES: &[&str] = &[
    "socks",
    "http",
    "shadowsocks",
    "trojan",
    "vless",
    "vmess",
    "hysteria2",
];

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BuildError {
    #[error("{0} profiles cannot be started by throne-rs yet")]
    Unsupported(String),
    #[error("profile has no server")]
    NoServer,
    #[error("invalid DNS address {0:?}")]
    BadDns(String),
}

/// The settings the generator reads; defaults are Throne's (`include/database/SettingsValues.h`).
#[derive(Debug, Clone)]
pub struct BuildOptions {
    pub inbound_address: String,
    pub inbound_port: u16,
    pub log_level: String,
    pub remote_dns: String,
    pub direct_dns: String,
    /// `enable_stats`: adds the core's `api` service, which is what gives it a traffic tracker
    /// (connections, stats). Matches `buildServicesSection` without the dashboard.
    pub enable_stats: bool,
    /// `core_box_api_secret`; callers mint one (`Database::ensure_api_secret`) so it is never empty.
    pub api_secret: String,
}

impl Default for BuildOptions {
    fn default() -> Self {
        Self {
            inbound_address: "127.0.0.1".into(),
            inbound_port: 2080,
            log_level: "info".into(),
            remote_dns: "https://8.8.8.8/dns-query".into(),
            direct_dns: "localhost".into(),
            enable_stats: true,
            api_secret: String::new(),
        }
    }
}

/// Builds the `core_config` for `Start`.
pub fn build(outbound: &Outbound, opts: &BuildOptions) -> Result<Value, BuildError> {
    if !SUPPORTED_TYPES.contains(&outbound.kind()) {
        return Err(BuildError::Unsupported(outbound.kind().to_owned()));
    }
    if outbound.server().is_empty() {
        return Err(BuildError::NoServer);
    }
    let mut proxy = build_outbound(outbound);
    proxy.insert("tag".into(), tags::PROXY.into());
    proxy.insert("domain_resolver".into(), direct_resolver());

    let mut remote = dns_server(&opts.remote_dns, tags::DNS_REMOTE)?;
    remote.insert("detour".into(), tags::PROXY.into());
    let direct = dns_server(&opts.direct_dns, tags::DNS_DIRECT)?;

    let mut config = json!({
        "log": {"level": opts.log_level, "timestamp": true},
        "dns": {
            "servers": [remote, direct],
            "final": tags::DNS_REMOTE,
        },
        "inbounds": [{
            "type": "mixed",
            "tag": tags::MIXED_IN,
            "listen": opts.inbound_address,
            "listen_port": opts.inbound_port,
        }],
        "outbounds": [proxy, {"type": "direct", "tag": tags::DIRECT}],
        "route": {
            "rules": [{"action": "sniff"}],
            "final": tags::PROXY,
            "default_domain_resolver": direct_resolver(),
        },
    });
    if opts.enable_stats {
        config["services"] = json!([{"type": "api", "listen": "127.0.0.1", "listen_port": 0, "secret": opts.api_secret}]);
    }
    Ok(config)
}

/// Per-type `Build()` differences from the stored bean (`src/configs/outbounds/*.cpp`).
fn build_outbound(outbound: &Outbound) -> Map<String, Value> {
    let mut o = outbound.json().clone();
    match outbound.kind() {
        "vless" | "vmess" => {
            // Always emitted; the bean defaults to xudp.
            let enc = o
                .get("packet_encoding")
                .and_then(Value::as_str)
                .unwrap_or("xudp")
                .to_owned();
            o.insert("packet_encoding".into(), enc.into());
            if outbound.kind() == "vmess"
                && o.get("security")
                    .and_then(Value::as_str)
                    .is_none_or(|s| s == "auto")
            {
                o.remove("security");
            }
        }
        _ => {}
    }
    o
}

fn direct_resolver() -> Value {
    json!({"server": tags::DNS_DIRECT})
}

/// sing-box 1.12+ DNS server objects from Throne's address strings (subset of `ParseDnsAddress`).
pub fn dns_server(address: &str, tag: &str) -> Result<Map<String, Value>, BuildError> {
    let address = address.trim();
    let bad = || BuildError::BadDns(address.to_owned());
    let mut obj = Map::new();
    obj.insert("tag".into(), tag.into());
    if address.is_empty() || address == "localhost" || address == "local" {
        obj.insert("type".into(), "local".into());
        return Ok(obj);
    }
    let (kind, rest) = match address.split_once("://") {
        Some((scheme, rest)) => {
            let kind = match scheme.to_ascii_lowercase().as_str() {
                "https" => "https",
                "h3" => "h3",
                "tls" => "tls",
                "quic" => "quic",
                "tcp" => "tcp",
                "udp" => "udp",
                _ => return Err(bad()),
            };
            (kind, rest)
        }
        None => ("udp", address),
    };
    let (authority, path) = rest
        .split_once('/')
        .map_or((rest, None), |(a, p)| (a, Some(format!("/{p}"))));
    let (host, port) = split_host_port(authority).ok_or_else(bad)?;
    obj.insert("type".into(), kind.into());
    obj.insert("server".into(), host.into());
    if let Some(port) = port {
        obj.insert("server_port".into(), port.into());
    }
    if let Some(path) = path.filter(|p| matches!(kind, "https" | "h3") && p != "/dns-query") {
        obj.insert("path".into(), path.into());
    }
    Ok(obj)
}

fn split_host_port(s: &str) -> Option<(String, Option<u16>)> {
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(p) => Some(p.parse().ok()?),
            None if tail.is_empty() => None,
            None => return None,
        };
        return Some((host.to_owned(), port));
    }
    match s.rsplit_once(':') {
        // A bare IPv6 address has several colons and no port.
        Some((host, _)) if host.contains(':') => Some((s.to_owned(), None)),
        Some((host, port)) => Some((host.to_owned(), Some(port.parse().ok()?))),
        None => Some((s.to_owned(), None)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_profile_config() {
        let o = throne_model::parse_link("trojan://p@t.example:443?sni=s.example#My%20T").unwrap();
        let cfg = build(&o, &BuildOptions::default()).unwrap();
        assert_eq!(
            cfg,
            json!({
                "log": {"level": "info", "timestamp": true},
                "dns": {
                    "servers": [
                        {"tag": "dns-remote", "type": "https", "server": "8.8.8.8", "detour": "proxy"},
                        {"tag": "dns-direct", "type": "local"}
                    ],
                    "final": "dns-remote"
                },
                "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080}],
                "outbounds": [
                    {"type": "trojan", "tag": "proxy", "server": "t.example", "server_port": 443, "password": "p",
                     "tls": {"enabled": true, "server_name": "s.example"}, "domain_resolver": {"server": "dns-direct"}},
                    {"type": "direct", "tag": "direct"}
                ],
                "route": {"rules": [{"action": "sniff"}], "final": "proxy", "default_domain_resolver": {"server": "dns-direct"}},
                "services": [{"type": "api", "listen": "127.0.0.1", "listen_port": 0, "secret": ""}]
            })
        );
    }

    #[test]
    fn refuses_unported_types() {
        let o = Outbound::new("wireguard");
        assert_eq!(
            build(&o, &BuildOptions::default()),
            Err(BuildError::Unsupported("wireguard".into()))
        );
    }

    #[test]
    fn dns_addresses() {
        let s = |a| Value::Object(dns_server(a, "t").unwrap());
        assert_eq!(
            s("1.1.1.1"),
            json!({"tag": "t", "type": "udp", "server": "1.1.1.1"})
        );
        assert_eq!(
            s("tls://[2606:4700::1111]:853"),
            json!({"tag": "t", "type": "tls", "server": "2606:4700::1111", "server_port": 853})
        );
        assert_eq!(
            s("https://dns.example/custom"),
            json!({"tag": "t", "type": "https", "server": "dns.example", "path": "/custom"})
        );
        assert_eq!(
            s("2001:4860:4860::8888"),
            json!({"tag": "t", "type": "udp", "server": "2001:4860:4860::8888"})
        );
        assert!(dns_server("ftp://x", "t").is_err());
    }
}
