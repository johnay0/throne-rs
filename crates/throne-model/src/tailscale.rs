//! The Tailscale endpoint profile (`src/configs/outbounds/tailscale.cpp`) as the profile service edits it:
//! `ParseFromLink`, `ParseFromJson` with their reports, `ExportToJson` and `Validate`. 1.4.5 has no Tailscale
//! share link to import; the editor and `PUT /v1/profiles/{id}/config` are its only ways in.

use serde_json::{Map, Value};

use crate::diag::rules::{self as v, Empty};
use crate::diag::{Issue, Severity};
use crate::route_edit::checks::Family;
use crate::tls::LinkQuery;

type Obj = Map<String, Value>;

#[derive(Debug, Clone)]
pub(crate) struct Tailscale {
    pub name: String,
    pub auth_key: String,
    pub control_url: String,
    pub ephemeral: bool,
    pub hostname: String,
    pub accept_routes: bool,
    pub exit_node: String,
    pub exit_node_allow_lan_access: bool,
    pub advertise_routes: Vec<String>,
    pub advertise_exit_node: bool,
    pub global_dns: bool,
}

impl Default for Tailscale {
    fn default() -> Self {
        Self {
            name: String::new(),
            auth_key: String::new(),
            control_url: "https://controlplane.tailscale.com".into(),
            ephemeral: false,
            hostname: String::new(),
            accept_routes: false,
            exit_node: String::new(),
            exit_node_allow_lan_access: false,
            advertise_routes: Vec::new(),
            advertise_exit_node: false,
            global_dns: false,
        }
    }
}

/// `Checks::TailscaleRoute`: sing-box refuses an unspecified address with prefix length 0.
fn route_problem(item: &str) -> Option<String> {
    if let Some(message) = v::cidr(item, Family::Any, false, Empty::Required) {
        return Some(message);
    }
    let route = item.trim();
    let (address, prefix) = route.rsplit_once('/').unwrap_or((route, ""));
    let any = matches!(
        address.parse::<std::net::IpAddr>(),
        Ok(a) if a.is_unspecified()
    );
    if prefix == "0" && any {
        return Some(
            "Do not advertise the default route; tick Advertise exit node instead.".into(),
        );
    }
    None
}

/// `tailscaleKeepRoutes`: an import drops a route the core would refuse, with a warning.
fn keep_routes(routes: &[String]) -> Vec<String> {
    routes
        .iter()
        .map(|r| r.trim())
        .filter(|r| !r.is_empty())
        .filter(|r| {
            !crate::diag::active()
                || crate::diag::accept_optional("advertise_routes", route_problem(r), r)
        })
        .map(str::to_owned)
        .collect()
}

fn text(o: &Obj, key: &str) -> String {
    o.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn flag(o: &Obj, key: &str) -> bool {
    o.get(key).and_then(Value::as_bool).unwrap_or(false)
}

impl Tailscale {
    /// `tailscale::ParseFromLink`, reporting as an import does; `None` when `QUrl` calls the link invalid.
    pub(crate) fn from_link(link: &str) -> Option<Self> {
        if link.contains("://") {
            let u = crate::links2::QtUrl::parse(link).ok()?;
            if u.bad_port.is_some() {
                return None;
            }
        }
        let q = crate::diag::parse::query_of(link);
        let mut t = Self {
            name: link
                .split_once('#')
                .map(|(_, f)| {
                    percent_encoding::percent_decode_str(f)
                        .decode_utf8_lossy()
                        .into_owned()
                })
                .unwrap_or_default(),
            ..Self::default()
        };
        // outbound::ParseFromLink reads the dial fields, which a Tailscale profile does not keep.
        crate::diag::parse::dial_link(&q);
        let truthy = |q: &LinkQuery, key: &str| q.value(key) == "true";
        if let Some(v) = q.full("auth_key") {
            t.auth_key = v;
        }
        if let Some(v) = q.full("control_url") {
            t.control_url = v;
        }
        if q.has("ephemeral") {
            t.ephemeral = truthy(&q, "ephemeral");
        }
        if let Some(v) = q.full("hostname") {
            t.hostname = v;
        }
        if q.has("accept_routes") {
            t.accept_routes = truthy(&q, "accept_routes");
        }
        if let Some(v) = q.get("exit_node") {
            t.exit_node = v;
        }
        if q.has("exit_node_allow_lan_access") {
            t.exit_node_allow_lan_access = truthy(&q, "exit_node_allow_lan_access");
        }
        if let Some(v) = q.full("advertise_routes") {
            let routes: Vec<String> = v
                .split(',')
                .map(|r| r.trim().to_owned())
                .filter(|r| !r.is_empty())
                .collect();
            t.advertise_routes = keep_routes(&routes);
        }
        if q.has("advertise_exit_node") {
            t.advertise_exit_node = truthy(&q, "advertise_exit_node");
        }
        if q.has("globalDNS") {
            t.global_dns = truthy(&q, "globalDNS");
        }
        if q.has("global_dns") {
            t.global_dns = truthy(&q, "global_dns");
        }
        Some(t)
    }

    /// `tailscale::ParseFromJson`, reporting as an import does; `None` for another type.
    pub(crate) fn from_json(o: &Obj) -> Option<Self> {
        if o.is_empty() || text(o, "type") != "tailscale" {
            return None;
        }
        let mut t = Self {
            name: text(o, "tag"),
            ..Self::default()
        };
        crate::diag::parse::dial_json(o);
        t.auth_key = text(o, "auth_key");
        if o.contains_key("control_url") {
            t.control_url = text(o, "control_url");
        }
        t.ephemeral = flag(o, "ephemeral");
        t.hostname = text(o, "hostname");
        t.accept_routes = flag(o, "accept_routes");
        t.exit_node = text(o, "exit_node");
        t.exit_node_allow_lan_access = flag(o, "exit_node_allow_lan_access");
        if let Some(routes) = o.get("advertise_routes") {
            let items: Vec<String> = routes
                .as_array()
                .into_iter()
                .flatten()
                .map(|r| r.as_str().unwrap_or_default().to_owned())
                .collect();
            t.advertise_routes = keep_routes(&items);
        }
        t.advertise_exit_node = flag(o, "advertise_exit_node");
        t.global_dns = flag(o, "globalDNS");
        Some(t)
    }

    /// `tailscale::ExportToJson`.
    pub(crate) fn to_json(&self) -> Obj {
        let mut o = Obj::new();
        o.insert("type".into(), "tailscale".into());
        o.insert("tag".into(), self.name.clone().into());
        let mut put = |key: &str, value: &str| {
            if !value.is_empty() {
                o.insert(key.into(), value.into());
            }
        };
        put("auth_key", &self.auth_key);
        put("control_url", &self.control_url);
        if self.ephemeral {
            o.insert("ephemeral".into(), true.into());
        }
        if !self.hostname.is_empty() {
            o.insert("hostname".into(), self.hostname.clone().into());
        }
        if self.accept_routes {
            o.insert("accept_routes".into(), true.into());
        }
        if !self.exit_node.is_empty() {
            o.insert("exit_node".into(), self.exit_node.clone().into());
        }
        if self.exit_node_allow_lan_access {
            o.insert("exit_node_allow_lan_access".into(), true.into());
        }
        if !self.advertise_routes.is_empty() {
            o.insert(
                "advertise_routes".into(),
                self.advertise_routes.clone().into(),
            );
        }
        if self.advertise_exit_node {
            o.insert("advertise_exit_node".into(), true.into());
        }
        if self.global_dns {
            o.insert("globalDNS".into(), true.into());
        }
        o
    }

    /// `tailscale::Validate` (`outbound::Validate` checks nothing: no server endpoint, no dial fields kept).
    pub(crate) fn issues(&self) -> Vec<Issue> {
        let mut out = Vec::new();
        let mut report = |field: &str, message: Option<String>, value: &str| {
            if let Some(m) = message {
                out.push(Issue::new(Severity::Error, field, m, value));
            }
        };
        report(
            "control_url",
            v::url(&self.control_url, &["https", "http"], Empty::Allowed),
            &self.control_url,
        );
        if let Some((route, message)) = self
            .advertise_routes
            .iter()
            .find_map(|r| route_problem(r).map(|m| (r.clone(), m)))
        {
            report("advertise_routes", Some(message), &route);
        }
        let exit = (self.advertise_exit_node && !self.exit_node.trim().is_empty()).then(|| {
            "A node that advertises itself as an exit node cannot use another one; clear the exit node or untick Advertise exit node."
                .to_owned()
        });
        report("exit_node", exit, &self.exit_node);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_and_urls() {
        assert!(route_problem("10.0.0.0/8").is_none());
        assert!(route_problem("0.0.0.0/0").is_some());
        assert!(route_problem("::/0").is_some());
        let t = Tailscale {
            control_url: "headscale.example.com".into(),
            exit_node: "x".into(),
            advertise_exit_node: true,
            ..Tailscale::default()
        };
        let lines: Vec<String> = t.issues().iter().map(Issue::line).collect();
        assert_eq!(
            lines,
            [
                "control_url: Must be a URL starting with https:// or http://.",
                "exit_node: A node that advertises itself as an exit node cannot use another one; clear the exit node or untick Advertise exit node."
            ]
        );
    }
}
