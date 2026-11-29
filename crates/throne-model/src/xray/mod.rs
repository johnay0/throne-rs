//! The "VLESS (Xray)" profile type (`xrayvless`, `src/configs/outbounds/xrayVless.cpp`) with its stream
//! settings and multiplex (`xrayStreamSetting.cpp`, `xrayMultiplex.cpp`), and the Xray JSON import
//! (`Parser::xray`, `Parser::xrayOutbound`).
//!
//! The bean is stored in Xray's own outbound shape (`protocol`, `settings`, `streamSettings`, `mux`), as
//! 1.4.5's `ExportToJson` writes it; `profiles.type` is `xrayvless`.

pub(crate) mod checks;
pub(crate) mod clash;
pub(crate) mod document;
pub(crate) mod finalmask;
pub(crate) mod json;
mod legs;
mod stream;

use serde_json::Value;

pub(crate) use finalmask::share as share_finalmask;
pub use legs::{
    FULL_CONFIG_BRIDGE_TAG, route_listener_rules_via_bridge, set_dialer_proxy, use_system_ca,
};
pub(crate) use legs::{LegProtection, download_leg, download_leg_protection};
pub use stream::{XrayStream, XrayTls, canonical_xhttp_extra};

/// `UpgradeXrayFinalmask`: older mask spellings rewritten as Xray reads them now.
pub fn upgrade_finalmask(finalmask: &mut serde_json::Map<String, Value>) {
    finalmask::upgrade(finalmask);
}

/// `XrayFinalmaskHasXdns`.
pub fn finalmask_has_xdns(finalmask: &serde_json::Map<String, Value>) -> bool {
    finalmask::has_xdns(finalmask)
}

use crate::Outbound;
use crate::diag::Severity;
use crate::links::LinkError;
use crate::settings::Settings;
use checks::{self as ck, Check, check};
use json::{Obj, int, object, text};

/// What a parse is for, and what it noted (`ParseDiag`): an import reports into the diagnostics scope and
/// normalises or drops values; the DB loader keeps them and reports nothing.
#[derive(Debug, Default)]
pub(crate) struct Diag {
    /// `ParseDiag::Active()`: an import, which normalises and drops values; the DB loader keeps them.
    pub importing: bool,
    /// The first Error reported.
    pub error: Option<String>,
}

impl Diag {
    pub(crate) fn import() -> Self {
        Self {
            importing: true,
            ..Self::default()
        }
    }

    /// `ParseDiag::Error`.
    pub(crate) fn error(&mut self, field: &str, message: impl Into<String>, value: &str) {
        let message = message.into();
        if self.importing {
            crate::diag::error(field, message.clone(), value);
        }
        if self.error.is_none() {
            self.error = Some(message);
        }
    }

    /// `ParseDiag::Warn`.
    pub(crate) fn warn(&mut self, field: &str, message: impl Into<String>, value: &str) {
        if self.importing {
            crate::diag::warn(field, message, value);
        }
    }

    /// `AcceptOptional`: true when acceptable; a dropped value leaves a warning.
    pub(crate) fn accept(&mut self, field: &str, check: Check, value: &str) -> bool {
        match check {
            None => true,
            Some(m) => {
                self.warn(field, format!("{m} The value was ignored."), value);
                false
            }
        }
    }
}

/// A `Validation::Issues` list being filled (`xrayStreamAdd`: an empty message adds nothing).
#[derive(Debug, Default)]
pub(crate) struct Issues(pub Vec<crate::diag::Issue>);

impl Issues {
    pub(crate) fn add(&mut self, severity: Severity, field: &str, message: Check, value: &str) {
        if let Some(m) = message {
            self.0
                .push(crate::diag::Issue::new(severity, field, m, value));
        }
    }

    pub(crate) fn err(&mut self, field: &str, message: Check, value: &str) {
        self.add(Severity::Error, field, message, value);
    }

    pub(crate) fn warn(&mut self, field: &str, message: Check, value: &str) {
        self.add(Severity::Warning, field, message, value);
    }
}

// ---- Multiplex ---------------------------------------------------------------------------------------

/// `xrayMultiplex`: Keep Default (`use_default`), On, Off, or On with settings of its own (Custom).
#[derive(Debug, Clone)]
pub struct XrayMux {
    pub enabled: bool,
    pub use_default: bool,
    pub concurrency: Option<i64>,
    pub max_connections: Option<i64>,
    pub xudp_concurrency: Option<i64>,
    pub xudp_proxy_udp443: String,
}

impl Default for XrayMux {
    fn default() -> Self {
        Self {
            enabled: false,
            use_default: true,
            concurrency: None,
            max_connections: None,
            xudp_concurrency: None,
            xudp_proxy_udp443: String::new(),
        }
    }
}

impl XrayMux {
    fn has_own_settings(&self) -> bool {
        self.concurrency.is_some()
            || self.max_connections.is_some()
            || self.xudp_concurrency.is_some()
            || !self.xudp_proxy_udp443.is_empty()
    }

    fn is_custom(&self) -> bool {
        !self.use_default && self.enabled && self.has_own_settings()
    }

    /// `getMuxState`: 0 Keep Default, 1 On, 2 Off, 3 Custom.
    fn state(&self) -> i32 {
        if self.use_default {
            0
        } else if !self.enabled {
            2
        } else if self.has_own_settings() {
            3
        } else {
            1
        }
    }

    /// Every On profile used to store the then built-in xudpConcurrency 16.
    fn drop_legacy_xudp_default(&mut self) {
        if self.concurrency.is_none()
            && self.max_connections.is_none()
            && self.xudp_proxy_udp443.is_empty()
            && self.xudp_concurrency == Some(16)
        {
            self.xudp_concurrency = None;
        }
    }

    fn read_link(&mut self, q: &crate::tls::LinkQuery, diag: &mut Diag) {
        if let Some(v) = q.get("mux") {
            self.enabled = v.replace('1', "true") == "true";
            self.use_default = false;
        }
        for (key, target) in [
            ("mux_concurrency", &mut self.concurrency),
            ("mux_max_connections", &mut self.max_connections),
            ("mux_xudp_concurrency", &mut self.xudp_concurrency),
        ] {
            if let Some(v) = q.get(key) {
                let t = v.trim();
                if diag.accept(key, ck::int(t, -1, ck::XRAY_MUX_MAX_COUNT), t)
                    && let Some(n) = ck::to_int(t)
                {
                    *target = Some(n);
                }
            }
        }
        if let Some(v) = q.get("mux_xudp_proxy_udp443") {
            let t = v.trim();
            if diag.accept("mux_xudp_proxy_udp443", ck::xray_xudp_proxy_udp443(t), t) {
                self.xudp_proxy_udp443 = t.to_owned();
            }
        }
        self.drop_legacy_xudp_default();
    }

    fn read_json(&mut self, o: &Obj, diag: &mut Diag) {
        let importing = diag.importing;
        if o.contains_key("enabled") {
            self.enabled = json::flag(o.get("enabled"));
            self.use_default = false;
        }
        for (key, target) in [
            ("concurrency", &mut self.concurrency),
            ("maxConnections", &mut self.max_connections),
            ("xudpConcurrency", &mut self.xudp_concurrency),
        ] {
            if !o.contains_key(key) {
                continue;
            }
            let value = int(o.get(key));
            let shown = value.to_string();
            if importing
                && !diag.accept(
                    &format!("mux.{key}"),
                    ck::int(&shown, -1, ck::XRAY_MUX_MAX_COUNT),
                    &shown,
                )
            {
                continue;
            }
            *target = Some(value);
        }
        if o.contains_key("xudpProxyUDP443") {
            let v = text(o.get("xudpProxyUDP443"));
            if !importing || diag.accept("mux.xudpProxyUDP443", ck::xray_xudp_proxy_udp443(&v), &v)
            {
                self.xudp_proxy_udp443 = v;
            }
        }
        self.drop_legacy_xudp_default();
    }

    pub fn export(&self) -> Obj {
        let mut o = Obj::new();
        if self.use_default {
            return o;
        }
        o.insert("enabled".into(), self.enabled.into());
        if !self.enabled {
            return o;
        }
        for (key, value) in [
            ("concurrency", self.concurrency),
            ("maxConnections", self.max_connections),
            ("xudpConcurrency", self.xudp_concurrency),
        ] {
            if let Some(v) = value {
                o.insert(key.into(), v.into());
            }
        }
        if !self.xudp_proxy_udp443.is_empty() {
            o.insert(
                "xudpProxyUDP443".into(),
                self.xudp_proxy_udp443.clone().into(),
            );
        }
        o
    }

    /// `BuildMux`: Keep Default resolves to `default_on`; the preset fills what Custom leaves unset.
    pub fn build(&self, default_on: bool, s: &Settings) -> Obj {
        if if self.use_default {
            !default_on
        } else {
            !self.enabled
        } {
            return Obj::new();
        }
        let custom = self.is_custom();
        let pick = |own: Option<i64>, preset: i64| {
            if custom {
                own.unwrap_or(preset)
            } else {
                preset
            }
        };
        let concurrency = pick(self.concurrency, s.xray_mux_concurrency);
        let max_connections = pick(self.max_connections, s.xray_mux_max_connections);
        let xudp = pick(self.xudp_concurrency, s.xray_mux_xudp_concurrency);
        let udp443 = if custom && !self.xudp_proxy_udp443.is_empty() {
            self.xudp_proxy_udp443.clone()
        } else {
            s.xray_mux_xudp_proxy_udp443.clone()
        };
        let mut o = Obj::new();
        o.insert("enabled".into(), true.into());
        if concurrency != 0 {
            o.insert("concurrency".into(), concurrency.into());
        }
        if max_connections > 0 {
            o.insert("maxConnections".into(), max_connections.into());
        }
        if xudp != 0 {
            o.insert("xudpConcurrency".into(), xudp.into());
        }
        if !udp443.is_empty() {
            o.insert("xudpProxyUDP443".into(), udp443.into());
        }
        o
    }

    /// `xrayMultiplex::Validate`.
    fn issues(&self, out: &mut Issues) {
        if !self.is_custom() {
            return;
        }
        for (key, value) in [
            ("mux.concurrency", self.concurrency),
            ("mux.maxConnections", self.max_connections),
            ("mux.xudpConcurrency", self.xudp_concurrency),
        ] {
            let Some(v) = value else { continue };
            let text = v.to_string();
            out.err(key, ck::int(&text, -1, ck::XRAY_MUX_MAX_COUNT), &text);
        }
        out.err(
            "mux.xudpProxyUDP443",
            ck::xray_xudp_proxy_udp443(&self.xudp_proxy_udp443),
            &self.xudp_proxy_udp443,
        );
    }
}

// ---- VLESS -------------------------------------------------------------------------------------------

/// `xrayVless`.
#[derive(Debug, Clone)]
pub struct XrayVless {
    pub name: String,
    pub server: String,
    pub server_port: i64,
    pub uuid: String,
    pub encryption: String,
    pub flow: String,
    /// The one dial field Xray takes, as `streamSettings.sockopt.interface`.
    pub bind_interface: String,
    pub stream: XrayStream,
    pub mux: XrayMux,
}

impl Default for XrayVless {
    fn default() -> Self {
        Self {
            name: String::new(),
            server: String::new(),
            server_port: 0,
            uuid: String::new(),
            encryption: "none".into(),
            flow: String::new(),
            bind_interface: String::new(),
            stream: XrayStream::default(),
            mux: XrayMux::default(),
        }
    }
}

/// `xrayVlessImportFlow`: Xray compares flow names exactly.
fn import_flow(raw: &str) -> String {
    raw.trim().to_lowercase()
}

/// `xrayVlessImportEncryption`: links leave encryption empty for none, which Xray refuses.
fn import_encryption(raw: &str) -> String {
    let v = raw.trim();
    if v.is_empty() || v.eq_ignore_ascii_case("none") {
        "none".into()
    } else {
        v.to_owned()
    }
}

/// `withBindInterface`.
fn with_bind_interface(mut stream: Obj, iface: &str) -> Obj {
    if iface.is_empty() {
        return stream;
    }
    let mut sockopt = object(stream.get("sockopt"));
    sockopt.insert("interface".into(), iface.into());
    stream.insert("sockopt".into(), sockopt.into());
    stream
}

impl XrayVless {
    /// `xrayVlessFlowProblem`.
    fn flow_problem(&self) -> Check {
        check!(ck::one_of(
            &self.flow,
            &["", "none", ck::XRAY_FLOWS[0], ck::XRAY_FLOWS[1]]
        ));
        check!(ck::xray_vless_vision(
            &self.flow,
            &self.encryption,
            &self.stream.network,
            &self.stream.security
        ));
        ck::xray_xdrive_flow(&self.flow, &self.stream.network)
    }

    /// `dropUnusableXrayVlessFlow`.
    fn drop_unusable_flow(&mut self, diag: &mut Diag) {
        let flow = self.flow.clone();
        if !diag.accept("flow", self.flow_problem(), &flow) {
            self.flow.clear();
        }
    }

    /// `xrayVless::ParseFromJson`; false lets the importer keep the outbound verbatim as a custom one.
    pub(crate) fn parse_json(&mut self, o: &Obj, diag: &mut Diag) -> bool {
        if o.is_empty() || text(o.get("protocol")) != "vless" {
            return false;
        }
        if o.contains_key("tag") {
            self.name = text(o.get("tag"));
        }
        let settings = object(o.get("settings"));
        if !settings.is_empty() {
            if settings.contains_key("address") {
                self.server = text(settings.get("address"));
            }
            if settings.contains_key("port") {
                self.server_port = int(settings.get("port"));
            }
            if settings.contains_key("flow") {
                self.flow = text(settings.get("flow"));
            }
            if settings.contains_key("id") {
                self.uuid = text(settings.get("id"));
            }
            if settings.contains_key("encryption") {
                self.encryption = text(settings.get("encryption"));
            }
        }
        let mut parsed = true;
        let stream = object(o.get("streamSettings"));
        if !stream.is_empty() {
            parsed = self.stream.read_json(&stream, diag);
        }
        // Moved, not copied: an interface cleared in the Advanced dialog must not come back from sockopt.
        if let Some(iface) = self.stream.sockopt.remove("interface") {
            let iface = text(Some(&iface));
            if !iface.is_empty() {
                self.bind_interface = iface;
            }
        }
        let mux = object(o.get("mux"));
        if !mux.is_empty() {
            self.mux.read_json(&mux, diag);
        }
        if diag.importing {
            self.flow = import_flow(&self.flow);
            self.encryption = import_encryption(&self.encryption);
            self.drop_unusable_flow(diag);
        }
        parsed
    }

    /// The bean of a stored `outbound_json` (the DB loader: nothing is normalised or dropped).
    pub fn load(o: &Obj) -> Self {
        let mut v = Self::default();
        v.parse_json(o, &mut Diag::default());
        v
    }

    /// `xrayVless::ExportToJson`.
    pub fn export(&self) -> Obj {
        let mut o = Obj::new();
        if !self.name.is_empty() {
            o.insert("tag".into(), self.name.clone().into());
        }
        o.insert("protocol".into(), "vless".into());
        o.insert("settings".into(), self.settings().into());
        let stream = with_bind_interface(self.stream.export(), &self.bind_interface);
        if !stream.is_empty() {
            o.insert("streamSettings".into(), stream.into());
        }
        let mux = self.mux.export();
        if !mux.is_empty() {
            o.insert("mux".into(), mux.into());
        }
        o
    }

    fn settings(&self) -> Obj {
        let mut s = Obj::new();
        s.insert("address".into(), self.server.clone().into());
        s.insert("port".into(), self.server_port.into());
        s.insert("id".into(), self.uuid.clone().into());
        s.insert("encryption".into(), self.encryption.clone().into());
        if !self.flow.is_empty() && self.flow != "none" {
            s.insert("flow".into(), self.flow.clone().into());
        }
        s
    }

    /// `DisplayTypeAndName`: the name, else the address.
    fn display_type_and_name(&self) -> String {
        let name = if self.name.is_empty() {
            let unwrapped = self.server.trim_start_matches('[').trim_end_matches(']');
            if self.server.is_empty() && self.server_port == 0 {
                String::new()
            } else if unwrapped.parse::<std::net::Ipv6Addr>().is_ok() {
                format!("[{unwrapped}]:{}", self.server_port)
            } else {
                format!("{}:{}", self.server, self.server_port)
            }
        } else {
            self.name.clone()
        };
        format!("[VLESS (Xray)] {name}")
    }

    /// `xrayVless::BuildXray`; `Err` is Throne's refusal (a bad xdns resolver line).
    pub fn build_xray(&self, s: &Settings) -> Result<Obj, String> {
        let mut o = Obj::new();
        o.insert("protocol".into(), "vless".into());
        o.insert("settings".into(), self.settings().into());
        let stream = with_bind_interface(
            self.stream
                .build(&s.utls_fingerprint, &self.display_type_and_name())?,
            &self.bind_interface,
        );
        if !stream.is_empty() {
            o.insert("streamSettings".into(), stream.into());
        }
        legs::bind_download_leg(&mut o, &self.bind_interface);
        // Xray refuses XDRIVE without Mux, so Keep Default turns it on there.
        let required = ck::normalize_network(&self.stream.network) == "xdrive";
        let default_on = required || self.stream.is_xdns() || s.xray_mux_default_on;
        let mut mux = self.mux.build(default_on, s);
        if !mux.is_empty() {
            if required {
                if json::int(mux.get("concurrency")) < 0 {
                    mux.remove("concurrency");
                }
                if json::int(mux.get("xudpConcurrency")) < 0 {
                    mux.remove("xudpConcurrency");
                }
                if text(mux.get("xudpProxyUDP443")) == "skip" {
                    mux.remove("xudpProxyUDP443");
                }
            }
            o.insert("mux".into(), mux.into());
        }
        Ok(o)
    }

    /// `xrayVless::StripForeignState`: what it removed, as warnings.
    fn strip_foreign_state(&mut self, out: &mut Issues) {
        self.stream.strip_foreign_state(out);
    }

    /// `xrayVless::Validate` with `outbound::Validate` before it; `utls` is the global uTLS fingerprint.
    fn validate_into(&self, out: &mut Issues, utls: &str) {
        let address = self.server.trim();
        if address.is_empty() {
            out.err("server", Some("The server address is missing.".into()), "");
        } else {
            out.err("server", ck::host(address), address);
        }
        let port = self.server_port.to_string();
        if self.server_port == 0 {
            out.err(
                "server_port",
                Some("The server port is missing.".into()),
                "",
            );
        } else {
            out.err("server_port", ck::port(&port, true), &port);
        }
        self.stream.issues(out, address, utls);
        out.err("id", ck::xray_id(&self.uuid), "");
        out.err(
            "encryption",
            ck::xray_vless_encryption(&self.encryption),
            "",
        );
        out.err("flow", self.flow_problem(), &self.flow);
        out.err(
            "encryption",
            ck::xray_xdrive_encryption(&self.encryption, &self.stream.network),
            "",
        );
        out.err(
            "mux",
            ck::xray_xdrive_mux(self.mux.state(), &self.stream.network),
            "",
        );
        self.mux.issues(out);
    }

    /// `xrayVless::ParseFromJson` as an import runs it; `None` when it fails.
    pub(crate) fn parse_import(o: &Obj) -> Option<Self> {
        let mut v = Self::default();
        v.parse_json(o, &mut Diag::import()).then_some(v)
    }

    /// `StripForeignState`: what it removed, as warnings.
    pub(crate) fn strip_reported(&mut self) -> Vec<crate::diag::Issue> {
        let mut out = Issues::default();
        self.strip_foreign_state(&mut out);
        out.0
    }

    /// `Validate()` under the current settings.
    pub(crate) fn validate(&self) -> Vec<crate::diag::Issue> {
        let mut out = Issues::default();
        self.validate_into(&mut out, &crate::diag::validate::env().utls_fingerprint);
        out.0
    }

    /// The importer's `accept` for a parsed profile: `StripForeignState`, then `Validate`, appended to
    /// `issues`; the profile as stored.
    pub(crate) fn accept(mut self, issues: &mut Vec<crate::diag::Issue>) -> Outbound {
        let mut out = Issues::default();
        self.strip_foreign_state(&mut out);
        issues.append(&mut out.0);
        issues.extend(self.validate());
        Outbound::from_json(self.export())
    }

    /// `StripForeignState` and `Validate` reported into the diagnostics scope; the first error refuses.
    pub(crate) fn accept_reported(mut self) -> Result<Outbound, String> {
        let mut out = Issues::default();
        self.strip_foreign_state(&mut out);
        for issue in out.0 {
            crate::diag::report(issue);
        }
        crate::diag::mark_validate();
        let found = self.validate();
        for issue in &found {
            crate::diag::report(issue.clone());
        }
        match found.iter().find(|i| i.is_error()) {
            Some(e) => Err(e.message.clone()),
            None => Ok(Outbound::from_json(self.export())),
        }
    }
}

/// What `xrayVless::StripForeignState` reports for a stored bean (the profile service's clone).
pub(crate) fn foreign_state(bean: &Obj) -> Vec<crate::diag::Issue> {
    let mut v = XrayVless::load(bean);
    let mut out = Issues::default();
    v.strip_foreign_state(&mut out);
    out.0
}

/// `profiles.type` of a stored bean: Xray-format beans carry `protocol` where sing-box ones carry `type`.
pub fn is_xray_bean(o: &Obj) -> bool {
    !o.contains_key("type") && o.get("protocol").and_then(Value::as_str) == Some("vless")
}

/// `outbound::ExportIdentity` of a stored Xray bean: the server and the stream's identity.
pub(crate) fn export_identity(bean: &Obj) -> Value {
    let v = XrayVless::load(bean);
    if v.server.is_empty() {
        return Value::Object(v.export());
    }
    let mut o = Obj::new();
    o.insert("server".into(), v.server.clone().into());
    o.insert("server_port".into(), v.server_port.into());
    let stream = v.stream.export_identity();
    if !stream.is_empty() {
        o.insert("stream".into(), stream.into());
    }
    Value::Object(o)
}

/// `xrayVless::ParseFromLink`, reporting into the diagnostics scope; `None` when 1.4.5's parse fails.
pub(crate) fn read_link(link: &str) -> Result<Option<XrayVless>, LinkError> {
    let u = crate::links2::QtUrl::parse(link)?;
    if u.bad_port.is_some() {
        return Ok(None);
    }
    let q = &u.query;
    let mut diag = Diag::import();
    let mut v = XrayVless {
        name: u.fragment.clone().unwrap_or_default(),
        server: u.host.clone(),
        server_port: i64::from(u.port),
        uuid: u.user.clone(),
        ..XrayVless::default()
    };
    // outbound::ParseFromLink reads the dial fields, of which Xray keeps only the interface.
    crate::diag::parse::dial_link(q);
    if let Some(iface) = q.get("bind_interface") {
        v.bind_interface = iface;
    }
    let encryption = q.value("encryption");
    v.encryption = import_encryption(if encryption.is_empty() {
        "none"
    } else {
        &encryption
    });
    v.flow = import_flow(&q.value("flow"));
    // The import report names the link after the profile's address and name, parsed or not.
    let mut label = Obj::new();
    label.insert("server".into(), v.server.clone().into());
    label.insert("server_port".into(), v.server_port.into());
    label.insert("tag".into(), v.name.clone().into());
    crate::diag::stash_bean(&label);
    if !v.stream.read_link(q, &mut diag) {
        return Ok(None);
    }
    v.mux.read_link(q, &mut diag);
    v.drop_unusable_flow(&mut diag);
    if v.uuid.is_empty() || v.server.is_empty() {
        return Ok(None);
    }
    Ok(Some(v))
}

/// `xrayVless::ParseFromLink` and the import checks.
pub(crate) fn parse_link(link: &str) -> Result<Outbound, LinkError> {
    let not_parsed = || LinkError::Invalid("Could not be parsed.".into());
    match read_link(link)? {
        None => {
            crate::diag::fail_parse();
            Err(not_parsed())
        }
        Some(v) => v.accept_reported().map_err(LinkError::Invalid),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn link(l: &str) -> Value {
        Value::Object(parse_link(l).unwrap().into_json())
    }

    #[test]
    fn links_as_1_4_5_stores_them() {
        assert_eq!(
            link(
                "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&sni=www.microsoft.com&fp=chrome&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&sid=ab&type=grpc&serviceName=svc&flow=xtls-rprx-vision#reality%20grpc"
            ),
            json!({"protocol":"vless","settings":{"address":"example.com","encryption":"none","id":"11111111-2222-3333-4444-555555555555","port":443},"streamSettings":{"grpcSettings":{"serviceName":"svc"},"network":"grpc","realitySettings":{"fingerprint":"chrome","password":"SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc","serverName":"www.microsoft.com","shortId":"ab"},"security":"reality"},"tag":"reality grpc"})
        );
        assert_eq!(
            link(
                "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&flow=xtls-rprx-vision-udp443&packetEncoding=packetaddr#vision%20udp443"
            ),
            json!({"protocol":"vless","settings":{"address":"example.com","encryption":"none","flow":"xtls-rprx-vision-udp443","id":"11111111-2222-3333-4444-555555555555","port":443},"streamSettings":{"network":"raw","security":"tls","tlsSettings":{"serverName":""}},"tag":"vision udp443"})
        );
        assert_eq!(
            link(
                "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=xhttp&security=tls&sni=example.com&path=%2Fx#xhttp"
            ),
            json!({"protocol":"vless","settings":{"address":"example.com","encryption":"none","id":"11111111-2222-3333-4444-555555555555","port":443},"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"example.com"},"xhttpSettings":{"mode":"auto","path":"/x"}},"tag":"xhttp"})
        );
    }

    #[test]
    fn refusals() {
        for l in [
            "vless://u@h:443?type=xdrive#X",
            "vless://11111111-2222-3333-4444-555555555555@h:443?security=reality&type=xhttp#no key",
            "vless://11111111-2222-3333-4444-555555555555@h:443?type=kcp&mtu=10&security=tls&pcs=zz#pin",
            "vless://11111111-2222-3333-4444-555555555555@h:443?type=xhttp&encryption=mlkem#enc",
        ] {
            assert!(matches!(parse_link(l), Err(LinkError::Invalid(_))), "{l}");
        }
    }
}
