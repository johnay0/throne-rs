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
pub use stream::{XrayStream, XrayTls};

use crate::Outbound;
use crate::links::LinkError;
use crate::settings::Settings;
use checks::{self as ck, Check, check};
use json::{Obj, int, object, text};

/// Notes a parse leaves for the importer (`ParseDiag`): only errors refuse a profile.
#[derive(Debug, Default)]
pub(crate) struct Diag {
    /// `ParseDiag::Active()`: an import, which normalises and drops values; the DB loader keeps them.
    pub importing: bool,
    pub error: Option<String>,
    /// A value was dropped or ignored with a warning (`!issues.isEmpty()` in `Parser::xrayOutbound`).
    pub warned: bool,
    /// Something 1.4.5 imports that throne-rs cannot.
    pub unported: Option<String>,
}

impl Diag {
    pub(crate) fn import() -> Self {
        Self {
            importing: true,
            ..Self::default()
        }
    }

    pub(crate) fn error(&mut self, message: String) {
        if self.error.is_none() {
            self.error = Some(message);
        }
    }

    pub(crate) fn warn(&mut self) {
        self.warned = true;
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

    fn read_link(&mut self, q: &crate::tls::LinkQuery) {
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
                if ck::int(t, -1, ck::XRAY_MUX_MAX_COUNT).is_none()
                    && let Some(n) = ck::to_int(t)
                {
                    *target = Some(n);
                }
            }
        }
        if let Some(v) = q.get("mux_xudp_proxy_udp443") {
            let t = v.trim();
            if ck::one_of(t, ck::XUDP_PROXY_UDP443_MODES).is_none() {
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
            if importing && ck::int(&value.to_string(), -1, ck::XRAY_MUX_MAX_COUNT).is_some() {
                diag.warn();
                continue;
            }
            *target = Some(value);
        }
        if o.contains_key("xudpProxyUDP443") {
            let v = text(o.get("xudpProxyUDP443"));
            if !importing || ck::one_of(&v, ck::XUDP_PROXY_UDP443_MODES).is_none() {
                self.xudp_proxy_udp443 = v;
            } else {
                diag.warn();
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

    fn validate(&self) -> Check {
        if !self.is_custom() {
            return None;
        }
        for v in [
            self.concurrency,
            self.max_connections,
            self.xudp_concurrency,
        ]
        .into_iter()
        .flatten()
        {
            check!(ck::int(&v.to_string(), -1, ck::XRAY_MUX_MAX_COUNT));
        }
        ck::one_of(&self.xudp_proxy_udp443, ck::XUDP_PROXY_UDP443_MODES)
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

    /// `dropUnusableXrayVlessFlow`; true when the flow went.
    fn drop_unusable_flow(&mut self) -> bool {
        if self.flow_problem().is_some() {
            self.flow.clear();
            return true;
        }
        false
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
            if self.drop_unusable_flow() {
                diag.warn();
            }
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

    /// `xrayVless::StripForeignState`.
    fn strip_foreign_state(&mut self) {
        self.stream.strip_foreign_state();
    }

    /// The errors of `xrayVless::Validate`.
    fn validate(&self) -> Check {
        let address = self.server.trim();
        if address.is_empty() {
            return Some("The server address is missing.".into());
        }
        check!(ck::host(address));
        if self.server_port == 0 {
            return Some("The server port is missing.".into());
        }
        check!(ck::port(&self.server_port.to_string(), true));
        check!(self.stream.validate());
        check!(ck::xray_id(&self.uuid));
        check!(ck::xray_vless_encryption(&self.encryption));
        check!(self.flow_problem());
        check!(ck::xray_xdrive_encryption(
            &self.encryption,
            &self.stream.network
        ));
        check!(ck::xray_xdrive_mux(self.mux.state(), &self.stream.network));
        self.mux.validate()
    }

    /// The importer's `accept`: strip, then validate; the profile as stored.
    pub(crate) fn accept(mut self) -> Result<Outbound, String> {
        self.strip_foreign_state();
        if let Some(problem) = self.validate() {
            return Err(problem);
        }
        Ok(Outbound::from_json(self.export()))
    }
}

/// Whether `xrayVless::StripForeignState` would remove anything from a stored bean.
pub(crate) fn strips_foreign_state(bean: &Obj) -> bool {
    let mut v = XrayVless::load(bean);
    let before = v.export();
    v.strip_foreign_state();
    v.export() != before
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

/// `xrayVless::ParseFromLink` and the import checks.
pub(crate) fn parse_link(link: &str) -> Result<Outbound, LinkError> {
    let not_parsed = || LinkError::Invalid("Could not be parsed.".into());
    let u = crate::links2::QtUrl::parse(link)?;
    if u.bad_port.is_some() {
        return Err(not_parsed());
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
    if !v.stream.read_link(q, &mut diag) {
        return Err(LinkError::Invalid(
            diag.error.unwrap_or_else(|| "Could not be parsed.".into()),
        ));
    }
    v.mux.read_link(q);
    v.drop_unusable_flow();
    if v.uuid.is_empty() || v.server.is_empty() {
        return Err(not_parsed());
    }
    v.accept().map_err(LinkError::Invalid)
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
