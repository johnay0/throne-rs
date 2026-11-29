//! `Engine::ProfileService::ReadConfig` / `CheckConfigEdit` / `ApplyConfig` (`src/engine/services/ProfileService.cpp`)
//! without the database: the caller looks profiles up and saves the result.

use serde_json::{Map, Value};

use super::{Issue, Scope, has_error};
use crate::links::LinkError;
use crate::{Outbound, Profile};

/// Why a profile config read or edit was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// A 1.4.5 answer: status, code, message.
    Status(u16, &'static str, String),
    /// Something 1.4.5 does that throne-rs cannot yet.
    NotPorted(String),
}

/// `profileServiceForeignReason`: why only Throne's window may edit the profile, empty when the API may.
pub fn foreign_reason(profile: &Profile) -> Result<String, Refusal> {
    if profile.kind() == "extracore" {
        return Ok(
            "Extra Core profiles run programs, so only Throne's window can edit them".into(),
        );
    }
    Ok(
        match foreign_field(profile.kind(), profile.outbound.json()) {
            None => String::new(),
            Some(f) if f.is_empty() => "It sets something only Throne's window can set".into(),
            Some(f) => format!("It sets {f}, which only Throne's window can set"),
        },
    )
}

/// The field of the first issue `StripForeignState` reports for a stored bean of `kind` (loaded as
/// `ParseFromJson` loads a database row, on a clone); `None` when it removes nothing.
pub fn foreign_field(kind: &str, bean: &Map<String, Value>) -> Option<String> {
    match kind {
        "openvpn" => crate::vpn::OpenVpn::from_json(bean, false)
            .and_then(|p| p.foreign_state_field())
            .map(str::to_owned),
        "openconnect" => crate::vpn::OpenConnect::from_json(bean, false)
            .and_then(|p| p.foreign_state_field())
            .map(str::to_owned),
        "xrayvless" => crate::xray::foreign_state(bean)
            .first()
            .map(|i| i.field.clone()),
        "custom" => crate::custom::foreign_state(bean)
            .first()
            .map(|i| i.field.clone()),
        _ => None,
    }
}

/// `ExportToJson` of a stored profile for the types whose model normalises what the database holds.
pub fn exported_outbound(profile: &Profile) -> Map<String, Value> {
    let bean = profile.outbound.json();
    match profile.kind() {
        "xrayvless" => crate::xray::XrayVless::load(bean).export(),
        "custom" => crate::custom::Custom::from_json(bean)
            .unwrap_or(crate::custom::Custom {
                name: String::new(),
                subtype: String::new(),
                config: String::new(),
            })
            .to_json(),
        "tailscale" => crate::tailscale::Tailscale::from_json(bean)
            .unwrap_or_default()
            .to_json(),
        _ => bean.clone(),
    }
}

/// `CheckConfigEdit` for an existing profile: the foreign reason as 403.
pub fn check_edit(profile: &Profile) -> Result<(), Refusal> {
    let reason = foreign_reason(profile)?;
    if reason.is_empty() {
        Ok(())
    } else {
        Err(Refusal::Status(403, "not_editable", reason))
    }
}

/// What `ApplyConfig` takes: exactly one is set.
pub enum ConfigInput {
    Outbound(Map<String, Value>),
    Link(String),
}

/// A hop of a chain as `profileServiceCheckHops` sees it: its profile type, if the profile exists.
pub type HopLookup<'a> = &'a dyn Fn(i64) -> Option<String>;

fn invalid(summary: String, lines: &[String]) -> Refusal {
    let mut message = summary;
    if !lines.is_empty() {
        message += "\n";
        message += &lines.join("\n");
    }
    Refusal::Status(422, "invalid_profile", message)
}

/// `chain::ParseFromJson` + `ExportToJson`.
fn parse_chain(o: &Map<String, Value>) -> Option<Map<String, Value>> {
    if o.is_empty() {
        return None;
    }
    let name = o.get("name").and_then(Value::as_str).unwrap_or_default();
    let list: Vec<Value> = o
        .get("list")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|v| {
                    let n = v
                        .as_f64()
                        .filter(|f| f.fract() == 0.0)
                        .map_or(0, |f| f as i64);
                    Value::from(n)
                })
                .collect()
        })
        .unwrap_or_default();
    let mut out = Map::new();
    out.insert("name".into(), name.into());
    out.insert("type".into(), "chain".into());
    out.insert("list".into(), list.into());
    Some(out)
}

/// `profileServiceCheckHops`.
fn check_hops(profile_id: i64, bean: &Map<String, Value>, hop: HopLookup) -> Vec<Issue> {
    let mut issues = Vec::new();
    let mut selector_seen = false;
    let list: Vec<i64> = bean
        .get("list")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_i64).collect())
        .unwrap_or_default();
    for (i, id) in list.iter().enumerate() {
        let problem = match hop(*id) {
            None => "does not exist",
            Some(kind) if *id == profile_id || kind == "chain" => {
                "is a chain, which cannot be a hop"
            }
            Some(kind) if kind == "autoselector" => {
                let second = selector_seen;
                selector_seen = true;
                if second {
                    "is a second auto selector; a chain can hold only one"
                } else {
                    continue;
                }
            }
            Some(_) => continue,
        };
        issues.push(Issue::error(
            "list",
            format!("Hop {} (profile {id}) {problem}", i + 1),
        ));
    }
    issues
}

/// `ApplyConfig` after `CheckConfigEdit`: the parsed outbound to store and the warning lines.
pub fn apply(
    profile: &Profile,
    input: &ConfigInput,
    hop: HopLookup,
) -> Result<(Outbound, Vec<String>), Refusal> {
    let kind = profile.kind().to_owned();
    let link_input = matches!(input, ConfigInput::Link(_));
    if link_input
        && crate::export_link(&profile.outbound)
            .unwrap_or_default()
            .is_empty()
    {
        return Err(invalid(
            format!("{kind} profiles have no share link; send the outbound instead"),
            &[],
        ));
    }
    if matches!(
        kind.as_str(),
        "xrayvless" | "custom" | "tailscale" | "autoselector"
    ) {
        return apply_own(profile, input, &kind);
    }
    if !super::validate::ported(&kind) {
        return Err(Refusal::NotPorted(format!(
            "Editing {kind} profiles through the API"
        )));
    }
    let scope = Scope::new();
    let parsed: Option<Map<String, Value>> = match input {
        ConfigInput::Link(link) => match crate::links::parse_link_as(&kind, link.trim()) {
            Ok(o) => Some(o.into_json()),
            Err(LinkError::Unported { .. }) => {
                return Err(Refusal::NotPorted(format!("Parsing this {kind} link")));
            }
            Err(_) => None,
        },
        ConfigInput::Outbound(o) if kind == "chain" => parse_chain(o),
        ConfigInput::Outbound(o) if kind == "openvpn" || kind == "openconnect" => {
            let parsed = if kind == "openvpn" {
                crate::vpn::OpenVpn::from_json(o, true)
                    .map(|mut p| (p.strip_issues(), p.to_json(), p.type_issues()))
            } else {
                crate::vpn::OpenConnect::from_json(o, true)
                    .map(|mut p| (p.strip_issues(), p.to_json(), p.type_issues()))
            };
            match parsed {
                Some((stripped, json, type_issues)) if !has_error(&scope.issues()) => {
                    if !stripped.is_empty() {
                        let mut lines: Vec<String> = Vec::new();
                        for issue in &stripped {
                            let line = format!("{}: only Throne's window can set it", issue.field);
                            if !lines.contains(&line) {
                                lines.push(line);
                            }
                        }
                        return Err(invalid(
                            "The profile sets what only Throne's window can set".into(),
                            &lines,
                        ));
                    }
                    super::validate_ext::set_parsed_issues(type_issues);
                    let _ = crate::singbox::validate(&json);
                    Some(json)
                }
                Some((_, json, _)) => Some(json),
                None => None,
            }
        }
        ConfigInput::Outbound(o) => {
            // `ParseFromJson` takes only its own sing-box type (Hysteria both versions).
            let given = o.get("type").and_then(Value::as_str).unwrap_or_default();
            let own = given == kind || (kind == "hysteria" && given == "hysteria2");
            if o.is_empty() || !own {
                None
            } else {
                match crate::singbox::entry(&Value::Object(o.clone())) {
                    crate::singbox::Entry::Profile(out) => Some(out.into_json()),
                    crate::singbox::Entry::Unported(_, what) => {
                        return Err(Refusal::NotPorted(what));
                    }
                    _ => None,
                }
            }
        }
    };
    let issues = scope.issues();
    let validated = scope.validated();
    let parse_failed = scope.parse_failed();
    let split = scope.validate_start().unwrap_or(issues.len());
    drop(scope);
    let (parse_issues, model_issues) = issues.split_at(split);
    let error_lines = |list: &[Issue]| -> Vec<String> {
        list.iter()
            .filter(|i| i.is_error())
            .map(Issue::line)
            .collect()
    };
    // 1.4.5's parsers fail only on a few of the errors they report (a shadowsocks userinfo, a ShadowTLS version);
    // after the others they still return a profile, which counts as unparsable.
    let fails_parse = parse_failed
        || !has_error(parse_issues)
        || parse_issues
            .iter()
            .any(|i| i.is_error() && matches!(i.field.as_str(), "userinfo" | "version"));
    if parsed.is_none() && !validated && fails_parse {
        let summary = if link_input {
            format!("The link is not a {kind} link")
        } else {
            format!("The outbound is not a valid {kind} outbound")
        };
        return Err(invalid(summary, &error_lines(parse_issues)));
    }
    if has_error(parse_issues) {
        return Err(invalid(
            "The profile could not be parsed".into(),
            &error_lines(parse_issues),
        ));
    }
    let mut model: Vec<Issue> = model_issues.to_vec();
    if kind == "chain"
        && let Some(bean) = &parsed
    {
        model = super::validate::issues("chain", bean);
        model.extend(check_hops(profile.id, bean, hop));
    }
    let all: Vec<&Issue> = parse_issues.iter().chain(model.iter()).collect();
    let errors: Vec<String> = all
        .iter()
        .filter(|i| i.is_error())
        .map(|i| i.line())
        .collect();
    if !errors.is_empty() || parsed.is_none() {
        return Err(invalid("The profile is not valid".into(), &errors));
    }
    let warnings: Vec<String> = all
        .iter()
        .filter(|i| !i.is_error())
        .map(|i| i.line())
        .collect();
    let mut bean = parsed.unwrap_or_default();
    let mut outbound = Outbound::from_json(std::mem::take(&mut bean));
    // A link seldom carries the name the profile has here.
    if link_input && outbound.name().is_empty() {
        let name = profile.name().to_owned();
        if kind == "chain" {
            outbound.json_mut().insert("name".into(), name.into());
        } else {
            outbound.set_name(&name);
        }
    }
    Ok((outbound, warnings))
}

/// What the window's editor saves (`DialogEditProfile::accept`, then `ProfileService::Save`): the edited bean
/// once its `Validate` finds no error. Direct and Extra Core, which `ApplyConfig` takes only from the window, and
/// OpenVPN/OpenConnect and Xray VLESS, whose editors may set what only the window can set, are stored as their `ExportToJson`
/// writes them; the other types go through [`apply`] as the JSON editor does.
pub fn apply_window(
    profile: &Profile,
    bean: Map<String, Value>,
    hop: HopLookup,
) -> Result<(Outbound, Vec<String>), Refusal> {
    let kind = profile.kind().to_owned();
    let stored = match kind.as_str() {
        "direct" => {
            let mut out = bean.clone();
            out.insert("type".into(), "direct".into());
            if out.get("tag").and_then(Value::as_str) == Some("") {
                out.remove("tag");
            }
            out
        }
        "extracore" => extracore_json(&bean),
        // Loaded as the database loader reads it: what the window's editor wrote, nothing normalised away, the
        // download leg's key logs included.
        "xrayvless" => crate::xray::XrayVless::load(&bean).export(),
        "openvpn" => crate::vpn::OpenVpn::from_json(&bean, false)
            .map(|p| p.to_json())
            .ok_or_else(|| invalid("The outbound is not a valid openvpn outbound".into(), &[]))?,
        "openconnect" => crate::vpn::OpenConnect::from_json(&bean, false)
            .map(|p| p.to_json())
            .ok_or_else(|| {
                invalid(
                    "The outbound is not a valid openconnect outbound".into(),
                    &[],
                )
            })?,
        _ => return apply(profile, &ConfigInput::Outbound(bean), hop),
    };
    let issues = super::validate::issues(&kind, &stored);
    let errors: Vec<String> = issues
        .iter()
        .filter(|i| i.is_error())
        .map(Issue::line)
        .collect();
    if !errors.is_empty() {
        return Err(invalid("The profile is not valid".into(), &errors));
    }
    let warnings = issues
        .iter()
        .filter(|i| !i.is_error())
        .map(Issue::line)
        .collect();
    Ok((Outbound::from_json(stored), warnings))
}

/// `extracore::ParseFromJson` + `ExportToJson`: every field written, with the bean's defaults.
pub fn extracore_json(o: &Map<String, Value>) -> Map<String, Value> {
    let text = |k: &str, d: &str| -> Value {
        o.get(k)
            .map_or(d, |v| v.as_str().unwrap_or_default())
            .into()
    };
    let mut out = Map::new();
    out.insert("name".into(), text("name", ""));
    out.insert("type".into(), "extracore".into());
    out.insert("socks_address".into(), text("socks_address", "127.0.0.1"));
    let port = o.get("socks_port").map_or(1080, |v| {
        v.as_i64()
            .or_else(|| v.as_f64().map(|f| f as i64))
            .unwrap_or(0)
    });
    out.insert("socks_port".into(), port.into());
    out.insert("extra_core_path".into(), text("extra_core_path", ""));
    out.insert("extra_core_args".into(), text("extra_core_args", ""));
    out.insert("extra_core_conf".into(), text("extra_core_conf", ""));
    out.insert(
        "no_logs".into(),
        o.get("no_logs")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            .into(),
    );
    out
}

/// A profile parsed for `ApplyConfig` that keeps its own shape: its `StripForeignState`, `Validate` and
/// stored bean.
trait OwnShape {
    fn foreign(&mut self) -> Vec<Issue>;
    fn issues(&self) -> Vec<Issue>;
    fn bean(&self) -> Map<String, Value>;
    fn name(&self) -> String;
    fn set_name(&mut self, name: &str);
}

impl OwnShape for crate::xray::XrayVless {
    fn foreign(&mut self) -> Vec<Issue> {
        self.strip_reported()
    }
    fn issues(&self) -> Vec<Issue> {
        self.validate()
    }
    fn bean(&self) -> Map<String, Value> {
        self.export()
    }
    fn name(&self) -> String {
        self.name.clone()
    }
    fn set_name(&mut self, name: &str) {
        self.name = name.to_owned();
    }
}

impl OwnShape for crate::custom::Custom {
    fn foreign(&mut self) -> Vec<Issue> {
        let (issues, rewritten) = crate::custom::strip(&self.subtype, &self.config);
        if let Some(config) = rewritten {
            self.config = config;
        }
        issues
    }
    fn issues(&self) -> Vec<Issue> {
        crate::custom::validate(&self.subtype, &self.config)
    }
    fn bean(&self) -> Map<String, Value> {
        self.to_json()
    }
    fn name(&self) -> String {
        self.name.clone()
    }
    fn set_name(&mut self, name: &str) {
        self.name = name.to_owned();
    }
}

impl OwnShape for crate::tailscale::Tailscale {
    fn foreign(&mut self) -> Vec<Issue> {
        Vec::new()
    }
    fn issues(&self) -> Vec<Issue> {
        crate::tailscale::Tailscale::issues(self)
    }
    fn bean(&self) -> Map<String, Value> {
        self.to_json()
    }
    fn name(&self) -> String {
        self.name.clone()
    }
    fn set_name(&mut self, name: &str) {
        self.name = name.to_owned();
    }
}

impl OwnShape for crate::autoselector::AutoSelector {
    fn foreign(&mut self) -> Vec<Issue> {
        Vec::new()
    }
    fn issues(&self) -> Vec<Issue> {
        crate::autoselector::AutoSelector::issues(self)
    }
    fn bean(&self) -> Map<String, Value> {
        self.export()
    }
    fn name(&self) -> String {
        self.name.clone()
    }
    fn set_name(&mut self, name: &str) {
        self.name = name.to_owned();
    }
}

/// `ApplyConfig` for the types that keep their own shape (Xray VLESS, custom, Tailscale, auto selector), step
/// by step as 1.4.5 runs it.
fn apply_own(
    profile: &Profile,
    input: &ConfigInput,
    kind: &str,
) -> Result<(Outbound, Vec<String>), Refusal> {
    let link_input = matches!(input, ConfigInput::Link(_));
    let scope = Scope::new();
    let mut parsed: Option<Box<dyn OwnShape>> = match (kind, input) {
        ("xrayvless", ConfigInput::Link(link)) => crate::xray::read_link(link.trim())
            .ok()
            .flatten()
            .map(|v| Box::new(v) as Box<dyn OwnShape>),
        ("xrayvless", ConfigInput::Outbound(o)) => {
            crate::xray::XrayVless::parse_import(o).map(|v| Box::new(v) as Box<dyn OwnShape>)
        }
        ("tailscale", ConfigInput::Link(link)) => {
            crate::tailscale::Tailscale::from_link(link.trim())
                .map(|t| Box::new(t) as Box<dyn OwnShape>)
        }
        ("tailscale", ConfigInput::Outbound(o)) => {
            crate::tailscale::Tailscale::from_json(o).map(|t| Box::new(t) as Box<dyn OwnShape>)
        }
        ("autoselector", ConfigInput::Outbound(o)) => {
            crate::autoselector::AutoSelector::parse(o).map(|s| Box::new(s) as Box<dyn OwnShape>)
        }
        ("custom", ConfigInput::Outbound(o)) => {
            crate::custom::Custom::from_json(o).map(|c| Box::new(c) as Box<dyn OwnShape>)
        }
        _ => None,
    };
    let issues = scope.take();
    drop(scope);
    let mut errors: Vec<String> = issues
        .iter()
        .filter(|i| i.is_error())
        .map(Issue::line)
        .collect();
    let Some(outbound) = parsed.as_mut() else {
        let summary = if link_input {
            format!("The link is not a {kind} link")
        } else {
            format!("The outbound is not a valid {kind} outbound")
        };
        return Err(invalid(summary, &errors));
    };
    if !errors.is_empty() {
        return Err(invalid("The profile could not be parsed".into(), &errors));
    }
    // A link seldom carries the name the profile has here.
    if link_input && outbound.name().is_empty() {
        outbound.set_name(profile.name());
    }
    let foreign = outbound.foreign();
    if !foreign.is_empty() {
        let mut fields: Vec<String> = Vec::new();
        for issue in &foreign {
            let field = if issue.field.is_empty() {
                kind
            } else {
                &issue.field
            };
            let line = format!("{field}: only Throne's window can set it");
            if !fields.contains(&line) {
                fields.push(line);
            }
        }
        return Err(invalid(
            "The profile sets what only Throne's window can set".into(),
            &fields,
        ));
    }
    let mut warnings = Vec::new();
    for issue in issues.iter().chain(outbound.issues().iter()) {
        if issue.is_error() {
            errors.push(issue.line());
        } else {
            warnings.push(issue.line());
        }
    }
    if !errors.is_empty() {
        return Err(invalid("The profile is not valid".into(), &errors));
    }
    Ok((Outbound::from_json(outbound.bean()), warnings))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn profile(kind: &str, bean: Value) -> Profile {
        let mut p = Profile::new(1, Outbound::from_json(bean.as_object().cloned().unwrap()));
        p.id = 7;
        p.profile_type = kind.into();
        p
    }

    fn message(r: Refusal) -> String {
        match r {
            Refusal::Status(_, _, m) => m,
            Refusal::NotPorted(w) => w,
        }
    }

    #[test]
    fn link_edits_warn_and_keep_the_name() {
        let p = profile(
            "trojan",
            json!({"type": "trojan", "tag": "old", "server": "t.example.com", "server_port": 443, "password": "p"}),
        );
        let none = |_: i64| None;
        let (out, warnings) = apply(
            &p,
            &ConfigInput::Link("trojan://pw@x.example.com:8443".into()),
            &none,
        )
        .unwrap();
        assert_eq!(out.name(), "old");
        assert_eq!(
            warnings,
            [
                "security: The link sets neither security nor sni, so the profile connects without TLS, which most Trojan servers refuse."
            ]
        );
        let refused = apply(
            &p,
            &ConfigInput::Link("trojan://@x.example.com:443?sni=x".into()),
            &none,
        );
        assert_eq!(
            message(refused.unwrap_err()),
            "The profile is not valid\npassword: This field is required."
        );
    }

    #[test]
    fn chain_hops_are_checked() {
        let p = profile("chain", json!({"type": "chain", "name": "c", "list": [1]}));
        let hop = |id: i64| match id {
            1 => Some("socks".to_owned()),
            2 | 7 => Some("chain".to_owned()),
            _ => None,
        };
        let refused = apply(
            &p,
            &ConfigInput::Outbound(json!({"list": [1, 2, 9, 7]}).as_object().cloned().unwrap()),
            &hop,
        );
        assert_eq!(
            message(refused.unwrap_err()),
            "The profile is not valid\nlist: Hop 2 (profile 2) is a chain, which cannot be a hop\nlist: Hop 3 (profile 9) does not exist\nlist: Hop 4 (profile 7) is a chain, which cannot be a hop"
        );
        let link = apply(&p, &ConfigInput::Link("socks5://1.1.1.1:1".into()), &hop);
        assert_eq!(
            message(link.unwrap_err()),
            "chain profiles have no share link; send the outbound instead"
        );
    }

    #[test]
    fn foreign_state_reasons() {
        let p = profile(
            "openvpn",
            json!({"type": "openvpn", "server": "v", "otp_profile_id": 2}),
        );
        assert_eq!(
            foreign_reason(&p).unwrap(),
            "It sets otp_profile_id, which only Throne's window can set"
        );
        let e = profile("extracore", json!({"type": "extracore"}));
        assert!(check_edit(&e).is_err());
        let s = profile(
            "socks",
            json!({"type": "socks", "server": "s", "server_port": 1}),
        );
        assert_eq!(foreign_reason(&s).unwrap(), "");
        let c = profile(
            "custom",
            json!({"type": "custom", "subtype": "xrayfullconfig", "config": "{\"env\": {\"A\": \"1\"}}"}),
        );
        assert_eq!(
            foreign_reason(&c).unwrap(),
            "It sets env, which only Throne's window can set"
        );
        let x = profile(
            "xrayvless",
            json!({"protocol": "vless", "settings": {"address": "a", "port": 1, "id": "i"},
                   "streamSettings": {"network": "xhttp", "xhttpSettings": {"extra": {"downloadSettings":
                       {"address": "d", "tlsSettings": {"masterKeyLog": "/k"}}}}}}),
        );
        assert_eq!(
            foreign_reason(&x).unwrap(),
            "It sets streamSettings.xhttpSettings.extra.downloadSettings.tlsSettings.masterKeyLog, which only Throne's window can set"
        );
    }
}
