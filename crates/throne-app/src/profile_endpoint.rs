//! The profile editor's endpoint part: the Server Address box of 1.4.5's Advanced Settings
//! (`EditAdvanced::loadEndpoint`, `syncEndpoint`, `endpointFromUi`), shown as an "Advanced: Server Address"
//! section of the form, and the effective address `DialogEditProfile::updateControls` shows in place of the
//! profile's own address while an endpoint source replaces it.

use throne_model::endpoint::{EndpointMode, EndpointResolution, EndpointSource, Resolver};
use throne_model::{Outbound, Profile};

use crate::profile_form::{Form, RowView, SectionView};

/// The section's combo boxes and what they pick.
#[derive(Debug, Clone, Default)]
pub struct ProfileEndpoint {
    pub modes: Vec<EndpointMode>,
    pub list_ids: Vec<i64>,
    pub list_names: Vec<String>,
    pub mode: usize,
    pub list: usize,
    /// The section's two rows take these indexes, past the form's values.
    pub first_row: usize,
}

impl ProfileEndpoint {
    /// `loadEndpoint` for `profile`, or `None` when an endpoint source cannot replace its address
    /// (`EndpointOverrideBlocker`); `lists` are `GetAllIpLists`'s ids and names.
    pub fn load(profile: &Profile, lists: &[(i64, String)], form: &Form) -> Option<Self> {
        if !throne_model::endpoint::override_blocker(Some(profile)).is_empty() {
            return None;
        }
        let source = &profile.endpoint;
        let mut e = Self {
            list_ids: lists.iter().map(|(id, _)| *id).collect(),
            list_names: lists.iter().map(|(_, n)| n.clone()).collect(),
            first_row: form.len(),
            ..Default::default()
        };
        if source.mode == EndpointMode::IpList {
            // A gone list stays selected, so saving never points the profile at another list by itself.
            if !e.list_ids.contains(&source.ip_list_id) {
                e.list_ids.insert(0, source.ip_list_id);
                e.list_names.insert(0, "Missing list".to_owned());
            }
            e.list = (e.list_ids.iter())
                .position(|id| *id == source.ip_list_id)
                .unwrap_or(0);
        }
        e.modes = vec![EndpointMode::Inherit, EndpointMode::Own];
        // With no list the IP list mode is not offered (1.4.5 disables it).
        if !e.list_ids.is_empty() {
            e.modes.push(EndpointMode::IpList);
        }
        e.mode = e.modes.iter().position(|m| *m == source.mode).unwrap_or(0);
        Some(e)
    }

    /// Whether a form row index is one of this section's.
    pub fn owns(&self, row: usize) -> bool {
        row == self.first_row || row == self.first_row + 1
    }

    /// A combo box of the section changed.
    pub fn choose(&mut self, row: usize, index: usize) {
        if row == self.first_row {
            self.mode = index.min(self.modes.len().saturating_sub(1));
        } else {
            self.list = index.min(self.list_ids.len().saturating_sub(1));
        }
    }

    /// `endpointFromUi`.
    pub fn source(&self) -> EndpointSource {
        match self.modes.get(self.mode).copied().unwrap_or_default() {
            EndpointMode::Own => EndpointSource::own(),
            EndpointMode::IpList => {
                EndpointSource::ip_list(self.list_ids.get(self.list).copied().unwrap_or(-1))
            }
            _ => EndpointSource::default(),
        }
    }

    /// `syncEndpoint`'s hint: what the picked source (the group's while it inherits) makes the profile dial.
    pub fn hint(&self, resolver: &Resolver<'_>, gid: i64) -> String {
        let source = self.source();
        let resolution = match source.mode {
            EndpointMode::IpList => resolver.resolve(&source),
            EndpointMode::Inherit => {
                let mut probe = Profile::new(gid, Outbound::new(""));
                probe.endpoint = source;
                resolver.effective(&probe)
            }
            _ => EndpointResolution::default(),
        };
        if !resolution.address.is_empty() {
            format!(
                "Connects to {} ({}).",
                resolution.display_target(),
                resolution.origin
            )
        } else if !resolution.problem.is_empty() {
            format!(
                "{}, so the profile's own address is used.",
                resolution.problem
            )
        } else {
            String::new()
        }
    }

    /// The Server Address box as a section of two rows (mode, list), placed before the Advanced sections.
    pub fn place(&self, sections: &mut Vec<SectionView>, hint: &str) {
        let tr = |s: &str| crate::i18n::tr(s);
        let row = |index: usize, label: &str, options: Vec<String>, current: usize| RowView {
            index,
            kind: 3,
            label: tr(label),
            text: options.get(current).cloned().unwrap_or_default(),
            checked: false,
            options,
            current: current as i32,
            visible: true,
            enabled: true,
            error: String::new(),
            warning: String::new(),
            tip: String::new(),
            json: String::new(),
        };
        let mode_names = (self.modes.iter())
            .map(|m| {
                tr(match m {
                    EndpointMode::Inherit => "Inherit from group",
                    EndpointMode::Own => "Own address",
                    EndpointMode::IpList => "IP list",
                    EndpointMode::Address => "Fixed address",
                })
            })
            .collect();
        let mut mode = row(self.first_row, "Server Address", mode_names, self.mode);
        let mut list = row(
            self.first_row + 1,
            "IP list",
            self.list_names.iter().map(|n| tr(n)).collect(),
            self.list,
        );
        list.visible = self.source().mode == EndpointMode::IpList;
        if list.visible {
            list.tip = hint.to_owned();
        } else {
            mode.tip = hint.to_owned();
        }
        let section = SectionView {
            title: tr("Advanced: Server Address"),
            visible: true,
            rows: vec![mode, list],
        };
        let at = (sections.iter())
            .position(|s| s.title.starts_with("Advanced"))
            .unwrap_or(sections.len());
        sections.insert(at, section);
    }
}

/// `endpointOverride`: what an endpoint source makes the draft dial instead of its own address; nothing while
/// the draft has no single server to replace (a Hysteria2 realm) or the address is no server's.
pub fn effective(
    resolver: &Resolver<'_>,
    draft: &Profile,
    endpoint: Option<&ProfileEndpoint>,
) -> EndpointResolution {
    let Some(endpoint) = endpoint else {
        return EndpointResolution::default();
    };
    if !throne_model::endpoint::override_blocker(Some(draft)).is_empty() {
        return EndpointResolution::default();
    }
    let mut probe = draft.clone();
    probe.endpoint = endpoint.source();
    resolver.effective(&probe)
}

/// `updateControls`: while a source replaces the address, the Address row shows the effective one, disabled,
/// with where it comes from as its tip; the Port row hides when the source brings its own port.
pub fn show_effective_address(
    form: &Form,
    values: &[String],
    sections: &mut [SectionView],
    endpoint: &EndpointResolution,
) {
    if endpoint.address.is_empty() {
        return;
    }
    let (Some(server), Some(port)) = (form.index("server"), form.index("server_port")) else {
        return;
    };
    let port_overridden = endpoint.port > 0;
    let mut own = values.get(server).map_or("", |v| v.trim()).to_owned();
    let own_port: i64 = (values.get(port))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    if port_overridden && !own.is_empty() && own_port > 0 {
        own = throne_model::endpoint::display_address(&own, own_port);
    }
    let tip = if own.is_empty() {
        crate::i18n::tr("Set by %1.").replace("%1", &endpoint.origin)
    } else {
        crate::i18n::tr("Set by %1; the profile's own address is %2.")
            .replacen("%1", &endpoint.origin, 1)
            .replacen("%2", &own, 1)
    };
    for row in sections.iter_mut().flat_map(|s| s.rows.iter_mut()) {
        if row.index == server {
            row.text = endpoint.display_target();
            row.enabled = false;
            row.tip = tip.clone();
        } else if row.index == port && port_overridden {
            row.visible = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use throne_model::endpoint::ListState;

    #[test]
    fn section_and_effective_address() {
        let form = crate::profile_form::form_for("socks").unwrap();
        let mut p = Profile::new(
            1,
            throne_model::links::parse_link("socks5://s.example:1080#x").unwrap(),
        );
        p.endpoint = EndpointSource::ip_list(9);
        let lists = vec![(3, "Scan".to_owned())];
        let mut e = ProfileEndpoint::load(&p, &lists, &form).unwrap();
        assert_eq!(e.list_names, ["Missing list", "Scan"]);
        assert_eq!((e.mode, e.list), (2, 0));
        assert_eq!(e.source(), EndpointSource::ip_list(9));
        e.choose(e.first_row + 1, 1);
        assert_eq!(e.source(), EndpointSource::ip_list(3));

        let state = |id: i64| match id {
            3 => ListState::Present {
                name: "Scan".into(),
                best: Some(("104.16.0.1".into(), 2053)),
            },
            _ => ListState::Missing,
        };
        let groups = |_| Some(EndpointSource::ip_list(7));
        let r = Resolver::new(&state, &groups);
        assert_eq!(
            e.hint(&r, 1),
            "Connects to 104.16.0.1:2053 (IP list \"Scan\")."
        );
        e.choose(e.first_row, 0);
        assert_eq!(
            e.hint(&r, 1),
            "The IP list no longer exists, so the profile's own address is used."
        );
        e.choose(e.first_row, 2);
        let values = crate::profile_form::load(&form, p.outbound.json());
        let checked = crate::profile_form::check(&form, &values, p.outbound.json());
        let mut sections = crate::profile_form::view(&form, &values, &checked);
        let resolution = effective(&r, &p, Some(&e));
        e.place(&mut sections, &e.hint(&r, 1));
        show_effective_address(&form, &values, &mut sections, &resolution);
        let rows: Vec<&RowView> = sections.iter().flat_map(|s| &s.rows).collect();
        let server = rows.iter().find(|r| r.label == "Address").unwrap();
        assert_eq!(server.text, "104.16.0.1:2053");
        assert!(!server.enabled);
        assert_eq!(
            server.tip,
            "Set by IP list \"Scan\"; the profile's own address is s.example:1080."
        );
        assert!(!rows.iter().find(|r| r.label == "Port").unwrap().visible);
        assert!(
            sections
                .iter()
                .any(|s| s.title == "Advanced: Server Address")
        );

        let chain = Profile::new(1, Outbound::new("chain"));
        assert!(ProfileEndpoint::load(&chain, &lists, &form).is_none());
    }
}
