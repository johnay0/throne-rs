//! The per-type profile form's buttons (`pf_*` window actions): what 1.4.5's editors do beside reading and
//! writing their fields (Generate UUID, the WARP buttons of the WireGuard and MASQUE editors, Amnezia's
//! Generate QUIC signature).

use std::sync::Mutex;
use std::time::Duration;

use std::rc::Rc;

use crate::ui::{SharedString, VecModel};

use super::Ctx;
use crate::i18n::tr;
use crate::profile_form::new;
use throne_model::Profile;

/// A core call's answer for the form open on a profile: the rows to fill (by key), or the message to show.
type Filled = (i64, Result<Vec<(String, String)>, String>);

static DONE: Mutex<Option<Filled>> = Mutex::new(None);

/// The profile the form's Find WARP endpoint search started from (`get_draft_profile`).
static WARP_DRAFT: Mutex<Option<Profile>> = Mutex::new(None);

pub(super) const WARP_TERMS_URL: &str = "https://www.cloudflare.com/application/terms/";

impl Ctx {
    pub(super) fn form_action(&self, action: &str) {
        let (what, arg) = action.split_once(':').unwrap_or((action, ""));
        match what {
            // `EditVMess`'s uuidgen.
            "pf_uuid" => {
                let uuid = crate::profile_form::new_uuid();
                self.form_changed(|f| {
                    crate::profile_form::set_by_key(&f.form, &mut f.values, arg, &uuid)
                });
            }
            "pf_warp" => self.form_warp(arg, false),
            "pf_warp_terms" => self.form_warp(arg, true),
            "pf_quic_signature" => self.form_quic_signature(),
            "pf_warp_find" => self.form_warp_find(),
            "pf_done" => self.form_done(),
            // Debug builds: `pf_json` is the form's Edit JSON button.
            "pf_json" if cfg!(debug_assertions) => self.form_json(),
            // Debug builds: `pf_scroll:PX` scrolls the rows, for screenshots.
            "pf_scroll" if cfg!(debug_assertions) => {
                if let (Some(ui), Ok(px)) = (self.ui.upgrade(), arg.parse::<f32>()) {
                    ui.set_form_scroll(-px);
                }
            }
            "pf_set" if cfg!(debug_assertions) => {
                if let Some((key, text)) = arg.split_once(':') {
                    self.form_changed(|f| {
                        crate::profile_form::set_by_key(&f.form, &mut f.values, key, text)
                    });
                }
            }
            // The Auto Selector's tier Add / Remove / Move up / Move down: `pf_as_tier:OP:INDEX`.
            "pf_as_tier" => {
                let Some(db) = self.db() else { return };
                let (op, index) = arg.split_once(':').unwrap_or((arg, "0"));
                let index = index.parse().unwrap_or(0);
                self.form_changed(|f| {
                    crate::profile_form::autoselector::tier_action(
                        &mut f.form,
                        &mut f.values,
                        &mut f.original,
                        op,
                        index,
                        &db,
                    )
                });
            }
            "pf_as_unpin" => self.auto_selector_unpin(),
            _ => self.log(format!("Unknown profile form action {action}")),
        }
    }

    fn form_profile_id(&self) -> Option<i64> {
        self.view.borrow().form.as_ref().map(|f| f.profile_id)
    }

    /// `get_draft_profile`: the stored profile with what the form holds.
    fn form_draft(&self) -> Option<Profile> {
        let db = self.db()?;
        let view = self.view.borrow();
        let st = view.form.as_ref()?;
        let mut p = db.profile(st.profile_id).ok().flatten()?;
        p.outbound = throne_model::Outbound::from_json(crate::profile_form::store(
            &st.form,
            &st.values,
            &st.original,
        ));
        if let Some(e) = &st.endpoint {
            p.endpoint = e.source();
        }
        Some(p)
    }

    /// Runs `call` on the runtime, then fills the form if it is still open on the same profile.
    fn form_fill_later<F>(&self, call: F)
    where
        F: std::future::Future<Output = Result<Vec<(String, String)>, String>> + Send + 'static,
    {
        let Some(id) = self.form_profile_id() else {
            return;
        };
        let weak = self.ui.clone();
        self.rt.spawn(async move {
            let result = call.await;
            if let Ok(mut slot) = DONE.lock() {
                *slot = Some((id, result));
            }
            let _ = weak.upgrade_in_event_loop(|ui| ui.invoke_action("pf_done".into()));
        });
    }

    fn form_done(&self) {
        let Some((id, result)) = DONE.lock().ok().and_then(|mut s| s.take()) else {
            return;
        };
        match result {
            Err(message) => self.message(message),
            Ok(rows) if self.form_profile_id() == Some(id) => self.form_changed(|f| {
                for (key, value) in &rows {
                    crate::profile_form::set_by_key(&f.form, &mut f.values, key, value);
                }
            }),
            Ok(_) => {}
        }
    }

    /// Generate WARP config / Generate WARP identity: `ConfirmWarpTerms`, then `RegisterWarp` through the core,
    /// the editor's fields filled from the identity.
    fn form_warp(&self, mode: &str, accepted: bool) {
        let Some(db) = self.db() else { return };
        let flag = |k: &str| {
            db.setting(k)
                .ok()
                .flatten()
                .is_some_and(|v| v == "true" || v == "1")
        };
        if !flag("warp_tos_accepted") {
            if !accepted {
                let question = format!(
                    "{}\n\n{} {WARP_TERMS_URL}",
                    tr("Generating a WARP identity registers a new device with Cloudflare."),
                    tr("Do you accept the Cloudflare WARP terms of service?")
                );
                return self.confirm(&question, &format!("pf_warp_terms:{mode}"));
            }
            let _ = db.set_setting("warp_tos_accepted", "true");
        }
        let masque = mode == "masque";
        let title = if masque {
            tr("Failed to generate WARP identity")
        } else {
            tr("Failed to generate WARP config")
        };
        let request = match warp_request(&db, masque) {
            Ok(r) => r,
            Err(e) => return self.message(format!("{title}\n\n{e}")),
        };
        self.log(if masque {
            tr("Generating identity...")
        } else {
            tr("Generating config...")
        });
        let engine = self.engine.clone();
        self.form_fill_later(async move {
            let reply = warp_register(&engine, &request)
                .await
                .map_err(|e| format!("{title}\n\n{e}"))?;
            Ok(warp_rows(&reply, masque))
        });
    }

    /// `EditWireguardAmnezia::generateSignature`: I1-I5 from the core's QUIC packets to the domain typed.
    fn form_quic_signature(&self) {
        let domain = {
            let view = self.view.borrow();
            let Some(st) = view.form.as_ref() else { return };
            st.form
                .index("quic_signature_domain")
                .and_then(|i| st.values.get(i))
                .map(|d| d.trim().to_owned())
                .unwrap_or_default()
        };
        if domain.is_empty() {
            return self.message(format!(
                "{}\n\n{}",
                tr("QUIC signature"),
                tr("Type the domain to imitate first.")
            ));
        }
        let title = tr("Failed to generate QUIC signature");
        let (engine, unreachable) = (self.engine.clone(), tr("Failed to reach the core."));
        self.form_fill_later(async move {
            let fail = |e: &str| format!("{title}\n\n{e}");
            let client = engine
                .client(Duration::from_secs(10))
                .await
                .ok_or_else(|| fail(&unreachable))?;
            let reply = client
                .gen_quic_signature(&throne_proto::GenQuicSignatureRequest {
                    domain: Some(domain),
                })
                .await
                .map_err(|_| fail(&unreachable))?;
            if !reply.error().is_empty() || reply.packets.is_empty() {
                return Err(fail(reply.error()));
            }
            Ok((1..=5)
                .map(|n| {
                    (
                        format!("amnezia_wg.i{n}"),
                        reply.packets.get(n - 1).cloned().unwrap_or_default(),
                    )
                })
                .collect())
        });
    }

    /// `findWarpEndpoint`: the WARP finder on the form's draft; its Use endpoint fills the form
    /// (`form_warp_use`).
    fn form_warp_find(&self) {
        let Some(draft) = self.form_draft() else {
            return;
        };
        if self.scanner.is_none() {
            return;
        }
        let title = tr("Find WARP endpoint");
        if !throne_model::scanner::profiles::is_warp_scan_profile(&draft) {
            return self.message(format!(
                "{title}\n\n{}",
                tr("Only for Cloudflare WARP profiles.")
            ));
        }
        if let Err(e) = throne_model::scanner::profiles::clone_warp_scan_base(&draft) {
            return self.message(format!("{title}\n\n{}", tr(e)));
        }
        // `DialogWarpFinder::OverrideOrigin`.
        let origin = (self.db())
            .filter(|_| throne_model::endpoint::override_blocker(Some(&draft)).is_empty())
            .map(|db| db.with_endpoints(|e| e.effective(&draft)))
            .filter(|r| !r.address.is_empty())
            .map(|r| r.origin)
            .unwrap_or_default();
        {
            let mut view = self.view.borrow_mut();
            view.wf_profile = draft.id;
            view.wf_origin = origin;
        }
        if let Ok(mut d) = WARP_DRAFT.lock() {
            *d = Some(draft);
        }
        if let Some(ui) = self.ui.upgrade() {
            ui.set_wf_open(true);
        }
        self.warp_finder_start();
    }

    /// The finder's base: the form's draft when the search started from the form still open on `id`.
    pub(super) fn form_warp_draft(&self, id: i64) -> Option<Profile> {
        if self.form_profile_id() != Some(id) {
            return None;
        }
        WARP_DRAFT.lock().ok()?.clone().filter(|p| p.id == id)
    }

    /// `applyWarpEndpoint` into the form open on `id` rather than the stored profile; false when no form is.
    pub(super) fn form_warp_use(
        &self,
        id: i64,
        entry: &throne_model::scanner::IpListEntry,
        junk: bool,
        http2: bool,
    ) -> bool {
        if self.form_profile_id() != Some(id) {
            return false;
        }
        let Some(mut draft) = self.form_draft() else {
            return false;
        };
        let overridden = self
            .db()
            .is_some_and(|db| db.with_endpoints(|e| !e.effective(&draft).address.is_empty()));
        if !throne_model::scanner::profiles::apply_warp_endpoint(
            &mut draft, entry, junk, http2, overridden,
        ) {
            return false;
        }
        self.form_changed(|f| {
            let before = crate::profile_form::load(
                &f.form,
                &crate::profile_form::store(&f.form, &f.values, &f.original),
            );
            let after = crate::profile_form::load(&f.form, draft.outbound.json());
            for (i, (old, new)) in before.iter().zip(&after).enumerate() {
                if old != new {
                    crate::profile_form::edit(&mut f.values, i, new);
                }
            }
            if overridden && let Some(e) = f.endpoint.as_mut() {
                e.mode = (e.modes.iter())
                    .position(|m| *m == throne_model::endpoint::EndpointMode::Own)
                    .unwrap_or(e.mode);
            }
        });
        true
    }
}

/// `EditWireguard`'s and `EditMasque::applyWarpIdentity`'s fields from `RegisterWarp`'s identity.
/// `RegisterWarp`'s request (`warpProxy`, the registration domains and TLS fragmenting from the settings).
pub(super) fn warp_request(
    db: &throne_db::Database,
    masque: bool,
) -> Result<throne_proto::WarpRegisterRequest, String> {
    let flag = |k: &str| {
        db.setting(k)
            .ok()
            .flatten()
            .is_some_and(|v| v == "true" || v == "1")
    };
    let settings = crate::assemble::settings(db);
    // `warpProxy`.
    let proxy = match crate::net::route(&settings, false)? {
        None => String::new(),
        Some(p) => {
            let host = if p.host.contains(':') {
                format!("[{}]", p.host)
            } else {
                p.host
            };
            let creds = p.auth.map_or(String::new(), |(u, w)| {
                format!(
                    "{}:{}@",
                    throne_model::export::to_percent_encoding(&u),
                    throne_model::export::to_percent_encoding(&w)
                )
            });
            format!("http://{creds}{host}:{}", p.port)
        }
    };
    let hosts: Vec<String> = db
        .setting("warp_api_hosts")
        .ok()
        .flatten()
        .and_then(|v| serde_json::from_str(&v).ok())
        .unwrap_or_default();
    let fragment = flag("warp_api_tls_fragment");
    // The settings dialog checks the delay only while fragmenting is on.
    let fallback = if fragment {
        db.setting("warp_api_tls_fragment_fallback_delay")
            .ok()
            .flatten()
            .unwrap_or_default()
            .trim()
            .to_owned()
    } else {
        String::new()
    };
    Ok(throne_proto::WarpRegisterRequest {
        tunnel_type: Some(if masque { "masque" } else { "wireguard" }.into()),
        proxy: Some(proxy),
        api_hosts: hosts,
        tls_fragment: Some(fragment),
        tls_record_fragment: Some(flag("warp_api_tls_record_fragment")),
        tls_fragment_fallback_delay: Some(fallback),
    })
}

/// `RegisterWarp` through the core: the identity, or the error to show.
pub(super) async fn warp_register(
    engine: &throne_engine::Engine,
    request: &throne_proto::WarpRegisterRequest,
) -> Result<throne_proto::WarpRegisterResponse, String> {
    let unreachable = || tr("Failed to reach the core.");
    let client = engine
        .client(Duration::from_secs(10))
        .await
        .ok_or_else(unreachable)?;
    let reply = client
        .call::<_, throne_proto::WarpRegisterResponse>(
            "WarpRegister",
            request,
            Duration::from_secs(90),
        )
        .await
        .map_err(|_| unreachable())?;
    if !reply.error().is_empty() {
        return Err(reply.error().to_owned());
    }
    Ok(reply)
}

/// `GenerateWarpCamouflage`: AmneziaWG's QUIC signature packets, imitating www.cloudflare.com.
pub(super) async fn warp_camouflage(engine: &throne_engine::Engine) -> Result<Vec<String>, String> {
    let unreachable =
        || crate::settings_states::warp_camouflage(&tr("Failed to reach the core."), Vec::new());
    let Some(client) = engine.client(Duration::from_secs(10)).await else {
        return unreachable();
    };
    match client
        .gen_quic_signature(&throne_proto::GenQuicSignatureRequest {
            domain: Some("www.cloudflare.com".into()),
        })
        .await
    {
        Ok(reply) => crate::settings_states::warp_camouflage(reply.error(), reply.packets.clone()),
        Err(_) => unreachable(),
    }
}

fn warp_rows(reply: &throne_proto::WarpRegisterResponse, masque: bool) -> Vec<(String, String)> {
    let mut rows: Vec<(String, String)> = Vec::new();
    let mut put = |k: &str, v: String| rows.push((k.to_owned(), v));
    let (ipv4, ipv6) = (reply.ipv4(), reply.ipv6());
    put("private_key", reply.private_key().to_owned());
    if masque {
        put("peer_public_key", reply.peer_public_key().to_owned());
        let mut addresses = Vec::new();
        if !ipv4.is_empty() {
            addresses.push(format!("{ipv4}/32"));
        }
        if !ipv6.is_empty() {
            addresses.push(format!("{ipv6}/128"));
        }
        put("address", addresses.join(","));
    } else {
        put("peers.0.public_key", reply.peer_public_key().to_owned());
        put("address", format!("{ipv4}/32,{ipv6}/128"));
        put("peers.0.persistent_keepalive_interval", "30".into());
        put(
            "peers.0.reserved",
            reply
                .reserved
                .iter()
                .map(i32::to_string)
                .collect::<Vec<_>>()
                .join(","),
        );
    }
    put("mtu", "1280".into());
    // The endpoint goes into the dialog's address and port fields.
    let endpoint = reply.endpoint();
    if let Some(sep) = endpoint.rfind(':').filter(|s| *s > 0) {
        let host = &endpoint[..sep];
        let host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        put("server", host.to_owned());
        put("server_port", endpoint[sep + 1..].to_owned());
    }
    rows
}

impl Ctx {
    /// What the open form shows from the database beside its fields (the Auto Selector's groups, tiers, pool and
    /// plan summary), brought up to date before each render.
    pub(super) fn form_derived(&self) {
        let Some(db) = self.db() else { return };
        self.form_retype(&db);
        let mut view = self.view.borrow_mut();
        let Some(f) = view.form.as_mut() else { return };
        crate::profile_form::extras::derive(&f.form, &mut f.values);
        if f.form.profile_type == "autoselector" {
            crate::profile_form::autoselector::refresh(
                &mut f.form,
                &mut f.values,
                &mut f.original,
                f.profile_id,
                f.gid,
                &db,
            );
        }
    }

    /// "Use automatic" (`pinned_clear`): the pin is released and saved at once, and a running selector chooses
    /// again on its measurements.
    fn auto_selector_unpin(&self) {
        let Some(db) = self.db() else { return };
        let Some(id) = self.view.borrow().form.as_ref().map(|f| f.profile_id) else {
            return;
        };
        if let Some(mut p) = db.profile(id).ok().flatten()
            && let Some(mut settings) = throne_model::autoselector::settings_of(&p)
        {
            settings.pinned_id = -1;
            p.outbound = throne_model::Outbound::from_json(settings.export());
            if let Err(e) = throne_db::health::notify("save_profile", db.save_profile(&p)) {
                self.log(format!("[{}] {e}", p.name()));
            }
        }
        self.form_changed(|f| {
            crate::profile_form::autoselector::unpin(&f.form, &mut f.values, &mut f.original)
        });
        self.auto_selector_action("select", String::new());
    }

    /// `on_menu_add_from_input_triggered`: the editor on a new Auto Selector in the current group, with 1.4.5's
    /// Type combo box over every type.
    pub(super) fn open_new_profile(&self) {
        let Some(db) = self.db() else { return };
        let Some(state) = self.new_form_state(&db, "autoselector") else {
            return;
        };
        if let Some(ui) = self.ui.upgrade() {
            ui.set_form_error(SharedString::new());
            ui.set_form_title(tr("New profile").into());
        }
        self.view.borrow_mut().form = Some(state);
        self.render_form(None);
    }

    fn new_form_state(&self, db: &throne_db::Database, choice: &str) -> Option<super::FormState> {
        let settings = crate::assemble::settings(db);
        let gid = self.current_gid()?;
        let (form, values, original) = new::form_for_new(choice, db, &settings)?;
        Some(super::FormState {
            profile_id: -1,
            form,
            original,
            values,
            endpoint: None,
            gid,
            rows: Vec::new(),
            sections: Rc::new(VecModel::default()),
        })
    }

    /// `typeSelected`: another type in the new profile's Type combo box opens that type's form on a fresh bean;
    /// Proxy Chain opens the chain editor on a new chain.
    fn form_retype(&self, db: &throne_db::Database) {
        let (choice, gid) = {
            let view = self.view.borrow();
            let Some(f) = view.form.as_ref().filter(|f| f.profile_id < 0) else {
                return;
            };
            let Some(choice) = new::chosen(&f.form, &f.values) else {
                return;
            };
            if choice == new::choice_of(&f.form, &f.original) {
                return;
            }
            (choice, f.gid)
        };
        if choice == "chain" {
            self.view.borrow_mut().form = None;
            if let Some(ui) = self.ui.upgrade() {
                ui.set_form_title(SharedString::new());
            }
            let mut chain = Profile::new(
                gid,
                throne_model::Outbound::from_json(new::fresh_bean("chain")),
            );
            chain.id = -1;
            chain.profile_type = "chain".into();
            return self.open_chain(&chain);
        }
        let state = self.new_form_state(db, choice);
        self.view.borrow_mut().form = state;
    }

    /// `DialogEditProfile::accept` on a new profile: `ProfileService::Add` into the group.
    pub(super) fn form_add(&self, out: serde_json::Map<String, serde_json::Value>) {
        use throne_model::diag::config::Refusal;
        let (Some(ui), Some(db)) = (self.ui.upgrade(), self.db()) else {
            return;
        };
        let Some((gid, kind)) =
            (self.view.borrow().form.as_ref()).map(|f| (f.gid, f.form.profile_type.clone()))
        else {
            return;
        };
        let mut profile = Profile::new(gid, throne_model::Outbound::from_json(out.clone()));
        profile.id = -1;
        profile.profile_type = kind;
        let env = throne_model::diag::validate::Env::from_settings(&crate::assemble::settings(&db));
        let hop = |id: i64| {
            db.profile(id)
                .ok()
                .flatten()
                .map(|p| p.profile_type.clone())
        };
        let result = throne_model::diag::validate::with_env(env, || {
            throne_model::diag::config::apply_window(&profile, out, &hop)
        });
        let (outbound, warnings) = match result {
            Ok(r) => r,
            Err(Refusal::Status(_, _, message)) => return self.render_form(Some(&message)),
            Err(Refusal::NotPorted(what)) => {
                return ui
                    .set_form_error(format!("{what} is not supported by throne-rs yet.").into());
            }
        };
        profile.outbound = outbound;
        let id = match db.insert_profile(&mut profile) {
            Ok(id) => id,
            Err(throne_db::DbError::NoSuchGroup(_)) => {
                return self.message(tr("This group no longer exists."));
            }
            Err(e) => return ui.set_form_error(e.to_string().into()),
        };
        let _ = db.reposition_profiles(&[id], throne_model::group_order::SortInput::Membership);
        for w in warnings {
            self.log(format!("[{}] {w}", profile.name()));
        }
        ui.set_form_title(SharedString::new());
        self.view.borrow_mut().form = None;
        self.reload_profiles();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply() -> throne_proto::WarpRegisterResponse {
        throne_proto::WarpRegisterResponse {
            private_key: Some("priv".into()),
            peer_public_key: Some("peer".into()),
            endpoint: Some("[2606:4700:d0::a29f:c001]:2408".into()),
            ipv4: Some("172.16.0.2".into()),
            ipv6: Some("2606:4700:110::1".into()),
            reserved: vec![1, 2, 3],
            ..Default::default()
        }
    }

    #[test]
    fn warp_identity_fills_the_wireguard_and_masque_fields() {
        let rows = warp_rows(&reply(), false);
        let get = |rows: &[(String, String)], k: &str| {
            rows.iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        };
        assert_eq!(get(&rows, "peers.0.public_key"), "peer");
        assert_eq!(get(&rows, "address"), "172.16.0.2/32,2606:4700:110::1/128");
        assert_eq!(get(&rows, "peers.0.reserved"), "1,2,3");
        assert_eq!(get(&rows, "peers.0.persistent_keepalive_interval"), "30");
        assert_eq!(get(&rows, "mtu"), "1280");
        assert_eq!(get(&rows, "server"), "2606:4700:d0::a29f:c001");
        assert_eq!(get(&rows, "server_port"), "2408");
        let rows = warp_rows(&reply(), true);
        assert_eq!(get(&rows, "peer_public_key"), "peer");
        assert_eq!(get(&rows, "peers.0.reserved"), "");
        // Every key is a row of its form.
        for (kind, masque) in [("wireguard", false), ("masque", true)] {
            let form = crate::profile_form::form_for(kind).unwrap();
            for (key, _) in warp_rows(&reply(), masque) {
                assert!(form.index(&key).is_some(), "{kind}: {key}");
            }
        }
    }
}
