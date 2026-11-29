//! The per-type profile form's buttons (`pf_*` window actions): what 1.4.5's editors do beside reading and
//! writing their fields (Generate UUID, the WARP buttons of the WireGuard and MASQUE editors, Amnezia's
//! Generate QUIC signature).

use std::sync::Mutex;
use std::time::Duration;

use super::Ctx;
use crate::i18n::tr;
use throne_model::Profile;

/// A core call's answer for the form open on a profile: the rows to fill (by key), or the message to show.
type Filled = (i64, Result<Vec<(String, String)>, String>);

static DONE: Mutex<Option<Filled>> = Mutex::new(None);

/// The profile the form's Find WARP endpoint search started from (`get_draft_profile`).
static WARP_DRAFT: Mutex<Option<Profile>> = Mutex::new(None);

const WARP_TERMS_URL: &str = "https://www.cloudflare.com/application/terms/";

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
        let settings = crate::assemble::settings(&db);
        // `warpProxy`.
        let proxy = match crate::net::route(&settings, false) {
            Ok(None) => String::new(),
            Ok(Some(p)) => {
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
            Err(e) => return self.message(format!("{title}\n\n{e}")),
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
        let request = throne_proto::WarpRegisterRequest {
            tunnel_type: Some(if masque { "masque" } else { "wireguard" }.into()),
            proxy: Some(proxy),
            api_hosts: hosts,
            tls_fragment: Some(fragment),
            tls_record_fragment: Some(flag("warp_api_tls_record_fragment")),
            tls_fragment_fallback_delay: Some(fallback),
        };
        self.log(if masque {
            tr("Generating identity...")
        } else {
            tr("Generating config...")
        });
        let (engine, unreachable) = (self.engine.clone(), tr("Failed to reach the core."));
        self.form_fill_later(async move {
            let fail = |e: &str| format!("{title}\n\n{e}");
            let client = engine
                .client(Duration::from_secs(10))
                .await
                .ok_or_else(|| fail(&unreachable))?;
            let reply = client
                .call::<_, throne_proto::WarpRegisterResponse>(
                    "WarpRegister",
                    &request,
                    Duration::from_secs(90),
                )
                .await
                .map_err(|_| fail(&unreachable))?;
            if !reply.error().is_empty() {
                return Err(fail(reply.error()));
            }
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
        let mut view = self.view.borrow_mut();
        let Some(f) = view.form.as_mut() else { return };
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
            if let Err(e) = db.save_profile(&p) {
                self.log(format!("[{}] {e}", p.name()));
            }
        }
        self.form_changed(|f| {
            crate::profile_form::autoselector::unpin(&f.form, &mut f.values, &mut f.original)
        });
        self.auto_selector_action("select", String::new());
    }
}
