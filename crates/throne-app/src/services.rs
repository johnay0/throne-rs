//! Service checks (`src/engine/tests/ServiceChecks.cpp`, `TestRunner::runServiceSession`): which services a
//! profile's exit can reach. The definitions are the core's embedded ones, or a newer copy downloaded at
//! most once a day into `service_checks.json`; results are stored on the profile as compact JSON.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use serde_json::{Value, json};
use throne_engine::Engine;
use throne_ipc::CoreClient;
use throne_proto as pb;

const CHECKS_URL: &str =
    "https://raw.githubusercontent.com/throneproj/routeprofiles/servicecheck/checks-v1.json";
const ATTEMPT_INTERVAL_SECS: i64 = 24 * 60 * 60;
const MAX_BYTES: u64 = 256 * 1024;
const VERSION: i32 = 1;
const BATCH_SIZE: usize = 25;
const CONCURRENCY: i32 = 4;
const REQUEST_TIMEOUT_MS: i32 = 10000;
/// `kMaxServiceCheckProfiles`.
pub const MAX_PROFILES: usize = 100;

#[derive(Debug, Clone)]
pub struct Category {
    pub id: String,
    pub name: String,
    pub icon: String,
}

/// `ServiceChecks::Definitions`: the document to send (empty = the core's embedded one) and what it lists.
#[derive(Debug, Clone, Default)]
pub struct Definitions {
    pub text: String,
    pub categories: Vec<Category>,
    pub check_ids: Vec<String>,
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

async fn parse(client: &CoreClient, text: &str) -> Result<pb::ParseServiceChecksResponse, String> {
    client
        .parse_service_checks(&pb::ParseServiceChecksRequest {
            checks: Some(text.to_owned()),
        })
        .await
        .map_err(|e| e.to_string())
}

fn usable(parsed: &pb::ParseServiceChecksResponse) -> bool {
    parsed.error().is_empty() && parsed.version() == VERSION
}

/// `serviceChecksRefresh`: a newer valid download replaces the cache; at most one attempt a day.
async fn refresh(
    client: &CoreClient,
    dir: &Path,
    settings: &throne_model::Settings,
    cached: &mut String,
    parsed: &mut Option<pb::ParseServiceChecksResponse>,
) {
    let meta_path = dir.join("service_checks.meta.json");
    let meta: Value = std::fs::read(&meta_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let mut etag = meta["etag"].as_str().unwrap_or_default().to_owned();
    let attempted = meta["attempted_at"].as_i64().unwrap_or(0);
    let now = now();
    // A stamp in the future means the clock went back.
    if attempted > 0 && attempted <= now && now - attempted < ATTEMPT_INTERVAL_SECS {
        return;
    }
    let write_meta = |etag: &str| {
        let _ = std::fs::write(
            &meta_path,
            json!({"etag": etag, "attempted_at": now}).to_string(),
        );
    };
    write_meta(&etag);
    let url = throne_config::jsdelivr_link(CHECKS_URL, settings.ruleset_mirror);
    let route = crate::net::route(settings, false);
    let mut headers = Vec::new();
    // The ETag is only worth sending while the copy it names is still there.
    if parsed.is_some() && !etag.is_empty() {
        headers.push(("If-None-Match", etag.clone()));
    }
    let fetched = tokio::task::spawn_blocking(move || {
        throne_sub::http_get_via(
            &url,
            &headers,
            MAX_BYTES,
            throne_sub::DEFAULT_USER_AGENT,
            false,
            route,
        )
    })
    .await;
    let (status, response_headers, body) = match fetched {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            tracing::warn!("[Service check] Definitions download failed: {e}");
            return;
        }
        Err(_) => return,
    };
    if status == 304 {
        return;
    }
    let text = String::from_utf8_lossy(&body).into_owned();
    match parse(client, &text).await {
        Ok(fresh) if usable(&fresh) => {
            if std::fs::write(dir.join("service_checks.json"), &body).is_err() {
                return;
            }
            etag = response_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("etag"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            write_meta(&etag);
            *cached = text;
            *parsed = Some(fresh);
        }
        Ok(fresh) => tracing::warn!(
            "[Service check] Downloaded definitions rejected: {}",
            if fresh.error().is_empty() {
                format!("unsupported version {}", fresh.version())
            } else {
                fresh.error().to_owned()
            }
        ),
        Err(e) => tracing::warn!("[Service check] Downloaded definitions rejected: {e}"),
    }
}

/// `serviceChecksPick`: the cached copy when it is valid and newer than the embedded one.
pub async fn definitions(
    client: &CoreClient,
    dir: &Path,
    settings: &throne_model::Settings,
    refresh_now: bool,
) -> Result<Definitions, String> {
    let embedded = parse(client, "").await?;
    if !embedded.error().is_empty() {
        return Err(embedded.error().to_owned());
    }
    let mut cached = std::fs::read(dir.join("service_checks.json"))
        .ok()
        .filter(|b| b.len() as u64 <= MAX_BYTES)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    let mut parsed = None;
    if !cached.is_empty()
        && let Ok(p) = parse(client, &cached).await
        && usable(&p)
    {
        parsed = Some(p);
    }
    if refresh_now {
        refresh(client, dir, settings, &mut cached, &mut parsed).await;
    }
    let (text, picked) = match parsed {
        Some(p) if p.revision() > embedded.revision() => (cached, p),
        _ => (String::new(), embedded),
    };
    Ok(Definitions {
        text,
        categories: picked
            .categories
            .iter()
            .map(|c| Category {
                id: c.id().to_owned(),
                name: c.name().to_owned(),
                icon: c.icon().to_owned(),
            })
            .collect(),
        check_ids: picked.checks.iter().map(|c| c.id().to_owned()).collect(),
    })
}

/// `ServiceChecks::ResultJson`: what a profile stores in `service_checks`.
pub fn result_json(result: &pb::ServiceTestResult, categories: &[Category], at: i64) -> String {
    let error = result.error();
    if !error.is_empty() {
        return json!({"at": at, "error": error}).to_string();
    }
    let mut used: Vec<String> = Vec::new();
    let checks: Vec<Value> = result
        .checks
        .iter()
        .map(|c| {
            if !used.iter().any(|u| u == c.category()) {
                used.push(c.category().to_owned());
            }
            json!({
                "id": c.id(), "name": c.name(), "cat": c.category(),
                "status": c.status(), "region": c.region(), "note": c.note(),
            })
        })
        .collect();
    let mut cats = Vec::new();
    for category in categories {
        if let Some(i) = used.iter().position(|u| *u == category.id) {
            used.remove(i);
            cats.push(json!({"id": category.id, "name": category.name, "icon": category.icon}));
        }
    }
    // A check naming a category the definitions do not list still gets a section.
    for id in used {
        cats.push(json!({"id": id, "name": id, "icon": ""}));
    }
    let ip: Vec<Value> = result
        .ip_info
        .iter()
        .map(|i| {
            json!({
                "provider": i.provider(), "ip": i.ip(), "cc": i.country_code(), "asn": i.asn(),
                "org": i.org(), "type": i.r#type(), "risk": i.risk_score(), "flags": i.flags,
                "error": i.error(),
            })
        })
        .collect();
    json!({"at": at, "error": "", "cats": cats, "checks": checks, "ip": ip}).to_string()
}

/// `testRunnerServiceRpcTimeoutMs`.
fn rpc_timeout(tags: usize) -> Duration {
    let rounds = (tags.max(1) as u64).div_ceil(CONCURRENCY as u64);
    Duration::from_millis(rounds * 200_000 + 60_000)
}

/// `runServiceSession`: up to 100 profiles, 25 a batch; an aborted check keeps the previous result.
pub async fn service_test_cancellable(
    engine: &Engine,
    db_path: &Path,
    ids: &[i64],
    ctl: &crate::testrunner::Control,
) -> Result<usize> {
    let db = throne_db::Database::open(db_path)?;
    let settings = crate::assemble::settings(&db);
    let disabled: Vec<String> = db
        .setting("service_check_disabled")?
        .and_then(|raw| serde_json::from_str::<Vec<String>>(&raw).ok())
        .unwrap_or_default();
    let client = engine
        .client(throne_engine::supervisor::CONNECT_TIMEOUT)
        .await
        .context("the core is not running")?;
    let dir = db_path.parent().unwrap_or(Path::new("."));
    let defs = definitions(&client, dir, &settings, true)
        .await
        .map_err(|e| anyhow::anyhow!("Service check failed: {e}"))?;
    // `Enabled`.
    let only: Vec<String> = defs
        .check_ids
        .iter()
        .filter(|id| !disabled.contains(id))
        .cloned()
        .collect();
    if only.is_empty() {
        anyhow::bail!(
            "No services are selected for the service check. Choose them in Basic Settings."
        );
    }
    let mut profiles = Vec::new();
    for &id in ids {
        if let Some(p) = db.profile(id)?
            && p.profile_type != "autoselector"
        {
            profiles.push(p);
        }
    }
    if profiles.len() > MAX_PROFILES {
        anyhow::bail!(
            "A service check can test up to 100 profiles at a time. Select fewer profiles."
        );
    }
    let mut tested = 0;
    for batch in profiles.chunks(BATCH_SIZE) {
        if ctl.stopped() {
            break;
        }
        let built = match crate::vpn_auth::with_otp(db_path, || {
            crate::assemble::build_test(&db, &settings, batch)
        }) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!("Failed to build test config for batch: {e}");
                continue;
            }
        };
        // Each custom full config on its own, through its default outbound.
        for (id, config) in &built.full_configs {
            let req = pb::ServiceTestRequest {
                config: Some(config.to_string()),
                use_default_outbound: Some(true),
                max_concurrency: Some(CONCURRENCY),
                test_timeout_ms: Some(REQUEST_TIMEOUT_MS),
                checks: Some(defs.text.clone()),
                only: only.clone(),
                ..Default::default()
            };
            if let Ok(resp) = client
                .call::<_, pb::ServiceTestResponse>("ServiceTest", &req, rpc_timeout(1))
                .await
            {
                for r in &resp.results {
                    let error = r.error();
                    if error.contains("test aborted") || error.contains("context canceled") {
                        continue;
                    }
                    db.set_service_checks(*id, &result_json(r, &defs.categories, now()))?;
                    tested += 1;
                    ctl.progressed();
                }
            }
        }
        if built.outbound_tags.is_empty() {
            continue;
        }
        let mut req = pb::ServiceTestRequest {
            config: Some(built.config.to_string()),
            outbound_tags: built.outbound_tags.clone(),
            max_concurrency: Some(CONCURRENCY),
            test_timeout_ms: Some(REQUEST_TIMEOUT_MS),
            checks: Some(defs.text.clone()),
            only: only.clone(),
            ..Default::default()
        };
        if let Some(xray) = &built.xray {
            req.need_xray = Some(true);
            req.xray_config = Some(xray.to_string());
        }
        req.xray_full_configs = built
            .xray_full_configs
            .iter()
            .map(|c| c.to_string())
            .collect();
        if !built.xray_dns_strategy.is_empty() {
            req.xray_outbound_dns_strategy = Some(built.xray_dns_strategy.clone());
        }
        let tags: std::collections::HashMap<String, i64> =
            built.tag_profiles.clone().into_iter().collect();
        let resp = match client
            .call::<_, pb::ServiceTestResponse>(
                "ServiceTest",
                &req,
                rpc_timeout(built.outbound_tags.len()),
            )
            .await
        {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("Service check failed: {e}");
                continue;
            }
        };
        for r in &resp.results {
            let Some(&id) = tags.get(r.outbound_tag()) else {
                continue;
            };
            let error = r.error();
            if error.contains("test aborted") || error.contains("context canceled") {
                continue;
            }
            if !error.is_empty() {
                tracing::info!("service check error: {error}");
            }
            db.set_service_checks(id, &result_json(r, &defs.categories, now()))?;
            tested += 1;
            ctl.progressed();
        }
    }
    Ok(tested)
}
