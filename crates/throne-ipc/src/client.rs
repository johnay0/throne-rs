//! Multiplexed request/response client over an accepted core connection.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use prost::Message;
use throne_proto::{self as pb, WireDefaults};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, WriteHalf};
use tokio::sync::{Mutex, oneshot};

use crate::IpcError;
use crate::frame::{encode_request, read_response};

/// Matches `kIOTimeoutMs` in Throne's `include/api/RPC.h`.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

type Pending =
    Arc<std::sync::Mutex<Option<HashMap<u32, oneshot::Sender<Result<Vec<u8>, String>>>>>>;

/// Where a failed call's line goes (`MW_show_log` in `src/api/RPC.cpp`).
pub type FailureLog = Arc<dyn Fn(String) + Send + Sync>;

/// The name 1.4.5's `IPC call %1 failed` line gives a method (`__func__` of its `API::Client` member);
/// `None` for the calls whose failure it does not report (`QueryStats`).
fn client_function(method: &str) -> Option<&str> {
    Some(match method {
        "QueryStats" => return None,
        "StopTest" => "StopTests",
        "QuerySpeedTest" => "QueryCurrentSpeedTests",
        "IsPrivileged" => "Privileges",
        other => other,
    })
}

/// The user-log lines of a failed call: the core's error payload (`[Core error]`), a malformed reply, and
/// `NOT_OK`'s "IPC call %1 failed" (code 1 for a timeout or an error status, 0 for a malformed reply).
pub fn failure_lines(method: &str, err: &IpcError) -> Vec<String> {
    let mut lines = Vec::new();
    match err {
        IpcError::Core(msg) => lines.push(format!("[Core error] {msg}")),
        IpcError::Protocol(msg) => lines.push(format!("[RPC] dropped malformed response: {msg}")),
        _ => {}
    }
    if method == "QueryConnections" {
        if !matches!(err, IpcError::Protocol(_)) {
            lines.push("Failed to query connections: IPC error".to_owned());
        }
        return lines;
    }
    let Some(name) = client_function(method) else {
        return lines;
    };
    lines.push(match err {
        IpcError::Closed => format!("IPC call {name} failed: the core is not connected"),
        IpcError::Protocol(_) => format!("IPC call {name} failed (code 0)"),
        _ => format!("IPC call {name} failed (code 1)"),
    });
    lines
}

/// Cheap to clone; every clone shares one connection.
#[derive(Clone)]
pub struct CoreClient {
    inner: Arc<Inner>,
}

struct Inner {
    writer: Mutex<Box<dyn AsyncWrite + Send + Unpin>>,
    pending: Pending,
    next_id: AtomicU32,
    failure_log: std::sync::RwLock<Option<FailureLog>>,
}

impl CoreClient {
    /// Takes ownership of a connected stream and spawns the response reader on the current runtime.
    pub fn new<S>(stream: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (mut reader, writer): (_, WriteHalf<S>) = tokio::io::split(stream);
        let pending: Pending = Arc::new(std::sync::Mutex::new(Some(HashMap::new())));
        let reader_pending = pending.clone();
        tokio::spawn(async move {
            loop {
                match read_response(&mut reader).await {
                    Ok(Some(resp)) => {
                        let tx = reader_pending
                            .lock()
                            .expect("pending lock")
                            .as_mut()
                            .and_then(|m| m.remove(&resp.req_id));
                        match tx {
                            Some(tx) => {
                                let _ = tx.send(resp.body);
                            }
                            None => tracing::warn!(
                                req_id = resp.req_id,
                                "core answered an unknown request"
                            ),
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        tracing::warn!("core connection read failed: {e}");
                        break;
                    }
                }
            }
            // Dropping the senders wakes every waiter with `Closed`, and new calls fail fast.
            reader_pending.lock().expect("pending lock").take();
        });
        Self {
            inner: Arc::new(Inner {
                writer: Mutex::new(Box::new(writer)),
                pending,
                next_id: AtomicU32::new(1),
                failure_log: std::sync::RwLock::new(None),
            }),
        }
    }

    /// The user log that failed calls report to (the core's error payloads and `IPC call ... failed`).
    pub fn set_failure_log(&self, log: FailureLog) {
        if let Ok(mut l) = self.inner.failure_log.write() {
            *l = Some(log);
        }
    }

    fn report(&self, method: &str, err: &IpcError) {
        let log = self.inner.failure_log.read().ok().and_then(|l| l.clone());
        if let Some(log) = log {
            for line in failure_lines(method, err) {
                log(line);
            }
        }
    }

    pub fn is_closed(&self) -> bool {
        self.inner.pending.lock().expect("pending lock").is_none()
    }

    pub async fn call_raw(
        &self,
        method: &str,
        payload: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, IpcError> {
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let frame = encode_request(id, method, payload)?;
        let (tx, rx) = oneshot::channel();
        {
            let mut guard = self.inner.pending.lock().expect("pending lock");
            let map = guard.as_mut().ok_or(IpcError::Closed)?;
            map.insert(id, tx);
        }
        let unregister = || {
            if let Some(map) = self.inner.pending.lock().expect("pending lock").as_mut() {
                map.remove(&id);
            }
        };
        {
            let mut w = self.inner.writer.lock().await;
            if let Err(e) = async {
                w.write_all(&frame).await?;
                w.flush().await
            }
            .await
            {
                unregister();
                return Err(e.into());
            }
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(Ok(body))) => Ok(body),
            Ok(Ok(Err(msg))) => Err(IpcError::Core(msg)),
            Ok(Err(_)) => Err(IpcError::Closed),
            Err(_) => {
                unregister();
                Err(IpcError::Timeout(method.to_owned()))
            }
        }
    }

    /// Sends `req` with its declared defaults filled in, as Throne's C++ client does
    /// (see `throne_proto::WireDefaults`); the core crashes on some fields left off the wire.
    pub async fn call<Req: Message + WireDefaults + Clone, Resp: Message + Default>(
        &self,
        method: &str,
        req: &Req,
        timeout: Duration,
    ) -> Result<Resp, IpcError> {
        let mut req = req.clone();
        req.fill_wire_defaults();
        let body = match self.call_raw(method, &req.encode_to_vec(), timeout).await {
            Ok(body) => body,
            Err(e) => {
                self.report(method, &e);
                return Err(e);
            }
        };
        Resp::decode(body.as_slice()).map_err(|e| {
            self.report(method, &IpcError::Protocol(e.to_string()));
            IpcError::Protocol(format!("{method}: bad response: {e}"))
        })
    }
}

/// One typed method per entry in the core's handler table (`core/internal/rpc/dispatch.go`).
macro_rules! rpc_methods {
    ($($fn_name:ident => $method:literal ($req:ty) -> $resp:ty;)*) => {
        impl CoreClient {
            $(
                pub async fn $fn_name(&self, req: &$req) -> Result<$resp, IpcError> {
                    self.call($method, req, DEFAULT_TIMEOUT).await
                }
            )*
        }

        /// Method names the client knows, in handler-table order.
        pub const METHODS: &[&str] = &[$($method),*];
    };
}

rpc_methods! {
    start => "Start"(pb::LoadConfigReq) -> pb::ErrorResp;
    stop => "Stop"(pb::EmptyReq) -> pb::ErrorResp;
    check_config => "CheckConfig"(pb::LoadConfigReq) -> pb::ErrorResp;
    test => "Test"(pb::TestReq) -> pb::TestResp;
    stop_test => "StopTest"(pb::EmptyReq) -> pb::EmptyResp;
    query_url_test => "QueryURLTest"(pb::EmptyReq) -> pb::QueryUrlTestResponse;
    ip_test => "IPTest"(pb::IpTestRequest) -> pb::IpTestResp;
    query_ip_test => "QueryIPTest"(pb::EmptyReq) -> pb::QueryIpTestResponse;
    query_stats => "QueryStats"(pb::EmptyReq) -> pb::QueryStatsResp;
    query_connections => "QueryConnections"(pb::EmptyReq) -> pb::QueryConnectionsResp;
    query_connection_count => "QueryConnectionCount"(pb::EmptyReq) -> pb::QueryConnectionCountResp;
    close_connections => "CloseConnections"(pb::CloseConnectionsRequest) -> pb::CloseConnectionsResponse;
    list_processes => "ListProcesses"(pb::EmptyReq) -> pb::ListProcessesResponse;
    query_auto_selectors => "QueryAutoSelectors"(pb::EmptyReq) -> pb::QueryAutoSelectorsResponse;
    auto_selector_action => "AutoSelectorAction"(pb::AutoSelectorActionRequest) -> pb::ErrorResp;
    is_privileged => "IsPrivileged"(pb::EmptyReq) -> pb::IsPrivilegedResponse;
    get_default_interface => "GetDefaultInterface"(pb::EmptyReq) -> pb::GetDefaultInterfaceResponse;
    speed_test => "SpeedTest"(pb::SpeedTestRequest) -> pb::SpeedTestResponse;
    query_speed_test => "QuerySpeedTest"(pb::EmptyReq) -> pb::QuerySpeedTestResponse;
    query_country_test => "QueryCountryTest"(pb::EmptyReq) -> pb::QueryCountryTestResponse;
    gen_wg_key_pair => "GenWgKeyPair"(pb::EmptyReq) -> pb::GenWgKeyPairResponse;
    warp_register => "WarpRegister"(pb::WarpRegisterRequest) -> pb::WarpRegisterResponse;
    gen_quic_signature => "GenQuicSignature"(pb::GenQuicSignatureRequest) -> pb::GenQuicSignatureResponse;
    install_dashboard => "InstallDashboard"(pb::InstallDashboardRequest) -> pb::ErrorResp;
    query_vpn_status => "QueryVPNStatus"(pb::VpnStatusRequest) -> pb::VpnStatusResponse;
    submit_vpn_challenge => "SubmitVPNChallenge"(pb::SubmitVpnChallengeRequest) -> pb::ErrorResp;
    cancel_vpn_challenge => "CancelVPNChallenge"(pb::SubmitVpnChallengeRequest) -> pb::ErrorResp;
    capture_diagnostics => "CaptureDiagnostics"(pb::DiagnosticsRequest) -> pb::DiagnosticsResponse;
    stop_diagnostics => "StopDiagnostics"(pb::EmptyReq) -> pb::EmptyResp;
    update_rule_sets => "UpdateRuleSets"(pb::EmptyReq) -> pb::UpdateRuleSetsResponse;
    scan_probe => "ScanProbe"(pb::ScanProbeRequest) -> pb::ScanProbeResponse;
    query_scan => "QueryScan"(pb::QueryScanRequest) -> pb::QueryScanResponse;
    stop_scan => "StopScan"(pb::StopScanRequest) -> pb::EmptyResp;
    scan_url_test => "ScanURLTest"(pb::ScanUrlTestRequest) -> pb::TestResp;
    scan_check_network => "ScanCheckNetwork"(pb::ScanCheckNetworkRequest) -> pb::ScanCheckNetworkResponse;
    resolve_domains => "ResolveDomains"(pb::ResolveDomainsRequest) -> pb::ResolveDomainsResponse;
    test_route => "TestRoute"(pb::TestRouteRequest) -> pb::TestRouteResponse;
    service_test => "ServiceTest"(pb::ServiceTestRequest) -> pb::ServiceTestResponse;
    query_service_test => "QueryServiceTest"(pb::EmptyReq) -> pb::QueryServiceTestResponse;
    parse_service_checks => "ParseServiceChecks"(pb::ParseServiceChecksRequest) -> pb::ParseServiceChecksResponse;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_lines_as_1_4_5() {
        assert_eq!(
            failure_lines("Start", &IpcError::Closed),
            ["IPC call Start failed: the core is not connected"]
        );
        assert_eq!(
            failure_lines("StopTest", &IpcError::Timeout("StopTest".into())),
            ["IPC call StopTests failed (code 1)"]
        );
        assert_eq!(
            failure_lines("Test", &IpcError::Core("boom".into())),
            ["[Core error] boom", "IPC call Test failed (code 1)"]
        );
        assert_eq!(
            failure_lines("QueryStats", &IpcError::Core("x".into())),
            ["[Core error] x"]
        );
        assert!(failure_lines("QueryStats", &IpcError::Closed).is_empty());
        assert_eq!(
            failure_lines("QueryConnections", &IpcError::Closed),
            ["Failed to query connections: IPC error"]
        );
    }
}
