//! The core RPCs the scanner calls (`API::Client::ScanProbe`, `QueryScan`, `StopScan`, `ScanURLTest`,
//! `ScanCheckNetwork`), with 1.4.5's timeouts.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use throne_ipc::{CoreClient, IpcError};
use throne_proto as pb;

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The core's error text when it answered with one (`coreError`); empty when it did not answer at all.
pub type CoreResult<T> = Result<T, String>;

/// `RPC.cpp`'s fixed bounds for QueryScan and StopScan.
const QUERY_TIMEOUT: Duration = Duration::from_millis(5000);

pub trait ScanCore: Send + Sync {
    fn scan_probe(
        &self,
        req: pb::ScanProbeRequest,
        timeout: Duration,
    ) -> BoxFut<'_, CoreResult<pb::ScanProbeResponse>>;

    fn query_scan(
        &self,
        session_id: String,
        after_seq: i64,
    ) -> BoxFut<'_, CoreResult<pb::QueryScanResponse>>;

    fn stop_scan(&self, session_id: String) -> BoxFut<'_, ()>;

    fn scan_url_test(
        &self,
        req: pb::ScanUrlTestRequest,
        timeout: Duration,
    ) -> BoxFut<'_, CoreResult<pb::TestResp>>;

    /// The call's own bound is `timeout_ms` + 5 s, so it outlasts the core's dial deadline.
    fn scan_check_network(
        &self,
        req: pb::ScanCheckNetworkRequest,
    ) -> BoxFut<'_, CoreResult<pb::ScanCheckNetworkResponse>>;
}

fn core_error(e: IpcError) -> String {
    match e {
        IpcError::Core(message) => message,
        _ => String::new(),
    }
}

fn check_timeout(req: &pb::ScanCheckNetworkRequest) -> Duration {
    Duration::from_millis(u64::try_from(req.timeout_ms()).unwrap_or(0) + 5000)
}

impl ScanCore for CoreClient {
    fn scan_probe(
        &self,
        req: pb::ScanProbeRequest,
        timeout: Duration,
    ) -> BoxFut<'_, CoreResult<pb::ScanProbeResponse>> {
        Box::pin(async move {
            self.call("ScanProbe", &req, timeout)
                .await
                .map_err(core_error)
        })
    }

    fn query_scan(
        &self,
        session_id: String,
        after_seq: i64,
    ) -> BoxFut<'_, CoreResult<pb::QueryScanResponse>> {
        Box::pin(async move {
            let req = pb::QueryScanRequest {
                session_id: Some(session_id),
                after_seq: Some(after_seq),
            };
            self.call("QueryScan", &req, QUERY_TIMEOUT)
                .await
                .map_err(core_error)
        })
    }

    fn stop_scan(&self, session_id: String) -> BoxFut<'_, ()> {
        Box::pin(async move {
            let req = pb::StopScanRequest {
                session_id: Some(session_id),
            };
            let _ = self
                .call::<_, pb::EmptyResp>("StopScan", &req, QUERY_TIMEOUT)
                .await;
        })
    }

    fn scan_url_test(
        &self,
        req: pb::ScanUrlTestRequest,
        timeout: Duration,
    ) -> BoxFut<'_, CoreResult<pb::TestResp>> {
        Box::pin(async move {
            self.call("ScanURLTest", &req, timeout)
                .await
                .map_err(core_error)
        })
    }

    fn scan_check_network(
        &self,
        req: pb::ScanCheckNetworkRequest,
    ) -> BoxFut<'_, CoreResult<pb::ScanCheckNetworkResponse>> {
        Box::pin(async move {
            self.call("ScanCheckNetwork", &req, check_timeout(&req))
                .await
                .map_err(core_error)
        })
    }
}

/// The running core of an [`throne_engine::Engine`] (`API::defaultClient`): every call fails at once while
/// no core is connected.
#[derive(Clone)]
pub struct EngineCore(pub throne_engine::Engine);

impl EngineCore {
    async fn client(&self) -> CoreResult<CoreClient> {
        self.0.client(Duration::ZERO).await.ok_or_else(String::new)
    }
}

impl ScanCore for EngineCore {
    fn scan_probe(
        &self,
        req: pb::ScanProbeRequest,
        timeout: Duration,
    ) -> BoxFut<'_, CoreResult<pb::ScanProbeResponse>> {
        Box::pin(async move {
            let client = self.client().await?;
            ScanCore::scan_probe(&client, req, timeout).await
        })
    }

    fn query_scan(
        &self,
        session_id: String,
        after_seq: i64,
    ) -> BoxFut<'_, CoreResult<pb::QueryScanResponse>> {
        Box::pin(async move {
            let client = self.client().await?;
            ScanCore::query_scan(&client, session_id, after_seq).await
        })
    }

    fn stop_scan(&self, session_id: String) -> BoxFut<'_, ()> {
        Box::pin(async move {
            if let Ok(client) = self.client().await {
                ScanCore::stop_scan(&client, session_id).await;
            }
        })
    }

    fn scan_url_test(
        &self,
        req: pb::ScanUrlTestRequest,
        timeout: Duration,
    ) -> BoxFut<'_, CoreResult<pb::TestResp>> {
        Box::pin(async move {
            let client = self.client().await?;
            ScanCore::scan_url_test(&client, req, timeout).await
        })
    }

    fn scan_check_network(
        &self,
        req: pb::ScanCheckNetworkRequest,
    ) -> BoxFut<'_, CoreResult<pb::ScanCheckNetworkResponse>> {
        Box::pin(async move {
            let client = self.client().await?;
            ScanCore::scan_check_network(&client, req).await
        })
    }
}
