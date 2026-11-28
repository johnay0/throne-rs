//! Drives the client against an in-process fake core speaking the Go side's framing.
#![cfg(unix)]

use std::time::Duration;

use prost::Message;
use throne_ipc::{CoreClient, IpcError, IpcListener};
use throne_proto as pb;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

/// Reads one request the way `rpc.Serve` does.
async fn read_request(s: &mut UnixStream) -> Option<(u32, String, Vec<u8>)> {
    let id = s.read_u32_le().await.ok()?;
    let mlen = s.read_u16_le().await.ok()?;
    let mut m = vec![0; mlen as usize];
    s.read_exact(&mut m).await.ok()?;
    let plen = s.read_u32_le().await.ok()?;
    let mut p = vec![0; plen as usize];
    s.read_exact(&mut p).await.ok()?;
    Some((id, String::from_utf8(m).unwrap(), p))
}

async fn write_response(s: &mut UnixStream, id: u32, status: u8, data: &[u8]) {
    s.write_u32_le(id).await.unwrap();
    s.write_u8(status).await.unwrap();
    s.write_u32_le(data.len() as u32).await.unwrap();
    s.write_all(data).await.unwrap();
}

#[tokio::test]
async fn multiplexed_calls_errors_and_close() {
    let listener = IpcListener::bind().unwrap();
    let path = listener.full_name();
    let own_pid = std::process::id();

    let core = tokio::spawn(async move {
        let mut s = UnixStream::connect(&path).await.unwrap();
        // Collect three requests, then answer them in reverse to prove id matching.
        let mut reqs = Vec::new();
        for _ in 0..3 {
            reqs.push(read_request(&mut s).await.unwrap());
        }
        for (id, method, payload) in reqs.into_iter().rev() {
            match method.as_str() {
                "IsPrivileged" => {
                    let resp = pb::IsPrivilegedResponse {
                        has_privilege: Some(true),
                        core_pid: Some(42),
                        ..Default::default()
                    };
                    write_response(&mut s, id, 0, &resp.encode_to_vec()).await;
                }
                "CheckConfig" => {
                    let req = pb::LoadConfigReq::decode(payload.as_slice()).unwrap();
                    let resp = pb::ErrorResp {
                        error: Some(format!("saw {}", req.core_config())),
                    };
                    write_response(&mut s, id, 0, &resp.encode_to_vec()).await;
                }
                other => {
                    write_response(&mut s, id, 1, format!("unknown method: {other}").as_bytes())
                        .await
                }
            }
        }
        // Dropping the stream simulates the core going away.
    });

    let stream = tokio::time::timeout(Duration::from_secs(5), listener.accept_from(own_pid))
        .await
        .unwrap()
        .unwrap();
    let client = CoreClient::new(stream);

    let c1 = client.clone();
    let c2 = client.clone();
    let c3 = client.clone();
    let (a, b, c) = tokio::join!(
        async move { c1.is_privileged(&pb::EmptyReq {}).await },
        async move {
            c2.check_config(&pb::LoadConfigReq {
                core_config: Some("{}".into()),
                ..Default::default()
            })
            .await
        },
        async move { c3.call_raw("Nope", &[], Duration::from_secs(5)).await },
    );
    let a = a.unwrap();
    assert_eq!((a.has_privilege(), a.core_pid()), (true, 42));
    assert_eq!(b.unwrap().error(), "saw {}");
    assert!(matches!(c, Err(IpcError::Core(m)) if m == "unknown method: Nope"));

    core.await.unwrap();
    // Give the reader task a moment to observe EOF.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(client.is_closed());
    assert!(matches!(
        client.stop(&pb::EmptyReq {}).await,
        Err(IpcError::Closed)
    ));
}

#[tokio::test]
async fn rejects_connections_from_other_pids() {
    let listener = IpcListener::bind().unwrap();
    let path = listener.full_name();
    let _peer = UnixStream::connect(&path).await.unwrap();
    // We connected from our own pid, so waiting for some other pid must not accept it.
    let r = tokio::time::timeout(Duration::from_millis(300), listener.accept_from(1)).await;
    assert!(r.is_err(), "a connection from the wrong pid was accepted");
}
