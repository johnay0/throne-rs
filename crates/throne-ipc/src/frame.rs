//! Wire framing shared with `core/internal/rpc/dispatch.go`.
//!
//! All integers are little-endian.
//! - request:  `[u32 req_id][u16 method_len][method][u32 payload_len][payload]`
//! - response: `[u32 req_id][u8 status][u32 data_len][data]`; status 0 carries a
//!   protobuf payload, any other status carries a UTF-8 error string.

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::IpcError;

/// Upper bound for a single response body. The core never sends anything close to this;
/// it only stops a corrupt length prefix from allocating gigabytes.
pub const MAX_FRAME_LEN: u32 = 256 * 1024 * 1024;

pub fn encode_request(req_id: u32, method: &str, payload: &[u8]) -> Result<Vec<u8>, IpcError> {
    let method_len = u16::try_from(method.len())
        .map_err(|_| IpcError::Protocol("method name too long".into()))?;
    let payload_len =
        u32::try_from(payload.len()).map_err(|_| IpcError::Protocol("payload too large".into()))?;
    let mut buf = Vec::with_capacity(4 + 2 + method.len() + 4 + payload.len());
    buf.extend_from_slice(&req_id.to_le_bytes());
    buf.extend_from_slice(&method_len.to_le_bytes());
    buf.extend_from_slice(method.as_bytes());
    buf.extend_from_slice(&payload_len.to_le_bytes());
    buf.extend_from_slice(payload);
    Ok(buf)
}

#[derive(Debug, PartialEq, Eq)]
pub struct Response {
    pub req_id: u32,
    /// `Ok` holds the protobuf body, `Err` the core's error text.
    pub body: Result<Vec<u8>, String>,
}

/// Reads one response frame. Returns `Ok(None)` on a clean EOF before the first byte.
pub async fn read_response<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<Response>, IpcError> {
    let mut header = [0u8; 9];
    match r.read_exact(&mut header[..1]).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    r.read_exact(&mut header[1..]).await?;
    let req_id = u32::from_le_bytes(header[0..4].try_into().expect("4 bytes"));
    let status = header[4];
    let len = u32::from_le_bytes(header[5..9].try_into().expect("4 bytes"));
    if len > MAX_FRAME_LEN {
        return Err(IpcError::Protocol(format!(
            "response frame of {len} bytes exceeds limit"
        )));
    }
    let mut data = vec![0u8; len as usize];
    r.read_exact(&mut data).await?;
    let body = if status == 0 {
        Ok(data)
    } else {
        Err(String::from_utf8_lossy(&data).into_owned())
    };
    Ok(Some(Response { req_id, body }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_layout_matches_go_reader() {
        let buf = encode_request(0x0102_0304, "Stop", &[0xAA, 0xBB]).unwrap();
        assert_eq!(
            buf,
            [
                0x04, 0x03, 0x02, 0x01, 4, 0, b'S', b't', b'o', b'p', 2, 0, 0, 0, 0xAA, 0xBB
            ]
        );
    }

    #[tokio::test]
    async fn reads_ok_and_error_frames() {
        let mut wire = Vec::new();
        wire.extend_from_slice(&7u32.to_le_bytes());
        wire.push(0);
        wire.extend_from_slice(&3u32.to_le_bytes());
        wire.extend_from_slice(b"abc");
        wire.extend_from_slice(&8u32.to_le_bytes());
        wire.push(1);
        wire.extend_from_slice(&4u32.to_le_bytes());
        wire.extend_from_slice(b"boom");
        let mut r = wire.as_slice();
        assert_eq!(
            read_response(&mut r).await.unwrap(),
            Some(Response {
                req_id: 7,
                body: Ok(b"abc".to_vec())
            })
        );
        assert_eq!(
            read_response(&mut r).await.unwrap(),
            Some(Response {
                req_id: 8,
                body: Err("boom".into())
            })
        );
        assert_eq!(read_response(&mut r).await.unwrap(), None);
    }

    #[tokio::test]
    async fn rejects_oversized_frame() {
        let mut wire = Vec::new();
        wire.extend_from_slice(&1u32.to_le_bytes());
        wire.push(0);
        wire.extend_from_slice(&(MAX_FRAME_LEN + 1).to_le_bytes());
        assert!(matches!(
            read_response(&mut wire.as_slice()).await,
            Err(IpcError::Protocol(_))
        ));
    }
}
