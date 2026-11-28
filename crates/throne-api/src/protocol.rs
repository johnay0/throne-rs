//! Wire protocol v1 (`src/api/remote/Protocol.cpp`): a 16-byte server hello, a version byte plus 16 bytes of
//! client hello, per-direction keys `HMAC-SHA256(key, "throne-api/1 c2s|s2c" + randoms)`, then frames of a
//! 4-byte big-endian length and ChaCha20-Poly1305 (RFC 8439) ciphertext with the length as associated data
//! and a counter nonce.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hmac::{Hmac, Mac};
use sha2::Sha256;

pub const DEFAULT_PORT: u16 = 9095;
pub const PROTOCOL_VERSION: u8 = 0x01;
pub const RANDOM_SIZE: usize = 16;
pub const CLIENT_HELLO_SIZE: usize = 1 + RANDOM_SIZE;
pub const KEY_SIZE: usize = 32;
pub const TAG_SIZE: usize = 16;
pub const FRAME_HEADER_SIZE: usize = 4;
pub const MAX_CLIENT_FRAME: u32 = 1 << 20;
pub const MAX_SERVER_FRAME: u32 = 64 << 20;

pub type Key = [u8; KEY_SIZE];

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    rand::fill(&mut out);
    out
}

pub fn generate_key() -> Key {
    random_bytes()
}

/// `KeyToText`: base64url without padding.
pub fn key_to_text(key: &Key) -> String {
    URL_SAFE_NO_PAD.encode(key)
}

/// `KeyFromText`: the trimmed text must decode to exactly 32 bytes; `=` padding is refused.
pub fn key_from_text(text: &str) -> Option<Key> {
    let t = text.trim();
    if t.contains('=') {
        return None;
    }
    URL_SAFE_NO_PAD.decode(t).ok()?.try_into().ok()
}

/// The two directions' keys.
pub struct SessionKeys {
    pub c2s: Key,
    pub s2c: Key,
}

fn hmac(key: &Key, label: &[u8], server_random: &[u8], client_random: &[u8]) -> Key {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("any key length");
    mac.update(label);
    mac.update(server_random);
    mac.update(client_random);
    mac.finalize().into_bytes().into()
}

/// `DeriveKeys`.
pub fn derive_keys(key: &Key, server_random: &[u8], client_random: &[u8]) -> SessionKeys {
    SessionKeys {
        c2s: hmac(key, b"throne-api/1 c2s", server_random, client_random),
        s2c: hmac(key, b"throne-api/1 s2c", server_random, client_random),
    }
}

fn nonce(counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_be_bytes());
    n.into()
}

/// `SealFrame`: the whole frame, length header included.
pub fn seal_frame(key: &Key, counter: u64, plaintext: &[u8]) -> Vec<u8> {
    let len = (plaintext.len() + TAG_SIZE) as u32;
    let header = len.to_be_bytes();
    let mut buf = plaintext.to_vec();
    let cipher = ChaCha20Poly1305::new(key.into());
    let tag = cipher
        .encrypt_inout_detached(&nonce(counter), &header, buf.as_mut_slice().into())
        .expect("the frame fits ChaCha20's limits");
    let mut frame = Vec::with_capacity(FRAME_HEADER_SIZE + buf.len() + TAG_SIZE);
    frame.extend_from_slice(&header);
    frame.extend_from_slice(&buf);
    frame.extend_from_slice(&tag);
    frame
}

/// `OpenFrame`: `None` unless the frame authenticates.
pub fn open_frame(key: &Key, counter: u64, header: &[u8; 4], sealed: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() < TAG_SIZE || u32::from_be_bytes(*header) as usize != sealed.len() {
        return None;
    }
    let (ct, tag) = sealed.split_at(sealed.len() - TAG_SIZE);
    let mut buf = ct.to_vec();
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher
        .decrypt_inout_detached(
            &nonce(counter),
            header,
            buf.as_mut_slice().into(),
            tag.try_into().ok()?,
        )
        .ok()?;
    Some(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip() {
        let key = generate_key();
        let k = derive_keys(&key, &[1; 16], &[2; 16]);
        let frame = seal_frame(&k.c2s, 7, b"{\"method\":\"GET\"}");
        let header: [u8; 4] = frame[..4].try_into().unwrap();
        assert_eq!(
            open_frame(&k.c2s, 7, &header, &frame[4..]).unwrap(),
            b"{\"method\":\"GET\"}"
        );
        assert!(
            open_frame(&k.c2s, 8, &header, &frame[4..]).is_none(),
            "the counter is the nonce"
        );
        assert_eq!(key_from_text(&key_to_text(&key)), Some(key));
        assert!(key_from_text("AAAA=").is_none());
    }
}
