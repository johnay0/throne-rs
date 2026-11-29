//! The listener (`src/api/remote/Server.cpp`): per connection a server hello, the client hello, then one
//! request at a time, each answered before the next frame is read.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::message::{Request, Response, parse_request, serialize_response};
use crate::protocol::{
    CLIENT_HELLO_SIZE, FRAME_HEADER_SIZE, Key, MAX_CLIENT_FRAME, MAX_SERVER_FRAME,
    PROTOCOL_VERSION, RANDOM_SIZE, TAG_SIZE, derive_keys, open_frame, random_bytes, seal_frame,
};

const MAX_CONNECTIONS: usize = 32;
const MAX_CONNECTIONS_PER_PEER: usize = 8;
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const FAILURE_LIMIT: usize = 5;
const FAILURE_WINDOW: Duration = Duration::from_secs(60);
const REFUSAL: Duration = Duration::from_secs(60);
/// A peer that proved the key this recently is not refused: its failures come from a stale client sharing it.
const AUTH_EXEMPT: Duration = Duration::from_secs(600);
/// `kPeerLogIntervalMs`: one line per peer per minute.
const PEER_LOG_INTERVAL: Duration = Duration::from_secs(60);
/// `kMaxTrackedPeers`: the per-peer books are pruned past this many.
const MAX_TRACKED_PEERS: usize = 1024;
/// `kDrainMs`: on stop, replies already queued get this long to leave.
const DRAIN: Duration = Duration::from_secs(1);

/// Where the listener's lines go (`Server::Worker::Log`: `MW_show_log("[API] " + line)`).
pub type Log = Arc<dyn Fn(&str) + Send + Sync>;

/// Answers requests; called once per request, on any task.
pub trait Handler: Send + Sync + 'static {
    fn handle(&self, request: Request) -> Pin<Box<dyn Future<Output = Response> + Send + '_>>;
}

/// `RemoteApi::Config`, the part the listener needs.
#[derive(Clone)]
pub struct ServerConfig {
    pub key: Key,
    /// LAN peers may use the management endpoints; loopback peers always may.
    pub admin_lan: bool,
    /// Applies to non-loopback peers; empty allows every address.
    pub allow: Vec<(IpAddr, u8)>,
    /// The listener's own lines; `None` writes them to the log only.
    pub log: Option<Log>,
}

impl ServerConfig {
    fn log(&self, line: &str) {
        let line = format!("[API] {line}");
        match &self.log {
            Some(log) => log(&line),
            None => tracing::info!("{line}"),
        }
    }
}

#[derive(Default)]
struct PeerBook {
    connections: HashMap<IpAddr, usize>,
    total: usize,
    failures: HashMap<IpAddr, Vec<Instant>>,
    refused_until: HashMap<IpAddr, Instant>,
    authenticated: HashMap<IpAddr, Instant>,
    /// When each peer's last line was logged (`peerLogged_`).
    logged: HashMap<IpAddr, Instant>,
}

impl PeerBook {
    /// `logPeer`: at most one line per peer a minute.
    fn may_log(&mut self, ip: IpAddr, now: Instant) -> bool {
        if self
            .logged
            .get(&ip)
            .is_some_and(|t| now.duration_since(*t) < PEER_LOG_INTERVAL)
        {
            return false;
        }
        if self.logged.len() >= MAX_TRACKED_PEERS {
            self.logged
                .retain(|_, t| now.duration_since(*t) < PEER_LOG_INTERVAL);
        }
        self.logged.insert(ip, now);
        true
    }

    /// `noteAuthenticated`.
    fn note_authenticated(&mut self, ip: IpAddr, now: Instant) {
        if self.authenticated.len() >= MAX_TRACKED_PEERS {
            self.authenticated
                .retain(|_, t| now.duration_since(*t) < AUTH_EXEMPT);
        }
        self.authenticated.insert(ip, now);
    }

    /// `fail`'s book: true when the peer is now refused.
    fn note_failure(&mut self, ip: IpAddr, now: Instant) -> bool {
        if self.failures.len() >= MAX_TRACKED_PEERS {
            let refused = &self.refused_until;
            self.failures.retain(|ip, recent| {
                refused.get(ip).is_some_and(|t| *t > now)
                    || recent
                        .last()
                        .is_some_and(|t| now.duration_since(*t) < FAILURE_WINDOW)
            });
            self.refused_until.retain(|_, t| *t > now);
        }
        let recent = self.failures.entry(ip).or_default();
        recent.retain(|t| now.duration_since(*t) < FAILURE_WINDOW);
        recent.push(now);
        if recent.len() < FAILURE_LIMIT {
            return false;
        }
        recent.clear();
        let proven = self
            .authenticated
            .get(&ip)
            .is_some_and(|t| now.duration_since(*t) < AUTH_EXEMPT);
        if proven {
            return false;
        }
        self.refused_until.insert(ip, now + REFUSAL);
        true
    }
}

fn normalized(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

fn in_subnet(ip: IpAddr, net: IpAddr, bits: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(bits.min(32)))
            };
            u32::from(a) & mask == u32::from(b) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(bits.min(128)))
            };
            u128::from(a) & mask == u128::from(b) & mask
        }
        _ => false,
    }
}

/// Serves until `shutdown` turns true; then the replies already on their way get a second to leave
/// (`Worker::drain`) and every connection closes.
pub async fn serve(
    listener: TcpListener,
    config: ServerConfig,
    handler: Arc<dyn Handler>,
    mut shutdown: watch::Receiver<bool>,
) {
    let book = Arc::new(Mutex::new(PeerBook::default()));
    let mut connections = tokio::task::JoinSet::new();
    loop {
        let accepted = tokio::select! {
            a = listener.accept() => a,
            _ = shutdown.wait_for(|s| *s) => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => continue,
        };
        let Ok((stream, peer)) = accepted else {
            continue;
        };
        let ip = normalized(peer.ip());
        let local = ip.is_loopback();
        let now = Instant::now();
        let refusal = {
            let mut b = book.lock().expect("peer book");
            let refusal = if !local && b.refused_until.get(&ip).is_some_and(|t| *t > now) {
                Some("too many failed attempts")
            } else if !local
                && !config.allow.is_empty()
                && !config
                    .allow
                    .iter()
                    .any(|(n, bits)| in_subnet(ip, *n, *bits))
            {
                Some("not in the allowed addresses")
            } else if b.total >= MAX_CONNECTIONS
                || (!local
                    && b.connections.get(&ip).copied().unwrap_or(0) >= MAX_CONNECTIONS_PER_PEER)
            {
                Some("too many connections")
            } else {
                b.total += 1;
                *b.connections.entry(ip).or_default() += 1;
                None
            };
            refusal.map(|why| (why, b.may_log(ip, now)))
        };
        if let Some((why, log)) = refusal {
            if log {
                config.log(&format!("Refused {ip}: {why}"));
            }
            continue;
        }
        let (config, handler, book, shutdown) = (
            config.clone(),
            handler.clone(),
            book.clone(),
            shutdown.clone(),
        );
        connections.spawn(async move {
            let result = connection(
                stream,
                peer,
                local,
                &config,
                handler.as_ref(),
                &book,
                shutdown,
            )
            .await;
            let mut b = book.lock().expect("peer book");
            b.total -= 1;
            if let Some(n) = b.connections.get_mut(&ip) {
                *n -= 1;
                if *n == 0 {
                    b.connections.remove(&ip);
                }
            }
            if let Err(reason) = result {
                let now = Instant::now();
                if b.may_log(ip, now) {
                    config.log(&format!("Closed the connection from {ip}: {reason}"));
                }
                if !local && b.note_failure(ip, now) {
                    config.log(&format!(
                        "Refusing every connection from {ip} for {} s after {FAILURE_LIMIT} failed attempts; a client there probably still uses an old key",
                        REFUSAL.as_secs()
                    ));
                }
            }
        });
    }
    drop(listener);
    config.log("Stopped listening");
    // `drain`: idle connections end at once; one answering a request writes its reply first.
    let _ = tokio::time::timeout(DRAIN, async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    connections.shutdown().await;
}

/// One connection; `Err` is why it closed on a failure (wrong key, bad frame).
async fn connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    local: bool,
    config: &ServerConfig,
    handler: &dyn Handler,
    book: &Mutex<PeerBook>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let _ = stream.set_nodelay(true);
    let server_random: [u8; RANDOM_SIZE] = random_bytes();
    stream
        .write_all(&server_random)
        .await
        .map_err(|e| e.to_string())?;
    let mut hello = [0u8; CLIENT_HELLO_SIZE];
    match tokio::time::timeout(HELLO_TIMEOUT, stream.read_exact(&mut hello)).await {
        Ok(Ok(_)) => {}
        _ => return Ok(()),
    }
    if hello[0] != PROTOCOL_VERSION {
        return Err("unsupported protocol version".into());
    }
    let keys = derive_keys(&config.key, &server_random, &hello[1..]);
    let (mut received, mut sent) = (0u64, 0u64);
    loop {
        let mut header = [0u8; FRAME_HEADER_SIZE];
        let read = tokio::select! {
            r = tokio::time::timeout(IDLE_TIMEOUT, stream.read_exact(&mut header)) => r,
            _ = shutdown.wait_for(|s| *s) => return Ok(()),
        };
        match read {
            Ok(Ok(_)) => {}
            // Idle, or the client went away.
            _ => return Ok(()),
        }
        let length = u32::from_be_bytes(header);
        if (length as usize) < TAG_SIZE || length > MAX_CLIENT_FRAME {
            return Err("invalid frame length".into());
        }
        let mut sealed = vec![0u8; length as usize];
        if tokio::time::timeout(IDLE_TIMEOUT, stream.read_exact(&mut sealed))
            .await
            .is_err()
        {
            return Ok(());
        }
        let Some(plaintext) = open_frame(&keys.c2s, received, &header, &sealed) else {
            return Err("a frame failed authentication, most likely the key is wrong".into());
        };
        received += 1;
        if !local {
            book.lock()
                .expect("peer book")
                .note_authenticated(normalized(peer.ip()), Instant::now());
        }
        let response = match parse_request(&plaintext) {
            Ok(mut request) => {
                request.peer = peer.ip().to_string();
                request.admin = local || config.admin_lan;
                handler.handle(request).await
            }
            Err(e) => Response::bad_request(e),
        };
        let mut body = serialize_response(&response);
        if body.len() > MAX_SERVER_FRAME as usize - TAG_SIZE {
            body = serialize_response(&Response::error(
                500,
                "internal",
                "The response is too large",
            ));
        }
        stream
            .write_all(&seal_frame(&keys.s2c, sent, &body))
            .await
            .map_err(|e| e.to_string())?;
        sent += 1;
    }
}
