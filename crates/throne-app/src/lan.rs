//! `LocalNetwork` (`src/global/LocalNetwork.cpp`): the LAN address other devices reach the mixed inbound at
//! when it listens on every interface.

use std::net::{IpAddr, UdpSocket};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// `lanTtlMs`: the interface scan is redone at most this often.
const LAN_TTL: Duration = Duration::from_secs(30);

/// `LanInboundIsWildcard`: the inbound listens on 0.0.0.0 or ::.
pub fn is_wildcard(inbound_address: &str) -> bool {
    inbound_address
        .trim()
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_unspecified())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Candidate {
    address: String,
    v4: bool,
    virtual_rank: u8,
    private_rank: u8,
    interface_index: u32,
}

/// `IsTunnelInterface`: our own tun and other tunnels never serve the LAN.
fn is_tunnel(name: &str) -> bool {
    let device = name.to_lowercase();
    device.starts_with("throne-tun")
        || ["utun", "tun", "tap", "wg", "ppp", "zt"]
            .iter()
            .any(|p| device.starts_with(p))
}

/// `LooksVirtual`: hypervisor switches rank below real NICs rather than being dropped.
fn looks_virtual(name: &str) -> bool {
    let name = name.to_lowercase();
    [
        "vethernet",
        "virtualbox",
        "vmware",
        "vmnet",
        "hyper-v",
        "docker",
        "wsl",
        "npcap",
        "bluetooth",
        "virbr",
        "veth",
    ]
    .iter()
    .any(|m| name.contains(m))
}

/// `IsPrivate`: RFC 1918, or an IPv6 unique local address.
fn is_private(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

fn is_link_local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// `ScanLanAddress` over the interfaces' addresses.
fn candidates() -> Vec<Candidate> {
    let Ok(interfaces) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };
    interfaces
        .into_iter()
        .filter(|i| i.is_oper_up() && !i.is_loopback() && !i.is_p2p() && !is_tunnel(&i.name))
        .filter_map(|i| {
            let ip = i.ip();
            if ip.is_loopback() || ip.is_multicast() || ip.is_unspecified() || is_link_local(&ip) {
                return None;
            }
            Some(Candidate {
                // `Normalize`: no scope suffix.
                address: ip
                    .to_string()
                    .split('%')
                    .next()
                    .unwrap_or_default()
                    .to_owned(),
                v4: ip.is_ipv4(),
                virtual_rank: u8::from(looks_virtual(&i.name)),
                private_rank: u8::from(!is_private(&ip)),
                interface_index: i.index.unwrap_or(0),
            })
        })
        .collect()
}

/// `DefaultRouteAddress`: connecting a UDP socket sends nothing; it only binds the default route's source.
fn default_route_address() -> Option<String> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("1.1.1.1:53").ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_unspecified()).then(|| ip.to_string())
}

/// The choice among `found`: IPv4 unless there is none; the default route's address, else the last one seen
/// (`sticky`: the tun takes the default route once it runs), else the best ranked. IPv6 comes bracketed.
fn choose(mut found: Vec<Candidate>, default: Option<&str>, sticky: &mut String) -> String {
    if found.iter().any(|c| c.v4) {
        found.retain(|c| c.v4);
    }
    if found.is_empty() {
        return String::new();
    }
    // `Better`: the type rank (Ethernet or Wi-Fi first) is not known here.
    found.sort_by(|a, b| {
        (
            a.virtual_rank,
            a.private_rank,
            a.interface_index,
            &a.address,
        )
            .cmp(&(
                b.virtual_rank,
                b.private_rank,
                b.interface_index,
                &b.address,
            ))
    });
    let position = |address: &str| {
        (!address.is_empty())
            .then(|| found.iter().position(|c| c.address == address))
            .flatten()
    };
    let chosen = match default.and_then(position) {
        Some(i) => {
            *sticky = found[i].address.clone();
            i
        }
        None => position(sticky).unwrap_or(0),
    };
    let address = &found[chosen].address;
    if address.contains(':') {
        format!("[{address}]")
    } else {
        address.clone()
    }
}

struct Cache {
    address: String,
    sticky: String,
    at: Option<Instant>,
}

static CACHE: Mutex<Cache> = Mutex::new(Cache {
    address: String::new(),
    sticky: String::new(),
    at: None,
});

/// `LanAddress`: empty when no interface qualifies.
pub fn lan_address() -> String {
    let mut cache = CACHE.lock().expect("lan cache");
    if cache.at.is_none_or(|at| at.elapsed() >= LAN_TTL) {
        let default = default_route_address();
        let mut sticky = std::mem::take(&mut cache.sticky);
        cache.address = choose(candidates(), default.as_deref(), &mut sticky);
        cache.sticky = sticky;
        cache.at = Some(Instant::now());
    }
    cache.address.clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(address: &str, virtual_rank: u8, private_rank: u8, index: u32) -> Candidate {
        Candidate {
            address: address.into(),
            v4: !address.contains(':'),
            virtual_rank,
            private_rank,
            interface_index: index,
        }
    }

    #[test]
    fn picks() {
        assert!(is_wildcard("0.0.0.0") && is_wildcard("::") && !is_wildcard("127.0.0.1"));
        assert!(is_tunnel("throne-tun 2") && is_tunnel("utun3") && !is_tunnel("eth0"));
        assert!(looks_virtual("docker0") && !looks_virtual("wlp2s0"));
        let mut sticky = String::new();
        let found = vec![
            c("172.17.0.1", 1, 0, 3),
            c("203.0.113.5", 0, 1, 2),
            c("192.168.1.20", 0, 0, 4),
            c("fd00::5", 0, 0, 1),
        ];
        // Real private NICs first; IPv6 only without IPv4.
        assert_eq!(choose(found.clone(), None, &mut sticky), "192.168.1.20");
        assert_eq!(
            choose(found.clone(), Some("203.0.113.5"), &mut sticky),
            "203.0.113.5"
        );
        // The tun owns the default route now: the last real default still wins.
        assert_eq!(
            choose(found.clone(), Some("10.0.0.2"), &mut sticky),
            "203.0.113.5"
        );
        assert_eq!(
            choose(vec![c("fd00::5", 0, 0, 1)], None, &mut String::new()),
            "[fd00::5]"
        );
        assert_eq!(choose(Vec::new(), None, &mut String::new()), "");
        assert!(is_link_local(&"fe80::1".parse().unwrap()));
        assert!(is_private(&"fd12::1".parse().unwrap()));
    }
}
