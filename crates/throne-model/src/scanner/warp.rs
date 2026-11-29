//! The I/O-free parts of 1.4.5's WARP endpoint finder (`src/scanner/WarpWorker.cpp`): its limits, the address
//! pools it samples, port ranking and the ranking of confirmed endpoints.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::ip_list::{is_host_cidr, normalize_cidr};
use super::presets::WIREGUARD_ALL_PORTS;
use super::{IpListEntry, loss_pct};

/// `kWarpWorkerConcurrency`: WireGuard probes in flight.
pub const CONCURRENCY: i32 = 32;
/// `kWarpWorkerDiscoveryConcurrency`: discovery mostly waits on silent ports, so it sends more at once.
pub const DISCOVERY_CONCURRENCY: i32 = 48;
/// `kWarpWorkerMasqueConcurrency`: more MASQUE TLS handshakes at once lose answers.
pub const MASQUE_CONCURRENCY: i32 = 16;
/// `kWarpWorkerChunk`: small calls, so the stop rule sees results as they arrive.
pub const CHUNK: usize = 32;
pub const SPAWN_INTERVAL_MS: i32 = 2;
pub const HANDSHAKE_TIMEOUT_MS: i32 = 1000;
pub const DISCOVERY_ATTEMPTS: i32 = 1;
pub const ATTEMPTS: i32 = 3;
pub const DISCOVERY_ADDRESSES: usize = 12;
pub const FALLBACK_ADDRESSES: usize = 4;
/// `kWarpWorkerMasqueDefaultPort`: the core dials MASQUE on 443 when the profile has no port.
pub const MASQUE_DEFAULT_PORT: i32 = 443;
pub const PER_PREFIX: usize = 16;
/// `kWarpWorkerDataBatch`: a batch lasts as long as its slowest tunnel.
pub const DATA_BATCH: usize = 4;
pub const DATA_TIMEOUT_MS: i32 = 3000;
pub const STOP_AFTER: usize = 5;
pub const QUIET_MS: i64 = 10_000;
/// `kWarpWorkerBudgetSeconds`: a search's total; its cursor counts the seconds spent.
pub const BUDGET_SECONDS: u64 = 90;
pub const BUDGET_MS: i64 = BUDGET_SECONDS as i64 * 1000;
pub const TICK_MS: u64 = 500;
pub const MAX_POOLS: usize = 256;
pub const NETWORK_CHECK_TIMEOUT_MS: i32 = 3000;
pub const NETWORK_REUSE_MS: i64 = 10_000;
/// Mirror the core's TunnelHandshakeTimeout and TunnelStartupTimeout.
pub const TUNNEL_HANDSHAKE_MS: i64 = 10_000;
pub const TUNNEL_STARTUP_MS: i64 = 5000;
pub const RPC_SLACK_MS: i64 = 30_000;

/// `kWarpWorkerNetworkCheckTargets`.
pub const NETWORK_CHECK_TARGETS: &[&str] = &[
    "1.1.1.1:443",
    "8.8.8.8:443",
    "9.9.9.9:443",
    "223.5.5.5:443",
    "77.88.8.8:443",
];

/// `kWarpWorkerNetworkCheckTargetsV6`.
pub const NETWORK_CHECK_TARGETS_V6: &[&str] = &[
    "[2606:4700:4700::1111]:443",
    "[2001:4860:4860::8888]:443",
    "[2620:fe::fe]:443",
];

/// A source of randomness (`QRandomGenerator`), so tests can fix it.
pub trait Rng {
    /// Uniform in `0..n`; `n` > 0.
    fn bounded(&mut self, n: u32) -> u32;
}

/// SplitMix64, seeded from the process's hasher keys and the clock.
pub struct DefaultRng(u64);

impl DefaultRng {
    pub fn new() -> Self {
        use std::hash::{BuildHasher, Hasher};
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u128(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos()),
        );
        Self(h.finish())
    }

    pub fn seeded(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

impl Default for DefaultRng {
    fn default() -> Self {
        Self::new()
    }
}

impl Rng for DefaultRng {
    fn bounded(&mut self, n: u32) -> u32 {
        ((u128::from(self.next_u64()) * u128::from(n)) >> 64) as u32
    }
}

/// `Target`: an address and its port (0 = the core's default port for the carrier).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub address: String,
    pub port: i32,
}

impl Target {
    pub fn new(address: &str, port: i32) -> Self {
        Self {
            address: address.to_owned(),
            port,
        }
    }
}

/// `Candidate`: a handshake winner; `port` is the one probed, `entry_port` the one asked for.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Candidate {
    pub address: String,
    pub port: i32,
    pub entry_port: i32,
    pub sent: i32,
    pub answered: i32,
    pub handshake_ms: i32,
}

impl Candidate {
    pub fn loss_pct(&self) -> i32 {
        loss_pct(self.sent, self.answered)
    }

    /// `entryOf`.
    pub fn entry(&self) -> IpListEntry {
        IpListEntry {
            cidr: self.address.clone(),
            port: self.port,
            latency_ms: self.handshake_ms.max(0),
            loss_pct: self.loss_pct(),
        }
    }
}

/// `WarpWorker::better`: lower loss (unknown as 0), then the faster handshake (0 = unknown, last).
pub fn better(a: &Candidate, b: &Candidate) -> bool {
    let (la, lb) = (a.loss_pct().max(0), b.loss_pct().max(0));
    if la != lb {
        return la < lb;
    }
    let rtt = |c: &Candidate| {
        if c.handshake_ms > 0 {
            c.handshake_ms
        } else {
            i32::MAX
        }
    };
    rtt(a) < rtt(b)
}

/// [`better`] as an ordering, for stable sorts.
pub fn best_first(a: &Candidate, b: &Candidate) -> Ordering {
    if better(a, b) {
        Ordering::Less
    } else if better(b, a) {
        Ordering::Greater
    } else {
        Ordering::Equal
    }
}

/// `addPending`/`addHits`: one candidate per address, the better one kept.
pub fn upsert_best(list: &mut Vec<Candidate>, candidate: &Candidate) {
    match list.iter_mut().find(|c| c.address == candidate.address) {
        None => list.push(candidate.clone()),
        Some(existing) => {
            if better(candidate, existing) {
                *existing = candidate.clone();
            }
        }
    }
}

/// `warpWorkerIsIpv6`.
pub fn is_ipv6(address: &str) -> bool {
    address.contains(':')
}

/// `warpWorkerHost`: the canonical host; `None` for a range or anything else.
pub fn host(text: &str) -> Option<String> {
    let canonical = normalize_cidr(text.trim())?;
    if !is_host_cidr(&canonical) {
        return None;
    }
    Some(canonical.split('/').next().unwrap_or_default().to_owned())
}

/// `Pool`: one /24, a smaller IPv4 range, or an IPv6 prefix sampled at random.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Pool {
    pub v6: bool,
    pub v4_first: u32,
    pub v4_count: u32,
    pub v6_net: [u8; 16],
    pub v6_prefix: u32,
    /// The entry's own port; 0 = the ports discovery found.
    pub port: i32,
    pub used: HashSet<String>,
    pub exhausted: bool,
}

fn mask_v6(mut bytes: [u8; 16], prefix: u32) -> [u8; 16] {
    for (i, b) in bytes.iter_mut().enumerate() {
        let keep = (prefix as i32 - i as i32 * 8).clamp(0, 8);
        *b &= (0xffu16 << (8 - keep)) as u8;
    }
    bytes
}

/// `QHostAddress::parseSubnet` on an IP list entry.
fn parse_subnet(cidr: &str) -> Option<(IpAddr, u32)> {
    let (address, prefix) = cidr.split_once('/')?;
    let address: IpAddr = address.trim().parse().ok()?;
    let bits = if address.is_ipv6() { 128 } else { 32 };
    let prefix: u32 = prefix.trim().parse().ok().filter(|&p| p <= bits)?;
    Some((address, prefix))
}

/// `buildPools`: wider IPv4 prefixes split into /24s (a very wide one gives a random subset of 256); at most
/// 256 pools. `.1` of a MASQUE /24 is a plain CDN edge, so MASQUE pools start at `.2`.
pub fn build_pools(entries: &[IpListEntry], masque: bool, rng: &mut dyn Rng) -> Vec<Pool> {
    let mut pools = Vec::new();
    for entry in entries {
        let mut cidr = entry.cidr.trim().to_owned();
        if !cidr.contains('/') {
            cidr += if is_ipv6(&cidr) { "/128" } else { "/32" };
        }
        let Some((address, prefix)) = parse_subnet(&cidr) else {
            continue;
        };
        let port = if (1..=65535).contains(&entry.port) {
            entry.port
        } else {
            0
        };
        let v4 = match address {
            IpAddr::V6(a) => {
                pools.push(Pool {
                    v6: true,
                    v6_net: mask_v6(a.octets(), prefix),
                    v6_prefix: prefix,
                    port,
                    ..Pool::default()
                });
                continue;
            }
            IpAddr::V4(a) => u32::from(a),
        };
        let mask = if prefix == 0 {
            0
        } else {
            !0u32 << (32 - prefix)
        };
        let network = v4 & mask;
        if prefix > 24 {
            let size = 1u32 << (32 - prefix);
            pools.push(Pool {
                port,
                v4_first: if size > 2 { network + 1 } else { network },
                v4_count: if size > 2 { size - 2 } else { size },
                v6_prefix: 128,
                ..Pool::default()
            });
            continue;
        }
        let blocks = 1u32 << (24 - prefix);
        let picked: Vec<u32> = if blocks <= MAX_POOLS as u32 {
            (0..blocks).collect()
        } else {
            let mut chosen = HashSet::new();
            while chosen.len() < MAX_POOLS {
                chosen.insert(rng.bounded(blocks));
            }
            let mut picked: Vec<u32> = chosen.into_iter().collect();
            picked.sort_unstable();
            picked
        };
        for block in picked {
            pools.push(Pool {
                port,
                v4_first: network
                    .wrapping_add(block << 8)
                    .wrapping_add(if masque { 2 } else { 1 }),
                v4_count: if masque { 253 } else { 254 },
                v6_prefix: 128,
                ..Pool::default()
            });
        }
    }
    if pools.len() > MAX_POOLS {
        let mut indexes: Vec<usize> = (0..pools.len()).collect();
        for i in (1..indexes.len()).rev() {
            let j = rng.bounded(i as u32 + 1) as usize;
            indexes.swap(i, j);
        }
        indexes.truncate(MAX_POOLS);
        indexes.sort_unstable();
        pools = indexes.into_iter().map(|i| pools[i].clone()).collect();
    }
    pools
}

/// `nextAddress`: a fresh address of the pool, `None` once it has none left. Wide IPv6 prefixes draw at
/// random without tracking repeats.
pub fn next_address(pool: &mut Pool, rng: &mut dyn Rng) -> Option<String> {
    if pool.exhausted {
        return None;
    }
    if pool.v6 && pool.v6_prefix < 120 {
        let mut bytes = pool.v6_net;
        for (i, b) in bytes.iter_mut().enumerate() {
            let keep = (pool.v6_prefix as i32 - i as i32 * 8).clamp(0, 8);
            if keep == 8 {
                continue;
            }
            let mask = (0xffu16 << (8 - keep)) as u8;
            *b = (*b & mask) | (rng.bounded(256) as u8 & !mask);
        }
        let address = Ipv6Addr::from(bytes).to_string();
        pool.used.insert(address.clone());
        return Some(address);
    }
    // At most 256 addresses: drawn without repeats.
    let count = if pool.v6 {
        1u32 << (128 - pool.v6_prefix)
    } else {
        pool.v4_count
    };
    let at = |pool: &Pool, offset: u32| {
        if pool.v6 {
            let mut bytes = pool.v6_net;
            bytes[15] |= offset as u8;
            Ipv6Addr::from(bytes).to_string()
        } else {
            Ipv4Addr::from(pool.v4_first.wrapping_add(offset)).to_string()
        }
    };
    if pool.used.len() as u64 >= u64::from(count) {
        pool.exhausted = true;
        return None;
    }
    for _ in 0..64 {
        let address = at(pool, rng.bounded(count));
        if !pool.used.contains(&address) {
            pool.used.insert(address.clone());
            return Some(address);
        }
    }
    for offset in 0..count {
        let address = at(pool, offset);
        if !pool.used.contains(&address) {
            pool.used.insert(address.clone());
            return Some(address);
        }
    }
    pool.exhausted = true;
    None
}

/// `discoveryAddresses`: addresses of portless pools for port discovery; with `anchors`, the first address
/// of each IPv4 pool (.1 answers WireGuard) comes first. IPv6 pools go first after that.
pub fn discovery_addresses(
    pools: &mut [Pool],
    count: usize,
    anchors: bool,
    rng: &mut dyn Rng,
) -> Vec<String> {
    let mut eligible: Vec<usize> = (0..pools.len())
        .filter(|&i| pools[i].port <= 0 && !pools[i].exhausted)
        .collect();
    let mut addresses = Vec::new();
    if anchors {
        for &i in &eligible {
            if addresses.len() >= count {
                break;
            }
            let pool = &mut pools[i];
            if pool.v6 {
                continue;
            }
            let anchor = Ipv4Addr::from(pool.v4_first).to_string();
            if pool.used.contains(&anchor) {
                continue;
            }
            pool.used.insert(anchor.clone());
            addresses.push(anchor);
        }
    }
    // stable_partition: IPv6 prefixes first, so a mixed list tries both families.
    let (v6, v4): (Vec<usize>, Vec<usize>) = eligible.iter().partition(|&&i| pools[i].v6);
    eligible = v6.into_iter().chain(v4).collect();
    let mut idle = 0;
    let mut i = 0;
    while addresses.len() < count && idle < eligible.len() {
        match next_address(&mut pools[eligible[i % eligible.len()]], rng) {
            None => idle += 1,
            Some(address) => {
                idle = 0;
                addresses.push(address);
            }
        }
        i += 1;
    }
    addresses
}

/// `roundTargets`: up to 16 fresh addresses per pool, interleaved across pools; portless ones rotate through
/// the ports discovery found (`port_cursor` carries over between rounds).
pub fn round_targets(
    pools: &mut [Pool],
    ports: &[i32],
    port_cursor: &mut usize,
    rng: &mut dyn Rng,
) -> Vec<Target> {
    let mut per_pool: Vec<Vec<Target>> = Vec::new();
    for pool in pools.iter_mut() {
        if pool.exhausted || (pool.port <= 0 && ports.is_empty()) {
            continue;
        }
        let mut picks = Vec::new();
        for _ in 0..PER_PREFIX {
            let Some(address) = next_address(pool, rng) else {
                break;
            };
            picks.push(Target::new(&address, pool.port));
        }
        if !picks.is_empty() {
            per_pool.push(picks);
        }
    }
    let mut targets = Vec::new();
    for i in 0..PER_PREFIX {
        for picks in &per_pool {
            let Some(pick) = picks.get(i) else {
                continue;
            };
            let mut target = pick.clone();
            if target.port <= 0 {
                target.port = ports[*port_cursor % ports.len()];
                *port_cursor += 1;
            }
            targets.push(target);
        }
    }
    targets
}

/// `discoverPorts`' ranking: most answers first, then the carrier's usual order (`primary`, then the long
/// WireGuard list).
pub fn rank_ports(found: &[Candidate], primary: &[i32]) -> Vec<i32> {
    let mut answers: HashMap<i32, usize> = HashMap::new();
    for candidate in found {
        *answers.entry(candidate.port).or_default() += 1;
    }
    let rank = |port: i32| -> i64 {
        match primary.iter().position(|&p| p == port) {
            Some(i) => i as i64,
            None => {
                primary.len() as i64
                    + WIREGUARD_ALL_PORTS
                        .iter()
                        .position(|&p| p == port)
                        .map_or(-1, |i| i as i64)
            }
        }
    };
    let mut ports: Vec<i32> = answers.keys().copied().collect();
    ports.sort_by(|&a, &b| {
        answers[&b]
            .cmp(&answers[&a])
            .then_with(|| rank(a).cmp(&rank(b)))
            .then_with(|| a.cmp(&b))
    });
    ports
}

/// Each address that answered opens round 1, on its best port.
pub fn seeds_from_found(found: &[Candidate], ports: &[i32]) -> Vec<Target> {
    let mut seeded = HashSet::new();
    let mut seeds = Vec::new();
    for &port in ports {
        for candidate in found {
            if candidate.port != port || seeded.contains(&candidate.address) {
                continue;
            }
            seeded.insert(candidate.address.clone());
            seeds.push(Target::new(&candidate.address, port));
        }
    }
    seeds
}

/// `cross`: every host on every port.
pub fn cross(hosts: &[String], ports: &[i32]) -> Vec<Target> {
    hosts
        .iter()
        .flat_map(|h| ports.iter().map(move |&p| Target::new(h, p)))
        .collect()
}

/// `stopRuleMet`: five confirmed addresses, the budget spent, or quiet for 10 s once every handshake winner
/// had its data check.
pub fn stop_rule_met(
    confirmed: usize,
    elapsed_ms: i64,
    last_confirm_ms: i64,
    pending_empty: bool,
) -> bool {
    if confirmed >= STOP_AFTER || elapsed_ms >= BUDGET_MS {
        return true;
    }
    last_confirm_ms >= 0 && pending_empty && elapsed_ms - last_confirm_ms >= QUIET_MS
}

/// `budgetCursor`: seconds of the budget spent, kept below the total while the search runs.
pub fn budget_cursor(elapsed_ms: i64) -> u64 {
    (elapsed_ms / 1000).clamp(0, BUDGET_SECONDS as i64 - 1) as u64
}

/// `concurrencyFor`.
pub fn concurrency_for(masque: bool, attempts: i32) -> i32 {
    if masque {
        MASQUE_CONCURRENCY
    } else if attempts == DISCOVERY_ATTEMPTS {
        DISCOVERY_CONCURRENCY
    } else {
        CONCURRENCY
    }
}

/// `chunkFor`: discovery calls hold two waves; other calls stay small, so data checks start early.
pub fn chunk_for(masque: bool, attempts: i32) -> usize {
    if attempts == DISCOVERY_ATTEMPTS {
        2 * concurrency_for(masque, attempts) as usize
    } else {
        CHUNK
    }
}

/// The RPC bound of a probe call: the core bounds each target by attempts x timeout + 1 s.
pub fn probe_timeout_ms(targets: usize, attempts: i32, concurrency: i32) -> u64 {
    let concurrency = i64::from(concurrency.max(1));
    let rounds = (targets as i64 + concurrency - 1) / concurrency;
    let ms = rounds * (i64::from(attempts) * i64::from(HANDSHAKE_TIMEOUT_MS) + 1000)
        + targets as i64 * i64::from(SPAWN_INTERVAL_MS)
        + RPC_SLACK_MS;
    ms.min(i64::from(i32::MAX)) as u64
}

/// The RPC bound of a data check: one handshake, one request and one startup, plus the DNS tunnel allowance.
pub fn data_check_timeout_ms(dns_tunnel_allowance_ms: i64) -> u64 {
    let ms = TUNNEL_HANDSHAKE_MS
        + i64::from(DATA_TIMEOUT_MS)
        + TUNNEL_STARTUP_MS
        + dns_tunnel_allowance_ms
        + RPC_SLACK_MS;
    ms.min(i64::from(i32::MAX)) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Seq(u32);
    impl Rng for Seq {
        fn bounded(&mut self, n: u32) -> u32 {
            self.0 = self.0.wrapping_add(1);
            self.0 % n
        }
    }

    fn cand(address: &str, port: i32, sent: i32, answered: i32, ms: i32) -> Candidate {
        Candidate {
            address: address.into(),
            port,
            entry_port: port,
            sent,
            answered,
            handshake_ms: ms,
        }
    }

    #[test]
    fn ranking() {
        let a = cand("a", 1, 3, 3, 80);
        let b = cand("b", 1, 3, 2, 10);
        let c = cand("c", 1, 3, 3, 0);
        assert!(better(&a, &b));
        assert!(better(&a, &c));
        let mut list = vec![c.clone(), b.clone(), a.clone()];
        list.sort_by(best_first);
        assert_eq!(list, vec![a.clone(), c.clone(), b.clone()]);
        let mut hits = vec![b.clone()];
        upsert_best(&mut hits, &cand("b", 2, 3, 3, 50));
        assert_eq!(hits[0].port, 2);
        upsert_best(&mut hits, &cand("b", 3, 3, 0, 1));
        assert_eq!(hits[0].port, 2);
        assert_eq!(
            a.entry(),
            IpListEntry {
                cidr: "a".into(),
                port: 1,
                latency_ms: 80,
                loss_pct: 0
            }
        );
    }

    #[test]
    fn pools() {
        let mut rng = Seq(0);
        let entries = vec![
            IpListEntry::new("162.159.192.0/24", 0),
            IpListEntry::new("188.114.96.0/22", 0),
            IpListEntry::new("1.2.3.4", 2408),
            IpListEntry::new("1.2.3.0/30", 0),
            IpListEntry::new("2606:4700:d0::/64", 0),
            IpListEntry::new("2606:4700:103::1", 0),
            IpListEntry::new("junk", 0),
        ];
        let pools = build_pools(&entries, false, &mut rng);
        assert_eq!(pools.len(), 1 + 4 + 1 + 1 + 2);
        assert_eq!(
            Ipv4Addr::from(pools[0].v4_first).to_string(),
            "162.159.192.1"
        );
        assert_eq!(pools[0].v4_count, 254);
        assert_eq!(
            Ipv4Addr::from(pools[4].v4_first).to_string(),
            "188.114.99.1"
        );
        assert_eq!((pools[5].v4_count, pools[5].port), (1, 2408));
        assert_eq!(Ipv4Addr::from(pools[6].v4_first).to_string(), "1.2.3.1");
        assert_eq!(pools[6].v4_count, 2);
        assert!(pools[7].v6 && pools[7].v6_prefix == 64);
        let masque = build_pools(&entries[..1], true, &mut rng);
        assert_eq!(
            Ipv4Addr::from(masque[0].v4_first).to_string(),
            "162.159.192.2"
        );
        assert_eq!(masque[0].v4_count, 253);
        // A /8 gives a random 256 of its /24s.
        let wide = build_pools(&[IpListEntry::new("10.0.0.0/8", 0)], false, &mut rng);
        assert_eq!(wide.len(), MAX_POOLS);
    }

    #[test]
    fn addresses_run_out() {
        let mut rng = DefaultRng::seeded(7);
        let mut pools = build_pools(&[IpListEntry::new("1.2.3.0/30", 0)], false, &mut rng);
        let mut seen = HashSet::new();
        while let Some(a) = next_address(&mut pools[0], &mut rng) {
            assert!(seen.insert(a));
        }
        assert_eq!(seen, ["1.2.3.1".to_owned(), "1.2.3.2".to_owned()].into());
        assert!(pools[0].exhausted);
        let mut v6 = build_pools(&[IpListEntry::new("2606:4700:d0::/64", 0)], false, &mut rng);
        let a = next_address(&mut v6[0], &mut rng).unwrap();
        assert!(
            a.starts_with("2606:4700:d0:0:") || a.starts_with("2606:4700:d0::"),
            "{a}"
        );
        let mut small = build_pools(
            &[IpListEntry::new("2606:4700:103::/126", 0)],
            false,
            &mut rng,
        );
        let mut n = 0;
        while next_address(&mut small[0], &mut rng).is_some() {
            n += 1;
        }
        assert_eq!(n, 4);
    }

    #[test]
    fn discovery_and_rounds() {
        let mut rng = DefaultRng::seeded(1);
        let mut pools = build_pools(
            &[
                IpListEntry::new("162.159.192.0/24", 0),
                IpListEntry::new("162.159.193.0/24", 0),
                IpListEntry::new("2606:4700:d0::/64", 0),
                IpListEntry::new("9.9.9.9", 4500),
            ],
            false,
            &mut rng,
        );
        let found = discovery_addresses(&mut pools, 5, true, &mut rng);
        assert_eq!(found.len(), 5);
        assert_eq!(&found[..2], ["162.159.192.1", "162.159.193.1"]);
        // The IPv6 pool is tried right after the anchors.
        assert!(found[2].contains(':'));
        let mut cursor = 0;
        assert!(
            round_targets(&mut pools, &[], &mut cursor, &mut rng)
                .iter()
                .all(|t| t.address == "9.9.9.9")
        );
        let mut cursor = 0;
        let targets = round_targets(&mut pools, &[2408, 500], &mut cursor, &mut rng);
        // 16 from each /24 and the /64; the single host is used up.
        assert_eq!(targets.len(), 48);
        assert_eq!(targets[0].port, 2408);
        assert_eq!(targets[1].port, 500);
        assert_eq!(cursor, 48);
    }

    #[test]
    fn ports() {
        let found = vec![
            cand("a", 500, 1, 1, 1),
            cand("b", 2408, 1, 1, 1),
            cand("c", 500, 1, 1, 1),
            cand("d", 854, 1, 1, 1),
            cand("a", 2408, 1, 1, 1),
        ];
        let ports = rank_ports(&found, &[2408, 500, 1701, 4500]);
        assert_eq!(ports, vec![2408, 500, 854]);
        assert_eq!(
            seeds_from_found(&found, &ports),
            vec![
                Target::new("b", 2408),
                Target::new("a", 2408),
                Target::new("c", 500),
                Target::new("d", 854)
            ]
        );
        assert_eq!(cross(&["x".into()], &[1, 2]).len(), 2);
    }

    #[test]
    fn rules() {
        assert!(stop_rule_met(5, 0, -1, false));
        assert!(stop_rule_met(0, BUDGET_MS, -1, false));
        assert!(!stop_rule_met(1, 15_000, 6_000, true));
        assert!(stop_rule_met(1, 16_000, 6_000, true));
        assert!(!stop_rule_met(1, 16_000, 6_000, false));
        assert_eq!(budget_cursor(-5), 0);
        assert_eq!(budget_cursor(95_000), 89);
        assert_eq!(chunk_for(false, DISCOVERY_ATTEMPTS), 96);
        assert_eq!(chunk_for(true, DISCOVERY_ATTEMPTS), 32);
        assert_eq!(chunk_for(false, ATTEMPTS), CHUNK);
        assert_eq!(probe_timeout_ms(96, 1, 48), 2 * 2000 + 192 + 30_000);
        assert_eq!(data_check_timeout_ms(0), 48_000);
        assert_eq!(host(" 1.1.1.1/32 ").as_deref(), Some("1.1.1.1"));
        assert_eq!(host("1.1.1.0/24"), None);
    }
}
