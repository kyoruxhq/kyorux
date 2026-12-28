mod affinity;
mod health;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kyorux_config::{Algorithm, Target, Upstream};
use xxhash_rust::xxh32::xxh32;

use crate::dns::{Addresses, DnsCache, ip_literal};

pub(crate) use affinity::Affinity;
pub(crate) use health::{HealthStore, Observation};

pub(crate) const NO_PEER: &str = "failure to get a peer from the ring-balancer";

pub(crate) struct Balancer {
    pub(crate) config: Upstream,
    targets: Vec<Target>,
    target_count: usize,
    state: Mutex<State>,
    refresh: tokio::sync::Mutex<()>,
    next_peer: AtomicUsize,
    health: Arc<HealthStore>,
    healthchecks_enabled: bool,
    pub(crate) probe_tls: Option<openssl::ssl::SslConnector>,
}

struct State {
    peers: Vec<Arc<Peer>>,
    credits: Vec<i64>,
    ring: Vec<Option<usize>>,
    expires: Option<Instant>,
}

struct Peer {
    addr: SocketAddr,
    target: usize,
    index: usize,
    weight: u16,
    srv_name: Option<String>,
    in_flight: AtomicUsize,
    latency: Mutex<(f64, Instant)>,
}

impl Peer {
    fn new(
        addr: SocketAddr,
        target: usize,
        index: usize,
        weight: u16,
        srv_name: Option<String>,
    ) -> Self {
        Self {
            addr,
            target,
            index,
            weight,
            srv_name,
            in_flight: AtomicUsize::new(0),
            latency: Mutex::new((0.0, Instant::now())),
        }
    }

    fn score(&self, now: Instant) -> f64 {
        let (rtt, last) = *self.latency.lock().unwrap();
        rtt * decay(now - last)
    }
}

fn decay(elapsed: Duration) -> f64 {
    (-elapsed.as_secs_f64() / 10.0).exp()
}

pub(crate) struct PeerHealth {
    pub(crate) address: SocketAddr,
    pub(crate) srv_name: Option<String>,
    pub(crate) weight: u16,
    pub(crate) healthy: bool,
}

pub(crate) struct Attempt {
    peer: Arc<Peer>,
    pub(crate) index: usize,
    started: Instant,
}

impl Attempt {
    pub(crate) fn address(&self) -> SocketAddr {
        self.peer.addr
    }

    pub(crate) fn report(&self, balancer: &Balancer, observation: Observation) {
        if balancer.healthchecks_enabled {
            let target = &balancer.targets[self.peer.target];
            balancer
                .health
                .update((target.id, self.peer.addr), |health| {
                    health.observe(&balancer.config.healthchecks.passive, observation);
                });
        }
        if balancer.config.algorithm == Algorithm::Latency {
            let now = Instant::now();
            let mut latency = self.peer.latency.lock().unwrap();
            let weight = decay(now - latency.1);
            latency.0 = latency.0 * weight + (now - self.started).as_secs_f64() * (1.0 - weight);
            latency.1 = now;
        }
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        self.peer.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Balancer {
    pub(crate) fn new(
        config: Upstream,
        mut targets: Vec<Target>,
        health: Arc<HealthStore>,
    ) -> Self {
        // Kong's target DAO uses the newest entry for each normalized address.
        targets.sort_by(|a, b| {
            a.host
                .cmp(&b.host)
                .then(a.port.cmp(&b.port))
                .then_with(|| b.created_at.total_cmp(&a.created_at))
                .then(b.id.cmp(&a.id))
        });
        targets.dedup_by(|a, b| a.host == b.host && a.port == b.port);
        let target_count = targets.len();
        targets.retain(|target| target.weight > 0);
        let peers: Vec<_> = targets
            .iter()
            .enumerate()
            .filter_map(|(index, target)| {
                let ip = ip_literal(&target.host)?;
                Some(Arc::new(Peer::new(
                    SocketAddr::new(ip, target.port),
                    index,
                    index,
                    target.weight,
                    None,
                )))
            })
            .collect();
        let ring = build_ring(&config, &targets, &peers, target_count);
        let expires = (peers.len() != targets.len()).then(Instant::now);
        let next_peer = AtomicUsize::new(targets.len());
        let checks = &config.healthchecks;
        let healthchecks_enabled = !checks.active.healthy_interval.is_zero()
            || !checks.active.unhealthy_interval.is_zero()
            || checks.passive.tcp_failures != 0
            || checks.passive.timeouts != 0
            || checks.passive.http_failures != 0;
        Self {
            health,
            healthchecks_enabled,
            probe_tls: None,
            state: Mutex::new(State {
                credits: vec![0; peers.len()],
                peers,
                ring,
                expires,
            }),
            config,
            targets,
            target_count,
            refresh: tokio::sync::Mutex::new(()),
            next_peer,
        }
    }

    async fn refresh_dns(
        &self,
        dns: &DnsCache,
        mut trace: Option<&mut kyorux_pdk::tracing::Trace>,
    ) {
        let expired = || {
            self.state
                .lock()
                .unwrap()
                .expires
                .is_some_and(|t| t <= Instant::now())
        };
        if !expired() {
            return;
        }
        let _refresh = self.refresh.lock().await;
        if !expired() {
            return;
        }
        let previous = self.state.lock().unwrap().peers.clone();
        let mut peers = Vec::new();
        let mut expires = None;
        for (index, target) in self.targets.iter().enumerate() {
            let from = previous.partition_point(|peer| peer.target < index);
            let to = previous.partition_point(|peer| peer.target <= index);
            let old = &previous[from..to];
            if ip_literal(&target.host).is_some() {
                peers.extend_from_slice(old);
                continue;
            }

            let mut add = |addr, weight, name: Option<&str>| {
                let peer = old.iter().find(|peer| {
                    peer.addr == addr && peer.weight == weight && peer.srv_name.as_deref() == name
                });
                peers.push(peer.cloned().unwrap_or_else(|| {
                    Arc::new(Peer::new(
                        addr,
                        index,
                        self.next_peer.fetch_add(1, Ordering::Relaxed),
                        weight,
                        name.map(str::to_owned),
                    ))
                }));
            };
            let next = match dns
                .resolve_inner(&target.host, target.port, trace.as_deref_mut())
                .await
            {
                Some(resolved) => {
                    match resolved.addresses {
                        Addresses::Direct(addr) => add(addr, target.weight, None),
                        Addresses::Srv(srv) => {
                            for endpoint in &srv.endpoints {
                                add(endpoint.addr, endpoint.weight, Some(&endpoint.name));
                            }
                        }
                    }
                    resolved.expires
                }
                None => Instant::now() + Duration::from_secs(1),
            };
            expires = Some(expires.map_or(next, |earliest: Instant| earliest.min(next)));
        }
        let mut state = self.state.lock().unwrap();
        if peers.len() != previous.len()
            || peers
                .iter()
                .zip(&previous)
                .any(|(new, old)| !Arc::ptr_eq(new, old))
        {
            state.ring = build_ring(&self.config, &self.targets, &peers, self.target_count);
            state.credits = vec![0; peers.len()];
            state.peers = peers;
        }
        state.expires = expires;
    }

    pub(crate) async fn select(
        &self,
        dns: &DnsCache,
        hash: u32,
        tried: &mut Vec<usize>,
        trace: Option<&mut kyorux_pdk::tracing::Trace>,
    ) -> Option<Attempt> {
        if tried.is_empty() {
            self.refresh_dns(dns, trace).await;
        }
        let mut state = self.state.lock().unwrap();
        let mut eligible: Vec<_> = state
            .peers
            .iter()
            .enumerate()
            .filter_map(|(i, peer)| {
                self.available(self.targets[peer.target].id, peer.addr)
                    .then_some(i)
            })
            .collect();
        if eligible.is_empty() {
            return None;
        }
        if self.config.healthchecks.threshold > 0.0 {
            let total: f64 = state.peers.iter().map(|peer| f64::from(peer.weight)).sum();
            let available: f64 = eligible
                .iter()
                .map(|&i| f64::from(state.peers[i].weight))
                .sum();
            if available / total * 100.0 <= self.config.healthchecks.threshold {
                return None;
            }
        }
        if !tried.is_empty() {
            if eligible
                .iter()
                .any(|&i| !tried.contains(&state.peers[i].index))
            {
                eligible.retain(|&i| !tried.contains(&state.peers[i].index));
            } else {
                tried.clear();
            }
        }
        let now = Instant::now();
        let index = match self.config.algorithm {
            Algorithm::RoundRobin => {
                let mut total = 0;
                let mut best = eligible[0];
                for i in eligible {
                    let weight = i64::from(state.peers[i].weight);
                    total += weight;
                    state.credits[i] += weight;
                    if state.credits[i] > state.credits[best] {
                        best = i;
                    }
                }
                state.credits[best] -= total;
                best
            }
            Algorithm::ConsistentHashing => {
                let slots = state.ring.len();
                let start = hash as usize % slots;
                (0..slots)
                    .filter_map(|offset| state.ring[(start + slots - offset) % slots])
                    .find(|i| eligible.binary_search(i).is_ok())?
            }
            Algorithm::LeastConnections => {
                eligible.into_iter().min_by_key(|&i| {
                    let n = state.peers[i].in_flight.load(Ordering::Relaxed);
                    // Fixed-point ordering of Kong's (connections + 1) / weight.
                    ((n as u128 + 1) << 32) / u128::from(state.peers[i].weight)
                })?
            }
            Algorithm::Latency => {
                let score = |i: usize| state.peers[i].score(now) / f64::from(state.peers[i].weight);
                eligible
                    .into_iter()
                    .min_by(|&a, &b| score(a).total_cmp(&score(b)))?
            }
        };
        let peer = state.peers[index].clone();
        peer.in_flight.fetch_add(1, Ordering::Relaxed);
        Some(Attempt {
            index: peer.index,
            peer,
            started: now,
        })
    }

    pub(crate) fn target_host(&self, attempt: &Attempt) -> &str {
        &self.targets[attempt.peer.target].host
    }

    pub(crate) fn srv_host<'a>(&self, attempt: &'a Attempt) -> Option<&'a str> {
        self.config
            .use_srv_name
            .then_some(attempt.peer.srv_name.as_deref())
            .flatten()
    }

    fn peer_host<'a>(&'a self, peer: &'a Peer) -> &'a str {
        if self.config.use_srv_name
            && let Some(name) = &peer.srv_name
        {
            return name;
        }
        &self.targets[peer.target].host
    }

    pub(crate) fn healthchecks_enabled(&self) -> bool {
        self.healthchecks_enabled
    }

    fn available(&self, id: kyorux_config::Uuid, addr: SocketAddr) -> bool {
        !self.healthchecks_enabled || self.health.available((id, addr))
    }

    pub(crate) async fn target_health(
        &self,
        dns: &DnsCache,
    ) -> HashMap<kyorux_config::Uuid, Vec<PeerHealth>> {
        self.refresh_dns(dns, None).await;
        let mut results = HashMap::<_, Vec<_>>::new();
        for peer in &self.state.lock().unwrap().peers {
            let id = self.targets[peer.target].id;
            results.entry(id).or_default().push(PeerHealth {
                address: peer.addr,
                srv_name: peer.srv_name.clone(),
                weight: peer.weight,
                healthy: self.available(id, peer.addr),
            });
        }
        results
    }

    pub(crate) async fn set_target_health(
        &self,
        dns: &DnsCache,
        id: kyorux_config::Uuid,
        address: Option<SocketAddr>,
        healthy: bool,
    ) -> bool {
        self.set_health(dns, |target| target.id == id, address, healthy)
            .await
    }

    pub(crate) async fn set_host_health(
        &self,
        dns: &DnsCache,
        hostname: &str,
        port: u16,
        address: Option<SocketAddr>,
        healthy: bool,
    ) {
        self.set_health(
            dns,
            |target| target.host == hostname && (address.is_some() || target.port == port),
            address,
            healthy,
        )
        .await;
    }

    async fn set_health(
        &self,
        dns: &DnsCache,
        matches: impl Fn(&Target) -> bool,
        address: Option<SocketAddr>,
        healthy: bool,
    ) -> bool {
        self.refresh_dns(dns, None).await;
        let state = self.state.lock().unwrap();
        let mut found = false;
        for peer in &state.peers {
            let target = &self.targets[peer.target];
            if matches(target) && address.is_none_or(|address| address == peer.addr) {
                self.health
                    .update((target.id, peer.addr), |health| health.set(healthy));
                found = true;
            }
        }
        found
    }

    pub(crate) fn active_checks(&self) -> bool {
        let active = &self.config.healthchecks.active;
        !self.targets.is_empty()
            && !(active.healthy_interval.is_zero() && active.unhealthy_interval.is_zero())
    }
}

fn build_ring(
    config: &Upstream,
    targets: &[Target],
    peers: &[Arc<Peer>],
    target_count: usize,
) -> Vec<Option<usize>> {
    if config.algorithm != Algorithm::ConsistentHashing {
        return Vec::new();
    }
    let slots = if config.slots < 1000 {
        1000
    } else {
        config.slots
    };
    let mut ring = vec![None; slots];
    let weight: f64 = peers.iter().map(|peer| f64::from(peer.weight)).sum();
    for (i, peer) in peers.iter().enumerate() {
        let target = &targets[peer.target];
        let mut entries = ((f64::from(peer.weight) / weight * target_count as f64 * 160.0).floor()
            as usize)
            .max(1);
        let ip = if let Some(name) = &peer.srv_name {
            name.clone()
        } else if target.host.starts_with('[') {
            target.host.clone()
        } else {
            peer.addr.ip().to_string()
        };
        for point in 1..=slots {
            let label = format!("{ip}::{} {point}", peer.addr.port());
            let slot = xxh32(label.as_bytes(), 0) as usize % slots;
            if ring[slot].is_none() {
                ring[slot] = Some(i);
                entries -= 1;
                if entries == 0 {
                    break;
                }
            }
        }
        // shortcut: keep the slots placed so far on saturation, where Kong
        // leaves its previous continuum untouched. Increase slots for large pools.
        if entries > 0 {
            tracing::warn!(upstream = %config.name, slots, "consistent hashing ring is saturated");
            break;
        }
    }
    ring
}

#[cfg(test)]
mod tests {
    use super::*;
    use kyorux_config::Config;

    fn pool(algorithm: &str, extra: &str) -> Balancer {
        let config = Config::parse(&format!(
            r#"
_format_version: '3.0'
upstreams:
  - name: pool.test
    algorithm: {algorithm}
    targets:
      - target: 127.0.0.2
        weight: 300
      - target: 127.0.0.1
        weight: 100
{extra}
"#
        ))
        .unwrap();
        Balancer::new(
            config.upstreams()[0].clone(),
            config.targets().to_vec(),
            Arc::new(HealthStore::new(5 * 1024 * 1024)),
        )
    }

    #[tokio::test]
    async fn weighted_round_robin_and_retry_skip() {
        let balancer = pool("round-robin", "");
        let dns = DnsCache::default();
        let mut counts = [0; 2];
        for _ in 0..400 {
            let peer = balancer.select(&dns, 0, &mut vec![], None).await.unwrap();
            counts[peer.index] += 1;
        }
        assert_eq!(counts, [100, 300]);
        let first = balancer.select(&dns, 0, &mut vec![], None).await.unwrap();
        let second = balancer
            .select(&dns, 0, &mut vec![first.index], None)
            .await
            .unwrap();
        assert_ne!(first.index, second.index);
    }

    #[tokio::test]
    async fn consistent_hashing_matches_lua_continuum() {
        let balancer = pool("consistent-hashing", "");
        let dns = DnsCache::default();
        // These vectors were generated using Kong's getPeer and luaxxhash
        // from the oracle image with the same literals, ports and weights.
        for (key, address) in [
            ("alpha", "127.0.0.1:8000"),
            ("beta", "127.0.0.2:8000"),
            ("gamma", "127.0.0.2:8000"),
            ("delta", "127.0.0.2:8000"),
            ("epsilon", "127.0.0.1:8000"),
            ("", "127.0.0.2:8000"),
            ("a,b", "127.0.0.2:8000"),
            ("the longest key tested here", "127.0.0.2:8000"),
        ] {
            let hash = xxh32(key.as_bytes(), 0);
            let first = balancer
                .select(&dns, hash, &mut vec![], None)
                .await
                .unwrap();
            let repeat = balancer
                .select(&dns, hash, &mut vec![], None)
                .await
                .unwrap();
            assert_eq!(first.address().to_string(), address, "key {key:?}");
            assert_eq!(repeat.address(), first.address());
        }
    }

    #[tokio::test]
    async fn continuum_labels_use_kong_ipv6_literal_spelling() {
        let config = Config::parse(
            r#"
_format_version: '3.0'
upstreams:
  - name: mixed.test
    algorithm: consistent-hashing
    targets:
      - target: "[::1]"
      - target: "127.0.0.2"
"#,
        )
        .unwrap();
        let balancer = Balancer::new(
            config.upstreams()[0].clone(),
            config.targets().to_vec(),
            Arc::new(HealthStore::new(5 * 1024 * 1024)),
        );
        let dns = DnsCache::default();
        for (key, address) in [
            ("alpha", "[::1]:8000"),
            ("beta", "[::1]:8000"),
            ("delta", "127.0.0.2:8000"),
        ] {
            let hash = xxh32(key.as_bytes(), 0);
            let peer = balancer
                .select(&dns, hash, &mut vec![], None)
                .await
                .unwrap();
            assert_eq!(peer.address().to_string(), address);
        }
    }

    #[tokio::test]
    async fn least_connections_accounts_for_weight_and_releases_leases() {
        let balancer = pool("least-connections", "");
        let dns = DnsCache::default();
        let mut leases = Vec::new();
        for _ in 0..4 {
            leases.push(balancer.select(&dns, 0, &mut vec![], None).await.unwrap());
        }
        assert_eq!(leases.iter().filter(|lease| lease.index == 1).count(), 3);
        drop(leases);
        assert_eq!(
            balancer
                .select(&dns, 0, &mut vec![], None)
                .await
                .unwrap()
                .index,
            1
        );
    }

    #[tokio::test]
    async fn health_threshold_uses_the_weight_of_healthy_peers() {
        let balancer = pool(
            "round-robin",
            "    healthchecks: {threshold: 25, passive: {unhealthy: {tcp_failures: 1}}}",
        );
        let dns = DnsCache::default();
        let heavy = balancer.select(&dns, 0, &mut vec![], None).await.unwrap();
        assert_eq!(heavy.index, 1);
        heavy.report(&balancer, Observation::TcpFailure);
        assert!(balancer.select(&dns, 0, &mut vec![], None).await.is_none());
    }
}
