//! Upstream name resolution and process-wide address cache.

use std::fs::File;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use hickory_resolver::config::{
    LookupIpStrategy, NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts,
};
use hickory_resolver::lookup::Lookup;
use hickory_resolver::net::{DnsError, NetError, runtime::TokioRuntimeProvider};
use hickory_resolver::proto::{
    op::Query,
    rr::{Name, RData, RecordType},
};
use hickory_resolver::system_conf::read_system_conf;
use hickory_resolver::{Hosts, TokioResolver};
use kyorux_pdk::tracing::Trace;
use lru::LruCache;

const TTL: Duration = Duration::from_secs(30);

#[derive(Clone, Copy)]
pub enum DnsRecord {
    Last,
    A,
    Aaaa,
    Cname,
    Srv,
}

pub struct DnsOptions {
    pub servers: Vec<SocketAddr>,
    pub hosts: PathBuf,
    pub order: Vec<DnsRecord>,
    pub valid: Option<Duration>,
    pub stale: Duration,
    pub not_found: Duration,
    pub error: Duration,
    pub capacity: usize,
}

#[derive(Clone)]
pub(crate) struct Resolution {
    pub(crate) expires: Instant,
    pub(crate) addresses: Addresses,
    kind: Option<RecordType>,
}

#[derive(Clone)]
pub(crate) enum Addresses {
    Direct(SocketAddr),
    Srv(Arc<SrvAddresses>),
}

pub(crate) struct SrvAddresses {
    pub(crate) endpoints: Vec<SrvEndpoint>,
    next: AtomicU64,
    total_weight: u64,
}

pub(crate) struct SrvEndpoint {
    pub(crate) addr: SocketAddr,
    pub(crate) name: String,
    pub(crate) weight: u16,
}

impl Resolution {
    fn direct(addr: SocketAddr, expires: Instant, kind: Option<RecordType>) -> Self {
        Self {
            expires,
            addresses: Addresses::Direct(addr),
            kind,
        }
    }

    fn address(&self) -> SocketAddr {
        match &self.addresses {
            Addresses::Direct(addr) => *addr,
            Addresses::Srv(srv) => {
                let mut slot = srv.next.fetch_add(1, Ordering::Relaxed) % srv.total_weight;
                for endpoint in &srv.endpoints {
                    let weight = u64::from(endpoint.weight);
                    if slot < weight {
                        return endpoint.addr;
                    }
                    slot -= weight;
                }
                unreachable!("slot is within total SRV weight");
            }
        }
    }

    fn bytes(&self) -> usize {
        match &self.addresses {
            Addresses::Direct(_) => 0,
            Addresses::Srv(srv) => srv
                .endpoints
                .iter()
                .map(|endpoint| std::mem::size_of::<SrvEndpoint>() + endpoint.name.len())
                .sum(),
        }
    }
}

struct Entries {
    values: LruCache<(String, u16), Entry>,
    bytes: usize,
    capacity: usize,
}

impl Entries {
    fn new(count: NonZeroUsize, capacity: usize) -> Self {
        Self {
            values: LruCache::new(count),
            bytes: 0,
            capacity,
        }
    }

    fn cost(name: &str, entry: &Entry) -> usize {
        160 + std::mem::size_of::<Entry>() + name.len() + entry.last().map_or(0, Resolution::bytes)
    }

    fn put(&mut self, key: (String, u16), entry: Entry) {
        let size = Self::cost(&key.0, &entry);
        if size > self.capacity {
            return;
        }
        if let Some((old, previous)) = self.values.push(key, entry) {
            self.bytes -= Self::cost(&old.0, &previous);
        }
        self.bytes += size;
        while self.bytes > self.capacity {
            let (old, previous) = self.values.pop_lru().expect("charged DNS entry");
            self.bytes -= Self::cost(&old.0, &previous);
        }
    }
}

#[derive(Clone)]
enum Entry {
    Resolved(Resolution),
    RetryAt {
        until: Instant,
        last: Option<Resolution>,
    },
}

impl Entry {
    fn last(&self) -> Option<&Resolution> {
        match self {
            Self::Resolved(address) => Some(address),
            Self::RetryAt { last, .. } => last.as_ref(),
        }
    }
}

enum Miss {
    NotFound,
    Error,
}

struct Resolver {
    client: TokioResolver,
    hosts: Arc<Hosts>,
    options: DnsOptions,
}

pub struct DnsCache {
    entries: Mutex<Entries>,
    resolver: Option<Resolver>,
}

#[async_trait::async_trait]
impl kyorux_pdk::client::DnsResolver for DnsCache {
    async fn resolve(&self, host: &str, port: u16) -> Option<SocketAddr> {
        Self::resolve(self, host, port).await
    }
}

impl Resolver {
    fn new(options: DnsOptions) -> anyhow::Result<Self> {
        let (config, settings) = if options.servers.is_empty() {
            let (mut config, settings) = read_system_conf()
                .context("dns_resolver: reading system resolver configuration")?;
            // Preserve the system resolver's retry after an untrusted negative response.
            for server in &mut config.name_servers {
                server.trust_negative_responses = false;
            }
            (config, settings)
        } else {
            let servers = options
                .servers
                .iter()
                .map(|addr| {
                    let mut server = NameServerConfig::udp_and_tcp(addr.ip());
                    for connection in &mut server.connections {
                        connection.port = addr.port();
                    }
                    server
                })
                .collect::<Vec<_>>();
            let config = ResolverConfig::from_parts(None, vec![], servers);
            let mut settings = ResolverOpts::default();
            settings.edns0 = false;
            (config, settings)
        };
        let mut builder =
            TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
        *builder.options_mut() = settings;
        let settings = builder.options_mut();
        settings.cache_size = options.capacity as u64;
        settings.ip_strategy = LookupIpStrategy::Ipv4thenIpv6;
        settings.use_hosts_file = ResolveHosts::Never;
        settings.positive_min_ttl = options.valid;
        settings.positive_max_ttl = options.valid;
        settings.negative_min_ttl = Some(options.not_found);
        settings.negative_max_ttl = Some(options.not_found);
        let mut hosts = Hosts::default();
        hosts.read_hosts_conf(
            File::open(&options.hosts).context("dns_hostsfile: file does not exist")?,
        )?;
        let hosts = Arc::new(hosts);
        let mut client = builder.build().context("dns_resolver: building resolver")?;
        client.set_hosts(hosts.clone());
        Ok(Self {
            client,
            hosts,
            options,
        })
    }

    async fn lookup(
        &self,
        host: &str,
        port: u16,
        last: Option<RecordType>,
    ) -> Result<Resolution, Miss> {
        let name = Name::from_utf8(host).map_err(|_| Miss::NotFound)?;
        for kind in [RecordType::A, RecordType::AAAA] {
            if let Some(ip) = self
                .hosts
                .lookup_static_host(&Query::query(name.clone(), kind))
                .and_then(|lookup| {
                    lookup
                        .answers()
                        .iter()
                        .find_map(|record| record.data.ip_addr())
                })
            {
                return Instant::now()
                    .checked_add(self.options.valid.unwrap_or(TTL))
                    .map(|until| Resolution::direct(SocketAddr::new(ip, port), until, None))
                    .ok_or(Miss::Error);
            }
        }
        let mut miss = Miss::NotFound;
        let mut tried = Vec::new();
        for kind in &self.options.order {
            let kind = match kind {
                DnsRecord::Last => match last {
                    Some(kind) => kind,
                    None => continue,
                },
                DnsRecord::A => RecordType::A,
                DnsRecord::Aaaa => RecordType::AAAA,
                DnsRecord::Cname => RecordType::CNAME,
                DnsRecord::Srv => RecordType::SRV,
            };
            if tried.contains(&kind) {
                continue;
            }
            tried.push(kind);
            let result = match self.client.lookup(name.clone(), kind).await {
                Ok(result) => result,
                Err(error) => {
                    // Hickory 0.25 also reported DNS error response codes as NoRecordsFound.
                    if !error.is_no_records_found()
                        && !matches!(error, NetError::Dns(DnsError::ResponseCode(_)))
                    {
                        miss = Miss::Error;
                    }
                    continue;
                }
            };
            let until = result.valid_until();
            if kind == RecordType::SRV {
                if let Some(resolved) = self.srv(&result, port).await {
                    return Ok(resolved);
                }
                continue;
            }
            if let Some((ip, expires)) = direct_address(&result, kind, self.options.valid) {
                return Ok(Resolution::direct(
                    SocketAddr::new(ip, port),
                    expires,
                    Some(kind),
                ));
            }
            if kind == RecordType::CNAME
                && let Some(target) =
                    result
                        .answers()
                        .iter()
                        .find_map(|record| match &record.data {
                            RData::CNAME(target) => Some(target),
                            _ => None,
                        })
                && let Ok(target) = self.client.lookup_ip(target.0.clone()).await
                && let Some(ip) = target.iter().next()
            {
                return Ok(Resolution::direct(
                    SocketAddr::new(ip, port),
                    until.min(target.valid_until()),
                    Some(kind),
                ));
            }
        }
        Err(miss)
    }

    async fn srv(&self, result: &Lookup, port: u16) -> Option<Resolution> {
        let records = || {
            result
                .answers()
                .iter()
                .filter_map(|record| match &record.data {
                    RData::SRV(srv) => Some(srv),
                    _ => None,
                })
        };
        let priority = records().map(|srv| srv.priority).min()?;
        let mut expires = result.valid_until();
        let mut endpoints = Vec::new();
        for srv in records().filter(|srv| srv.priority == priority && !srv.target.is_root()) {
            let glue = result.additionals().iter().find_map(|record| {
                if record.name == srv.target && record.dns_class == result.query().query_class() {
                    Some((
                        record.data.ip_addr()?,
                        Instant::now() + Duration::from_secs(record.ttl.into()),
                    ))
                } else {
                    None
                }
            });
            let (ip, target_expiry) = if let Some(glue) = glue {
                glue
            } else if let Ok(target) = self.client.lookup_ip(srv.target.clone()).await
                && let Some(ip) = target.iter().next()
            {
                (ip, target.valid_until())
            } else {
                continue;
            };
            if self.options.valid.is_none() {
                expires = expires.min(target_expiry);
            }
            endpoints.push(SrvEndpoint {
                addr: SocketAddr::new(ip, if srv.port == 0 { port } else { srv.port }),
                name: srv
                    .target
                    .to_utf8()
                    .trim_end_matches('.')
                    .to_ascii_lowercase(),
                weight: srv.weight.max(1),
            });
        }
        let total_weight = endpoints
            .iter()
            .map(|endpoint| u64::from(endpoint.weight))
            .sum();
        (total_weight != 0).then(|| Resolution {
            addresses: Addresses::Srv(Arc::new(SrvAddresses {
                endpoints,
                total_weight,
                next: AtomicU64::new(0),
            })),
            expires,
            kind: Some(RecordType::SRV),
        })
    }
}

fn direct_address(
    result: &Lookup,
    kind: RecordType,
    valid: Option<Duration>,
) -> Option<(IpAddr, Instant)> {
    let query = result.query();
    let mut target = query.name();
    for record in result.answers() {
        match &record.data {
            RData::CNAME(alias) if &record.name == target => target = &alias.0,
            _ => {}
        }
    }

    // Hickory 0.25 included matching additional records in its flat lookup result.
    let mut addresses = result
        .answers()
        .iter()
        .chain(result.additionals())
        .chain(result.authorities())
        .filter(|record| {
            record.dns_class == query.query_class()
                && record.record_type() == kind
                && (&record.name == target || &record.name == query.name())
        })
        .filter_map(|record| Some((record.data.ip_addr()?, record.ttl)));
    let (ip, first_ttl) = addresses.next()?;
    let ttl = addresses.fold(first_ttl, |ttl, (_, next_ttl)| ttl.min(next_ttl));
    let expires = if valid.is_some() {
        result.valid_until()
    } else {
        result
            .valid_until()
            .min(Instant::now() + Duration::from_secs(ttl.into()))
    };
    Some((ip, expires))
}

impl Default for DnsCache {
    fn default() -> Self {
        Self {
            entries: Mutex::new(Entries::new(NonZeroUsize::new(4096).unwrap(), usize::MAX)),
            resolver: None,
        }
    }
}

impl DnsCache {
    pub(crate) fn new(options: Option<DnsOptions>, bytes: usize) -> anyhow::Result<Self> {
        let Some(options) = options else {
            return Ok(Self::default());
        };
        let capacity = NonZeroUsize::new(options.capacity).unwrap_or(NonZeroUsize::MIN);
        Ok(Self {
            entries: Mutex::new(Entries::new(capacity, bytes)),
            resolver: Some(Resolver::new(options)?),
        })
    }

    pub async fn resolve(&self, host: &str, port: u16) -> Option<SocketAddr> {
        self.resolve_traced(host, port, None).await
    }

    pub(crate) async fn resolve_traced(
        &self,
        host: &str,
        port: u16,
        trace: Option<&mut Trace>,
    ) -> Option<SocketAddr> {
        self.resolve_inner(host, port, trace)
            .await
            .map(|result| result.address())
    }

    pub(crate) async fn resolve_inner(
        &self,
        host: &str,
        port: u16,
        mut trace: Option<&mut Trace>,
    ) -> Option<Resolution> {
        let now = Instant::now();
        if let Some(ip) = ip_literal(host) {
            return Some(Resolution::direct(
                SocketAddr::new(ip, port),
                now + TTL,
                None,
            ));
        }
        let key = (host.to_owned(), port);
        let cached = self.lock().values.get(&key).cloned();
        let stale = |mut last: Resolution, retry: Instant| {
            let options = &self.resolver.as_ref()?.options;
            let stale_until = last.expires.checked_add(options.stale)?;
            last.expires = retry.min(stale_until);
            (stale_until > now).then_some(last)
        };
        match cached {
            Some(Entry::Resolved(entry)) if entry.expires > now => return Some(entry),
            Some(Entry::RetryAt { until, last }) if until > now => return stale(last?, until),
            _ => {}
        }

        let last = cached.as_ref().and_then(Entry::last);
        let span = crate::trace::dns_start(trace.as_deref_mut());
        let addr = if let Some(resolver) = &self.resolver {
            resolver
                .lookup(host, port, last.and_then(|entry| entry.kind))
                .await
        } else {
            tokio::net::lookup_host((host, port))
                .await
                .ok()
                .and_then(|mut addrs| addrs.next())
                .map(|addr| Resolution::direct(addr, Instant::now() + TTL, None))
                .ok_or(Miss::Error)
        };
        crate::trace::dns_finish(
            trace,
            span,
            host,
            port,
            addr.as_ref().ok().map(|entry| match &entry.addresses {
                Addresses::Direct(addr) => *addr,
                Addresses::Srv(srv) => srv.endpoints[0].addr,
            }),
        );

        match addr {
            Ok(entry) => {
                if self
                    .resolver
                    .as_ref()
                    .is_none_or(|r| r.options.capacity > 0)
                {
                    self.lock().put(key, Entry::Resolved(entry.clone()));
                }
                Some(entry)
            }
            Err(miss) => {
                let options = &self.resolver.as_ref()?.options;
                let ttl = match miss {
                    Miss::NotFound => options.not_found,
                    Miss::Error => options.error,
                };
                let until = Instant::now().checked_add(ttl)?;
                let last = last.cloned();
                if options.capacity > 0 {
                    let mut entries = self.lock();
                    if let Some(Entry::Resolved(entry)) = entries.values.peek(&key).cloned()
                        && entry.expires > Instant::now()
                    {
                        return Some(entry);
                    }
                    entries.put(
                        key,
                        Entry::RetryAt {
                            until,
                            last: last.clone(),
                        },
                    );
                }
                stale(last?, until)
            }
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Entries> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

pub(crate) fn ip_literal(host: &str) -> Option<IpAddr> {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::{
        op::{Message, OpCode},
        rr::{Record, rdata::SRV},
    };
    use std::io::Write;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    #[test]
    fn positive_cache_evicts_the_oldest_unused_name() {
        let cache = DnsCache::default();
        let mut entries = cache.lock();
        for port in 0..=4096 {
            entries.put(
                ("test".into(), port),
                Entry::Resolved(Resolution::direct(
                    SocketAddr::from(([127, 0, 0, 1], port)),
                    Instant::now() + TTL,
                    None,
                )),
            );
        }
        assert_eq!(entries.values.len(), 4096);
        assert!(!entries.values.contains(&("test".into(), 0)));
    }

    #[tokio::test]
    async fn literals_skip_lookup_and_names_are_cached() {
        let cache = DnsCache::default();
        assert_eq!(
            cache.resolve("127.0.0.1", 80).await,
            Some("127.0.0.1:80".parse().unwrap())
        );
        assert_eq!(
            cache.resolve("[::1]", 81).await,
            Some("[::1]:81".parse().unwrap())
        );
        let first = cache.resolve("localhost", 82).await.unwrap();
        assert_eq!(cache.lock().values.len(), 1);
        assert_eq!(cache.resolve("localhost", 82).await, Some(first));
    }

    #[tokio::test]
    async fn configured_resolver_retries_truncated_srv_over_tcp() {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = tcp.local_addr().unwrap();
        let udp = UdpSocket::bind(server).await.unwrap();
        let mut hosts = tempfile::NamedTempFile::new().unwrap();
        writeln!(
            hosts,
            "192.0.2.1 target.example\n2001:db8::1 target.example"
        )
        .unwrap();
        let valid = Duration::from_secs(60);
        let cache = DnsCache::new(
            Some(DnsOptions {
                servers: vec![server],
                hosts: hosts.path().to_owned(),
                order: vec![DnsRecord::Last, DnsRecord::Srv],
                valid: Some(valid),
                stale: Duration::ZERO,
                not_found: Duration::from_secs(30),
                error: Duration::from_secs(1),
                capacity: 1,
            }),
            usize::MAX,
        )
        .unwrap();

        let respond = async {
            let mut buffer = [0; 512];
            let (len, peer) = udp.recv_from(&mut buffer).await.unwrap();
            let request = Message::from_vec(&buffer[..len]).unwrap();
            let mut truncated = Message::response(request.id, OpCode::Query);
            truncated.add_queries(request.queries);
            truncated.metadata.truncation = true;
            udp.send_to(&truncated.to_vec().unwrap(), peer)
                .await
                .unwrap();

            let (mut stream, _) = tcp.accept().await.unwrap();
            let len = usize::from(stream.read_u16().await.unwrap());
            stream.read_exact(&mut buffer[..len]).await.unwrap();
            let request = Message::from_vec(&buffer[..len]).unwrap();
            let query = &request.queries[0];
            assert_eq!(query.query_type(), RecordType::SRV);
            let mut response = Message::response(request.id, OpCode::Query);
            response.add_query(query.clone());
            response.add_answer(Record::from_rdata(
                query.name().clone(),
                1,
                RData::SRV(SRV::new(
                    0,
                    0,
                    8443,
                    Name::from_ascii("target.example.").unwrap(),
                )),
            ));
            let bytes = response.to_vec().unwrap();
            stream
                .write_u16(u16::try_from(bytes.len()).unwrap())
                .await
                .unwrap();
            stream.write_all(&bytes).await.unwrap();
        };
        let started = Instant::now();
        let (_, resolved) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(respond, cache.resolve_inner("service.example.", 80, None))
        })
        .await
        .unwrap();
        let resolved = resolved.unwrap();
        let (addr, expires) = (resolved.address(), resolved.expires);
        assert_eq!(addr, "192.0.2.1:8443".parse().unwrap());
        assert!((started + valid..=Instant::now() + valid).contains(&expires));
        assert_eq!(cache.resolve("service.example.", 80).await, Some(addr));
    }

    #[tokio::test]
    async fn srv_weights_ports_and_last_type_survive_until_ttl_refresh() {
        use hickory_resolver::proto::rr::rdata::A;
        use std::net::{Ipv4Addr, SocketAddrV4};

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = socket.local_addr().unwrap();
        let hosts = tempfile::NamedTempFile::new().unwrap();
        let cache = DnsCache::new(
            Some(DnsOptions {
                servers: vec![server],
                hosts: hosts.path().to_owned(),
                order: vec![DnsRecord::Last, DnsRecord::A, DnsRecord::Srv],
                valid: None,
                stale: Duration::ZERO,
                not_found: Duration::ZERO,
                error: Duration::from_secs(1),
                capacity: 8,
            }),
            usize::MAX,
        )
        .unwrap();

        let name = "service.example.";
        let respond = async {
            let mut buffer = [0; 512];
            for (kind, first_port) in [
                (RecordType::A, 0),
                (RecordType::SRV, 8100),
                (RecordType::SRV, 8200),
            ] {
                let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
                let request = Message::from_vec(&buffer[..len]).unwrap();
                let query = &request.queries[0];
                assert_eq!(query.query_type(), kind);
                let mut reply = Message::response(request.id, OpCode::Query);
                reply.add_query(query.clone());
                if kind == RecordType::SRV {
                    for (label, priority, weight, port) in [
                        ("first", 1, 3, first_port),
                        ("second", 1, 0, 0),
                        ("backup", 2, 100, 9999),
                    ] {
                        let target = Name::from_ascii(format!("{label}.example.")).unwrap();
                        reply.add_answer(Record::from_rdata(
                            query.name().clone(),
                            1,
                            RData::SRV(SRV::new(priority, weight, port, target.clone())),
                        ));
                        reply.add_additional(Record::from_rdata(
                            target,
                            1,
                            RData::A(A(Ipv4Addr::LOCALHOST)),
                        ));
                    }
                }
                socket
                    .send_to(&reply.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
        };
        let exercise = async {
            let config = kyorux_config::Config::parse(
                "_format_version: '3.0'\nupstreams:\n  - name: pool\n    use_srv_name: true\n    targets: [{target: 'service.example.:8000', weight: 99}]",
            ).unwrap();
            let balancer = crate::balancer::Balancer::new(
                config.upstreams()[0].clone(),
                config.targets().to_vec(),
                Arc::new(crate::balancer::HealthStore::new(1024)),
            );
            let mut selected = Vec::new();
            for _ in 0..4 {
                let peer = balancer
                    .select(&cache, 0, &mut Vec::new(), None)
                    .await
                    .unwrap();
                selected.push((
                    peer.address().port(),
                    balancer.srv_host(&peer).unwrap().to_owned(),
                ));
            }
            selected.sort();
            assert_eq!(
                selected,
                [
                    (8000, "second.example".to_owned()),
                    (8100, "first.example".to_owned()),
                    (8100, "first.example".to_owned()),
                    (8100, "first.example".to_owned()),
                ]
            );
            for port in [8100, 8100, 8100, 8000] {
                assert_eq!(
                    cache.resolve(name, 8000).await,
                    Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port).into())
                );
            }
            tokio::time::sleep(Duration::from_millis(1100)).await;
            let peer = balancer
                .select(&cache, 0, &mut Vec::new(), None)
                .await
                .unwrap();
            assert_eq!(peer.address().port(), 8200);
        };
        tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(respond, exercise)
        })
        .await
        .unwrap();
    }
}
