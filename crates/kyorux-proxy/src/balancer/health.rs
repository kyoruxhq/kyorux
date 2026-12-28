use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kyorux_config::{ActiveHealthcheck, CheckThresholds, Uuid};
use lru::LruCache;
use openssl::ssl::SslConnector;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout};

use super::{Balancer, Peer};
use crate::dns::DnsCache;

#[derive(Clone, Copy)]
pub(crate) enum Observation {
    Status(u16),
    Success,
    TcpFailure,
    Timeout,
}

#[derive(Default, PartialEq, Eq)]
enum State {
    #[default]
    Healthy,
    MostlyHealthy,
    Unhealthy,
    MostlyUnhealthy,
}

#[derive(Default)]
pub(super) struct Health {
    state: State,
    successes: u8,
    failures: [u8; 3],
}

type HealthKey = (Uuid, SocketAddr);

pub(crate) struct HealthStore {
    entries: Mutex<LruCache<HealthKey, Health>>,
    capacity: usize,
}

impl HealthStore {
    pub(crate) fn new(bytes: usize) -> Self {
        let entry_bytes = 160 + std::mem::size_of::<(HealthKey, Health)>();
        Self {
            entries: Mutex::new(LruCache::unbounded()),
            capacity: bytes / entry_bytes,
        }
    }

    pub(super) fn available(&self, key: HealthKey) -> bool {
        self.entries
            .lock()
            .unwrap()
            .get(&key)
            .is_none_or(Health::available)
    }

    pub(super) fn update(&self, key: HealthKey, update: impl FnOnce(&mut Health)) {
        let mut entries = self.entries.lock().unwrap();
        let mut health = entries.pop(&key).unwrap_or_default();
        update(&mut health);
        // Healthy peers with zero failures need no entry. Default status is healthy.
        if self.capacity > 0 && (health.state != State::Healthy || health.failures != [0; 3]) {
            if entries.len() == self.capacity {
                entries.pop_lru();
            }
            entries.put(key, health);
        }
    }
}

impl Health {
    pub(super) fn set(&mut self, healthy: bool) {
        *self = Self {
            state: if healthy {
                State::Healthy
            } else {
                State::Unhealthy
            },
            ..Self::default()
        };
    }

    pub(super) fn available(&self) -> bool {
        matches!(self.state, State::Healthy | State::MostlyHealthy)
    }

    pub(super) fn observe(&mut self, thresholds: &CheckThresholds, observation: Observation) {
        let (index, limit) = match observation {
            Observation::Success => (None, thresholds.successes),
            Observation::Status(code) if thresholds.healthy_statuses.contains(&code) => {
                (None, thresholds.successes)
            }
            Observation::Status(code)
                if code == 0 || thresholds.unhealthy_statuses.contains(&code) =>
            {
                (Some(0), thresholds.http_failures)
            }
            Observation::Status(_) => return,
            Observation::TcpFailure => (Some(1), thresholds.tcp_failures),
            Observation::Timeout => (Some(2), thresholds.timeouts),
        };
        if limit == 0 {
            return;
        }
        if let Some(i) = index {
            if self.state == State::Unhealthy {
                return;
            }
            self.successes = 0;
            self.failures[i] = self.failures[i].saturating_add(1);
            if self.failures[i] >= limit {
                self.state = State::Unhealthy;
            } else if self.state == State::Healthy {
                self.state = State::MostlyHealthy;
            }
        } else {
            if self.state == State::Healthy {
                return;
            }
            self.failures = [0; 3];
            self.successes = self.successes.saturating_add(1);
            if self.successes >= limit {
                self.state = State::Healthy;
            } else if self.state == State::Unhealthy {
                self.state = State::MostlyUnhealthy;
            }
        }
    }
}

impl Balancer {
    pub(crate) async fn probe(self: Arc<Self>, dns: Arc<DnsCache>) {
        let config = &self.config.healthchecks.active;
        let mut healthy = deadline(config.healthy_interval);
        let mut unhealthy = deadline(config.unhealthy_interval);
        loop {
            let next = healthy
                .into_iter()
                .chain(unhealthy)
                .min()
                .expect("active interval");
            sleep_until(next).await;
            let now = Instant::now();
            let check_healthy = healthy.is_some_and(|t| t <= now);
            let check_unhealthy = unhealthy.is_some_and(|t| t <= now);
            if check_healthy {
                healthy = deadline(config.healthy_interval);
            }
            if check_unhealthy {
                unhealthy = deadline(config.unhealthy_interval);
            }
            self.refresh_dns(&dns, None).await;
            let peers = self.state.lock().unwrap().peers.clone();
            let mut jobs = JoinSet::new();
            for peer in peers {
                let target = &self.targets[peer.target];
                if if self.health.available((target.id, peer.addr)) {
                    check_healthy
                } else {
                    check_unhealthy
                } {
                    if jobs.len() == config.concurrency {
                        jobs.join_next().await;
                    }
                    let balancer = self.clone();
                    let host = self.peer_host(&peer).to_owned();
                    let target_id = target.id;
                    jobs.spawn(async move {
                        let config = &balancer.config.healthchecks.active;
                        let host = balancer.config.host_header.as_deref().unwrap_or(&host);
                        let observation = match timeout(
                            config.timeout,
                            probe(config, &peer, host, balancer.probe_tls.as_ref()),
                        )
                        .await
                        {
                            Ok(Ok(observation)) => observation,
                            Ok(Err(_)) => Observation::TcpFailure,
                            Err(_) => Observation::Timeout,
                        };
                        balancer.health.update((target_id, peer.addr), |health| {
                            health.observe(&config.thresholds, observation);
                        });
                    });
                }
            }
            while jobs.join_next().await.is_some() {}
        }
    }
}

fn deadline(interval: Duration) -> Option<Instant> {
    (!interval.is_zero()).then(|| Instant::now() + interval.max(Duration::from_millis(100)))
}

async fn probe(
    config: &ActiveHealthcheck,
    peer: &Peer,
    host: &str,
    tls: Option<&SslConnector>,
) -> anyhow::Result<Observation> {
    let socket = TcpStream::connect(peer.addr).await?;
    if config.kind == "tcp" {
        return Ok(Observation::Success);
    }
    if matches!(config.kind.as_str(), "https" | "grpcs") {
        let name = config.https_sni.as_deref().unwrap_or(host);
        let socket = crate::upstream_tls::connect(
            socket,
            name,
            tls.ok_or_else(|| anyhow::anyhow!("missing TLS probe connector"))?,
            config.https_verify_certificate,
        )
        .await
        .map_err(|error| {
            tracing::warn!(target = %peer.addr, %error, "active TLS health check handshake failed");
            error
        })?;
        if config.kind == "grpcs" {
            anyhow::ensure!(
                socket.ssl().selected_alpn_protocol() == Some(b"h2"),
                "probe did not negotiate HTTP/2"
            );
            return grpc_probe(config, socket, host).await;
        }
        http_probe(config, socket, host).await
    } else if config.kind == "grpc" {
        grpc_probe(config, socket, host).await
    } else {
        http_probe(config, socket, host).await
    }
}

async fn http_probe(
    config: &ActiveHealthcheck,
    mut socket: impl AsyncRead + AsyncWrite + Unpin,
    host: &str,
) -> anyhow::Result<Observation> {
    let mut request = format!(
        "GET {} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n",
        config.http_path
    );
    for (name, values) in &config.headers {
        for value in values {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    request.push_str("\r\n");
    socket.write_all(request.as_bytes()).await?;
    let mut line = Vec::new();
    if BufReader::new(socket)
        .take(8192)
        .read_until(b'\n', &mut line)
        .await?
        == 0
    {
        return Ok(Observation::TcpFailure);
    }
    let status = line
        .trim_ascii_end()
        .split(|&b| b == b' ')
        .nth(1)
        .filter(|code| line.starts_with(b"HTTP/") && code.len() == 3 && line.ends_with(b"\n"))
        .and_then(|code| std::str::from_utf8(code).ok())
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    Ok(Observation::Status(status))
}

// Kyorux 1.0.2's schema exposes grpc and grpcs even though its healthcheck
// library only implements TCP, HTTP and HTTPS. Use the standard health RPC.
async fn grpc_probe(
    config: &ActiveHealthcheck,
    socket: impl AsyncRead + AsyncWrite + Unpin,
    host: &str,
) -> anyhow::Result<Observation> {
    use bytes::Bytes;
    use prost::Message;

    #[derive(Message)]
    struct HealthResponse {
        #[prost(int32, tag = "1")]
        status: i32,
    }

    let scheme = if config.kind == "grpcs" {
        "https"
    } else {
        "http"
    };
    let path = if config.http_path == "/" {
        "/grpc.health.v1.Health/Check"
    } else {
        &config.http_path
    };
    let authority = if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let mut request = http::Request::builder()
        .method("POST")
        .uri(format!("{scheme}://{authority}{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers");
    for (name, values) in &config.headers {
        for value in values {
            request = request.header(name, value);
        }
    }
    let request = request.body(())?;
    let (mut client, connection) = h2::client::handshake(socket).await?;
    let exchange = async {
        let (response, mut send) = client.send_request(request, false)?;
        // An empty HealthCheckRequest asks for overall server health.
        send.send_data(Bytes::from_static(b"\0\0\0\0\0"), true)?;
        let response = response.await?;
        if response.status() != http::StatusCode::OK {
            return Ok(Observation::Status(response.status().as_u16()));
        }
        let header_status = response.headers().get("grpc-status").cloned();
        let mut body = response.into_body();
        let mut data = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk?;
            anyhow::ensure!(
                data.len() + chunk.len() <= 8192,
                "gRPC probe response too large"
            );
            body.flow_control().release_capacity(chunk.len())?;
            data.extend_from_slice(&chunk);
        }
        let trailers = body.trailers().await?;
        let grpc_status = trailers
            .as_ref()
            .and_then(|headers| headers.get("grpc-status"))
            .or(header_status.as_ref());
        let serving = grpc_status.is_some_and(|status| status == "0")
            && data.len() >= 5
            && data[0] == 0
            && u32::from_be_bytes(data[1..5].try_into().expect("frame header")) as usize
                == data.len() - 5
            && HealthResponse::decode(&data[5..]).is_ok_and(|response| response.status == 1);
        Ok(Observation::Status(if serving { 200 } else { 503 }))
    };
    tokio::pin!(connection);
    tokio::select! {
        result = exchange => result,
        result = &mut connection => {
            result?;
            anyhow::bail!("gRPC probe connection closed before response")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tcp_probe_succeeds_after_connecting_without_sending_http() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = Peer::new(listener.local_addr().unwrap(), 0, 0, 100, None);
        let config = kyorux_config::Config::parse(
            "_format_version: '3.0'\nupstreams: [{name: pool, healthchecks: {active: {type: tcp}}}]",
        ).unwrap();
        let active = &config.upstreams()[0].healthchecks.active;
        assert!(matches!(
            probe(active, &peer, "pool", None).await,
            Ok(Observation::Success)
        ));
        let (mut client, _) = listener.accept().await.unwrap();
        assert_eq!(
            client.read_u8().await.unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
    }

    #[tokio::test]
    async fn https_probe_uses_explicit_sni_and_headers_and_checks_certificate() {
        use openssl::ssl::{NameType, Ssl, SslAcceptor, SslMethod, SslVerifyMode};
        use std::pin::Pin;
        use tokio_openssl::SslStream;

        let pair = crate::settings::self_signed().unwrap();
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
        acceptor.set_certificate(&pair.leaf).unwrap();
        acceptor.set_private_key(&pair.key).unwrap();
        acceptor
            .cert_store_mut()
            .add_cert(pair.leaf.clone())
            .unwrap();
        acceptor.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
        let acceptor = acceptor.build();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = Peer::new(listener.local_addr().unwrap(), 0, 0, 1, None);
        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let (socket, _) = listener.accept().await.unwrap();
                let mut stream =
                    SslStream::new(Ssl::new(acceptor.context()).unwrap(), socket).unwrap();
                if Pin::new(&mut stream).accept().await.is_err() {
                    continue;
                }
                assert_eq!(
                    stream.ssl().servername(NameType::HOST_NAME),
                    Some("localhost")
                );
                assert!(stream.ssl().peer_certificate().is_some());
                let mut request = BufReader::new(stream);
                let mut headers = String::new();
                loop {
                    let mut line = String::new();
                    if request.read_line(&mut line).await.unwrap() == 0 || line == "\r\n" {
                        break;
                    }
                    headers.push_str(&line);
                }
                assert!(headers.contains("GET /ready HTTP/1.1\r\n"));
                assert!(headers.contains("Host: pool.test\r\n"));
                assert!(headers.contains("x-probe: one\r\n"));
                assert!(headers.contains("x-probe: two\r\n"));
                request
                    .get_mut()
                    .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
                    .await
                    .unwrap();
            }
        });
        let config = kyorux_config::Config::parse(
            "_format_version: '3.0'\nupstreams: [{name: pool, healthchecks: {active: {type: https, https_sni: localhost, http_path: /ready, headers: {x-probe: [one, two]}}}}]",
        ).unwrap();
        let active = &config.upstreams()[0].healthchecks.active;
        let connector = crate::upstream_tls::connector(
            std::slice::from_ref(&pair.leaf),
            Some(&pair),
            true,
            None,
            false,
            None,
        )
        .unwrap();
        assert!(matches!(
            probe(active, &peer, "pool.test", Some(&connector)).await,
            Ok(Observation::Status(200))
        ));

        let wrong =
            crate::upstream_tls::connector(&[], Some(&pair), true, None, false, None).unwrap();
        assert!(
            probe(active, &peer, "pool.test", Some(&wrong))
                .await
                .is_err()
        );

        let mut unverified = active.clone();
        unverified.https_verify_certificate = false;
        let connector =
            crate::upstream_tls::connector(&[], Some(&pair), false, None, false, None).unwrap();
        assert!(matches!(
            probe(&unverified, &peer, "pool.test", Some(&connector)).await,
            Ok(Observation::Status(200))
        ));
        server.await.unwrap();
    }

    async fn health_rpc_server<T: AsyncRead + AsyncWrite + Unpin>(io: T, serving: bool) {
        let mut connection = h2::server::handshake(io).await.unwrap();
        let (request, mut respond) = connection.accept().await.unwrap().unwrap();
        assert_eq!(request.uri().path(), "/grpc.health.v1.Health/Check");
        assert_eq!(request.headers()["x-probe"], "grpc");
        let mut send = respond
            .send_response(
                http::Response::builder()
                    .status(200)
                    .header("content-type", "application/grpc")
                    .body(())
                    .unwrap(),
                false,
            )
            .unwrap();
        let frame = bytes::Bytes::from(vec![0, 0, 0, 0, 2, 8, if serving { 1 } else { 2 }]);
        send.send_data(frame, false).unwrap();
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
        send.send_trailers(trailers).unwrap();
        // Keep polling the connection until the client has received the response.
        while connection.accept().await.is_some() {}
    }

    #[tokio::test]
    async fn grpc_and_grpcs_probes_check_serving_status() {
        use openssl::ssl::{AlpnError, Ssl, SslAcceptor, SslMethod, select_next_proto};
        use std::pin::Pin;
        use tokio_openssl::SslStream;
        for (kind, serving) in [
            ("grpc", true),
            ("grpc", false),
            ("grpcs", true),
            ("grpcs", false),
        ] {
            let pair = crate::settings::self_signed().unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let peer = Peer::new(listener.local_addr().unwrap(), 0, 0, 1, None);
            let mut acceptor =
                SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
            acceptor.set_certificate(&pair.leaf).unwrap();
            acceptor.set_private_key(&pair.key).unwrap();
            acceptor.set_alpn_select_callback(|_, offered| {
                select_next_proto(b"\x02h2", offered).ok_or(AlpnError::ALERT_FATAL)
            });
            let acceptor = acceptor.build();
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                if kind == "grpcs" {
                    let mut stream =
                        SslStream::new(Ssl::new(acceptor.context()).unwrap(), socket).unwrap();
                    Pin::new(&mut stream).accept().await.unwrap();
                    health_rpc_server(stream, serving).await;
                } else {
                    health_rpc_server(socket, serving).await;
                }
            });
            let config = kyorux_config::Config::parse(&format!(
                "_format_version: '3.0'\nupstreams: [{{name: pool, healthchecks: {{active: {{type: {kind}, https_sni: localhost, headers: {{x-probe: [grpc]}}}}}}}}]"
            )).unwrap();
            let active = &config.upstreams()[0].healthchecks.active;
            let connector = crate::upstream_tls::connector(
                std::slice::from_ref(&pair.leaf),
                None,
                true,
                None,
                true,
                None,
            )
            .unwrap();
            let result = timeout(
                Duration::from_secs(3),
                probe(active, &peer, "localhost", Some(&connector)),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(
                matches!(result, Observation::Status(status) if status == if serving { 200 } else { 503 })
            );
            server.await.unwrap();
        }
    }

    #[test]
    fn active_and_passive_observations_share_counters_and_recovery() {
        let passive = CheckThresholds {
            healthy_statuses: vec![200],
            unhealthy_statuses: vec![500],
            successes: 2,
            tcp_failures: 2,
            timeouts: 1,
            http_failures: 2,
        };
        let active = CheckThresholds {
            healthy_statuses: vec![204],
            ..passive.clone()
        };
        let mut health = Health::default();
        health.observe(&passive, Observation::TcpFailure);
        health.observe(&passive, Observation::Status(500));
        assert!(health.available());
        health.observe(&passive, Observation::Status(200));
        health.observe(&passive, Observation::Status(500));
        health.observe(&passive, Observation::Status(418));
        assert!(health.available(), "success reset both failure counters");
        health.observe(&passive, Observation::TcpFailure);
        health.observe(&passive, Observation::TcpFailure);
        assert!(!health.available());
        health.observe(&active, Observation::Status(204));
        assert!(!health.available());
        health.observe(&passive, Observation::Timeout);
        health.observe(&active, Observation::Status(204));
        assert!(
            !health.available(),
            "the timeout reset the recovery counter"
        );
        health.observe(&active, Observation::Status(204));
        assert!(health.available());
        health.observe(&passive, Observation::Timeout);
        assert!(!health.available());
    }
}
