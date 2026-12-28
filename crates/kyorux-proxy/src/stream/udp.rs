use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::sync::mpsc;
use tokio::time::sleep;

use super::*;

const DATAGRAM: usize = 65_535;
const QUEUE: usize = 16;

#[cfg(target_os = "linux")]
use super::packet_info::{receive, reply};

#[cfg(not(target_os = "linux"))]
async fn receive(
    socket: &UdpSocket,
    local: SocketAddr,
    buffer: &mut [u8],
) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    let (size, peer) = socket.recv_from(buffer).await?;
    Ok((size, peer, local))
}

#[cfg(not(target_os = "linux"))]
async fn reply(
    socket: &UdpSocket,
    _local: SocketAddr,
    peer: SocketAddr,
    data: &[u8],
) -> io::Result<usize> {
    socket.send_to(data, peer).await
}

struct Client {
    id: tokio::task::Id,
    packets: mpsc::Sender<Vec<u8>>,
}

impl Runtime {
    pub(super) async fn accept_udp(
        self: &Arc<Self>,
        socket: UdpSocket,
        mut shutdown: ShutdownWatch,
    ) -> io::Result<()> {
        let local = socket.local_addr()?;
        let socket = Arc::new(socket);
        let mut clients: HashMap<(SocketAddr, SocketAddr), Client> = HashMap::new();
        let mut buffer = vec![0; DATAGRAM];
        let mut sessions = JoinSet::new();
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                Some(Ok((id, client))) = sessions.join_next_with_id(), if !sessions.is_empty() => {
                    if clients.get(&client).is_some_and(|session| session.id == id) {
                        clients.remove(&client);
                    }
                }
                received = receive(&socket, local, &mut buffer) => {
                    let (size, client, destination) = received?;
                    let key = (client, destination);
                    let packet = buffer[..size].to_vec();
                    let first = if let Some(session) = clients.get(&key) {
                        match session.packets.try_send(packet) {
                            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => continue,
                            Err(mpsc::error::TrySendError::Closed(packet)) => packet,
                        }
                    } else {
                        packet
                    };
                    if sessions.len() >= MAX_SESSIONS {
                        continue;
                    }
                    let Some(revision) = self.reload.active.load_full() else { continue };
                    let (packets, queued) = mpsc::channel(QUEUE);
                    let runtime = self.clone();
                    let socket = socket.clone();
                    let task = sessions.spawn(async move {
                        runtime.udp(socket, Session::new(revision, client, destination), first, queued).await;
                        key
                    });
                    clients.insert(key, Client { id: task.id(), packets });
                }
            }
        }
        Ok(())
    }

    async fn udp(
        &self,
        listener: Arc<UdpSocket>,
        mut session: Session,
        first: Vec<u8>,
        mut queued: mpsc::Receiver<Vec<u8>>,
    ) {
        session.received = first.len() as u64;
        let service = session
            .select(None, true)
            .and_then(|id| session.preread(id));
        if let Some(service) = service {
            let revision = session.revision.clone();
            let up = &revision.upstreams[&service];
            if let Some((socket, peer)) = self.connect_udp(up, &mut session, &first).await {
                let gateway_time = session.started.elapsed();
                session.proxied = true;
                session.upstream_sent = first.len() as u64;
                let observation = udp_relay(listener, socket, &mut queued, up, &mut session).await;
                // With no proxy_responses limit, the standard completion is an idle timeout.
                session.status = match observation {
                    Observation::Status(status) => status,
                    Observation::Success => 200,
                    Observation::Timeout => 200,
                    Observation::TcpFailure => {
                        tracing::error!(target: "kyorux::node_log::stream", upstream = ?session.upstream_address, "UDP relay failed");
                        502
                    }
                };
                if let Some((attempt, balancer)) = peer.as_ref().zip(up.balancer.as_ref()) {
                    attempt.report(balancer, observation);
                }
                self.log(&session, gateway_time, true);
                return;
            }
        }
        self.log(&session, session.started.elapsed(), true);
    }

    async fn connect_udp(
        &self,
        up: &Upstream,
        session: &mut Session,
        first: &[u8],
    ) -> Option<(UdpSocket, Option<Attempt>)> {
        let hash = affinity(up, session.client.ip());
        let mut tried = Vec::new();
        for _ in 0..=up.retries {
            let started = Instant::now();
            let Some((addr, hostname, attempt)) = self.endpoint(up, hash, &mut tried).await else {
                session.status = 503;
                break;
            };
            let selected = Instant::now();
            let connected = timeout(up.connect_timeout, async {
                let local = if addr.is_ipv4() {
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                } else {
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                };
                let socket = UdpSocket::bind((local, 0)).await?;
                socket.connect(addr).await?;
                socket.send(first).await?;
                Ok::<_, io::Error>(socket)
            })
            .await;
            let observation = match connected {
                Ok(Ok(socket)) => {
                    session.record_attempt(addr, hostname, started, selected, None);
                    return Some((socket, attempt));
                }
                Ok(Err(_)) => Observation::TcpFailure,
                Err(_) => Observation::Timeout,
            };
            let code = if matches!(observation, Observation::Timeout) {
                504
            } else {
                502
            };
            tracing::error!(target: "kyorux::node_log::stream", %addr, code, "stream upstream connection failed");
            session.record_attempt(addr, hostname, started, selected, Some(code));
            session.status = 502;
            if let Some((attempt, balancer)) = attempt.as_ref().zip(up.balancer.as_ref()) {
                attempt.report(balancer, observation);
            }
        }
        None
    }
}

async fn udp_relay(
    listener: Arc<UdpSocket>,
    socket: UdpSocket,
    queued: &mut mpsc::Receiver<Vec<u8>>,
    up: &Upstream,
    session: &mut Session,
) -> Observation {
    let mut buffer = vec![0; DATAGRAM];
    let idle = sleep(up.read_timeout);
    tokio::pin!(idle);
    loop {
        let result = tokio::select! {
            _ = &mut idle => return if session.upstream_received > 0 {
                Observation::Success
            } else {
                Observation::Timeout
            },
            Some(packet) = queued.recv() => {
                session.received += packet.len() as u64;
                timeout(up.write_timeout, socket.send(&packet)).await.map(|write| {
                    write.map(|size| session.upstream_sent += size as u64)
                })
            }
            received = socket.recv(&mut buffer) => {
                let Ok(size) = received else { return Observation::TcpFailure };
                session.upstream_received += size as u64;
                timeout(up.write_timeout, reply(&listener, session.local, session.client, &buffer[..size])).await.map(|write| {
                    write.map(|size| session.sent += size as u64)
                })
            }
        };
        match result {
            Ok(Ok(())) => idle.as_mut().reset(Instant::now() + up.read_timeout),
            Ok(Err(_)) => return Observation::TcpFailure,
            Err(_) => return Observation::Timeout,
        }
    }
}
