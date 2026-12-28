//! Cosocket equivalents. One connection per batch, one idle slot per instance.
use super::*;
use futures_util::FutureExt;
use kyorux_pdk::{BuildSettings, ClientTrust};
use openssl::{
    ssl::{Ssl, SslContext, SslMethod, SslVerifyMode},
    x509::verify::X509CheckFlags,
};
use std::{io, pin::Pin};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket, UnixDatagram, lookup_host},
    sync::Notify,
    time::{Instant, sleep, timeout},
};
use tokio_openssl::SslStream;

pub(super) struct Target {
    pub host: String,
    pub port: u16,
    pub timeout: Duration,
}

impl Target {
    async fn udp(&self) -> io::Result<UdpSocket> {
        let addr = lookup_host((self.host.as_str(), self.port))
            .await?
            .min_by_key(|addr| addr.is_ipv6())
            .ok_or(io::ErrorKind::AddrNotAvailable)?;
        let socket = UdpSocket::bind(if addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .await?;
        socket.connect(addr).await?;
        Ok(socket)
    }
}

pub(super) enum Transport {
    Local,
    Udp(Target, usize),
    Tcp(Target, Arc<Pool>),
}

pub(super) trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl Stream for TcpStream {}
impl Stream for SslStream<TcpStream> {}
type Writer = Box<dyn Stream>;

pub(super) struct Pool {
    tls: Option<(SslContext, Option<String>, bool)>,
    keepalive: Duration,
    idle: Mutex<Option<(Instant, Writer)>>,
    returned: Notify,
}

impl Pool {
    pub fn new(
        keepalive: Duration,
        tls: bool,
        sni: Option<String>,
        verify: bool,
    ) -> Result<Arc<Self>, Vec<ConfigError>> {
        let tls = if tls {
            let error =
                |e: openssl::error::ErrorStack| vec![ConfigError::new("config.tls", e.to_string())];
            let mut context = SslContext::builder(SslMethod::tls_client()).map_err(error)?;
            let settings = BuildSettings::current();
            if let Some(policy) = settings
                .tls
                .as_ref()
                .and_then(|trust| trust.policy.as_ref())
            {
                policy.apply(&mut context).map_err(error)?;
            }
            if verify {
                let trust = ClientTrust::resolve(settings.tls.as_deref())
                    .map_err(|e| vec![ConfigError::new("config.ssl_verify", e)])?;
                context.set_cert_store(trust.store().map_err(error)?);
                context.set_verify(SslVerifyMode::PEER);
                if let Some(depth) = trust.depth {
                    context.set_verify_depth(depth);
                }
            } else {
                context.set_verify(SslVerifyMode::NONE);
            }
            Some((context.build(), sni, verify))
        } else {
            None
        };
        Ok(Arc::new(Self {
            tls,
            keepalive,
            idle: Mutex::default(),
            returned: Notify::new(),
        }))
    }

    pub async fn expire(self: Arc<Self>) {
        // ngx.socket.tcp:setkeepalive(0) has no idle deadline.
        if self.keepalive.is_zero() {
            return;
        }
        loop {
            self.returned.notified().await;
            loop {
                let remaining = {
                    let mut idle = self.idle.lock().unwrap();
                    let Some((since, _)) = &*idle else { break };
                    let left = self.keepalive.saturating_sub(since.elapsed());
                    if left.is_zero() {
                        *idle = None;
                        break;
                    }
                    left
                };
                sleep(remaining).await;
            }
        }
    }

    async fn connect(&self, target: &Target) -> io::Result<Writer> {
        if let Some((since, mut socket)) = self.idle.lock().unwrap().take()
            && (self.keepalive.is_zero() || since.elapsed() < self.keepalive)
            // Discard EOF, errors and unexpected data, as nginx's idle read handler does.
            && socket.read(&mut [0]).now_or_never().is_none()
        {
            return Ok(socket);
        }
        let tcp = timeout(
            target.timeout,
            TcpStream::connect((target.host.as_str(), target.port)),
        )
        .await??;
        if let Some((context, sni, verify)) = &self.tls {
            let mut ssl = Ssl::new(context)?;
            if *verify {
                let name = sni.as_deref().unwrap_or(&target.host);
                let params = ssl.param_mut();
                params.set_hostflags(X509CheckFlags::NO_PARTIAL_WILDCARDS);
                if let Ok(ip) = name.parse() {
                    params.set_ip(ip)?;
                } else {
                    params.set_host(name)?;
                    ssl.set_hostname(name)?;
                }
            } else if let Some(name) = sni {
                ssl.set_hostname(name)?;
            }
            let mut stream = SslStream::new(ssl, tcp)?;
            timeout(target.timeout, Pin::new(&mut stream).connect())
                .await?
                .map_err(io::Error::other)?;
            Ok(Box::new(stream))
        } else {
            Ok(Box::new(tcp))
        }
    }
}

impl Transport {
    pub async fn open(&self) -> io::Result<Connection<'_>> {
        Ok(match self {
            Self::Local => Connection::Local(UnixDatagram::unbound()?),
            Self::Tcp(target, pool) => {
                Connection::Tcp(pool, pool.connect(target).await?, target.timeout)
            }
            Self::Udp(target, size) => Connection::Udp(
                timeout(target.timeout, target.udp()).await??,
                Packets::new(*size),
                target.timeout,
            ),
        })
    }
}

pub(super) enum Connection<'a> {
    Local(UnixDatagram),
    Tcp(&'a Pool, Writer, Duration),
    Udp(UdpSocket, Packets, Duration),
}

impl Connection<'_> {
    pub async fn send(&mut self, line: &[u8]) -> io::Result<()> {
        match self {
            Self::Local(socket) => {
                socket.send_to(line, "/dev/log").await?;
            }
            Self::Tcp(_, stream, limit) => {
                timeout(*limit, async {
                    stream.write_all(line).await?;
                    stream.write_all(b"\n").await
                })
                .await??;
            }
            Self::Udp(socket, packets, limit) => {
                if packets.limit == 0 {
                    timeout(*limit, socket.send(line)).await??;
                } else if let Some(data) = packets.push(line) {
                    timeout(*limit, socket.send(&data)).await??;
                }
            }
        }
        Ok(())
    }

    pub async fn finish(self) -> io::Result<()> {
        match self {
            Self::Tcp(pool, stream, _) => {
                *pool.idle.lock().unwrap() = Some((Instant::now(), stream));
                pool.returned.notify_one();
            }
            Self::Udp(socket, packets, limit) if !packets.data.is_empty() => {
                timeout(limit, socket.send(&packets.data)).await??;
            }
            _ => {}
        }
        Ok(())
    }
}

pub(super) struct Packets {
    limit: usize,
    size: usize,
    data: Vec<u8>,
}

impl Packets {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            size: 0,
            data: Vec::new(),
        }
    }

    // statsd_logger.lua counts the separator after a normal append, but
    // starts at message_size (without separator) immediately after a split.
    pub fn push(&mut self, line: &[u8]) -> Option<Vec<u8>> {
        if self.size + line.len() > self.limit {
            self.size = line.len();
            let packet = std::mem::replace(&mut self.data, line.to_vec());
            if packet.is_empty() {
                tracing::warn!("statsd udp_packet_size is smaller than a single message");
                return None;
            }
            return Some(packet);
        }
        if !self.data.is_empty() {
            self.data.push(b'\n');
        }
        self.data.extend_from_slice(line);
        self.size += line.len() + 1;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::{
        asn1::Asn1Time,
        hash::MessageDigest,
        pkey::PKey,
        ssl::SslAcceptor,
        x509::{X509, X509NameBuilder, extension::SubjectAlternativeName},
    };
    use tokio::net::TcpListener;

    #[test]
    fn udp_splits_preserve_whole_messages_and_do_not_send_empty_packets() {
        let mut packets = Packets::new(5);
        assert_eq!(packets.push(b"aa"), None);
        assert_eq!(packets.push(b"bb"), None);
        assert_eq!(packets.push(b"cc"), Some(b"aa\nbb".to_vec()));
        assert_eq!(packets.push(b"ddd"), None);
        assert_eq!(packets.data, b"cc\nddd");
        let mut packets = Packets::new(1);
        assert_eq!(packets.push(b"large"), None);
        assert_eq!(packets.push(b"second"), Some(b"large".to_vec()));
    }

    #[tokio::test]
    async fn tcp_reuses_connection_until_idle_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pool = Pool::new(Duration::from_millis(100), false, None, false).unwrap();
        let expiry = tokio::spawn(pool.clone().expire());
        let target = Target {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
            timeout: Duration::from_secs(1),
        };
        let transport = Transport::Tcp(target, pool);
        for line in [b"one", b"two"] {
            let mut socket = transport.open().await.unwrap();
            socket.send(line).await.unwrap();
            socket.finish().await.unwrap();
        }
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut data = Vec::new();
        timeout(Duration::from_secs(2), socket.read_to_end(&mut data))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(data, b"one\ntwo\n");
        expiry.abort();
    }

    #[tokio::test]
    async fn tcp_tls_verifies_the_collector_certificate_and_name_on_request() {
        let key = PKey::ec_gen("prime256v1").unwrap();
        let mut subject = X509NameBuilder::new().unwrap();
        subject
            .append_entry_by_text("CN", "collector.test")
            .unwrap();
        let subject = subject.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_subject_name(&subject).unwrap();
        cert.set_issuer_name(&subject).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        cert.append_extension(
            SubjectAlternativeName::new()
                .dns("collector.test")
                .build(&cert.x509v3_context(None, None))
                .unwrap(),
        )
        .unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        let cert = cert.build();
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
        acceptor.set_certificate(&cert).unwrap();
        acceptor.set_private_key(&key).unwrap();
        let acceptor = acceptor.build();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = Target {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
            timeout: Duration::from_secs(2),
        };
        let peer = tokio::spawn(async move {
            for expected in [true, false, false, true] {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut stream =
                    SslStream::new(Ssl::new(acceptor.context()).unwrap(), tcp).unwrap();
                assert_eq!(Pin::new(&mut stream).accept().await.is_ok(), expected);
            }
        });
        for (trusted, verify, sni, expected) in [
            (false, false, None, true),
            (false, true, Some("collector.test"), false),
            (true, true, None, false),
            (true, true, Some("collector.test"), true),
        ] {
            let settings = BuildSettings {
                tls: Some(Arc::new(ClientTrust {
                    policy: None,
                    roots: if trusted { vec![cert.clone()] } else { vec![] },
                    depth: None,
                })),
                ..Default::default()
            };
            let pool = settings
                .scope(|| Pool::new(Duration::ZERO, true, sni.map(str::to_owned), verify))
                .unwrap();
            assert_eq!(pool.connect(&target).await.is_ok(), expected);
        }
        timeout(Duration::from_secs(2), peer)
            .await
            .unwrap()
            .unwrap();
    }
}
