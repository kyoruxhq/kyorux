//! Bounded HTTP/1.1 client. No redirects or environment proxies.
use std::{
    net::SocketAddr,
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use bytes::Bytes;
use http::{HeaderValue, Request, Response, header, uri::Authority};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::{Semaphore, watch},
    time::{Instant, timeout},
};
use tokio_openssl::SslStream;

#[derive(Clone, Debug)]
pub struct ClientConfig {
    pub timeout: Duration,
    pub connect_timeout: Duration,
    pub keepalive: Duration,
    pub max_concurrency: usize,
    pub max_response_bytes: usize,
    pub ca_file: Option<PathBuf>,
    pub verify: bool,
    pub verify_depth: Option<u32>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(5),
            keepalive: Duration::from_secs(60),
            max_concurrency: 32,
            max_response_bytes: 512 * 1024,
            ca_file: None,
            verify: true,
            verify_depth: None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("invalid HTTP client options or request target")]
    Invalid,
    #[error("HTTP deadline exceeded")]
    Timeout,
    #[error("HTTP destination refused")]
    Refused,
    #[error("connection failed")]
    Connect,
    #[error("TLS setup or handshake failed")]
    Tls,
    #[error("pooled connection closed")]
    Stale,
    #[error("HTTP request failed")]
    Http,
    #[error("HTTP response too large")]
    TooLarge,
}

struct Connection {
    origin: String,
    proxy_auth: Option<HeaderValue>,
    used: Instant,
    expiry: watch::Sender<Option<Instant>>,
    sender: http1::SendRequest<Full<Bytes>>,
    driver: tokio::task::JoinHandle<()>,
}
impl Drop for Connection {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

/// Resolves an outbound connection through the gateway's configured DNS cache.
#[async_trait]
pub trait DnsResolver: Send + Sync {
    async fn resolve(&self, host: &str, port: u16) -> Option<SocketAddr>;
}

struct Inner {
    resolver: Option<Arc<dyn DnsResolver>>,
    config: ClientConfig,
    tls: SslConnector,
    server_name: Option<String>,
    permits: Semaphore,
    idle: Mutex<Vec<Connection>>,
}

#[derive(Clone)]
pub struct HttpClient(Arc<Inner>);

/// HTTP forward proxy. Authentication applies to the proxy hop only.
pub struct HttpProxy {
    pub authority: Authority,
    pub authorization: Option<HeaderValue>,
}

impl HttpClient {
    pub fn new(config: ClientConfig) -> Result<Self, ClientError> {
        Self::build(config, None, None, None)
    }

    pub fn with_server_name(
        config: ClientConfig,
        server_name: Option<String>,
    ) -> Result<Self, ClientError> {
        Self::build(config, None, server_name, None)
    }

    /// Use the process resolver when one is available in this revision.
    pub fn new_with_dns(config: ClientConfig) -> Result<Self, ClientError> {
        Self::build(config, crate::BuildSettings::current().dns, None, None)
    }

    /// Use a revision's service TLS policy for buffered upstream requests.
    pub fn new_with_dns_and_tls(
        config: ClientConfig,
        tls: SslConnector,
    ) -> Result<Self, ClientError> {
        Self::build(config, crate::BuildSettings::current().dns, None, Some(tls))
    }

    fn build(
        config: ClientConfig,
        resolver: Option<Arc<dyn DnsResolver>>,
        server_name: Option<String>,
        tls: Option<SslConnector>,
    ) -> Result<Self, ClientError> {
        if !(1..=Semaphore::MAX_PERMITS).contains(&config.max_concurrency)
            || config.verify_depth.is_some_and(|v| v > i32::MAX as u32)
        {
            return Err(ClientError::Invalid);
        }
        let tls = if let Some(tls) = tls {
            tls
        } else {
            let mut tls =
                SslConnector::builder(SslMethod::tls_client()).map_err(|_| ClientError::Tls)?;
            let settings = crate::BuildSettings::current();
            let trust = crate::ClientTrust::resolve(settings.tls.as_deref())
                .map_err(|_| ClientError::Tls)?;
            if let Some(policy) = &trust.policy {
                policy.apply(&mut tls).map_err(|_| ClientError::Tls)?;
            }
            tls.set_cert_store(trust.store().map_err(|_| ClientError::Tls)?);
            if let Some(path) = &config.ca_file {
                tls.set_ca_file(path).map_err(|_| ClientError::Tls)?;
            }
            if let Some(depth) = config.verify_depth.or(trust.depth) {
                tls.set_verify_depth(depth);
            }
            if !config.verify {
                tls.set_verify(SslVerifyMode::NONE);
            }
            tls.build()
        };
        Ok(Self(Arc::new(Inner {
            resolver,
            permits: Semaphore::new(config.max_concurrency),
            tls,
            server_name,
            config,
            idle: Mutex::default(),
        })))
    }

    pub async fn request(&self, req: Request<Bytes>) -> Result<Response<Bytes>, ClientError> {
        self.request_with_proxy(req, None).await
    }

    pub async fn request_with_proxy(
        &self,
        req: Request<Bytes>,
        proxy: Option<&HttpProxy>,
    ) -> Result<Response<Bytes>, ClientError> {
        timeout(
            self.0.config.timeout,
            self.execute(req, proxy, false, false, None),
        )
        .await
        .map_err(|_| ClientError::Timeout)?
    }

    /// For idempotent provider reads only. Retry once on a closed pooled
    /// connection before receiving a response, within the original timeout.
    pub async fn request_idempotent(
        &self,
        req: Request<Bytes>,
        proxy: Option<&Authority>,
    ) -> Result<Response<Bytes>, ClientError> {
        let proxy = proxy.cloned().map(|authority| HttpProxy {
            authority,
            authorization: None,
        });
        timeout(self.0.config.timeout, async {
            match self
                .execute(req.clone(), proxy.as_ref(), true, false, None)
                .await
            {
                Err(ClientError::Stale) => {
                    self.execute(req, proxy.as_ref(), true, true, None).await
                }
                result => result,
            }
        })
        .await
        .map_err(|_| ClientError::Timeout)?
    }

    /// Resolve once through the configured DNS resolver, validate that exact
    /// address, and connect to it. Requests to the same origin can reuse a
    /// checked connection, so give one client only one rule per origin.
    /// If a reused connection turns out to be closed, retry once on a new one
    /// after resolving and checking again, but only when the request was not
    /// sent or its method is idempotent. Redirects are not followed.
    pub async fn request_checked(
        &self,
        req: Request<Bytes>,
        check: &(dyn Fn(SocketAddr) -> bool + Send + Sync),
    ) -> Result<Response<Bytes>, ClientError> {
        timeout(self.0.config.timeout, async {
            match self
                .execute(req.clone(), None, false, false, Some(check))
                .await
            {
                Err(ClientError::Stale) => self.execute(req, None, false, true, Some(check)).await,
                result => result,
            }
        })
        .await
        .map_err(|_| ClientError::Timeout)?
    }

    async fn execute(
        &self,
        mut req: Request<Bytes>,
        proxy: Option<&HttpProxy>,
        provider: bool,
        fresh: bool,
        check: Option<&(dyn Fn(SocketAddr) -> bool + Send + Sync)>,
    ) -> Result<Response<Bytes>, ClientError> {
        let client = &self.0;
        let config = &client.config;
        let _permit = client
            .permits
            .acquire()
            .await
            .map_err(|_| ClientError::Connect)?;
        let uri = req.uri().clone();
        let tls = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            _ => return Err(ClientError::Invalid),
        };
        let authority = uri.authority().ok_or(ClientError::Invalid)?;
        let host = authority.host();
        if host.is_empty()
            || authority.as_str().contains('@')
            || (authority.as_str() != host && authority.port_u16().is_none())
            || authority.port_u16() == Some(0)
            || req.method() == http::Method::CONNECT
        {
            return Err(ClientError::Invalid);
        }
        let origin = format!(
            "{}://{authority}|{}",
            uri.scheme_str().unwrap(),
            proxy.map_or("", |p| p.authority.as_str())
        );
        let proxy_auth = proxy.and_then(|p| p.authorization.as_ref());
        req.headers_mut().entry(header::HOST).or_insert(
            authority
                .as_str()
                .parse()
                .map_err(|_| ClientError::Invalid)?,
        );
        req.headers_mut().remove(header::TRANSFER_ENCODING);
        let len = req.body().len();
        req.headers_mut().insert(header::CONTENT_LENGTH, len.into());
        if tls || proxy.is_none() {
            *req.uri_mut() = uri
                .path_and_query()
                .map_or("/", |pq| pq.as_str())
                .parse()
                .map_err(|_| ClientError::Invalid)?;
        } else if let Some(value) = proxy_auth {
            req.headers_mut()
                .insert(header::PROXY_AUTHORIZATION, value.clone());
        }
        let pooled = if fresh {
            None
        } else {
            let mut idle = client.idle.lock().unwrap();
            idle.retain(|c| !c.sender.is_closed() && c.used.elapsed() < config.keepalive);
            idle.iter()
                .rposition(|c| c.origin == origin && c.proxy_auth.as_ref() == proxy_auth)
                .map(|i| idle.swap_remove(i))
        };
        let reused = pooled.is_some();
        let mut connection = match pooled {
            Some(conn) => {
                conn.expiry.send_replace(None);
                conn
            }
            None => {
                let port = authority.port_u16().unwrap_or(if tls { 443 } else { 80 });
                let hostname = host.trim_matches(['[', ']']);
                timeout(config.connect_timeout, async {
                    let peer = proxy.map_or((hostname, port), |p| {
                        (
                            p.authority.host().trim_matches(['[', ']']),
                            p.authority.port_u16().unwrap_or(80),
                        )
                    });
                    let mut stream = if let Some(check) = check {
                        let address = if let Ok(ip) = peer.0.parse() {
                            SocketAddr::new(ip, peer.1)
                        } else if let Some(resolver) = &client.resolver {
                            resolver
                                .resolve(peer.0, peer.1)
                                .await
                                .ok_or(ClientError::Connect)?
                        } else {
                            return Err(ClientError::Connect);
                        };
                        if !check(address) {
                            return Err(ClientError::Refused);
                        }
                        TcpStream::connect(address).await
                    } else if let Some(resolver) = &client.resolver {
                        let address = resolver
                            .resolve(peer.0, peer.1)
                            .await
                            .ok_or(ClientError::Connect)?;
                        TcpStream::connect(address).await
                    } else {
                        TcpStream::connect(peer).await
                    }
                    .map_err(|_| ClientError::Connect)?;
                    if !tls {
                        return handshake(stream, origin, proxy_auth.cloned()).await;
                    }
                    if proxy.is_some() {
                        let destination = format!("{host}:{port}")
                            .parse()
                            .map_err(|_| ClientError::Invalid)?;
                        connect_tunnel(&mut stream, &destination, proxy_auth)
                            .await
                            .map_err(|_| ClientError::Connect)?;
                    }
                    let ssl = client
                        .tls
                        .configure()
                        .and_then(|c| c.into_ssl(client.server_name.as_deref().unwrap_or(hostname)))
                        .map_err(|_| ClientError::Tls)?;
                    let mut stream = SslStream::new(ssl, stream).map_err(|_| ClientError::Tls)?;
                    Pin::new(&mut stream)
                        .connect()
                        .await
                        .map_err(|_| ClientError::Tls)?;
                    handshake(stream, origin, proxy_auth.cloned()).await
                })
                .await
                .map_err(|_| ClientError::Timeout)??
            }
        };
        let idempotent = req.method().is_idempotent();
        let response = connection
            .sender
            .try_send_request(req.map(Full::new))
            .await
            .map_err(|mut e| {
                // Hyper returns the request only if it wrote none of it.
                let unsent = e.take_message().is_some();
                let closed = peer_closed(e.error());
                let retry = if check.is_some() {
                    unsent || idempotent && closed
                } else {
                    provider && closed
                };
                if reused && retry {
                    ClientError::Stale
                } else {
                    ClientError::Http
                }
            })?;
        if provider
            && (response
                .headers()
                .iter()
                .any(|(n, v)| n.as_str().len() + v.as_bytes().len() + 2 > 8192)
                || response
                    .headers()
                    .get_all(header::CONTENT_LENGTH)
                    .iter()
                    .count()
                    > 1
                || response
                    .headers()
                    .get(header::CONTENT_LENGTH)
                    .is_some_and(|v| !v.as_bytes().iter().all(u8::is_ascii_digit)))
        {
            return Err(ClientError::Http);
        }
        let ambiguous = response.headers().contains_key(header::CONTENT_LENGTH)
            && response.headers().contains_key(header::TRANSFER_ENCODING);
        let (parts, body) = response.into_parts();
        let bytes = Limited::new(body, config.max_response_bytes)
            .collect()
            .await
            .map_err(|e| {
                if e.is::<http_body_util::LengthLimitError>() {
                    ClientError::TooLarge
                } else {
                    ClientError::Http
                }
            })?
            .to_bytes();
        if !ambiguous
            && !fresh
            && !config.keepalive.is_zero()
            && connection.sender.ready().await.is_ok()
        {
            connection.used = Instant::now();
            connection
                .expiry
                .send_replace(connection.used.checked_add(config.keepalive));
            let mut idle = client.idle.lock().unwrap();
            if idle.len() == config.max_concurrency {
                idle.swap_remove(0);
            }
            idle.push(connection);
        }
        Ok(Response::from_parts(parts, bytes))
    }
}

// The peer dropped the idle connection before answering, with a FIN or a reset.
fn peer_closed(e: &hyper::Error) -> bool {
    use std::io::ErrorKind::*;
    e.is_closed()
        || e.is_incomplete_message()
        || e.is_canceled()
        || std::error::Error::source(e)
            .and_then(|cause| cause.downcast_ref::<std::io::Error>())
            .is_some_and(|io| {
                matches!(
                    io.kind(),
                    ConnectionReset | ConnectionAborted | BrokenPipe | UnexpectedEof
                )
            })
}

async fn handshake<T: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
    stream: T,
    origin: String,
    proxy_auth: Option<HeaderValue>,
) -> Result<Connection, ClientError> {
    let (sender, connection) = http1::Builder::new()
        .max_buf_size(64 * 1024)
        .handshake(TokioIo::new(stream))
        .await
        .map_err(|_| ClientError::Http)?;
    let (expiry, mut updates) = watch::channel(None);
    let driver = tokio::spawn(async move {
        tokio::pin!(connection);
        loop {
            let deadline = *updates.borrow_and_update();
            tokio::select! {
                _ = &mut connection => break,
                result = updates.changed() => if result.is_err() { break; },
                _ = async { if let Some(t) = deadline { tokio::time::sleep_until(t).await; } }, if deadline.is_some() => break,
            }
        }
    });
    Ok(Connection {
        expiry,
        origin,
        proxy_auth,
        sender,
        driver,
        used: Instant::now(),
    })
}

// The peer cannot send TLS application bytes before our ClientHello.
// Require a complete successful HTTP/1 CONNECT head with bounded lines.
pub async fn connect_tunnel(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    destination: &Authority,
    auth: Option<&HeaderValue>,
) -> Result<(), TunnelError> {
    let mut request = format!(
        "CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\nProxy-Connection: Keep-Alive\r\n"
    )
    .into_bytes();
    if let Some(value) = auth {
        request.extend_from_slice(b"Proxy-Authorization: ");
        request.extend_from_slice(value.as_bytes());
        request.extend_from_slice(b"\r\n");
    }
    request.extend_from_slice(b"\r\n");
    stream
        .write_all(&request)
        .await
        .map_err(|_| TunnelError::Io)?;
    let mut head = Vec::new();
    let mut buf = [0; 1024];
    let end = loop {
        let scan_from = head.len().saturating_sub(3);
        let n = stream.read(&mut buf).await.map_err(|_| TunnelError::Io)?;
        if n == 0 || head.len() + n > 65536 {
            return Err(TunnelError::InvalidResponse);
        }
        head.extend_from_slice(&buf[..n]);
        if let Some(position) = head[scan_from..].windows(4).position(|w| w == b"\r\n\r\n") {
            break scan_from + position + 4;
        }
    };
    if head[..end]
        .split(|b| *b == b'\n')
        .any(|line| line.len() > 8192)
    {
        return Err(TunnelError::InvalidResponse);
    }
    let status = head
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| head.strip_prefix(b"HTTP/1.0 "))
        .and_then(|line| {
            let code = line.get(..3)?;
            matches!(line.get(3), Some(b' ' | b'\r')).then_some(code)
        })
        .and_then(|code| std::str::from_utf8(code).ok())
        .and_then(|code| code.parse::<http::StatusCode>().ok())
        .ok_or(TunnelError::InvalidResponse)?;
    if status != http::StatusCode::OK {
        return Err(TunnelError::Rejected(status.as_u16()));
    }
    if end != head.len() {
        return Err(TunnelError::InvalidResponse);
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum TunnelError {
    #[error("I/O error establishing a connection to the proxy server")]
    Io,
    #[error("invalid CONNECT response from the proxy server")]
    InvalidResponse,
    #[error("error establishing a connection to the proxy server, got status {0}")]
    Rejected(u16),
}
