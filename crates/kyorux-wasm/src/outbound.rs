use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Uri, uri::Authority};
use kyorux_pdk::{
    BuildSettings,
    client::{ClientConfig, ClientError, HttpClient},
};

use crate::{
    diagnostics::{Secrets, guest_text},
    module::{MAX_BODY_BYTES, outbound_http as wit},
};

#[derive(Clone, Debug)]
struct Destination {
    scheme: &'static str,
    authority: Authority,
    host: String,
    port: u16,
}

fn canonical(host: &str) -> Option<String> {
    if let Some(host) = host.strip_prefix('[') {
        return host
            .strip_suffix(']')?
            .parse::<std::net::Ipv6Addr>()
            .ok()
            .map(|ip| ip.to_string());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    let dns = host.strip_suffix('.').unwrap_or(host);
    if dns.is_empty()
        || dns.len() > 253
        || !dns.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
    {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

fn valid_authority(authority: &Authority) -> bool {
    if authority.as_str().contains('@') {
        return false;
    }
    let host = authority.host();
    match authority.port() {
        Some(port) => {
            authority
                .as_str()
                .strip_prefix(host)
                .and_then(|suffix| suffix.strip_prefix(':'))
                == Some(port.as_str())
        }
        None => authority.as_str() == host,
    }
}

/// Exact outbound origins authorized by the operator.
#[derive(Clone, Debug, Default)]
pub struct HttpAllow(Vec<Destination>);

impl HttpAllow {
    pub fn parse(value: &str) -> Result<Self, String> {
        if value.trim().is_empty() {
            return Ok(Self::default());
        }
        let mut entries = Vec::new();
        for entry in value.split(',').map(str::trim) {
            let invalid = || format!("invalid outbound allow entry {entry:?}");
            let (scheme, authority) = match entry.split_once("://") {
                Some(("http", authority)) => ("http", authority),
                Some(("https", authority)) => ("https", authority),
                Some(_) => return Err(invalid()),
                None => ("https", entry),
            };
            let authority: Authority = authority.parse().map_err(|_| invalid())?;
            let port = authority
                .port_u16()
                .filter(|port| *port != 0)
                .ok_or_else(invalid)?;
            if !valid_authority(&authority) {
                return Err(invalid());
            }
            let host = canonical(authority.host()).ok_or_else(invalid)?;
            entries.push(Destination {
                scheme,
                authority,
                host,
                port,
            });
        }
        Ok(Self(entries))
    }

    fn destination(&self, uri: &Uri) -> Option<&Destination> {
        let authority = uri.authority()?;
        if !valid_authority(authority) {
            return None;
        }
        let scheme = uri.scheme_str()?;
        let host = canonical(authority.host())?;
        let port = authority.port_u16().unwrap_or(match scheme {
            "http" => 80,
            "https" => 443,
            _ => return None,
        });
        self.0
            .iter()
            .find(|dest| dest.scheme == scheme && dest.host == host && dest.port == port)
    }

    pub fn allows(&self, url: &str) -> bool {
        url.parse::<Uri>()
            .ok()
            .is_some_and(|uri| self.destination(&uri).is_some())
    }
}

impl Destination {
    fn accepts(&self, address: SocketAddr) -> bool {
        if address.port() != self.port {
            return false;
        }
        if let Ok(literal) = self.host.parse::<IpAddr>() {
            return literal == address.ip();
        }
        let ip = address.ip();
        if self.host == "localhost" || self.host == "localhost." {
            return ip.to_canonical().is_loopback();
        }
        match ip {
            IpAddr::V4(ip) => accepts_v4(ip),
            IpAddr::V6(ip) => {
                !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !ip.is_unicast_link_local()
                    && ip != Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x254)
                    && accepts_embedded_v4(ip)
            }
        }
    }
}

fn accepts_v4(ip: Ipv4Addr) -> bool {
    ip.octets()[0] != 0
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && ip != Ipv4Addr::new(100, 100, 100, 200)
        && ip != Ipv4Addr::new(192, 0, 0, 192)
}

fn accepts_embedded_v4(ip: Ipv6Addr) -> bool {
    if let Some(ip) = ip.to_ipv4() {
        return accepts_v4(ip);
    }
    let b = ip.octets();
    let segments = ip.segments();
    if segments[0] == 0x2002 {
        return accepts_v4(Ipv4Addr::new(b[2], b[3], b[4], b[5]));
    }
    let tail = Ipv4Addr::new(b[12], b[13], b[14], b[15]);
    if segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return accepts_v4(tail);
    }
    if segments[..3] == [0x64, 0xff9b, 1] {
        // RFC 6052 permits /48, /56, /64 and /96 translation prefixes
        // inside the RFC 8215 local-use block. Translators can ignore
        // nonzero suffixes. Without the translator's prefix length, every
        // possible embedded address must pass, including the /96 tail.
        return b[8] == 0
            && [
                Ipv4Addr::new(b[6], b[7], b[9], b[10]),
                Ipv4Addr::new(b[7], b[9], b[10], b[11]),
                Ipv4Addr::new(b[9], b[10], b[11], b[12]),
                tail,
            ]
            .into_iter()
            .all(accepts_v4);
    }
    true
}

fn refused(plugin: &str, secrets: Option<&Secrets>, host: &str, port: u16) {
    let host = secrets.map_or_else(|| guest_text(host), |secrets| secrets.message(host));
    tracing::warn!(plugin, host, port, "Wasm outbound HTTP destination refused");
}

pub(crate) struct Outbound {
    allow: HttpAllow,
    client: HttpClient,
    pub(crate) calls: usize,
}

impl Outbound {
    pub(crate) fn new(settings: &BuildSettings, instances: usize) -> Result<Self, String> {
        let allow = HttpAllow::parse(&settings.wasm_http_allow)?;
        let client = HttpClient::new_with_dns(ClientConfig {
            connect_timeout: settings.wasm_http_connect_timeout,
            timeout: settings.wasm_http_timeout,
            max_response_bytes: MAX_BODY_BYTES,
            max_concurrency: instances,
            // Without reuse, each call leaves a port in TIME_WAIT and a node
            // runs out of them near 470 calls per second. Close before
            // servers usually do, because a POST that loses that race fails.
            keepalive: Duration::from_secs(1),
            verify: true,
            ..Default::default()
        })
        .map_err(|error| error.to_string())?;
        Ok(Self {
            allow,
            client,
            calls: settings.wasm_http_calls,
        })
    }

    pub(crate) async fn send(
        &self,
        plugin: &str,
        secrets: Option<&Secrets>,
        request: wit::Request,
    ) -> Result<wit::Response, wit::HttpError> {
        use wit::HttpError;
        if request.body.len() > MAX_BODY_BYTES {
            return Err(HttpError::TooLarge);
        }
        let uri: Uri = request.url.parse().map_err(|_| HttpError::Invalid)?;
        let Some(dest) = self.allow.destination(&uri) else {
            let host = uri.host().unwrap_or_default();
            let port = uri
                .port_u16()
                .unwrap_or(if uri.scheme_str() == Some("https") {
                    443
                } else {
                    80
                });
            refused(plugin, secrets, host, port);
            return Err(HttpError::Refused);
        };
        let uri_host = uri.host().unwrap_or_default();
        // Rewrite the authority before the host client derives Host and SNI.
        let uri = Uri::builder()
            .scheme(dest.scheme)
            .authority(dest.authority.clone())
            .path_and_query(uri.path_and_query().map_or("/", |pq| pq.as_str()))
            .build()
            .map_err(|_| HttpError::Invalid)?;
        let mut req = http::Request::builder()
            .method(request.method.as_str())
            .uri(uri)
            .body(Bytes::from(request.body))
            .map_err(|_| HttpError::Invalid)?;
        let method = req.method().as_str();
        if method.eq_ignore_ascii_case("CONNECT") || method.eq_ignore_ascii_case("TRACE") {
            return Err(HttpError::Invalid);
        }
        // Leave capacity for the gateway's Host and Content-Length fields.
        req.headers_mut()
            .try_reserve(request.headers.len().saturating_add(2))
            .map_err(|_| HttpError::Invalid)?;
        for (name, value) in request.headers {
            let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| HttpError::Invalid)?;
            if matches!(
                name.as_str().replace('_', "-").as_str(),
                "host"
                    | "content-length"
                    | "connection"
                    | "keep-alive"
                    | "transfer-encoding"
                    | "upgrade"
                    | "proxy"
                    | "proxy-connection"
                    | "proxy-authenticate"
                    | "proxy-authorization"
                    | "te"
                    | "trailer"
                    | "expect"
            ) {
                return Err(HttpError::Invalid);
            }
            req.headers_mut()
                .try_append(
                    name,
                    HeaderValue::from_maybe_shared(value).map_err(|_| HttpError::Invalid)?,
                )
                .map_err(|_| HttpError::Invalid)?;
        }
        let response = self
            .client
            .request_checked(req, &|address| {
                let allowed = dest.accepts(address);
                if !allowed {
                    refused(plugin, secrets, uri_host, dest.port);
                }
                allowed
            })
            .await
            .map_err(|error| match error {
                ClientError::Refused => HttpError::Refused,
                ClientError::Invalid => HttpError::Invalid,
                ClientError::Timeout => HttpError::Timeout,
                ClientError::TooLarge => HttpError::TooLarge,
                _ => HttpError::Failed,
            })?;
        let (parts, body) = response.into_parts();
        let mut headers = Vec::new();
        for (name, value) in &parts.headers {
            headers.push((name.to_string(), value.as_bytes().to_vec()));
        }
        Ok(wit::Response {
            status: parts.status.as_u16(),
            headers,
            body: body.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolved_addresses_follow_allow_entry_rules() {
        for (host, address, accepted) in [
            ("example.test", "8.8.8.8", true),
            ("example.test", "10.0.0.1", true),
            ("example.test", "0.1.2.3", false),
            ("example.test", "224.1.2.3", false),
            ("example.test", "255.255.255.255", false),
            ("example.test", "fd00:ec2::254", false),
            ("example.test", "100.100.100.200", false),
            ("example.test", "192.0.0.192", false),
            ("example.test", "::ffff:169.254.169.254", false),
            ("example.test", "::169.254.169.254", false),
            ("example.test", "64:ff9b::169.254.169.254", false),
            ("example.test", "64:ff9b:1:a9fe:a9:fe00::", false),
            ("example.test", "2002:a9fe:a9fe::", false),
            ("example.test", "ff02::1", false),
            ("example.test", "64:ff9b::8.8.8.8", true),
            ("example.test", "64:ff9b:1::169.254.169.254", false),
            ("example.test", "64:ff9b:1::8.8.8.8", false),
            ("example.test", "64:ff9b:1:808:8:800::", false),
            ("example.test", "64:ff9b:1:808:8:808:808:808", true),
            ("example.test", "64:ff9b:1:a9fe:a9:fe00:808:808", false),
            ("example.test", "64:ff9b:1:8a9:fe:a900::", false),
            ("example.test", "::ffff:100.100.100.200", false),
            ("example.test", "2002:6400:0::", true),
            ("example.test", "2002:7f00:1::", false),
            ("localhost", "127.0.0.9", true),
            ("localhost", "::1", true),
            ("localhost", "8.8.8.8", false),
            ("localhost", "169.254.169.254", false),
            ("169.254.169.254", "169.254.169.254", true),
            ("169.254.169.254", "127.0.0.1", false),
        ] {
            let allow = HttpAllow::parse(&format!("{host}:443")).unwrap();
            let address = SocketAddr::new(address.parse().unwrap(), 443);
            assert_eq!(allow.0[0].accepts(address), accepted, "{host} {address}");
        }
    }

    type Seen = std::sync::Arc<std::sync::Mutex<Vec<(usize, String)>>>;

    #[derive(Clone, Copy, PartialEq)]
    enum Close {
        Never,
        AfterResponse,
        /// Only the first connection, without answering its second request.
        OnSecondRequest,
    }

    /// Answers with the connection number. Runs on its own thread, so a test
    /// can block the client's runtime while the server closes.
    fn server(close: Close) -> (u16, Seen) {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Seen::default();
        let log = seen.clone();
        std::thread::spawn(move || {
            for (number, socket) in listener.incoming().enumerate() {
                let (log, mut socket) = (log.clone(), socket.unwrap());
                std::thread::spawn(move || {
                    let mut lines = BufReader::new(socket.try_clone().unwrap()).lines();
                    for request in 0.. {
                        let Some(Ok(first)) = lines.next() else {
                            // Not HTTP, or the client closed the connection.
                            log.lock().unwrap().push((number, "end".into()));
                            return;
                        };
                        while !lines.next().unwrap().unwrap().is_empty() {}
                        log.lock().unwrap().push((number, first));
                        if close == Close::OnSecondRequest && number == 0 && request == 1 {
                            return;
                        }
                        write!(
                            socket,
                            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n{number}"
                        )
                        .unwrap();
                        if close == Close::AfterResponse {
                            return;
                        }
                    }
                });
            }
        });
        (port, seen)
    }

    struct Loopback(std::sync::Mutex<Vec<&'static str>>);
    #[async_trait::async_trait]
    impl kyorux_pdk::client::DnsResolver for Loopback {
        async fn resolve(&self, _: &str, port: u16) -> Option<SocketAddr> {
            let address = self.0.lock().unwrap().pop()?;
            Some(SocketAddr::new(address.parse().unwrap(), port))
        }
    }

    /// `addresses` are the answers for names, the last one first.
    fn outbound(allow: String, addresses: &[&'static str]) -> Outbound {
        let settings = BuildSettings {
            wasm_http_allow: allow,
            dns: Some(std::sync::Arc::new(Loopback(std::sync::Mutex::new(
                addresses.to_vec(),
            )))),
            ..Default::default()
        };
        settings.scope(|| Outbound::new(&settings, 4)).unwrap()
    }

    /// The number of the connection that answered.
    async fn call(outbound: &Outbound, method: &str, url: &str) -> Result<String, wit::HttpError> {
        let request = wit::Request {
            method: method.into(),
            url: url.into(),
            headers: vec![],
            body: vec![],
        };
        let response = outbound.send("test", None, request).await?;
        Ok(String::from_utf8(response.body).unwrap())
    }

    // The connection's task cannot run meanwhile, so the next request finds
    // a pooled connection that the server closed without the client noticing.
    fn let_the_server_close() {
        std::thread::sleep(Duration::from_millis(50));
    }

    #[tokio::test]
    async fn unsent_requests_move_to_a_new_checked_connection() {
        for method in ["POST", "GET"] {
            let (port, seen) = server(Close::AfterResponse);
            let url = format!("http://localhost:{port}/");
            let allow = format!("http://localhost:{port}");
            let client = outbound(allow, &["127.0.0.1", "127.0.0.1"]);
            assert_eq!(call(&client, method, &url).await.unwrap(), "0");
            let_the_server_close();
            assert_eq!(call(&client, method, &url).await.unwrap(), "1");
            assert_eq!(seen.lock().unwrap().len(), 2, "{method}");
        }
    }

    #[tokio::test]
    async fn stale_connection_retry_checks_the_new_address() {
        let (port, seen) = server(Close::AfterResponse);
        let url = format!("http://localhost:{port}/");
        let client = outbound(
            format!("http://localhost:{port}"),
            &["8.8.8.8", "127.0.0.1"],
        );
        assert_eq!(call(&client, "POST", &url).await.unwrap(), "0");
        let_the_server_close();
        assert!(matches!(
            call(&client, "POST", &url).await,
            Err(wit::HttpError::Refused)
        ));
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn requests_that_may_have_arrived_repeat_only_if_idempotent() {
        for (method, answer, requests) in [("GET", Some("1"), 3), ("POST", None, 2)] {
            let (port, seen) = server(Close::OnSecondRequest);
            let allow = format!("http://127.0.0.1:{port}");
            let client = outbound(allow.clone(), &[]);
            assert_eq!(call(&client, method, &allow).await.unwrap(), "0");
            assert_eq!(call(&client, method, &allow).await.ok().as_deref(), answer);
            assert_eq!(seen.lock().unwrap().len(), requests, "{method}");
        }
    }

    #[tokio::test]
    async fn connections_serve_only_their_own_entry_and_configuration() {
        let (port, seen) = server(Close::Never);
        let (other_port, other_seen) = server(Close::Never);
        let ip = format!("http://127.0.0.1:{port}");
        let name = format!("http://localhost:{port}");
        let tls = format!("https://127.0.0.1:{port}");
        let other = format!("http://127.0.0.1:{other_port}");
        let allow = format!("{ip},{name},{tls},{other}");
        let client = outbound(allow.clone(), &["127.0.0.1"]);
        for _ in 0..2 {
            assert_eq!(call(&client, "GET", &ip).await.unwrap(), "0");
            assert_eq!(call(&client, "GET", &name).await.unwrap(), "1");
            assert_eq!(call(&client, "GET", &other).await.unwrap(), "0");
        }
        assert_eq!(other_seen.lock().unwrap().len(), 2);
        // TLS needs its own connection, which this plain server cannot serve.
        assert!(call(&client, "GET", &tls).await.is_err());
        assert_eq!(call(&client, "GET", &ip).await.unwrap(), "0");
        assert_eq!(
            seen.lock().unwrap().iter().filter(|(n, _)| *n < 2).count(),
            5
        );

        // Each configuration revision builds its own client.
        let reloaded = outbound(ip.clone(), &["127.0.0.1"]);
        assert_eq!(call(&reloaded, "GET", &ip).await.unwrap(), "3");
        let removed = outbound(other, &["127.0.0.1"]);
        for url in [&ip, &name, &tls] {
            assert!(matches!(
                call(&removed, "GET", url).await,
                Err(wit::HttpError::Refused)
            ));
        }
    }

    #[tokio::test]
    async fn forbidden_methods_and_oversized_headers_are_invalid() {
        let outbound = Outbound::new(
            &BuildSettings {
                wasm_http_allow: "http://127.0.0.1:1".into(),
                ..Default::default()
            },
            1,
        )
        .unwrap();
        for (method, headers) in [
            ("CONNECT", vec![]),
            ("TRACE", vec![]),
            ("Connect", vec![]),
            ("trace", vec![]),
            (
                "GET",
                (0..40000).map(|i| (format!("x-{i}"), "v".into())).collect(),
            ),
        ] {
            assert!(
                matches!(
                    outbound
                        .send(
                            "test",
                            None,
                            wit::Request {
                                method: method.into(),
                                url: "http://127.0.0.1:1".into(),
                                headers,
                                body: vec![],
                            }
                        )
                        .await,
                    Err(wit::HttpError::Invalid)
                ),
                "{method}"
            );
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn outbound_concurrency_matches_instance_limit() {
    use std::sync::Arc;
    use tokio::{net::TcpListener, task::JoinSet};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let outbound = Arc::new(
        Outbound::new(
            &BuildSettings {
                wasm_http_allow: url.clone(),
                ..Default::default()
            },
            33,
        )
        .unwrap(),
    );
    let mut calls = JoinSet::new();
    for _ in 0..33 {
        let outbound = outbound.clone();
        let url = url.clone();
        calls.spawn(async move {
            outbound
                .send(
                    "test",
                    None,
                    wit::Request {
                        method: "GET".into(),
                        url,
                        headers: vec![],
                        body: vec![],
                    },
                )
                .await
        });
    }
    let mut connections = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), async {
        for _ in 0..33 {
            connections.push(listener.accept().await.unwrap().0);
        }
    })
    .await
    .unwrap();
    calls.abort_all();
}
