use std::pin::Pin;

use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::STANDARD};
use http::{HeaderValue, uri::Authority};
use kyorux_pdk::{ClientTrust, client::connect_tunnel};
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use percent_encoding::percent_decode_str;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_openssl::SslStream;

pub struct ClusterProxy {
    host: String,
    port: u16,
    https: bool,
    authorization: Option<HeaderValue>,
    tls: Option<SslConnector>,
    verify: bool,
}

impl ClusterProxy {
    pub fn parse(value: &str) -> Result<Self, &'static str> {
        let (scheme, address) = value
            .split_once("://")
            .ok_or("proxy_server missing scheme")?;
        let https = match scheme.to_ascii_lowercase().as_str() {
            "http" => false,
            "https" => true,
            _ => return Err("proxy_server only supports HTTP and HTTPS"),
        };
        if address.contains(['#', '?', ';']) {
            return Err("proxy_server cannot contain a fragment, query string or parameters");
        }
        let authority = address.split('/').next().unwrap_or_default();
        let (userinfo, address) = authority
            .rsplit_once('@')
            .map_or((None, authority), |(user, address)| (Some(user), address));
        if address.is_empty() {
            return Err("proxy_server missing host");
        }
        let authority: Authority = address
            .parse()
            .map_err(|_| "proxy_server has an invalid authority")?;
        let port = match authority.port_u16() {
            Some(port) if port != 0 => port,
            None if authority.as_str() == authority.host() => 443,
            _ => return Err("proxy_server has an invalid port"),
        };
        let host = percent_decode_str(authority.host().trim_matches(['[', ']']))
            .decode_utf8()
            .map_err(|_| "proxy_server has an invalid host")?;
        if host.is_empty()
            || host
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            || host.contains(['/', '#', '?', '@'])
        {
            return Err("proxy_server has an invalid host");
        }
        let authorization = userinfo.and_then(|value| {
            let (user, password) = value.split_once(':')?;
            let mut plain: Vec<_> = percent_decode_str(user).collect();
            plain.push(b':');
            plain.extend(percent_decode_str(password));
            let mut value = HeaderValue::from_str(&format!("Basic {}", STANDARD.encode(plain)))
                .expect("base64 is valid in a header");
            value.set_sensitive(true);
            Some(value)
        });
        Ok(Self {
            host: host.into_owned(),
            port,
            https,
            authorization,
            tls: None,
            verify: true,
        })
    }

    pub fn is_https(&self) -> bool {
        self.https
    }

    pub fn configure_tls(&mut self, verify: bool, trust: Option<&ClientTrust>) -> Result<()> {
        if self.https {
            let mut tls = SslConnector::builder(SslMethod::tls_client())?;
            if verify {
                let trust = ClientTrust::resolve(trust).map_err(anyhow::Error::msg)?;
                tls.set_cert_store(trust.store()?);
                tls.set_verify_depth(5);
            } else {
                tls.set_verify(SslVerifyMode::NONE);
            }
            self.tls = Some(tls.build());
            self.verify = verify;
        }
        Ok(())
    }

    pub(super) async fn connect(&self, destination: &Authority) -> Result<Box<dyn Transport>> {
        let socket = TcpStream::connect((self.host.as_str(), self.port))
            .await
            .context("could not connect to proxy server")?;
        let mut transport: Box<dyn Transport> = if self.https {
            let tls = self
                .tls
                .as_ref()
                .context("HTTPS proxy TLS is not configured")?;
            let mut config = tls.configure()?;
            config.set_verify_hostname(self.verify);
            let mut stream = SslStream::new(config.into_ssl(&self.host)?, socket)?;
            Pin::new(&mut stream)
                .connect()
                .await
                .context("proxy server TLS handshake failed")?;
            Box::new(stream)
        } else {
            Box::new(socket)
        };
        connect_tunnel(&mut transport, destination, self.authorization.as_ref()).await?;
        Ok(transport)
    }
}

pub(super) trait Transport: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Transport for T {}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::ssl::{Ssl, SslAcceptor};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;
    use tokio::time::{Duration, timeout};

    #[test]
    fn validates_proxy_urls_without_disclosing_userinfo() {
        for value in [
            "ftp://user:secret@host",
            "http://user:secret@",
            "http://user:secret@host:99999",
            "https://user:secret@host/path?query",
            "http://user:secret@host#fragment",
            "http://user:secret@host;param",
        ] {
            let error = ClusterProxy::parse(value).err().unwrap();
            assert!(error.contains("proxy_server") && !error.contains("secret"));
        }
        let proxy = ClusterProxy::parse("http://[::1]").unwrap();
        assert_eq!(proxy.host, "::1");
        assert_eq!(proxy.port, 443);
        assert!(proxy.authorization.is_none());
    }

    #[tokio::test]
    async fn connect_over_http_and_https_with_verified_and_unverified_certificates() {
        let cert = crate::settings::self_signed().unwrap();
        let trust = ClientTrust {
            policy: None,
            roots: vec![cert.leaf.clone()],
            depth: None,
        };
        let empty = ClientTrust {
            policy: None,
            roots: Vec::new(),
            depth: None,
        };
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
        acceptor.set_certificate(&cert.leaf).unwrap();
        acceptor.set_private_key(&cert.key).unwrap();
        let acceptor = acceptor.build();
        let authority = "cp.test:8005".parse().unwrap();
        for (scheme, host, verify, roots, expected) in [
            ("http", "localhost", true, &empty, true),
            ("https", "localhost", true, &trust, true),
            ("https", "127.0.0.1", true, &trust, false),
            ("https", "localhost", true, &empty, false),
            ("https", "localhost", false, &empty, true),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let mut proxy = ClusterProxy::parse(&format!(
                "{scheme}://user:generated%23pass@{host}:{port}/ignored"
            ))
            .unwrap();
            proxy.configure_tls(verify, Some(roots)).unwrap();
            let server = async {
                let (stream, _) = listener.accept().await.unwrap();
                let stream: Box<dyn Transport> = if scheme == "https" {
                    let mut stream =
                        SslStream::new(Ssl::new(acceptor.context()).unwrap(), stream).unwrap();
                    if Pin::new(&mut stream).accept().await.is_err() {
                        assert!(!expected);
                        return;
                    }
                    Box::new(stream)
                } else {
                    Box::new(stream)
                };
                assert!(expected);
                let mut stream = BufReader::new(stream);
                let mut head = String::new();
                while !head.ends_with("\r\n\r\n") {
                    assert_ne!(stream.read_line(&mut head).await.unwrap(), 0);
                }
                assert!(
                    head.starts_with("CONNECT cp.test:8005 HTTP/1.1\r\nHost: cp.test:8005\r\n")
                );
                assert!(
                    head.contains("Proxy-Authorization: Basic dXNlcjpnZW5lcmF0ZWQjcGFzcw==\r\n")
                );
                stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                let mut message = [0; 4];
                stream.read_exact(&mut message).await.unwrap();
                assert_eq!(&message, b"ping");
            };
            let client = async {
                let tunnel = proxy.connect(&authority).await;
                assert_eq!(tunnel.is_ok(), expected, "{scheme} {host} verify={verify}");
                if let Ok(mut tunnel) = tunnel {
                    tunnel.write_all(b"ping").await.unwrap();
                }
            };
            timeout(Duration::from_secs(5), async {
                tokio::join!(server, client)
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn proxy_error_omits_response_details_and_credentials() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let proxy =
            ClusterProxy::parse(&format!("http://user:generated-secret@{address}")).unwrap();
        let server = async {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                assert_ne!(stream.read_until(b'\n', &mut head).await.unwrap(), 0);
            }
            stream
                .write_all(
                    b"HTTP/1.1 407 generated-secret\r\nContent-Length: 16\r\n\r\ngenerated-secret",
                )
                .await
                .unwrap();
        };
        let client = async {
            let error = proxy
                .connect(&"cp.test:8005".parse().unwrap())
                .await
                .err()
                .unwrap();
            assert_eq!(
                error.to_string(),
                "error establishing a connection to the proxy server, got status 407"
            );
        };
        timeout(Duration::from_secs(5), async {
            tokio::join!(server, client)
        })
        .await
        .unwrap();
    }
}
