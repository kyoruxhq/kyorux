//! Revision-scoped upstream TLS material.
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};

use anyhow::Result;
use kyorux_config::{CertificatePair, Config, Uuid};
use openssl::ssl::{SslConnector, SslMethod, SslOptions, SslVerifyMode, SslVersion};
use openssl::x509::{X509, store::X509StoreBuilder};
use pingora_core::protocols::tls::CaType;
use pingora_core::utils::tls::CertKey;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_openssl::SslStream;

pub(crate) fn identity(config: &Config, id: Option<Uuid>) -> Option<&CertificatePair> {
    let id = id?;
    config
        .certificates()
        .iter()
        .find(|cert| cert.id == id)
        .map(|cert| &cert.primary)
}

/// A new namespace for a configured service in each revision. This also
/// separates certificates with identical serial numbers and changed CA PEMs.
pub(crate) fn pool_key() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    // The lower bits are reserved for the existing protocol and TLS flags.
    NEXT.fetch_add(1, Ordering::Relaxed) << 17
}

pub(crate) fn client_key(pair: &CertificatePair) -> Arc<CertKey> {
    Arc::new(crate::settings::into_client_key(pair.clone()))
}

pub(crate) fn roots(config: &Config, ids: &[Uuid]) -> Result<Arc<CaType>> {
    let mut roots = Vec::new();
    for id in ids {
        let root = config
            .ca_certificate(id)
            .ok_or_else(|| anyhow::anyhow!("CA certificate {id} does not exist"))?;
        if !roots.contains(root) {
            roots.push(root.clone());
        }
    }
    // Validate the store before publication. Pingora receives the parsed roots
    // and installs them on each new TLS connection.
    let mut store = X509StoreBuilder::new()?;
    for root in &roots {
        store.add_cert(root.clone())?;
    }
    Ok(Arc::new(roots.into_boxed_slice()))
}

pub(crate) fn system_roots() -> Result<Arc<CaType>, String> {
    static ROOTS: LazyLock<Result<Arc<CaType>, String>> = LazyLock::new(|| {
        Ok(Arc::new(
            kyorux_pdk::ClientTrust::system()?
                .roots
                .clone()
                .into_boxed_slice(),
        ))
    });
    ROOTS.clone()
}

pub(crate) fn connector(
    roots: &[X509],
    identity: Option<&CertificatePair>,
    verify: bool,
    depth: Option<u32>,
    h2: bool,
    policy: Option<&kyorux_pdk::ClientTls>,
) -> Result<SslConnector> {
    let mut builder = SslConnector::builder(SslMethod::tls_client())?;
    if let Some(policy) = policy {
        policy.apply(&mut builder)?;
    } else {
        builder.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    }
    builder.set_options(SslOptions::NO_RENEGOTIATION);
    if let Some(cert) = identity {
        builder.set_certificate(&cert.leaf)?;
        builder.set_private_key(&cert.key)?;
        for extra in &cert.chain {
            builder.add_extra_chain_cert(extra.clone())?;
        }
    }
    builder.set_verify(if verify {
        SslVerifyMode::PEER
    } else {
        SslVerifyMode::NONE
    });
    if verify {
        let mut store = X509StoreBuilder::new()?;
        for cert in roots {
            store.add_cert(cert.clone())?;
        }
        builder.set_cert_store(store.build());
        if let Some(depth) = depth {
            builder.set_verify_depth(depth);
        }
    }
    if h2 {
        builder.set_alpn_protos(b"\x02h2")?;
    }
    Ok(builder.build())
}

pub(crate) async fn connect<T: AsyncRead + AsyncWrite + Unpin>(
    stream: T,
    name: &str,
    connector: &SslConnector,
    verify: bool,
) -> Result<SslStream<T>> {
    let ssl = connector
        .configure()?
        .verify_hostname(verify)
        .into_ssl(crate::proxy::tls_name(name))?;
    let mut stream = SslStream::new(ssl, stream)?;
    Pin::new(&mut stream).connect().await?;
    Ok(stream)
}

// Pingora's stock connector owns a single SSL_CTX and only exposes a
// post-handshake callback. Use its per-peer transport hook for custom
// policies, keeping Pingora's stream digests, ALPN and connection pools.
pub(crate) fn configure_peer(
    peer: &mut pingora_core::upstreams::peer::HttpPeer,
    connector: &SslConnector,
    timeout: std::time::Duration,
) {
    peer.options.custom_l4 = Some(Arc::new(TlsTransport {
        connector: connector.clone(),
        name: peer.sni.clone(),
        verify: peer.options.verify_hostname,
        hook: peer.options.upstream_tls_handshake_complete_hook.take(),
        h2: peer.options.alpn.get_min_http_version() == 2,
        timeout,
    }));
    // The transport already negotiates TLS. Skip the stock second handshake.
    peer.scheme = pingora_core::upstreams::peer::Scheme::from_tls_bool(false);
}

struct TlsTransport {
    connector: SslConnector,
    name: String,
    verify: bool,
    h2: bool,
    hook: Option<pingora_core::protocols::tls::HandshakeCompleteHook>,
    timeout: std::time::Duration,
}

impl std::fmt::Debug for TlsTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsTransport")
            .field("name", &self.name)
            .finish()
    }
}

#[async_trait::async_trait]
impl pingora_core::connectors::L4Connect for TlsTransport {
    async fn connect(
        &self,
        addr: &pingora_core::protocols::l4::socket::SocketAddr,
    ) -> pingora_core::Result<pingora_core::protocols::l4::stream::Stream> {
        use pingora_core::protocols::{l4::stream::Stream, tls::client};
        use pingora_error::{Error, ErrorType, OrErr};
        let address = addr
            .as_inet()
            .ok_or_else(|| Error::explain(ErrorType::ConnectError, "expected internet address"))?;
        tokio::time::timeout(self.timeout, async {
            let socket = tokio::net::TcpStream::connect(address)
                .await
                .or_err(ErrorType::ConnectError, "upstream TCP connect")?;
            socket
                .set_nodelay(true)
                .or_err(ErrorType::ConnectError, "TCP_NODELAY")?;
            let config = self
                .connector
                .configure()
                .or_err(ErrorType::TLSHandshakeFailure, "upstream TLS configuration")?
                .verify_hostname(self.verify);
            let stream = client::handshake(config, &self.name, Stream::from(socket), None).await?;
            if self.h2 && stream.ssl().selected_alpn_protocol() != Some(b"h2") {
                return Err(Error::explain(
                    ErrorType::TLSHandshakeFailure,
                    "upstream did not negotiate h2",
                ));
            }
            if let Some(hook) = &self.hook
                && hook(stream.ssl())
                    .and_then(|value| value.downcast::<bool>().ok())
                    .as_deref()
                    != Some(&true)
            {
                return Err(Error::explain(
                    ErrorType::TLSHandshakeFailure,
                    "upstream TLS name or depth check failed",
                ));
            }
            let socket = pingora_core::protocols::l4::virt::VirtualSocketStream::new(Box::new(
                TlsSocket(stream),
            ));
            Ok(Stream::from(socket))
        })
        .await
        .or_err(
            ErrorType::ConnectTimedout,
            "upstream TLS connection deadline",
        )?
    }
}

// The L4 hook returns a concrete Pingora stream. Its virtual socket
// adapter carries the authenticated transport without a relay task.
#[derive(Debug)]
struct TlsSocket(
    pingora_core::protocols::tls::SslStream<pingora_core::protocols::l4::stream::Stream>,
);

impl pingora_core::protocols::l4::virt::VirtualSocket for TlsSocket {
    fn set_socket_option(
        &self,
        option: pingora_core::protocols::l4::virt::VirtualSockOpt,
    ) -> std::io::Result<()> {
        use pingora_core::protocols::l4::virt::VirtualSockOpt;
        match option {
            VirtualSockOpt::NoDelay => Ok(()), // Applied before the handshake.
            _ => Err(std::io::ErrorKind::Unsupported.into()),
        }
    }
}

impl AsyncRead for TlsSocket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for TlsSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
