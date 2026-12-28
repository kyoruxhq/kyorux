use std::io::ErrorKind;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::ssl::{
    NameType, Ssl, SslConnector, SslContext, SslContextBuilder, SslMethod, SslVerifyMode,
};
use openssl::x509::{X509, X509NameBuilder};
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_openssl::SslStream;

use crate::case::Case;
use crate::engine::{Engine, Options};

const LIMIT: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Transport {
    Tcp,
    Udp,
    Tls,
}

impl Transport {
    pub(crate) fn flag(self) -> &'static str {
        match self {
            Self::Tcp => "",
            Self::Udp => " udp",
            Self::Tls => " ssl",
        }
    }

    pub(crate) fn publication(self) -> &'static str {
        if self == Self::Udp { "udp" } else { "tcp" }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StreamCase {
    pub listen: Transport,
    pub backends: Vec<Transport>,
    pub exchanges: Vec<Exchange>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Exchange {
    send: String,
    sni: Option<String>,
    /// None expects a closed TCP/TLS connection or no UDP reply.
    backend: Option<usize>,
    /// Check the SNI received by a TLS backend. An empty value checks for no SNI.
    upstream_sni: Option<String>,
}

impl StreamCase {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(!self.exchanges.is_empty(), "stream.exchanges is empty");
        for exchange in &self.exchanges {
            ensure!(
                !exchange.send.is_empty() && !exchange.send.contains('\n'),
                "stream send must be a nonempty line"
            );
            ensure!(
                exchange.sni.is_none() || self.listen == Transport::Tls,
                "stream SNI requires a TLS listener"
            );
            if let Some(backend) = exchange.backend {
                ensure!(
                    (1..=self.backends.len()).contains(&backend),
                    "unknown stream backend {backend}"
                );
                ensure!(
                    exchange.upstream_sni.is_none() || self.backends[backend - 1] == Transport::Tls,
                    "upstream_sni requires a TLS backend"
                );
            }
        }
        Ok(())
    }
}

type Records = Arc<Mutex<Vec<Received>>>;

#[derive(Debug)]
struct Received {
    backend: usize,
    data: Vec<u8>,
    sni: Option<String>,
}

pub(crate) async fn run(
    case: &Case,
    engine: Engine,
    options: &Options,
    echo_port: u16,
) -> Result<()> {
    let stream = case.stream.as_ref().expect("stream case");
    let records = Records::default();
    let mut tasks = JoinSet::new();
    let mut ports = Vec::new();
    for (index, transport) in stream.backends.iter().enumerate() {
        let records = records.clone();
        let backend = index + 1;
        if *transport == Transport::Udp {
            let socket = UdpSocket::bind("0.0.0.0:0").await?;
            ports.push(socket.local_addr()?.port());
            tasks.spawn(async move {
                let mut buf = vec![0; 65535];
                while let Ok((size, from)) = socket.recv_from(&mut buf).await {
                    records.lock().unwrap().push(Received {
                        backend,
                        data: buf[..size].to_vec(),
                        sni: None,
                    });
                    let _ = socket.send_to(&buf[..size], from).await;
                }
            });
        } else {
            let listener = TcpListener::bind("0.0.0.0:0").await?;
            ports.push(listener.local_addr()?.port());
            let tls = (*transport == Transport::Tls)
                .then(tls_context)
                .transpose()?
                .map(Arc::new);
            tasks.spawn(async move {
                let mut clients = JoinSet::new();
                loop {
                    tokio::select! {
                        Some(_) = clients.join_next(), if !clients.is_empty() => {}
                        accept = listener.accept() => {
                            let Ok((socket, _)) = accept else { break };
                            clients.spawn(handle(socket, tls.clone(), records.clone(), backend));
                        }
                    }
                }
            });
        }
    }
    let mut instance = options
        .start_stream(engine, case, echo_port, &ports)
        .await?;
    let address = instance.stream_address.expect("stream address");
    let result = async {
        evaluate(stream, address, records).await?;
        instance.check_access_log(case.access_log.as_ref()).await
    }
    .await;
    let result = match result {
        Err(error) => Err(error.context(instance.diagnostics().await)),
        result => result,
    };
    instance.stop().await?;
    result
}

async fn evaluate(case: &StreamCase, address: SocketAddr, records: Records) -> Result<()> {
    let udp = if case.listen == Transport::Udp {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        socket.connect(address).await?;
        Some(socket)
    } else {
        None
    };
    for (index, exchange) in case.exchanges.iter().enumerate() {
        timeout(LIMIT, async {
            let data = format!("{}\n", exchange.send);
            let mut observed = vec![0; data.len()];
            let size = if let Some(socket) = &udp {
                socket.send(data.as_bytes()).await?;
                if exchange.backend.is_some() {
                    socket.recv(&mut observed).await?
                } else {
                    match timeout(Duration::from_millis(500), socket.recv(&mut observed)).await {
                        Ok(result) => result?,
                        Err(_) => 0,
                    }
                }
            } else {
                let tcp = TcpStream::connect(address).await?;
                if case.listen == Transport::Tls {
                    let mut connector = SslConnector::builder(SslMethod::tls_client())?;
                    connector.set_verify(SslVerifyMode::NONE);
                    let ssl = connector
                        .build()
                        .configure()?
                        .use_server_name_indication(exchange.sni.is_some())
                        .verify_hostname(false)
                        .into_ssl(exchange.sni.as_deref().unwrap_or("localhost"))?;
                    let mut socket = SslStream::new(ssl, tcp)?;
                    if let Err(error) = Pin::new(&mut socket).connect().await {
                        ensure!(exchange.backend.is_none(), "TLS handshake failed: {error}");
                        ensure!(
                            records.lock().unwrap().is_empty(),
                            "TLS close reached an upstream"
                        );
                        return Ok(());
                    }
                    transact(
                        socket,
                        data.as_bytes(),
                        &mut observed,
                        exchange.backend.is_none(),
                    )
                    .await?
                } else {
                    transact(
                        tcp,
                        data.as_bytes(),
                        &mut observed,
                        exchange.backend.is_none(),
                    )
                    .await?
                }
            };
            let mut seen = records.lock().unwrap();
            if let Some(backend) = exchange.backend {
                ensure!(
                    &observed[..size] == data.as_bytes(),
                    "expected echoed payload, got {:?}",
                    String::from_utf8_lossy(&observed[..size])
                );
                ensure!(
                    seen.len() == 1
                        && seen[0].backend == backend
                        && seen[0].data == data.as_bytes(),
                    "expected payload at backend {backend}, got {seen:?}"
                );
                if let Some(expected) = &exchange.upstream_sni {
                    ensure!(
                        seen[0].sni.as_deref().unwrap_or_default() == expected,
                        "expected upstream SNI {expected:?}, got {:?}",
                        seen[0].sni
                    );
                }
            } else {
                ensure!(
                    size == 0 && seen.is_empty(),
                    "expected no reply or upstream echo, got {size} bytes and {seen:?}"
                );
            }
            seen.clear();
            Ok(())
        })
        .await
        .with_context(|| format!("stream exchange {} timed out", index + 1))?
        .with_context(|| format!("stream exchange {}", index + 1))?;
    }
    Ok(())
}

async fn transact(
    mut socket: impl AsyncRead + AsyncWrite + Unpin,
    data: &[u8],
    reply: &mut [u8],
    closed: bool,
) -> Result<usize> {
    use tokio::io::AsyncReadExt;
    let result = async {
        socket.write_all(data).await?;
        if closed {
            socket.read(reply).await
        } else {
            socket.read_exact(reply).await
        }
    }
    .await;
    match result {
        Err(err)
            if closed
                && matches!(
                    err.kind(),
                    ErrorKind::ConnectionReset | ErrorKind::BrokenPipe | ErrorKind::UnexpectedEof
                ) =>
        {
            Ok(0)
        }
        result => Ok(result?),
    }
}

async fn handle(socket: TcpStream, tls: Option<Arc<SslContext>>, records: Records, backend: usize) {
    if let Some(tls) = tls {
        let Ok(ssl) = Ssl::new(&tls) else { return };
        let Ok(mut socket) = SslStream::new(ssl, socket) else {
            return;
        };
        if Pin::new(&mut socket).accept().await.is_ok() {
            let sni = socket
                .ssl()
                .servername(NameType::HOST_NAME)
                .map(str::to_owned);
            echo(socket, records, backend, sni).await;
        }
    } else {
        echo(socket, records, backend, None).await;
    }
}

async fn echo(
    io: impl AsyncRead + AsyncWrite + Unpin,
    records: Records,
    backend: usize,
    sni: Option<String>,
) {
    let mut io = BufReader::new(io);
    let mut data = Vec::new();
    if io
        .read_until(b'\n', &mut data)
        .await
        .is_ok_and(|bytes| bytes > 0)
    {
        records.lock().unwrap().push(Received {
            backend,
            data: data.clone(),
            sni,
        });
        let _ = io.write_all(&data).await;
        let _ = io.shutdown().await;
    }
}

fn tls_context() -> Result<SslContext> {
    let key = PKey::from_rsa(Rsa::generate(2048)?)?;
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_text("CN", "stream-echo")?;
    let name = name.build();
    let mut cert = X509::builder()?;
    let before = Asn1Time::days_from_now(0)?;
    let after = Asn1Time::days_from_now(1)?;
    cert.set_subject_name(&name)?;
    cert.set_issuer_name(&name)?;
    cert.set_not_before(&before)?;
    cert.set_not_after(&after)?;
    cert.set_pubkey(&key)?;
    cert.sign(&key, MessageDigest::sha256())?;
    let mut tls = SslContextBuilder::new(SslMethod::tls_server())?;
    tls.set_certificate(&cert.build())?;
    tls.set_private_key(&key)?;
    Ok(tls.build())
}
