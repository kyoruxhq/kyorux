use std::{convert::Infallible, iter, pin::Pin, time::Duration};

use anyhow::{Context, Result, ensure};
use futures_util::stream;
use http_body_util::{BodyExt, StreamBody, combinators::BoxBody};
use hyper::{
    Request, Response,
    body::{Bytes, Frame, Incoming},
    client::conn::http2,
    http::{HeaderMap, HeaderValue, Uri, header, uri::Authority},
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    hash::MessageDigest,
    pkey::{PKey, Private},
    rsa::Rsa,
    ssl::{Ssl, SslConnector, SslMethod, SslVerifyMode},
    x509::{X509, X509Name},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::{sleep, timeout},
};
use tokio_openssl::SslStream;

use crate::{case, wire};

pub async fn send(
    address: &Authority,
    request: &case::Request,
    tls: bool,
) -> Result<wire::Response> {
    timeout(Duration::from_secs(10), connect(address, request, tls))
        .await
        .context("HTTP/2 request timed out")?
}

async fn connect(address: &Authority, req: &case::Request, tls: bool) -> Result<wire::Response> {
    let mut stream = TcpStream::connect((address.host(), address.port_u16().unwrap_or(80))).await?;
    stream.write_all(&req.connection_prefix()?).await?;
    let authority = req
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("host"))
        .map_or_else(
            || Ok(address.clone()),
            |(_, value)| value.parse::<Authority>(),
        )?;
    if tls {
        let mut builder = SslConnector::builder(SslMethod::tls_client())?;
        builder.set_verify(SslVerifyMode::NONE); // The corpus uses disposable self-signed certificates.
        builder.set_alpn_protos(b"\x02h2")?;
        let ssl = builder.build().configure()?.into_ssl(authority.host())?;
        let mut stream = SslStream::new(ssl, stream)?;
        Pin::new(&mut stream).connect().await?;
        ensure!(
            stream.ssl().selected_alpn_protocol() == Some(b"h2"),
            "server did not negotiate h2"
        );
        exchange(stream, authority, req, "https").await
    } else {
        exchange(stream, authority, req, "http").await
    }
}

async fn exchange(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    authority: Authority,
    req: &case::Request,
    scheme: &'static str,
) -> Result<wire::Response> {
    let uri = Uri::builder()
        .scheme(scheme)
        .authority(authority)
        .path_and_query(req.target.as_str())
        .build()?;
    let mut request = Request::builder().method(req.method.as_str()).uri(uri);
    for (name, value) in &req.headers {
        if !name.eq_ignore_ascii_case("host") {
            request = request.header(name, value);
        }
    }
    let chunks = match &req.chunks {
        Some(chunks) => chunks
            .iter()
            .map(|chunk| Bytes::copy_from_slice(chunk.as_bytes()))
            .collect(),
        None => {
            let body = req.body_bytes()?;
            if body.is_empty() {
                Vec::new()
            } else {
                vec![Bytes::from(body.into_owned())]
            }
        }
    };
    let request = request.body(body(chunks, None))?;
    let (mut client, connection) =
        http2::handshake(TokioExecutor::new(), TokioIo::new(stream)).await?;
    let task = tokio::spawn(connection);
    let response = client.send_request(request).await;
    let result = async {
        let (head, stream) = response?.into_parts();
        let data = stream.collect().await?;
        let trailers = data.trailers().map(headers).unwrap_or_default();
        Ok(wire::Response {
            status: head.status.as_u16(),
            headers: headers(&head.headers),
            trailers,
            body: data.to_bytes().to_vec(),
        })
    }
    .await;
    task.abort();
    result
}

pub fn headers(headers: &HeaderMap) -> wire::Headers {
    headers
        .iter()
        .map(|(name, value)| (name.to_string(), value.as_bytes().to_vec()))
        .collect()
}

fn body(chunks: Vec<Bytes>, trailers: Option<HeaderMap>) -> BoxBody<Bytes, Infallible> {
    let frames = chunks
        .into_iter()
        .map(Frame::data)
        .chain(trailers.into_iter().map(Frame::trailers))
        .map(Ok);
    BodyExt::boxed(StreamBody::new(stream::iter(frames)))
}

pub async fn reply(
    request: Request<Incoming>,
    record: impl FnOnce(crate::echo::Recorded),
) -> Result<Response<BoxBody<Bytes, Infallible>>> {
    let (head, stream) = request.into_parts();
    let mut headers = headers(&head.headers);
    if !head.headers.contains_key(header::HOST)
        && let Some(authority) = head.uri.authority()
    {
        headers.push(("host".into(), authority.as_str().as_bytes().to_vec()));
    }
    let data = stream.collect().await?.to_bytes();
    record(crate::echo::Recorded {
        method: head.method.to_string(),
        target: head
            .uri
            .path_and_query()
            .context("missing gRPC target")?
            .to_string(),
        headers,
        body: data.clone(),
    });

    let mut response = Response::builder().header(header::CONTENT_TYPE, "application/grpc");
    if let Some(authority) = head.uri.authority() {
        response = response.header("x-grpc-authority-host", authority.host());
    }
    let method = head.uri.path().rsplit('/').next().unwrap_or_default();
    if method == "Slow" {
        sleep(Duration::from_millis(500)).await;
    }
    if method == "Unsupported" {
        return Ok(response
            .header("grpc-status", "12")
            .header("grpc-message", "unknown method")
            .body(http_body_util::Empty::new().boxed())?);
    }
    let mut trailers = HeaderMap::new();
    if method == "Fail" {
        trailers.insert("grpc-status", HeaderValue::from_static("7"));
        trailers.insert(
            "grpc-message",
            HeaderValue::from_static("permission%20denied"),
        );
    } else {
        trailers.insert("grpc-status", HeaderValue::from_static("0"));
    }
    response = response.header("x-grpc-fixture", "echo");
    let chunks = if data.is_empty() {
        Vec::new()
    } else if method == "Stream" {
        iter::repeat_n(data, 2).collect()
    } else {
        vec![data]
    };
    Ok(response.body(body(chunks, Some(trailers)))?)
}

pub fn certificate() -> Result<(X509, PKey<Private>)> {
    let key = PKey::from_rsa(Rsa::generate(2048)?)?;
    let mut name = X509Name::builder()?;
    name.append_entry_by_text("CN", "localhost")?;
    let name = name.build();
    let mut cert = X509::builder()?;
    cert.set_version(2)?;
    let serial = openssl::bn::BigNum::from_u32(1)?;
    cert.set_serial_number(Asn1Integer::from_bn(&serial)?.as_ref())?;
    cert.set_subject_name(&name)?;
    cert.set_issuer_name(&name)?;
    cert.set_pubkey(&key)?;
    cert.set_not_before(Asn1Time::days_from_now(0)?.as_ref())?;
    cert.set_not_after(Asn1Time::days_from_now(1)?.as_ref())?;
    cert.sign(&key, MessageDigest::sha256())?;
    Ok((cert.build(), key))
}

pub fn acceptor(
    acceptor: &openssl::ssl::SslAcceptor,
    io: TcpStream,
) -> Result<SslStream<TcpStream>> {
    Ok(SslStream::new(Ssl::new(acceptor.context())?, io)?)
}
