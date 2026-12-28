use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use async_trait::async_trait;
use bytes::BytesMut;
use http::{StatusCode, header};
use kyorux_pdk::{LocalResponse, errors::ErrorTemplates};
use pingora_core::protocols::{
    GetProxyDigest, GetSocketDigest, GetTimingDigest, Peek, Shutdown, SocketDigest, Ssl, Stream,
    TimingDigest, UniqueID, UniqueIDType, http::ServerSession, raw_connect::ProxyDigest,
};
use pingora_error::ErrorType;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::{Instant, timeout_at};
use uuid::Uuid;

use crate::EnabledHeaders;

pub(crate) struct ParserErrors {
    pub templates: Arc<ErrorTemplates>,
    pub default_type: String,
    pub headers: EnabledHeaders,
}

impl ParserErrors {
    pub async fn prepare(
        &self,
        stream: Stream,
        prefix: BytesMut,
        deadline: Instant,
    ) -> Option<ServerSession> {
        // Pingora's proxy handles parser errors internally, before creating
        // a request context. Check with the same parser and replay the bytes
        // on success, including any body bytes read alongside the header.
        let probe = Arc::new(Mutex::new(Recorded {
            stream,
            bytes: prefix.clone(),
        }));
        let mut session = ServerSession::new_http1(Box::new(Probe(probe.clone())));
        session.set_pipelined_prefix(prefix);
        let parsed = timeout_at(deadline, session.read_request()).await.ok()?;
        drop(session);
        let Recorded { mut stream, bytes } = Arc::try_unwrap(probe).ok()?.into_inner().ok()?;
        match parsed {
            Ok(true) => {
                let mut session = ServerSession::new_http1(stream);
                session.set_pipelined_prefix(bytes);
                Some(session)
            }
            Err(error) if error.etype() == &ErrorType::InvalidHTTPHeader => {
                let _ = timeout_at(deadline, self.bad_request(&mut stream, &bytes)).await;
                None
            }
            _ => None,
        }
    }

    async fn bad_request(&self, stream: &mut Stream, raw: &[u8]) -> io::Result<()> {
        let mut accept = None;
        let mut content_type = None;
        let mut lines = raw.split(|b| *b == b'\n').map(<[u8]>::trim_ascii);
        let head = lines.next().is_some_and(|line| line.starts_with(b"HEAD "));
        for line in lines.take_while(|line| !line.is_empty()) {
            let Some(colon) = line.iter().position(|&b| b == b':') else {
                break;
            };
            let (name, value) = line.split_at(colon);
            let Ok(value) = std::str::from_utf8(value[1..].trim_ascii()) else {
                continue;
            };
            if name.eq_ignore_ascii_case(b"accept") {
                accept.get_or_insert(value);
            } else if name.eq_ignore_ascii_case(b"content-type") {
                content_type.get_or_insert(value);
            }
        }
        let status = StatusCode::BAD_REQUEST;
        let accept = accept.or(content_type).unwrap_or(&self.default_type);
        let local = if accept.starts_with("application/grpc") {
            LocalResponse::message(status, "Bad request")
        } else {
            LocalResponse::error(status, None)
        };
        let request_id = Uuid::new_v4().simple().to_string();
        let (_, headers, body) =
            local.render_with_templates([accept], &request_id, Some(&self.templates));
        let content_type = headers[header::CONTENT_TYPE].to_str().unwrap_or_default();
        let mut response = format!(
            "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n",
            body.len()
        );
        if self.headers.server {
            response.push_str("Server: ");
            response.push_str(crate::proxy::SERVER_TOKENS);
            response.push_str("\r\n");
        }
        if self.headers.request_id {
            use std::fmt::Write;
            write!(response, "X-Kong-Request-Id: {request_id}\r\n").expect("String grows");
        }
        response.push_str("\r\n");
        stream.write_all(response.as_bytes()).await?;
        if !head {
            stream.write_all(&body).await?;
        }
        stream.flush().await
    }
}

#[derive(Debug)]
struct Recorded {
    stream: Stream,
    bytes: BytesMut,
}

// Only the temporary parser uses this adapter. The live session recovers
// the original transport, including its TLS and PROXY protocol digests.
#[derive(Debug)]
struct Probe(Arc<Mutex<Recorded>>);

impl AsyncRead for Probe {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut record = self.0.lock().unwrap();
        let before = out.filled().len();
        let read = std::task::ready!(Pin::new(&mut record.stream).poll_read(cx, out));
        record.bytes.extend_from_slice(&out.filled()[before..]);
        Poll::Ready(read)
    }
}

impl AsyncWrite for Probe {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::Error::other("HTTP header probe is read-only")))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[async_trait]
impl Peek for Probe {}

#[async_trait]
impl Shutdown for Probe {
    async fn shutdown(&mut self) {}
}

impl Ssl for Probe {}

impl GetSocketDigest for Probe {
    fn get_socket_digest(&self) -> Option<Arc<SocketDigest>> {
        None
    }
}

impl GetTimingDigest for Probe {
    fn get_timing_digest(&self) -> Vec<Option<TimingDigest>> {
        Vec::new()
    }
}

impl GetProxyDigest for Probe {
    fn get_proxy_digest(&self) -> Option<Arc<ProxyDigest>> {
        None
    }
}

impl UniqueID for Probe {
    fn id(&self) -> UniqueIDType {
        self.0.lock().unwrap().stream.id()
    }
}
