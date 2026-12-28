use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use anyhow::{Context as _, Result, ensure};
use http_body_util::{BodyExt, Full};
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
    server::conn::{http1, http2},
    service::service_fn,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use openssl::ssl::{AlpnError, SslAcceptor, SslMethod, select_next_proto};
use serde_json::json;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpListener,
    task::JoinHandle,
    time::timeout,
};

use crate::wire::{Headers, owned_headers};

#[derive(Debug)]
pub struct Recorded {
    pub method: String,
    pub target: String,
    pub headers: Headers,
    pub body: Bytes,
}

pub struct Echo {
    records: Arc<Mutex<Vec<Recorded>>>,
    task: JoinHandle<()>,
    pub port: u16,
}

impl Echo {
    pub async fn grpc(tls: bool) -> Result<Self> {
        let acceptor = if tls {
            let (cert, key) = crate::grpc::certificate()?;
            let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())?;
            builder.set_certificate(&cert)?;
            builder.set_private_key(&key)?;
            builder.set_alpn_select_callback(|_, offered| {
                select_next_proto(b"\x02h2", offered).ok_or(AlpnError::ALERT_FATAL)
            });
            Some(Arc::new(builder.build()))
        } else {
            None
        };
        let listener = TcpListener::bind(("0.0.0.0", 0)).await?;
        let port = listener.local_addr()?.port();
        let records = Arc::new(Mutex::new(Vec::new()));
        let collected = Arc::clone(&records);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let collected = collected.clone();
                tokio::spawn(async move {
                    if let Some(acceptor) = acceptor {
                        if let Ok(mut io) = crate::grpc::acceptor(&acceptor, stream)
                            && let Ok(Ok(())) =
                                timeout(Duration::from_secs(2), Pin::new(&mut io).accept()).await
                        {
                            grpc_connection(io, collected).await;
                        }
                    } else {
                        grpc_connection(stream, collected).await;
                    }
                });
            }
        });
        Ok(Self {
            records,
            task,
            port,
        })
    }

    pub async fn start(port: u16) -> Result<Self> {
        Self::http(port, None).await
    }

    pub async fn http(port: u16, acceptor: Option<Arc<SslAcceptor>>) -> Result<Self> {
        let listener = TcpListener::bind(("0.0.0.0", port))
            .await
            .context("binding echo listener")?;
        let port = listener.local_addr()?.port();
        let records = Arc::new(Mutex::new(Vec::new()));
        let collected = Arc::clone(&records);
        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = match listener.accept().await {
                    Ok(connection) => connection,
                    Err(error) => {
                        eprintln!("echo accept failed: {error}");
                        break;
                    }
                };
                let collected = Arc::clone(&collected);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Some(acceptor) = acceptor {
                        if let Ok(mut io) = crate::grpc::acceptor(&acceptor, stream)
                            && let Ok(Ok(())) =
                                timeout(Duration::from_secs(2), Pin::new(&mut io).accept()).await
                        {
                            http_connection(io, collected).await;
                        }
                    } else {
                        http_connection(stream, collected).await;
                    }
                });
            }
        });
        Ok(Self {
            records,
            task,
            port,
        })
    }

    pub fn take(&self) -> Vec<Recorded> {
        std::mem::take(&mut *self.records.lock().unwrap())
    }
}

async fn http_connection(
    stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    collected: Arc<Mutex<Vec<Recorded>>>,
) {
    let head = Arc::new(Mutex::new(Vec::new()));
    let io = TokioIo::new(Capture {
        stream,
        head: Arc::clone(&head),
    });
    let serve =
        service_fn(move |request| record(request, Arc::clone(&head), Arc::clone(&collected)));
    let connection = http1::Builder::new()
        .keep_alive(false)
        .title_case_headers(true)
        .max_headers(256)
        .serve_connection(io, serve);
    let _ = timeout(Duration::from_secs(10), connection).await;
}

async fn grpc_connection(
    io: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    records: Arc<Mutex<Vec<Recorded>>>,
) {
    let response = service_fn(move |request| {
        let records = records.clone();
        crate::grpc::reply(request, move |record| {
            records.lock().unwrap().push(record);
        })
    });
    let _ = timeout(
        Duration::from_secs(10),
        http2::Builder::new(TokioExecutor::new()).serve_connection(TokioIo::new(io), response),
    )
    .await;
}

impl Drop for Echo {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn record(
    request: Request<Incoming>,
    head: Arc<Mutex<Vec<u8>>>,
    records: Arc<Mutex<Vec<Recorded>>>,
) -> Result<Response<Full<Bytes>>> {
    let (method, target, mut headers) = {
        let head = head.lock().unwrap();
        let mut storage = [httparse::EMPTY_HEADER; 256];
        let mut raw = httparse::Request::new(&mut storage);
        ensure!(
            raw.parse(&head)?.is_complete(),
            "incomplete echo request head"
        );
        (
            raw.method.context("missing echo method")?.to_owned(),
            raw.path.context("missing echo target")?.to_owned(),
            owned_headers(raw.headers),
        )
    };
    let mock = request.uri().path().to_owned();
    let body = request.into_body().collect().await?.to_bytes();
    if matches!(
        mock.as_str(),
        "/close-first-attempt" | "/stall-first-attempt"
    ) {
        let first = {
            let mut records = records.lock().unwrap();
            let first = !records.iter().any(|request| request.target == target);
            records.push(Recorded {
                method,
                target,
                headers,
                body,
            });
            first
        };
        if first && mock == "/stall-first-attempt" {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        anyhow::ensure!(!first, "close the first connection before response headers");
        return Ok(Response::new(Full::new(Bytes::from_static(b"retried"))));
    }
    if let Some(response) = ai(&mock) {
        records.lock().unwrap().push(Recorded {
            method,
            target,
            headers,
            body,
        });
        return response;
    }
    if let Some(response) = functions(&mock, &headers, &body) {
        headers.retain(|(name, _)| {
            ![
                "authorization",
                "proxy-authorization",
                "x-amz-security-token",
            ]
            .iter()
            .any(|secret| name.eq_ignore_ascii_case(secret))
        });
        records.lock().unwrap().push(Recorded {
            method,
            target,
            headers,
            body,
        });
        return response;
    }
    let payload = json!({
        "ok": true,
        "method": method,
        "target": target,
        "headers": headers.iter().map(|(name, value)| (name, String::from_utf8_lossy(value))).collect::<Vec<_>>(),
        "body": String::from_utf8_lossy(&body),
    });
    let mut response = Response::builder().header("content-type", "application/json");
    if mock == "/cache-cookie" {
        response = response.header("set-cookie", "session=private");
    }
    if mock == "/cache-public" {
        response = response.header("cache-control", "public, max-age=60");
    }
    // Match the response-ratelimiting spec's upstream fixture.
    if let Some(("/response-headers", query)) = target.split_once('?') {
        let limits = form_urlencoded::parse(query.as_bytes())
            .filter_map(|(name, value)| (name == "x-kong-limit").then_some(value))
            .collect::<Vec<_>>()
            .join(", ");
        if !limits.is_empty() {
            response = response.header("x-kong-limit", limits);
        }
    }
    records.lock().unwrap().push(Recorded {
        method,
        target,
        headers,
        body,
    });
    Ok(response.body(Full::new(Bytes::from(payload.to_string())))?)
}

fn ai(path: &str) -> Option<Result<Response<Full<Bytes>>>> {
    let path = path.strip_prefix("/compat-ai/")?;
    let (status, content_type, body): (_, _, Bytes) = match path {
        "chat" => (
            200,
            "application/json",
            Bytes::from_static(include_bytes!("../../../compat/fixtures/ai/good.json")),
        ),
        "bad-request" => (
            400,
            "application/json",
            Bytes::from_static(include_bytes!(
                "../../../compat/fixtures/ai/bad_request.json"
            )),
        ),
        "bad-response" => (
            200,
            "application/json",
            Bytes::from_static(include_bytes!(
                "../../../compat/fixtures/ai/bad_upstream_response.json"
            )),
        ),
        "transform" => (
            200,
            "application/json",
            Bytes::from_static(include_bytes!(
                "../../../compat/fixtures/ai/response-in-json.json"
            )),
        ),
        "instructions" => (
            200,
            "application/json",
            Bytes::from_static(include_bytes!(
                "../../../compat/fixtures/ai/response-with-instructions.json"
            )),
        ),
        "anthropic" => (
            200,
            "application/json",
            Bytes::from_static(include_bytes!(
                "../../../compat/fixtures/ai/real-responses/anthropic/llm-v1-chat.json"
            )),
        ),
        "gemini" => (
            200,
            "application/json",
            Bytes::from_static(include_bytes!(
                "../../../compat/fixtures/ai/real-responses/gemini/llm-v1-chat.json"
            )),
        ),
        "gemini-stream" => (
            200,
            "application/json",
            Bytes::from_static(concat!(
                "[",
                include_str!("../../../compat/fixtures/ai/real-responses/gemini/llm-v1-chat.json"),
                "]",
            ).as_bytes()),
        ),
        "cohere-stream" => (
            200,
            "application/x-ndjson",
            Bytes::from_static(concat!(
                include_str!("../../../compat/fixtures/ai/streaming/cohere.txt"),
                "{\"is_finished\":true,\"event_type\":\"stream-end\",\"response\":{\"meta\":{\"billed_units\":{\"input_tokens\":57,\"output_tokens\":123}}}}\n",
            ).as_bytes()),
        ),
        "bedrock" => {
            // The Lua unit fixture already has OpenAI usage field names.
            // Send these values in Bedrock's wire shape to test conversion.
            let mut response: serde_json::Value = serde_json::from_slice(include_bytes!(
                "../../../compat/fixtures/ai/real-responses/bedrock/llm-v1-chat.json"
            ))
            .expect("Bedrock fixture JSON");
            let usage = &response["usage"];
            response["usage"] = json!({
                "inputTokens": usage["prompt_tokens"],
                "outputTokens": usage["completion_tokens"],
                "totalTokens": usage["total_tokens"],
            });
            (200, "application/json", Bytes::from(response.to_string()))
        }
        "stream" => (
            200,
            "text/event-stream",
            Bytes::from(concat!(
                include_str!("../../../compat/fixtures/ai/openai-stream.txt"),
                "\ndata: [DONE]\n\n",
            )),
        ),
        _ => return None,
    };
    let mut response = Response::builder()
        .status(status)
        .header("content-type", content_type);
    if path == "stream" || path.ends_with("-stream") {
        response = response.header("transfer-encoding", "chunked");
    }
    Some(response.body(Full::new(body)).map_err(Into::into))
}

fn functions(path: &str, headers: &Headers, body: &Bytes) -> Option<Result<Response<Full<Bytes>>>> {
    if path == "/compat-azure/forward" {
        return Some(Ok(Response::builder()
            .status(207)
            .header("content-type", "text/plain")
            .header("x-function", "azure")
            .header("set-cookie", "one=1")
            .header("set-cookie", "two=2")
            .body(Full::new(body.clone()))
            .expect("valid Azure fixture")));
    }
    let function = path
        .strip_prefix("/2015-03-31/functions/")?
        .strip_suffix("/invocations")?;
    let fixture = function.rsplit(':').next()?.strip_prefix("compat-")?;
    let mut response = Response::builder()
        .header("content-type", "application/json")
        .header("x-function", "lambda");
    let body = match fixture {
        "echo" => {
            let status = match crate::wire::header_values(headers, "x-amz-invocation-type").next() {
                Some(b"Event") => 202,
                Some(b"DryRun") => 204,
                _ => 200,
            };
            response = response.status(status);
            if status == 204 { Bytes::new() } else { body.clone() }
        }
        "error" => {
            response = response.header("x-amz-function-error", "Unhandled");
            Bytes::from_static(br#"{"detail":[[],[[]]],"message":"test failure"}"#)
        }
        "proxy" => Bytes::from_static(br#"{"statusCode":"201","body":"aGVsbG8K","isBase64Encoded":true,"headers":{"X-Function":"wrapped","Content-Type":"text/plain","Set-Cookie":"overridden"},"multiValueHeaders":{"Set-Cookie":["one=1","two=2"]}}"#),
        "invalid" => Bytes::from_static(br#"{"statusCode":"invalid"}"#),
        _ => return None,
    };
    Some(response.body(Full::new(body)).map_err(Into::into))
}

// Hyper groups repeated header names in its HeaderMap. Capture the request
// head as read so the recorder can retain the original order and spelling.
struct Capture<T> {
    stream: T,
    head: Arc<Mutex<Vec<u8>>>,
}

impl<T: AsyncRead + Unpin> AsyncRead for Capture<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let start = buf.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) {
            let mut head = self.head.lock().unwrap();
            if !head.ends_with(b"\r\n\r\n") {
                for &byte in &buf.filled()[start..] {
                    head.push(byte);
                    if head.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
            }
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Capture<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{case::Request, wire};

    #[tokio::test]
    async fn records_sequential_requests_with_raw_target_and_interleaved_headers() {
        let echo = Echo::start(0).await.unwrap();
        let address = format!("127.0.0.1:{}", echo.port).parse().unwrap();
        let request = Request {
            method: "POST".into(),
            chunks: None,
            target: "/a/../b?x=%2f&x=".into(),
            headers: vec![
                ("X-Test".into(), "one".into()),
                ("X-Other".into(), "yes".into()),
                ("x-test".into(), "two".into()),
            ],
            body: "hello".into(),
            body_base64: None,
            connection_prefix_base64: None,
        };
        for _ in 0..2 {
            let response = wire::send(&address, &request).await.unwrap();
            assert_eq!(response.status, 200);
            let decoded: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
            assert_eq!(decoded["ok"], true);
        }
        let records = echo.take();
        assert_eq!(records.len(), 2);
        for record in &records {
            assert_eq!(record.method, "POST");
            assert_eq!(record.target, request.target);
            assert_eq!(record.body.as_ref(), b"hello");
            for (recorded, sent) in record.headers.iter().zip(&request.headers) {
                assert_eq!(recorded.0, sent.0);
                assert_eq!(recorded.1, sent.1.as_bytes());
            }
        }
        assert!(echo.take().is_empty());
    }
}
