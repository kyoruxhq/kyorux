//! h2 exposes complete requests to Pingora. An unfinished header block
//! has no session yet, so enforce its deadline on the decoded transport.
//! Only inspect frame envelopes. h2 handles validation, HPACK and resets.
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, atomic::AtomicU64};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use pingora_core::protocols::{
    GetProxyDigest, GetSocketDigest, GetTimingDigest, Peek, Shutdown, SocketDigest, Ssl, Stream,
    TimingDigest, UniqueID, UniqueIDType, raw_connect::ProxyDigest,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep, sleep_until};

// Per connection and second. Busy clients cancel some of their calls.
const MAX_RESETS: usize = 1000;

pub(super) fn guard(stream: Stream, deadline: Instant, limits: crate::HttpLimits) -> Stream {
    Box::new(Guard::new(stream, deadline, limits))
}

#[derive(Debug)]
struct Guard {
    stream: Stream,
    timeout: Duration,
    send_timeout: Duration,
    write_timer: Option<Pin<Box<Sleep>>>,
    timer: Pin<Box<Sleep>>,
    armed: bool,
    preface: usize,
    header: [u8; 9],
    used: usize,
    remaining: usize,
    resets: usize,
    reset_start: Instant,
}

impl Guard {
    fn new(stream: Stream, deadline: Instant, limits: crate::HttpLimits) -> Self {
        Self {
            stream,
            timeout: limits.header_deadline(),
            send_timeout: limits.send_timeout,
            write_timer: None,
            timer: Box::pin(sleep_until(deadline)),
            armed: true,
            preface: 24,
            header: [0; 9],
            used: 0,
            remaining: 0,
            resets: 0,
            reset_start: Instant::now(),
        }
    }

    fn observe(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            if self.preface != 0 {
                let n = self.preface.min(bytes.len());
                self.preface -= n;
                bytes = &bytes[n..];
                if self.preface == 0 {
                    self.armed = false;
                }
                continue;
            }
            if self.remaining != 0 {
                let n = self.remaining.min(bytes.len());
                self.remaining -= n;
                bytes = &bytes[n..];
                if self.remaining == 0 {
                    self.finish_frame();
                }
                continue;
            }
            if !self.armed {
                self.timer.as_mut().reset(Instant::now() + self.timeout);
                self.armed = true;
            }
            let n = (9 - self.used).min(bytes.len());
            self.header[self.used..self.used + n].copy_from_slice(&bytes[..n]);
            self.used += n;
            bytes = &bytes[n..];
            if self.used != 9 {
                break;
            }
            self.used = 0;
            self.remaining =
                u32::from_be_bytes([0, self.header[0], self.header[1], self.header[2]]) as usize;
            // Only header blocks have a deadline here. Uploads have their own.
            if !matches!(self.header[3], 1 | 9) {
                self.armed = false;
            }
            // h2 counts pending resets. Also bound resets after dispatch. PING
            // and SETTINGS have no limit: h2 answers one at a time, and gRPC
            // clients can send a PING per round trip to measure bandwidth.
            if self.header[3] == 3 {
                let now = Instant::now();
                if now.duration_since(self.reset_start) >= Duration::from_secs(1) {
                    self.reset_start = now;
                    self.resets = 0;
                }
                self.resets += 1;
                if self.resets > MAX_RESETS {
                    return Err(io::Error::other("HTTP/2 reset rate exceeded"));
                }
            }
            if self.remaining == 0 {
                self.finish_frame();
            }
        }
        Ok(())
    }

    fn finish_frame(&mut self) {
        // Keep the original deadline across CONTINUATION frames, including
        // empty ones. Receiving a fragment cannot extend the budget.
        self.armed = matches!(self.header[3], 1 | 9) && self.header[4] & 4 == 0;
    }
}

/// How the bytes are split between reads must not change what the guard sees.
#[cfg(fuzzing)]
pub(super) fn check_split(bytes: &[u8], cut: usize) {
    let run = |parts: &[&[u8]]| {
        let limits = crate::HttpLimits::default();
        let mut guard = Guard::new(Box::new(tokio::io::duplex(1).0), Instant::now(), limits);
        for part in parts {
            guard.observe(part).ok()?;
        }
        Some((
            guard.preface,
            guard.header,
            guard.used,
            guard.remaining,
            guard.armed,
        ))
    };
    let (first, second) = bytes.split_at(cut.min(bytes.len()));
    assert_eq!(run(&[bytes]), run(&[first, second]));
}

impl AsyncRead for Guard {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.armed && self.timer.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        let start = buf.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.observe(&buf.filled()[start..])?;
        }
        if self.armed && result.is_ready() && self.timer.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        result
    }
}

impl Guard {
    fn write_progress<T>(
        &mut self,
        cx: &mut Context<'_>,
        result: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if result.is_ready() {
            self.write_timer = None;
            return result;
        }
        let timer = self
            .write_timer
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(self.send_timeout)));
        if timer.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        Poll::Pending
    }
}

impl AsyncWrite for Guard {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, bytes);
        self.write_progress(cx, result)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_flush(cx);
        self.write_progress(cx, result)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[async_trait]
impl Shutdown for Guard {
    async fn shutdown(&mut self) {
        Shutdown::shutdown(&mut *self.stream).await;
    }
}

#[async_trait]
impl Peek for Guard {
    async fn try_peek(&mut self, buf: &mut [u8]) -> io::Result<bool> {
        self.stream.try_peek(buf).await
    }
}

impl Ssl for Guard {
    fn selected_alpn_proto(&self) -> Option<pingora_core::protocols::ALPN> {
        self.stream.selected_alpn_proto()
    }

    fn get_ssl_digest(&self) -> Option<Arc<pingora_core::protocols::tls::SslDigest>> {
        self.stream.get_ssl_digest()
    }
}

impl GetTimingDigest for Guard {
    fn get_timing_digest(&self) -> Vec<Option<TimingDigest>> {
        self.stream.get_timing_digest()
    }
}

pub(super) struct Connection {
    pub source: Option<Arc<ProxyDigest>>,
    pub requests: AtomicU64,
}

impl Connection {
    pub fn get(session: &pingora_core::protocols::http::ServerSession) -> Option<&Self> {
        session
            .digest()?
            .proxy_digest
            .as_ref()?
            .user_data
            .as_ref()?
            .downcast_ref()
    }
}

impl GetProxyDigest for Guard {
    fn get_proxy_digest(&self) -> Option<Arc<ProxyDigest>> {
        // Pingora takes one digest at handshake and shares it across multiplexed streams.
        Some(Arc::new(ProxyDigest::new(
            Box::new(pingora_http::ResponseHeader::build(200, None).expect("valid status")),
            Some(Box::new(Connection {
                source: self.stream.get_proxy_digest(),
                requests: AtomicU64::new(0),
            })),
        )))
    }
}

impl GetSocketDigest for Guard {
    fn get_socket_digest(&self) -> Option<Arc<SocketDigest>> {
        self.stream.get_socket_digest()
    }
}

impl UniqueID for Guard {
    fn id(&self) -> UniqueIDType {
        self.stream.id()
    }
}
