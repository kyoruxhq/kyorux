//! Request body overrides for Pingora's downstream session. The adapter can
//! replay a checked body above Pingora's retry buffer limit or time HTTP/2
//! body reads independently of upstream writes.
use async_trait::async_trait;
use bytes::Bytes;
use futures_util::Stream;
use http::HeaderMap;
use pingora_core::protocols::{
    Digest,
    http::{
        HttpTask,
        custom::{CustomMessageWrite, server},
        server::Session,
    },
    l4::socket::SocketAddr,
};
use pingora_error::{Error, ErrorType, Result};
use pingora_http::{RequestHeader, ResponseHeader};
use std::time::Duration;

enum Body {
    Buffered(Bytes),
    Timed(Duration),
}

struct Downstream {
    inner: Box<Session>,
    body: Body,
}

pub fn install(session: &mut pingora_proxy::Session, body: Bytes) {
    session.set_keepalive(None);
    replace_body(session, Body::Buffered(body));
}

pub fn time_h2_reads(session: &mut pingora_proxy::Session, timeout: Duration) {
    replace_body(session, Body::Timed(timeout));
}

fn replace_body(session: &mut pingora_proxy::Session, body: Body) {
    let inner = std::mem::replace(
        &mut session.downstream_session,
        Box::new(Session::new_custom(Box::new(()))),
    );
    *session.downstream_session = Session::new_custom(Box::new(Downstream { inner, body }));
}

type Reader = Box<dyn Stream<Item = Result<Bytes>> + Unpin + Send + Sync>;

#[async_trait]
impl server::Session for Downstream {
    fn enable_retry_buffering(&mut self) {
        if matches!(self.body, Body::Timed(_)) {
            self.inner.enable_retry_buffering();
        }
    }

    fn retry_buffer_truncated(&self) -> bool {
        matches!(self.body, Body::Timed(_)) && self.inner.retry_buffer_truncated()
    }

    fn get_retry_buffer(&self) -> Option<Bytes> {
        match &self.body {
            Body::Buffered(body) => Some(body.clone()),
            Body::Timed(_) => self.inner.get_retry_buffer(),
        }
    }

    fn is_body_done(&mut self) -> bool {
        matches!(self.body, Body::Buffered(_)) || self.inner.is_body_done()
    }

    fn is_body_empty(&mut self) -> bool {
        match &self.body {
            Body::Buffered(body) => body.is_empty(),
            Body::Timed(_) => self.inner.is_body_empty(),
        }
    }

    async fn read_body_bytes(&mut self) -> Result<Option<Bytes>> {
        let Body::Timed(timeout) = self.body else {
            return Ok(None);
        };
        match tokio::time::timeout(timeout, self.inner.read_request_body()).await {
            Ok(result) => result,
            Err(_) => {
                self.inner.shutdown_with_reason(h2::Reason::PROTOCOL_ERROR);
                Error::e_explain(ErrorType::H2Error, "downstream request body timed out")
            }
        }
    }

    async fn drain_request_body(&mut self) -> Result<()> {
        while self.read_body_bytes().await?.is_some() {}
        Ok(())
    }

    async fn read_body_or_idle(&mut self, no_body_expected: bool) -> Result<Option<Bytes>> {
        if no_body_expected || self.is_body_done() {
            self.inner.read_body_or_idle(true).await
        } else {
            self.read_body_bytes().await
        }
    }

    fn req_header(&self) -> &RequestHeader {
        self.inner.req_header()
    }
    fn req_header_mut(&mut self) -> &mut RequestHeader {
        self.inner.req_header_mut()
    }
    fn pseudo_raw_h1_request_header(&self) -> Bytes {
        self.inner.to_h1_raw()
    }
    fn request_summary(&self) -> String {
        self.inner.request_summary()
    }
    fn response_written(&self) -> Option<&ResponseHeader> {
        self.inner.response_written()
    }
    async fn write_response_header(&mut self, resp: Box<ResponseHeader>, _: bool) -> Result<()> {
        self.inner.write_response_header(resp).await
    }
    async fn write_response_header_ref(&mut self, resp: &ResponseHeader, _: bool) -> Result<()> {
        self.inner.write_response_header_ref(resp).await
    }
    async fn write_body(&mut self, data: Bytes, end: bool) -> Result<()> {
        self.inner.write_response_body(data, end).await
    }
    async fn write_trailers(&mut self, trailers: HeaderMap) -> Result<()> {
        self.inner.write_response_trailers(trailers).await
    }
    async fn response_duplex_vec(&mut self, tasks: Vec<HttpTask>) -> Result<bool> {
        self.inner.response_duplex_vec(tasks).await
    }
    fn set_read_timeout(&mut self, t: Option<Duration>) {
        self.inner.set_read_timeout(t)
    }
    fn get_read_timeout(&self) -> Option<Duration> {
        self.inner.get_read_timeout()
    }
    fn set_write_timeout(&mut self, t: Option<Duration>) {
        self.inner.set_write_timeout(t)
    }
    fn get_write_timeout(&self) -> Option<Duration> {
        self.inner.get_write_timeout()
    }
    fn set_total_drain_timeout(&mut self, t: Option<Duration>) {
        self.inner.set_total_drain_timeout(t)
    }
    fn get_total_drain_timeout(&self) -> Option<Duration> {
        self.inner.get_total_drain_timeout()
    }
    async fn shutdown(&mut self, _: u32, _: &str) {
        self.inner.shutdown().await
    }
    async fn finish(&mut self) -> Result<()> {
        self.inner.finish_body().await
    }
    fn body_bytes_sent(&self) -> usize {
        self.inner.body_bytes_sent()
    }
    fn body_bytes_read(&self) -> usize {
        self.inner.body_bytes_read()
    }
    fn digest(&self) -> Option<&Digest> {
        self.inner.digest()
    }
    fn digest_mut(&mut self) -> Option<&mut Digest> {
        self.inner.digest_mut()
    }
    fn client_addr(&self) -> Option<&SocketAddr> {
        self.inner.client_addr()
    }
    fn server_addr(&self) -> Option<&SocketAddr> {
        self.inner.server_addr()
    }
    async fn finish_custom(&mut self) -> Result<()> {
        Ok(())
    }
    fn take_custom_message_reader(&mut self) -> Option<Reader> {
        None
    }
    fn restore_custom_message_reader(&mut self, _: Reader) -> Result<()> {
        Ok(())
    }
    fn take_custom_message_writer(&mut self) -> Option<Box<dyn CustomMessageWrite>> {
        None
    }
    fn restore_custom_message_writer(&mut self, _: Box<dyn CustomMessageWrite>) -> Result<()> {
        Ok(())
    }
}
