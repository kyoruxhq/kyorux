use std::cell::Cell;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use http::{StatusCode, header};
use kyorux_pdk::LocalResponse;
use pingora_core::protocols::http::ServerSession;

#[derive(Clone, Copy)]
pub struct HttpLimits {
    pub body: usize,
    pub buffer: usize,
    pub body_timeout: Option<Duration>,
    pub header_timeout: Option<Duration>,
    pub idle_timeout: Duration,
    pub send_timeout: Duration,
    pub header_buffer: usize,
    pub large_buffers: usize,
    pub large_buffer: usize,
    pub keepalive_requests: Option<u32>,
}

impl HttpLimits {
    fn new(body: usize, buffer: usize) -> Self {
        Self {
            body,
            buffer,
            body_timeout: None,
            header_timeout: None,
            idle_timeout: Duration::from_secs(60),
            send_timeout: Duration::from_secs(60),
            header_buffer: 1024,
            large_buffers: 4,
            large_buffer: 8192,
            keepalive_requests: None,
        }
    }

    pub(crate) fn h2_options(self) -> pingora_core::protocols::http::v2::server::H2Options {
        let mut options = pingora_core::protocols::http::v2::server::default_h2_options();
        options
            .max_concurrent_streams(128)
            .max_header_list_size((self.large_buffers * self.large_buffer) as u32)
            .max_pending_accept_reset_streams(32)
            .max_local_error_reset_streams(Some(32))
            .max_send_buffer_size(64 * 1024);
        options
    }

    pub(crate) fn accept_h2(self, session: &mut ServerSession) -> bool {
        let request = session.req_header();
        if request.raw_path().len() > self.large_buffer
            || request.headers.iter().any(|(name, value)| {
                name.as_str().len() + value.as_bytes().len() > self.large_buffer
            })
        {
            session.shutdown_with_reason(h2::Reason::ENHANCE_YOUR_CALM);
            return false;
        }
        session.set_write_timeout(Some(self.send_timeout));
        true
    }

    pub(crate) fn header_deadline(self) -> Duration {
        self.header_timeout.unwrap_or(Duration::from_secs(60))
    }

    pub(crate) fn body_deadline(self) -> Duration {
        self.body_timeout.unwrap_or(Duration::from_secs(60))
    }

    pub(crate) fn declared_too_large(self, session: &ServerSession) -> bool {
        self.body != usize::MAX
            && session
                .get_header(header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok()?.parse::<u64>().ok())
                .is_some_and(|len| len > self.body as u64)
    }
}

impl Default for HttpLimits {
    fn default() -> Self {
        Self::new(kyorux_pdk::body::CLIENT_MAX_BODY_SIZE, 8192)
    }
}

// nginx orders injected directives alphabetically and stops at the first match.
#[derive(Clone, Default)]
pub struct AccessRules {
    allow: Option<crate::TrustedIp>,
    deny: Option<crate::TrustedIp>,
    allow_all: bool,
    deny_all: bool,
}

impl AccessRules {
    pub fn parse(allow: &str, deny: &str) -> Result<Self, &'static str> {
        let network = |value: &str| match value {
            "" | "all" | "unix:" => Ok(None),
            _ => value.parse().map(Some),
        };
        Ok(Self {
            allow: network(allow).map_err(|_| "allow")?,
            deny: network(deny).map_err(|_| "deny")?,
            allow_all: allow == "all",
            deny_all: deny == "all",
        })
    }

    pub(crate) fn denies(&self, ip: IpAddr) -> bool {
        !self.allow_all
            && !self.allow.as_ref().is_some_and(|net| net.contains(ip))
            && (self.deny_all || self.deny.as_ref().is_some_and(|net| net.contains(ip)))
    }
}

pub(crate) const FORBIDDEN_HTML: &str = concat!(
    "<html>\r\n<head><title>403 Forbidden</title></head>\r\n",
    "<body>\r\n<center><h1>403 Forbidden</h1></center>\r\n",
    "</body>\r\n</html>\r\n",
);

pub struct Ingress {
    pub proxy_access: Arc<AccessRules>,
    pub admin_access: Arc<AccessRules>,
    pub status_access: Arc<AccessRules>,
    pub proxy: HttpLimits,
    pub admin: HttpLimits,
    pub status: HttpLimits,
    pub allow_debug_header: bool,
}

impl Default for Ingress {
    fn default() -> Self {
        Self {
            proxy_access: Arc::default(),
            admin_access: Arc::default(),
            status_access: Arc::default(),
            proxy: HttpLimits::default(),
            admin: HttpLimits::new(10 * 1024 * 1024, 10 * 1024 * 1024),
            status: HttpLimits::default(),
            allow_debug_header: false,
        }
    }
}

pub(crate) const TOO_LARGE_HTML: &str = concat!(
    "<html>\r\n<head><title>413 Request Entity Too Large</title></head>\r\n",
    "<body>\r\n<center><h1>413 Request Entity Too Large</h1></center>\r\n",
    "</body>\r\n</html>\r\n",
);

pub(crate) fn rejection(
    session: &ServerSession,
    default_type: &str,
    declared: bool,
) -> LocalResponse {
    let status = StatusCode::PAYLOAD_TOO_LARGE;
    if declared && session.req_header().version == http::Version::HTTP_2 {
        return LocalResponse::new(status)
            .with_header(
                header::CONTENT_TYPE,
                http::HeaderValue::from_static("text/html; charset=UTF-8"),
            )
            .with_body(TOO_LARGE_HTML);
    }
    error_page(session, default_type, status, None)
}

// nginx error pages fall back to the request Content-Type and then the
// node default. PDK errors negotiate separately, using Accept alone.
pub(crate) fn error_page(
    session: &ServerSession,
    default_type: &str,
    status: StatusCode,
    message: Option<&str>,
) -> LocalResponse {
    let accept = session
        .get_header(header::ACCEPT)
        .or_else(|| session.get_header(header::CONTENT_TYPE))
        .and_then(|value| value.to_str().ok())
        .unwrap_or(default_type);
    if accept.starts_with("application/grpc") {
        let response = LocalResponse::message(
            status,
            &message.map_or_else(
                || kyorux_pdk::errors::default_message(status.as_u16()),
                Into::into,
            ),
        );
        return if session.req_header().version == http::Version::HTTP_2 {
            response.for_grpc()
        } else {
            response
        };
    }
    let mime = kyorux_pdk::errors::response_type([accept]);
    LocalResponse::error(status, message)
        .with_header(header::CONTENT_TYPE, http::HeaderValue::from_static(mime))
}

// Pingora owns the HTTP/1 parser and the streaming upload loop. They
// invoke our filters on the same task as process_new_http. No channel,
// spawned watchdog or per-request heap allocation is needed.
tokio::task_local! {
    static READ_DEADLINE: Cell<Option<tokio::time::Instant>>;
}

pub(crate) fn read_progress(remaining: Option<Duration>) {
    let _ = READ_DEADLINE.try_with(|deadline| {
        deadline.set(remaining.map(|d| tokio::time::Instant::now() + d));
    });
}

pub(crate) async fn with_deadline<T>(
    start: Option<tokio::time::Instant>,
    request: impl Future<Output = Option<T>>,
) -> Option<T> {
    READ_DEADLINE
        .scope(Cell::new(start), async {
            tokio::pin!(request);
            let timer = tokio::time::sleep_until(start.unwrap_or_else(tokio::time::Instant::now));
            tokio::pin!(timer);
            std::future::poll_fn(|cx| {
                use std::task::Poll;
                // HTTP/2 can wake the proxy and the upload timer together.
                // Honor an already expired upload before advancing upstream
                // I/O, including an upstream timeout with the same duration.
                if start.is_none()
                    && READ_DEADLINE
                        .with(Cell::get)
                        .is_some_and(|deadline| deadline <= tokio::time::Instant::now())
                {
                    return Poll::Ready(None);
                }
                if let Poll::Ready(result) = request.as_mut().poll(cx) {
                    return Poll::Ready(result);
                }
                // Headers usually parse in the first poll. In that case
                // avoid registering a timer for the upstream exchange.
                let Some(deadline) = READ_DEADLINE.with(Cell::get) else {
                    return Poll::Pending;
                };
                if timer.deadline() != deadline {
                    timer.as_mut().reset(deadline);
                }
                timer.as_mut().poll(cx).map(|_| None)
            })
            .await
        })
        .await
}
