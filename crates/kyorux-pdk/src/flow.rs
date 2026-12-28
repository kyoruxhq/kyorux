use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header::CONTENT_TYPE};
use percent_encoding::{AsciiSet, CONTROLS, percent_encode};

use crate::errors;

/// Result of a request phase handler.
#[derive(Debug)]
pub enum Flow {
    /// Continue with the next plugin or phase.
    Continue,
    /// Stop processing and send a local response.
    Exit(LocalResponse),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalBody {
    /// Body sent as is (`kong.response.exit`).
    Bytes(Bytes),
    /// A Lua table, which gRPC exits use as a source of grpc-message.
    Json(Bytes),
    /// Error body rendered at send time from `Accept` and the request id
    /// (`kong.response.error`). `None` uses the default status message.
    Error(Option<String>),
}

/// A response produced by the gateway instead of the upstream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: LocalBody,
}

impl LocalResponse {
    pub fn new(status: StatusCode) -> Self {
        Self {
            status,
            headers: HeaderMap::new(),
            body: LocalBody::Bytes(Bytes::new()),
        }
    }

    /// `kong.response.exit(status, { message = msg })`.
    pub fn message(status: StatusCode, msg: &str) -> Self {
        Self::json(status, &serde_json::json!({ "message": msg }))
    }

    /// `kong.response.exit(status, table)`: JSON body with Kong's content type.
    pub fn json(status: StatusCode, body: &serde_json::Value) -> Self {
        let mut res = Self::new(status);
        res.headers
            .insert(CONTENT_TYPE, HeaderValue::from_static(errors::JSON));
        res.body = LocalBody::Json(Bytes::from(body.to_string()));
        res
    }

    /// `kong.response.error(status, message)`.
    pub fn error(status: StatusCode, message: Option<&str>) -> Self {
        Self {
            status,
            headers: HeaderMap::new(),
            body: LocalBody::Error(message.map(Into::into)),
        }
    }

    /// Adds a header, replacing any previous value with the same name.
    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.insert(name, value);
        self
    }

    /// Append without folding repeated fields such as Set-Cookie.
    pub fn append_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.append(name, value);
        self
    }

    pub fn with_body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = LocalBody::Bytes(body.into());
        self
    }

    /// Final headers and body. Error bodies use the explicit `Content-Type`
    /// header if set, otherwise the type negotiated from `accept`.
    pub fn render<'a>(
        self,
        accept: impl IntoIterator<Item = &'a str>,
        request_id: &str,
    ) -> (StatusCode, HeaderMap, Bytes) {
        self.render_with_templates(accept, request_id, None)
    }

    pub fn render_with_templates<'a>(
        mut self,
        accept: impl IntoIterator<Item = &'a str>,
        request_id: &str,
        templates: Option<&errors::ErrorTemplates>,
    ) -> (StatusCode, HeaderMap, Bytes) {
        let body = match self.body {
            LocalBody::Bytes(b) | LocalBody::Json(b) => b,
            LocalBody::Error(msg) => {
                let content_type = match self.headers.get(CONTENT_TYPE) {
                    Some(v) => v.to_str().unwrap_or(errors::JSON).to_owned(),
                    None => {
                        let t = errors::response_type(accept);
                        self.headers
                            .insert(CONTENT_TYPE, HeaderValue::from_static(t));
                        t.to_owned()
                    }
                };
                let msg =
                    msg.map_or_else(|| errors::default_message(self.status.as_u16()), Into::into);
                templates
                    .and_then(|templates| templates.render(&content_type, &msg, request_id))
                    .unwrap_or_else(|| Bytes::from(errors::render(&content_type, &msg, request_id)))
            }
        };
        (self.status, self.headers, body)
    }

    /// The gRPC path through kong.response.error and kong.response.exit.
    pub fn for_grpc(mut self) -> Self {
        let is_error = matches!(self.body, LocalBody::Error(_));
        if matches!(self.body, LocalBody::Json(_))
            && self
                .headers
                .get(CONTENT_TYPE)
                .is_some_and(|v| v == errors::JSON)
        {
            self.headers.remove(CONTENT_TYPE);
        }
        if is_error && !self.headers.contains_key(CONTENT_TYPE) {
            self.headers
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
        }
        let explicit = match self.headers.get(CONTENT_TYPE) {
            Some(v) if v.as_bytes().starts_with(b"application/grpc") => true,
            Some(_) => return self,
            None => false,
        };
        let (code, default) = match self.status.as_u16() {
            200..=299 => ("0", "OK"),
            401 => ("16", "Unauthenticated"),
            403 => ("7", "PermissionDenied"),
            404 => ("5", "NotFound"),
            409 => ("6", "AlreadyExists"),
            429 => ("8", "ResourceExhausted"),
            499 => ("1", "Canceled"),
            400..=498 => ("3", "InvalidArgument"),
            501 => ("12", "Unimplemented"),
            503 => ("14", "Unavailable"),
            504 => ("4", "DeadlineExceeded"),
            500..=599 => ("13", "Internal"),
            _ => ("2", "Unknown"),
        };
        if !self.headers.contains_key("grpc-status") {
            self.headers
                .insert("grpc-status", HeaderValue::from_static(code));
            self.headers
                .entry("grpc-message")
                .or_insert(HeaderValue::from_static(default));
        }
        if explicit {
            if is_error {
                self.body = LocalBody::Bytes(Bytes::new());
            }
        } else {
            let body = std::mem::replace(&mut self.body, LocalBody::Bytes(Bytes::new()));
            let message = match body {
                LocalBody::Bytes(bytes) if !bytes.is_empty() => Some(grpc_message(&bytes)),
                LocalBody::Json(bytes) => serde_json::from_slice::<serde_json::Value>(&bytes)
                    .ok()
                    .and_then(|v| Some(grpc_message(v.get("message")?.as_str()?.as_bytes()))),
                _ => None,
            };
            if let Some(message) = message {
                self.headers.insert("grpc-message", message);
            }
        }
        self
    }
}

fn grpc_message(message: &[u8]) -> HeaderValue {
    const GRPC_MESSAGE: &AsciiSet = &CONTROLS.add(b'%');
    let encoded = percent_encode(message, GRPC_MESSAGE).to_string();
    HeaderValue::from_str(&encoded).expect("percent-encoded gRPC message is an ASCII header")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_matches_kong_exit_shape() {
        let res = LocalResponse::message(StatusCode::UNAUTHORIZED, "No API key found in request");
        let (status, headers, body) = res.render([], "rid");
        assert_eq!(status, 401);
        assert_eq!(headers[CONTENT_TYPE], errors::JSON);
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            body,
            serde_json::json!({"message": "No API key found in request"})
        );
    }

    #[test]
    fn error_negotiates_and_defaults_message() {
        let (_, headers, body) =
            LocalResponse::error(StatusCode::TOO_MANY_REQUESTS, None).render(["text/plain"], "r1");
        assert_eq!(headers[CONTENT_TYPE], errors::PLAIN);
        assert_eq!(body, "Too many requests\nrequest_id: r1\n");
    }

    #[test]
    fn grpc_errors_and_exits_use_status_headers() {
        let error = LocalResponse::error(StatusCode::UNAUTHORIZED, Some("ignored"));
        let (status, headers, body) = error.for_grpc().render([], "r1");
        assert_eq!(status, 401);
        assert_eq!(headers[CONTENT_TYPE], "application/grpc");
        assert_eq!(headers["grpc-status"], "16");
        assert_eq!(headers["grpc-message"], "Unauthenticated");
        assert!(body.is_empty());

        let exit = LocalResponse::message(StatusCode::FORBIDDEN, "custom message");
        let (status, headers, body) = exit.for_grpc().render([], "r1");
        assert_eq!(status, 403);
        assert!(!headers.contains_key(CONTENT_TYPE));
        assert_eq!(headers["grpc-status"], "7");
        assert_eq!(headers["grpc-message"], "custom message");
        assert!(body.is_empty());
    }

    #[test]
    fn grpc_exit_message_uses_grpc_percent_encoding() {
        let message = "é <100%>\n";
        for exit in [
            LocalResponse::message(StatusCode::FORBIDDEN, message),
            LocalResponse::new(StatusCode::FORBIDDEN).with_body(message),
        ] {
            let (_, headers, body) = exit.for_grpc().render(["text/html"], "r1");
            assert_eq!(headers["grpc-message"], "%C3%A9 <100%25>%0A");
            assert!(body.is_empty());
        }
    }
}
