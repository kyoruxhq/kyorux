//! `kong.response.error` rendering: content negotiation on `Accept` and the
//! default error templates. Ported from `kong/tools/http.lua`
//! (`get_response_type`, `get_mime_type`, `ERROR_TEMPLATES`).

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::Regex;

mod templates;
pub use templates::{ErrorTemplates, PROPERTIES as TEMPLATE_PROPERTIES};

pub const JSON: &str = "application/json; charset=utf-8";
pub const HTML: &str = "text/html; charset=utf-8";
pub const PLAIN: &str = "text/plain; charset=utf-8";
pub const XML: &str = "application/xml; charset=utf-8";

/// Default message for a status when the plugin passes none
/// (`get_http_error_message` in `kong/pdk/response.lua`).
pub fn default_message(status: u16) -> Cow<'static, str> {
    let msg = match status {
        400 => "Bad request",
        401 => "Unauthorized",
        402 => "Payment required",
        403 => "Forbidden",
        404 => "Not found",
        405 => "Method not allowed",
        406 => "Not acceptable",
        407 => "Proxy authentication required",
        408 => "Request timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length required",
        412 => "Precondition failed",
        413 => "Payload too large",
        414 => "URI too long",
        415 => "Unsupported media type",
        416 => "Range not satisfiable",
        417 => "Expectation failed",
        418 => "I'm a teapot",
        421 => "Misdirected request",
        422 => "Unprocessable entity",
        423 => "Locked",
        424 => "Failed dependency",
        425 => "Too early",
        426 => "Upgrade required",
        428 => "Precondition required",
        429 => "Too many requests",
        431 => "Request header fields too large",
        451 => "Unavailable for legal reasons",
        494 => "Request header or cookie too large",
        500 => "An unexpected error occurred",
        501 => "Not implemented",
        502 => "An invalid response was received from the upstream server",
        503 => "The upstream server is currently unavailable",
        504 => "The upstream server is timing out",
        505 => "HTTP version not supported",
        506 => "Variant also negotiates",
        507 => "Insufficient storage",
        508 => "Loop detected",
        510 => "Not extended",
        511 => "Network authentication required",
        _ => return format!("The upstream server responded with {status}").into(),
    };
    msg.into()
}

fn mime_for(media_type: &str) -> Option<&'static str> {
    let media_type = self::media_type(media_type);
    let (main, sub) = media_type.split_once('/')?;
    let key = if sub == "*" {
        if main == "*" { "default" } else { main }
    } else {
        media_type
    };
    Some(match key {
        "application/json" | "application" | "default" => JSON,
        "text/html" => HTML,
        "text/plain" | "text" => PLAIN,
        "application/xml" => XML,
        "application/grpc" => "",
        _ => return None,
    })
}

static ACCEPT_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    // Same pattern as kong/tools/http.lua, anchored like ngx.re "a" + "x".
    Regex::new(
        r"(?ix)^
        ((?:[a-z0-9][a-z0-9\-!\#$&^_+.]+|\*) / (?:[a-z0-9][a-z0-9\-!\#$&^_+.]+|\*))
        (?:
          \s*;\s* q = ( 1(?:\.0{0,3}|) | 0(?:\.\d{0,3}|) )
          | \s*;\s* [a-z0-9][a-z0-9\-!\#$&^_+.]+ (?:=[^;]*|)
        )*",
    )
    .expect("valid accept regex")
});

/// Content type Kong picks for an error response given the `Accept` values.
/// Several `Accept` headers are joined with `,` as Kong does.
pub fn response_type<'a>(accept: impl IntoIterator<Item = &'a str>) -> &'static str {
    let joined: Vec<&str> = accept.into_iter().collect();
    let mut content_type = JSON;
    if joined.is_empty() {
        return content_type;
    }
    let joined = joined.join(",");
    let mut max_q = 0.0_f64;
    for value in joined.split(',') {
        let Some(caps) = ACCEPT_VALUE.captures(value.trim()) else {
            continue;
        };
        let q = caps
            .get(2)
            .and_then(|m| m.as_str().parse().ok())
            .unwrap_or(1.0);
        if q > max_q {
            max_q = q;
            // get_mime_type with use_default: unknown types fall back to JSON.
            content_type = mime_for(&caps[1]).unwrap_or(JSON);
        }
    }
    content_type
}

fn media_type(content_type: &str) -> &str {
    content_type.split(';').next().unwrap_or("").trim()
}

fn error_media_type(content_type: &str) -> &str {
    let media = media_type(content_type);
    [
        "text/html",
        "application/xml",
        "application/json",
        "text/plain",
    ]
    .into_iter()
    .find(|kind| media.eq_ignore_ascii_case(kind))
    .unwrap_or(media)
}

fn escape<'a>(media: &str, message: &'a str) -> Cow<'a, str> {
    match media {
        "" | "text/plain" => Cow::Borrowed(message),
        "text/html" | "application/xml" => {
            let mut escaped = String::new();
            for ch in message.chars() {
                match ch {
                    '&' => escaped.push_str("&amp;"),
                    '<' => escaped.push_str("&lt;"),
                    '>' => escaped.push_str("&gt;"),
                    '"' => escaped.push_str("&quot;"),
                    '\'' => escaped.push_str("&apos;"),
                    _ => escaped.push(ch),
                }
            }
            Cow::Owned(escaped)
        }
        _ => {
            let mut json = serde_json::to_string(message).expect("strings are JSON serializable");
            json.pop();
            json.remove(0);
            Cow::Owned(json)
        }
    }
}

/// Body of an error response for the negotiated content type.
pub fn render(content_type: &str, message: &str, request_id: &str) -> String {
    let media = error_media_type(content_type);
    let message = escape(media, message);
    match media {
        "text/html" => format!(
            "<!doctype html>\n<html>\n  <head>\n    <meta charset=\"utf-8\">\n    <title>Error</title>\n  </head>\n  <body>\n    <h1>Error</h1>\n    <p>{message}.</p>\n    <p>request_id: {request_id}</p>\n  </body>\n</html>\n"
        ),
        "text/plain" => format!("{message}\nrequest_id: {request_id}\n"),
        "application/xml" => format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<error>\n  <message>{message}</message>\n  <requestid>{request_id}</requestid>\n</error>\n"
        ),
        "" => String::new(),
        _ => format!("{{\n  \"message\":\"{message}\",\n  \"request_id\":\"{request_id}\"\n}}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiation_matches_kong() {
        assert_eq!(
            default_message(503),
            "The upstream server is currently unavailable"
        );
        assert_eq!(response_type([]), JSON);
        assert_eq!(response_type(["text/html"]), HTML);
        assert_eq!(response_type(["text/*"]), PLAIN);
        assert_eq!(response_type(["*/*"]), JSON);
        assert_eq!(
            response_type(["application/xml;q=0.5, text/html;q=0.9"]),
            HTML
        );
        assert_eq!(response_type(["application/xml", "text/html;q=0.2"]), XML);
        assert_eq!(response_type(["image/png"]), JSON);
        assert_eq!(response_type(["garbage"]), JSON);
    }

    #[test]
    fn escapes_builtin_and_custom_messages_by_media_type() {
        let message = "&<>\"'\\\n\0";
        let json = render(JSON, message, "abc");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&json).unwrap()["message"],
            message
        );
        assert!(render(PLAIN, message, "abc").starts_with(message));
        let escaped = "&amp;&lt;&gt;&quot;&apos;\\\n\0";
        for mime in [HTML, XML, "Text/Html; Charset=UTF-8"] {
            assert!(render(mime, message, "abc").contains(escaped));
        }
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("template");
        std::fs::write(&file, "%s").unwrap();
        let templates =
            ErrorTemplates::load([file.to_str().unwrap(); 4], |warning| panic!("{warning}"));
        for mime in ["Text/Html; Charset=UTF-8", XML] {
            assert_eq!(templates.render(mime, message, "abc").unwrap(), escaped);
        }
        assert_eq!(templates.render(PLAIN, message, "abc").unwrap(), message);
        let custom = templates.render(JSON, message, "abc").unwrap();
        assert_eq!(
            format!("\"{}\"", std::str::from_utf8(&custom).unwrap()),
            serde_json::to_string(message).unwrap()
        );
    }

    #[test]
    fn ordinary_messages_keep_kong_format() {
        assert_eq!(
            render(JSON, "Unauthorized", "abc"),
            "{\n  \"message\":\"Unauthorized\",\n  \"request_id\":\"abc\"\n}"
        );
    }
}
