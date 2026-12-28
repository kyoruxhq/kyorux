use std::time::Duration;

use http::{Method, Response, StatusCode, header};
use pingora_core::protocols::http::ServerSession;
use serde_json::Value;

use super::{empty, entities, json_response, message, method_not_allowed, read_body};
use crate::reload::Reload;

const ACME: &str = "/acme";
const CERTIFICATES: &str = "/acme/certificates";
const CERTIFICATE_PREFIX: &str = "/acme/certificates/";
pub(super) async fn route(
    reload: &Reload,
    session: &mut ServerSession,
) -> Option<Response<Vec<u8>>> {
    let path = session.req_header().uri.path();
    let path = path.strip_suffix('/').unwrap_or(path);
    let order = path == ACME;
    if !reload.plugin_loaded("acme")
        || !(order
            || path == CERTIFICATES
            || path
                .strip_prefix(CERTIFICATE_PREFIX)
                .is_some_and(|host| !host.is_empty() && !host.contains('/')))
    {
        return None;
    }
    Some(handle(reload, session, path.to_owned(), order).await)
}

async fn handle(
    reload: &Reload,
    session: &mut ServerSession,
    path: String,
    order: bool,
) -> Response<Vec<u8>> {
    let req = session.req_header();
    let method = match req.method {
        Method::OPTIONS => {
            let allow = if order {
                "OPTIONS, PATCH, POST"
            } else {
                "GET, HEAD, OPTIONS"
            };
            return Response::builder()
                .status(StatusCode::NO_CONTENT)
                .header(header::ALLOW, allow)
                .header(header::ACCESS_CONTROL_ALLOW_METHODS, allow)
                .header(header::ACCESS_CONTROL_ALLOW_HEADERS, "Content-Type")
                .body(Vec::new())
                .unwrap();
        }
        Method::HEAD if order => return empty(StatusCode::OK),
        Method::HEAD | Method::GET if !order => Method::GET,
        Method::POST | Method::PATCH if order => req.method.clone(),
        _ => return entities::method_error(),
    };
    if method != Method::GET && reload.is_data_plane() {
        return method_not_allowed("GET");
    }
    // Kong's renewal timer uses the active plugin, while the other routes
    // read the configured plugin row, including a disabled instance.
    let acme = reload.active.load().as_ref().and_then(|rev| {
        if method == Method::PATCH {
            rev.certificates.acme.clone()
        } else {
            rev.admin_acme.clone()
        }
    });
    let Some(acme) = acme else {
        if method == Method::PATCH {
            return message(StatusCode::ACCEPTED, "Renewal process started successfully");
        }
        return super::html_not_found();
    };
    let mut params: serde_json::Map<String, Value> =
        form_urlencoded::parse(req.uri.query().unwrap_or_default().as_bytes())
            .map(|(key, value)| (key.into_owned(), acme_parameter(&value)))
            .collect();
    if method == Method::POST {
        let form = req.headers.get(header::CONTENT_TYPE).is_some_and(|value| {
            value
                .as_bytes()
                .starts_with(b"application/x-www-form-urlencoded")
        });
        match tokio::time::timeout(Duration::from_secs(30), read_body(session)).await {
            Ok(Ok(body)) if form => params.extend(
                form_urlencoded::parse(&body)
                    .map(|(key, value)| (key.into_owned(), acme_parameter(&value))),
            ),
            Ok(Ok(body)) if !body.is_empty() => {
                let Ok(fields) = serde_json::from_slice::<serde_json::Map<String, Value>>(&body)
                else {
                    return message(StatusCode::BAD_REQUEST, "Cannot parse JSON body");
                };
                params.extend(fields);
            }
            Ok(Ok(_)) => {}
            Ok(Err(super::BODY_TOO_LARGE)) => return super::too_large(),
            Ok(Err((status, error))) => return message(status, error),
            Err(_) => {
                return message(
                    StatusCode::REQUEST_TIMEOUT,
                    "Timed out while reading configuration",
                );
            }
        }
    }
    let (status, body) = acme.admin(&method, &path, &Value::Object(params)).await;
    if body.is_null() {
        Response::builder().status(status).body(Vec::new()).unwrap()
    } else {
        json_response(status, body)
    }
}

fn acme_parameter(value: &str) -> Value {
    match value {
        "true" => Value::Bool(true),
        "false" => Value::Bool(false),
        _ => Value::String(value.into()),
    }
}
