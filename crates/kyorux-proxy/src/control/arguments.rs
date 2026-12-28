use http::{Response, StatusCode, header};
use pingora_core::protocols::http::ServerSession;
use serde_json::{Map, Value, json};

use super::{BODY_READ_ERROR, entities::write::internal, message, read_body};

#[derive(Clone)]
pub(crate) struct Arguments {
    pub value: Value,
    pub form: bool,
}

impl Default for Arguments {
    fn default() -> Self {
        Self {
            value: json!({}),
            form: false,
        }
    }
}

pub(super) async fn read(session: &mut ServerSession) -> Result<Arguments, Response<Vec<u8>>> {
    let content_type = session
        .get_header(header::CONTENT_TYPE)
        .and_then(|mime| mime.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let kind = content_type
        .split(';')
        .next()
        .unwrap()
        .trim()
        .to_ascii_lowercase();
    let data =
        match tokio::time::timeout(std::time::Duration::from_secs(30), read_body(session)).await {
            Ok(Ok(data)) => data,
            Ok(Err(super::BODY_TOO_LARGE)) => return Err(super::too_large()),
            Ok(Err((status, error))) => return Err(message(status, error)),
            Err(_) => {
                return Err(message(
                    StatusCode::REQUEST_TIMEOUT,
                    "Timed out while reading request",
                ));
            }
        };
    match kind.as_str() {
        "" => Ok(Arguments::default()),
        "application/json" => match serde_json::from_slice::<Value>(&data) {
            Ok(value @ Value::Object(_)) => Ok(Arguments { value, form: false }),
            Ok(Value::Array(values)) => Ok(Arguments {
                value: Value::Object(
                    values
                        .into_iter()
                        .enumerate()
                        .map(|(index, value)| ((index + 1).to_string(), value))
                        .collect(),
                ),
                form: false,
            }),
            Ok(_) => Err(internal()),
            Err(_) => Err(message(StatusCode::BAD_REQUEST, "Cannot parse JSON body")),
        },
        "application/x-www-form-urlencoded" => {
            let pairs = form_urlencoded::parse(&data).collect::<Vec<_>>();
            if pairs.len() > 1000 {
                return Err(message(StatusCode::BAD_REQUEST, "Too many arguments"));
            }
            let mut fields = Map::new();
            for (name, value) in pairs {
                insert(&mut fields, &name, json!(value));
            }
            Ok(Arguments {
                value: Value::Object(fields),
                form: true,
            })
        }
        "multipart/form-data" => {
            let invalid = || message(BODY_READ_ERROR.0, BODY_READ_ERROR.1);
            let boundary = multer::parse_boundary(content_type).map_err(|_| invalid())?;
            let mut multipart = multipart(data, boundary);
            let mut fields = Map::new();
            let mut count = 0;
            while let Some(part) = multipart.next_field().await.map_err(|_| invalid())? {
                count += 1;
                if count > 1000 {
                    return Err(message(StatusCode::BAD_REQUEST, "Too many arguments"));
                }
                let Some(name) = part.name().map(str::to_owned) else {
                    continue;
                };
                let is_json = part
                    .content_type()
                    .is_some_and(|kind| kind.essence_str() == "application/json");
                let data = part.bytes().await.map_err(|_| invalid())?;
                let value = if is_json {
                    serde_json::from_slice(&data).map_err(|_| invalid())?
                } else {
                    json!(std::str::from_utf8(&data).map_err(|_| invalid())?)
                };
                insert(&mut fields, &name, value);
            }
            Ok(Arguments {
                value: Value::Object(fields),
                form: true,
            })
        }
        _ => Err(unsupported_media_type()),
    }
}

pub(super) fn unsupported_media_type() -> Response<Vec<u8>> {
    Response::builder()
        .status(StatusCode::UNSUPPORTED_MEDIA_TYPE)
        .header(header::CONTENT_TYPE, "text/html")
        .body(
            concat!(
                "<html>\r\n<head><title>415 Unsupported Media Type</title></head>\r\n",
                "<body>\r\n<center><h1>415 Unsupported Media Type</h1></center>\r\n",
                "</body>\r\n</html>\r\n",
            )
            .as_bytes()
            .to_vec(),
        )
        .unwrap()
}

pub(super) fn multipart(data: Vec<u8>, boundary: String) -> multer::Multipart<'static> {
    let chunks = futures_util::stream::iter([Ok::<_, std::io::Error>(bytes::Bytes::from(data))]);
    multer::Multipart::new(chunks, boundary)
}

fn insert(fields: &mut Map<String, Value>, name: &str, value: Value) {
    // Kong's form decoder accepts dotted fields and bracketed indices.
    let keys = name.split(['.', '[', ']']).filter(|key| !key.is_empty());
    let mut keys = keys.take(65).collect::<Vec<_>>();
    if keys.len() > 64 {
        return;
    }
    let Some(last) = keys.pop() else {
        return;
    };
    let mut current = fields;
    for key in keys {
        let entry = current.entry(key.to_owned()).or_insert_with(|| json!({}));
        let Some(object) = entry.as_object_mut() else {
            return;
        };
        current = object;
    }
    match current.get_mut(last) {
        Some(Value::Array(items)) => items.push(value),
        Some(previous) => *previous = json!([previous.take(), value]),
        None => {
            current.insert(last.to_owned(), value);
        }
    }
}
