use std::collections::BTreeMap;

use http::{Response, StatusCode};
use kyorux_config::{Config, ConfigError};
use serde::Serialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{arguments, json_response, message, page};

pub(super) struct ConfigRequest {
    pub document: String,
    pub check_hash: bool,
    pub flatten_errors: bool,
    pub parsed_json: bool,
}

impl ConfigRequest {
    pub async fn parse_multipart(
        body: Vec<u8>,
        content_type: &str,
        mut params: page::Query,
    ) -> Result<Self, Response<Vec<u8>>> {
        let raw = match multipart_boundary(content_type) {
            Some(boundary) => {
                // Lapis consumes the body once it starts reading multipart data.
                // A failed parse discards every part, including completed ones.
                if let Ok(parts) = multipart_parts(body, boundary).await {
                    let direct = parts.contains_key("_format_version")
                        || params.contains_key("_format_version");
                    for (name, data) in parts {
                        if direct
                            || matches!(name.as_str(), "config" | "check_hash" | "flatten_errors")
                        {
                            params.insert(name, utf8_document(data.to_vec())?);
                        }
                    }
                }
                Vec::new()
            }
            None => body,
        };
        let serialized = !params.contains_key("_format_version");
        let document = if !serialized {
            let config = params
                .iter()
                .filter(|(key, _)| !matches!(key.as_str(), "check_hash" | "flatten_errors"))
                .collect::<BTreeMap<_, _>>();
            json!(config).to_string()
        } else if let Some(config) = params.remove("config") {
            config
        } else if raw.is_empty() {
            return Err(missing_document());
        } else {
            utf8_document(raw)?
        };
        if serialized && document.trim().is_empty() {
            return Err(unserialize_error("expected an object"));
        }
        Ok(Self::with_options(document, &params, serialized))
    }

    pub fn parse(
        body: Vec<u8>,
        content_type: &str,
        query: page::Query,
    ) -> Result<Self, Response<Vec<u8>>> {
        let raw = utf8_document(body)?;
        let mime = content_type.split(';').next().unwrap_or_default().trim();
        let mut params = query;
        let mut serialized = true;
        let document = if mime.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
            params.extend(page::query(Some(&raw)));
            params.remove("config").unwrap_or_default()
        } else if mime.eq_ignore_ascii_case("application/json")
            && let Ok(Value::Object(mut object)) = serde_json::from_str::<Value>(&raw)
        {
            let original_len = object.len();
            for option in ["check_hash", "flatten_errors"] {
                if let Some(value) = object.remove(option) {
                    params.insert(
                        option.into(),
                        match value {
                            Value::String(value) => value,
                            value => value.to_string(),
                        },
                    );
                }
            }
            if object.contains_key("_format_version") {
                serialized = false;
                if object.len() == original_len {
                    raw
                } else {
                    Value::Object(object).to_string()
                }
            } else if let Some(config) = object.remove("config") {
                config
                    .as_str()
                    .ok_or_else(|| rejected(&[ConfigError {
                        path: "$".into(),
                        message: "failed parsing declarative configuration: config must be a string".into(),
                    }], None, &Default::default()))?
                    .to_owned()
            } else {
                raw
            }
        } else {
            raw
        };

        if document.is_empty() {
            return Err(missing_document());
        }
        Ok(Self::with_options(document, &params, serialized))
    }

    fn with_options(document: String, params: &page::Query, serialized: bool) -> Self {
        let check_hash = serialized && params.get("check_hash").is_some_and(|value| value == "1");
        let flatten_errors = params.get("flatten_errors").is_some_and(|value| {
            matches!(
                value.to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        });
        Self {
            document,
            check_hash,
            flatten_errors,
            parsed_json: !serialized,
        }
    }
}

pub(super) fn is_multipart(content_type: &str) -> bool {
    content_type.starts_with("multipart/form-data")
}

pub(super) fn multipart_boundary(content_type: &str) -> Option<String> {
    // resty.upload prefers a quoted boundary and matches the parameter name
    // case-sensitively.
    let values = content_type.match_indices(';').filter_map(|(index, _)| {
        content_type[index + 1..]
            .trim_start()
            .strip_prefix("boundary=")
    });
    values
        .clone()
        .filter_map(|value| {
            value
                .strip_prefix('"')?
                .split_once('"')
                .map(|(value, _)| value)
        })
        .find(|value| !value.is_empty())
        .or_else(|| {
            values
                .filter_map(|value| value.split(['"', ',', ';']).next())
                .find(|value| !value.is_empty())
        })
        .map(str::to_owned)
}

async fn multipart_parts(
    body: Vec<u8>,
    boundary: String,
) -> multer::Result<BTreeMap<String, bytes::Bytes>> {
    let mut parts = BTreeMap::new();
    let mut multipart = arguments::multipart(body, boundary);
    while let Some(part) = multipart.next_field().await? {
        if let Some(name) = part.name().map(str::to_owned) {
            let data = part.bytes().await?;
            // Part Content-Type and filename do not change how /config reads it.
            parts.insert(name, data);
        }
    }
    Ok(parts)
}

fn utf8_document(body: Vec<u8>) -> Result<String, Response<Vec<u8>>> {
    String::from_utf8(body).map_err(|_| {
        rejected(
            &[ConfigError {
                path: "$".into(),
                message: "expected UTF-8".into(),
            }],
            None,
            &Default::default(),
        )
    })
}

fn missing_document() -> Response<Vec<u8>> {
    message(
        StatusCode::BAD_REQUEST,
        "expected a declarative configuration",
    )
}

pub(super) fn unserialize_error(detail: &str) -> Response<Vec<u8>> {
    let error = format!("failed parsing declarative configuration: {detail}");
    json_response(
        StatusCode::BAD_REQUEST,
        json!({
            "code": 14,
            "name": "invalid declarative configuration",
            "message": format!("declarative config is invalid: {{error={}}}", json!(error)),
            "fields": {"error": error},
        }),
    )
}

#[derive(Serialize)]
struct EntityErrors<'a> {
    entity_type: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    entity_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    entity_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    entity_tags: Option<&'a Value>,
    entity: Value,
    errors: Vec<Value>,
}

pub(super) fn rejected(
    errors: &[ConfigError],
    document: Option<&str>,
    folder: &kyorux_wasm::PluginSet,
) -> Response<Vec<u8>> {
    let input = document
        .and_then(|document| Config::declarative_document(document).ok())
        .filter(Value::is_object);
    let mut flattened = BTreeMap::<_, EntityErrors<'_>>::new();
    let mut fields = BTreeMap::<_, Vec<_>>::new();
    for error in errors {
        if let Some(entity) = input
            .as_ref()
            .and_then(|root| find_entity(root, &error.path))
        {
            let item = flattened
                .entry(entity.path)
                .or_insert_with(|| entity.errors(folder));
            item.errors
                .push(field_error(entity.remaining, &error.message));
        } else {
            let path = if error.path == "$" {
                "error"
            } else {
                &error.path
            };
            fields.entry(path).or_default().push(&error.message);
        }
    }
    let fields = Value::Object(
        fields
            .into_iter()
            .map(|(path, messages)| {
                let value = match messages.as_slice() {
                    [message] => json!(message),
                    _ => json!(messages),
                };
                (path.to_owned(), value)
            })
            .collect(),
    );
    let mut body = json!({
        "code": 14,
        "name": "invalid declarative configuration",
        "message": format!("declarative config is invalid: {fields}"),
        "fields": fields,
    });
    if input.is_some() {
        body["flattened_errors"] = json!(flattened.into_values().collect::<Vec<_>>());
    }
    json_response(StatusCode::BAD_REQUEST, body)
}

struct Entity<'a> {
    collection: &'a str,
    value: &'a Value,
    path: &'a str,
    remaining: &'a str,
    parent: Option<(&'a str, &'a Value)>,
}

impl<'a> Entity<'a> {
    fn errors(&self, folder: &kyorux_wasm::PluginSet) -> EntityErrors<'a> {
        let id = entity_id(self.value);
        let name = self.value["name"].as_str().filter(|name| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b".-_~".contains(&c))
        });
        let tags = self.value.get("tags").filter(|tags| {
            tags.as_array()
                .is_some_and(|items| items.iter().all(Value::is_string))
        });
        let mut entity = self.value.as_object().expect("located entity").clone();
        entity.retain(|field, _| foreign_key(self.collection, field).is_none());
        if let Some((foreign, parent)) = self.parent
            && let Some(id) = entity_id(parent)
        {
            entity.entry(foreign).or_insert_with(|| json!({"id": id}));
        }
        let mut entity = Value::Object(entity);
        super::redact::rejected_entity(&mut entity, self.collection, folder);
        EntityErrors {
            entity_type: self.collection.strip_suffix('s').unwrap_or(self.collection),
            entity_id: id,
            entity_name: name,
            entity_tags: tags,
            entity,
            errors: Vec::new(),
        }
    }
}

fn entity_id(value: &Value) -> Option<&str> {
    value["id"]
        .as_str()
        .filter(|id| Uuid::try_parse(id).is_ok())
}

fn section<'a>(input: &'a Value, path: &'a str) -> Option<(&'a str, &'a Value, &'a str)> {
    let (collection, index) = path.split_once('[')?;
    let (index, remaining) = index.split_once(']')?;
    let entity = input.get(collection)?.get(index.parse::<usize>().ok()?)?;
    entity
        .is_object()
        .then_some((collection, entity, remaining))
}

fn find_entity<'a>(root: &'a Value, path: &'a str) -> Option<Entity<'a>> {
    let (collection, value, remaining) = section(root, path)?;
    super::schema::entity_schema(collection)?;
    let mut entity = Entity {
        collection,
        value,
        path: &path[..path.len() - remaining.len()],
        remaining,
        parent: None,
    };
    while let Some((child, value, remaining)) = entity
        .remaining
        .strip_prefix('.')
        .and_then(|rest| section(entity.value, rest))
    {
        let Some(foreign) = foreign_key(entity.collection, child) else {
            break;
        };
        entity = Entity {
            collection: child,
            value,
            path: &path[..path.len() - remaining.len()],
            remaining,
            parent: Some((foreign, entity.value)),
        };
    }
    Some(entity)
}

fn foreign_key(parent: &str, child: &str) -> Option<&'static str> {
    Some(match (parent, child) {
        ("services", "routes" | "plugins" | "oauth2_tokens" | "oauth2_authorization_codes") => {
            "service"
        }
        ("routes", "plugins") => "route",
        (
            "consumers",
            "plugins"
            | "keyauth_credentials"
            | "basicauth_credentials"
            | "hmacauth_credentials"
            | "jwt_secrets"
            | "acls"
            | "oauth2_credentials",
        ) => "consumer",
        ("upstreams", "targets") => "upstream",
        ("certificates", "snis") => "certificate",
        ("key_sets", "keys") => "set",
        ("oauth2_credentials", "oauth2_tokens" | "oauth2_authorization_codes") => "credential",
        ("plugins", "oauth2_authorization_codes") => "plugin",
        _ => return None,
    })
}

fn field_error(path: &str, message: &str) -> Value {
    if path.is_empty() {
        return json!({"type": "entity", "message": message});
    }
    let mut field = String::new();
    let mut rest = path;
    while let Some((prefix, bracket)) = rest.split_once('[') {
        field.push_str(prefix);
        if bracket.starts_with('"') {
            let mut quoted = serde_json::Deserializer::from_str(bracket).into_iter::<String>();
            if let Some(Ok(key)) = quoted.next()
                && let Some(suffix) = bracket[quoted.byte_offset()..].strip_prefix(']')
            {
                field.push('.');
                field.push_str(&key);
                rest = suffix;
                continue;
            }
        }
        if let Some((index, suffix)) = bracket.split_once(']')
            && let Ok(index) = index.parse::<usize>()
        {
            use std::fmt::Write as _;
            let _ = write!(field, ".{}", index.saturating_add(1));
            rest = suffix;
            continue;
        }
        field.push('[');
        rest = bracket;
    }
    field.push_str(rest);
    json!({"type": "field", "field": field.trim_start_matches('.'), "message": message})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn multipart_file_parts_preserve_payload_and_override_query_flags() {
        let document = "_format_version: '3.0'\r\n# retain the trailing newline\r\n";
        let body = format!(
            "--upload\r\nContent-Disposition: form-data; name=\"config\"\r\n\r\nignored\r\n\
             --upload\r\nContent-Disposition: form-data; name=\"config\"; filename=\"kong.yml\"\r\n\
             Content-Type: application/json\r\n\r\n{document}\r\n\
             --upload\r\nContent-Disposition: form-data; name=\"check_hash\"\r\n\r\n0\r\n\
             --upload\r\nContent-Disposition: form-data; name=\"flatten_errors\"\r\n\r\nYeS\r\n\
             --upload--\r\n"
        );
        let request = ConfigRequest::parse_multipart(
            body.into_bytes(),
            "multipart/form-data; boundary=\"upload\"",
            page::query(Some("check_hash=1&flatten_errors=0")),
        )
        .await
        .unwrap();
        assert_eq!(request.document, document);
        assert!(!request.parsed_json && !request.check_hash && request.flatten_errors);
    }

    #[tokio::test]
    async fn multipart_failure_discards_parts_and_query_config_is_a_fallback() {
        let body = b"--upload\r\nContent-Disposition: form-data; name=\"config\"\r\n\r\n\
            ignored\r\n--upload\r\nContent-Disposition: form-data; name=\"extra\"\r\n\r\nunclosed";
        let mime = "multipart/form-data; boundary=upload";
        let Err(response) =
            ConfigRequest::parse_multipart(body.to_vec(), mime, Default::default()).await
        else {
            panic!("accepted a truncated multipart upload");
        };
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(response.body()).unwrap(),
            json!({"message": "expected a declarative configuration"})
        );

        let request = ConfigRequest::parse_multipart(
            body.to_vec(),
            mime,
            page::query(Some("config=_format_version%3A+%273.0%27&check_hash=1")),
        )
        .await
        .unwrap();
        assert_eq!(request.document, "_format_version: '3.0'");
        assert!(request.check_hash);
    }

    #[test]
    fn checks_hash_only_for_serialized_uploads() {
        let config = r#"{"_format_version":"3.0","consumers":[{"username":"fixture"}]}"#;
        let flags = page::query(Some("check_hash=1&flatten_errors=YeS"));
        let direct = ConfigRequest::parse(
            config.as_bytes().to_vec(),
            "application/json; charset=utf-8",
            flags.clone(),
        )
        .unwrap();
        assert_eq!(direct.document, config);
        assert!(direct.parsed_json && direct.flatten_errors && !direct.check_hash);

        let yaml =
            ConfigRequest::parse(config.as_bytes().to_vec(), "application/yaml", flags).unwrap();
        assert!(!yaml.parsed_json && yaml.flatten_errors && yaml.check_hash);

        let envelope = json!({"config": config, "check_hash": 1, "flatten_errors": true});
        let envelope = ConfigRequest::parse(
            envelope.to_string().into_bytes(),
            "application/json",
            Default::default(),
        )
        .unwrap();
        assert_eq!(envelope.document, config);
        assert!(!envelope.parsed_json && envelope.flatten_errors && envelope.check_hash);
    }

    #[test]
    fn flattens_nested_entities_without_losing_document_errors() {
        let document = r#"
_format_version: '3.0'
unknown: true
services:
  - id: 4e3cb785-a8d0-5866-aa05-117f7c64f24d
    routes:
      - name: route
        tags: [k8s-kind:Ingress]
        plugins:
          - name: cors
            tags: [k8s-name:fixture]
"#;
        let errors = [
            ConfigError {
                path: "unknown".into(),
                message: "unknown field".into(),
            },
            ConfigError {
                path: r#"services[0].routes[0].plugins[0].config["some.field"][1]"#.into(),
                message: "bad value".into(),
            },
        ];
        let response = rejected(&errors, Some(document), &Default::default());
        let body: Value = serde_json::from_slice(response.body()).unwrap();
        assert_eq!(body["fields"], json!({"unknown": "unknown field"}));
        assert_eq!(
            body["flattened_errors"],
            json!([{
                "entity_type": "plugin",
                "entity_name": "cors",
                "entity_tags": ["k8s-name:fixture"],
                "entity": {"name": "cors", "tags": ["k8s-name:fixture"]},
                "errors": [{"type":"field","field":"config.some.field.2","message":"bad value"}],
            }])
        );
        let response = rejected(&errors, Some("{broken"), &Default::default());
        let body: Value = serde_json::from_slice(response.body()).unwrap();
        assert!(body.get("flattened_errors").is_none());
    }
}
