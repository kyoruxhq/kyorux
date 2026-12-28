use std::io::{Read, Write};

use bytes::Bytes;
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use http::{HeaderMap, HeaderValue, Request, Uri, header};
use kyorux_pdk::{HttpCtx, body::arguments};
use serde_json::Value;

use crate::serverless::uri_encode;

use super::{
    cloud::Identity,
    schema::{Auth, Model, Provider, Route},
};

pub(super) fn resolve_model(model: &Model, ctx: &HttpCtx) -> Result<Model, String> {
    fn resolve(value: &mut Value, field: &str, ctx: &HttpCtx) -> Result<(), String> {
        match value {
            Value::String(s) => {
                if let Some(start) = s.find("$(")
                    && let Some(len) = s[start + 2..].find(')')
                {
                    if matches!(field, "azure_instance" | "aws_region" | "api_endpoint") {
                        return Err(format!("client templates are not allowed in {field}"));
                    }
                    if field == "upstream_url" {
                        // Require an explicit, static authority before the path or query.
                        let static_authority = s.split_once("://").is_some_and(|(scheme, rest)| {
                            let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
                            (scheme.eq_ignore_ascii_case("https")
                                || scheme.eq_ignore_ascii_case("http"))
                                && start >= scheme.len() + 3 + authority.len()
                                && authority.parse::<http::uri::Authority>().is_ok()
                        });
                        if !static_authority {
                            return Err(
                                "client templates require a fixed upstream_url authority".into()
                            );
                        }
                    }
                    let end = start + 2 + len;
                    let expression = &s[start + 2..end];
                    let (source, key) = expression
                        .split_once('.')
                        .filter(|(_, key)| !key.contains('.'))
                        .ok_or_else(|| format!("cannot parse expression for field '{s}'"))?;
                    let resolved = match source {
                        "uri_captures" => ctx.uri_captures.get(key).cloned(),
                        "headers" => ctx.request.get_header(key).map(str::to_owned),
                        "query_params" => ctx.request.get_query_arg(key),
                        _ => return Err(format!("source '{source}' is not supported")),
                    }
                    .ok_or_else(|| format!("{source} key {key} was not provided"))?;
                    let resolved = match field {
                        "upstream_url" | "azure_deployment_id" | "project_id" | "location_id" => {
                            uri_encode(resolved.as_bytes())
                        }
                        "upstream_path" => resolved
                            .split('/')
                            .map(|segment| uri_encode(segment.as_bytes()))
                            .collect::<Vec<_>>()
                            .join("/"),
                        _ => resolved,
                    };
                    s.replace_range(start..=end, &resolved);
                    if field == "upstream_path" && !s.starts_with('/') {
                        return Err("templated upstream_path must begin with '/'".into());
                    }
                }
            }
            Value::Object(object) => {
                for (field, value) in object {
                    resolve(value, field, ctx)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    let mut model = model.clone();
    if let Some(name) = model.name.take() {
        let mut value = Value::from(name);
        resolve(&mut value, "name", ctx)?;
        model.name = value.as_str().map(str::to_owned);
    }
    resolve(&mut model.options, "options", ctx)?;
    Ok(model)
}

pub(super) fn endpoint(
    model: &Model,
    route: Route,
    stream: bool,
    identity: &Identity,
    incoming_path: Option<&str>,
) -> Option<url::Url> {
    let options = &model.options;
    let override_url = options["upstream_url"].as_str();
    let override_path = options["upstream_path"].as_str();
    let name = model.name.as_deref().unwrap_or_default();
    let provider = model.provider;
    let default_path = match (provider, route) {
        (Provider::OpenAi | Provider::Mistral, Route::Chat) => "/v1/chat/completions",
        (Provider::OpenAi, Route::Completions) => "/v1/completions",
        (Provider::Azure, Route::Chat) => "/chat/completions",
        (Provider::Azure, Route::Completions) => "/completions",
        (Provider::Anthropic, Route::Chat) => "/v1/messages",
        (Provider::Anthropic, Route::Completions) => "/v1/complete",
        (Provider::Cohere, Route::Chat) => "/v1/chat",
        (Provider::Cohere, Route::Completions) => "/v1/generate",
        _ => "/",
    };
    let path = override_path.unwrap_or(default_path);
    let mut url = if let Some(base) = override_url {
        url::Url::parse(base).ok()?
    } else {
        let base = match provider {
            Provider::OpenAi => format!("https://api.openai.com{path}"),
            Provider::Azure => format!(
                "https://{}.openai.azure.com/openai/deployments/{}{path}",
                options["azure_instance"].as_str()?,
                options["azure_deployment_id"].as_str()?,
            ),
            Provider::Anthropic => format!("https://api.anthropic.com{path}"),
            Provider::Cohere => format!("https://api.cohere.com{path}"),
            Provider::Mistral if incoming_path.is_some() => format!("https://api.mistral.ai{path}"),
            Provider::Mistral | Provider::Llama2 => return None,
            Provider::HuggingFace => {
                let mut segments = Vec::new();
                for segment in name.split('/') {
                    if matches!(segment, "" | "." | "..") {
                        return None;
                    }
                    segments.push(uri_encode(segment.as_bytes()));
                }
                format!(
                    "https://api-inference.huggingface.co/models/{}",
                    segments.join("/")
                )
            }
            Provider::Bedrock => {
                let region = identity.region(model)?;
                let op = if stream {
                    "converse-stream"
                } else {
                    "converse"
                };
                format!(
                    "https://bedrock-runtime.{region}.amazonaws.com/model/{}/{op}",
                    uri_encode(name.as_bytes())
                )
            }
            Provider::Gemini => {
                let op = if stream {
                    "streamGenerateContent"
                } else {
                    "generateContent"
                };
                let encoded = uri_encode(name.as_bytes());
                let vertex = &options["gemini"];
                if let Some(host) = vertex["api_endpoint"].as_str() {
                    let project = vertex["project_id"].as_str()?;
                    let location = vertex["location_id"].as_str()?;
                    format!(
                        "https://{host}/v1/projects/{project}/locations/{location}/publishers/google/models/{encoded}:{op}"
                    )
                } else {
                    format!(
                        "https://generativelanguage.googleapis.com/v1beta/models/{encoded}:{op}"
                    )
                }
            }
        };
        url::Url::parse(&base).ok()?
    };
    if provider == Provider::HuggingFace && route != Route::Completions {
        let path = format!("{}/v1/chat/completions", url.path());
        url.set_path(&path);
    } else if matches!(provider, Provider::Gemini | Provider::Bedrock)
        && incoming_path.is_some()
        && let Some(path) = override_path
    {
        url.set_path(path);
    }
    if route == Route::Preserve
        && provider != Provider::HuggingFace
        && let Some(path) = incoming_path.filter(|_| override_path.is_none())
    {
        url.set_path(path);
    }
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    url.set_fragment(None);
    Some(url)
}

pub(super) fn apply_headers(auth: &Auth, model: &Model, headers: &mut HeaderMap, subrequest: bool) {
    if let Some((name, value)) = &auth.header
        && (subrequest
            || !auth.allow_override
            || model.provider == Provider::HuggingFace
            || !headers.contains_key(name))
        && model.provider != Provider::Bedrock
        && !(subrequest && model.provider == Provider::Gemini && auth.gcp_use_service_account)
    {
        headers.insert(name, value.clone());
    }
    if model.provider == Provider::Anthropic
        && let Some(version) = model.options["anthropic_version"]
            .as_str()
            .and_then(|v| v.parse::<HeaderValue>().ok())
    {
        headers.insert("anthropic-version", version);
    }
    if !subrequest {
        let encoding = match model.provider {
            Provider::OpenAi | Provider::Azure | Provider::Bedrock => Some("gzip, identity"),
            Provider::Gemini => Some("identity"),
            _ => None,
        };
        if let Some(encoding) = encoding {
            headers.insert(header::ACCEPT_ENCODING, HeaderValue::from_static(encoding));
        }
    }
}

pub(super) fn query(
    auth: &Auth,
    model: &Model,
    current: Option<&str>,
    has_override_url: bool,
    subrequest: bool,
) -> Option<String> {
    let mut decoded = arguments(current.unwrap_or_default().as_bytes(), 100);
    let args = decoded
        .as_object_mut()
        .expect("query arguments are an object");
    let mut changed = false;
    if model.provider == Provider::Azure
        && (!subrequest || !has_override_url)
        && !args.contains_key("api-version")
        && let Some(value) = model.options["azure_api_version"].as_str()
    {
        args.insert("api-version".into(), Value::from(value));
        changed = true;
    }
    if !subrequest
        && !matches!(model.provider, Provider::Bedrock | Provider::HuggingFace)
        && let Some((name, value, location)) = &auth.parameter
        && location == "query"
        && (!auth.allow_override || !args.contains_key(name))
    {
        args.insert(name.clone(), Value::from(value.as_str()));
        changed = true;
    }
    if !changed {
        return current.map(str::to_owned);
    }
    let mut groups = Vec::new();
    for (name, value) in args {
        let name = uri_encode(name.as_bytes());
        for value in value
            .as_array()
            .map_or(std::slice::from_ref(value), Vec::as_slice)
        {
            if let Some(value) = value.as_str() {
                groups.push(format!("{name}={}", uri_encode(value.as_bytes())));
            } else if value == &Value::Bool(true) {
                groups.push(name.clone());
            }
        }
    }
    Some(groups.join("&"))
}

pub(super) fn body_auth(auth: &Auth, value: &mut Value) {
    if let Some((name, replacement, location)) = &auth.parameter
        && location == "body"
        && value.is_object()
        && (!auth.allow_override || value.get(name).is_none())
    {
        value[name] = Value::from(replacement.as_str());
    }
}

pub(super) fn absolute_uri(
    url: &url::Url,
    target: &str,
    proxy_model: Option<&Model>,
) -> Option<Uri> {
    let host = url.host_str()?;
    let scheme = url.scheme();
    let port = url.port().or_else(|| {
        let model = proxy_model.filter(|_| scheme == "http")?;
        // Url normalizes an explicit :80 away. The Kong drivers default an
        // omitted port to 443 even when overriding the scheme to HTTP.
        let explicit = model.options["upstream_url"]
            .as_str()
            .and_then(|url| url.split_once("://"))
            .and_then(|(_, rest)| rest.split(['/', '?', '#']).next())
            .and_then(|host| host.parse::<http::uri::Authority>().ok())
            .and_then(|host| host.port_u16());
        Some(explicit.unwrap_or(443))
    });
    let uri = match port {
        Some(port) => format!("{scheme}://{host}:{port}{target}"),
        None => format!("{scheme}://{host}{target}"),
    };
    uri.parse().ok()
}

pub(super) fn upstream_request(
    method: http::Method,
    uri: Uri,
    mut headers: HeaderMap,
    body: Bytes,
) -> Request<Bytes> {
    strip_hop_headers(&mut headers);
    let mut request = Request::new(body);
    *request.uri_mut() = uri;
    *request.method_mut() = method;
    *request.headers_mut() = headers;
    request
}

pub(super) fn strip_hop_headers(headers: &mut HeaderMap) {
    let named: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|v| v.trim().to_owned())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "expect",
    ] {
        headers.remove(name);
    }
}

pub(super) fn inflate(bytes: &Bytes) -> Option<Bytes> {
    let mut out = Vec::new();
    GzDecoder::new(bytes.as_ref())
        .take(100 * 1024 * 1024 + 1)
        .read_to_end(&mut out)
        .ok()?;
    (out.len() <= 100 * 1024 * 1024).then(|| Bytes::from(out))
}

pub(super) fn deflate(bytes: &Bytes) -> Option<Bytes> {
    let mut output = GzEncoder::new(Vec::new(), Compression::default());
    output.write_all(bytes).ok()?;
    Some(Bytes::from(output.finish().ok()?))
}
