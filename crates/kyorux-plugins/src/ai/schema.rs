use std::time::Duration;

use http::{HeaderName, HeaderValue, uri::Authority};
use kyorux_pdk::{
    ConfigError,
    client::{ClientConfig, HttpClient, HttpProxy},
    schema::{ConfigReader, ERR_REQUIRED},
};
use serde_json::{Map, Value};

pub(super) fn present(value: &Value) -> Option<&Value> {
    (!value.is_null()).then_some(value)
}

pub(super) fn nonempty(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Array(values) => !values.is_empty(),
        Value::Object(values) => !values.is_empty(),
        Value::String(value) => !value.is_empty(),
        _ => true,
    }
}

pub(super) fn string(
    reader: &mut ConfigReader<'_>,
    field: &'static str,
    required: bool,
) -> Option<String> {
    let value = reader.opt_string(field);
    if value.as_ref().is_some_and(String::is_empty) {
        reader.error(field, "length must be at least 1");
    } else if required && reader.value(field).and_then(present).is_none() {
        reader.error(field, ERR_REQUIRED);
    }
    value
}

pub(super) fn choice(
    reader: &mut ConfigReader<'_>,
    field: &'static str,
    values: &[&str],
    default: Option<&str>,
) -> Option<String> {
    let value = reader.opt_string(field);
    if value.as_deref().is_some_and(|s| !values.contains(&s)) {
        reader.error(field, format!("expected one of: {}", values.join(", ")));
    }
    value.or_else(|| default.map(str::to_owned))
}

pub(super) fn integer(reader: &mut ConfigReader<'_>, field: &'static str) -> Option<i64> {
    let value = reader.value(field).and_then(present)?;
    let result = value.as_i64().or_else(|| {
        let n = value.as_f64()?;
        (n.fract() == 0.0 && n >= i64::MIN as f64 && n < i64::MAX as f64).then_some(n as i64)
    });
    if result.is_none() {
        reader.error(field, "expected an integer");
    }
    result
}

pub(super) fn limit(reader: &mut ConfigReader<'_>) -> i64 {
    let limit = integer(reader, "max_request_body_size").unwrap_or(8192);
    if limit <= 0 {
        reader.error("max_request_body_size", "value must be greater than 0");
    }
    limit
}

pub(super) fn record<T>(
    reader: &mut ConfigReader<'_>,
    field: &'static str,
    required: bool,
    parse: impl FnOnce(&mut ConfigReader<'_>, &Value) -> T,
) -> Option<T> {
    let value = reader.value(field).and_then(present);
    if required && value.is_none() {
        reader.error(field, ERR_REQUIRED);
    }
    value.map(|v| subrecord(reader, field, v, parse))
}

pub(super) fn subrecord<T>(
    reader: &mut ConfigReader<'_>,
    field: &str,
    value: &Value,
    parse: impl FnOnce(&mut ConfigReader<'_>, &Value) -> T,
) -> T {
    let mut child = ConfigReader::new(value);
    let result = parse(&mut child, value);
    if let Err(errors) = child.finish() {
        for error in errors {
            let path = error.path.strip_prefix("config.").unwrap_or_default();
            if path.is_empty() {
                reader.error(field, error.message);
            } else {
                reader.error(&format!("{field}.{path}"), error.message);
            }
        }
    }
    result
}

pub(super) fn mutually_required(
    reader: &mut ConfigReader<'_>,
    raw: &Value,
    fields: &[&str],
    prefix: &str,
) {
    if fields.iter().any(|field| nonempty(&raw[*field]))
        && fields.iter().any(|field| !nonempty(&raw[*field]))
    {
        let names = fields
            .iter()
            .map(|field| format!("'{prefix}{field}'"))
            .collect::<Vec<_>>()
            .join(", ");
        reader.error(
            "",
            format!("all or none of these fields must be set: {names}"),
        );
    }
}

pub(super) const FORMATS: &[&str] = &["openai", "bedrock", "gemini"];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Route {
    Chat,
    Completions,
    Preserve,
}

impl Route {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Chat => "llm/v1/chat",
            Self::Completions => "llm/v1/completions",
            Self::Preserve => "preserve",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Provider {
    OpenAi,
    Azure,
    Anthropic,
    Cohere,
    Mistral,
    Llama2,
    Gemini,
    Bedrock,
    HuggingFace,
}

impl Provider {
    const ALL: [Self; 9] = [
        Self::OpenAi,
        Self::Azure,
        Self::Anthropic,
        Self::Cohere,
        Self::Mistral,
        Self::Llama2,
        Self::Gemini,
        Self::Bedrock,
        Self::HuggingFace,
    ];

    pub(super) fn name(self) -> &'static str {
        match self {
            Self::OpenAi => "openai",
            Self::Azure => "azure",
            Self::Anthropic => "anthropic",
            Self::Cohere => "cohere",
            Self::Mistral => "mistral",
            Self::Llama2 => "llama2",
            Self::Gemini => "gemini",
            Self::Bedrock => "bedrock",
            Self::HuggingFace => "huggingface",
        }
    }
}

#[derive(Clone)]
pub(super) struct Model {
    pub(super) provider: Provider,
    pub(super) name: Option<String>,
    pub(super) options: Value,
}

impl Default for Model {
    fn default() -> Self {
        Self {
            provider: Provider::OpenAi,
            name: None,
            options: Value::Object(Map::new()),
        }
    }
}

#[derive(Default)]
pub(super) struct Auth {
    pub(super) header: Option<(HeaderName, HeaderValue)>,
    pub(super) parameter: Option<(String, String, String)>,
    pub(super) allow_override: bool,
    pub(super) gcp_use_service_account: bool,
    pub(super) gcp_service_account_json: Option<String>,
    pub(super) aws_access_key_id: Option<String>,
    pub(super) aws_secret_access_key: Option<String>,
}

pub(super) struct Llm {
    pub(super) route: Route,
    pub(super) model: Model,
    pub(super) auth: Auth,
    pub(super) log_statistics: bool,
    pub(super) log_payloads: bool,
}

impl Llm {
    pub(super) fn parse(reader: &mut ConfigReader<'_>, raw: &Value) -> Self {
        let route = choice(
            reader,
            "route_type",
            &["llm/v1/chat", "llm/v1/completions", "preserve"],
            None,
        );
        let route = match route.as_deref() {
            Some("llm/v1/completions") => Route::Completions,
            Some("preserve") => Route::Preserve,
            Some(_) => Route::Chat,
            None => {
                if reader.value("route_type").and_then(present).is_none() {
                    reader.error("route_type", ERR_REQUIRED);
                }
                Route::Chat
            }
        };
        let model = record(reader, "model", true, model).unwrap_or_default();
        let auth = record(reader, "auth", false, auth).unwrap_or_default();
        if matches!(model.provider, Provider::Bedrock | Provider::Gemini)
            && (raw["auth"].is_null() || auth.allow_override)
        {
            reader.error("auth.allow_override", "value must be false");
            reader.error(
                "",
                "bedrock and gemini only support auth.allow_override = false",
            );
        }
        let (log_statistics, log_payloads) = record(reader, "logging", false, |r, _| {
            (
                r.bool("log_statistics", Some(false)).unwrap_or_default(),
                r.bool("log_payloads", Some(false)).unwrap_or_default(),
            )
        })
        .unwrap_or_default();
        if log_statistics && model.provider == Provider::Anthropic && route == Route::Completions {
            reader.error(
                "",
                "anthropic does not support statistics when route_type is llm/v1/completions",
            );
        }
        Self {
            route,
            model,
            auth,
            log_statistics,
            log_payloads,
        }
    }
}

fn auth(reader: &mut ConfigReader<'_>, raw: &Value) -> Auth {
    mutually_required(reader, raw, &["header_name", "header_value"], "auth.");
    mutually_required(
        reader,
        raw,
        &["param_name", "param_value", "param_location"],
        "auth.",
    );
    let name = referenceable(reader, "header_name").and_then(|name| {
        HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| reader.error("header_name", "invalid header name"))
            .ok()
    });
    let value = referenceable(reader, "header_value").and_then(|value| {
        let mut value = HeaderValue::from_str(&value)
            .map_err(|_| reader.error("header_value", "invalid header value"))
            .ok()?;
        value.set_sensitive(true);
        Some(value)
    });
    let param_name = referenceable(reader, "param_name");
    let param_value = referenceable(reader, "param_value");
    let location = choice(reader, "param_location", &["query", "body"], None);
    Auth {
        header: name.zip(value),
        parameter: param_name
            .zip(param_value)
            .zip(location)
            .map(|((n, v), p)| (n, v, p)),
        allow_override: reader
            .bool("allow_override", Some(false))
            .unwrap_or_default(),
        gcp_use_service_account: reader
            .bool("gcp_use_service_account", Some(false))
            .unwrap_or_default(),
        gcp_service_account_json: referenceable(reader, "gcp_service_account_json"),
        aws_access_key_id: referenceable(reader, "aws_access_key_id"),
        aws_secret_access_key: referenceable(reader, "aws_secret_access_key"),
    }
}

fn referenceable(reader: &mut ConfigReader<'_>, field: &'static str) -> Option<String> {
    let raw = string(reader, field, false)?;
    reader.resolve_reference(field, raw)
}

fn model(reader: &mut ConfigReader<'_>, _: &Value) -> Model {
    let names = Provider::ALL.map(Provider::name);
    let provider = choice(reader, "provider", &names, None);
    if reader.value("provider").and_then(present).is_none() {
        reader.error("provider", ERR_REQUIRED);
    }
    let provider = Provider::ALL
        .into_iter()
        .find(|p| Some(p.name()) == provider.as_deref())
        .unwrap_or(Provider::OpenAi);
    let name = string(reader, "name", false);
    let options = record(reader, "options", false, options)
        .unwrap_or_else(|| serde_json::json!({"azure_api_version": "2023-05-15"}));
    let required = match provider {
        Provider::Llama2 => &["llama2_format", "upstream_url"][..],
        Provider::Mistral => &["mistral_format"],
        Provider::Anthropic => &["anthropic_version"],
        Provider::Azure => &["azure_instance", "azure_deployment_id"],
        _ => &[],
    };
    for &field in required {
        if !nonempty(&options[field]) {
            let target = if field == "upstream_url" {
                "self-hosted providers/models".to_owned()
            } else {
                format!("{} provider", provider.name())
            };
            reader.error("", format!("must set 'model.options.{field}' for {target}"));
        }
    }
    Model {
        provider,
        name,
        options,
    }
}

fn options(reader: &mut ConfigReader<'_>, raw: &Value) -> Value {
    for field in [
        "anthropic_version",
        "azure_instance",
        "azure_api_version",
        "azure_deployment_id",
        "upstream_path",
    ] {
        string(reader, field, false);
    }
    if let Some(url) = string(reader, "upstream_url", false)
        && url::Url::parse(&url)
            .ok()
            .is_none_or(|url| url.host_str().is_none())
    {
        reader.error("upstream_url", "invalid url");
    }
    choice(reader, "llama2_format", &["raw", "openai", "ollama"], None);
    choice(reader, "mistral_format", &["openai", "ollama"], None);
    integer(reader, "max_tokens");
    if integer(reader, "top_k").is_some_and(|n| !(0..=500).contains(&n)) {
        reader.error("top_k", "value should be between 0 and 500");
    }
    for (field, max) in [("temperature", 5.0), ("top_p", 1.0)] {
        if reader
            .opt_number(field)
            .is_some_and(|n| !(0.0..=max).contains(&n))
        {
            reader.error(field, format!("value should be between 0 and {max}"));
        }
    }
    for field in ["input_cost", "output_cost"] {
        if reader.opt_number(field).is_some_and(|n| n <= 0.0) {
            reader.error(field, "value must be greater than 0");
        }
    }
    record(reader, "bedrock", false, |r, _| {
        string(r, "aws_region", false)
    });
    record(reader, "gemini", false, |r, v| {
        let fields = ["api_endpoint", "project_id", "location_id"];
        for field in fields {
            string(r, field, false);
        }
        mutually_required(r, v, &fields, "");
    });
    record(reader, "huggingface", false, |r, _| {
        r.bool("use_cache", None);
        r.bool("wait_for_model", None);
    });
    let mut options = raw.as_object().cloned().unwrap_or_default();
    options.retain(|_, v| !v.is_null());
    options
        .entry("azure_api_version")
        .or_insert_with(|| Value::from("2023-05-15"));
    Value::Object(options)
}

pub(super) fn client(timeout: u64, verify: bool) -> Result<HttpClient, Vec<ConfigError>> {
    let timeout = Duration::from_millis(timeout);
    HttpClient::new_with_dns(ClientConfig {
        timeout,
        connect_timeout: timeout,
        max_response_bytes: 100 * 1024 * 1024,
        verify,
        ..ClientConfig::default()
    })
    .map_err(|_| {
        vec![ConfigError::new(
            "config",
            "cannot initialize AI HTTP client",
        )]
    })
}

pub(super) fn proxy(
    reader: &mut ConfigReader<'_>,
    raw: &Value,
    host: &'static str,
    port: &'static str,
) -> Option<HttpProxy> {
    mutually_required(reader, raw, &[host, port], "config.");
    let hostname = string(reader, host, false);
    let number = integer(reader, port).and_then(|n| {
        u16::try_from(n).ok().filter(|n| *n > 0).or_else(|| {
            reader.error(port, "value should be between 1 and 65535");
            None
        })
    });
    let authority = format!("{}:{}", hostname?, number?)
        .parse::<Authority>()
        .map_err(|_| reader.error(host, "invalid host"))
        .ok()?;
    Some(HttpProxy {
        authority,
        authorization: None,
    })
}
