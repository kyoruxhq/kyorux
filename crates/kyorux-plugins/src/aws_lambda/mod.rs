pub(crate) mod credentials;
mod payload;
pub(crate) mod signing;

use std::{sync::Arc, time::Instant};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http::{Request, Response, StatusCode, Uri, header};
use kyorux_pdk::{
    ConfigError, Flow, HttpCtx, InstrumentedPhases, LocalResponse, PdkError, PdkResult,
    PluginFactory, PluginInstance, PluginScope,
    client::{HttpClient, HttpProxy},
    schema::ConfigReader,
};
use percent_encoding::percent_decode_str;
use serde_json::{Value, json};
use time::OffsetDateTime;
use url::Url;

use crate::{FunctionResponse, KONG_VERSION, serverless};
use credentials::{Chain, Credentials, Role};
use payload::Payload;

pub const NAME: &str = "aws-lambda";

pub struct AwsLambdaFactory;

impl PluginFactory for AwsLambdaFactory {
    fn name(&self) -> &'static str {
        NAME
    }

    fn priority(&self) -> i32 {
        750
    }

    fn version(&self) -> &'static str {
        KONG_VERSION
    }

    fn build(
        &self,
        config: &Value,
        _scope: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        let mut reader = ConfigReader::new(config);
        let timeout = serverless::milliseconds(&mut reader, "timeout", 60_000);
        let keepalive = serverless::milliseconds(&mut reader, "keepalive", 60_000);
        let key = serverless::string(&mut reader, "aws_key", None, false, true);
        let secret = serverless::string(&mut reader, "aws_secret", None, false, true);
        if key.is_some() != secret.is_some() {
            reader.error(
                "",
                "all or none of these fields must be set: 'config.aws_key', 'config.aws_secret'",
            );
        }
        let role = serverless::string(&mut reader, "aws_assume_role_arn", None, false, true);
        let session_name = serverless::string(
            &mut reader,
            "aws_role_session_name",
            Some("kong"),
            false,
            false,
        )
        .unwrap_or_default();
        let sts_endpoint = endpoint(&mut reader, "aws_sts_endpoint_url");
        let region = host(&mut reader, "aws_region")
            .or_else(|| std::env::var("AWS_REGION").ok())
            .or_else(|| std::env::var("AWS_DEFAULT_REGION").ok());
        let host = host(&mut reader, "host");
        let port = integer(&mut reader, "port", 0, 65_535).unwrap_or(443);
        let https = !flag(&mut reader, "disable_https", false);
        let verify = flag(&mut reader, "ssl_verify", true);
        let function = serverless::string(&mut reader, "function_name", None, false, false);
        let qualifier = serverless::string(&mut reader, "qualifier", None, false, false);
        let invocation_type = choice(
            &mut reader,
            "invocation_type",
            &["RequestResponse", "Event", "DryRun"],
        );
        let log_type = choice(&mut reader, "log_type", &["Tail", "None"]);
        let proxy_integration = flag(&mut reader, "is_proxy_integration", false);
        let unhandled_status = integer(&mut reader, "unhandled_status", 100, 999)
            .and_then(|code| StatusCode::from_u16(code).ok());
        let proxy = proxy(&mut reader);
        let imdsv2 = choice(&mut reader, "aws_imds_protocol_version", &["v1", "v2"]) == "v2";
        let legacy_arrays =
            choice(&mut reader, "empty_arrays_mode", &["legacy", "correct"]) == "legacy";
        let payload = Payload {
            method: flag(&mut reader, "forward_request_method", false),
            uri: flag(&mut reader, "forward_request_uri", false),
            headers: flag(&mut reader, "forward_request_headers", false),
            body: flag(&mut reader, "forward_request_body", false),
            gateway: flag(&mut reader, "awsgateway_compatible", false),
            skip_large: flag(&mut reader, "skip_large_bodies", true),
            base64: flag(&mut reader, "base64_encode_body", true),
        };
        reader.finish()?;
        let client_error =
            |e: kyorux_pdk::client::ClientError| vec![ConfigError::new("config", e.to_string())];
        let client = serverless::client(timeout, keepalive, verify, 8 * 1024 * 1024)
            .map_err(client_error)?;
        let credentials = Chain::new(
            key.zip(secret)
                .map(|(key, secret)| Credentials::new(key, secret, None)),
            role.map(|arn| Role { arn, session_name }),
            sts_endpoint,
            imdsv2,
            kyorux_pdk::client::ClientConfig {
                timeout,
                connect_timeout: timeout,
                keepalive,
                ..Default::default()
            },
        )
        .map_err(client_error)?;
        Ok(Arc::new(AwsLambda {
            region,
            host,
            port,
            https,
            function,
            qualifier,
            invocation_type,
            log_type,
            proxy_integration,
            unhandled_status,
            proxy,
            legacy_arrays,
            payload,
            client,
            credentials,
        }))
    }
}

fn flag(reader: &mut ConfigReader<'_>, name: &'static str, default: bool) -> bool {
    reader.bool(name, Some(default)).unwrap()
}

fn choice(
    reader: &mut ConfigReader<'_>,
    field: &'static str,
    choices: &[&'static str],
) -> &'static str {
    if let Some(value) = reader.opt_string(field) {
        if let Some(&value) = choices.iter().find(|&&v| v == value) {
            return value;
        }
        reader.error(field, format!("expected one of: {}", choices.join(", ")));
    }
    choices[0]
}

fn integer(reader: &mut ConfigReader<'_>, field: &'static str, min: u16, max: u16) -> Option<u16> {
    let value = reader.value(field).filter(|v| !v.is_null())?;
    match value.as_f64() {
        Some(n) if n.fract() == 0.0 => {
            if n >= f64::from(min) && n <= f64::from(max) {
                return Some(n as u16);
            }
            reader.error(field, format!("value should be between {min} and {max}"));
        }
        _ => reader.error(field, "expected an integer"),
    }
    None
}

fn host(reader: &mut ConfigReader<'_>, field: &'static str) -> Option<String> {
    let host = serverless::string(reader, field, None, false, false)?;
    if !host.is_empty() && !kyorux_config::valid_plugin_host(&host) {
        let has_port = if host.starts_with('[') {
            host.split_once(']').is_some_and(|(host, tail)| {
                tail.starts_with(':') && kyorux_config::valid_plugin_host(&format!("{host}]"))
            })
        } else {
            host.matches(':').count() == 1
                && host
                    .split_once(':')
                    .is_some_and(|(host, _)| kyorux_config::valid_plugin_host(host))
        };
        reader.error(
            field,
            if has_port {
                "must not have a port".into()
            } else {
                format!("invalid value: {host}")
            },
        );
    }
    Some(host)
}

fn url(reader: &mut ConfigReader<'_>, field: &'static str) -> Option<Url> {
    let value = serverless::string(reader, field, None, false, false)?;
    if value.is_empty() {
        return None;
    }
    if value.starts_with("//") {
        reader.error(field, "missing scheme in url");
        return None;
    }
    let parsed = value
        .split_once("://")
        .filter(|(_, rest)| !rest.starts_with(['/', '?', '#']) && !rest.is_empty())
        .and_then(|_| Url::parse(&value).ok())
        .filter(|url| url.has_host());
    if parsed.is_none() {
        reader.error(field, "missing host in url");
    }
    parsed
}

fn endpoint(reader: &mut ConfigReader<'_>, field: &'static str) -> Option<Uri> {
    let value = url(reader, field)?;
    if !matches!(value.scheme(), "http" | "https")
        || !value.username().is_empty()
        || value.password().is_some()
        || value.fragment().is_some()
    {
        reader.error(
            field,
            "expected an HTTP or HTTPS endpoint URL without userinfo or a fragment",
        );
        return None;
    }
    let uri = value.as_str().parse().ok();
    if uri.is_none() {
        reader.error(field, "invalid endpoint URL");
    }
    uri
}

fn proxy(reader: &mut ConfigReader<'_>) -> Option<HttpProxy> {
    let url = url(reader, "proxy_url")?;
    if url.scheme() != "http" {
        reader.error("proxy_url", "proxy_url scheme must be http");
        return None;
    }
    // Resty's connector uses the proxy URL's authority for both forwarding and CONNECT.
    let authority = match url[url::Position::BeforeHost..url::Position::AfterPort].parse() {
        Ok(authority) if url.port() != Some(0) => authority,
        _ => {
            reader.error("proxy_url", "invalid proxy authority");
            return None;
        }
    };
    let authorization = if url.username().is_empty() && url.password().is_none() {
        None
    } else {
        let userinfo = format!("{}:{}", url.username(), url.password().unwrap_or(""));
        let userinfo = percent_decode_str(&userinfo).collect::<Vec<_>>();
        signing::sensitive(&format!("Basic {}", STANDARD.encode(userinfo)))
    };
    Some(HttpProxy {
        authority,
        authorization,
    })
}

struct AwsLambda {
    region: Option<String>,
    host: Option<String>,
    port: u16,
    https: bool,
    function: Option<String>,
    qualifier: Option<String>,
    invocation_type: &'static str,
    log_type: &'static str,
    proxy_integration: bool,
    unhandled_status: Option<StatusCode>,
    proxy: Option<HttpProxy>,
    legacy_arrays: bool,
    payload: Payload,
    client: HttpClient,
    credentials: Chain,
}

impl AwsLambda {
    async fn invoke(&self, ctx: &HttpCtx) -> PdkResult<Response<Bytes>> {
        let region = self
            .region
            .as_deref()
            .filter(|x| !x.is_empty())
            .ok_or_else(|| PdkError::Internal("no region specified".into()))?;
        let name = self
            .function
            .as_deref()
            .ok_or_else(|| PdkError::Internal("no function_name specified".into()))?;
        let target = self.target(region, name);
        let body = self.payload.build(ctx).await;
        let mut request = Request::post(target)
            .header("x-amz-invocation-type", self.invocation_type)
            .header("x-amz-log-type", self.log_type)
            .header(header::CONTENT_LENGTH, body.len())
            .body(body)
            .map_err(|_| PdkError::Internal("invalid Lambda invocation target".into()))?;
        let credentials = self
            .credentials
            .get(region, self.proxy.as_ref())
            .await
            .ok_or_else(|| PdkError::Internal("AWS credentials unavailable".into()))?;
        signing::sign(
            &mut request,
            &credentials,
            region,
            "lambda",
            OffsetDateTime::now_utc(),
        )
        .ok_or_else(|| PdkError::Internal("could not sign Lambda invocation".into()))?;
        let response = self
            .client
            .request_with_proxy(request, self.proxy.as_ref())
            .await
            .map_err(|e| PdkError::Internal(format!("Lambda invocation failed: {e}")))?;
        if response.status().as_u16() >= 400 {
            return Err(PdkError::Internal(
                "Lambda invocation returned an error status".into(),
            ));
        }
        Ok(response)
    }

    fn target(&self, region: &str, name: &str) -> String {
        let scheme = if self.https { "https" } else { "http" };
        let default_port = if self.https { 443 } else { 80 };
        let host = self
            .host
            .clone()
            .unwrap_or_else(|| format!("lambda.{region}.amazonaws.com"));
        let mut host = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host
        };
        if self.port != default_port {
            host.push_str(&format!(":{}", self.port));
        }
        let name = name
            .split(':')
            .map(|s| serverless::uri_encode(s.as_bytes()))
            .collect::<Vec<_>>()
            .join(":");
        let mut target = format!("{scheme}://{host}/2015-03-31/functions/{name}/invocations");
        if let Some(qualifier) = &self.qualifier {
            target.push_str("?Qualifier=");
            target.push_str(&serverless::uri_encode(qualifier.as_bytes()));
        }
        target
    }

    fn map_response(&self, mut response: Response<Bytes>) -> PdkResult<(LocalResponse, bool)> {
        let json_content = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                value
                    .to_ascii_lowercase()
                    .split_once("application/")
                    .is_some_and(|(_, rest)| rest.contains("json"))
            });
        let decoded = json_content
            .then(|| serde_json::from_slice::<Value>(response.body()).ok())
            .flatten();
        if self.proxy_integration {
            if let Err(error) = payload::unwrap_proxy(&mut response, decoded) {
                let response = LocalResponse::json(
                    StatusCode::BAD_GATEWAY,
                    &json!({
                        "message": "Bad Gateway",
                        "error": format!("could not JSON decode Lambda function response: {error}"),
                    }),
                );
                return Ok((response, false));
            }
        } else {
            if let Some(status) = self.unhandled_status
                && response
                    .headers()
                    .get("x-amz-function-error")
                    .is_some_and(|h| h == "Unhandled")
            {
                *response.status_mut() = status;
            }
            if let Some(mut value) = decoded {
                match &mut value {
                    Value::Array(_) | Value::Object(_) => {
                        if self.legacy_arrays {
                            payload::legacy_arrays(&mut value);
                        }
                        *response.body_mut() = Bytes::from(value.to_string());
                    }
                    Value::String(value) => {
                        *response.body_mut() = Bytes::from(std::mem::take(value))
                    }
                    // cjson false is left as raw content by lua-resty-aws.
                    Value::Bool(false) => {}
                    _ => {
                        return Err(PdkError::Internal(
                            "invalid Lambda response body type".into(),
                        ));
                    }
                }
            }
        }
        if response.status().as_u16() > 599 {
            return Err(PdkError::Internal("invalid Lambda response status".into()));
        }
        Ok((serverless::local(response), true))
    }
}

#[async_trait]
impl PluginInstance for AwsLambda {
    fn instrumented_phases(&self) -> InstrumentedPhases {
        InstrumentedPhases {
            access: true,
            header_filter: false,
        }
    }

    fn needs_request_body(&self) -> bool {
        self.payload.needs_body()
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        let start = Instant::now();
        let response = self
            .invoke(ctx)
            .await
            .and_then(|res| self.map_response(res));
        ctx.shared.insert(FunctionResponse {
            via: response.as_ref().is_ok_and(|(_, via)| *via),
            lambda_wait: Some(start.elapsed()),
        });
        Ok(Flow::Exit(response?.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn proxy_accepts_full_http_url_and_uses_its_authority() {
        let config = json!({"proxy_url": "http://proxy.example:8080/path?option=value#fragment"});
        let mut reader = ConfigReader::new(&config);
        assert_eq!(
            proxy(&mut reader).unwrap().authority.as_str(),
            "proxy.example:8080"
        );
        reader.finish().unwrap();
    }
}
