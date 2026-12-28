use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, StatusCode, Uri, uri::Authority};
use kyorux_pdk::{
    ConfigError, Flow, HttpCtx, InstrumentedPhases, LocalResponse, PdkResult, PluginFactory,
    PluginInstance, PluginScope, body::CLIENT_MAX_BODY_SIZE, client::HttpClient,
    schema::ConfigReader,
};
use serde_json::Value;

use crate::{FunctionResponse, KONG_VERSION, serverless};

pub struct AzureFunctionsFactory;

impl PluginFactory for AzureFunctionsFactory {
    fn name(&self) -> &'static str {
        "azure-functions"
    }

    fn priority(&self) -> i32 {
        749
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
        let timeout = serverless::milliseconds(&mut reader, "timeout", 600_000);
        let keepalive = serverless::milliseconds(&mut reader, "keepalive", 60_000);
        let https = reader.bool("https", Some(true)).unwrap();
        let verify = reader.bool("https_verify", Some(false)).unwrap();
        let app = serverless::string(&mut reader, "appname", None, true, false);
        let domain = serverless::string(
            &mut reader,
            "hostdomain",
            Some("azurewebsites.net"),
            true,
            false,
        );
        let prefix = serverless::string(&mut reader, "routeprefix", Some("api"), false, false);
        let name = serverless::string(&mut reader, "functionname", None, true, false);
        let apikey = auth_header(&mut reader, "apikey");
        let clientid = auth_header(&mut reader, "clientid");
        reader.finish()?;
        let scheme = if https { "https" } else { "http" };
        let host = format!("{}.{}", app.unwrap(), domain.unwrap());
        let Some(authority) = host.parse::<Authority>().ok().filter(|a| {
            !a.as_str().contains('@')
                && !a.host().is_empty()
                && (a.as_str() == a.host() || a.port_u16().is_some_and(|p| p > 0))
        }) else {
            return Err(vec![ConfigError::new(
                "config.hostdomain",
                "invalid function authority",
            )]);
        };
        let prefix = prefix.as_deref().unwrap_or("").trim_matches('/');
        let name = name.as_deref().unwrap_or("").trim_matches('/');
        let path = if prefix.is_empty() {
            format!("/{name}")
        } else {
            format!("/{prefix}/{name}")
        };
        let endpoint = format!("{scheme}://{authority}{path}")
            .parse::<Uri>()
            .map_err(|_| {
                vec![ConfigError::new(
                    "config.functionname",
                    "invalid function URI",
                )]
            })?;
        let client = serverless::client(timeout, keepalive, verify, CLIENT_MAX_BODY_SIZE)
            .map_err(|e| vec![ConfigError::new("config", e.to_string())])?;
        Ok(Arc::new(AzureFunctions {
            endpoint,
            apikey,
            clientid,
            client,
        }))
    }
}

fn auth_header(reader: &mut ConfigReader<'_>, field: &'static str) -> Option<HeaderValue> {
    let value = serverless::string(reader, field, None, false, true)?;
    match HeaderValue::from_str(&value) {
        Ok(mut value) => {
            value.set_sensitive(true);
            Some(value)
        }
        Err(_) => {
            reader.error(field, "invalid header value");
            None
        }
    }
}

struct AzureFunctions {
    endpoint: Uri,
    apikey: Option<HeaderValue>,
    clientid: Option<HeaderValue>,
    client: HttpClient,
}

impl AzureFunctions {
    async fn invoke(&self, ctx: &HttpCtx, body: Bytes) -> Option<LocalResponse> {
        let mut target = self.endpoint.to_string();
        let mut first = true;
        for (name, value) in ctx.query_arguments() {
            let name = serverless::uri_encode(name.as_bytes());
            let values = value
                .as_array()
                .map_or_else(|| std::slice::from_ref(&value), Vec::as_slice);
            for item in values {
                target.push(if first && self.endpoint.query().is_none() {
                    '?'
                } else {
                    '&'
                });
                first = false;
                target.push_str(&name);
                if let Some(value) = item.as_str() {
                    target.push('=');
                    target.push_str(&serverless::uri_encode(value.as_bytes()));
                }
            }
        }
        let mut request = Request::builder()
            .uri(target)
            .method(ctx.upstream.method.clone())
            .body(body)
            .ok()?;
        let headers = request.headers_mut();
        headers.clone_from(&ctx.upstream.headers);
        strip_forwarding_headers(headers);
        for (name, value) in [
            ("x-functions-key", &self.apikey),
            ("x-functions-clientid", &self.clientid),
        ] {
            if let Some(value) = value {
                headers.insert(name, value.clone());
            } else {
                headers.remove(name);
            }
        }
        self.client
            .request(request)
            .await
            .ok()
            .map(serverless::local)
    }
}

// Ingress already removed the headers that the client named in Connection.
// Applying that list here would drop headers set by the gateway since then.
fn strip_forwarding_headers(headers: &mut HeaderMap) {
    for name in [
        "connection",
        "content-length",
        "expect",
        "host",
        "keep-alive",
        "proxy",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

#[async_trait]
impl PluginInstance for AzureFunctions {
    fn instrumented_phases(&self) -> InstrumentedPhases {
        InstrumentedPhases {
            access: true,
            header_filter: false,
        }
    }

    fn needs_request_body(&self) -> bool {
        true
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        let body = match ctx.get_raw_body(None) {
            Ok(body) => body.clone(),
            Err(error) => {
                return Ok(Flow::Exit(LocalResponse::message(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    &error.to_string(),
                )));
            }
        };
        let response = if let Some(response) = self.invoke(ctx, body).await {
            ctx.shared.insert(FunctionResponse {
                via: true,
                lambda_wait: None,
            });
            response
        } else {
            tracing::error!("Azure Functions invocation failed");
            LocalResponse::message(
                StatusCode::INTERNAL_SERVER_ERROR,
                "An unexpected error occurred",
            )
        };
        Ok(Flow::Exit(response))
    }
}

#[cfg(test)]
mod tests {
    use kyorux_pdk::{MemoryStore, RequestInfo, SharedDicts, body::CLIENT_BODY_BUFFER_SIZE};
    use serde_json::json;

    use super::*;

    #[test]
    fn strips_downstream_framing_and_connection_headers() {
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("host", "gateway.test"),
            ("connection", "keep-alive, X-Consumer-Username"),
            ("x-consumer-username", "gateway"),
            ("keep-alive", "timeout=10"),
            ("proxy-connection", "keep-alive"),
            ("proxy-authorization", "Basic fixture"),
            ("te", "trailers"),
            ("trailer", "x-checksum"),
            ("upgrade", "websocket"),
            ("expect", "100-continue"),
            ("content-length", "25"),
            ("transfer-encoding", "chunked"),
            ("x-example", "one"),
            ("x-example", "two"),
        ] {
            headers.append(name, HeaderValue::from_static(value));
        }
        strip_forwarding_headers(&mut headers);
        assert_eq!(headers.len(), 3);
        assert_eq!(headers["x-consumer-username"], "gateway");
        assert!(headers.get_all("x-example").iter().eq(["one", "two"]));
    }

    #[tokio::test]
    async fn rejects_a_body_that_does_not_fit_the_buffer() {
        let plugin = AzureFunctionsFactory
            .build(
                &json!({"appname": "127", "hostdomain": "0.0.1:1",
                        "functionname": "test", "https": false, "timeout": 100}),
                PluginScope::default(),
            )
            .unwrap();
        let mut ctx = HttpCtx::new(
            RequestInfo {
                method: http::Method::POST,
                scheme: "http".into(),
                host: "gateway.test".into(),
                path: "/".into(),
                raw_query: None,
                headers: HeaderMap::new(),
                client_ip: "127.0.0.1".parse().unwrap(),
            },
            Arc::new(MemoryStore::default()),
            Arc::new(SharedDicts::new()),
        );
        ctx.upstream
            .load_body(Bytes::from(vec![b'x'; CLIENT_BODY_BUFFER_SIZE + 1]));
        let Flow::Exit(response) = plugin.access(&mut ctx).await.unwrap() else {
            panic!("expected a local response");
        };
        assert_eq!(response.status, StatusCode::PAYLOAD_TOO_LARGE);
    }
}
