use std::sync::Arc;

use async_trait::async_trait;
use http::{StatusCode, header};
use kyorux_pdk::{
    ConfigError, Flow, HttpCtx, LocalResponse, PdkResult, PluginFactory, PluginInstance,
    PluginScope,
    schema::{ConfigReader, ERR_REQUIRED},
};
use serde_json::Value;

pub struct RequestSizeLimitingFactory;

struct RequestSizeLimiting {
    allowed_bytes: f64,
    require_content_length: bool,
}

impl PluginFactory for RequestSizeLimitingFactory {
    fn name(&self) -> &'static str {
        "request-size-limiting"
    }

    fn priority(&self) -> i32 {
        951
    }

    fn version(&self) -> &'static str {
        crate::KONG_VERSION
    }

    fn build(
        &self,
        config: &Value,
        _scope: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        let mut r = ConfigReader::new(config);
        let size = match r.value("allowed_payload_size") {
            None | Some(Value::Null) => 128.0,
            Some(value) => match value.as_f64().filter(|n| n.fract() == 0.0) {
                Some(size) => size,
                None => {
                    r.error("allowed_payload_size", "expected an integer");
                    128.0
                }
            },
        };
        let unit = match r.string("size_unit", "megabytes").as_str() {
            "megabytes" => 1_048_576.0,
            "kilobytes" => 1024.0,
            "bytes" => 1.0,
            _ => {
                r.error("size_unit", "expected one of: megabytes, kilobytes, bytes");
                1.0
            }
        };
        let require_content_length = r
            .bool("require_content_length", Some(false))
            .unwrap_or(false);
        for field in ["size_unit", "require_content_length"] {
            if r.value(field).is_some_and(Value::is_null) {
                r.error(field, ERR_REQUIRED);
            }
        }
        r.finish()?;
        Ok(Arc::new(RequestSizeLimiting {
            allowed_bytes: size * unit,
            require_content_length,
        }))
    }
}

impl RequestSizeLimiting {
    fn check(&self, ctx: &HttpCtx, size: f64) -> Option<LocalResponse> {
        (size > self.allowed_bytes).then(|| {
            let expect_continue = ctx
                .request
                .headers
                .get(header::EXPECT)
                .is_some_and(|value| {
                    value
                        .as_bytes()
                        .trim_ascii()
                        .eq_ignore_ascii_case(b"100-continue")
                });
            let status = if expect_continue {
                StatusCode::EXPECTATION_FAILED
            } else {
                StatusCode::PAYLOAD_TOO_LARGE
            };
            LocalResponse::error(status, Some("Request size limit exceeded"))
        })
    }
}

#[async_trait]
impl PluginInstance for RequestSizeLimiting {
    fn instrumented_phases(&self) -> kyorux_pdk::InstrumentedPhases {
        kyorux_pdk::InstrumentedPhases {
            access: true,
            header_filter: false,
        }
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        if let Some(length) = ctx
            .request
            .get_header("content-length")
            .and_then(|v| v.parse::<u64>().ok())
        {
            return Ok(self
                .check(ctx, length as f64)
                .map_or(Flow::Continue, Flow::Exit));
        }
        if self.require_content_length
            && ctx.request.get_header("transfer-encoding") != Some("chunked")
        {
            return Ok(Flow::Exit(LocalResponse::error(
                StatusCode::LENGTH_REQUIRED,
                Some("A valid Content-Length header is required"),
            )));
        }

        ctx.buffer_request_body = true;
        Ok(Flow::Continue)
    }

    fn request_body_filter(&self, ctx: &HttpCtx, bytes_read: usize) -> Option<LocalResponse> {
        self.check(ctx, bytes_read as f64)
    }
}
