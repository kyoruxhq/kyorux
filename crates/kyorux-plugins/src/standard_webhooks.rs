//! Standard Webhooks v1 verification from kong/plugins/standard-webhooks/internal.lua.
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD};
use http::StatusCode;
use kyorux_pdk::schema::{ConfigReader, ERR_REQUIRED};
use kyorux_pdk::{
    ConfigError, Flow, HttpCtx, LocalResponse, PdkResult, PluginFactory, PluginInstance,
    PluginScope,
};
use openssl::hash::MessageDigest;
use serde_json::Value;
use subtle::ConstantTimeEq;

pub struct StandardWebhooksFactory;

impl PluginFactory for StandardWebhooksFactory {
    fn name(&self) -> &'static str {
        "standard-webhooks"
    }
    fn version(&self) -> &'static str {
        crate::KONG_VERSION
    }
    fn priority(&self) -> i32 {
        760
    }
    fn no_consumer(&self) -> bool {
        true
    }

    fn build(
        &self,
        config: &Value,
        _: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        let mut r = ConfigReader::new(config);
        if r.value("secret_v1").is_none_or(Value::is_null) {
            r.error("secret_v1", ERR_REQUIRED);
        }
        let secret = r.referenceable("secret_v1");
        if secret.as_deref() == Some("") {
            r.error("secret_v1", "length must be at least 1");
        }
        let mut tolerance = 300.;
        match r.value("tolerance_second") {
            None => (),
            Some(Value::Null) => r.error("tolerance_second", ERR_REQUIRED),
            Some(v) => match v.as_f64() {
                Some(n) if n.fract() == 0. => {
                    if n < 0. {
                        r.error("tolerance_second", "value must be greater than -1");
                    }
                    tolerance = n;
                }
                _ => r.error("tolerance_second", "expected an integer"),
            },
        }
        r.finish()?;
        Ok(Arc::new(Webhooks {
            secret: secret.expect("required field"),
            tolerance,
        }))
    }
}

struct Webhooks {
    secret: String,
    tolerance: f64,
}

impl Webhooks {
    fn verify(&self, ctx: &HttpCtx, now: f64) -> PdkResult<bool> {
        let headers =
            kyorux_pdk::ArgumentLimits::headers(&ctx.upstream.headers, ctx.limits.request_headers);
        let (Some(id), Some(signature), Some(ts)) = (
            headers.get("webhook-id"),
            headers.get("webhook-signature"),
            headers.get("webhook-timestamp"),
        ) else {
            return Ok(false);
        };
        // Lua uses the numeric timestamp both for the one-sided check and for signing.
        let ts = ts
            .to_str()
            .ok()
            .and_then(|v| v.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite())
            .unwrap_or_default();
        if now - ts > self.tolerance {
            return Ok(false);
        }
        let Ok(body) = ctx.get_raw_body(None) else {
            return Ok(false);
        };
        if body.is_empty() {
            return Ok(false);
        }
        let mut input = id.as_bytes().to_vec();
        input.push(b'.');
        input.extend_from_slice(crate::number_header(ts).as_bytes());
        input.push(b'.');
        input.extend_from_slice(body);
        let mac = crate::auth::hmac(MessageDigest::sha256(), self.secret.as_bytes(), &input)?;
        let expected = format!("v1,{}", STANDARD.encode(mac));
        Ok(expected.as_bytes().ct_eq(signature.as_bytes()).into())
    }
}

#[async_trait]
impl PluginInstance for Webhooks {
    fn instrumented_phases(&self) -> kyorux_pdk::InstrumentedPhases {
        kyorux_pdk::InstrumentedPhases {
            access: true,
            header_filter: false,
        }
    }

    fn needs_request_body(&self) -> bool {
        true
    }
    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();
        Ok(if self.verify(ctx, now)? {
            Flow::Continue
        } else {
            Flow::Exit(LocalResponse::error(StatusCode::BAD_REQUEST, None))
        })
    }
}
