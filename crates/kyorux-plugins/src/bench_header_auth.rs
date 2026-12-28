//! Only for bench/wasm-plugins.py. Match sdk/examples/header-auth, including
//! checking every key even after a match.
use std::{hint::black_box, sync::Arc};

use http::{HeaderName, StatusCode};
use kyorux_pdk::{
    ConfigError, Flow, HttpCtx, InstrumentedPhases, LocalResponse, PdkResult, PluginFactory,
    PluginInstance, PluginScope, schema::ConfigReader,
};
use serde_json::Value;
use subtle::ConstantTimeEq;

pub struct Factory;

impl PluginFactory for Factory {
    fn name(&self) -> &'static str {
        "bench-header-auth"
    }

    fn priority(&self) -> i32 {
        1000
    }

    fn version(&self) -> &'static str {
        "1.0.0"
    }

    fn build(
        &self,
        config: &Value,
        _: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        let mut reader = ConfigReader::new(config);
        let keys = reader.string_array("keys", None, |_| Ok(()));
        reader.finish()?;
        Ok(Arc::new(HeaderAuth(keys)))
    }
}

struct HeaderAuth(Vec<String>);

#[async_trait::async_trait]
impl PluginInstance for HeaderAuth {
    fn instrumented_phases(&self) -> InstrumentedPhases {
        InstrumentedPhases {
            access: true,
            header_filter: false,
        }
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        if let Some(key) = ctx.request.headers.get("apikey")
            && self.0.iter().fold(false, |matched, candidate| {
                matched | constant_time_eq(candidate.as_bytes(), key.as_bytes())
            })
        {
            // Like the native authentication plugins and the folder plugin.
            ctx.upstream
                .clear_header_variants(&[HeaderName::from_static("apikey")], false);
            return Ok(Flow::Continue);
        }
        Ok(Flow::Exit(LocalResponse::message(
            StatusCode::UNAUTHORIZED,
            "Unauthorized",
        )))
    }
}

// Copied from sdk/kyorux-plugin so that both sides run the same comparison.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let (left, left_tail) = left.as_chunks::<8>();
    let (right, right_tail) = right.as_chunks::<8>();
    let words = left.iter().zip(right).fold(0, |diff, (a, b)| {
        black_box(diff | (u64::from_le_bytes(*a) ^ u64::from_le_bytes(*b)))
    });
    let diff = left_tail
        .iter()
        .zip(right_tail)
        .fold(words, |diff, (a, b)| black_box(diff | u64::from(a ^ b)));
    diff.ct_eq(&0).into()
}
