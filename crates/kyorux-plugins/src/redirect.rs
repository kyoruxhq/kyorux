use std::sync::Arc;

use async_trait::async_trait;
use http::{StatusCode, header};
use kyorux_pdk::{
    ConfigError, Flow, HttpCtx, LocalResponse, PdkResult, PluginFactory, PluginInstance,
    PluginScope,
    schema::{ConfigReader, ERR_REQUIRED},
};
use serde_json::Value;
use url::Url;

pub struct RedirectFactory;

enum Location {
    Fixed(http::HeaderValue),
    Incoming(Url),
}

struct Redirect {
    status: StatusCode,
    location: Location,
}

impl PluginFactory for RedirectFactory {
    fn name(&self) -> &'static str {
        "redirect"
    }

    fn priority(&self) -> i32 {
        779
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
        let mut status = StatusCode::MOVED_PERMANENTLY;
        match r.value("status_code") {
            None => (),
            Some(Value::Null) => r.error("status_code", ERR_REQUIRED),
            Some(v) => match v.as_f64().filter(|n| n.fract() == 0.0) {
                Some(n) if (100.0..=599.0).contains(&n) => {
                    status = StatusCode::from_u16(n as u16).expect("validated status range");
                }
                Some(_) => r.error("status_code", "value should be between 100 and 599"),
                None => r.error("status_code", "expected an integer"),
            },
        }
        let keep = r.bool("keep_incoming_path", Some(false)).unwrap_or(false);
        if r.value("location").is_none_or(Value::is_null) {
            r.error("location", ERR_REQUIRED);
        }
        let location = r.opt_string("location").and_then(|value| {
            read_location(&value, keep)
                .map_err(|error| r.error("location", error))
                .ok()
        });
        r.finish()?;
        Ok(Arc::new(Redirect {
            status,
            location: location.expect("validated location"),
        }))
    }
}

fn read_location(value: &str, keep: bool) -> Result<Location, &'static str> {
    if value.is_empty() {
        return Err("length must be at least 1");
    }
    if value.starts_with("//") {
        return Err("missing scheme in url");
    }
    if !value.contains("://") {
        return Err("missing host in url");
    }
    let parsed = Url::parse(value).map_err(|error| match error {
        url::ParseError::EmptyHost => "missing host in url",
        _ => "invalid url",
    })?;
    if !parsed.has_host() {
        return Err("missing host in url");
    }
    if keep {
        Ok(Location::Incoming(parsed))
    } else {
        Ok(Location::Fixed(crate::escape_header_value(value)))
    }
}

#[async_trait]
impl PluginInstance for Redirect {
    fn instrumented_phases(&self) -> kyorux_pdk::InstrumentedPhases {
        kyorux_pdk::InstrumentedPhases {
            access: true,
            header_filter: false,
        }
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        let location = match &self.location {
            Location::Fixed(location) => location.clone(),
            Location::Incoming(base) => {
                let mut url = base.clone();
                let path = kyorux_router::normalize_path(&ctx.request.path)
                    .unwrap_or_else(|| std::borrow::Cow::Borrowed(&ctx.request.path));
                url.set_path(&path);
                let query = ctx
                    .upstream
                    .raw_query
                    .as_deref()
                    .filter(|query| !query.is_empty());
                url.set_query(query.map(|query| query.strip_prefix('?').unwrap_or(query)));
                crate::escape_header_value(url.as_str())
            }
        };
        Ok(Flow::Exit(
            LocalResponse::new(self.status)
                .with_body("redirecting")
                .with_header(header::LOCATION, location),
        ))
    }
}
