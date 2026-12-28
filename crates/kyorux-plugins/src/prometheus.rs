//! Kong's optional HTTP request metrics, recorded by the log phase.

mod exporter;

use std::sync::Arc;

use kyorux_pdk::{
    ConfigError, HttpCtx, LogContext, PluginFactory, PluginInstance, PluginScope, StreamLog,
    schema::ConfigReader,
};
use serde_json::Value;

pub use exporter::Metrics;

pub struct PrometheusFactory(pub Arc<Metrics>);

impl PluginFactory for PrometheusFactory {
    fn name(&self) -> &'static str {
        "prometheus"
    }

    fn priority(&self) -> i32 {
        13
    }

    fn version(&self) -> &'static str {
        crate::KONG_VERSION
    }

    fn build(
        &self,
        config: &Value,
        _scope: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        let mut reader = ConfigReader::new(config);
        let plugin = Prometheus {
            metrics: self.0.clone(),
            ai: reader.bool("ai_metrics", Some(false)).unwrap_or_default(),
            per_consumer: reader.bool("per_consumer", Some(false)).unwrap_or_default(),
            status: reader
                .bool("status_code_metrics", Some(false))
                .unwrap_or_default(),
            latency: reader
                .bool("latency_metrics", Some(false))
                .unwrap_or_default(),
            bandwidth: reader
                .bool("bandwidth_metrics", Some(false))
                .unwrap_or_default(),
        };
        // This engine has no Upstream or Target entities for the exporter to enumerate.
        reader.bool("upstream_health_metrics", Some(false));
        reader.finish()?;
        Ok(Arc::new(plugin))
    }
}

struct Prometheus {
    metrics: Arc<Metrics>,
    ai: bool,
    per_consumer: bool,
    status: bool,
    latency: bool,
    bandwidth: bool,
}

impl PluginInstance for Prometheus {
    fn stream_log(&self, log: &StreamLog<'_>) {
        if let Some(route) = log.route
            && (self.status || self.latency || self.bandwidth)
        {
            self.metrics.record_stream(self, log, route);
        }
    }

    fn log(&self, ctx: &HttpCtx, log: &LogContext<'_>) {
        let Some(route) = log.route else { return };
        if self.ai
            && let Some(fields) = ctx.shared.get::<kyorux_pdk::LogFields>()
        {
            self.metrics.record_ai(fields);
        }
        if !(self.status || self.latency || self.bandwidth) {
            return;
        }
        let consumer = if self.per_consumer {
            ctx.client
                .consumer()
                .and_then(|consumer| consumer.username.as_deref())
                .unwrap_or_default()
        } else {
            ""
        };
        self.metrics.record(self, log, route, consumer);
    }
}

#[cfg(test)]
mod tests;
