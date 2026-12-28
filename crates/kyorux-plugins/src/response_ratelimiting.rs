use std::sync::Arc;

use async_trait::async_trait;
use http::{HeaderName, StatusCode};
use kyorux_pdk::{
    ClusterCounter, ClusterPeriod, ClusterTable, ConfigError, Flow, HttpCtx, LocalResponse,
    LogContext, PdkError, PdkResult, PluginFactory, PluginInstance, PluginScope,
};
use serde_json::Value;
use time::OffsetDateTime;

use crate::{
    number_header,
    rate_limiting::{COUNTERS, EMPTY_UUID, PERIODS, period_starts},
};

mod redis_policy;
mod schema;

use redis_policy::{Pools, RedisPolicy};
use schema::{Config, LimitBy, Metric};

#[derive(Default)]
pub struct ResponseRateLimitingFactory {
    pools: Pools,
}

struct ResponseRateLimiting {
    config: Config,
    redis: Option<Arc<RedisPolicy>>,
    scope: PluginScope,
}

#[derive(Clone)]
struct Usage {
    metric: usize,
    period: &'static str,
    start: i64,
    ttl: i64,
    key: String,
    limit: f64,
    remaining: f64,
}

#[derive(Clone)]
struct RequestUsage {
    identifier: String,
    prefix: String,
    starts: [i64; PERIODS.len()],
    usage: Vec<Usage>,
    increments: Vec<f64>,
    blocked: bool,
}

impl PluginFactory for ResponseRateLimitingFactory {
    fn name(&self) -> &'static str {
        "response-ratelimiting"
    }

    fn priority(&self) -> i32 {
        900
    }

    fn version(&self) -> &'static str {
        crate::KONG_VERSION
    }

    fn build(
        &self,
        config: &Value,
        scope: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        let mut config = Config::read(config)?;
        let redis = config.redis.take().map(|settings| self.pools.get(settings));
        Ok(Arc::new(ResponseRateLimiting {
            config,
            redis,
            scope,
        }))
    }
}

impl ResponseRateLimiting {
    fn identifier(&self, ctx: &HttpCtx) -> String {
        let credential = || ctx.client.credential().map(|credential| &credential.id);
        let id = match self.config.limit_by {
            LimitBy::Consumer => ctx
                .client
                .consumer()
                .map(|consumer| &consumer.id)
                .or_else(credential),
            LimitBy::Credential => credential(),
            LimitBy::Ip => None,
        };
        id.cloned()
            .unwrap_or_else(|| ctx.request.client_ip.to_string())
    }

    fn request_usage(&self, ctx: &HttpCtx, now: OffsetDateTime) -> RequestUsage {
        let route = self.scope.route_id.as_deref().unwrap_or(EMPTY_UUID);
        let service = self.scope.service_id.as_deref().unwrap_or(EMPTY_UUID);
        let identifier = self.identifier(ctx);
        let prefix = format!("response-ratelimit:{route}:{service}:{identifier}");
        let starts = period_starts(now);
        let mut usage = Vec::new();
        for (i, metric) in self.config.metrics.iter().enumerate() {
            for ((limit, (period, ttl)), start) in metric.limits.iter().zip(PERIODS).zip(starts) {
                if let Some(limit) = limit {
                    usage.push(Usage {
                        metric: i,
                        period,
                        start,
                        ttl,
                        key: counter_key(&prefix, start, &metric.name, period),
                        limit: *limit,
                        remaining: *limit,
                    });
                }
            }
        }
        RequestUsage {
            identifier,
            prefix,
            starts,
            usage,
            increments: Vec::new(),
            blocked: false,
        }
    }

    fn cluster_counter(&self, identifier: &str, periods: Vec<ClusterPeriod>) -> ClusterCounter {
        let scope = |id: &Option<String>| id.as_deref().unwrap_or(EMPTY_UUID).to_owned();
        ClusterCounter {
            table: ClusterTable::ResponseRateLimiting,
            periods,
            identifier: identifier.to_owned(),
            service_id: scope(&self.scope.service_id),
            route_id: scope(&self.scope.route_id),
        }
    }
}

fn cluster_period(metric: &str, period: &str, start: i64, ttl: i64) -> ClusterPeriod {
    ClusterPeriod {
        name: format!("{metric}_{period}"),
        start,
        ttl,
    }
}

fn counter_key(prefix: &str, window_seconds: i64, metric: &str, period: &str) -> String {
    format!("{prefix}:{}:{metric}:{period}", window_seconds * 1000)
}

fn parse_increments(value: Option<&[u8]>, metrics: &[Metric]) -> Vec<f64> {
    let mut increments = vec![0.0; metrics.len()];
    for entry in value
        .into_iter()
        .flat_map(|value| value.split(|&byte| byte == b','))
    {
        let Some(eq) = entry.iter().position(|&byte| byte == b'=') else {
            continue;
        };
        let name = entry[..eq].trim_ascii();
        if let Ok(value) = std::str::from_utf8(entry[eq + 1..].trim_ascii())
            && !value.contains('=')
            && let Some(i) = metrics.iter().position(|m| m.name.as_bytes() == name)
        {
            increments[i] = value
                .parse::<f64>()
                .ok()
                .or_else(|| {
                    let hex = value
                        .strip_prefix("0x")
                        .or_else(|| value.strip_prefix("0X"))?;
                    u64::from_str_radix(hex, 16).ok().map(|n| n as f64)
                })
                .filter(|value| value.is_finite())
                .unwrap_or_default();
        }
    }
    increments
}

#[async_trait]
impl PluginInstance for ResponseRateLimiting {
    fn instrumented_phases(&self) -> kyorux_pdk::InstrumentedPhases {
        kyorux_pdk::InstrumentedPhases {
            access: true,
            header_filter: true,
        }
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        let mut request = self.request_usage(ctx, OffsetDateTime::now_utc());
        if let Some(redis) = &self.redis {
            if let Err(error) = redis.read(&mut request.usage).await {
                if self.config.fault_tolerant {
                    tracing::warn!(%error, "response-ratelimiting usage lookup failed");
                    return Ok(Flow::Continue);
                }
                return Err(PdkError::Internal(format!(
                    "response-ratelimiting usage lookup failed: {error}"
                )));
            }
        } else if let Some(store) = &self.config.cluster {
            let periods = request
                .usage
                .iter()
                .map(|u| {
                    let name = &self.config.metrics[u.metric].name;
                    cluster_period(name, u.period, u.start, u.ttl)
                })
                .collect();
            let counter = self.cluster_counter(&request.identifier, periods);
            match store.read(&counter).await {
                Ok(counts) => {
                    for (usage, count) in request.usage.iter_mut().zip(counts) {
                        usage.remaining -= count as f64;
                    }
                }
                Err(error) if self.config.fault_tolerant => {
                    tracing::error!(%error, "response-ratelimiting: failed to get usage");
                    return Ok(Flow::Continue);
                }
                Err(error) => return Err(error),
            }
        } else {
            let dict = ctx.shared_dict(COUNTERS);
            for usage in &mut request.usage {
                usage.remaining -= dict.get_float(&usage.key).unwrap_or_default();
            }
        }

        let mut remaining = vec![f64::INFINITY; self.config.metrics.len()];
        for usage in &request.usage {
            if self.config.block_on_first_violation && usage.remaining <= 0.0 {
                let name = &self.config.metrics[usage.metric].name;
                let message = format!("API rate limit exceeded for '{name}'");
                return Ok(Flow::Exit(LocalResponse::error(
                    StatusCode::TOO_MANY_REQUESTS,
                    Some(&message),
                )));
            }
            remaining[usage.metric] = remaining[usage.metric].min(usage.remaining);
        }
        for (metric, remaining) in self.config.metrics.iter().zip(remaining) {
            ctx.upstream
                .set_header(metric.upstream_remaining.clone(), number_header(remaining));
        }
        ctx.shared.insert(request);
        Ok(Flow::Continue)
    }

    fn needs_service_response_headers(&self) -> bool {
        true
    }

    fn header_filter(&self, ctx: &mut HttpCtx) -> PdkResult<()> {
        if ctx
            .response
            .status
            .is_some_and(|status| status.is_informational())
        {
            return Ok(());
        }
        let Some(request) = ctx.shared.get_mut::<RequestUsage>() else {
            return Ok(());
        };
        let source = ctx
            .service_response_headers
            .get(&self.config.header_name)
            .map(|value| value.as_bytes());
        request.increments = parse_increments(source, &self.config.metrics);
        for usage in &request.usage {
            let name = &self.config.metrics[usage.metric].name;
            let increment = request.increments[usage.metric];
            if !self.config.hide_client_headers {
                for (kind, number) in [
                    ("limit", usage.limit),
                    ("remaining", (usage.remaining - increment).max(0.0)),
                ] {
                    let name = format!("x-ratelimit-{kind}-{name}-{}", usage.period);
                    ctx.response.set_header(
                        HeaderName::from_bytes(name.as_bytes())
                            .expect("validated rate-limit header"),
                        number_header(number),
                    );
                }
            }
            request.blocked |= increment > 0.0 && usage.remaining <= 0.0;
        }
        ctx.response.headers.remove(&self.config.header_name);
        if request.blocked {
            ctx.response.status = Some(StatusCode::TOO_MANY_REQUESTS);
            ctx.suppress_response_body = true;
        }
        Ok(())
    }

    fn log(&self, ctx: &HttpCtx, _log: &LogContext<'_>) {
        let Some(request) = ctx
            .shared
            .get::<RequestUsage>()
            .filter(|request| !request.blocked)
        else {
            return;
        };
        let charges = self
            .config
            .metrics
            .iter()
            .zip(&request.increments)
            .filter(|(_, change)| **change != 0.0);
        if let Some(store) = &self.config.cluster {
            for (metric, &change) in charges {
                // Kong charges every period, including those without a limit.
                let periods = PERIODS
                    .into_iter()
                    .zip(request.starts)
                    .map(|((period, ttl), start)| cluster_period(&metric.name, period, start, ttl))
                    .collect();
                let counter = self.cluster_counter(&request.identifier, periods);
                store.clone().increment(counter, change);
            }
            return;
        }
        let updates = charges.flat_map(|(metric, &change)| {
            PERIODS
                .into_iter()
                .zip(request.starts)
                .map(move |((period, ttl), start)| {
                    (
                        counter_key(&request.prefix, start, &metric.name, period),
                        ttl,
                        change,
                    )
                })
        });
        if let Some(redis) = &self.redis {
            let updates: Vec<_> = updates.collect();
            if !updates.is_empty() {
                redis.schedule(updates);
            }
        } else {
            let dict = ctx.shared_dict(COUNTERS);
            for (key, _, change) in updates {
                // Kong's local counters are keyed by time window and age out
                // through shared dictionary eviction, without a separate TTL.
                dict.incr_float(key, change, None);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{HeaderMap, Method};
    use kyorux_pdk::{MemoryStore, RequestInfo, SharedDicts};
    use serde_json::json;

    #[tokio::test]
    async fn blocks_requests_when_counter_is_already_over_limit() {
        // Rust-only: the reference checks only for zero remaining quota.
        for block in [true, false] {
            let config = Config::read(
                &json!({"block_on_first_violation": block, "limits": {"calls": {"hour": 2}}}),
            )
            .unwrap();
            let plugin = ResponseRateLimiting {
                config,
                redis: None,
                scope: PluginScope::default(),
            };
            let mut ctx = HttpCtx::new(
                RequestInfo {
                    method: Method::GET,
                    scheme: "http".into(),
                    host: "example.test".into(),
                    path: "/".into(),
                    raw_query: None,
                    headers: HeaderMap::new(),
                    client_ip: "127.0.0.1".parse().unwrap(),
                },
                Arc::new(MemoryStore::default()),
                Arc::new(SharedDicts::new()),
            );
            let usage = plugin.request_usage(&ctx, OffsetDateTime::now_utc());
            for usage in usage.usage {
                ctx.shared_dict(COUNTERS).set(&usage.key, 3, None);
            }
            let flow = plugin.access(&mut ctx).await.unwrap();
            match flow {
                Flow::Exit(response) => {
                    assert!(block);
                    assert_eq!(response.status, StatusCode::TOO_MANY_REQUESTS);
                }
                Flow::Continue => assert!(!block),
            }
        }
    }
}
