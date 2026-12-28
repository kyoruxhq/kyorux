//! Kong's local, cluster and Redis rate-limiting policies.

use std::io::Write;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use http::{HeaderName, HeaderValue, StatusCode};
use kyorux_pdk::{
    BuildSettings, ClusterCounter, ClusterCounters, ClusterPeriod, ClusterTable, ConfigError, Flow,
    HttpCtx, LocalResponse, PdkError, PdkResult, PluginFactory, PluginInstance, PluginScope,
    ResponseHead, schema::ConfigReader,
};
use serde_json::Value;
use time::{Month, OffsetDateTime};

use crate::number_header;

mod redis_policy;
mod schema;
use redis_policy::{RedisPolicy, RedisPool};
use schema::{Config, LimitBy};

pub(crate) const EMPTY_UUID: &str = "00000000-0000-0000-0000-000000000000";
pub(crate) const COUNTERS: &str = "kong_rate_limiting_counters";

// Order also defines the schema's period ordering check.
pub(crate) const PERIODS: [(&str, i64); 6] = [
    ("second", 1),
    ("minute", 60),
    ("hour", 3600),
    ("day", 86400),
    ("month", 2592000),
    ("year", 31536000),
];

/// Reads `policy`. Like Kong, only nodes with a database of their own offer `cluster`.
pub(crate) fn read_policy(r: &mut ConfigReader<'_>) -> (String, Option<Arc<dyn ClusterCounters>>) {
    let counters = BuildSettings::current().cluster_counters;
    let policy = r.string("policy", "local");
    match (policy.as_str(), &counters) {
        ("local" | "redis", _) | ("cluster", Some(_)) => {}
        (_, Some(_)) => r.error("policy", "expected one of: local, cluster, redis"),
        (_, None) => r.error("policy", "expected one of: local, redis"),
    }
    let counters = counters.filter(|_| policy == "cluster");
    (policy, counters)
}

type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

pub struct RateLimitingFactory {
    clock: Clock,
    redis_pools: Mutex<Vec<Weak<RedisPool>>>,
}

impl RateLimitingFactory {
    /// Supplies the clock used to pick the current UTC window.
    pub fn with_clock(clock: impl Fn() -> SystemTime + Send + Sync + 'static) -> Self {
        Self {
            clock: Arc::new(clock),
            redis_pools: Mutex::default(),
        }
    }
}

impl Default for RateLimitingFactory {
    fn default() -> Self {
        Self::with_clock(SystemTime::now)
    }
}

impl PluginFactory for RateLimitingFactory {
    fn name(&self) -> &'static str {
        "rate-limiting"
    }

    fn priority(&self) -> i32 {
        910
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
        let redis = config.redis.take().map(|settings| {
            let mut pools = self.redis_pools.lock().expect("Redis pool registry lock");
            pools.retain(|pool| pool.strong_count() > 0);
            let pool = pools
                .iter()
                .filter_map(Weak::upgrade)
                .find(|pool| pool.connections.settings == settings)
                .unwrap_or_else(|| {
                    let pool = Arc::new(RedisPool::new(settings));
                    pools.push(Arc::downgrade(&pool));
                    pool
                });
            RedisPolicy::new(pool, config.sync_interval)
        });
        Ok(Arc::new(RateLimiting {
            config,
            redis,
            scope,
            clock: self.clock.clone(),
        }))
    }
}

struct RateLimiting {
    config: Config,
    redis: Option<RedisPolicy>,
    scope: PluginScope,
    clock: Clock,
}

struct Usage {
    period: &'static str,
    ttl: i64,
    start: i64,
    key: Vec<u8>,
    limit: f64,
    remaining: f64,
}

impl Usage {
    fn new(prefix: &[u8], period: &'static str, ttl: i64, start: i64, limit: f64) -> Self {
        let mut key = prefix.to_vec();
        write!(key, ":{}:{period}", start * 1000).expect("writing to a Vec");
        Self {
            period,
            ttl,
            start,
            key,
            limit,
            remaining: limit,
        }
    }
}

impl RateLimiting {
    fn identifier<'a>(&'a self, ctx: &'a HttpCtx) -> Option<&'a [u8]> {
        let credential_id = || ctx.client.credential().map(|c| c.id.as_str());
        match &self.config.limit_by {
            LimitBy::Service => ctx.route.as_ref().and_then(|r| r.service_id.as_deref()),
            LimitBy::Consumer => ctx
                .client
                .consumer()
                .map(|c| c.id.as_str())
                .or_else(credential_id),
            LimitBy::Credential => credential_id(),
            LimitBy::Header(name) => {
                let headers = &ctx.request.headers;
                return headers
                    .get(name)
                    .or_else(|| {
                        headers.iter().find_map(|(candidate, value)| {
                            let candidate = candidate.as_str();
                            (candidate.len() == name.len()
                                && candidate.bytes().zip(name.bytes()).all(|(a, b)| {
                                    a == b || (matches!(a, b'-' | b'_') && matches!(b, b'-' | b'_'))
                                }))
                            .then_some(value)
                        })
                    })
                    .map(HeaderValue::as_bytes);
            }
            LimitBy::Path { path, canonical } => (ctx.request.path == *path
                || canonical.as_ref().is_some_and(|expected| {
                    canonical_path(&ctx.request.path).as_ref() == Some(expected)
                }))
            .then_some(path.as_str()),
            LimitBy::Ip => None,
        }
        .map(str::as_bytes)
    }

    fn key_prefix(&self, ctx: &HttpCtx, identifier: Option<&[u8]>) -> Vec<u8> {
        let route = self.scope.route_id.as_deref().unwrap_or(EMPTY_UUID);
        let service = self.scope.service_id.as_deref().unwrap_or(EMPTY_UUID);
        let mut key = format!("ratelimit:{route}:{service}:").into_bytes();
        if let Some(identifier) = identifier {
            key.extend_from_slice(identifier);
        } else {
            write!(key, "{}", ctx.request.client_ip).expect("writing to a Vec");
        }
        key
    }

    /// Kong's query fails on an identifier that is not valid UTF-8.
    fn cluster_counter(
        &self,
        ctx: &HttpCtx,
        identifier: Option<&[u8]>,
        usage: &[Usage],
    ) -> PdkResult<ClusterCounter> {
        let identifier = match identifier {
            Some(bytes) => std::str::from_utf8(bytes)
                .map_err(|error| PdkError::Internal(format!("invalid identifier: {error}")))?
                .to_owned(),
            None => ctx.request.client_ip.to_string(),
        };
        let scope = |id: &Option<String>| id.as_deref().unwrap_or(EMPTY_UUID).to_owned();
        Ok(ClusterCounter {
            table: ClusterTable::RateLimiting,
            periods: usage
                .iter()
                .map(|u| ClusterPeriod {
                    name: u.period.to_owned(),
                    start: u.start,
                    ttl: u.ttl,
                })
                .collect(),
            identifier,
            service_id: scope(&self.scope.service_id),
            route_id: scope(&self.scope.route_id),
        })
    }
}

fn canonical_path(path: &str) -> Option<String> {
    use kyorux_router::normalize_uri_path;

    let path = normalize_uri_path(path)?.replace("%3B", ";");
    let path = path
        .split('/')
        .map(|segment| segment.split_once(';').map_or(segment, |(name, _)| name))
        .collect::<Vec<_>>()
        .join("/")
        .replace("%2F", "/");
    let normalized = normalize_uri_path(&path)?;
    let trimmed = normalized.trim_end_matches('/');
    Some(if trimmed.is_empty() { "/" } else { trimmed }.to_owned())
}

#[async_trait]
impl PluginInstance for RateLimiting {
    fn instrumented_phases(&self) -> kyorux_pdk::InstrumentedPhases {
        kyorux_pdk::InstrumentedPhases {
            access: true,
            header_filter: false,
        }
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        let identifier = self.identifier(ctx);
        if identifier.is_none()
            && matches!(
                self.config.limit_by,
                LimitBy::Path {
                    canonical: Some(_),
                    ..
                }
            )
        {
            return Ok(Flow::Continue);
        }
        let prefix = self.key_prefix(ctx, identifier);
        let now = OffsetDateTime::from((self.clock)());
        let starts = period_starts(now);
        let mut usage: Vec<_> = PERIODS
            .into_iter()
            .zip(starts)
            .zip(self.config.limits)
            .filter_map(|(((period, ttl), start), limit)| {
                Some(Usage::new(&prefix, period, ttl, start, limit?))
            })
            .collect();
        let mut charge = None;
        let dict = match (&self.redis, &self.config.cluster) {
            (Some(redis), _) => {
                if redis.check(&mut usage, now.unix_timestamp()).await.is_err() {
                    if self.config.fault_tolerant {
                        tracing::error!("rate-limiting: failed to get Redis usage");
                        return Ok(Flow::Continue);
                    }
                    return Err(PdkError::Internal("failed to get Redis usage".into()));
                }
                None
            }
            (None, Some(store)) => {
                let counter = self.cluster_counter(ctx, identifier, &usage);
                let counts = match &counter {
                    Ok(counter) => store.read(counter).await,
                    Err(error) => Err(PdkError::Internal(error.to_string())),
                };
                match counts {
                    Ok(counts) => {
                        for (u, count) in usage.iter_mut().zip(counts) {
                            u.remaining -= count as f64;
                        }
                    }
                    Err(error) if self.config.fault_tolerant => {
                        tracing::error!(%error, "rate-limiting: failed to get usage");
                        // Kong still charges the request when only the lookup failed.
                        if let Ok(counter) = counter {
                            store.clone().increment(counter, 1.0);
                        }
                        return Ok(Flow::Continue);
                    }
                    Err(error) => return Err(error),
                }
                charge = counter.ok().map(|counter| (store, counter));
                None
            }
            (None, None) => {
                let dict = ctx.shared_dict(COUNTERS);
                for u in &mut usage {
                    u.remaining -= dict.get(&u.key).unwrap_or(0) as f64;
                }
                Some(dict)
            }
        };
        let blocked = usage.iter().any(|u| u.remaining <= 0.0);
        if !self.config.hide_client_headers {
            set_headers(&mut ctx.response, &usage, now.unix_timestamp(), blocked);
        }
        if blocked {
            // The schema only checks error_code > 0. The PDK checks its range on exit.
            if !(400.0..=599.0).contains(&self.config.error_code) {
                return Err(PdkError::Internal(
                    "code must be a number between 400 and 599".into(),
                ));
            }
            let status = StatusCode::from_u16(self.config.error_code as u16)
                .expect("validated error status range");
            let mut response = LocalResponse::error(status, Some(&self.config.error_message));
            response.headers.clone_from(&ctx.response.headers);
            return Ok(Flow::Exit(response));
        }

        if let Some((store, counter)) = charge {
            store.clone().increment(counter, 1.0);
        }
        // shortcut: increment in access, use a zero-delay timer if Kong's concurrent timing is needed.
        if let Some(dict) = dict {
            for u in usage {
                dict.incr(u.key, 1, 0, Some(Duration::from_secs(u.ttl as u64)));
            }
        }
        Ok(Flow::Continue)
    }
}

pub(crate) fn period_starts(now: OffsetDateTime) -> [i64; 6] {
    let seconds = now.unix_timestamp();
    let month = now
        .date()
        .replace_day(1)
        .expect("every month has a first day");
    let year = month
        .replace_month(Month::January)
        .expect("January has a first day");
    [
        seconds,
        seconds - seconds.rem_euclid(60),
        seconds - seconds.rem_euclid(3600),
        seconds - seconds.rem_euclid(86400),
        month.midnight().assume_utc().unix_timestamp(),
        year.midnight().assume_utc().unix_timestamp(),
    ]
}

fn set_headers(response: &mut ResponseHead, usage: &[Usage], now: i64, blocked: bool) {
    let mut selected: Option<(&Usage, f64)> = None;
    let cost = if blocked { 0.0 } else { 1.0 };
    for u in usage {
        // On a blocked request Kong subtracts 1 only from the stopping period,
        // whose remaining count already clamps to zero.
        let remaining = (u.remaining - cost).max(0.0);
        if selected
            .is_none_or(|(best, left)| remaining < left || (remaining == left && u.ttl > best.ttl))
        {
            selected = Some((u, remaining));
        }
        for (kind, value) in [("limit", u.limit), ("remaining", remaining)] {
            let header = format!("x-ratelimit-{kind}-{}", u.period);
            response.set_header(
                HeaderName::from_bytes(header.as_bytes()).expect("valid period header"),
                number_header(value),
            );
        }
    }
    if let Some((u, remaining)) = selected {
        let reset = (u.ttl - (now - u.start)).max(1);
        for (header, value) in [
            ("ratelimit-limit", number_header(u.limit)),
            ("ratelimit-remaining", number_header(remaining)),
            ("ratelimit-reset", HeaderValue::from(reset)),
        ] {
            response.set_header(HeaderName::from_static(header), value);
        }
        if blocked {
            response.set_header(http::header::RETRY_AFTER, HeaderValue::from(reset));
        }
    }
}

#[cfg(test)]
mod tests;
