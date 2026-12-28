use std::sync::Arc;

use http::HeaderName;
use kyorux_pdk::{
    ClusterCounters, ConfigError,
    schema::{ConfigReader, ERR_REQUIRED},
};
use serde_json::Value;

use crate::{
    rate_limiting::{PERIODS, read_policy},
    redis_pool::{self, RedisConfig},
};

pub(super) enum LimitBy {
    Consumer,
    Credential,
    Ip,
}

pub(super) struct Metric {
    pub name: String,
    pub upstream_remaining: HeaderName,
    pub limits: [Option<f64>; PERIODS.len()],
}

pub(super) struct Config {
    pub header_name: HeaderName,
    pub limit_by: LimitBy,
    pub fault_tolerant: bool,
    pub block_on_first_violation: bool,
    pub hide_client_headers: bool,
    pub metrics: Vec<Metric>,
    pub redis: Option<RedisConfig>,
    pub cluster: Option<Arc<dyn ClusterCounters>>,
}

impl Config {
    pub fn read(config: &Value) -> Result<Self, Vec<ConfigError>> {
        let mut r = ConfigReader::new(config);
        let header = r.string("header_name", "x-kong-limit").replace('_', "-");
        let header_name = HeaderName::from_bytes(header.as_bytes())
            .map_err(|_| {
                r.error("header_name", "expected a valid header name");
            })
            .ok();
        let limit_by = match r.string("limit_by", "consumer").as_str() {
            "consumer" => LimitBy::Consumer,
            "credential" => LimitBy::Credential,
            "ip" => LimitBy::Ip,
            _ => {
                r.error("limit_by", "expected one of: consumer, credential, ip");
                LimitBy::Consumer
            }
        };
        let (policy, cluster) = read_policy(&mut r);
        let redis = redis_pool::read_policy_config(&mut r, policy == "redis");
        let fault_tolerant = required_bool(&mut r, "fault_tolerant", true);
        let block_on_first_violation = required_bool(&mut r, "block_on_first_violation", false);
        let hide_client_headers = required_bool(&mut r, "hide_client_headers", false);
        let metrics = read_metrics(&mut r);
        r.finish()?;
        Ok(Self {
            header_name: header_name.expect("validated header name"),
            limit_by,
            fault_tolerant,
            block_on_first_violation,
            hide_client_headers,
            metrics,
            redis,
            cluster,
        })
    }
}

fn required_bool(r: &mut ConfigReader<'_>, field: &'static str, default: bool) -> bool {
    if r.value(field).is_some_and(Value::is_null) {
        r.error(field, ERR_REQUIRED);
    }
    r.bool(field, Some(default)).unwrap_or(default)
}

fn read_metrics(r: &mut ConfigReader<'_>) -> Vec<Metric> {
    let limits = match r.value("limits") {
        None | Some(Value::Null) => {
            r.error("limits", ERR_REQUIRED);
            return Vec::new();
        }
        Some(Value::Object(limits)) => limits,
        Some(_) => {
            r.error("limits", "expected a map");
            return Vec::new();
        }
    };
    if limits.is_empty() {
        r.error("limits", "length must be at least 1");
    }
    limits.iter().filter_map(|(name, periods)| {
        let field = format!("limits.{name}");
        let mut record = ConfigReader::new(periods);
        let limits = PERIODS.map(|(period, _)| {
            let value = record.opt_number(period)?;
            if value <= 0.0 {
                record.error(period, "value must be greater than 0");
            }
            Some(value)
        });
        if periods.is_null() {
            record.error("", ERR_REQUIRED);
        } else if periods.is_object() && limits.iter().all(Option::is_none) {
            record.error("", "at least one of these fields must be non-empty: 'second', 'minute', 'hour', 'day', 'month', 'year'");
        }
        if let Err(errors) = record.finish() {
            for error in errors {
                if let Some(period) = error.path.strip_prefix("config.") {
                    r.error(&format!("{field}.{period}"), error.message);
                } else {
                    r.error(&field, error.message);
                }
            }
        }
        if let Some(error) = invalid_order(&limits) {
            r.error("limits", error);
        }
        let header_name = format!("x-ratelimit-remaining-{name}");
        let upstream_remaining = HeaderName::from_bytes(header_name.as_bytes()).map_err(|_| {
            r.error(&field, "limit name must form a valid rate-limit header");
        }).ok()?;
        Some(Metric { name: name.clone(), upstream_remaining, limits })
    }).collect()
}

fn invalid_order(limits: &[Option<f64>; PERIODS.len()]) -> Option<String> {
    for (i, lower) in limits.iter().enumerate() {
        let Some(lower) = lower else { continue };
        for (j, upper) in limits.iter().enumerate().skip(i + 1) {
            if let Some(upper) = upper
                && upper < lower
            {
                let lower_period = PERIODS[i].0;
                let upper_period = PERIODS[j].0;
                return Some(format!(
                    "the limit for {upper_period}({upper:.1}) cannot be lower than the limit for {lower_period}({lower:.1})"
                ));
            }
        }
    }
    None
}
