use std::sync::Arc;

use kyorux_pdk::schema::{ConfigReader, ERR_REQUIRED, validate_header_name};
use kyorux_pdk::{ClusterCounters, ConfigError};
use serde_json::Value;

use super::{PERIODS, canonical_path, read_policy};

pub(super) enum LimitBy {
    Consumer,
    Credential,
    Ip,
    Service,
    Header(String),
    Path {
        path: String,
        canonical: Option<String>,
    },
}

pub(super) struct Config {
    pub limits: [Option<f64>; PERIODS.len()],
    pub limit_by: LimitBy,
    pub hide_client_headers: bool,
    pub error_code: f64,
    pub error_message: String,
    pub redis: Option<RedisConfig>,
    pub cluster: Option<Arc<dyn ClusterCounters>>,
    pub sync_interval: Option<Duration>,
    pub fault_tolerant: bool,
}

use crate::redis_pool::RedisConfig;

impl Config {
    pub fn read(config: &Value) -> Result<Self, Vec<ConfigError>> {
        let mut r = ConfigReader::new(config);
        let limits = validate_limits(&mut r);
        let header_name = r.opt_string("header_name");
        if let Some(name) = &header_name {
            if name.is_empty() {
                r.error("header_name", "length must be at least 1");
            } else if let Err(error) = validate_header_name(name) {
                r.error("header_name", error);
            }
        }
        let path = r.opt_string("path");
        if let Some(path) = &path
            && let Err(error) = validate_path(path)
        {
            r.error("path", error);
        }
        let mismatch = r.string("path_mismatch", "fallback");
        if !matches!(mismatch.as_str(), "fallback" | "skip") {
            r.error("path_mismatch", "expected one of: fallback, skip");
        }
        let limit_by = match r.string("limit_by", "consumer").as_str() {
            "consumer" => LimitBy::Consumer,
            "credential" => LimitBy::Credential,
            "ip" => LimitBy::Ip,
            "service" => LimitBy::Service,
            "header" => {
                if r.value("header_name").is_none_or(Value::is_null) {
                    r.error("header_name", ERR_REQUIRED);
                }
                LimitBy::Header(header_name.unwrap_or_default().to_ascii_lowercase())
            }
            "path" => {
                if r.value("path").is_none_or(Value::is_null) {
                    r.error("path", ERR_REQUIRED);
                }
                let path = path.unwrap_or_default();
                let canonical = if mismatch == "skip" {
                    let canonical = canonical_path(&path);
                    if canonical.is_none() {
                        r.error("path", "cannot normalize path");
                    }
                    canonical
                } else {
                    None
                };
                LimitBy::Path { path, canonical }
            }
            _ => {
                r.error(
                    "limit_by",
                    "expected one of: consumer, credential, ip, service, header, path",
                );
                LimitBy::Consumer
            }
        };
        let (policy, cluster) = read_policy(&mut r);
        let mut sync_interval = None;
        if let Some(rate) = r.opt_number("sync_rate").filter(|rate| *rate != -1.0) {
            if policy != "redis" {
                r.error("", "sync_rate can only be used with the redis policy");
            } else if rate < 0.02 {
                r.error(
                    "sync_rate",
                    "sync_rate must be at least 0.02, or -1 to disable",
                );
            } else if let Ok(interval) = Duration::try_from_secs_f64(rate)
                && std::time::Instant::now().checked_add(interval).is_some()
            {
                sync_interval = Some(interval);
            } else {
                r.error("sync_rate", "sync_rate is too large");
            }
        }
        let redis = crate::redis_pool::read_policy_config(&mut r, policy == "redis");
        let fault_tolerant = r.bool("fault_tolerant", Some(true)).unwrap_or(true);
        let hide_client_headers = r.bool("hide_client_headers", Some(false)).unwrap_or(false);
        for field in ["fault_tolerant", "hide_client_headers", "sync_rate"] {
            if r.value(field).is_some_and(Value::is_null) {
                r.error(field, ERR_REQUIRED);
            }
        }
        let error_code = positive_number(&mut r, "error_code").unwrap_or(429.0);
        let error_message = r.string("error_message", "API rate limit exceeded");
        if error_message.is_empty() {
            r.error("error_message", "length must be at least 1");
        }

        r.finish()?;
        Ok(Self {
            limits,
            limit_by,
            hide_client_headers,
            error_code,
            error_message,
            redis,
            cluster,
            sync_interval,
            fault_tolerant,
        })
    }
}

fn positive_number(r: &mut ConfigReader<'_>, field: &'static str) -> Option<f64> {
    let value = r.opt_number(field)?;
    if value <= 0.0 {
        r.error(field, "value must be greater than 0");
    }
    Some(value)
}

fn validate_limits(r: &mut ConfigReader<'_>) -> [Option<f64>; PERIODS.len()] {
    let limits = PERIODS.map(|(field, _)| positive_number(r, field));
    if PERIODS
        .iter()
        .all(|(field, _)| r.value(field).is_none_or(Value::is_null))
    {
        r.error("", "at least one of these fields must be non-empty: 'config.second', 'config.minute', 'config.hour', 'config.day', 'config.month', 'config.year'");
    }

    for (i, lower) in limits.iter().enumerate() {
        if let Some(lower) = lower {
            for (j, upper) in limits.iter().enumerate().skip(i + 1) {
                if let Some(upper) = upper
                    && upper < lower
                {
                    let lower_period = PERIODS[i].0;
                    let upper_period = PERIODS[j].0;
                    r.error("", format!("The limit for {upper_period}({upper:.1}) cannot be lower than the limit for {lower_period}({lower:.1})"));
                    return limits;
                }
            }
        }
    }
    limits
}

use crate::validate_path;
use std::time::Duration;
