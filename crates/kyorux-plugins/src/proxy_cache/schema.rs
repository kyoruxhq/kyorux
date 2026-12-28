use kyorux_pdk::{
    ConfigError, DefaultsProfile,
    schema::{ConfigReader, ERR_REQUIRED},
};
use serde_json::Value;

pub(super) struct Config {
    pub response_code: Vec<u16>,
    pub request_method: Vec<String>,
    pub content_type: Vec<String>,
    pub cache_ttl: u64,
    pub cache_control: bool,
    pub respect_authorization: bool,
    pub cache_set_cookie: bool,
    pub ignore_uri_case: bool,
    pub storage_ttl: Option<i64>,
    pub dictionary: &'static str,
    pub vary_query_params: Vec<String>,
    pub vary_headers: Vec<String>,
    pub age_header: bool,
    pub status_header: bool,
    pub key_header: bool,
}

// Names from the bundled HTTP nginx template. Rust has no nginx directives
// through which to define additional dictionaries.
const DICTIONARIES: &[&str] = &[
    "kong",
    "kong_locks",
    "kong_healthchecks",
    "kong_cluster_events",
    "kong_rate_limiting_counters",
    "kong_core_db_cache",
    "kong_core_db_cache_miss",
    "kong_db_cache",
    "kong_db_cache_miss",
    "kong_secrets",
    "kong_dns_cache",
    "prometheus_metrics",
];

impl Config {
    pub fn read(value: &Value, defaults: DefaultsProfile) -> Result<Self, Vec<ConfigError>> {
        let mut r = ConfigReader::new(value);
        let response_code = match r.value("response_code") {
            None | Some(Value::Null) => vec![200, 301, 404],
            Some(Value::Array(codes)) => {
                if codes.is_empty() {
                    r.error("response_code", "length must be at least 1");
                }
                codes
                    .iter()
                    .enumerate()
                    .filter_map(|(i, code)| match integer(code) {
                        Some(n @ 100..=900) => Some(n as u16),
                        n => {
                            let error = if n.is_some() {
                                "value should be between 100 and 900"
                            } else {
                                "expected an integer"
                            };
                            r.error(&format!("response_code[{i}]"), error);
                            None
                        }
                    })
                    .collect()
            }
            Some(_) => {
                r.error("response_code", "expected an array");
                Vec::new()
            }
        };
        let request_method =
            r.string_array(
                "request_method",
                Some(&["GET", "HEAD"]),
                |method| match method {
                    "HEAD" | "GET" | "POST" | "PATCH" | "PUT" => Ok(()),
                    _ => Err("expected one of: HEAD, GET, POST, PATCH, PUT".into()),
                },
            );
        let content_type = r.string_array(
            "content_type",
            Some(&["text/plain", "application/json"]),
            |_| Ok(()),
        );
        let cache_ttl = optional_integer(&mut r, "cache_ttl").unwrap_or(300);
        if cache_ttl <= 0 {
            r.error("cache_ttl", "value must be greater than 0");
        }
        let storage_ttl = optional_integer(&mut r, "storage_ttl");
        match r.value("strategy") {
            None | Some(Value::Null) => r.error("strategy", ERR_REQUIRED),
            Some(Value::String(s)) if s == "memory" => {}
            Some(Value::String(s)) => r.error(
                "strategy",
                format!("unsupported strategy '{s}', expected memory"),
            ),
            Some(_) => r.error("strategy", "expected a string"),
        }
        let cache_control = r.bool("cache_control", Some(false)).unwrap_or_default();
        let respect_authorization = r
            .bool("respect_authorization", Some(defaults.pick(true, false)))
            .unwrap_or(true);
        let cache_set_cookie = r
            .bool("cache_set_cookie", Some(defaults.pick(false, true)))
            .unwrap_or_default();
        let ignore_uri_case = r.bool("ignore_uri_case", Some(false)).unwrap_or_default();
        let vary_query_params = r.string_array("vary_query_params", Some(&[]), |_| Ok(()));
        let vary_headers = r.string_array("vary_headers", Some(&[]), |_| Ok(()));

        let dictionary = record(&mut r, "memory", |memory| {
            let name = memory.string("dictionary_name", "kong_db_cache");
            DICTIONARIES
                .iter()
                .copied()
                .find(|&dict| dict == name)
                .unwrap_or_else(|| {
                    memory.error("dictionary_name", format!("missing shared dict '{name}'"));
                    "kong_db_cache"
                })
        });
        let (age_header, status_header, key_header) =
            record(&mut r, "response_headers", |headers| {
                (
                    headers.bool("age", Some(true)).unwrap_or(true),
                    headers.bool("X-Cache-Status", Some(true)).unwrap_or(true),
                    headers.bool("X-Cache-Key", Some(true)).unwrap_or(true),
                )
            });
        r.finish()?;
        Ok(Self {
            response_code,
            request_method,
            content_type,
            cache_ttl: cache_ttl as u64,
            cache_control,
            respect_authorization,
            cache_set_cookie,
            ignore_uri_case,
            storage_ttl,
            dictionary,
            vary_query_params,
            vary_headers,
            age_header,
            status_header,
            key_header,
        })
    }
}

fn integer(value: &Value) -> Option<i64> {
    let n = value.as_f64()?;
    value.as_i64().or_else(|| {
        (n.fract() == 0.0 && n >= i64::MIN as f64 && n < -(i64::MIN as f64)).then_some(n as i64)
    })
}

fn optional_integer(reader: &mut ConfigReader<'_>, field: &'static str) -> Option<i64> {
    let value = reader.value(field).filter(|v| !v.is_null())?;
    integer(value).or_else(|| {
        reader.error(field, "expected an integer");
        None
    })
}

fn record<T>(
    reader: &mut ConfigReader<'_>,
    field: &'static str,
    read: impl FnOnce(&mut ConfigReader<'_>) -> T,
) -> T {
    let mut nested = ConfigReader::new(reader.value(field).unwrap_or(&Value::Null));
    let value = read(&mut nested);
    if let Err(errors) = nested.finish() {
        for error in errors {
            reader.error(
                &format!("{field}{}", &error.path["config".len()..]),
                error.message,
            );
        }
    }
    value
}
