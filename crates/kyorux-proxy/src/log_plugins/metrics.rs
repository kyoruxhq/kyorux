//! StatsD and Datadog share six request measurements, but have different
//! defaults, identifier rules and tag encodings.
use super::{
    network::{choice, hostname},
    *,
};
use kyorux_pdk::SharedDicts;
use std::{
    ops::RangeInclusive,
    sync::atomic::{AtomicU64, Ordering},
};
use time::OffsetDateTime;

const DATADOG_NAMES: &[&str] = &[
    "kong_latency",
    "latency",
    "request_count",
    "request_size",
    "response_size",
    "upstream_latency",
];
const STATSD_NAMES: &[&str] = &[
    "kong_latency",
    "latency",
    "request_count",
    "request_per_user",
    "request_size",
    "response_size",
    "status_count",
    "status_count_per_user",
    "unique_users",
    "upstream_latency",
    "status_count_per_workspace",
    "status_count_per_user_per_route",
    "shdict_usage",
];
const TYPES: &[&str] = &[
    "counter",
    "gauge",
    "histogram",
    "meter",
    "set",
    "timer",
    "distribution",
];
const CODES: &[&str] = &["c", "g", "h", "m", "s", "ms", "d"];
const CONSUMERS: &[&str] = &["consumer_id", "custom_id", "username"];
const SERVICES: &[&str] = &[
    "service_id",
    "service_name",
    "service_host",
    "service_name_or_host",
];
const WORKSPACES: &[&str] = &["workspace_id", "workspace_name"];
const STYLES: &[&str] = &["dogstatsd", "influxdb", "librato", "signalfx"];

#[derive(Clone)]
struct Identifiers {
    consumer: Option<String>,
    service: String,
    workspace: String,
}

struct Metric {
    name: String,
    code: &'static str,
    rate: String,
    ids: Identifiers,
    tags: Vec<String>,
}

fn defaults(datadog: bool, ids: &Identifiers) -> Vec<Metric> {
    let names = [
        "request_count",
        "latency",
        "request_size",
        "status_count",
        "response_size",
        "unique_users",
        "request_per_user",
        "upstream_latency",
        "kong_latency",
        "status_count_per_user",
        "status_count_per_workspace",
        "status_count_per_user_per_route",
        "shdict_usage",
    ];
    names
        .into_iter()
        .filter(|n| !datadog || DATADOG_NAMES.contains(n))
        .map(|name| Metric {
            name: name.into(),
            code: match name {
                "latency" | "upstream_latency" | "kong_latency" => "ms",
                "request_size" | "response_size" if datadog => "ms",
                "unique_users" => "s",
                "shdict_usage" => "g",
                _ => "c",
            },
            rate: String::new(),
            ids: ids.clone(),
            tags: if datadog {
                vec!["app:kong".into()]
            } else {
                Vec::new()
            },
        })
        .collect()
}

fn read_metrics(r: &mut ConfigReader<'_>, datadog: bool, ids: &Identifiers) -> Vec<Metric> {
    let Some(value) = r.value("metrics").filter(|v| !v.is_null()) else {
        return defaults(datadog, ids);
    };
    let Some(records) = value.as_array() else {
        r.error("metrics", "expected an array");
        return Vec::new();
    };
    let names = if datadog { DATADOG_NAMES } else { STATSD_NAMES };
    let types = if datadog { TYPES } else { &TYPES[..6] };
    let mut metrics = Vec::new();
    for (i, record) in records.iter().enumerate() {
        let path = format!("metrics[{i}]");
        if !record.is_object() {
            r.error(&path, "expected a record");
            continue;
        }
        let mut m = ConfigReader::new(record);
        for (field, message) in [
            ("name", ERR_REQUIRED),
            ("stat_type", "field required for entity check"),
        ] {
            if m.value(field).is_none_or(Value::is_null) {
                m.error(field, message);
            }
        }
        let name = choice(&mut m, "name", names, None);
        let kind = choice(&mut m, "stat_type", types, None);
        let rate = m.opt_number("sample_rate");
        if let Some(rate) = rate {
            if datadog && !(0.0..=1.0).contains(&rate) {
                m.error("sample_rate", "value should be between 0 and 1");
            } else if !datadog && rate <= 0. {
                m.error("sample_rate", "value must be greater than 0");
            }
        } else if matches!(kind.as_deref(), Some("counter" | "gauge"))
            && m.value("sample_rate").is_none_or(Value::is_null)
        {
            m.error("sample_rate", ERR_REQUIRED);
        }
        let mut ids = ids.clone();
        let consumer = choice(&mut m, "consumer_identifier", CONSUMERS, None);
        let tags = if datadog {
            ids.consumer = consumer;
            m.string_array("tags", Some(&[]), |s| {
                if s.is_empty() || s.ends_with(':') {
                    Err(format!("invalid value: {s}"))
                } else {
                    Ok(())
                }
            })
        } else {
            ids.consumer = consumer.or(ids.consumer);
            if let Some(s) = choice(&mut m, "service_identifier", SERVICES, None) {
                ids.service = s;
            }
            if let Some(s) = choice(&mut m, "workspace_identifier", WORKSPACES, None) {
                ids.workspace = s;
            }
            Vec::new()
        };
        if let Err(errors) = m.finish() {
            for e in errors {
                r.error(&e.path.replacen("config", &path, 1), e.message);
            }
            continue;
        }
        let kind = kind.unwrap();
        metrics.push(Metric {
            name: name.unwrap(),
            code: CODES[TYPES.iter().position(|&s| s == kind).unwrap()],
            rate: rate
                .filter(|&n| n != 1.)
                .map(|n| format!("|@{n}"))
                .unwrap_or_default(),
            tags,
            ids,
        });
    }
    metrics
}

fn status_ranges(r: &mut ConfigReader<'_>) -> Option<Vec<RangeInclusive<u16>>> {
    r.value("allow_status_codes").filter(|v| !v.is_null())?;
    let ranges = r.string_array("allow_status_codes", Some(&[]), |s| {
        let valid = |n: &str| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit());
        if s.split_once('-')
            .is_some_and(|(lo, hi)| valid(lo) && valid(hi))
        {
            Ok(())
        } else {
            Err(format!("invalid value: {s}"))
        }
    });
    // The schema accepts arbitrary digit counts. The runtime regex matches
    // three consecutive digits on either side of the dash.
    Some(
        ranges
            .iter()
            .filter_map(|s| {
                let (lo, hi) = s.split_once('-')?;
                let lo = lo.get(lo.len().checked_sub(3)?..)?.parse().ok()?;
                let hi = hi.get(..3)?.parse().ok()?;
                Some(lo..=hi)
            })
            .collect(),
    )
}

enum Mode {
    Datadog {
        service: String,
        status: String,
        consumer: String,
    },
    Statsd {
        style: Option<String>,
        hostname_in_prefix: bool,
        dicts: Arc<SharedDicts>,
    },
}

pub(super) struct Metrics {
    prefix: String,
    node: String,
    mode: Mode,
    ranges: Option<Vec<RangeInclusive<u16>>>,
    metrics: Vec<Metric>,
}

fn string(r: &mut ConfigReader<'_>, field: &'static str, default: &str) -> String {
    let s = r.string(field, default);
    if s.is_empty() {
        r.error(field, "length must be at least 1");
    }
    s
}

impl Metrics {
    pub fn read(r: &mut ConfigReader<'_>, dicts: Option<Arc<SharedDicts>>) -> Self {
        let node = hostname().replace('.', "_");
        let mut prefix = string(r, "prefix", "kong");
        let mut ids = Identifiers {
            consumer: Some("custom_id".into()),
            service: "service_name_or_host".into(),
            workspace: "workspace_id".into(),
        };
        let mut ranges = None;
        let datadog = dicts.is_none();
        let mode = if let Some(dicts) = dicts {
            ids.consumer = choice(
                r,
                "consumer_identifier_default",
                CONSUMERS,
                Some("custom_id"),
            );
            ids.service = choice(
                r,
                "service_identifier_default",
                SERVICES,
                Some("service_name_or_host"),
            )
            .unwrap();
            ids.workspace = choice(
                r,
                "workspace_identifier_default",
                WORKSPACES,
                Some("workspace_id"),
            )
            .unwrap();
            let style = choice(r, "tag_style", STYLES, None);
            let hostname_in_prefix =
                r.bool("hostname_in_prefix", Some(false)).unwrap() && style.is_none();
            if hostname_in_prefix {
                prefix.push_str(&format!(".node.{node}"));
            }
            ranges = status_ranges(r);
            Mode::Statsd {
                style,
                hostname_in_prefix,
                dicts,
            }
        } else {
            Mode::Datadog {
                service: string(r, "service_name_tag", "name"),
                status: string(r, "status_tag", "status"),
                consumer: string(r, "consumer_tag", "consumer"),
            }
        };
        Self {
            prefix,
            node,
            mode,
            ranges,
            metrics: read_metrics(r, datadog, &ids),
        }
    }

    pub fn allows(&self, status: u16) -> bool {
        self.ranges
            .as_ref()
            .is_none_or(|ranges| ranges.iter().any(|range| range.contains(&status)))
    }

    pub fn lines(&self, message: &Value) -> Vec<String> {
        let mut lines = Vec::with_capacity(self.metrics.len());
        let status = message["response"]["status"]
            .as_u64()
            .map(|n| n.to_string())
            .unwrap_or_else(|| "-".into());
        for metric in &self.metrics {
            let ids = &metric.ids;
            let service = &message["service"];
            let service_name = match ids.service.as_str() {
                "service_host" => service["host"].as_str(),
                "service_name" => service["name"].as_str(),
                "service_id" => service["id"].as_str(),
                _ => service["name"]
                    .as_str()
                    .or_else(|| service["host"].as_str()),
            };
            let consumer = ids.consumer.as_deref().and_then(|field| {
                message["consumer"][if field == "consumer_id" { "id" } else { field }].as_str()
            });
            let workspace = message[if ids.workspace == "workspace_id" {
                "workspace"
            } else {
                "workspace_name"
            }]
            .as_str();
            let route = &message["route"];
            let measurement = match metric.name.as_str() {
                "request_count" => Some(("request.count", 1)),
                "request_size" => Some((
                    "request.size",
                    message["request"]["size"].as_i64().unwrap_or(0),
                )),
                "response_size" => Some((
                    "response.size",
                    message["response"]["size"].as_i64().unwrap_or(0),
                )),
                "latency" => Some((
                    "latency",
                    message["latencies"]["request"].as_i64().unwrap_or(0),
                )),
                "upstream_latency" => Some((
                    "upstream_latency",
                    message["latencies"]["proxy"].as_i64().unwrap_or(-1),
                )),
                "kong_latency" => Some((
                    "kong_latency",
                    message["latencies"]["kong"].as_i64().unwrap_or(0),
                )),
                _ => None,
            };
            if message.get("session").is_some()
                && !matches!(metric.name.as_str(), "request_count" | "kong_latency")
            {
                continue;
            }
            let prefix = &self.prefix;
            let rate = &metric.rate;
            let code = metric.code;
            match &self.mode {
                Mode::Datadog {
                    service,
                    status: status_tag,
                    consumer: consumer_tag,
                } => {
                    let (name, value) = measurement.unwrap();
                    let service_name = service_name.unwrap_or("").replace('.', "_");
                    let mut line = format!(
                        "{prefix}.{name}:{value}|{code}{rate}|#{service}:{service_name},{status_tag}:{status}"
                    );
                    if let Some(id) = consumer {
                        let id = if ids.consumer.as_deref() == Some("consumer_id") {
                            id.replace('-', "_")
                        } else {
                            id.into()
                        };
                        line.push_str(&format!(",{consumer_tag}:{id}"));
                    }
                    for tag in &metric.tags {
                        line.push(',');
                        line.push_str(tag);
                    }
                    lines.push(line);
                }
                Mode::Statsd {
                    style,
                    hostname_in_prefix,
                    dicts,
                } => {
                    if metric.name == "shdict_usage" {
                        self.shdict(
                            &mut lines,
                            dicts,
                            style.as_deref(),
                            *hostname_in_prefix,
                            rate,
                        );
                        continue;
                    }
                    if matches!(measurement, Some((_, -1))) {
                        continue;
                    }
                    if let Some(style) = style {
                        if let Some((name, value)) = measurement {
                            let name = format!("{prefix}.{name}");
                            let value = format!("{value}|{code}{rate}");
                            if let Some(service) = service_name {
                                let route = route["name"].as_str().or_else(|| route["id"].as_str());
                                lines.push(tagged(
                                    style,
                                    &name,
                                    &value,
                                    &[
                                        ("service", Some(service)),
                                        ("route", route),
                                        ("workspace", workspace),
                                        ("consumer", consumer),
                                        ("node", Some(&self.node)),
                                        ("status", Some(&status)),
                                    ],
                                ));
                            } else {
                                lines.push(format!("{name}:{value}"));
                            }
                        }
                        continue;
                    }
                    let scope = if service.is_null() {
                        format!("{prefix}.global.unmatched")
                    } else {
                        format!(
                            "{prefix}.service.{}",
                            service_name.unwrap_or("unnamed").replace('.', "_")
                        )
                    };
                    if let Some((name, value)) = measurement {
                        lines.push(format!("{scope}.{name}:{value}|{code}{rate}"));
                        continue;
                    }
                    let line = match metric.name.as_str() {
                        "status_count" => Some(format!("{scope}.status.{status}:1|c{rate}")),
                        "unique_users" => consumer.map(|id| format!("{scope}.user.uniques:{id}|s")),
                        "request_per_user" => {
                            consumer.map(|id| format!("{scope}.user.{id}.request.count:1|c{rate}"))
                        }
                        "status_count_per_user" => consumer
                            .map(|id| format!("{scope}.user.{id}.status.{status}:1|c{rate}")),
                        "status_count_per_workspace" => workspace
                            .map(|id| format!("{scope}.workspace.{id}.status.{status}:1|c{rate}")),
                        "status_count_per_user_per_route" => {
                            consumer.zip(route["id"].as_str()).map(|(id, route)| {
                                format!(
                                    "{prefix}.route.{route}.user.{id}.status.{status}:1|c{rate}"
                                )
                            })
                        }
                        _ => unreachable!("validated metric"),
                    };
                    lines.extend(line);
                }
            }
        }
        lines
    }

    fn shdict(
        &self,
        lines: &mut Vec<String>,
        dicts: &SharedDicts,
        style: Option<&str>,
        in_prefix: bool,
        rate: &str,
    ) {
        // One reporting worker per process, shared across StatsD instances.
        static LAST: AtomicU64 = AtomicU64::new(0);
        let now = OffsetDateTime::now_utc().unix_timestamp() as u64;
        if LAST
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |last| {
                (now > last + 60).then_some(now)
            })
            .is_err()
        {
            return;
        }
        dicts.get("kong");
        for (dict, free, capacity) in dicts.usage() {
            for (field, value) in [("free_space", free), ("capacity", capacity)] {
                let value = format!("{value}|g{rate}");
                let prefix = &self.prefix;
                let node = &self.node;
                lines.push(if let Some(style) = style {
                    tagged(
                        style,
                        &format!("{prefix}.shdict.{field}"),
                        &value,
                        &[("node", Some(node)), ("shdict", Some(&dict))],
                    )
                } else if in_prefix {
                    format!("{prefix}.shdict.{dict}.{field}:{value}")
                } else {
                    format!("{prefix}.node.{node}.shdict.{dict}.{field}:{value}")
                });
            }
        }
    }
}

fn tagged(style: &str, name: &str, value: &str, tags: &[(&str, Option<&str>)]) -> String {
    let sep = if style == "dogstatsd" { ':' } else { '=' };
    let tags = tags
        .iter()
        .filter_map(|(k, v)| v.map(|v| format!("{k}{sep}{v}")))
        .collect::<Vec<_>>()
        .join(",");
    match style {
        "dogstatsd" => format!("{name}:{value}|#{tags}"),
        "influxdb" => format!("{name},{tags}:{value}"),
        "librato" => format!("{name}#{tags}:{value}"),
        "signalfx" => format!("{name}[{tags}]:{value}"),
        _ => unreachable!("validated tag style"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn read(value: Value, datadog: bool) -> Metrics {
        let mut r = ConfigReader::new(&value);
        let metrics = Metrics::read(&mut r, (!datadog).then(Arc::default));
        r.finish().unwrap();
        metrics
    }

    fn request() -> Value {
        json!({
            "request":{"size":41},"response":{"size":91,"status":200},
            "latencies":{"request":12,"proxy":10,"kong":2},
            "consumer":{"id":"a-b","username":"bob","custom_id":"robert"},
            "service":{"id":"s","name":"statsd.1","host":"test.local"},
            "route":{"name":"api","id":"r"},"workspace":"w","workspace_name":"default"
        })
    }

    #[test]
    fn statsd_defaults_and_unmatched_request() {
        let stats = read(json!({}), false);
        let lines = stats.lines(&request());
        assert_eq!(
            &lines[..12],
            [
                "kong.service.statsd_1.request.count:1|c",
                "kong.service.statsd_1.latency:12|ms",
                "kong.service.statsd_1.request.size:41|c",
                "kong.service.statsd_1.status.200:1|c",
                "kong.service.statsd_1.response.size:91|c",
                "kong.service.statsd_1.user.uniques:robert|s",
                "kong.service.statsd_1.user.robert.request.count:1|c",
                "kong.service.statsd_1.upstream_latency:10|ms",
                "kong.service.statsd_1.kong_latency:2|ms",
                "kong.service.statsd_1.user.robert.status.200:1|c",
                "kong.service.statsd_1.workspace.w.status.200:1|c",
                "kong.route.r.user.robert.status.200:1|c",
            ]
        );
        assert_eq!(lines.len(), 14);
        assert!(lines[12].contains(".shdict.kong.free_space:"));
        assert!(lines[13].contains(".shdict.kong.capacity:"));
        let unmatched = stats.lines(&json!({"response":{"status":404},"latencies":{"proxy":-1}}));
        assert!(unmatched.contains(&"kong.global.unmatched.status.404:1|c".to_owned()));
        assert!(!unmatched.iter().any(|s| s.contains("upstream_latency")
            || s.contains("shdict")
            || s.contains(".user.")));
    }

    #[test]
    fn statsd_identifiers_and_host_fallback() {
        let stats = read(
            json!({"prefix":"p","consumer_identifier_default":"username",
            "workspace_identifier_default":"workspace_name","metrics":[
                {"name":"unique_users","stat_type":"set"},
                {"name":"request_per_user","consumer_identifier":"consumer_id","service_identifier":"service_id","stat_type":"counter","sample_rate":0.1},
                {"name":"latency","service_identifier":"service_name","stat_type":"gauge","sample_rate":1},
                {"name":"status_count_per_workspace","stat_type":"counter","sample_rate":1}
            ]}),
            false,
        );
        let mut msg = request();
        msg["service"]["name"] = Value::Null;
        assert_eq!(
            stats.lines(&msg),
            [
                "p.service.test_local.user.uniques:bob|s",
                "p.service.s.user.a-b.request.count:1|c|@0.1",
                "p.service.unnamed.latency:12|g",
                "p.service.test_local.workspace.default.status.200:1|c",
            ]
        );
    }

    #[test]
    fn tag_styles_skip_user_metrics_and_hostname_prefix() {
        for (style, expected) in [
            (
                "dogstatsd",
                "kong.request.size:41|h|#service:statsd.1,route:api,workspace:w,consumer:bob,node:node,status:200",
            ),
            (
                "influxdb",
                "kong.request.size,service=statsd.1,route=api,workspace=w,consumer=bob,node=node,status=200:41|h",
            ),
            (
                "librato",
                "kong.request.size#service=statsd.1,route=api,workspace=w,consumer=bob,node=node,status=200:41|h",
            ),
            (
                "signalfx",
                "kong.request.size[service=statsd.1,route=api,workspace=w,consumer=bob,node=node,status=200]:41|h",
            ),
        ] {
            let mut stats = read(
                json!({"tag_style":style,"hostname_in_prefix":true,"metrics":[
                    {"name":"request_size","stat_type":"histogram","consumer_identifier":"username"},
                    {"name":"unique_users","stat_type":"set"}
                ]}),
                false,
            );
            stats.node = "node".into();
            assert_eq!(stats.lines(&request()), [expected]);
        }
    }

    #[test]
    fn allow_status_codes_is_inclusive() {
        let stats = read(json!({"allow_status_codes":["200-204","400-404"]}), false);
        for status in [200, 201, 204, 400, 404] {
            assert!(stats.allows(status));
        }
        for status in [205, 301, 500] {
            assert!(!stats.allows(status));
        }
        assert!(!read(json!({"allow_status_codes":[]}), false).allows(200));
        assert!(read(json!({}), false).allows(500));
    }

    #[test]
    fn datadog_defaults_custom_tags_and_serviceless() {
        let dd = read(json!({}), true);
        let msg = request();
        let lines = dd.lines(&msg);
        assert_eq!(lines.len(), 6);
        assert_eq!(
            lines[2],
            "kong.request.size:41|ms|#name:statsd_1,status:200,consumer:robert,app:kong"
        );
        let dd = read(
            json!({"metrics":[
                {"name":"latency","stat_type":"distribution","tags":["T2:V2:V3","T4"]},
                {"name":"request_count","stat_type":"meter","consumer_identifier":"consumer_id","sample_rate":0}
            ]}),
            true,
        );
        assert_eq!(
            dd.lines(&msg),
            [
                "kong.latency:12|d|#name:statsd_1,status:200,T2:V2:V3,T4",
                "kong.request.count:1|m|@0|#name:statsd_1,status:200,consumer:a_b"
            ]
        );
        assert_eq!(
            dd.lines(&json!({"response":{"status":503}}))[1],
            "kong.request.count:1|m|@0|#name:,status:503"
        );
    }
}
