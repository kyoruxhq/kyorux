use std::time::Duration;

use http::StatusCode;
use serde_json::json;

use super::*;
use kyorux_pdk::{LogContext, ResponseSource};

#[test]
fn exporter_escapes_labels_and_sums_across_workers() {
    let metrics = Arc::new(Metrics::default());
    let plugin = Prometheus {
        metrics: metrics.clone(),
        per_consumer: true,
        ai: false,
        status: true,
        latency: true,
        bandwidth: true,
    };
    let record = |ms| {
        let log = LogContext {
            status: Some(StatusCode::BAD_REQUEST),
            source: ResponseSource::Service,
            route: Some("example"),
            service: Some("example.test"),
            ingress_bytes: 37,
            egress_bytes: 68,
            request_time: Duration::from_millis(ms + 2),
            gateway_time: Duration::from_millis(ms),
            upstream_time: Some(Duration::from_millis(25)),
        };
        metrics.record(&plugin, &log, log.route.unwrap(), "\\root\"quote\nnext");
    };
    std::thread::scope(|scope| {
        scope.spawn(|| record(2));
        scope.spawn(|| record(6001));
    });

    let output = metrics.render(true);
    let status = r#"kong_http_requests_total{service="example.test",route="example",code="400",source="service",workspace="default",consumer="\\root\"quote\nnext"} 2"#;
    let ingress = r#"kong_bandwidth_bytes{service="example.test",route="example",direction="ingress",workspace="default",consumer="\\root\"quote\nnext"} 74"#;
    let latency = r#"service="example.test",route="example",workspace="default""#;
    let lines: Vec<_> = output.lines().collect();
    assert!(lines.contains(&status));
    assert!(lines.contains(&ingress));
    for (name, buckets, sum) in [
        ("kong_kong_latency_ms", &[(2, 1), (6000, 1)][..], 6003),
        (
            "kong_upstream_latency_ms",
            &[(25, 2), (50, 2), (60000, 2)],
            50,
        ),
        (
            "kong_request_latency_ms",
            &[(25, 1), (5000, 1), (10000, 2)],
            6007,
        ),
    ] {
        for (limit, value) in buckets {
            assert!(
                lines.contains(
                    &format!(r#"{name}_bucket{{{latency},le="{limit}"}} {value}"#).as_str()
                )
            );
        }
        assert!(lines.contains(&format!(r#"{name}_bucket{{{latency},le="+Inf"}} 2"#).as_str()));
        assert!(lines.contains(&format!("{name}_count{{{latency}}} 2").as_str()));
        assert!(lines.contains(&format!("{name}_sum{{{latency}}} {sum}").as_str()));
        let mut previous = 0;
        for line in lines
            .iter()
            .filter(|line| line.starts_with(&format!("{name}_bucket")))
        {
            let limit = line
                .split_once(r#"le=""#)
                .unwrap()
                .1
                .split('"')
                .next()
                .unwrap();
            let limit = if limit == "+Inf" {
                u64::MAX
            } else {
                limit.parse().unwrap()
            };
            assert!(limit > previous, "{line}");
            previous = limit;
        }
    }

    assert!(!output.contains(&format!(
        r#"kong_kong_latency_ms_bucket{{{latency},le="1"}}"#
    )));
    assert!(!metrics.render(false).contains("kong_http_requests_total"));
}

#[test]
fn schema_validates_switches_and_names_unsupported_fields() {
    let factory = PrometheusFactory(Arc::default());
    assert!(factory.build(&json!(null), PluginScope::default()).is_ok());
    assert!(
        factory
            .build(
                &json!({"ai_metrics": true, "upstream_health_metrics": true}),
                PluginScope::default()
            )
            .is_ok()
    );
    let errors = factory
        .build(
            &json!({
                "ai_metrics": "true",
                "latency_metrics": "true",
                "upstream_health_metrics": "true",
                "unknown": false,
            }),
            PluginScope::default(),
        )
        .err()
        .unwrap();
    for field in [
        "ai_metrics",
        "latency_metrics",
        "upstream_health_metrics",
        "unknown",
    ] {
        assert!(
            errors
                .iter()
                .any(|error| error.path == format!("config.{field}")),
            "{errors:?}"
        );
    }
}

#[test]
fn small_byte_budget_evicts_cold_consumers_and_keeps_hot_metrics() {
    let metrics = Arc::new(Metrics::with_capacities(8192, 8192));
    let plugin = Prometheus {
        metrics: metrics.clone(),
        per_consumer: true,
        ai: false,
        status: true,
        latency: false,
        bandwidth: false,
    };
    let log = LogContext {
        status: Some(StatusCode::OK),
        source: ResponseSource::Service,
        route: Some("example"),
        service: Some("svc"),
        ingress_bytes: 0,
        egress_bytes: 0,
        request_time: Duration::ZERO,
        gateway_time: Duration::ZERO,
        upstream_time: None,
    };
    for i in 0..100 {
        metrics.record(&plugin, &log, "example", &format!("client-{i}"));
        metrics.record(&plugin, &log, "example", "hot");
    }
    let rendered = metrics.render(true);
    let lines: Vec<_> = rendered
        .lines()
        .filter(|l| l.starts_with("kong_http_requests_total{"))
        .collect();
    assert!(lines.len() < 100);
    assert!(!lines.iter().any(|l| l.contains(r#"consumer="client-0""#)));
    assert!(
        lines
            .iter()
            .any(|l| l.ends_with(r#"consumer="client-99"} 1"#))
    );
    assert!(lines.iter().any(|l| l.ends_with(r#"consumer="hot"} 100"#)));
}

#[test]
fn ai_metrics_group_namespaces_and_skip_empty_usage() {
    let metrics = Metrics::default();
    let mut fields = kyorux_pdk::LogFields::default();
    fields.fields.insert("ai".into(), json!({
        "proxy": {
            "meta": {"provider_name":"openai","request_model":"chat","llm_latency":251},
            "usage": {"cost":0.012, "prompt_tokens":3, "completion_tokens":0, "total_tokens":3}
        },
        "request": {"meta":{"provider_name":"openai","request_model":"chat"}},
        "response": {"cache":{"cache_status":"hit", "vector_db":"db", "embeddings_provider":"p", "embeddings_model":"m"}}
    }));
    metrics.record_ai(&fields);
    let out = metrics.render(true);
    let labels = r#"ai_provider="openai",ai_model="chat",cache_status="",vector_db="",embeddings_provider="",embeddings_model="""#;
    assert!(out.contains(&format!(
        r#"kong_ai_llm_requests_total{{{labels},workspace="default"}} 2"#
    )));
    assert!(out.contains(&format!(
        r#"kong_ai_llm_cost_total{{{labels},workspace="default"}} 0.012"#
    )));
    for token in ["prompt_tokens", "total_tokens"] {
        assert!(out.contains(&format!(
            r#"kong_ai_llm_tokens_total{{{labels},token_type="{token}",workspace="default"}} 3"#
        )));
    }
    assert!(out.contains(&format!(
        r#"kong_ai_llm_provider_latency_ms_bucket{{{labels},workspace="default",le="500"}} 1"#
    )));
    assert!(out.contains(r#"cache_status="hit",vector_db="db",embeddings_provider="p",embeddings_model="m",workspace="default"} 1"#));
    assert!(!out.contains("completion_tokens"));
    assert!(!metrics.render(false).contains("kong_ai_llm"));
}
