use std::time::Duration;

use kyorux_config::{Algorithm, Config, HashInput};

#[test]
fn nested_and_flat_targets_follow_kong_uuid_seeds_and_defaults() {
    let config = Config::parse(
        r#"
_format_version: '3.0'
upstreams:
  - name: pool.test
    host_header: backend.test:8080
    tags: [edge]
    targets:
      - target: '127.000.000.001'
targets:
  - upstream: pool.test
    target: '[::1]:8042'
    weight: 0
  - upstream: {id: 0a9ab367-bdfc-59ce-ab4b-152ed60b8609}
    target: '127.0.0.2:8042'
"#,
    )
    .unwrap();
    let upstream = &config.upstreams()[0];
    assert_eq!(
        upstream.id.to_string(),
        "0a9ab367-bdfc-59ce-ab4b-152ed60b8609"
    );
    assert_eq!(upstream.tags.as_deref().unwrap(), ["edge"]);
    assert_eq!(upstream.algorithm, Algorithm::RoundRobin);
    assert_eq!(upstream.hash_on, HashInput::None);
    assert_eq!(upstream.host_header.as_deref(), Some("backend.test:8080"));
    assert_eq!(upstream.slots, 10_000);
    let active = &upstream.healthchecks.active;
    assert_eq!(active.timeout, Duration::from_secs(1));
    assert_eq!(active.concurrency, 10);
    assert_eq!(active.healthy_interval, Duration::ZERO);
    assert_eq!(active.unhealthy_interval, Duration::ZERO);
    assert_eq!(active.thresholds.healthy_statuses, [200, 302]);
    assert_eq!(
        active.thresholds.unhealthy_statuses,
        [429, 404, 500, 501, 502, 503, 504, 505]
    );
    assert_eq!(
        upstream.healthchecks.passive.unhealthy_statuses,
        [429, 500, 503]
    );

    let [flat, object, nested] = config.targets() else {
        panic!("expected three targets")
    };
    assert_eq!(flat.id.to_string(), "b47f9300-d5e9-5cb7-ae15-84c7925afd31");
    assert_eq!(flat.host, "[0000:0000:0000:0000:0000:0000:0000:0001]");
    assert_eq!(flat.weight, 0);
    assert_eq!(
        object.id.to_string(),
        "d4c49f86-b5e5-56f8-a43a-fde8f7eba51f"
    );
    assert_eq!(
        nested.id.to_string(),
        "525394a0-7107-59bc-87ec-7785d056fa0b"
    );
    assert_eq!(
        (&*nested.host, nested.port, nested.weight),
        ("127.0.0.1", 8000, 100)
    );
    assert!(
        config
            .targets()
            .iter()
            .all(|target| target.upstream == upstream.id)
    );
}

#[test]
fn hashes_follow_shorthand_and_validate_field_dependencies() {
    let config = Config::parse(
        r#"
_format_version: '3.0'
upstreams:
  - name: cookie.test
    hash_on: cookie
    hash_on_cookie: session
  - name: header.test
    hash_on: header
    hash_on_header: X-Key
    hash_fallback: query_arg
    hash_fallback_query_arg: key
  - name: latency.test
    algorithm: latency
    hash_on: none
"#,
    )
    .unwrap();
    assert_eq!(
        config.upstreams()[0].algorithm,
        Algorithm::ConsistentHashing
    );
    assert_eq!(
        config.upstreams()[0].hash_on,
        HashInput::Cookie {
            name: "session".into(),
            path: "/".into()
        }
    );
    assert_eq!(
        config.upstreams()[1].hash_on,
        HashInput::Header("x-key".into())
    );
    assert_eq!(
        config.upstreams()[1].hash_fallback,
        HashInput::QueryArg("key".into())
    );
    assert_eq!(config.upstreams()[2].algorithm, Algorithm::Latency);

    let invalid = Config::parse(
        r#"
_format_version: '3.0'
upstreams:
  - name: 127.0.0.1
    slots: 65537
    hash_on: query_arg
    hash_fallback: header
    healthchecks:
      active:
        type: invalid
        healthy: {interval: -1}
      passive:
        unhealthy: {http_statuses: [99]}
    targets:
      - target: 'backend:65536'
        weight: -1
  - name: pool.test
    hash_on: header
    hash_fallback: header
    hash_on_header: X-Key
    hash_fallback_header: X-Key
targets:
  - upstream: missing.test
    target: 'backend:80'
"#,
    )
    .unwrap_err()
    .to_string();
    for field in [
        "upstreams[0].name",
        "upstreams[0].slots",
        "upstreams[0].hash_on_query_arg",
        "upstreams[0].hash_fallback_header",
        "upstreams[0].healthchecks.active.type",
        "upstreams[0].healthchecks.active.healthy.interval",
        "upstreams[0].healthchecks.passive.unhealthy.http_statuses[0]",
        "upstreams[0].targets[0].target",
        "upstreams[0].targets[0].weight",
        "upstreams[1].hash_fallback_header",
        "targets[0].upstream",
    ] {
        assert!(invalid.contains(field), "{field} missing from {invalid}");
    }
}
