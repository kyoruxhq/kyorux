use kyorux_router::{NetworkSpec, RequestInfo, RouteSpec, Router, ServiceSpec, Uuid};

fn route(id: u128, paths: &[&str]) -> RouteSpec {
    RouteSpec {
        id: Uuid::from_u128(id),
        paths: strings(paths),
        ..RouteSpec::default()
    }
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).into()).collect()
}

fn service(id: u128) -> ServiceSpec {
    ServiceSpec {
        id: Uuid::from_u128(id),
        protocol: "http".into(),
        host: "upstream.example".into(),
        port: None,
        path: None,
    }
}

fn router(routes: impl IntoIterator<Item = RouteSpec>) -> Router {
    Router::new(routes.into_iter().map(|route| {
        let id = route.id.as_u128() + 100;
        (route, service(id))
    }))
    .unwrap()
}

fn request(path: &str) -> RequestInfo<'_> {
    RequestInfo {
        method: "GET",
        host: None,
        path,
        headers: &[],
        scheme: "http",
        destination_port: None,
        ..RequestInfo::default()
    }
}

fn assert_route(router: &Router, request: &RequestInfo<'_>, expected: u128) {
    let matched = router.r#match(request).unwrap();
    assert_eq!(matched.route_id.as_u128(), expected, "{request:?}");
    assert_eq!(matched.service_id.as_u128(), expected + 100, "{request:?}");
}

// spec/01-unit/08-router_spec.lua [overlapping prefixes] and [both regex and prefix].
#[test]
fn splits_paths_by_regex_and_prefix_length() {
    let mut mixed = route(
        1,
        &["/foo", "/foo/bar/baz", r"~/foo/\d+", "~/numbers", "/other"],
    );
    mixed.hosts = Some(strings(&["domain-1.org"]));
    mixed.regex_priority = 100;
    let mut medium = route(2, &["/foo/bar"]);
    medium.hosts = mixed.hosts.clone();
    let router = router([mixed, medium]);

    for (path, expected, prefix) in [
        ("/foo", 1, "/foo"),
        ("/foo/bar", 2, "/foo/bar"),
        ("/foo/bar/baz/more", 1, "/foo/bar/baz"),
        ("/foo/123", 1, "/foo/123"),
        ("/numbers", 1, "/numbers"),
        ("/other", 1, "/other"),
    ] {
        let request = RequestInfo {
            host: Some("domain-1.org"),
            ..request(path)
        };
        assert_route(&router, &request, expected);
        assert_eq!(
            router.r#match(&request).unwrap().matched_path.as_deref(),
            Some(prefix)
        );
    }
}

// spec/01-unit/08-router_spec.lua [uri regex], plus explicit regex priority and ATC ties.
#[test]
fn regex_priority_precedes_uuid_and_regex_beats_exact_prefix() {
    let mut high = route(1, &[r"~/route/persons/(\d{3})"]);
    high.regex_priority = 5;
    let low = route(2, &[r"~/route/persons/\d{3}/following"]);
    let mut exact = route(3, &["/route/persons/456/following"]);
    exact.regex_priority = 100;

    let router = router([exact, low, high]);
    assert_route(&router, &request("/route/persons/456/following"), 1);
    assert_route(&router, &request("/route/persons/456"), 1);
    assert!(
        router
            .r#match(&request("/extra/route/persons/456"))
            .is_none()
    );
}

#[test]
fn equal_priorities_use_atc_uuid_order_even_for_split_routes() {
    let first = route(1, &["/target"]);
    let second = route(2, &["/target"]);
    for routes in [[first.clone(), second.clone()], [second.clone(), first]] {
        assert_route(&router(routes), &request("/target"), 2);
    }

    // Kong's v5 UUID for route 1's second group sorts above route 2's UUID.
    let split = route(1, &["/unrelated", "/target"]);
    assert_route(&router([split, second]), &request("/target"), 1);
}

// spec/01-unit/08-router_spec.lua [wildcard host], [host] and edge-cases.
#[test]
fn host_and_method_specificity() {
    let mut wildcard = route(4, &[]);
    wildcard.hosts = Some(strings(&["*.route.com", "route.*"]));
    let mut plain = route(1, &[]);
    plain.hosts = Some(strings(&["foo.route.com"]));
    let mut method = route(3, &[]);
    method.methods = strings(&["TRACE"]);
    let mut combined = route(2, &["/route-4"]);
    combined.hosts = wildcard.hosts.clone();
    combined.methods = strings(&["POST", "PUT", "PATCH"]);
    let router = router([wildcard, method, plain, combined]);

    for (host, method, path, expected) in [
        ("foo.route.com:123", "TRACE", "/", 1),
        ("x.y.route.com", "GET", "/", 4),
        ("route.org", "GET", "/", 4),
        ("other.org", "TRACE", "/", 3),
        ("foo.route.com", "PUT", "/route-4/x", 2),
        ("foo.route.com", "GET", "/route-4/x", 1),
        ("foo.route.com", "PUT", "/x/route-4", 1),
    ] {
        assert_route(
            &router,
            &RequestInfo {
                host: Some(host),
                method,
                ..request(path)
            },
            expected,
        );
    }
    assert!(
        router
            .r#match(&RequestInfo {
                host: Some("notroute.com"),
                ..request("/")
            })
            .is_none()
    );
}

// spec/01-unit/08-router_spec.lua port-specific [host] and [wildcard host] cases.
// kong/router/fields.lua uses the effective listener port when Host omits it.
#[test]
fn host_port_overrides_listener_port() {
    let mut any = route(1, &[]);
    any.hosts = Some(strings(&["route.*"]));
    let mut port = route(2, &[]);
    port.hosts = Some(strings(&[
        "route.*:123",
        "*.route.net:123",
        "domain-3.org:321",
    ]));
    let router = router([port, any]);

    for (host, listener_port, expected) in [
        ("route.org", None, Some(1)),
        ("route.org", Some(123), Some(2)),
        ("route.org:456", Some(123), Some(1)),
        ("route.org:123", Some(456), Some(2)),
        ("foo.route.net:123", None, Some(2)),
        ("foo.route.net:456", None, None),
        ("domain-3.org:321", None, Some(2)),
        ("domain-3.org:320", Some(321), None),
    ] {
        let request = RequestInfo {
            host: Some(host),
            destination_port: listener_port,
            ..request("/")
        };
        assert_eq!(
            router
                .r#match(&request)
                .map(|result| result.route_id.as_u128()),
            expected,
            "{request:?}"
        );
    }
}

// spec/01-unit/08-router_spec.lua [headers], [headers + uri] and header-count precedence.
#[test]
fn all_header_names_and_any_header_value_must_match() {
    let mut long = route(2, &["/my-route/hello"]);
    long.headers
        .insert("VERSION".into(), strings(&["V1", "v2"]));
    let mut many = route(1, &["/my-route"]);
    many.headers = long.headers.clone();
    many.headers
        .insert("Location".into(), strings(&["us-east"]));
    many.headers.insert(
        "USER_AGENT".into(),
        strings(&[r"~*Windows|Linux|os\s+x\s*[\d._]+"]),
    );
    let router = router([long, many]);

    let request = request("/my-route/hello/world");
    let headers = [
        ("Version", "v3"),
        ("version", "V1"),
        ("LOCATION", "US-EAST"),
        ("User-Agent", "Mac OS X 11.1"),
    ];
    assert_route(
        &router,
        &RequestInfo {
            headers: &headers,
            ..request
        },
        1,
    );
    assert_route(
        &router,
        &RequestInfo {
            headers: &headers[..3],
            ..request
        },
        2,
    );
    assert!(
        router
            .r#match(&RequestInfo {
                headers: &headers[..1],
                ..request
            })
            .is_none()
    );
}

// spec/01-unit/08-router_spec.lua exec() optional, named, empty and normalized captures.
#[test]
fn captures_and_matched_prefix_come_from_atc() {
    let router = router([
        route(1, &[r"~/(users/)?1984/(?<subpath>profile)$"]),
        route(
            2,
            &[r"~/users/(?P<fullname>[a-zA-Z\s\d%]+)/profile/?(?P<scope>[a-z]*)"],
        ),
        route(3, &[r"~/users/\d+/profile"]),
        route(4, &["/plain"]),
    ]);

    let optional = router
        .r#match(&request("/1984/profile"))
        .unwrap()
        .captures
        .unwrap();
    assert!(!optional.contains_key("1"));
    assert_eq!(optional["2"], "profile");
    assert_eq!(optional["subpath"], "profile");

    let captured = router
        .r#match(&request("/users/%6aohn%20doe/profile"))
        .unwrap();
    assert_eq!(
        captured.matched_path.as_deref(),
        Some("/users/john doe/profile")
    );
    assert_eq!(captured.upstream_uri, "/");
    let captures = captured.captures.unwrap();
    assert_eq!(captures["0"], "/users/john doe/profile");
    assert_eq!(captures["1"], "john doe");
    assert_eq!(captures["fullname"], "john doe");
    assert_eq!(captures["2"], "");
    assert_eq!(captures["scope"], "");

    let regex = router
        .r#match(&request("/users/123/profile/hello/world"))
        .unwrap();
    assert_eq!(regex.matched_path.as_deref(), Some("/users/123/profile"));
    assert_eq!(regex.upstream_uri, "/hello/world");
    assert!(regex.captures.is_none());
    assert!(
        router
            .r#match(&request("/plain/foo"))
            .unwrap()
            .captures
            .is_none()
    );
}

// spec/01-unit/08-router_spec.lua exec() path normalization, encoded paths and literal quoting.
#[test]
fn normalizes_request_path_without_reinterpreting_configured_paths() {
    let router = router([
        route(1, &["/endel%2Fst"]),
        route(2, &["/plain"]),
        route(3, &[r"/\"]),
        route(4, &[r##"/mixed\"#more"##]),
        route(5, &[r"~/reg%65x/\d+"]),
    ]);

    let matched = router
        .r#match(&request("/x//%2E%2e/endel%2fst/a//b?query=/ignored"))
        .unwrap();
    assert_eq!(matched.route_id.as_u128(), 1);
    assert_eq!(matched.upstream_uri, "/a/b");
    assert_route(&router, &request("/pl%61in"), 2);
    assert_route(&router, &request(r"/%5c"), 3);
    assert_route(&router, &request(r##"/mixed\"#more"##), 4);
    assert!(router.r#match(&request("/reg%65x/123")).is_none());
    assert!(router.r#match(&request("/plain/%ff")).is_none());
}

// spec/01-unit/08-router_spec.lua exec() preserve Host header, plus the direct
// upstream authority rule in kong/runloop/balancer/init.lua.
#[test]
fn preserves_raw_host_or_uses_service_authority() {
    let mut preserve = route(1, &["/my-route"]);
    preserve.preserve_host = true;
    preserve.protocols = strings(&["https"]);
    let mut upstream = service(7);
    upstream.protocol = "https".into();
    upstream.port = Some(443);
    upstream.path = Some("/service".into());
    let mut non_default = upstream.clone();
    non_default.id = Uuid::from_u128(8);
    non_default.port = Some(80);
    let router = Router::new([
        (preserve, upstream.clone()),
        (route(2, &["/default"]), upstream),
        (route(3, &["/explicit"]), non_default),
    ])
    .unwrap();

    let matched = router
        .r#match(&RequestInfo {
            host: Some("Domain.Org:8888"),
            ..request("/my-route/hello")
        })
        .unwrap();
    assert_eq!(matched.route_protocols, ["https"]);
    assert_eq!(matched.service_id.as_u128(), 7);
    assert_eq!(matched.upstream_uri, "/service/hello");
    assert_eq!(matched.upstream_host.as_deref(), Some("Domain.Org:8888"));
    assert_eq!(
        router.r#match(&request("/my-route")).unwrap().upstream_host,
        None
    );
    assert_eq!(
        router
            .r#match(&request("/default"))
            .unwrap()
            .upstream_host
            .as_deref(),
        Some("upstream.example")
    );
    assert_eq!(
        router
            .r#match(&request("/explicit"))
            .unwrap()
            .upstream_host
            .as_deref(),
        Some("upstream.example:80")
    );
}

#[test]
fn rejects_unsupported_config_with_route_context() {
    let mut base = route(1, &["/"]);
    base.name = Some("example".into());
    let endpoint = NetworkSpec {
        ip: None,
        port: Some(123),
    };
    for (field, route) in [
        (
            "expression",
            RouteSpec {
                expression: Some(String::new()),
                ..base.clone()
            },
        ),
        (
            "snis",
            RouteSpec {
                snis: strings(&["example.com"]),
                protocols: strings(&["http"]),
                ..base.clone()
            },
        ),
        (
            "sources",
            RouteSpec {
                sources: vec![endpoint.clone()],
                ..base.clone()
            },
        ),
        (
            "destinations",
            RouteSpec {
                destinations: vec![endpoint],
                ..base.clone()
            },
        ),
        (
            "path_handling",
            RouteSpec {
                path_handling: "v2".into(),
                ..base.clone()
            },
        ),
        (
            "protocol",
            RouteSpec {
                protocols: strings(&["http", "grpc"]),
                ..base.clone()
            },
        ),
        (
            "~/(",
            RouteSpec {
                paths: strings(&["~/("]),
                ..base.clone()
            },
        ),
        (
            "header",
            RouteSpec {
                headers: [("Host".into(), strings(&["example.com"]))].into(),
                ..base.clone()
            },
        ),
    ] {
        let err = Router::new([(route, service(1))])
            .err()
            .expect("expected an error");
        assert!(err.contains("example") && err.contains(field), "{err}");
    }
    let err = Router::new([(base.clone(), service(1)), (base, service(2))])
        .err()
        .expect("expected duplicate route error");
    assert!(
        err.contains("example") && err.contains("duplicate id"),
        "{err}"
    );
}

#[test]
fn limits_regex_sources_before_building_atc_expressions() {
    let long = "a".repeat(8193);
    let path = route(1, &[&format!("~{long}")]);
    let mut header = route(2, &["/"]);
    header
        .headers
        .insert("x-test".into(), vec![format!("~*{long}")]);
    for (spec, field) in [(path, "path"), (header, "x-test")] {
        let err = Router::new([(spec, service(1))]).err().unwrap();
        assert!(err.contains(field) && err.contains("8192"), "{err}");
        assert!(!err.contains(&long));
    }
}
