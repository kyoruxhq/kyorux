use kyorux_router::{NetworkSpec, RequestInfo, RouteSpec, Router, RouterFlavor, ServiceSpec, Uuid};

fn route(id: u128, paths: &[&str]) -> RouteSpec {
    RouteSpec {
        id: Uuid::from_u128(id),
        paths: paths.iter().map(|path| (*path).into()).collect(),
        ..RouteSpec::default()
    }
}

fn service(path: &str) -> ServiceSpec {
    ServiceSpec {
        id: Uuid::nil(),
        protocol: "http".into(),
        host: "upstream.example".into(),
        port: None,
        path: Some(path.into()),
    }
}

fn request(path: &str) -> RequestInfo<'_> {
    RequestInfo {
        method: "GET",
        path,
        scheme: "http",
        ..RequestInfo::default()
    }
}

// spec/01-unit/08-router_spec.lua ["expressions"]: segment ranges, network fields
// and net.port alias, explicit route priority near the upper bound.
#[test]
fn expression_fields_and_priority() {
    let high = RouteSpec {
        expression: Some(
            concat!(
                "http.host == \"example.test\" && net.port == 8000 && ",
                "net.src.ip in 192.0.2.0/24 && net.src.port == 12345 && ",
                "net.dst.ip == 2001:db8::1 && tls.sni == \"example.test\" && ",
                "net.protocol == \"https\" && http.path.segments.1_2 == \"bar/baz\" && ",
                "http.path.segments.0 == \"foo\" && http.path.segments.len == 3 && ",
                r##"http.path ~ r#"^/foo/(?P<section>bar)"#"##
            )
            .into(),
        ),
        priority: (1 << 46) - 1,
        ..route(1, &[])
    };
    let low = RouteSpec {
        expression: Some(r#"http.method == "GET" && http.path ^= "/foo""#.into()),
        priority: (1 << 46) - 2,
        ..route(2, &[])
    };
    let fallback = route(3, &["/foo/bar/baz"]);
    let router = Router::with_flavor(
        RouterFlavor::Expressions,
        [
            (low, service("/low")),
            (high, service("/high")),
            (fallback, service("/fallback")),
        ],
    )
    .unwrap();
    let input = RequestInfo {
        host: Some("example.test"),
        scheme: "https",
        sni: Some("example.test"),
        source: Some("192.0.2.45:12345".parse().unwrap()),
        destination_ip: Some("2001:db8::1".parse().unwrap()),
        destination_port: Some(8000),
        ..request("/foo/extra/../bar/baz/")
    };
    let matched = router.r#match(&input).unwrap();
    assert_eq!(matched.route_id.as_u128(), 1);
    assert_eq!(matched.upstream_uri, "/high/baz/");
    let capture = matched.captures.unwrap();
    assert_eq!(capture["0"], "/foo/bar");
    assert_eq!(capture["section"], "bar");
    for variation in [
        RequestInfo { sni: None, ..input },
        RequestInfo {
            scheme: "http",
            ..input
        },
        RequestInfo {
            source: Some("192.0.2.45:23456".parse().unwrap()),
            ..input
        },
        RequestInfo {
            destination_ip: Some("2001:db8::2".parse().unwrap()),
            ..input
        },
        RequestInfo {
            host: Some("example.test:80"),
            ..input
        },
        RequestInfo {
            path: "/foo/bar/baz/qux",
            ..input
        },
    ] {
        assert_eq!(router.r#match(&variation).unwrap().route_id.as_u128(), 2);
    }
    assert_eq!(
        router
            .r#match(&RequestInfo {
                host: Some("example.test:8000"),
                destination_port: Some(80),
                ..input
            })
            .unwrap()
            .route_id
            .as_u128(),
        1
    );
}

#[test]
fn expressions_translate_network_records() {
    let route = RouteSpec {
        sources: vec![
            NetworkSpec {
                ip: Some("192.0.2.127/24".into()),
                port: Some(12345),
            },
            NetworkSpec {
                ip: Some("2001:db8:0:1::/64".into()),
                port: None,
            },
        ],
        destinations: vec![NetworkSpec {
            ip: None,
            port: Some(443),
        }],
        ..route(1, &[])
    };
    let router = Router::with_flavor(RouterFlavor::Expressions, [(route, service("/"))]).unwrap();
    for (source, port, matches) in [
        ("192.0.2.2:12345", 443, true),
        ("192.0.2.2:12346", 443, false),
        ("192.0.3.2:12345", 443, false),
        ("[2001:db8:0:1::2]:12346", 443, true),
        ("192.0.2.2:12345", 80, false),
    ] {
        assert_eq!(
            router
                .r#match(&RequestInfo {
                    source: Some(source.parse().unwrap()),
                    destination_port: Some(port),
                    ..request("/test")
                })
                .is_some(),
            matches
        );
    }
}

// spec/01-unit/08-router_spec.lua: wildcard ports use the scheme's default in
// traditional. An explicit authority can narrow the indexed host candidates.
#[test]
fn traditional_wildcard_ports_and_ipv6() {
    let host = |id, name: &str| RouteSpec {
        hosts: Some(vec![name.into()]),
        ..route(id, &[])
    };
    let router = Router::with_flavor(
        RouterFlavor::Traditional,
        [
            (host(1, "route.*"), service("/")),
            (host(2, "route.*:80"), service("/")),
            (host(3, "route.*:123"), service("/")),
            (host(4, "::21"), service("/")),
            (host(5, "[::21]:321"), service("/")),
        ],
    )
    .unwrap();
    for (host, expected) in [
        ("route.org", 2),
        ("route.org:80", 2),
        ("route.org:123", 3),
        ("route.org:443", 1),
        ("[::21]:321", 5),
        ("[::21]:654", 4),
        ("[::21]", 4),
    ] {
        let input = RequestInfo {
            host: Some(host),
            destination_port: Some(8000),
            ..request("/")
        };
        assert_eq!(
            router.r#match(&input).unwrap().route_id.as_u128(),
            expected,
            "{host}"
        );
    }
}

// spec/01-unit/08-router_spec.lua: regex_priority only ranks regex paths,
// which win over a prefix. A path's named and numbered captures exclude the
// synthetic postfix group.
#[test]
fn traditional_path_priority_and_captures() {
    let prefix = RouteSpec {
        regex_priority: 100,
        ..route(1, &["/users/1234/profile", "/users/me"])
    };
    let low = RouteSpec {
        regex_priority: 1,
        ..route(2, &[r"~/users/\d+/profile"])
    };
    let high = RouteSpec {
        regex_priority: 2,
        ..route(3, &[r"~/users/(?<user>\d+)"])
    };
    let router = Router::with_flavor(
        RouterFlavor::Traditional,
        [
            (prefix, service("/prefix")),
            (low, service("/low")),
            (high, service("/high")),
        ],
    )
    .unwrap();
    let m = router.r#match(&request("/users/1234/profile")).unwrap();
    assert_eq!(m.route_id.as_u128(), 3);
    assert_eq!(m.upstream_uri, "/high/profile");
    assert_eq!(m.matched_path.as_deref(), Some("/users/1234"));
    let captures = m.captures.unwrap();
    assert_eq!(captures["user"], "1234");
    assert_eq!(captures["1"], "1234");
    assert_eq!(captures["0"], "/users/1234/profile");
    assert_eq!(captures.len(), 3);
    assert_eq!(
        router
            .r#match(&request("/users/me/suffix"))
            .unwrap()
            .upstream_uri,
        "/prefix/suffix"
    );
    assert!(
        router
            .r#match(&request("/outer/users/1234/profile"))
            .is_none()
    );
}

#[test]
fn traditional_sorting_and_candidate_reduction() {
    let host = |id, hostname: &str, paths: &[&str], created_at| RouteSpec {
        hosts: Some(vec![hostname.into()]),
        created_at,
        ..route(id, paths)
    };
    let router = Router::with_flavor(
        RouterFlavor::Traditional,
        [
            (
                host(1, "*.example.test", &["/one", "/two"], 10),
                service("/wild"),
            ),
            (host(2, "api.example.test", &["/one"], 20), service("/new")),
            (host(3, "api.example.test", &["/one"], 15), service("/old")),
            (
                RouteSpec {
                    methods: vec!["GET".into()],
                    ..route(4, &["/one", "/two"])
                },
                service("/method"),
            ),
        ],
    )
    .unwrap();
    for (host, path, expected) in [
        ("api.example.test", "/one", 3),
        ("api.example.test", "/two", 1),
        ("unknown.test", "/one", 4),
    ] {
        assert_eq!(
            router
                .r#match(&RequestInfo {
                    host: Some(host),
                    ..request(path)
                })
                .unwrap()
                .route_id
                .as_u128(),
            expected
        );
    }
}

// spec/fixtures/router_path_handling_tests.lua, including v1 differences with
// trailing slashes, partial prefix stripping and a route without a path match.
#[test]
fn traditional_path_handling_vectors() {
    for (base, matched, path, strip, v0, v1) in [
        ("/srv", Some("/rou"), "/roureq", true, "/srv/req", "/srvreq"),
        (
            "/srv",
            Some("/rou"),
            "/roureq",
            false,
            "/srv/roureq",
            "/srvroureq",
        ),
        ("/srv/", Some("/rou"), "/rou", true, "/srv", "/srv/"),
        (
            "/service",
            Some("/route"),
            "/route/",
            true,
            "/service/",
            "/service/",
        ),
        (
            "/service",
            Some("/route/"),
            "/route/",
            true,
            "/service/",
            "/service",
        ),
        (
            "/service",
            Some("/route/"),
            "/route/req",
            true,
            "/service/req",
            "/servicereq",
        ),
        (
            "/service/",
            Some("/route"),
            "/route/req",
            true,
            "/service/req",
            "/service/req",
        ),
        (
            "/service",
            None,
            "/route",
            false,
            "/service/route",
            "/serviceroute",
        ),
    ] {
        for (version, expected) in [("v0", v0), ("v1", v1)] {
            let route = RouteSpec {
                methods: vec!["GET".into()],
                path_handling: version.into(),
                strip_path: strip,
                ..route(1, &matched.into_iter().collect::<Vec<_>>())
            };
            let router =
                Router::with_flavor(RouterFlavor::Traditional, [(route, service(base))]).unwrap();
            assert_eq!(
                router.r#match(&request(path)).unwrap().upstream_uri,
                expected
            );
        }
    }
}

#[test]
fn traditional_pcre_paths_preserve_anchoring_stripping_and_captures() {
    for (pattern, path, stripped, miss) in [
        (
            r"~/items/(?<id>[0-9]+)(?=/)",
            "/items/42/info",
            "/info",
            "/items/42",
        ),
        (
            r"~/items/(?<id>[a-z]+)-\k<id>",
            "/items/red-red/info",
            "/info",
            "/items/red-blue/info",
        ),
        (
            r"~/items/(?<id>[a-z]++)-",
            "/items/red-info",
            "/info",
            "/items/red",
        ),
        (
            r"~/items/(?<id>(?>a|ab))c",
            "/items/ac/info",
            "/info",
            "/items/abc/info",
        ),
        (
            "~/items/(?<id>[a-z]+)(?=/)|/other",
            "/items/red/info",
            "/items/red/info",
            "/unanchored/other",
        ),
    ] {
        let router = Router::with_flavor(
            RouterFlavor::Traditional,
            [(route(1, &[pattern]), service("/"))],
        )
        .unwrap();
        let matched = router.r#match(&request(path)).unwrap();
        assert_eq!(matched.upstream_uri, stripped, "{pattern}");
        let captures = matched.captures.unwrap();
        assert_eq!(captures["1"], captures["id"], "{pattern}");
        assert!(!captures.contains_key("uri_postfix"), "{pattern}");
        assert!(router.r#match(&request(miss)).is_none(), "{pattern}");
    }
}

#[test]
fn traditional_header_regex_uses_pcre_after_literal_matching() {
    for (pattern, matched, miss) in [
        (r"~*(?<=zone-)east", "ZONE-EAST", "east"),
        (r"~*^([a-z]+)-\1$", "RED-RED", "red-blue"),
        (r"~*^a++a", "~*^A++A", "aaaa"),
        (r"~*[", "~*[", "any"),
    ] {
        let headers = RouteSpec {
            headers: [("x-match".into(), vec![pattern.into()])].into(),
            ..route(1, &[])
        };
        let router =
            Router::with_flavor(RouterFlavor::Traditional, [(headers, service("/"))]).unwrap();
        for (value, expected) in [(matched, true), (miss, false)] {
            assert_eq!(
                router
                    .r#match(&RequestInfo {
                        headers: &[("x-match", value)],
                        ..request("/")
                    })
                    .is_some(),
                expected,
                "{pattern} on {value}"
            );
        }
    }
}

#[test]
fn rejects_invalid_expressions() {
    for (expr, error) in [
        (
            r#"http.path.segments.2_1 == "bad""#,
            "http.path.segments.2_1",
        ),
        (r#"http.path.segments.01 == "bad""#, "http.path.segments.01"),
        (r#"http.invalid == "bad""#, "invalid expression"),
        (r#"net.src.port == "bad""#, "invalid expression"),
    ] {
        let route = RouteSpec {
            expression: Some(expr.into()),
            ..route(1, &[])
        };
        let err = Router::with_flavor(RouterFlavor::Expressions, [(route, service("/"))])
            .err()
            .unwrap();
        assert!(err.contains(error), "{err}");
    }
}

#[test]
fn compatible_sni_priority_and_wildcards_for_http_and_grpc() {
    for pair in [["http", "https"], ["grpc", "grpcs"]] {
        let protocols: Vec<String> = pair.into_iter().map(str::to_owned).collect();
        let fallback = RouteSpec {
            protocols: protocols.clone(),
            ..route(1, &["/same"])
        };
        let with_sni = RouteSpec {
            protocols,
            snis: ["exact.example.", "*.suffix.test.", "prefix.*"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            ..route(2, &["/same"])
        };
        let router =
            Router::new([(fallback, service("/base")), (with_sni, service("/sni"))]).unwrap();
        for (scheme, sni, expected) in [
            ("http", None, 2),
            ("https", Some("exact.example"), 2),
            ("https", Some("deep.name.suffix.test"), 2),
            ("https", Some("prefix.example"), 2),
            ("https", Some("unrelated.example"), 1),
            ("https", None, 1),
        ] {
            let input = RequestInfo {
                scheme,
                sni,
                ..request("/same/path")
            };
            assert_eq!(router.r#match(&input).unwrap().route_id.as_u128(), expected);
        }
    }
}

#[test]
fn atc_routers_accept_v1_and_use_v0_path_joining() {
    for flavor in [
        RouterFlavor::TraditionalCompatible,
        RouterFlavor::Expressions,
    ] {
        let mut v1 = RouteSpec {
            path_handling: "v1".into(),
            strip_path: false,
            ..route(1, &["/foo"])
        };
        if flavor == RouterFlavor::Expressions {
            v1.paths.clear();
            v1.expression = Some(r#"http.path ^= "/foo""#.into());
        }
        let router = Router::with_flavor(flavor, [(v1, service("/base"))]).unwrap();
        assert_eq!(
            router.r#match(&request("/foo/bar")).unwrap().upstream_uri,
            "/base/foo/bar"
        );
    }
}
