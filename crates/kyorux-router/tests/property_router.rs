use kyorux_router::{
    RequestInfo, RouteSpec, Router, RouterFlavor, ServiceSpec, Uuid, validate_expression,
    validate_traditional_path_regex,
};
use proptest::prelude::*;

const FLAVORS: [RouterFlavor; 3] = [
    RouterFlavor::Traditional,
    RouterFlavor::TraditionalCompatible,
    RouterFlavor::Expressions,
];

fn service() -> ServiceSpec {
    ServiceSpec {
        id: Uuid::nil(),
        host: "upstream.test".into(),
        protocol: "http".into(),
        port: None,
        path: Some("/base".into()),
    }
}

fn patterns() -> impl Strategy<Value = String> {
    prop_oneof![
        ".{0,128}",
        prop::collection::vec(
            prop::sample::select(vec![
                "a", "/", "\\d", "[", "]", "(", ")", "?", "*", "+", "{0,5}", "|", "(?i)", "(?=x)",
            ]),
            0..20,
        )
        .prop_map(|parts| parts.concat()),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn prop_router_builds_and_matches(
        segment in "[a-z]{1,8}",
        route_patterns in prop::collection::vec((any::<bool>(), patterns()), 0..6),
        path in ".{0,128}",
        host in ".{0,60}",
        method in ".{0,12}",
        header in ".{0,64}",
        query in ".{0,128}",
        sni in ".{0,64}",
    ) {
        let matching_path = format!("/{segment}");
        let mut routes = vec![RouteSpec {
            id: Uuid::from_u128(1),
            paths: vec![matching_path.clone()],
            hosts: Some(vec!["api.test".into()]),
            methods: vec!["GET".into()],
            headers: [("x-match".into(), vec!["yes".into()])].into(),
            ..RouteSpec::default()
        }];
        for (index, (regex, pattern)) in route_patterns.into_iter().enumerate() {
            routes.push(RouteSpec {
                id: Uuid::from_u128(index as u128 + 2),
                paths: vec![if regex { format!("~{pattern}") } else { format!("/{pattern}") }],
                hosts: Some(vec!["other.test".into()]),
                headers: [("x-match".into(), vec![format!("~*{pattern}")])].into(),
                regex_priority: index as i64,
                ..RouteSpec::default()
            });
        }
        let matching = RequestInfo {
            method: "GET",
            host: Some("api.test:443"),
            path: &matching_path,
            headers: &[("x-match", "yes")],
            raw_query: Some("id=2&id=1"),
            scheme: "https",
            sni: Some("api.test"),
            ..RequestInfo::default()
        };
        let arbitrary = RequestInfo {
            method: &method,
            host: Some(&host),
            path: &path,
            headers: &[("X-Match", &header), ("x-match", "yes")],
            raw_query: Some(&query),
            sni: Some(&sni),
            ..matching
        };
        for flavor in FLAVORS {
            let mut routes = routes.clone();
            match flavor {
                RouterFlavor::Expressions => {
                    let expression = format!(
                        r#"http.path == "{matching_path}" && http.method == "GET" &&
                        http.host == "api.test" && http.headers.x_match == "yes" &&
                        any(http.queries.id) == "1" && tls.sni == "api.test""#,
                    );
                    routes[0] = RouteSpec {
                        id: routes[0].id,
                        expression: Some(expression),
                        priority: 1,
                        ..RouteSpec::default()
                    };
                }
                RouterFlavor::Traditional => routes[0].snis = vec!["api.test".into()],
                RouterFlavor::TraditionalCompatible => {}
            }
            let pairs = |route: &RouteSpec| (route.clone(), service());
            let base = Router::with_flavor(flavor, routes[..1].iter().map(pairs))
                .map_err(TestCaseError::fail)?;
            prop_assert_eq!(base.r#match(&matching).map(|m| m.route_id), Some(routes[0].id), "{:?}", flavor);
            if let Some(result) = base.r#match(&arbitrary) {
                prop_assert_eq!(result.route_id, routes[0].id);
            }
            match Router::with_flavor(flavor, routes.iter().map(pairs)) {
                Ok(router) => {
                    prop_assert_eq!(router.r#match(&matching).map(|m| m.route_id), Some(routes[0].id));
                    if let Some(result) = router.r#match(&arbitrary) {
                        prop_assert!(routes.iter().any(|route| route.id == result.route_id));
                    }
                }
                Err(error) => prop_assert!(!error.is_empty()),
            }
        }
    }

    #[test]
    fn prop_router_expression_and_regex(
        text in patterns(),
        field in prop::sample::select(vec![
            "http.path", "http.headers.x_id", "http.queries.x", "http.path.segments.1_3",
            "net.port", "tls.sni", "invalid.field"
        ]),
        operator in prop::sample::select(vec!["==", "^=", "~", "!=", ">="]),
    ) {
        for expression in [text.clone(), format!("{field} {operator} {text:?}")] {
            if let Err(error) = validate_expression(&expression) {
                prop_assert!(!error.is_empty());
            }
        }
        if let Err(error) = validate_traditional_path_regex(&text) {
            prop_assert!(!error.is_empty());
        }
    }
}
