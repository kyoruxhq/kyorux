use kyorux_router::{RequestInfo, RouteSpec, Router, RouterFlavor, ServiceSpec, Uuid};

type PathCase = (
    usize,
    &'static str,
    Option<&'static str>,
    &'static [bool],
    &'static str,
    &'static str,
);

// All v0 rows from spec/fixtures/router_path_handling_tests.lua at cda855a6c.
// The first column is the original fixture row number.
#[rustfmt::skip]
const CASES: &[PathCase] = &[
    (1, "/", Some("/"), &[false, true], "/", "/"),
    (2, "/", Some("/"), &[false, true], "/route", "/route"),
    (3, "/", Some("/"), &[false, true], "/route/", "/route/"),
    (4, "/", Some("/"), &[false, true], "/routereq", "/routereq"),
    (5, "/", Some("/"), &[false, true], "/route/req", "/route/req"),
    (6, "/", Some("/route"), &[false], "/route", "/route"),
    (7, "/", Some("/route"), &[false], "/route/", "/route/"),
    (8, "/", Some("/route"), &[false], "/routereq", "/routereq"),
    (9, "/", Some("/route"), &[true], "/route", "/"),
    (10, "/", Some("/route"), &[true], "/route/", "/"),
    (11, "/", Some("/route"), &[true], "/routereq", "/req"),
    (12, "/", Some("/route/"), &[false], "/route/", "/route/"),
    (13, "/", Some("/route/"), &[false], "/route/req", "/route/req"),
    (14, "/", Some("/route/"), &[true], "/route/", "/"),
    (15, "/", Some("/route/"), &[true], "/route/req", "/req"),
    (16, "/srv", Some("/rou"), &[false], "/roureq", "/srv/roureq"),
    (18, "/srv", Some("/rou"), &[true], "/roureq", "/srv/req"),
    (20, "/srv/", Some("/rou"), &[false], "/rou", "/srv/rou"),
    (21, "/srv/", Some("/rou"), &[true], "/rou", "/srv"),
    (23, "/service", Some("/"), &[false, true], "/", "/service"),
    (24, "/service", Some("/"), &[false, true], "/route", "/service/route"),
    (26, "/service", Some("/"), &[false, true], "/route/", "/service/route/"),
    (28, "/service", Some("/"), &[false, true], "/routereq", "/service/routereq"),
    (30, "/service", Some("/"), &[false, true], "/route/req", "/service/route/req"),
    (32, "/service", Some("/route"), &[false], "/route", "/service/route"),
    (34, "/service", Some("/route"), &[false], "/route/", "/service/route/"),
    (36, "/service", Some("/route"), &[false], "/routereq", "/service/routereq"),
    (38, "/service", Some("/route"), &[true], "/route", "/service"),
    (39, "/service", Some("/route"), &[true], "/route/", "/service/"),
    (40, "/service", Some("/route"), &[true], "/routereq", "/service/req"),
    (42, "/service", Some("/route/"), &[false], "/route/", "/service/route/"),
    (44, "/service", Some("/route/"), &[false], "/route/req", "/service/route/req"),
    (46, "/service", Some("/route/"), &[true], "/route/", "/service/"),
    (48, "/service", Some("/route/"), &[true], "/route/req", "/service/req"),
    (50, "/service/", Some("/"), &[false, true], "/route/", "/service/route/"),
    (52, "/service/", Some("/"), &[false, true], "/", "/service/"),
    (53, "/service/", Some("/"), &[false, true], "/route", "/service/route"),
    (54, "/service/", Some("/"), &[false, true], "/routereq", "/service/routereq"),
    (55, "/service/", Some("/"), &[false, true], "/route/req", "/service/route/req"),
    (56, "/service/", Some("/route"), &[false], "/route", "/service/route"),
    (57, "/service/", Some("/route"), &[false], "/route/", "/service/route/"),
    (58, "/service/", Some("/route"), &[false], "/routereq", "/service/routereq"),
    (59, "/service/", Some("/route"), &[true], "/route", "/service"),
    (61, "/service/", Some("/route"), &[true], "/route/", "/service/"),
    (62, "/service/", Some("/route"), &[true], "/routereq", "/service/req"),
    (63, "/service/", Some("/route/"), &[false], "/route/", "/service/route/"),
    (64, "/service/", Some("/route/"), &[false], "/route/req", "/service/route/req"),
    (65, "/service/", Some("/route/"), &[true], "/route/", "/service/"),
    (66, "/service/", Some("/route/"), &[true], "/route/req", "/service/req"),
    (67, "/", None, &[false, true], "/", "/"),
    (68, "/", None, &[false, true], "/route", "/route"),
    (69, "/", None, &[false, true], "/route/", "/route/"),
    (70, "/service", None, &[false, true], "/", "/service"),
    (71, "/service", None, &[false, true], "/route", "/service/route"),
    (73, "/service", None, &[false, true], "/route/", "/service/route/"),
    (75, "/service/", None, &[false, true], "/", "/service/"),
    (76, "/service/", None, &[false, true], "/route", "/service/route"),
    (77, "/service/", None, &[false, true], "/route/", "/service/route/"),
    (78, "/service", Some("/route"), &[true], "/route./req", "/service/req"),
    (80, "/service/", Some("/route"), &[true], "/route./req", "/service/req"),
    (81, "/service", Some("/route"), &[true], "/route%2E/req", "/service/req"),
    (83, "/service/", Some("/route"), &[true], "/route%2E/req", "/service/req"),
    (84, "/service", Some("/route"), &[true], "/route%2e/req", "/service/req"),
    (86, "/service/", Some("/route"), &[true], "/route%2e/req", "/service/req"),
    (87, "/service", Some("/route"), &[true], "/route../req", "/service/req"),
    (89, "/service/", Some("/route"), &[true], "/route../req", "/service/req"),
    (90, "/service", Some("/route"), &[true], "/route%2E%2E/req", "/service/req"),
    (92, "/service/", Some("/route"), &[true], "/route%2E%2E/req", "/service/req"),
    (93, "/service", Some("/route"), &[true], "/route%2e%2E/req", "/service/req"),
    (95, "/service/", Some("/route"), &[true], "/route%2e%2E/req", "/service/req"),
    (96, "/service", Some("/route"), &[false], "/route./req", "/service/route./req"),
    (98, "/service/", Some("/route"), &[false], "/route./req", "/service/route./req"),
    (99, "/service", Some("/route"), &[false], "/route%2E/req", "/service/route./req"),
    (101, "/service/", Some("/route"), &[false], "/route%2E/req", "/service/route./req"),
    (102, "/service", Some("/route"), &[false], "/route%2e/req", "/service/route./req"),
    (104, "/service/", Some("/route"), &[false], "/route%2e/req", "/service/route./req"),
    (105, "/service", Some("/route"), &[false], "/route../req", "/service/route../req"),
    (107, "/service/", Some("/route"), &[false], "/route../req", "/service/route../req"),
    (108, "/service", Some("/route"), &[false], "/route%2E%2E/req", "/service/route../req"),
    (110, "/service/", Some("/route"), &[false], "/route%2E%2E/req", "/service/route../req"),
    (111, "/service", Some("/route"), &[false], "/route%2e%2E/req", "/service/route../req"),
    (113, "/service/", Some("/route"), &[false], "/route%2e%2E/req", "/service/route../req"),
];

// spec/01-unit/08-router_spec.lua [#slash handling] runs the v0 fixture both
// as plain prefixes and as regex prefixes, with host-only matching for nil paths.
#[test]
fn joins_service_and_request_paths_like_kong_v0() {
    for &(row, base, route_path, strip_options, path, expected) in CASES {
        for &strip_path in strip_options {
            let path_variants = match route_path {
                Some(path) => vec![vec![path.into()], vec![format!("~/[0]?{}", &path[1..])]],
                None => vec![Vec::new()],
            };
            for paths in path_variants {
                let route = RouteSpec {
                    id: Uuid::from_u128(1),
                    paths,
                    strip_path,
                    hosts: Some(vec!["localbin.com".into()]),
                    ..RouteSpec::default()
                };
                let service = ServiceSpec {
                    id: Uuid::from_u128(2),
                    protocol: "http".into(),
                    host: "upstream.example".into(),
                    port: None,
                    path: Some(base.into()),
                };
                for flavor in [
                    RouterFlavor::TraditionalCompatible,
                    RouterFlavor::Expressions,
                    RouterFlavor::Traditional,
                ] {
                    let router =
                        Router::with_flavor(flavor, [(route.clone(), service.clone())]).unwrap();
                    let matched = router
                        .r#match(&RequestInfo {
                            method: "GET",
                            host: Some("localbin.com"),
                            path,
                            headers: &[],
                            scheme: "http",
                            destination_port: None,
                            ..RequestInfo::default()
                        })
                        .unwrap_or_else(|| {
                            panic!(
                                "no match for {flavor:?} fixture row {row}, strip_path={strip_path}"
                            )
                        });
                    assert_eq!(
                        matched.upstream_uri, expected,
                        "{flavor:?} fixture row {row}, strip_path={strip_path}"
                    );
                }
            }
        }
    }
}
