#![no_main]
//! Route building and matching for each router flavor, with structured routes
//! and requests.

use arbitrary::Arbitrary;
use kyorux_router::{RequestInfo, RouteSpec, Router, RouterFlavor, ServiceSpec, Uuid};
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;

#[derive(Arbitrary, Debug)]
struct RouteIn {
    protocols: Vec<u8>,
    hosts: Option<Vec<String>>,
    methods: Vec<String>,
    paths: Vec<String>,
    headers: Vec<(String, Vec<String>)>,
    regex_priority: i8,
    strip_path: bool,
    preserve_host: bool,
    path_handling_v1: bool,
    snis: Vec<String>,
    expression: Option<String>,
    priority: u32,
    service_path: Option<String>,
    service_port: Option<u16>,
}

#[derive(Arbitrary, Debug)]
struct RequestIn {
    method: String,
    host: Option<String>,
    path: String,
    headers: Vec<(String, String)>,
    query: Option<String>,
    https: bool,
    port: Option<u16>,
    sni: Option<String>,
}

#[derive(Arbitrary, Debug)]
struct Input {
    flavor: u8,
    routes: Vec<RouteIn>,
    requests: Vec<RequestIn>,
}

const PROTOCOLS: [&str; 4] = ["http", "https", "grpc", "grpcs"];

fuzz_target!(|input: Input| {
    kyorux_fuzz::allow_atc_router_panics();
    let flavor = match input.flavor % 3 {
        0 => RouterFlavor::TraditionalCompatible,
        1 => RouterFlavor::Expressions,
        _ => RouterFlavor::Traditional,
    };
    let routes = input.routes.into_iter().take(6).enumerate().map(|(i, r)| {
        let id = Uuid::from_u128(i as u128 + 1);
        let route = RouteSpec {
            id,
            protocols: if r.protocols.is_empty() {
                vec!["http".into(), "https".into()]
            } else {
                r.protocols
                    .iter()
                    .map(|p| PROTOCOLS[*p as usize % 4].to_owned())
                    .collect()
            },
            hosts: r.hosts,
            methods: r.methods,
            paths: r.paths,
            headers: r.headers.into_iter().collect::<BTreeMap<_, _>>(),
            regex_priority: r.regex_priority.into(),
            strip_path: r.strip_path,
            preserve_host: r.preserve_host,
            path_handling: if r.path_handling_v1 { "v1" } else { "v0" }.into(),
            snis: r.snis,
            expression: r.expression,
            priority: r.priority.into(),
            ..RouteSpec::default()
        };
        let service = ServiceSpec {
            id: Uuid::from_u128(0x100 + i as u128),
            protocol: "http".into(),
            host: "upstream.test".into(),
            port: r.service_port,
            path: r.service_path,
        };
        (route, service)
    });
    let Ok(router) = Router::with_flavor(flavor, routes) else {
        return;
    };
    let _ = router.request_fields();
    for r in input.requests.iter().take(8) {
        let headers: Vec<(&str, &str)> = r
            .headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let found = router.r#match(&RequestInfo {
            method: &r.method,
            host: r.host.as_deref(),
            path: &r.path,
            headers: &headers,
            raw_query: r.query.as_deref(),
            scheme: if r.https { "https" } else { "http" },
            destination_port: r.port,
            sni: r.sni.as_deref(),
            ..RequestInfo::default()
        });
        if let Some(found) = found {
            assert!(found.upstream_uri.starts_with('/') || found.upstream_uri.is_empty());
        }
    }
});
