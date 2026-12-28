use std::hint::black_box;
use std::time::Instant;

use kyorux_router::{RequestInfo, RouteSpec, Router, RouterFlavor, ServiceSpec, Uuid};

fn main() {
    const ITERATIONS: u32 = 1_000_000;
    for (name, pattern, path, headers) in [
        ("prefix", "/articles", "/articles/123/comments", false),
        (
            "regex and header",
            r"~/articles/(?<id>[0-9]+)",
            "/articles/123/comments",
            true,
        ),
    ] {
        let route = RouteSpec {
            paths: vec![pattern.into()],
            headers: if headers {
                [("x-region".into(), vec!["~*^us-[a-z]+".into()])].into()
            } else {
                Default::default()
            },
            ..RouteSpec::default()
        };
        let service = ServiceSpec {
            id: Uuid::nil(),
            protocol: "http".into(),
            host: "upstream.example".into(),
            port: None,
            path: Some("/service".into()),
        };
        let router = Router::with_flavor(RouterFlavor::Traditional, [(route, service)]).unwrap();
        let request = RequestInfo {
            method: "GET",
            path,
            headers: &[("x-region", "US-EAST")],
            scheme: "http",
            ..RequestInfo::default()
        };
        for _ in 0..10_000 {
            assert!(router.r#match(black_box(&request)).is_some());
        }
        let start = Instant::now();
        for _ in 0..ITERATIONS {
            black_box(router.r#match(black_box(&request)));
        }
        println!(
            "{name}: {:.1} ns/match",
            start.elapsed().as_secs_f64() * 1e9 / f64::from(ITERATIONS)
        );
    }
}
