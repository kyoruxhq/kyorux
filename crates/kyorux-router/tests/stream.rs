use kyorux_router::{NetworkSpec, RouteSpec, RouterFlavor, StreamRequest, StreamRouter, Uuid};

fn route(id: u128, protocols: &[&str]) -> RouteSpec {
    RouteSpec {
        id: Uuid::from_u128(id),
        protocols: protocols.iter().map(|p| (*p).to_owned()).collect(),
        ..RouteSpec::default()
    }
}

fn net(ip: Option<&str>, port: Option<u16>) -> NetworkSpec {
    NetworkSpec {
        ip: ip.map(str::to_owned),
        port,
    }
}

#[test]
fn matches_cidr_and_port_as_one_condition_and_ranks_stream_selectors() {
    for flavor in [
        RouterFlavor::Traditional,
        RouterFlavor::TraditionalCompatible,
        RouterFlavor::Expressions,
    ] {
        let mut sni = route(1, &["tls"]);
        sni.snis = vec!["a.test".into()];
        let mut dst = route(2, &["tls"]);
        dst.destinations = vec![net(None, Some(445))];
        let mut both = route(3, &["tls"]);
        both.sources = vec![
            net(Some("2001:db8::/32"), Some(4567)),
            net(Some("127.0.0.1"), None),
        ];
        both.destinations = dst.destinations.clone();
        let router = StreamRouter::new(flavor, vec![sni, dst, both]).unwrap();
        let mut request = StreamRequest {
            source: "[2001:db8::1]:4567".parse().unwrap(),
            destination: "127.0.0.1:445".parse().unwrap(),
            sni: Some("a.test"),
            udp: false,
        };
        assert_eq!(
            router.select(&request),
            Some(Uuid::from_u128(3)),
            "{flavor:?}"
        );
        request.source.set_port(4568);
        assert_eq!(
            router.select(&request),
            Some(Uuid::from_u128(1)),
            "{flavor:?}"
        );
        request.sni = Some("b.test");
        assert_eq!(
            router.select(&request),
            Some(Uuid::from_u128(2)),
            "{flavor:?}"
        );
    }
}

#[test]
fn explicit_expression_precedes_field_translation_and_uses_stream_protocol() {
    let mut fields = route(1, &["tcp", "udp"]);
    fields.destinations = vec![net(None, Some(9000))];
    let mut expression = route(2, &["udp"]);
    expression.expression = Some(r#"net.protocol == "udp" && net.port == 9000 && net.src.ip in 127.0.0.0/8 && net.dst.ip == 127.0.0.1"#.into());
    let router = StreamRouter::new(RouterFlavor::Expressions, vec![fields, expression]).unwrap();
    let mut request = StreamRequest {
        source: "127.0.0.2:30000".parse().unwrap(),
        destination: "127.0.0.1:9000".parse().unwrap(),
        sni: None,
        udp: true,
    };
    assert_eq!(router.select(&request), Some(Uuid::from_u128(2)));
    request.udp = false;
    assert_eq!(router.select(&request), Some(Uuid::from_u128(1)));
}
