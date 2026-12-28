//! Kong stream route selection. HTTP expressions use a separate ATC schema.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::LazyLock;

use atc_router::ast::{Type, Value};
use atc_router::context::Context;
use atc_router::router::Router as AtcRouter;
use atc_router::schema::Schema;
use atc_router::semantics::{FieldCounter, Validate};

use crate::transform::{any_of, compare, edge_wildcard, network_condition, network_ip};
use crate::{NetworkSpec, RouteSpec, RouterFlavor, Uuid, atc};

const SNI: &str = "tls.sni";
const PROTOCOL: &str = "net.protocol";
const SRC_IP: &str = "net.src.ip";
const DST_IP: &str = "net.dst.ip";
const SRC_PORT: &str = "net.src.port";
const DST_PORT: &str = "net.dst.port";

static SCHEMA: LazyLock<Schema> = LazyLock::new(|| {
    let mut schema = Schema::default();
    for field in [PROTOCOL, SNI] {
        schema.add_field(field, Type::String);
    }
    for field in [SRC_IP, DST_IP] {
        schema.add_field(field, Type::IpAddr);
    }
    for field in [SRC_PORT, DST_PORT] {
        schema.add_field(field, Type::Int);
    }
    schema
});

pub fn validate_stream_expression(expression: &str) -> Result<(), String> {
    let validate = || {
        let expression = atc::amend(expression);
        let ast = atc::parse(&expression)?;
        let mut fields = HashMap::new();
        ast.add_to_counter(&mut fields);
        if fields.keys().any(|field| SCHEMA.type_of(field).is_none()) {
            return Err("Unknown LHS field".into());
        }
        ast.validate(&SCHEMA)
    };
    validate().map_err(|error| format!("Router Expression failed validation: {error}"))
}

pub struct StreamRequest<'a> {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub sni: Option<&'a str>,
    pub udp: bool,
}

pub struct StreamRouter(Matcher);

enum Matcher {
    Atc(AtcRouter<'static>),
    Traditional(Vec<Category>),
}

impl StreamRouter {
    pub fn new(flavor: RouterFlavor, routes: Vec<RouteSpec>) -> Result<Self, String> {
        if flavor == RouterFlavor::Traditional {
            return Ok(Self(Matcher::Traditional(categories(routes))));
        }
        let mut router = AtcRouter::new(&SCHEMA);
        for route in routes {
            let (mut expression, priority) = if let Some(expression) = &route.expression {
                (
                    atc::amend(expression).into_owned(),
                    (0xff << 56) | route.priority as u64,
                )
            } else {
                field_matcher(&route)
            };
            // Kong's expressions flavor adds a protocol predicate, except for
            // single-protocol TLS and passthrough routes. Compat uses the field
            // matcher directly.
            if flavor == RouterFlavor::Expressions
                && route.protocols != ["tls"]
                && route.protocols != ["tls_passthrough"]
            {
                expression.push_str(" && ");
                expression.push_str(&any_of(
                    route.protocols.iter().map(|p| compare(PROTOCOL, "==", p)),
                ));
            }
            let priority =
                usize::try_from(priority).map_err(|_| "ATC priority requires a 64-bit target")?;
            atc::parse(&expression).map_err(|error| {
                format!(
                    "route {}: Router Expression failed validation: {error}",
                    route.id
                )
            })?;
            router
                .add_matcher(priority, route.id, &expression)
                .map_err(|error| {
                    format!(
                        "route {}: Router Expression failed validation: {error}",
                        route.name.as_deref().unwrap_or(&route.id.to_string())
                    )
                })?;
        }
        Ok(Self(Matcher::Atc(router)))
    }

    pub fn select(&self, request: &StreamRequest<'_>) -> Option<Uuid> {
        match &self.0 {
            Matcher::Atc(router) => {
                let mut ctx = Context::new(&SCHEMA);
                let scheme = if request.udp {
                    "udp"
                } else if request.sni.is_some() {
                    "tls"
                } else {
                    "tcp"
                };
                for (field, value) in [
                    (PROTOCOL, Value::String(scheme.into())),
                    (SRC_IP, Value::IpAddr(request.source.ip())),
                    (DST_IP, Value::IpAddr(request.destination.ip())),
                    (SRC_PORT, Value::Int(request.source.port().into())),
                    (DST_PORT, Value::Int(request.destination.port().into())),
                ] {
                    if router.fields.contains_key(field) {
                        ctx.add_value(field, value);
                    }
                }
                if let Some(sni) = request.sni {
                    ctx.add_value(SNI, Value::String(sni.into()));
                }
                if router.execute(&mut ctx) {
                    ctx.result.map(|result| result.uuid)
                } else {
                    None
                }
            }
            Matcher::Traditional(categories) => categories
                .iter()
                .find_map(|category| category.select(request)),
        }
    }
}

fn field_matcher(route: &RouteSpec) -> (String, u64) {
    let mut conditions = Vec::new();
    if !route.snis.is_empty() {
        let snis = any_of(
            route
                .snis
                .iter()
                .map(|sni| edge_wildcard(SNI, sni.strip_suffix('.').unwrap_or(sni))),
        );
        conditions.push(format!(r#"(net.protocol != "tls" || {snis})"#));
    }
    for (field, networks) in [("src", &route.sources), ("dst", &route.destinations)] {
        if !networks.is_empty() {
            conditions.push(any_of(
                networks.iter().map(|net| network_condition(field, net)),
            ));
        }
    }
    let network_weight = |nets: &[NetworkSpec]| {
        nets.iter().fold(0, |weight, net| {
            let ip = net
                .ip
                .as_ref()
                .map_or(0, |ip| if ip.contains('/') { 1 } else { 8 });
            weight | ip | if net.port.is_some() { 4 } else { 0 }
        })
    };
    let high_bit =
        !route.snis.is_empty() || (!route.sources.is_empty() && !route.destinations.is_empty());
    let priority = (u64::from(high_bit) << 61)
        | (network_weight(&route.sources) << 4)
        | network_weight(&route.destinations);
    (conditions.join(" && "), priority)
}

#[derive(Clone, Copy)]
struct Network {
    ip: Option<(IpAddr, Option<u8>)>,
    port: Option<u16>,
}

impl Network {
    fn new(spec: &NetworkSpec) -> Self {
        Self {
            ip: spec.ip.as_deref().and_then(network_ip),
            port: spec.port,
        }
    }

    fn matches(self, addr: SocketAddr) -> bool {
        self.port.is_none_or(|port| port == addr.port())
            && self
                .ip
                .is_none_or(|(ip, bits)| match (ip, addr.ip(), bits) {
                    (IpAddr::V4(a), IpAddr::V4(b), Some(bits)) => {
                        let mask = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
                        u32::from(a) == u32::from(b) & mask
                    }
                    (IpAddr::V6(a), IpAddr::V6(b), Some(bits)) => {
                        let mask = u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0);
                        u128::from(a) == u128::from(b) & mask
                    }
                    (a, b, None) => a == b,
                    _ => false,
                })
    }
}

struct LegacyRoute {
    id: Uuid,
    snis: Vec<String>,
    sources: Vec<Network>,
    destinations: Vec<Network>,
}

impl LegacyRoute {
    fn matches(&self, request: &StreamRequest<'_>) -> bool {
        (self.snis.is_empty()
            || request
                .sni
                .is_some_and(|sni| self.snis.iter().any(|name| name == sni)))
            && (self.sources.is_empty() || self.sources.iter().any(|n| n.matches(request.source)))
            && (self.destinations.is_empty()
                || self
                    .destinations
                    .iter()
                    .any(|n| n.matches(request.destination)))
    }
}

#[derive(Default)]
struct NetworkIndex {
    ip: HashMap<IpAddr, Vec<usize>>,
    port: HashMap<u16, Vec<usize>>,
}

impl NetworkIndex {
    fn insert(&mut self, nets: &[Network], entry: usize) {
        for net in nets {
            if let Some((ip, None)) = net.ip {
                insert_candidate(self.ip.entry(ip).or_default(), entry);
            }
            if let Some(port) = net.port {
                insert_candidate(self.port.entry(port).or_default(), entry);
            }
        }
    }

    fn candidates(&self, addr: SocketAddr) -> Option<&Vec<usize>> {
        self.ip
            .get(&addr.ip())
            .or_else(|| self.port.get(&addr.port()))
    }

    fn sort(&mut self, has_pair: impl Fn(usize) -> bool) {
        for entries in self.ip.values_mut().chain(self.port.values_mut()) {
            entries.sort_by_key(|&index| Reverse(has_pair(index)));
        }
    }
}

fn insert_candidate(entries: &mut Vec<usize>, entry: usize) {
    if entries.last() != Some(&entry) {
        entries.push(entry);
    }
}

#[derive(Default)]
struct Category {
    routes: Vec<LegacyRoute>,
    snis: HashMap<String, Vec<usize>>,
    sources: NetworkIndex,
    destinations: NetworkIndex,
}

impl Category {
    fn select(&self, request: &StreamRequest<'_>) -> Option<Uuid> {
        let candidates = [
            request.sni.and_then(|sni| self.snis.get(sni)),
            self.sources.candidates(request.source),
            self.destinations.candidates(request.destination),
        ]
        .into_iter()
        .flatten()
        .min_by_key(|entries| entries.len());
        candidates
            .into_iter()
            .flatten()
            .map(|&index| &self.routes[index])
            .chain(&self.routes)
            .find(|route| route.matches(request))
            .map(|route| route.id)
    }
}

fn categories(mut routes: Vec<RouteSpec>) -> Vec<Category> {
    routes.sort_by_key(|route| route.created_at);
    let mut categories = BTreeMap::<_, Category>::new();
    for route in routes {
        let bits = (u8::from(!route.snis.is_empty()) << 2)
            | (u8::from(!route.sources.is_empty()) << 1)
            | u8::from(!route.destinations.is_empty());
        if bits == 0 {
            continue;
        }
        let category = categories
            .entry(Reverse((bits.count_ones(), bits)))
            .or_default();
        let entry = category.routes.len();
        let sources: Vec<_> = route.sources.iter().map(Network::new).collect();
        let destinations: Vec<_> = route.destinations.iter().map(Network::new).collect();
        for sni in &route.snis {
            insert_candidate(category.snis.entry(sni.clone()).or_default(), entry);
        }
        category.sources.insert(&sources, entry);
        category.destinations.insert(&destinations, entry);
        category.routes.push(LegacyRoute {
            id: route.id,
            snis: route.snis,
            sources,
            destinations,
        });
    }
    categories
        .into_values()
        .map(|mut category| {
            let paired = |nets: &[Network]| nets.iter().any(|n| n.ip.is_some() && n.port.is_some());
            category
                .sources
                .sort(|i| paired(&category.routes[i].sources));
            category
                .destinations
                .sort(|i| paired(&category.routes[i].destinations));
            category
        })
        .collect()
}
