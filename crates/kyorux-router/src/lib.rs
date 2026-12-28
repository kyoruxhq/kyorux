//! Kong's HTTP router flavors.

mod atc;
mod stream;
mod traditional;
pub use stream::{StreamRequest, StreamRouter, validate_stream_expression};
mod transform;
mod uri;

pub use atc::validate_expression;
pub use traditional::validate_traditional_path_regex;
pub use uri::normalize as normalize_path;
pub use uri::{migrate_legacy_route_path, normalize_uri_path};

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::ops::Range;

pub use uuid::Uuid;

const SPLIT_NAMESPACE: Uuid = Uuid::from_u128(0x7f145bf9_0dce_4f91_98eb_debbce4b9f6b);
const PATH: &str = "http.path";
const METHOD: &str = "http.method";
const HOST: &str = "http.host";
const PORT: &str = "net.dst.port";
const HEADER_PREFIX: &str = "http.headers.";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RouterFlavor {
    #[default]
    TraditionalCompatible,
    Expressions,
    Traditional,
}

impl RouterFlavor {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TraditionalCompatible => "traditional_compatible",
            Self::Expressions => "expressions",
            Self::Traditional => "traditional",
        }
    }
}

pub const MAX_EXPRESSION_PRIORITY: i64 = (1 << 46) - 1;

#[derive(Clone, Debug)]
pub struct RouteSpec {
    /// ATC compares matcher UUIDs in descending order to break priority ties.
    /// Split path groups use Kong's UUID v5 derivation from this ID.
    pub id: Uuid,
    pub name: Option<String>,
    pub protocols: Vec<String>,
    /// An explicitly empty list retains Kong's plain-host priority bit.
    pub hosts: Option<Vec<String>>,
    pub methods: Vec<String>,
    pub paths: Vec<String>,
    pub headers: BTreeMap<String, Vec<String>>,
    pub regex_priority: i64,
    pub strip_path: bool,
    pub preserve_host: bool,
    pub path_handling: String,
    pub snis: Vec<String>,
    pub sources: Vec<NetworkSpec>,
    pub destinations: Vec<NetworkSpec>,
    pub expression: Option<String>,
    pub priority: i64,
    pub created_at: i64,
}

impl Default for RouteSpec {
    fn default() -> Self {
        Self {
            id: Uuid::nil(),
            name: None,
            protocols: vec!["http".into(), "https".into()],
            hosts: None,
            methods: Vec::new(),
            paths: Vec::new(),
            headers: BTreeMap::new(),
            regex_priority: 0,
            strip_path: true,
            preserve_host: false,
            path_handling: "v0".into(),
            snis: Vec::new(),
            sources: Vec::new(),
            destinations: Vec::new(),
            expression: None,
            priority: 0,
            created_at: 0,
        }
    }
}

/// A Kong source or destination constraint for translated expressions routes.
#[derive(Clone, Debug)]
pub struct NetworkSpec {
    pub ip: Option<String>,
    pub port: Option<u16>,
}

#[derive(Clone, Debug)]
pub struct ServiceSpec {
    pub id: Uuid,
    pub protocol: String,
    pub host: String,
    /// Defaults to 80 for HTTP and 443 for HTTPS.
    pub port: Option<u16>,
    /// Defaults to the root path.
    pub path: Option<String>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct RequestInfo<'a> {
    pub method: &'a str,
    /// The original Host header, including any explicit port.
    pub host: Option<&'a str>,
    /// The raw request path. A query suffix can also supply the routing query.
    pub path: &'a str,
    pub headers: &'a [(&'a str, &'a str)],
    pub raw_query: Option<&'a str>,
    pub scheme: &'a str,
    /// The effective listener port used when Host omits a port.
    pub destination_port: Option<u16>,
    pub destination_ip: Option<IpAddr>,
    pub source: Option<SocketAddr>,
    pub sni: Option<&'a str>,
}

#[derive(Debug)]
pub struct RouteMatch<'a> {
    pub route_id: Uuid,
    pub service_id: Uuid,
    /// The gateway applies protocol restrictions after selecting the route.
    pub route_protocols: &'a [String],
    pub matched_path: Option<String>,
    /// Regex captures keyed by group name or decimal index, with "0" for the full match.
    pub captures: Option<HashMap<String, String>>,
    /// Kong's normalized upstream path before proxy escaping and query forwarding.
    pub upstream_uri: String,
    /// The direct upstream Host header value. None omits the header.
    pub upstream_host: Option<String>,
}

struct Entry {
    route: RouteSpec,
    service: ServiceSpec,
    service_authority: String,
}

#[derive(Default)]
struct Match {
    entry: usize,
    path: Option<String>,
    postfix: Option<Range<usize>>,
    captures: Option<HashMap<String, String>>,
}

enum Matcher {
    Atc(atc::Router),
    Traditional(traditional::Router),
}

/// Additional request data used by the compiled router.
#[derive(Clone, Copy, Default)]
pub struct RequestFields {
    pub headers: bool,
    pub query: bool,
    pub source: bool,
    pub destination_ip: bool,
    pub sni: bool,
}

pub struct Router {
    matcher: Matcher,
    entries: Vec<Entry>,
    request_fields: RequestFields,
}

impl Router {
    /// Build a router with the default Kong flavor.
    pub fn new(routes: impl IntoIterator<Item = (RouteSpec, ServiceSpec)>) -> Result<Self, String> {
        Self::with_flavor(RouterFlavor::default(), routes)
    }

    /// Builds an immutable router, returning the first invalid route or service.
    pub fn with_flavor(
        flavor: RouterFlavor,
        routes: impl IntoIterator<Item = (RouteSpec, ServiceSpec)>,
    ) -> Result<Self, String> {
        let mut matcher = match flavor {
            RouterFlavor::Traditional => Matcher::Traditional(traditional::Router::default()),
            _ => Matcher::Atc(atc::Router::new(flavor)),
        };
        let mut entries = Vec::new();
        let mut route_ids = HashSet::new();
        for (route, service) in routes {
            let route_error = |detail: &str| match &route.name {
                Some(name) => format!("route {name:?} ({}): {detail}", route.id),
                None => format!("route {}: {detail}", route.id),
            };
            if !route_ids.insert(route.id) {
                return Err(route_error("duplicate id"));
            }
            transform::validate(&route, flavor).map_err(|detail| route_error(&detail))?;
            let service_authority = service
                .authority()
                .map_err(|detail| route_error(&format!("service {}: {detail}", service.id)))?;
            match &mut matcher {
                Matcher::Atc(atc) => atc.add_route(&route, entries.len()),
                Matcher::Traditional(traditional) => traditional.add_route(&route, entries.len()),
            }
            .map_err(|detail| route_error(&detail))?;
            entries.push(Entry {
                route,
                service,
                service_authority,
            });
        }
        let request_fields = match &mut matcher {
            Matcher::Atc(router) => router.finish()?,
            Matcher::Traditional(router) => {
                router.finish(&entries);
                RequestFields {
                    headers: router.uses_headers(),
                    sni: entries
                        .iter()
                        .any(|entry| !entry.route.snis.is_empty() || entry.route.preserve_host),
                    ..RequestFields::default()
                }
            }
        };
        Ok(Self {
            matcher,
            entries,
            request_fields,
        })
    }

    pub fn request_fields(&self) -> RequestFields {
        self.request_fields
    }

    /// Matches an HTTP request. HTTPS-only routes can also match HTTP so the gateway
    /// can apply its redirect policy to the selected route.
    pub fn r#match(&self, request: &RequestInfo<'_>) -> Option<RouteMatch<'_>> {
        if !matches!(request.scheme, "http" | "https") {
            return None;
        }
        let path = uri::normalize(request.path)?;
        let result = match &self.matcher {
            Matcher::Atc(router) => router.select(request, &path),
            Matcher::Traditional(router) => router.select(&self.entries, request, &path),
        }?;
        let entry = &self.entries[result.entry];
        let base = entry.service.path.as_deref().unwrap_or("/");
        let strip = entry.route.strip_path;
        let postfix = if strip {
            let range = result
                .postfix
                .unwrap_or_else(|| result.path.as_deref().map_or(1, str::len)..path.len());
            path.get(range)?
        } else {
            ""
        };
        let traditional = matches!(self.matcher, Matcher::Traditional(_));
        let upstream_uri = if entry.route.path_handling == "v1" && traditional {
            uri::upstream_path_v1(base, &path, postfix, strip)
        } else {
            uri::upstream_path(base, &path, postfix, strip)
        };
        Some(RouteMatch {
            route_id: entry.route.id,
            service_id: entry.service.id,
            route_protocols: &entry.route.protocols,
            upstream_uri,
            upstream_host: if entry.route.preserve_host {
                request
                    .host
                    .filter(|host| !host.is_empty())
                    .or(request.sni.filter(|_| traditional))
                    .map(str::to_owned)
            } else {
                Some(entry.service_authority.clone())
            },
            matched_path: result.path.filter(|p| !p.is_empty()),
            captures: result.captures,
        })
    }
}

/// OpenResty first looks up the literal header key, then replaces underscores
/// with hyphens on a miss.
fn header_values<'a>(
    headers: &'a [(&'a str, &'a str)],
    name: &'a str,
) -> impl Iterator<Item = &'a str> {
    let literal_exists = headers
        .iter()
        .any(|(key, _)| key.eq_ignore_ascii_case(name));
    let name = if !literal_exists && name.contains('_') {
        std::borrow::Cow::Owned(name.replace('_', "-"))
    } else {
        std::borrow::Cow::Borrowed(name)
    };
    headers
        .iter()
        .filter_map(move |(key, value)| key.eq_ignore_ascii_case(&name).then_some(*value))
}

impl ServiceSpec {
    fn authority(&self) -> Result<String, String> {
        let default_port = match self.protocol.as_str() {
            "http" | "grpc" => 80,
            "https" | "grpcs" => 443,
            protocol => return Err(format!("unsupported protocol {protocol:?}")),
        };
        if let Some(path) = &self.path
            && (!path.starts_with('/')
                || path.contains(['?', '#'])
                || path.chars().any(char::is_control))
        {
            return Err(format!("invalid path {path:?}"));
        }
        let host = &self.host;
        if host.is_empty()
            || host.contains(['/', '\\', '?', '#', '@', ','])
            || host.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(format!("invalid host {host:?}"));
        }
        let unbracketed = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        if host.contains([':', '[', ']']) && unbracketed.parse::<Ipv6Addr>().is_err() {
            return Err(format!("invalid host {host:?}"));
        }
        match self.port {
            Some(port) if port != default_port => Ok(format!("{host}:{port}")),
            _ => Ok(host.clone()),
        }
    }
}
