use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};

use regex::bytes::Regex;

use crate::{Entry, Match, RequestInfo, RouteSpec, header_values};

mod regex_match;
pub use regex_match::validate_traditional_path_regex;
use regex_match::{Matcher, PathRegex};

const HOST: usize = 0;
const HEADER: usize = 1;
const PATH: usize = 2;
const METHOD: usize = 3;
const SNI: usize = 4;
const RULES: usize = 5;

fn flag(rule: usize) -> u8 {
    1 << (RULES - 1 - rule)
}

#[derive(Clone)]
struct Host {
    value: String,
    wildcard: Option<Regex>,
    explicit_port: bool,
}

impl Host {
    fn new(value: &str) -> Result<Self, String> {
        let (_, explicit_port) = split_port(value);
        let wildcard = value
            .split_once('*')
            .map(|(before, after)| {
                let suffix = if explicit_port { "" } else { r"(?::[0-9]+)?" };
                let pattern = format!(
                    r"\A{}.+{}{suffix}\z",
                    regex::escape(before),
                    regex::escape(after)
                );
                Regex::new(&pattern)
                    .map_err(|error| format!("invalid wildcard host {value:?}: {error}"))
            })
            .transpose()?;
        Ok(Self {
            value: value.to_owned(),
            wildcard,
            explicit_port,
        })
    }
}

#[derive(Clone)]
struct Header {
    name: String,
    values: Vec<String>,
    regex: Option<Matcher>,
}

enum Path {
    Prefix(String),
    Regex { value: String, pattern: PathRegex },
}

impl Path {
    fn new(path: &str) -> Result<Self, String> {
        let Some(pattern) = path.strip_prefix('~') else {
            return Ok(Self::Prefix(path.into()));
        };
        let regex = PathRegex::new(pattern).map_err(|error| format!("paths: {error}"))?;
        Ok(Self::Regex {
            value: pattern.into(),
            pattern: regex,
        })
    }

    fn key(&self) -> &str {
        match self {
            Self::Prefix(value) | Self::Regex { value, .. } => value,
        }
    }

    fn select(&self, path: &str, result: &mut Match) -> Option<()> {
        match self {
            Self::Prefix(prefix) => {
                if !path.starts_with(prefix) {
                    return None;
                }
                result.path = Some(prefix.clone());
            }
            Self::Regex { pattern, .. } => pattern.strip.as_ref()?.select(path, result)?,
        }
        Some(())
    }
}

struct Candidate {
    entry: usize,
    mask: u8,
    submatch: u8,
    path: Option<Path>,
    hosts: Vec<Host>,
    headers: Vec<Header>,
}

impl Candidate {
    fn order(&self, route: &RouteSpec) -> (u8, usize, i64, usize, Reverse<i64>) {
        let (regex_priority, length) = match &self.path {
            Some(Path::Regex { .. }) => (route.regex_priority, 0),
            Some(Path::Prefix(path)) => (0, path.len()),
            None => (0, 0),
        };
        (
            self.submatch,
            self.headers.len(),
            regex_priority,
            length,
            Reverse(route.created_at),
        )
    }

    fn select(&self, input: &Input<'_>, route: &RouteSpec) -> Option<Match> {
        let req = input.request;
        if !self.hosts.is_empty()
            && !self.hosts.iter().any(|host| match &host.wildcard {
                Some(regex) => input
                    .host_with_port
                    .as_ref()
                    .is_some_and(|authority| regex.is_match(authority.as_bytes())),
                None => {
                    Some(host.value.as_str()) == input.keys[HOST]
                        || Some(host.value.as_str()) == input.host_no_port
                }
            })
        {
            return None;
        }
        if !self.headers.iter().all(|header| {
            header_values(req.headers, &header.name).any(|value| {
                let value = value.to_ascii_lowercase();
                header.values.contains(&value)
                    || header
                        .regex
                        .as_ref()
                        .is_some_and(|regex| regex.is_match(value.as_bytes()))
            })
        }) {
            return None;
        }
        if !route.methods.is_empty() && !route.methods.iter().any(|method| method == req.method) {
            return None;
        }
        if !route.snis.is_empty()
            && req.scheme != "http"
            && !route
                .snis
                .iter()
                .any(|sni| Some(sni.strip_suffix('.').unwrap_or(sni)) == req.sni)
        {
            return None;
        }
        let mut result = Match {
            entry: self.entry,
            ..Match::default()
        };
        if let Some(path) = &self.path {
            path.select(input.path, &mut result)?;
        }
        Some(result)
    }
}

#[derive(Default)]
struct Category {
    mask: u8,
    all: Vec<usize>,
    by_field: [HashMap<String, Vec<usize>>; RULES],
}

struct Input<'a> {
    request: &'a RequestInfo<'a>,
    path: &'a str,
    host_no_port: Option<&'a str>,
    host_with_port: Option<std::borrow::Cow<'a, str>>,
    keys: [Option<&'a str>; RULES],
}

#[derive(Default)]
pub(super) struct Router {
    candidates: Vec<Candidate>,
    categories: Vec<Category>,
    plain_hosts: HashSet<String>,
    wildcard_hosts: Vec<(usize, usize)>,
    headers: Vec<String>,
    prefixes: Vec<String>,
    regex_paths: Vec<usize>,
    methods: HashSet<String>,
    snis: HashSet<String>,
}

impl Router {
    pub(super) fn add_route(&mut self, route: &RouteSpec, entry: usize) -> Result<(), String> {
        let hosts = route
            .hosts
            .iter()
            .flatten()
            .map(|value| Host::new(value))
            .collect::<Result<Vec<_>, _>>()?;
        let mut headers = Vec::new();
        for (name, values) in &route.headers {
            headers.push(Header {
                name: name.to_ascii_lowercase(),
                values: values
                    .iter()
                    .map(|value| value.to_ascii_lowercase())
                    .collect(),
                regex: Matcher::header(values),
            });
        }
        let has_wildcard = hosts.iter().any(|host| host.wildcard.is_some());
        let has_wildcard_port = hosts
            .iter()
            .any(|host| host.wildcard.is_some() && host.explicit_port);
        let host_flags = (u8::from(route.hosts.is_some() && !has_wildcard) << 1)
            | (u8::from(has_wildcard_port) << 2);

        for path in route
            .paths
            .iter()
            .map(Some)
            .chain(route.paths.is_empty().then_some(None))
        {
            let path = path.map(|path| Path::new(path)).transpose()?;
            let submatch = host_flags | u8::from(matches!(path, Some(Path::Regex { .. })));
            let mask = [
                !hosts.is_empty(),
                !headers.is_empty(),
                path.is_some(),
                !route.methods.is_empty(),
                !route.snis.is_empty(),
            ]
            .into_iter()
            .enumerate()
            .fold(
                0,
                |mask, (rule, present)| {
                    if present { mask | flag(rule) } else { mask }
                },
            );
            self.candidates.push(Candidate {
                entry,
                mask,
                submatch,
                path,
                hosts: hosts.clone(),
                headers: headers.clone(),
            });
        }
        Ok(())
    }

    pub(super) fn finish(&mut self, entries: &[Entry]) {
        self.candidates
            .sort_by_key(|candidate| Reverse(candidate.order(&entries[candidate.entry].route)));
        let mut categories = HashMap::<u8, Category>::new();
        let mut header_names = HashSet::new();
        for (index, candidate) in self.candidates.iter().enumerate() {
            let route = &entries[candidate.entry].route;
            let category = categories
                .entry(candidate.mask)
                .or_insert_with(|| Category {
                    mask: candidate.mask,
                    ..Category::default()
                });
            category.all.push(index);
            let mut record = |field: usize, key: &str| {
                category.by_field[field]
                    .entry(key.to_owned())
                    .or_default()
                    .push(index);
            };
            for (host_index, host) in candidate.hosts.iter().enumerate() {
                record(HOST, &host.value);
                if host.wildcard.is_some() {
                    self.wildcard_hosts.push((index, host_index));
                } else {
                    self.plain_hosts.insert(host.value.clone());
                }
            }
            for header in &candidate.headers {
                record(HEADER, &header.name);
                if header_names.insert(header.name.clone()) {
                    self.headers.push(header.name.clone());
                }
            }
            if let Some(path) = &candidate.path {
                record(PATH, path.key());
                match path {
                    Path::Prefix(prefix) => self.prefixes.push(prefix.clone()),
                    Path::Regex { .. } => self.regex_paths.push(index),
                }
            }
            for method in &route.methods {
                record(METHOD, method);
                self.methods.insert(method.clone());
            }
            for sni in &route.snis {
                let sni = sni.strip_suffix('.').unwrap_or(sni);
                record(SNI, sni);
                self.snis.insert(sni.to_owned());
            }
        }
        self.prefixes.sort_by_key(|prefix| Reverse(prefix.len()));
        self.categories = categories.into_values().collect();
        self.categories
            .sort_by_key(|cat| Reverse((cat.mask.count_ones(), cat.mask)));
    }

    pub(super) fn uses_headers(&self) -> bool {
        !self.headers.is_empty()
    }

    pub(super) fn select(
        &self,
        entries: &[Entry],
        request: &RequestInfo<'_>,
        path: &str,
    ) -> Option<Match> {
        let (mut host_no_port, mut host_with_port) = (None, None);
        let mut host_key = request.host;
        let mut mask = 0;
        if let Some(host) = request.host {
            let (hostname, explicit_port) = split_port(host);
            host_no_port = Some(hostname);
            let port = if request.scheme == "https" { 443 } else { 80 };
            let authority = if explicit_port {
                std::borrow::Cow::Borrowed(host)
            } else if hostname.contains(':') {
                format!("[{hostname}]:{port}").into()
            } else {
                format!("{hostname}:{port}").into()
            };
            if self.plain_hosts.contains(authority.as_ref()) || self.plain_hosts.contains(hostname)
            {
                mask |= flag(HOST);
            } else if let Some(wildcard) = self.wildcard_hosts.iter().find_map(|&(idx, host)| {
                let host = &self.candidates[idx].hosts[host];
                host.wildcard
                    .as_ref()?
                    .is_match(authority.as_bytes())
                    .then_some(host.value.as_str())
            }) {
                mask |= flag(HOST);
                host_key = Some(wildcard);
            }
            host_with_port = Some(authority);
        }
        let header_key = self
            .headers
            .iter()
            .find(|name| header_values(request.headers, name).next().is_some())
            .map(String::as_str);
        let path_key = self
            .regex_paths
            .iter()
            .find_map(|&idx| {
                if let Some(Path::Regex { value, pattern }) = &self.candidates[idx].path {
                    return pattern
                        .index
                        .is_match(path.as_bytes())
                        .then_some(value.as_str());
                }
                None
            })
            .or_else(|| {
                self.prefixes
                    .iter()
                    .find(|prefix| path.starts_with(prefix.as_str()))
                    .map(String::as_str)
            });
        let keys = [
            host_key,
            header_key,
            path_key,
            self.methods.get(request.method).map(String::as_str),
            request.sni.filter(|sni| self.snis.contains(*sni)),
        ];
        for (rule, key) in keys.iter().enumerate().skip(1) {
            if key.is_some() {
                mask |= flag(rule);
            }
        }
        if mask == 0 {
            return None;
        }
        let input = Input {
            request,
            path,
            host_no_port,
            host_with_port,
            keys,
        };
        let start = self
            .categories
            .iter()
            .position(|cat| cat.mask == mask)
            .unwrap_or(0);
        let select = |indices: &[usize]| {
            indices.iter().find_map(|&idx| {
                let candidate = &self.candidates[idx];
                candidate.select(&input, &entries[candidate.entry].route)
            })
        };
        for category in &self.categories[start..] {
            // Kong always tries the indexed header list first when it exists.
            // Otherwise it selects the shortest indexed list in rule order.
            let indexed = |rule: usize| category.by_field[rule].get(input.keys[rule]?);
            let reduced = indexed(HEADER).or_else(|| {
                (0..RULES)
                    .filter_map(indexed)
                    .min_by_key(|indices| indices.len())
            });
            if let Some(result) = reduced
                .and_then(|indices| select(indices))
                .or_else(|| select(&category.all))
            {
                return Some(result);
            }
        }
        None
    }
}

fn split_port(host: &str) -> (&str, bool) {
    if let Some((name, suffix)) = host.strip_prefix('[').and_then(|host| host.split_once(']')) {
        return (name, suffix.strip_prefix(':').is_some_and(decimal));
    }
    if let Some((name, port)) = host.split_once(':') {
        if port.is_empty() {
            return (name, false);
        }
        if decimal(port) {
            return (name, true);
        }
    }
    (host, false)
}

fn decimal(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}
