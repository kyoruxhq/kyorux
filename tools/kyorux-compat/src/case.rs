use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::Path,
};

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hyper::http::{HeaderName, HeaderValue, Method};
use serde::{Deserialize, Deserializer, de};
use serde_json::Value;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub id: String,
    pub description: String,
    pub source: Source,
    pub requires: Vec<String>,
    #[serde(default = "mandatory")]
    pub mandatory: bool,
    #[serde(default)]
    pub profile: Profile,
    #[serde(default)]
    pub router_flavor: RouterFlavor,
    pub config: Value,
    pub kong_conf: Option<String>,
    pub access_log: Option<AccessLog>,
    #[serde(default)]
    pub admin: bool,
    #[serde(default)]
    pub admin_env: BTreeMap<String, String>,
    #[serde(default)]
    pub grpc: Option<Grpc>,
    pub upstream_tls: Option<UpstreamTls>,
    #[serde(default)]
    pub normalize: Normalization,
    #[serde(default)]
    pub step_interval_ms: u64,
    #[serde(default)]
    pub steps: Vec<Step>,
    pub stream: Option<crate::stream::StreamCase>,
    pub config_error: Option<Vec<String>>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessLog {
    pub file: String,
    pub lines: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamTls {
    #[serde(default)]
    pub require_client_certificate: bool,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grpc {
    #[serde(default)]
    pub downstream: Downstream,
    #[serde(default)]
    pub upstream_tls: bool,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Downstream {
    #[default]
    Http1,
    H2c,
    H2,
}

const fn mandatory() -> bool {
    true
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    #[default]
    Kyorux,
    Kong,
}

impl Profile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Kyorux => "kyorux",
            Self::Kong => "kong",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum RouterFlavor {
    #[default]
    TraditionalCompatible,
    Expressions,
    Traditional,
}

impl RouterFlavor {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TraditionalCompatible => "traditional_compatible",
            Self::Expressions => "expressions",
            Self::Traditional => "traditional",
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub path: String,
    pub scenario: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Normalization {
    #[serde(default)]
    pub response_headers: Vec<String>,
    #[serde(default)]
    pub response_json: Vec<String>,
    #[serde(default)]
    pub response_body_request_id: bool,
    #[serde(default)]
    pub upstream_headers: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    #[serde(default)]
    pub proxy: bool,
    #[serde(default)]
    pub browser: Option<BrowserStep>,
    pub request: Request,
    pub expect: Expect,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserStep {
    pub save: Option<String>,
    pub restore: Option<String>,
    pub authorize: Option<Authorization>,
    pub end_session: Option<String>,
    pub revoked: Option<Vec<String>>,
    pub refresh: Option<Refresh>,
    pub refresh_calls: Option<usize>,
    pub during_refresh: Option<Concurrent>,
    pub wait_ms: Option<u64>,
    #[serde(default)]
    pub cross_check: bool,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refresh {
    #[default]
    Rotate,
    Keep,
    Narrow,
    Throttle,
    Rejected,
    Malformed,
    UnknownKey,
    ChangedSubject,
    Expired,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Concurrent {
    Replay,
    Logout,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Authorization {
    #[default]
    Success,
    BadNonce,
    Denied,
    Down,
    Rejected,
    Expired,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub method: String,
    pub target: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: String,
    pub body_base64: Option<String>,
    pub connection_prefix_base64: Option<String>,
    #[serde(default)]
    pub chunks: Option<Vec<String>>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expect {
    pub response: Response,
    pub upstream: Upstream,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub status: u16,
    #[serde(default)]
    pub headers: Headers,
    #[serde(default)]
    pub trailers: Headers,
    #[serde(default, deserialize_with = "present_json")]
    pub json: Option<Value>,
    #[serde(default, deserialize_with = "present_string")]
    pub body: Option<String>,
    #[serde(default)]
    pub sse: Option<Vec<Value>>,
    pub body_base64: Option<String>,
}

fn present_json<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

fn present_string<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    pub count: usize,
    #[serde(default, deserialize_with = "present_string")]
    pub method: Option<String>,
    #[serde(default, deserialize_with = "present_string")]
    pub target: Option<String>,
    #[serde(default)]
    pub headers: Headers,
    #[serde(default, deserialize_with = "present_string")]
    pub body: Option<String>,
    #[serde(default, deserialize_with = "present_json")]
    pub json: Option<Value>,
    pub body_base64: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Headers {
    #[serde(default, deserialize_with = "header_equals")]
    pub equals: BTreeMap<String, Values>,
    #[serde(default)]
    pub absent: Vec<String>,
    #[serde(default)]
    pub present: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum Values {
    One(String),
    Multiple(Vec<String>),
}

impl Values {
    pub fn as_slice(&self) -> &[String] {
        match self {
            Self::One(value) => std::slice::from_ref(value),
            Self::Multiple(values) => values,
        }
    }
}

fn header_equals<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, Values>, D::Error> {
    struct HeaderMap;
    impl<'de> de::Visitor<'de> for HeaderMap {
        type Value = BTreeMap<String, Values>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a mapping of unique HTTP header names to expected values")
        }

        fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut headers = BTreeMap::new();
            while let Some((name, values)) = map.next_entry::<String, Values>()? {
                if headers.insert(name.to_ascii_lowercase(), values).is_some() {
                    return Err(de::Error::custom(format!("duplicate header {name:?}")));
                }
            }
            Ok(headers)
        }
    }
    deserializer.deserialize_map(HeaderMap)
}

pub fn load_all(root: &Path) -> Result<Vec<Case>> {
    let mut paths = Vec::new();
    for area in fs::read_dir(root).with_context(|| format!("reading {}", root.display()))? {
        let area = area?;
        if area.file_type()?.is_dir() {
            for path in fs::read_dir(area.path())? {
                let path = path?.path();
                if path.extension().is_some_and(|ext| ext == "yaml") {
                    paths.push(path);
                }
            }
        }
    }
    paths.sort();
    ensure!(
        !paths.is_empty(),
        "no case YAML files under {}",
        root.display()
    );
    let mut ids = HashSet::new();
    let mut cases = Vec::new();
    for path in paths {
        let case = parse(&fs::read_to_string(&path)?)
            .with_context(|| format!("invalid case {}", path.display()))?;
        ensure!(
            ids.insert(case.id.clone()),
            "duplicate case id {:?}",
            case.id
        );
        cases.push(case);
    }
    Ok(cases)
}

fn parse(yaml: &str) -> Result<Case> {
    let case: Case = serde_norway::from_str(yaml)?;
    ensure!(
        !case.id.is_empty()
            && case
                .id
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'),
        "invalid case id {:?}",
        case.id
    );
    for key in case.admin_env.keys() {
        ensure!(
            case.admin
                && matches!(
                    key.as_str(),
                    "KONG_KYORUX_ADMIN_AUTH"
                        | "KONG_KYORUX_ADMIN_AUTH_TOKENS"
                        | "KONG_KYORUX_ADMIN_AUTH_TOKEN"
                        | "KONG_KYORUX_ADMIN_EXPOSURE"
                        | "KONG_KYORUX_ADMIN_AUDIT_LOG"
                        | "KONG_KYORUX_ADMIN_AUDIT_READS"
                        | "KONG_ADMIN_GUI_URL"
                ),
            "invalid Admin fixture setting {key}"
        );
    }
    ensure!(!case.description.is_empty(), "description is empty");
    ensure!(
        case.source.path.starts_with("spec/")
            && case.source.path.ends_with(".lua")
            && !case.source.scenario.is_empty(),
        "source requires a Lua spec path and scenario"
    );
    ensure!(
        case.requires.iter().all(|item| !item.is_empty()),
        "requires contains an empty capability"
    );
    ensure!(
        matches!(
            case.config["_format_version"].as_str(),
            Some("1.1" | "2.1" | "3.0")
        ),
        "config._format_version must be the string \"1.1\", \"2.1\", or \"3.0\""
    );
    if let Some(errors) = &case.config_error {
        ensure!(
            case.steps.is_empty() && case.stream.is_none(),
            "config_error cannot be combined with HTTP steps or stream exchanges"
        );
        ensure!(
            !errors.is_empty() && errors.iter().all(|error| !error.is_empty()),
            "config_error requires nonempty diagnostic fragments"
        );
    } else if let Some(stream) = &case.stream {
        ensure!(
            case.steps.is_empty(),
            "HTTP steps and stream exchanges are mutually exclusive"
        );
        stream.validate()?;
    } else {
        ensure!(!case.steps.is_empty(), "steps is empty");
    }
    ensure!(
        case.step_interval_ms <= 10_000,
        "step_interval_ms exceeds 10000"
    );
    for name in case
        .normalize
        .response_headers
        .iter()
        .chain(&case.normalize.upstream_headers)
    {
        header_name(name)?;
    }
    for pointer in &case.normalize.response_json {
        ensure!(
            pointer.starts_with('/')
                && pointer
                    .split('~')
                    .skip(1)
                    .all(|part| part.starts_with(['0', '1'])),
            "invalid response JSON pointer {pointer:?}"
        );
    }
    for (index, step) in case.steps.iter().enumerate() {
        ensure!(!step.proxy || case.admin, "proxy steps require admin: true");
        step.validate()
            .with_context(|| format!("step {}", index + 1))?;
    }
    Ok(case)
}

fn header_name(name: &str) -> Result<HeaderName> {
    HeaderName::from_bytes(name.as_bytes()).with_context(|| format!("invalid header name {name:?}"))
}

fn validate_method(method: &str) -> Result<()> {
    Method::from_bytes(method.as_bytes()).with_context(|| format!("invalid method {method:?}"))?;
    Ok(())
}

fn validate_target(target: &str) -> Result<()> {
    ensure!(
        !target.is_empty() && target.bytes().all(|c| c.is_ascii_graphic() && c != b'#'),
        "invalid target {target:?}"
    );
    Ok(())
}

impl Step {
    fn validate(&self) -> Result<()> {
        if let Some(b) = &self.browser {
            ensure!(
                b.wait_ms.unwrap_or_default() <= 10000,
                "browser wait exceeds 10 seconds"
            );
        }
        validate_method(&self.request.method).context("request.method")?;
        validate_target(&self.request.target).context("request.target")?;
        let mut length = None;
        for (name, value) in &self.request.headers {
            let name = header_name(name)?;
            HeaderValue::from_str(value)
                .with_context(|| format!("invalid value for request header {name}"))?;
            match name.as_str() {
                "transfer-encoding" => {
                    anyhow::bail!("unsupported request header transfer-encoding")
                }
                "content-length" => {
                    ensure!(length.is_none(), "duplicate request content-length");
                    ensure!(
                        value.bytes().all(|byte| byte.is_ascii_digit()),
                        "invalid content-length"
                    );
                    length = Some(value.parse::<usize>().context("invalid content-length")?);
                }
                _ => {}
            }
        }
        ensure!(
            self.request.body_base64.is_none() || self.request.body.is_empty(),
            "request.body and request.body_base64 are mutually exclusive"
        );
        let body = self.request.body_bytes()?;
        ensure!(
            length.is_none_or(|length| length == body.len()),
            "request content-length does not match body"
        );
        if let Some(chunks) = &self.request.chunks {
            ensure!(
                length.is_none()
                    && self.request.body.is_empty()
                    && self.request.body_base64.is_none(),
                "request chunks are mutually exclusive with a body or Content-Length"
            );
            ensure!(
                chunks.iter().all(|chunk| !chunk.is_empty()),
                "empty request chunk"
            );
        }
        let response = &self.expect.response;
        ensure!(
            (100..=599).contains(&response.status),
            "invalid response status {}",
            response.status
        );
        ensure!(
            [
                response.json.is_some(),
                response.body.is_some(),
                response.body_base64.is_some()
            ]
            .into_iter()
            .filter(|v| *v)
            .count()
                <= 1,
            "response.json, response.body and response.body_base64 are mutually exclusive"
        );
        response.headers.validate()?;
        response.trailers.validate()?;
        let upstream = &self.expect.upstream;
        ensure!(
            upstream.body.is_none() || upstream.body_base64.is_none(),
            "upstream.body and upstream.body_base64 are mutually exclusive"
        );
        for body in [&response.body_base64, &upstream.body_base64]
            .into_iter()
            .flatten()
        {
            STANDARD
                .decode(body)
                .context("invalid expected body_base64")?;
        }
        if let Some(method) = &upstream.method {
            validate_method(method).context("expect.upstream.method")?;
        }
        if let Some(target) = &upstream.target {
            validate_target(target).context("expect.upstream.target")?;
        }
        upstream.headers.validate()?;
        if upstream.count == 0 {
            ensure!(
                upstream.method.is_none()
                    && upstream.target.is_none()
                    && upstream.body.is_none()
                    && upstream.json.is_none()
                    && upstream.body_base64.is_none()
                    && upstream.headers.equals.is_empty()
                    && upstream.headers.present.is_empty()
                    && upstream.headers.absent.is_empty(),
                "upstream fields require a positive count"
            );
        }
        Ok(())
    }
}

impl Request {
    pub fn connection_prefix(&self) -> Result<Vec<u8>> {
        STANDARD
            .decode(self.connection_prefix_base64.as_deref().unwrap_or_default())
            .context("invalid request.connection_prefix_base64")
    }

    pub fn body_bytes(&self) -> Result<std::borrow::Cow<'_, [u8]>> {
        use std::borrow::Cow;
        match self.body_base64.as_deref() {
            Some(body) => Ok(Cow::Owned(
                STANDARD
                    .decode(body)
                    .context("invalid request.body_base64")?,
            )),
            None => Ok(Cow::Borrowed(self.body.as_bytes())),
        }
    }
}

impl Headers {
    fn validate(&self) -> Result<()> {
        for name in self.equals.keys().chain(&self.present).chain(&self.absent) {
            header_name(name)?;
        }
        for (name, values) in &self.equals {
            ensure!(
                !values.as_slice().is_empty(),
                "header {name} has no expected values"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CASE: &str = r#"
id: a-case
description: Order and type preservation
source: {path: spec/router.lua, scenario: A scenario}
requires: [router]
config: {_format_version: "3.0"}
steps:
  - request:
      method: POST
      target: /foo?x=%2F&x=2
      headers: [[x-repeat, one], [x-other, a], [X-Repeat, two]]
      body: test
    expect:
      response: {status: 200, json: null}
      upstream: {count: 1}
"#;

    #[test]
    fn parses_raw_target_and_ordered_repeated_headers() {
        let case = parse(CASE).unwrap();
        let step = &case.steps[0];
        assert!(case.mandatory);
        assert_eq!(case.profile, Profile::Kyorux);
        assert_eq!(step.request.target, "/foo?x=%2F&x=2");
        assert_eq!(step.request.headers[1].0, "x-other");
        assert_eq!(step.request.headers[2], ("X-Repeat".into(), "two".into()));
        assert_eq!(step.expect.response.json, Some(Value::Null));
    }

    #[test]
    fn parses_kong_profile_and_rejects_unknown_profiles() {
        let configured =
            |profile| CASE.replace("requires:", &format!("profile: {profile}\nrequires:"));
        assert_eq!(parse(&configured("kong")).unwrap().profile, Profile::Kong);
        assert!(parse(&configured("other")).is_err());
    }

    #[test]
    fn parses_router_flavors_and_rejects_unknown_flavors() {
        let configured =
            |flavor| CASE.replace("requires:", &format!("router_flavor: {flavor}\nrequires:"));
        assert_eq!(
            parse(CASE).unwrap().router_flavor,
            RouterFlavor::TraditionalCompatible
        );
        for flavor in [
            RouterFlavor::TraditionalCompatible,
            RouterFlavor::Expressions,
            RouterFlavor::Traditional,
        ] {
            assert_eq!(
                parse(&configured(flavor.as_str())).unwrap().router_flavor,
                flavor
            );
        }
        assert!(parse(&configured("other")).is_err());
    }

    #[test]
    fn rejects_unknown_fields_and_conflicting_expectations() {
        for (old, new, error) in [
            ("requires:", "require:", "unknown field"),
            ("json: null", "json: null, body: text", "mutually exclusive"),
            ("count: 1", "count: 0, target: /foo", "positive count"),
            (
                "_format_version: \"3.0\"",
                "_format_version: 3.0",
                "must be the string",
            ),
            (
                "json: null",
                "headers: {equals: {X-Foo: bar, x-foo: foo}}",
                "duplicate header",
            ),
        ] {
            let result = parse(&CASE.replace(old, new)).unwrap_err();
            assert!(format!("{result:#}").contains(error), "{result:#}");
        }
    }

    #[test]
    fn loads_the_corpus() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../compat/cases");
        assert!(
            load_all(&root)
                .unwrap()
                .iter()
                .filter(|case| case.mandatory)
                .count()
                >= 45
        );
    }
}
