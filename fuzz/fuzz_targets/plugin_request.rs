#![no_main]
//! Bundled plugins that work without a network, with client-controlled requests and upstream
//! responses. An authentication plugin must never accept these requests: the credentials exist,
//! but no input can carry a valid secret.

use std::sync::{Arc, LazyLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arbitrary::Arbitrary;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use kyorux_pdk::{
    DefaultsProfile, Flow, HttpCtx, LogContext, MemoryStore, PluginInstance, PluginScope,
    RequestInfo, ResponseSource, SharedDicts,
};
use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};

const SECRET: &str = "b7c1f0a94e2d4d6f8a53e9c0d1b2a3f4e5d6c7b8";
const HEADERS: [&str; 30] = [
    "authorization",
    "proxy-authorization",
    "apikey",
    "date",
    "x-date",
    "digest",
    "cookie",
    "content-type",
    "content-encoding",
    "content-length",
    "origin",
    "access-control-request-method",
    "access-control-request-headers",
    "user-agent",
    "cache-control",
    "expires",
    "vary",
    "age",
    "etag",
    "set-cookie",
    "location",
    "accept",
    "accept-encoding",
    "expect",
    "grpc-timeout",
    "webhook-id",
    "webhook-timestamp",
    "webhook-signature",
    "x-kong-limit",
    "kong-debug",
];
const TYPES: [&str; 6] = [
    "application/json",
    "application/x-www-form-urlencoded",
    "multipart/form-data; boundary=x",
    "application/grpc-web",
    "application/grpc-web-text+proto",
    "text/plain",
];

#[derive(Arbitrary, Debug)]
enum Header {
    Known(u8, Vec<u8>),
    Any(Vec<u8>, Vec<u8>),
    Type(u8),
    Now(u8),
    Basic {
        known: bool,
        user: String,
        password: Vec<u8>,
    },
    Jwt {
        algorithm: u8,
        known: bool,
        claims: String,
        signature: Vec<u8>,
    },
    Hmac {
        known: bool,
        algorithm: u8,
        headers: String,
        signature: Vec<u8>,
    },
}

#[derive(Arbitrary, Debug)]
struct Input {
    plugin: u8,
    method: u8,
    path: String,
    query: Option<String>,
    headers: Vec<Header>,
    body: Vec<u8>,
    status: u16,
    response: Vec<Header>,
    chunks: Vec<Vec<u8>>,
}

struct Plugin {
    instance: Arc<dyn PluginInstance>,
    authenticates: bool,
}

static PLUGINS: LazyLock<Vec<Plugin>> = LazyLock::new(|| {
    let registry = kyorux_plugins::registry(DefaultsProfile::Kyorux);
    let build = |authenticates, name: &str, config: Value| {
        let factory = registry.iter().find(|f| f.name() == name).expect(name);
        let instance = factory
            .build(&config, PluginScope::default())
            .unwrap_or_else(|errors| panic!("{name}: {errors:?}"));
        Plugin {
            instance,
            authenticates,
        }
    };
    vec![
        build(true, "key-auth", json!({"key_in_body": true})),
        build(true, "basic-auth", json!({})),
        build(true, "jwt", json!({"cookie_names": ["token"]})),
        build(true, "jwt", json!({"claims_to_verify": ["exp", "nbf"]})),
        build(true, "hmac-auth", json!({"validate_request_body": true})),
        build(
            true,
            "hmac-auth",
            json!({"enforce_headers": ["date", "@request-target"]}),
        ),
        build(true, "standard-webhooks", json!({"secret_v1": SECRET})),
        build(false, "acl", json!({"allow": ["staff"]})),
        build(
            false,
            "cors",
            json!({"origins": ["https://a.test", ".*\\.b\\.test$"], "credentials": true}),
        ),
        build(
            false,
            "bot-detection",
            json!({"allow": ["good.*"], "deny": ["bad.*"]}),
        ),
        build(false, "ip-restriction", json!({"deny": ["10.0.0.0/8"]})),
        build(
            false,
            "request-size-limiting",
            json!({"allowed_payload_size": 1, "size_unit": "kilobytes"}),
        ),
        build(
            false,
            "request-transformer",
            json!({
                "remove": {"headers": ["x-a"], "querystring": ["a"], "body": ["a"]},
                "rename": {"headers": ["x-b:x-c"], "querystring": ["b:c"], "body": ["b:c"]},
                "add": {"headers": ["x-d:$(headers['x-b'])"], "querystring": ["d:$(query_params.a)"], "body": ["d:1"]},
                "append": {"headers": ["x-e:$(headers.cookie and headers.cookie:gsub('=', '-'))"]},
            }),
        ),
        build(
            false,
            "response-transformer",
            json!({
                "remove": {"headers": ["x-a"], "json": ["a"]}, "add": {"headers": ["x-b:1"], "json": ["b:1"]},
            }),
        ),
        build(
            false,
            "rate-limiting",
            json!({"minute": 1000, "policy": "local", "limit_by": "ip"}),
        ),
        build(
            false,
            "response-ratelimiting",
            json!({"limits": {"a": {"minute": 1000}}, "policy": "local"}),
        ),
        build(
            false,
            "proxy-cache",
            json!({
                "strategy": "memory", "cache_control": true, "vary_headers": ["accept"], "content_type": ["text/plain"],
            }),
        ),
        build(false, "correlation-id", json!({"echo_downstream": true})),
        build(
            false,
            "request-termination",
            json!({"echo": true, "trigger": "a"}),
        ),
        build(
            false,
            "redirect",
            json!({"location": "https://a.test/", "keep_incoming_path": true}),
        ),
        build(
            false,
            "session",
            json!({"secret": SECRET, "storage": "cookie"}),
        ),
        build(false, "grpc-web", json!({})),
        build(
            false,
            "ai-prompt-guard",
            json!({"allow_patterns": ["a.*"], "deny_patterns": ["b.*"]}),
        ),
        build(
            false,
            "ai-prompt-decorator",
            json!({"prompts": {"prepend": [{"role": "system", "content": "a"}]}}),
        ),
    ]
});

static ENTITIES: LazyLock<Arc<MemoryStore>> = LazyLock::new(|| {
    let mut store = MemoryStore::new();
    let owner = json!({"id": "owner"});
    store.insert(
        "consumers",
        json!({"id": "owner", "username": "owner"}),
        &["username"],
    );
    store.insert(
        "keyauth_credentials",
        json!({"id": "k", "key": SECRET, "consumer": owner}),
        &["key"],
    );
    let password = kyorux_config::BasicAuthCredential::hash_password("owner", SECRET.as_bytes());
    store.insert(
        "basicauth_credentials",
        json!({"id": "b", "username": "client", "password": password, "consumer": owner}),
        &["username"],
    );
    store.insert(
        "jwt_secrets",
        json!({"id": "j", "key": "client", "secret": SECRET, "algorithm": "HS256", "consumer": owner}),
        &["key"],
    );
    store.insert(
        "hmacauth_credentials",
        json!({"id": "h", "username": "client", "secret": SECRET, "consumer": owner}),
        &["username"],
    );
    Arc::new(store)
});

fn headers(input: &[Header]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for header in input {
        let user = |known: &bool, name: &str| {
            if *known {
                "client".into()
            } else {
                name.to_owned()
            }
        };
        let (name, value) = match header {
            Header::Known(name, value) => (
                HEADERS[usize::from(*name) % HEADERS.len()].into(),
                value.clone(),
            ),
            Header::Any(name, value) => (String::from_utf8_lossy(name).into_owned(), value.clone()),
            Header::Type(kind) => (
                "content-type".into(),
                TYPES[usize::from(*kind) % TYPES.len()].into(),
            ),
            Header::Now(kind) => {
                let now = SystemTime::now();
                match kind % 2 {
                    0 => ("date".into(), httpdate::fmt_http_date(now).into()),
                    _ => {
                        let seconds = now.duration_since(UNIX_EPOCH).unwrap().as_secs();
                        ("webhook-timestamp".into(), seconds.to_string().into())
                    }
                }
            }
            Header::Basic {
                known,
                user: name,
                password,
            } => {
                let pair = [user(known, name).as_bytes(), b":", password].concat();
                (
                    "authorization".into(),
                    format!("Basic {}", STANDARD.encode(pair)).into(),
                )
            }
            Header::Jwt {
                algorithm,
                known,
                claims,
                signature,
            } => {
                let algorithm =
                    ["HS256", "none", "RS256", "ES256", "hs256", ""][usize::from(*algorithm) % 6];
                let mut claims = serde_json::from_str(claims).unwrap_or_else(|_| json!({}));
                if *known && let Some(claims) = claims.as_object_mut() {
                    claims.insert("iss".into(), "client".into());
                }
                let head = json!({"typ": "JWT", "alg": algorithm}).to_string();
                let token = [head.as_bytes(), claims.to_string().as_bytes(), signature]
                    .map(|part| URL_SAFE_NO_PAD.encode(part))
                    .join(".");
                ("authorization".into(), format!("Bearer {token}").into())
            }
            Header::Hmac {
                known,
                algorithm,
                headers,
                signature,
            } => {
                let algorithm = ["sha256", "sha1", "sha512", ""][usize::from(*algorithm) % 4];
                let value = format!(
                    "hmac username=\"{}\", algorithm=\"hmac-{algorithm}\", headers=\"date @request-target {headers}\", signature=\"{}\"",
                    user(known, ""),
                    STANDARD.encode(signature),
                );
                ("authorization".into(), value.into())
            }
        };
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_bytes(&value),
        ) {
            map.append(name, value);
        }
    }
    map
}

async fn run(input: &Input) {
    static DICTS: LazyLock<Arc<SharedDicts>> = LazyLock::new(Default::default);
    let plugin = &PLUGINS[usize::from(input.plugin) % PLUGINS.len()];
    let methods = [
        Method::GET,
        Method::POST,
        Method::PUT,
        Method::OPTIONS,
        Method::HEAD,
    ];
    let mut ctx = HttpCtx::new(
        RequestInfo {
            method: methods[usize::from(input.method) % methods.len()].clone(),
            scheme: "http".into(),
            host: "a.test".into(),
            path: format!("/{}", input.path),
            raw_query: input.query.clone(),
            headers: headers(&input.headers),
            client_ip: [192, 0, 2, 1].into(),
        },
        ENTITIES.clone(),
        DICTS.clone(),
    );
    if plugin.instance.needs_request_body_for(&ctx) {
        ctx.upstream.load_body(input.body.clone().into());
    }
    let mut source = ResponseSource::Gateway;
    match plugin.instance.access(&mut ctx).await {
        Ok(Flow::Continue) => {
            assert!(
                !plugin.authenticates,
                "request accepted without a valid secret"
            );
            source = ResponseSource::Service;
            ctx.response.status = StatusCode::from_u16(input.status).ok();
            ctx.response.headers.extend(headers(&input.response));
        }
        Ok(Flow::Exit(response)) => {
            ctx.response.status = Some(response.status);
            ctx.response.headers.extend(response.headers);
        }
        Err(_) => return,
    }
    if plugin.instance.header_filter(&mut ctx).is_ok()
        && (ctx.filter_response_body || ctx.response_body.enabled())
    {
        // The same order as `run_body_filters` in the proxy.
        let end = [vec![]];
        for (i, chunk) in input.chunks.iter().chain(&end).enumerate() {
            let last = i == input.chunks.len();
            if !ctx.response_body.begin(chunk.clone().into(), last) {
                continue;
            }
            let data = ctx
                .response_body
                .get_raw_body()
                .cloned()
                .unwrap_or_default();
            let eof = last || ctx.response_body.finished();
            if plugin.instance.body_filter(&mut ctx, &data, eof).is_err() {
                break;
            }
            ctx.response_body.finish(last);
        }
    }
    let log = LogContext {
        status: ctx.response.status,
        source,
        route: Some("route"),
        service: Some("service"),
        ingress_bytes: 0,
        egress_bytes: 0,
        request_time: Duration::ZERO,
        gateway_time: Duration::ZERO,
        upstream_time: None,
    };
    plugin.instance.log_mut(&mut ctx, &log);
}

fuzz_target!(|input: Input| {
    thread_local! {
        static RUNTIME: tokio::runtime::Runtime =
            tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    }
    RUNTIME.with(|runtime| runtime.block_on(run(&input)));
});
