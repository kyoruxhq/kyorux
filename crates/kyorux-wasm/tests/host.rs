mod support;

use std::sync::Arc;
use std::time::Duration;

use kyorux_pdk::{
    BuildSettings, Flow, HttpCtx, MemoryStore, PluginFactory, PluginScope, RequestInfo,
};
use kyorux_wasm::{Limits, Module, WasmFactory};
use serde_json::json;

fn context(path: &str) -> HttpCtx {
    let mut store = MemoryStore::new();
    store.insert(
        "consumers",
        json!({"id":"guest-id", "username":"guest"}),
        &["username"],
    );
    store.insert("consumers", json!({"id":"alice-id", "username":"alice", "custom_id":"external", "tags":["test"], "secret":"hidden"}), &["username", "custom_id"]);
    HttpCtx::new(
        RequestInfo {
            method: http::Method::GET,
            scheme: "http".into(),
            host: "localhost".into(),
            path: path.into(),
            raw_query: None,
            headers: Default::default(),
            client_ip: "127.0.0.1".parse().unwrap(),
        },
        Arc::new(store),
        Arc::default(),
    )
}

#[tokio::test]
async fn authenticated_consumer_scopes_later_plugins() {
    let limits = Limits::default();
    let module =
        Arc::new(Module::load(&support::component(&support::guests().host), &limits).unwrap());
    let plugin = WasmFactory::new(module, limits)
        .build(&json!({}), PluginScope::default())
        .unwrap();
    let mut ctx = context("/authenticate");
    ctx.upstream
        .headers
        .insert("x_consumer_id", "spoof".parse().unwrap());
    assert!(matches!(
        plugin.access(&mut ctx).await.unwrap(),
        Flow::Continue
    ));
    assert_eq!(ctx.client.consumer().unwrap().id, "alice-id");
    assert_eq!(ctx.upstream.headers["x-consumer-id"], "alice-id");
    assert!(!ctx.upstream.headers.contains_key("x_consumer_id"));
    let mut ctx = context("/exit");
    assert!(matches!(
        plugin.access(&mut ctx).await.unwrap(),
        Flow::Exit(_)
    ));
    assert!(ctx.client.consumer().is_none());
}

#[tokio::test]
async fn counter_is_namespaced_per_plugin() {
    let ctx = context("/");
    let dict = ctx.wasm_counters();
    assert_eq!(
        dict.incr("one", "count", "key", 2, Duration::from_secs(30), 1)
            .unwrap(),
        2
    );
    assert_eq!(
        dict.incr("two", "count", "key", 3, Duration::from_secs(30), 1)
            .unwrap(),
        3
    );
    assert_eq!(dict.get("one", "count", "key"), Some(2));
    assert!(
        dict.incr("one", "count", "other", 1, Duration::from_secs(30), 1)
            .is_err()
    );
    assert_eq!(dict.get("two", "count", "key"), Some(3));
}

#[test]
fn outbound_allowlist_is_exact() {
    use kyorux_wasm::HttpAllow;
    let allow = HttpAllow::parse("example.com:443,http://[::1]:8080").unwrap();
    assert!(allow.allows("https://example.com/a"));
    assert!(!allow.allows("http://example.com:443/a"));
    assert!(!allow.allows("https://example.com.evil/a"));
    assert!(!allow.allows("https://user@example.com/a"));
    assert!(allow.allows("http://[::1]:8080/a"));
    assert!(HttpAllow::parse("*.example.com:443").is_err());
    assert!(HttpAllow::parse("[example.com]:443").is_err());
    assert!(HttpAllow::parse("[::1]junk:443").is_err());
    assert!(
        !BuildSettings::default()
            .wasm_http_allow
            .contains("example.com")
    );
}

fn fixture(
    settings: &BuildSettings,
    url: Option<&str>,
    id: &str,
    instances: usize,
) -> Arc<dyn kyorux_pdk::PluginInstance> {
    let config = url.map_or_else(|| json!({}), |url| json!({"url": url}));
    fixture_with_config(settings, &config, id, instances)
}

fn fixture_with_config(
    settings: &BuildSettings,
    config: &serde_json::Value,
    id: &str,
    instances: usize,
) -> Arc<dyn kyorux_pdk::PluginInstance> {
    let limits = Limits {
        instances,
        ..Limits::default()
    };
    let module =
        Arc::new(Module::load(&support::component(&support::guests().host), &limits).unwrap());
    let factory = WasmFactory::new(module, limits);
    let kyorux_pdk::PluginSupport::Native(instance) = settings
        .scope(|| factory.build_for_revision(config, PluginScope::default(), id, &["http"]))
        .unwrap()
    else {
        panic!("expected native plugin");
    };
    instance
}

#[tokio::test]
async fn credentials_are_not_readable() {
    let plugin = fixture(&BuildSettings::default(), None, "one", 1);
    let mut ctx = context("/clear");
    for name in [
        "x-consumer-id",
        "x_consumer_username",
        "x_credential_identifier",
        "x-anonymous-consumer",
        "x-consumer-groups",
    ] {
        ctx.upstream.headers.insert(name, "spoof".parse().unwrap());
    }
    plugin.access(&mut ctx).await.unwrap();
    assert!(ctx.upstream.headers.is_empty());
    assert!(ctx.client.credential().is_none());
    // The guest fixture also checks the three lookup variants and tags. The
    // WIT exposes no credential lookup and no arbitrary entity selector.
    let mut ctx = context("/authenticate");
    plugin.access(&mut ctx).await.unwrap();
    assert!(ctx.client.credential().is_none());
}

#[tokio::test]
async fn counter_quota_is_enforced() {
    let settings = BuildSettings {
        wasm_counter_entries: 1,
        ..Default::default()
    };
    let one = fixture(&settings, None, "one", 1);
    let two = fixture(&settings, None, "two", 1);
    let mut ctx = context("/counter");
    for (plugin, expected) in [(&one, "1"), (&one, "2"), (&two, "1"), (&one, "3")] {
        plugin.access(&mut ctx).await.unwrap();
        assert_eq!(ctx.upstream.headers["x-count"], expected);
    }
    ctx.request.path = "/counter-other".into();
    assert!(one.access(&mut ctx).await.is_err());
    ctx.request.path = "/counter".into();
    two.access(&mut ctx).await.unwrap();
    assert_eq!(ctx.upstream.headers["x-count"], "2");
}

async fn call_http(plugin: &dyn kyorux_pdk::PluginInstance) -> String {
    let mut ctx = context("/http");
    assert!(matches!(
        plugin.access(&mut ctx).await.unwrap(),
        Flow::Continue
    ));
    ctx.upstream.headers["x-http"].to_str().unwrap().into()
}

#[tokio::test]
async fn http_to_unlisted_destination_is_refused_and_logged() {
    use std::sync::Mutex;
    #[derive(Clone, Default)]
    struct Output(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Output {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let output = Output::default();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer({
            let output = output.clone();
            move || output.clone()
        })
        .finish();
    tracing::subscriber::set_global_default(subscriber).unwrap();
    let plugin = fixture(
        &BuildSettings::default(),
        Some("https://refusal-log.test/sensitive?token=secret"),
        "one",
        1,
    );
    assert_eq!(call_http(plugin.as_ref()).await, "refused");
    let mut ctx = context("/messages");
    let id = ctx.request_id.simple().to_string();
    plugin.access(&mut ctx).await.unwrap();
    plugin.body_filter(&mut ctx, b"a", false).unwrap();
    plugin.body_filter(&mut ctx, b"b", true).unwrap();
    ctx.request.path = "/panic".into();
    assert!(plugin.access(&mut ctx).await.is_err());
    let log = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
    let messages: Vec<_> = log.lines().filter(|l| l.contains(&id)).collect();
    assert_eq!(messages.len(), 35, "{log}");
    assert!(
        messages
            .iter()
            .all(|l| l.contains("host-fixture") && l.len() < 1250)
    );
    assert!(log.contains("dropped 4"));
    assert!(log.contains("dropped 8"));
    assert!(
        log.lines()
            .any(|line| line.contains(r"guest panic\nline") && line.contains("host.rs:")),
        "{log}"
    );

    for (path, expected) in [
        ("/panic-after-warnings", r"guest panic\nline"),
        ("/log-budget", "visible after debug"),
    ] {
        let mut ctx = context(path);
        let id = ctx.request_id.simple().to_string();
        let _ = plugin.access(&mut ctx).await;
        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        assert!(
            output
                .lines()
                .any(|line| line.contains(&id) && line.contains(expected)),
            "{path}: {output}"
        );
    }

    let lines: Vec<_> = log
        .lines()
        .filter(|line| line.contains("refusal-log.test"))
        .collect();
    assert_eq!(lines.len(), 1, "{log}");
    assert!(
        lines[0].contains("host-fixture") && lines[0].contains("443"),
        "{log}"
    );
    assert!(
        !lines[0].contains("sensitive") && !lines[0].contains("secret"),
        "{log}"
    );

    // A client disconnect or another filter's failure can end streaming
    // before this plugin sees EOF. Its log task must flush the drop count.
    let mut interrupted = context("/messages");
    interrupted.request_id = uuid::Uuid::new_v4();
    let id = interrupted.request_id.simple().to_string();
    for _ in 0..2 {
        plugin
            .body_filter(&mut interrupted, b"chunk", false)
            .unwrap();
    }
    let log_context = kyorux_pdk::LogContext {
        status: Some(http::StatusCode::OK),
        source: kyorux_pdk::ResponseSource::Service,
        route: None,
        service: None,
        ingress_bytes: 0,
        egress_bytes: 0,
        request_time: Duration::ZERO,
        gateway_time: Duration::ZERO,
        upstream_time: None,
    };
    if let Some(task) = plugin.log_task(&mut interrupted, &log_context) {
        task();
    }
    let secret = "protected-destination.test";
    let protected = fixture_with_config(
        &BuildSettings::default(),
        &json!({"url": format!("https://{secret}/"), "secret": secret}),
        "protected",
        1,
    );
    assert_eq!(call_http(protected.as_ref()).await, "refused");
    let error = protected
        .access(&mut context("/secret-error"))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("async rejected [redacted]") && !error.contains(secret),
        "{error}"
    );
    protected
        .log_task(&mut context("/secret-panic"), &log_context)
        .unwrap()();
    let log = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
    assert!(!log.contains(secret), "{log}");
    assert!(
        log.lines()
            .any(|line| line.contains("destination refused") && line.contains("[redacted]")),
        "{log}"
    );
    assert!(log.contains("log panic with [redacted]"), "{log}");
    assert!(log.contains("Wasm log failed"), "{log}");
    assert_eq!(
        log.lines()
            .filter(|line| line.contains(&id) && line.contains("dropped 8"))
            .count(),
        1,
        "{log}"
    );
}

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

async fn server(response: Vec<u8>, delay: Duration) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut data = Vec::new();
        while !data.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            if socket.read(&mut byte).await.unwrap() == 0 {
                return;
            }
            data.push(byte[0]);
        }
        tokio::time::sleep(delay).await;
        let _ = socket.write_all(&response).await;
    });
    (url, task)
}

#[tokio::test]
async fn calls_reuse_the_checked_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        // A second connection would now be refused.
        drop(listener);
        for _ in 0..2 {
            let mut data = Vec::new();
            while !data.ends_with(b"\r\n\r\n") {
                data.push(socket.read_u8().await.unwrap());
            }
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        }
    });
    let settings = BuildSettings {
        wasm_http_allow: url.clone(),
        ..Default::default()
    };
    let plugin = fixture(&settings, Some(&url), "one", 1);
    let first = call_http(plugin.as_ref()).await;
    assert_eq!(first, "200");
    assert_eq!(call_http(plugin.as_ref()).await, first);
    task.await.unwrap();
}

#[tokio::test]
async fn redirect_to_unlisted_destination_is_refused() {
    let (url, task) = server(b"HTTP/1.1 302 Found\r\nLocation: http://unlisted.test/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(), Duration::ZERO).await;
    let settings = BuildSettings {
        wasm_http_allow: url.clone(),
        ..Default::default()
    };
    let plugin = fixture(&settings, Some(&url), "one", 1);
    assert_eq!(call_http(plugin.as_ref()).await, "302");
    task.await.unwrap();
    let redirect = fixture(&settings, Some("http://unlisted.test/"), "one", 1);
    assert_eq!(call_http(redirect.as_ref()).await, "refused");
}

#[tokio::test]
async fn http_in_filter_phase_is_refused() {
    let plugin = fixture(
        &BuildSettings::default(),
        Some("https://example.com"),
        "one",
        1,
    );
    let mut ctx = context("/");
    plugin.header_filter(&mut ctx).unwrap();
}

#[tokio::test]
async fn http_timeout_returns_error_to_plugin() {
    let (url, task) = server(Vec::new(), Duration::from_secs(2)).await;
    let settings = BuildSettings {
        wasm_http_allow: url.clone(),
        wasm_http_timeout: Duration::from_millis(100),
        ..Default::default()
    };
    let plugin = fixture(&settings, Some(&url), "one", 1);
    assert_eq!(call_http(plugin.as_ref()).await, "timeout");
    task.abort();
}

#[tokio::test]
async fn slow_http_does_not_block_other_requests() {
    let (url, task) = server(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        Duration::from_millis(250),
    )
    .await;
    let settings = BuildSettings {
        wasm_http_allow: url.clone(),
        ..Default::default()
    };
    let plugin = fixture(&settings, Some(&url), "one", 1);
    let slow = tokio::spawn({
        let plugin = plugin.clone();
        async move { call_http(plugin.as_ref()).await }
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(!slow.is_finished());
    let mut other = context("/");
    assert!(matches!(
        plugin.access(&mut other).await,
        Err(kyorux_pdk::PdkError::WasmPoolExhausted)
    ));
    let other_plugin = fixture(&BuildSettings::default(), None, "two", 1);
    assert!(matches!(
        other_plugin.access(&mut other).await.unwrap(),
        Flow::Continue
    ));
    assert_eq!(slow.await.unwrap(), "200");
    task.await.unwrap();
}

#[tokio::test]
async fn response_over_limit() {
    let mut response =
        b"HTTP/1.1 200 OK\r\nContent-Length: 1048577\r\nConnection: close\r\n\r\n".to_vec();
    response.extend(vec![b'x'; 1048577]);
    let (url, task) = server(response, Duration::ZERO).await;
    let settings = BuildSettings {
        wasm_http_allow: url.clone(),
        ..Default::default()
    };
    let plugin = fixture(&settings, Some(&url), "one", 1);
    assert_eq!(call_http(plugin.as_ref()).await, "too-large");
    task.await.unwrap();
}

#[tokio::test]
async fn dns_metadata_address_is_refused() {
    struct Resolver;
    #[async_trait::async_trait]
    impl kyorux_pdk::client::DnsResolver for Resolver {
        async fn resolve(&self, host: &str, port: u16) -> Option<std::net::SocketAddr> {
            assert_eq!(host, "allowed.test");
            Some(std::net::SocketAddr::new(
                "169.254.169.254".parse().unwrap(),
                port,
            ))
        }
    }
    let settings = BuildSettings {
        wasm_http_allow: "http://allowed.test:80".into(),
        dns: Some(Arc::new(Resolver)),
        ..Default::default()
    };
    let plugin = fixture(&settings, Some("http://allowed.test/"), "one", 1);
    assert_eq!(call_http(plugin.as_ref()).await, "refused");
}

#[tokio::test]
async fn client_disconnect_restores_fields_and_discards_instance() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let settings = BuildSettings {
        wasm_http_allow: url.clone(),
        ..Default::default()
    };
    let plugin = fixture(&settings, Some(&url), "one", 1);
    let mut ctx = context("/http");
    ctx.route = Some(kyorux_pdk::RouteRef {
        route_id: "route".into(),
        service_id: None,
    });
    let mut call = Box::pin(plugin.access(&mut ctx));
    let (mut peer, _) = tokio::select! { biased; _ = &mut call => panic!("access returned before HTTP"), accept = listener.accept() => accept.unwrap() };
    drop(call);
    assert_eq!(ctx.request.path, "/http");
    assert_eq!(ctx.route.as_ref().unwrap().route_id, "route");
    let mut data = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), peer.read_to_end(&mut data))
        .await
        .unwrap()
        .unwrap();
    ctx.request.path = "/".into();
    assert!(matches!(
        plugin.access(&mut ctx).await.unwrap(),
        Flow::Continue
    ));
}

#[tokio::test]
async fn http_auth_example_authenticates() {
    let body = br#"{"consumer":"alice"}"#;
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    let (url, task) = server(response, Duration::ZERO).await;
    let settings = BuildSettings {
        wasm_http_allow: url.clone(),
        ..Default::default()
    };
    let limits = Limits::default();
    let module = Module::load(&support::component(&support::guests().http_auth), &limits).unwrap();
    let factory = WasmFactory::new(Arc::new(module), limits);
    let plugin = settings
        .scope(|| factory.build(&json!({"url": url}), PluginScope::default()))
        .unwrap();
    let mut ctx = context("/");
    ctx.request
        .headers
        .insert("authorization", "Bearer token".parse().unwrap());
    ctx.upstream.headers.clone_from(&ctx.request.headers);
    assert!(matches!(
        plugin.access(&mut ctx).await.unwrap(),
        Flow::Continue
    ));
    assert_eq!(ctx.client.consumer().unwrap().id, "alice-id");
    assert!(!ctx.upstream.headers.contains_key("authorization"));
    assert!(!ctx.upstream.headers.contains_key("x-anonymous-consumer"));
    assert!(!ctx.upstream.headers.contains_key("x-credential-identifier"));
    task.await.unwrap();
}

#[tokio::test]
async fn ipv6_literal_is_allowed() {
    let listener = TcpListener::bind("[::1]:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut data = Vec::new();
        while !data.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            assert_ne!(socket.read(&mut byte).await.unwrap(), 0);
            data.push(byte[0]);
        }
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        String::from_utf8(data).unwrap()
    });
    let settings = BuildSettings {
        wasm_http_allow: url.clone(),
        ..Default::default()
    };
    let plugin = fixture(&settings, Some(&url), "one", 1);
    assert_eq!(call_http(plugin.as_ref()).await, "200");
    assert!(
        task.await
            .unwrap()
            .contains(&format!("host: {}", url.trim_start_matches("http://")))
    );
}

#[tokio::test]
async fn http_limits_and_forbidden_headers() {
    let settings = BuildSettings {
        wasm_http_allow: "http://127.0.0.1:1".into(),
        ..Default::default()
    };
    let plugin = fixture(&settings, Some("http://127.0.0.1:1"), "one", 1);
    for (path, expected) in [("/http-header", "invalid"), ("/http-large", "too-large")] {
        let mut ctx = context(path);
        plugin.access(&mut ctx).await.unwrap();
        assert_eq!(ctx.upstream.headers["x-http"], expected);
    }
    let plugin = fixture(
        &BuildSettings::default(),
        Some("https://unlisted.test/"),
        "two",
        1,
    );
    let mut ctx = context("/http-limit");
    plugin.access(&mut ctx).await.unwrap();
    assert_eq!(ctx.upstream.headers["x-http"], "call-limit");
}

#[tokio::test]
async fn http_wait_preserves_cpu_trap() {
    let (url, task) = server(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        Duration::from_millis(100),
    )
    .await;
    let settings = BuildSettings {
        wasm_http_allow: url.clone(),
        ..Default::default()
    };
    let plugin = fixture(&settings, Some(&url), "one", 1);
    let mut ctx = context("/http-loop");
    assert!(
        plugin
            .access(&mut ctx)
            .await
            .unwrap_err()
            .to_string()
            .contains("timed out")
    );
    assert_eq!(ctx.request.path, "/http-loop");
    task.await.unwrap();
}

#[tokio::test]
async fn connect_timeout_includes_dns_wait() {
    struct Resolver;
    #[async_trait::async_trait]
    impl kyorux_pdk::client::DnsResolver for Resolver {
        async fn resolve(&self, _: &str, _: u16) -> Option<std::net::SocketAddr> {
            std::future::pending().await
        }
    }
    let settings = BuildSettings {
        wasm_http_allow: "http://allowed.test:80".into(),
        wasm_http_connect_timeout: Duration::from_millis(100),
        wasm_http_timeout: Duration::from_secs(5),
        dns: Some(Arc::new(Resolver)),
        ..Default::default()
    };
    let plugin = fixture(&settings, Some("http://allowed.test/"), "one", 1);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), call_http(plugin.as_ref()))
            .await
            .unwrap(),
        "timeout"
    );
}

#[tokio::test]
async fn non_ascii_response_header_keeps_http_response() {
    let (url, task) = server(
        b"HTTP/1.1 200 OK\r\nX-Opaque: \xff\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_vec(),
        Duration::ZERO,
    )
    .await;
    let settings = BuildSettings {
        wasm_http_allow: url.clone(),
        ..Default::default()
    };
    let plugin = fixture(&settings, Some(&url), "one", 1);
    let mut ctx = context("/http-opaque");
    assert!(matches!(
        plugin.access(&mut ctx).await.unwrap(),
        Flow::Continue
    ));
    assert_eq!(ctx.upstream.headers["x-http"], "200");
    task.await.unwrap();
}

#[tokio::test]
async fn external_authentication_replaces_earlier_groups_and_skips_anonymous_key_auth() {
    use kyorux_plugins::{
        acl::{AclFactory, AuthenticatedGroups},
        key_auth::KeyAuthFactory,
    };
    let plugin = fixture(&BuildSettings::default(), None, "one", 1);
    let auth = KeyAuthFactory::new(kyorux_pdk::DefaultsProfile::Kyorux)
        .build(&json!({"anonymous":"guest-id"}), PluginScope::default())
        .unwrap();
    let acl = AclFactory
        .build(&json!({"allow":["stale"]}), PluginScope::default())
        .unwrap();
    for external_first in [true, false] {
        let mut ctx = context("/authenticate");
        ctx.shared.insert(AuthenticatedGroups(vec!["stale".into()]));
        ctx.shared.insert(kyorux_plugins::auth::OAuth2Identity {
            user: Some("old".into()),
            scope: Some("old".into()),
        });
        ctx.shared.insert(kyorux_plugins::oidc::OidcIdentity {
            claims: json!({"sub":"old"}),
            scopes: vec!["old".into()],
            method: "test",
        });
        ctx.shared
            .insert(kyorux_plugins::jwt::AuthenticatedJwtToken(b"old".to_vec()));
        ctx.upstream
            .headers
            .insert("x-authenticated-scope", "old".parse().unwrap());
        if external_first {
            plugin.access(&mut ctx).await.unwrap();
            auth.access(&mut ctx).await.unwrap();
        } else {
            auth.access(&mut ctx).await.unwrap();
            assert_eq!(ctx.client.consumer().unwrap().id, "guest-id");
            assert!(!ctx.client.is_authenticated());
            assert!(matches!(
                acl.access(&mut ctx).await.unwrap(),
                Flow::Continue
            ));
            assert_eq!(ctx.upstream.headers["x-authenticated-groups"], "stale");
            plugin.access(&mut ctx).await.unwrap();
        }
        assert_eq!(ctx.client.consumer().unwrap().id, "alice-id");
        assert!(ctx.client.is_authenticated());
        assert!(ctx.client.credential().is_none());
        assert!(!ctx.upstream.headers.contains_key("x-authenticated-groups"));
        assert!(!ctx.upstream.headers.contains_key("x-anonymous-consumer"));
        assert!(ctx.shared.get::<AuthenticatedGroups>().is_none());
        assert!(
            ctx.shared
                .get::<kyorux_plugins::auth::OAuth2Identity>()
                .is_none()
        );
        assert!(
            ctx.shared
                .get::<kyorux_plugins::oidc::OidcIdentity>()
                .is_none()
        );
        assert!(
            ctx.shared
                .get::<kyorux_plugins::jwt::AuthenticatedJwtToken>()
                .is_none()
        );
        assert!(!ctx.upstream.headers.contains_key("x-authenticated-scope"));
        let Flow::Exit(response) = acl.access(&mut ctx).await.unwrap() else {
            panic!("stale ACL groups were accepted");
        };
        assert_eq!(response.status, http::StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
async fn host_http_work_does_not_spend_guest_epoch_budget() {
    struct SlowResolver(std::net::SocketAddr);
    #[async_trait::async_trait]
    impl kyorux_pdk::client::DnsResolver for SlowResolver {
        async fn resolve(&self, _: &str, _: u16) -> Option<std::net::SocketAddr> {
            // Simulate a host poll that is descheduled for longer than the
            // nominal guest phase budget.
            std::thread::sleep(Duration::from_millis(100));
            Some(self.0)
        }
    }
    let (url, task) = server(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        Duration::ZERO,
    )
    .await;
    let address = url
        .strip_prefix("http://")
        .unwrap()
        .parse::<std::net::SocketAddr>()
        .unwrap();
    let url = format!("http://localhost:{}", address.port());
    let settings = BuildSettings {
        wasm_http_allow: url.clone(),
        dns: Some(Arc::new(SlowResolver(address))),
        ..Default::default()
    };
    let plugin = fixture(&settings, Some(&url), "one", 1);
    assert_eq!(call_http(plugin.as_ref()).await, "200");
    task.await.unwrap();
}

#[tokio::test]
async fn resolver_choice_is_checked_once_without_fallback() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Resolver(AtomicUsize);
    #[async_trait::async_trait]
    impl kyorux_pdk::client::DnsResolver for Resolver {
        async fn resolve(&self, _: &str, port: u16) -> Option<std::net::SocketAddr> {
            let ip = if self.0.fetch_add(1, Ordering::SeqCst) == 0 {
                "0.0.0.0"
            } else {
                "127.0.0.1"
            };
            Some(std::net::SocketAddr::new(ip.parse().unwrap(), port))
        }
    }
    let (url, task) = server(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        Duration::ZERO,
    )
    .await;
    let url = url.replace("127.0.0.1", "localhost");
    let resolver = Arc::new(Resolver(AtomicUsize::new(0)));
    let settings = BuildSettings {
        wasm_http_allow: url.clone(),
        dns: Some(resolver.clone()),
        ..Default::default()
    };
    let plugin = fixture(&settings, Some(&url), "one", 1);
    assert_eq!(call_http(plugin.as_ref()).await, "refused");
    assert_eq!(resolver.0.load(Ordering::SeqCst), 1);
    assert_eq!(call_http(plugin.as_ref()).await, "200");
    assert_eq!(resolver.0.load(Ordering::SeqCst), 2);
    task.await.unwrap();
}

#[tokio::test]
async fn reads_authenticated_consumer_and_request_details() {
    let plugin = fixture(&BuildSettings::default(), None, "observer", 1);
    let auth = fixture(&BuildSettings::default(), None, "authenticate", 1);
    let mut ctx = context("/authenticate");
    auth.access(&mut ctx).await.unwrap();
    ctx.request.path = "/observe".into();
    ctx.listener_port = 8080;
    ctx.http_version = http::Version::HTTP_2;
    ctx.request.raw_query = Some("a=%2B&a=b+c".into());
    ctx.uri_captures.insert("name".into(), "order".into());
    ctx.request.headers.append("x-a", "1".parse().unwrap());
    ctx.request.headers.append("x-a", "2".parse().unwrap());
    plugin.access(&mut ctx).await.unwrap();
    plugin.header_filter(&mut ctx).unwrap();
    assert_eq!(ctx.response.headers["x-observed"], "alice");
    plugin.body_filter(&mut ctx, b"body", true).unwrap();
    let log = kyorux_pdk::LogContext {
        status: Some(http::StatusCode::OK),
        source: kyorux_pdk::ResponseSource::Gateway,
        route: None,
        service: None,
        ingress_bytes: 0,
        egress_bytes: 0,
        request_time: Duration::ZERO,
        gateway_time: Duration::ZERO,
        upstream_time: None,
    };
    let counters = ctx.wasm_counters();
    let task = plugin.log_task(&mut ctx, &log).unwrap();
    drop(ctx);
    task();
    assert_eq!(counters.get("observer", "seen", "alice"), Some(1));
}

#[tokio::test]
async fn outbound_http_preserves_opaque_header_values() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let plugin = fixture(
        &BuildSettings {
            wasm_http_allow: origin.clone(),
            ..Default::default()
        },
        Some(&origin),
        "opaque",
        1,
    );
    let upstream = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(socket.read_u8().await.unwrap());
        }
        assert!(
            request
                .windows(b"x-opaque: \xff\r\n".len())
                .any(|line| line == b"x-opaque: \xff\r\n")
        );
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    });
    let mut ctx = context("/http-opaque-write");
    plugin.access(&mut ctx).await.unwrap();
    assert_eq!(ctx.upstream.headers["x-http"], "200");
    upstream.await.unwrap();
}
