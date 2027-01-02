use super::*;
use crate::KyoruxProxy;
use http::StatusCode;
use kyorux_pdk::{Flow, HttpCtx, LocalResponse, PdkError, PdkResult};
use pingora_core::{apps::ServerApp, protocols::l4::stream::Stream};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    time::timeout,
};

struct BodyProbe;
#[async_trait::async_trait]
impl PluginInstance for BodyProbe {
    fn needs_request_body(&self) -> bool {
        true
    }
    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        let data = ctx.get_raw_body(Some(0))?;
        match ctx.request.path.as_str() {
            "/replace" => ctx.upstream.set_raw_body(format!("changed:{}", data.len())),
            "/local" => {
                return Ok(Flow::Exit(
                    LocalResponse::new(StatusCode::OK).with_body(data.clone()),
                ));
            }
            _ => (),
        }
        Ok(Flow::Continue)
    }
    fn header_filter(&self, ctx: &mut HttpCtx) -> PdkResult<()> {
        if ctx.request.path == "/chunk" {
            ctx.response_body.chunks();
        } else {
            ctx.response_body.buffer();
        }
        Ok(())
    }
    fn body_filter(&self, ctx: &mut HttpCtx, chunk: &[u8], end: bool) -> PdkResult<()> {
        assert_eq!(ctx.response_body.get_raw_body().unwrap().as_ref(), chunk);
        if ctx.request.path == "/chunk" {
            ctx.response_body.set_chunk(chunk.to_ascii_uppercase());
        } else {
            assert!(end);
            ctx.response_body
                .set_raw_body(format!("filtered:{}", String::from_utf8_lossy(chunk)));
        }
        Ok(())
    }
}

struct SizeProbe;
#[async_trait::async_trait]
impl PluginInstance for SizeProbe {
    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        assert!(ctx.upstream.buffered_body().is_none());
        ctx.buffer_request_body = true;
        Ok(Flow::Continue)
    }
    fn request_body_filter(&self, _: &HttpCtx, size: usize) -> Option<LocalResponse> {
        (size > 4).then(|| LocalResponse::new(StatusCode::PAYLOAD_TOO_LARGE))
    }
}

fn revision(addr: std::net::SocketAddr, plugins: &str) -> Revision {
    let conf = Config::parse(&format!("_format_version: '3.0'\nservices:\n- name: upstream\n  url: http://{addr}\n  routes:\n  - name: test\n    paths: [/]\n{plugins}")).unwrap();
    Revision::build(&conf, DefaultsProfile::Kyorux, Arc::default()).unwrap()
}

fn probe(rev: &mut Revision, instance: Arc<dyn PluginInstance>) {
    rev.routes
        .values_mut()
        .next()
        .unwrap()
        .slots
        .push(probe_slot("probe", instance));
}

fn probe_slot(name: &'static str, instance: Arc<dyn PluginInstance>) -> Arc<PluginSlot> {
    let entry = Arc::new(ChainEntry::new(name, 100, instance).unwrap());
    Arc::new(PluginSlot {
        name: entry.name,
        priority: entry.priority,
        no_consumer: true,
        configs: HashMap::from([((None, None, None), entry)]),
    })
}

fn proxy_handler(rev: Revision) -> KyoruxProxy {
    KyoruxProxy {
        access_log: Default::default(),
        revision: Arc::new(arc_swap::ArcSwapOption::from(Some(Arc::new(rev)))),
        dns: Arc::default(),
        metrics: Arc::default(),
        headers: crate::headers::EnabledHeaders {
            request_id: true,
            ..Default::default()
        },
        lua_sidecar: None,
        instrumentation: Default::default(),
        upstream_request_id: true,
        idle_timeout: None,
        real_ip: Arc::default(),
        limits: Default::default(),
        access_rules: Arc::default(),
        allow_debug_header: false,
        error_default_type: "application/json".to_owned(),
        error_templates: None,
        pre_auth_body_limit: crate::proxy::DEFAULT_PRE_AUTH_BODY_LIMIT,
        port_maps: Arc::default(),
    }
}

fn wire_proxy(rev: Revision, h2: bool) -> Arc<pingora_proxy::HttpProxy<KyoruxProxy>> {
    let mut proxy = pingora_proxy::http_proxy(&Arc::default(), proxy_handler(rev));
    if h2 {
        let mut options = pingora_core::apps::HttpServerOptions::default();
        options.h2c = true;
        proxy.server_options = Some(options);
    }
    Arc::new(proxy)
}

async fn wire_connection(
    proxy: Arc<pingora_proxy::HttpProxy<KyoruxProxy>>,
) -> (TcpStream, tokio::task::JoinHandle<()>) {
    let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listen.local_addr().unwrap())
        .await
        .unwrap();
    let (stream, _) = listen.accept().await.unwrap();
    let server = tokio::spawn(async move {
        let (_tx, rx) = tokio::sync::watch::channel(false);
        proxy.process_new(Box::new(Stream::from(stream)), &rx).await;
    });
    (client, server)
}

async fn exchange(rev: Revision, path: &str, framing: &str, body: &str) -> String {
    exchange_on(wire_proxy(rev, false), path, framing, body).await
}

async fn exchange_on(
    proxy: Arc<pingora_proxy::HttpProxy<KyoruxProxy>>,
    path: &str,
    framing: &str,
    body: &str,
) -> String {
    let (mut client, server) = wire_connection(proxy).await;
    let wire = format!(
        "POST {path} HTTP/1.1\r\nHost: local\r\nAuthorization: secret\r\nConnection: close\r\n{framing}\r\n\r\n{body}"
    );
    client.write_all(wire.as_bytes()).await.unwrap();
    let mut response = String::new();
    timeout(Duration::from_secs(5), client.read_to_string(&mut response))
        .await
        .unwrap()
        .unwrap();
    server.await.unwrap();
    response
}

async fn upstream(listener: TcpListener, reply: &'static str) -> String {
    capture_upstream(listener, reply).await.1
}

async fn capture_upstream(
    listener: impl std::borrow::Borrow<TcpListener>,
    reply: &'static str,
) -> (String, String) {
    let mut stream = BufReader::new(listener.borrow().accept().await.unwrap().0);
    let mut len = None;
    let mut head = String::new();
    loop {
        let mut line = String::new();
        assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
            break;
        }
        let line = line.to_ascii_lowercase();
        head.push_str(&line);
        assert!(!line.starts_with("transfer-encoding:"));
        if let Some(size) = line.strip_prefix("content-length:") {
            len = Some(size.trim().parse::<usize>().unwrap());
        }
    }
    if head.contains("expect: 100-continue\r\n") {
        stream
            .get_mut()
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .unwrap();
    }
    let mut body = vec![0; len.unwrap()];
    stream.read_exact(&mut body).await.unwrap();
    stream.get_mut().write_all(reply.as_bytes()).await.unwrap();
    (head, String::from_utf8(body).unwrap())
}

fn sidecar_proxy(addr: std::net::SocketAddr) -> Arc<pingora_proxy::HttpProxy<KyoruxProxy>> {
    let config = Config::parse(
        r#"
_format_version: '3.0'
services:
  - host: 127.0.0.1
    connect_timeout: 60000
    retries: 5
    routes: [{paths: [/]}]
    plugins: [{name: custom-lua}]
"#,
    )
    .unwrap();
    let rev =
        Revision::build_with_delegation(&config, DefaultsProfile::Kyorux, Arc::default()).unwrap();
    let mut handler = proxy_handler(rev);
    handler.lua_sidecar = Some(addr.to_string().parse().unwrap());
    Arc::new(pingora_proxy::http_proxy(&Arc::default(), handler))
}

#[tokio::test]
async fn delegated_posts_use_separate_connections() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = sidecar_proxy(listener.local_addr().unwrap());
    let peer = tokio::spawn(async move {
        for _ in 0..2 {
            let mut stream = BufReader::new(listener.accept().await.unwrap().0);
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                assert_ne!(stream.read_line(&mut head).await.unwrap(), 0);
            }
            assert!(head.starts_with("POST / HTTP/1.1\r\n"), "{head}");
            stream
                .get_mut()
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
                )
                .await
                .unwrap();
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        }
    });
    for _ in 0..2 {
        let wire = exchange_on(proxy.clone(), "/", "Content-Length: 0", "").await;
        assert!(wire.starts_with("HTTP/1.1 200"), "{wire}");
    }
    timeout(Duration::from_secs(5), peer)
        .await
        .unwrap()
        .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn stalled_lua_sidecar_returns_502_within_five_seconds() {
    // Linux queues one connection at backlog zero and drops subsequent SYNs.
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(0).unwrap();
    let addr = listener.local_addr().unwrap();
    let _queued = TcpStream::connect(addr).await.unwrap();
    let proxy = sidecar_proxy(addr);

    let wire = exchange_on(proxy, "/", "Content-Length: 0", "").await;
    assert!(wire.starts_with("HTTP/1.1 502"), "{wire}");
    assert!(
        wire.to_ascii_lowercase().contains("\r\nx-kong-request-id:"),
        "{wire}"
    );
    assert!(
        wire.contains("An invalid response was received from the upstream server"),
        "{wire}"
    );
}

#[tokio::test]
async fn preread_replays_over_pingora_limit_and_reframes_replacements() {
    for (path, size) in [
        ("/replace", 0),
        ("/replace", 45),
        ("/replace", 78000),
        ("/keep", 78000),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut rev = revision(listener.local_addr().unwrap(), "");
        probe(&mut rev, Arc::new(BodyProbe));
        let peer = tokio::spawn(upstream(
            listener,
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n",
        ));
        let data = "x".repeat(size);
        let wire = exchange(rev, path, &format!("Content-Length: {size}"), &data).await;
        assert!(wire.contains("filtered:abcd"), "{wire}");
        assert_eq!(
            peer.await.unwrap(),
            if path == "/replace" {
                format!("changed:{size}")
            } else {
                data
            }
        );
    }
}

#[tokio::test]
async fn chunked_limit_fires_before_eof_and_local_body_is_reframed() {
    let addr = "127.0.0.1:1".parse().unwrap();
    let mut rev = revision(addr, "");
    probe(&mut rev, Arc::new(SizeProbe));
    let wire = exchange(rev, "/size", "Transfer-Encoding: chunked", "5\r\nhello\r\n").await;
    assert!(wire.starts_with("HTTP/1.1 413"), "{wire}");
    let mut rev = revision(addr, "");
    probe(&mut rev, Arc::new(SizeProbe));
    probe(&mut rev, Arc::new(BodyProbe));
    let wire = exchange(
        rev,
        "/local",
        "Transfer-Encoding: chunked",
        "4\r\ntest\r\n0\r\n\r\n",
    )
    .await;
    assert!(wire.ends_with("filtered:test"), "{wire}");
    assert!(wire.to_lowercase().contains("content-length: 13"));
}

#[tokio::test]
async fn pre_auth_body_limit_checks_declared_and_chunked_sizes() {
    let addr = "127.0.0.1:1".parse().unwrap();
    let mut rev = revision(addr, "");
    probe(&mut rev, Arc::new(BodyProbe));
    let wire = exchange(
        rev,
        "/local",
        "Content-Length: 1048577\r\nExpect: 100-continue",
        "",
    )
    .await;
    assert!(wire.starts_with("HTTP/1.1 413"), "{wire}");

    let mut rev = revision(addr, "");
    probe(&mut rev, Arc::new(BodyProbe));
    let chunk = "x".repeat(512 * 1024);
    let body = format!("80000\r\n{chunk}\r\n80000\r\n{chunk}\r\n1\r\nx\r\n");
    let wire = exchange(rev, "/local", "Transfer-Encoding: chunked", &body).await;
    assert!(wire.starts_with("HTTP/1.1 413"), "{wire}");
}

#[tokio::test]
async fn buffered_limit_allows_streaming_and_preserves_authenticated_reads() {
    for authenticated in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut rev = revision(
            listener.local_addr().unwrap(),
            if authenticated {
                "consumers:\n- username: alice\n  keyauth_credentials:\n  - key: secret\nplugins:\n- name: key-auth\n  config: { key_names: [Authorization] }\n"
            } else {
                ""
            },
        );
        if authenticated {
            probe(&mut rev, Arc::new(BodyProbe));
        }
        let peer = tokio::spawn(upstream(
            listener,
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        ));
        let data = "x".repeat(1024 * 1024 + 1);
        let wire = exchange(rev, "/keep", "Content-Length: 1048577", &data).await;
        assert!(wire.starts_with("HTTP/1.1 200"), "{wire}");
        assert_eq!(peer.await.unwrap().len(), data.len());
    }
}

#[tokio::test]
async fn request_size_limiting_rejects_before_eof_or_an_upstream_connection() {
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    upstream.set_nonblocking(true).unwrap();
    for (framing, body, status) in [
        ("Content-Length: 5", "", 413),
        ("Content-Length: 5\r\nExpect: 100-continue", "", 417),
        ("Transfer-Encoding: chunked", "2\r\nab\r\n3\r\ncde\r\n", 413),
    ] {
        let rev = revision(
            upstream.local_addr().unwrap(),
            "plugins:\n- name: request-size-limiting\n  config: { allowed_payload_size: 4, size_unit: bytes }\n",
        );
        let wire = exchange(rev, "/size", framing, body).await;
        assert!(wire.starts_with(&format!("HTTP/1.1 {status} ")), "{wire}");
        assert!(
            matches!(upstream.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
        );
    }
}

#[tokio::test]
async fn mutable_chunks_and_empty_upstream() {
    for (path, reply, expected) in [
        (
            "/chunk",
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntest",
            "TEST",
        ),
        (
            "/empty",
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            "filtered:",
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut rev = revision(listener.local_addr().unwrap(), "");
        probe(&mut rev, Arc::new(BodyProbe));
        let peer = tokio::spawn(upstream(listener, reply));
        let wire = exchange(
            rev,
            path,
            "Transfer-Encoding: chunked",
            "3\r\nabc\r\n0\r\n\r\n",
        )
        .await;
        assert!(wire.contains(expected), "{wire}");
        assert_eq!(peer.await.unwrap(), "abc");
    }
}

#[tokio::test]
async fn response_transformer_subrequest_uses_the_service_request() {
    let service = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let llm = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rev = revision(
        service.local_addr().unwrap(),
        &format!(
            r#"
consumers:
- username: member
  keyauth_credentials: [{{key: test-key}}]
plugins:
- name: key-auth
  config: {{hide_credentials: true, key_in_query: true}}
- name: request-transformer
  config: {{http_method: PUT, add: {{headers: ['x-stage:ready']}}}}
- name: ai-response-transformer
  config:
    prompt: Summarize.
    llm:
      route_type: llm/v1/chat
      model:
        provider: openai
        name: gpt-4
        options: {{upstream_url: 'http://{}/chat'}}
"#,
            llm.local_addr().unwrap()
        ),
    );
    let service = tokio::spawn(capture_upstream(
        service,
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    ));
    let llm = tokio::spawn(capture_upstream(
        llm,
        concat!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 47\r\n\r\n",
            r#"{"choices":[{"message":{"content":"summary"}}]}"#,
        ),
    ));
    let wire = exchange(
        rev,
        "/service?apikey=test-key&keep=1",
        "Content-Length: 3\r\nApikey: test-key\r\nX-Consumer-Username: client-value",
        "abc",
    )
    .await;
    assert!(wire.ends_with("summary"), "{wire}");
    let (head, body) = service.await.unwrap();
    assert!(
        head.starts_with("put /service?keep=1 http/1.1\r\n"),
        "{head}"
    );
    for header in [
        "x-consumer-username: member",
        "x-stage: ready",
        "x-real-ip: 127.0.0.1",
        "x-forwarded-host: local",
    ] {
        assert!(head.lines().any(|line| line == header), "{head}");
    }
    assert!(
        !head.contains("client-value") && !head.contains("test-key"),
        "{head}"
    );
    assert_eq!(body, "abc");
    llm.await.unwrap();
}

#[tokio::test]
async fn http_and_file_receive_same_redacted_upstream_record() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let collector = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("access.log");
    let rev = revision(
        listener.local_addr().unwrap(),
        &format!(
            "consumers:\n- username: member\n  keyauth_credentials: [{{key: test-key}}]\nplugins:\n- name: key-auth\n  config: {{key_in_query: true, hide_credentials: true}}\n- name: file-log\n  config:\n    path: {}\n- name: http-log\n  config:\n    http_endpoint: http://{}/logs\n",
            path.display(),
            collector.local_addr().unwrap()
        ),
    );
    let mut jobs = tokio::task::JoinSet::new();
    rev.tasks.start(&mut jobs);
    let peer = tokio::spawn(upstream(
        listener,
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Test: done\r\n\r\nok",
    ));
    let sink = tokio::spawn(upstream(collector, "HTTP/1.1 204 No Content\r\n\r\n"));
    let wire = exchange(
        rev,
        "/logs?%61pikey=test-key&a=1&a=2",
        "Content-Length: 3",
        "abc",
    )
    .await;
    assert!(wire.ends_with("ok"), "{wire}");
    assert_eq!(peer.await.unwrap(), "abc");
    let raw = timeout(Duration::from_secs(5), sink)
        .await
        .unwrap()
        .unwrap();
    let log: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert!(!raw.contains("test-key"));
    assert_eq!(log["request"]["uri"], "/logs?%61pikey=REDACTED&a=1&a=2");
    assert_eq!(log["request"]["headers"]["authorization"], "REDACTED");
    assert_eq!(log["request"]["querystring"]["a"], json!(["1", "2"]));
    assert_eq!(log["response"]["headers"]["x-test"], "done");
    assert_eq!(log["upstream_status"], "200");
    assert_eq!(log["tries"][0]["ip"], "127.0.0.1");
    assert_eq!(log["route"]["name"], "test");
    assert_eq!(log["service"]["name"], "upstream");
    assert_eq!(log["source"], "upstream");
    timeout(Duration::from_secs(5), async {
        while std::fs::read_to_string(&path).unwrap_or_default() != format!("{raw}\n") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

struct FailingFilter;
#[async_trait::async_trait]
impl PluginInstance for FailingFilter {
    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        Ok(if ctx.request.path.ends_with("/local") {
            Flow::Exit(LocalResponse::new(StatusCode::OK).with_body("secret"))
        } else {
            Flow::Continue
        })
    }
    fn header_filter(&self, ctx: &mut HttpCtx) -> PdkResult<()> {
        ctx.response_body.chunks();
        if ctx.request.path.starts_with("/header") {
            return Err(PdkError::Internal("boom".into()));
        }
        Ok(())
    }
    fn body_filter(&self, ctx: &mut HttpCtx, chunk: &[u8], _: bool) -> PdkResult<()> {
        if ctx.request.path == "/later" && chunk != b"secret" {
            return Ok(());
        }
        Err(PdkError::Internal("boom".into()))
    }
}

#[tokio::test]
async fn response_filter_errors_abort_the_response() {
    const LENGTH: &str = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecret";
    const CHUNKED: &str =
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nsecret\r\n0\r\n\r\n";
    const EMPTY: &str = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    const LATER: &str = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nopen\r\n6\r\nsecret\r\n0\r\n\r\n";
    for (path, reply) in [
        ("/header", LENGTH),
        ("/header", CHUNKED),
        ("/body", LENGTH),
        ("/body", CHUNKED),
        ("/body", EMPTY),
        ("/later", LATER),
        ("/header/local", ""),
        ("/body/local", ""),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut rev = revision(listener.local_addr().unwrap(), "");
        probe(&mut rev, Arc::new(FailingFilter));
        let peer = (!reply.is_empty()).then(|| tokio::spawn(upstream(listener, reply)));
        let wire = exchange(rev, path, "Content-Length: 0", "").await;
        // Body errors can follow the head, but the client must see a
        // truncated response without the failed chunk or an error page.
        assert!(!wire.contains("secret"), "{path}: {wire}");
        assert!(!wire.contains(" 500 "), "{path}: {wire}");
        assert!(!wire.ends_with("0\r\n\r\n"), "{path}: {wire}");
        if path != "/body" && path != "/later" {
            assert_eq!(wire, "", "{path}");
        }
        if let Some(peer) = peer {
            peer.await.unwrap();
        }
    }
}

pub(super) struct PanicFactory;

impl kyorux_pdk::PluginFactory for PanicFactory {
    fn name(&self) -> &'static str {
        "panic-probe"
    }

    fn priority(&self) -> i32 {
        100
    }

    fn version(&self) -> &'static str {
        "1.0"
    }

    fn build_for_revision(
        &self,
        config: &serde_json::Value,
        scope: PluginScope,
        _: &str,
        _: &[&str],
    ) -> Result<kyorux_pdk::PluginSupport, Vec<kyorux_pdk::ConfigError>> {
        if config["phase"] == "sidecar" {
            return Ok(kyorux_pdk::PluginSupport::Sidecar("test phase"));
        }
        self.build(config, scope)
            .map(kyorux_pdk::PluginSupport::Native)
    }

    fn build(
        &self,
        config: &serde_json::Value,
        _: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<kyorux_pdk::ConfigError>> {
        let phase = match config["phase"].as_str() {
            Some("build") => panic!("private build panic"),
            Some("init") => "init",
            _ => "has_rewrite",
        };
        Ok(Arc::new(PanicProbe(phase)))
    }
}

struct PanicProbe(&'static str);

impl PanicProbe {
    fn at(&self, phase: &str, fail: bool) {
        assert!(self.0 != phase || !fail, "private {phase} panic");
    }
}

#[async_trait::async_trait]
impl PluginInstance for PanicProbe {
    fn init(&self, _: &mut kyorux_pdk::RevisionTasks) -> PdkResult<()> {
        self.at("init", true);
        Ok(())
    }

    fn has_rewrite(&self) -> bool {
        self.at("has_rewrite", true);
        true
    }

    fn needs_rewrite_body(&self) -> bool {
        self.at("needs_rewrite_body", true);
        true
    }

    async fn rewrite(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        if self.0 == "rewrite" && ctx.request.path == "/panic" {
            tokio::task::yield_now().await;
            std::mem::take(&mut ctx.upstream.headers);
            ctx.response
                .headers
                .insert("x-incomplete", "yes".parse().unwrap());
            self.at("rewrite", true);
        }
        Ok(Flow::Continue)
    }

    fn needs_request_body_for(&self, ctx: &HttpCtx) -> bool {
        self.at("needs_request_body_for", ctx.request.path == "/panic");
        false
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        if ctx.request.path == "/panic" {
            if self.0 == "access" {
                tokio::task::yield_now().await;
                ctx.upstream.set_raw_body("private");
                ctx.response
                    .headers
                    .insert("x-incomplete", "yes".parse().unwrap());
                ctx.suppress_response_body = true;
                self.at("access", true);
            }
            if self.0 == "request_body_filter" {
                ctx.buffer_request_body = true;
                return Ok(Flow::Continue);
            }
            if matches!(
                self.0,
                "header_filter" | "after_header_filter" | "body_filter" | "log"
            ) {
                return Ok(Flow::Exit(
                    LocalResponse::new(StatusCode::OK).with_body("filtered"),
                ));
            }
        }
        Ok(Flow::Continue)
    }

    fn request_body_filter(&self, _: &HttpCtx, _: usize) -> Option<LocalResponse> {
        self.at("request_body_filter", true);
        None
    }

    fn header_filter(&self, ctx: &mut HttpCtx) -> PdkResult<()> {
        if self.0 == "header_filter" && ctx.request.path == "/panic" {
            std::mem::take(&mut ctx.response);
            self.at("header_filter", true);
        }
        ctx.response_body.chunks();
        Ok(())
    }

    fn after_header_filter(&self, ctx: &mut HttpCtx) {
        self.at("after_header_filter", ctx.request.path == "/panic");
    }

    fn body_filter(&self, ctx: &mut HttpCtx, _: &[u8], _: bool) -> PdkResult<()> {
        if self.0 == "body_filter" && ctx.request.path == "/panic" {
            std::mem::take(&mut ctx.response_body);
            self.at("body_filter", true);
        }
        Ok(())
    }

    fn log_mut(&self, ctx: &mut HttpCtx, _: &kyorux_pdk::LogContext<'_>) {
        self.at("log", ctx.request.path == "/panic");
    }
}

#[derive(Default)]
struct LogProbe {
    access: std::sync::atomic::AtomicUsize,
    statuses: std::sync::Mutex<Vec<Option<StatusCode>>>,
    stream_statuses: std::sync::Mutex<Vec<u16>>,
}

#[async_trait::async_trait]
impl PluginInstance for LogProbe {
    async fn access(&self, _: &mut HttpCtx) -> PdkResult<Flow> {
        self.access
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(Flow::Exit(
            LocalResponse::new(StatusCode::OK).with_body("healthy"),
        ))
    }

    fn header_filter(&self, ctx: &mut HttpCtx) -> PdkResult<()> {
        ctx.response.headers.insert(
            "access-control-allow-origin",
            http::HeaderValue::from_static("*"),
        );
        Ok(())
    }

    fn log(&self, _: &HttpCtx, log: &kyorux_pdk::LogContext<'_>) {
        self.statuses.lock().unwrap().push(log.status);
    }

    fn stream_log(&self, log: &kyorux_pdk::StreamLog<'_>) {
        self.stream_statuses.lock().unwrap().push(log.status);
    }
}

fn panic_revision(phase: &'static str) -> (Revision, Arc<LogProbe>) {
    let mut rev = revision("127.0.0.1:1".parse().unwrap(), "");
    let plugin = Arc::new(PanicProbe(phase));
    let log = Arc::new(LogProbe::default());
    if matches!(phase, "rewrite" | "needs_rewrite_body") {
        rev.global_rewrites.push(Arc::new(
            ChainEntry::new("panic-probe", 100, plugin.clone()).unwrap(),
        ));
        rev.global_logs.push(Arc::new(
            ChainEntry::new("test-log", 0, log.clone()).unwrap(),
        ));
    }
    probe(&mut rev, plugin);
    probe(&mut rev, log.clone());
    (rev, log)
}

fn assert_generic_500(body: &[u8]) -> serde_json::Value {
    let json: serde_json::Value = serde_json::from_slice(body).unwrap();
    assert_eq!(json["message"], "An unexpected error occurred");
    assert_eq!(json["request_id"].as_str().unwrap().len(), 32);
    json
}

async fn http1_panic(phase: &'static str, status: StatusCode, abort: bool) {
    let (rev, log) = panic_revision(phase);
    let proxy = wire_proxy(rev, false);
    let wire = exchange_on(proxy.clone(), "/panic", "Content-Length: 3", "abc").await;
    assert!(!wire.contains("private") && !wire.to_ascii_lowercase().contains("x-incomplete"));
    if abort {
        assert!(wire.is_empty(), "{phase}: {wire}");
    } else {
        assert!(
            wire.starts_with(&format!("HTTP/1.1 {}", status.as_u16())),
            "{wire}"
        );
        let (head, body) = wire.split_once("\r\n\r\n").unwrap();
        if status == StatusCode::INTERNAL_SERVER_ERROR {
            let json = assert_generic_500(body.as_bytes());
            assert!(
                head.to_ascii_lowercase()
                    .contains(json["request_id"].as_str().unwrap())
            );
        } else {
            assert_eq!(body, "filtered");
        }
    }
    assert_eq!(log.access.load(std::sync::atomic::Ordering::Relaxed), 0);
    // A panic in the rewrite body predicate is unconditional for that instance.
    let framing = if phase == "needs_rewrite_body" {
        "Content-Length: 0"
    } else {
        "Content-Length: 3"
    };
    let wire = exchange_on(
        proxy,
        "/healthy",
        framing,
        if framing.ends_with('0') { "" } else { "abc" },
    )
    .await;
    assert!(wire.ends_with("healthy"), "{phase}: {wire}");
    assert_eq!(
        *log.statuses.lock().unwrap(),
        [Some(status), Some(StatusCode::OK)]
    );
}

macro_rules! http1_panic_test {
    ($name:ident, $phase:literal, $status:ident, $abort:literal) => {
        #[tokio::test]
        async fn $name() {
            http1_panic($phase, StatusCode::$status, $abort).await;
        }
    };
}

http1_panic_test!(
    plugin_panics_rewrite,
    "rewrite",
    INTERNAL_SERVER_ERROR,
    false
);
http1_panic_test!(
    plugin_panics_rewrite_body_predicate,
    "needs_rewrite_body",
    INTERNAL_SERVER_ERROR,
    false
);
http1_panic_test!(plugin_panics_access, "access", INTERNAL_SERVER_ERROR, false);
http1_panic_test!(
    plugin_panics_body_check,
    "request_body_filter",
    INTERNAL_SERVER_ERROR,
    false
);
http1_panic_test!(
    plugin_panics_body_predicate,
    "needs_request_body_for",
    INTERNAL_SERVER_ERROR,
    false
);
http1_panic_test!(plugin_panics_header, "header_filter", OK, true);
http1_panic_test!(plugin_panics_after_header, "after_header_filter", OK, true);
http1_panic_test!(plugin_panics_body, "body_filter", OK, true);
http1_panic_test!(plugin_panics_log, "log", OK, false);

async fn http2_panic(phase: &'static str) {
    let (rev, log) = panic_revision(phase);
    let (client, server) = wire_connection(wire_proxy(rev, true)).await;
    let (mut client, connection) = h2::client::handshake(client).await.unwrap();
    let driver = tokio::spawn(connection);
    let limit = Duration::from_secs(5);
    let request = |path| {
        http::Request::get(format!("http://local/{path}"))
            .body(())
            .unwrap()
    };
    let (response, _) = client.send_request(request("panic"), true).unwrap();
    let response = timeout(limit, response).await.unwrap();
    let status = if phase == "access" {
        let response = response.unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let id = response.headers()["x-kong-request-id"].clone();
        let body = timeout(limit, response.into_body().data())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            assert_generic_500(&body)["request_id"],
            id.to_str().unwrap()
        );
        StatusCode::INTERNAL_SERVER_ERROR
    } else {
        assert_eq!(
            response.unwrap_err().reason(),
            Some(h2::Reason::INTERNAL_ERROR)
        );
        StatusCode::OK
    };
    let (response, _) = client.send_request(request("healthy"), true).unwrap();
    let response = timeout(limit, response).await.unwrap().unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = timeout(limit, response.into_body().data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(body, "healthy");
    timeout(limit, async {
        while log.statuses.lock().unwrap().len() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        *log.statuses.lock().unwrap(),
        [Some(status), Some(StatusCode::OK)]
    );
    driver.abort();
    timeout(limit, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn plugin_panics_access_h2() {
    http2_panic("access").await;
}

#[tokio::test]
async fn plugin_panics_body_h2() {
    http2_panic("body_filter").await;
}

#[test]
fn plugin_panics_reject_revision() {
    use crate::reload::{Reload, Source, Update};

    for phase in ["build", "init", "has_rewrite"] {
        let reload = Reload::new(
            Source::Unconfigured,
            None,
            DefaultsProfile::Kyorux,
            false,
            Default::default(),
        );
        let initial = "_format_version: '3.0'\nconsumers: [{username: first}]";
        let Update::Activated(active) = reload.try_replace(initial.into(), false, false).unwrap()
        else {
            panic!("initial revision must activate");
        };
        let candidate = format!(
            "_format_version: '3.0'\nplugins: [{{name: panic-probe, config: {{phase: {phase}}}}}]"
        );
        let Err(crate::reload::RejectedConfig { errors, .. }) =
            reload.try_replace(candidate, false, false)
        else {
            panic!("{phase} must reject the revision");
        };
        assert!(
            errors
                .iter()
                .any(|e| e.message.contains("panicked") && !e.message.contains("private")),
            "{errors:?}"
        );
        assert!(Arc::ptr_eq(&active, &reload.active.load_full().unwrap()));
        assert!(matches!(
            reload.try_replace(initial.replace("first", "next"), false, false),
            Ok(Update::Activated(_))
        ));
    }
}

struct StreamPanic {
    phase: &'static str,
    first: std::sync::atomic::AtomicBool,
}

impl PluginInstance for StreamPanic {
    fn preread(&self, _: std::net::IpAddr) -> Option<u16> {
        if self.phase == "preread" && self.first.swap(false, std::sync::atomic::Ordering::Relaxed) {
            panic!("private preread panic");
        }
        None
    }

    fn stream_log(&self, _: &kyorux_pdk::StreamLog<'_>) {
        if self.phase == "stream_log"
            && self.first.swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            panic!("private stream log panic");
        }
    }
}

async fn stream_panic(phase: &'static str) {
    use crate::reload::{Reload, Source};
    use pingora_core::services::background::BackgroundService;

    let reload = Arc::new(Reload::new(
        Source::Unconfigured,
        None,
        DefaultsProfile::Kyorux,
        false,
        Default::default(),
    ));
    let addr = kyorux_test_support::listen_tcp("127.0.0.1")
        .local_addr()
        .unwrap();
    let listeners = crate::StreamListener::parse_list(&addr.to_string()).unwrap();
    let gateway = crate::stream::bind(
        &listeners,
        vec![],
        reload.clone(),
        Arc::default(),
        Default::default(),
        &crate::TlsPolicy::default(),
    )
    .unwrap()
    .pop()
    .unwrap();
    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = Config::parse(&format!(
        "_format_version: '3.0'\nservices:\n- name: upstream\n  url: tcp://{}\n  routes:\n  - name: test\n    protocols: [tcp]\n    destinations: [{{port: {}}}]",
        peer.local_addr().unwrap(),
        addr.port(),
    )).unwrap();
    let mut revision = Revision::build(&config, DefaultsProfile::Kyorux, Arc::default()).unwrap();
    let log = Arc::new(LogProbe::default());
    let recorder = probe_slot("test-log", log.clone());
    let panicker = probe_slot(
        "panic-probe",
        Arc::new(StreamPanic {
            phase,
            first: true.into(),
        }),
    );
    revision.stream_routes.values_mut().next().unwrap().slots = if phase == "preread" {
        vec![recorder, panicker]
    } else {
        vec![panicker, recorder]
    };
    reload.publish(revision);
    let (_shutdown, rx) = tokio::sync::watch::channel(false);
    let server = tokio::spawn(async move { gateway.start(rx).await });
    let upstream = tokio::spawn(async move {
        loop {
            let (mut socket, _) = peer.accept().await.unwrap();
            socket.write_all(b"healthy").await.unwrap();
            socket.shutdown().await.unwrap();
        }
    });
    let limit = Duration::from_secs(5);
    for expected in [if phase == "preread" { "" } else { "healthy" }, "healthy"] {
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.shutdown().await.unwrap();
        let mut result = String::new();
        timeout(limit, client.read_to_string(&mut result))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result, expected);
    }
    timeout(limit, async {
        while log.stream_statuses.lock().unwrap().len() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let expected = if phase == "preread" {
        [500, 200]
    } else {
        [200, 200]
    };
    assert_eq!(*log.stream_statuses.lock().unwrap(), expected);
    upstream.abort();
    server.abort();
}

#[tokio::test]
async fn plugin_panics_preread() {
    stream_panic("preread").await;
}

#[tokio::test]
async fn plugin_panics_stream_log() {
    stream_panic("stream_log").await;
}

use crate::wasm_test_guests as wasm_guests;

fn wasm_factories() -> &'static [Arc<dyn kyorux_pdk::PluginFactory>; 3] {
    use kyorux_wasm::{Limits, Module, WasmFactory};
    static FACTORIES: std::sync::OnceLock<[Arc<dyn kyorux_pdk::PluginFactory>; 3]> =
        std::sync::OnceLock::new();
    FACTORIES.get_or_init(|| {
        let guests = wasm_guests::guests();
        [&guests.header_auth, &guests.phases, &guests.rewrite_body].map(|core| {
            let limits = Limits {
                instances: 1,
                ..Limits::default()
            };
            let module = Module::load(&wasm_guests::component(core), &limits).unwrap();
            Arc::new(WasmFactory::new(Arc::new(module), limits))
                as Arc<dyn kyorux_pdk::PluginFactory>
        })
    })
}

const WASM_FIXTURE: &str = "plugins: [{ name: phase-fixture }]";
const WASM_UPSTREAM: &str = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody";

async fn wasm_socket(proxy: Arc<pingora_proxy::HttpProxy<KyoruxProxy>>, path: &str) -> String {
    let (mut client, server) = wire_connection(proxy).await;
    client
        .write_all(format!("GET {path} HTTP/1.1\r\nHost: local\r\nConnection: close\r\nContent-Length: 0\r\nAuthorization: secret\r\nApikey: good\r\n\r\n").as_bytes())
        .await.unwrap();
    let mut wire = String::new();
    timeout(Duration::from_secs(5), client.read_to_string(&mut wire))
        .await
        .unwrap()
        .unwrap();
    server.await.unwrap();
    wire
}

#[tokio::test]
async fn valid_key_reaches_upstream_without_credential() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rev = revision(
        listener.local_addr().unwrap(),
        "plugins: [{ name: header-auth, config: { keys: [good] } }]",
    );
    let peer = tokio::spawn(capture_upstream(listener, WASM_UPSTREAM));
    let wire = wasm_socket(wire_proxy(rev, false), "/").await;
    assert!(wire.ends_with("body"), "{wire}");
    let (head, _) = timeout(Duration::from_secs(1), peer)
        .await
        .unwrap()
        .unwrap();
    assert!(!head.contains("apikey:"), "{head}");
}

#[tokio::test]
async fn trap_in_access_returns_500_and_upstream_sees_nothing() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut rev = revision(
        listener.local_addr().unwrap(),
        "consumers: [{ username: alice, keyauth_credentials: [{ key: secret }] }]\nplugins:\n- name: key-auth\n  config: { key_names: [Authorization] }\n- name: phase-fixture",
    );
    let log = Arc::new(LogProbe::default());
    probe(&mut rev, log.clone());
    let wire = wasm_socket(wire_proxy(rev, false), "/trap").await;
    assert!(wire.starts_with("HTTP/1.1 500"), "{wire}");
    assert_generic_500(wire.split_once("\r\n\r\n").unwrap().1.as_bytes());
    assert!(
        wire.to_ascii_lowercase()
            .contains("access-control-allow-origin: *"),
        "{wire}"
    );
    assert!(
        timeout(Duration::from_millis(25), listener.accept())
            .await
            .is_err()
    );
    assert_eq!(log.access.load(std::sync::atomic::Ordering::Relaxed), 0);
    assert_eq!(
        *log.statuses.lock().unwrap(),
        [Some(StatusCode::INTERNAL_SERVER_ERROR)]
    );
}

#[tokio::test]
async fn native_access_panic_still_runs_other_header_filters() {
    let (rev, _) = panic_revision("access");
    let wire = exchange(rev, "/panic", "Content-Length: 3", "abc").await;
    assert!(wire.starts_with("HTTP/1.1 500"), "{wire}");
    assert!(
        wire.to_ascii_lowercase()
            .contains("access-control-allow-origin: *"),
        "{wire}"
    );
}

#[tokio::test]
async fn loop_in_access_returns_500() {
    let rev = revision("127.0.0.1:1".parse().unwrap(), WASM_FIXTURE);
    let wire = wasm_socket(wire_proxy(rev, false), "/loop").await;
    assert!(wire.starts_with("HTTP/1.1 500"), "{wire}");
}

#[tokio::test]
async fn invalid_header_from_guest_returns_500() {
    let rev = revision("127.0.0.1:1".parse().unwrap(), WASM_FIXTURE);
    let wire = wasm_socket(wire_proxy(rev, false), "/bad-header").await;
    assert!(wire.starts_with("HTTP/1.1 500"), "{wire}");
    assert!(!wire.contains("x-checked"));
}

#[tokio::test]
async fn next_request_after_trap_works() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rev = revision(listener.local_addr().unwrap(), WASM_FIXTURE);
    let proxy = wire_proxy(rev, false);
    assert!(
        wasm_socket(proxy.clone(), "/trap")
            .await
            .starts_with("HTTP/1.1 500")
    );
    let peer = tokio::spawn(capture_upstream(listener, WASM_UPSTREAM));
    let wire = wasm_socket(proxy, "/default").await;
    assert!(wire.contains("body"), "{wire}");
    let (head, _) = timeout(Duration::from_secs(1), peer)
        .await
        .unwrap()
        .unwrap();
    assert!(head.contains("x-checked: default-value"), "{head}");
}

#[tokio::test]
async fn trap_in_body_filter_aborts() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rev = revision(listener.local_addr().unwrap(), WASM_FIXTURE);
    let peer = tokio::spawn(capture_upstream(listener, WASM_UPSTREAM));
    let wire = wasm_socket(wire_proxy(rev, false), "/body-trap").await;
    assert!(
        !wire.contains("body") && !wire.ends_with("0\r\n\r\n"),
        "{wire}"
    );
    timeout(Duration::from_secs(1), peer)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn trap_in_log_keeps_other_logs() {
    let mut rev = revision("127.0.0.1:1".parse().unwrap(), WASM_FIXTURE);
    let log = Arc::new(LogProbe::default());
    probe(&mut rev, log.clone());
    let wire = wasm_socket(wire_proxy(rev, false), "/log-trap").await;
    assert!(wire.starts_with("HTTP/1.1 200"), "{wire}");
    assert_eq!(*log.statuses.lock().unwrap(), [Some(StatusCode::OK)]);
}

#[tokio::test]
async fn vault_reference_is_resolved_before_configure() {
    let mut rev = revision(
        "127.0.0.1:1".parse().unwrap(),
        "plugins: [{ name: phase-fixture, config: { key: '{vault://env/cargo-pkg-name}' } }]",
    );
    probe(&mut rev, Arc::new(LogProbe::default()));
    let wire = wasm_socket(wire_proxy(rev, false), "/vault").await;
    assert!(wire.starts_with("HTTP/1.1 200"), "{wire}");
}

pub(super) fn test_factories(
    config: &Config,
) -> impl Iterator<Item = Arc<dyn kyorux_pdk::PluginFactory>> {
    let uses_wasm = config.plugins().iter().any(|p| {
        matches!(
            p.name.as_str(),
            "header-auth" | "phase-fixture" | "rewrite-body"
        )
    });
    std::iter::once(Arc::new(PanicFactory) as Arc<dyn kyorux_pdk::PluginFactory>).chain(
        uses_wasm
            .then(wasm_factories)
            .into_iter()
            .flatten()
            .cloned(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_free_instance_returns_503() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rev = revision(listener.local_addr().unwrap(), WASM_FIXTURE);
    let proxy = wire_proxy(rev, false);
    let (a, b) = tokio::join!(
        wasm_socket(proxy.clone(), "/loop"),
        wasm_socket(proxy, "/loop"),
    );
    let statuses = [a.as_str(), b.as_str()];
    assert!(
        statuses.iter().any(|wire| wire.starts_with("HTTP/1.1 500")),
        "{statuses:?}"
    );
    assert!(
        statuses.iter().any(|wire| wire.starts_with("HTTP/1.1 503")
            && wire.contains("The gateway is busy, please try again later")),
        "{statuses:?}"
    );
    assert!(
        timeout(Duration::from_millis(25), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn slow_logs_do_not_cause_503() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rev = revision(listener.local_addr().unwrap(), WASM_FIXTURE);
    let slot = &rev.routes.values().next().unwrap().slots[0];
    assert_eq!(slot.name, "phase-fixture");
    let instance = &slot.configs.values().next().unwrap().instance;
    let mut ctx = HttpCtx::new(
        kyorux_pdk::RequestInfo {
            method: http::Method::GET,
            scheme: "http".into(),
            host: "local".into(),
            path: "/log-loop".into(),
            raw_query: None,
            headers: Default::default(),
            client_ip: "127.0.0.1".parse().unwrap(),
        },
        Arc::default() as Arc<kyorux_pdk::MemoryStore>,
        Arc::default(),
    );
    let log = kyorux_pdk::LogContext {
        status: Some(StatusCode::OK),
        source: kyorux_pdk::ResponseSource::Gateway,
        route: None,
        service: None,
        ingress_bytes: 0,
        egress_bytes: 0,
        request_time: Duration::ZERO,
        gateway_time: Duration::ZERO,
        upstream_time: None,
    };
    let reservation = instance.log_task(&mut ctx, &log).unwrap();
    assert!(instance.log_task(&mut ctx, &log).is_none());
    let peer = tokio::spawn(capture_upstream(listener, WASM_UPSTREAM));
    let wire = wasm_socket(wire_proxy(rev, false), "/default").await;
    assert!(wire.starts_with("HTTP/1.1 200"), "{wire}");
    drop(reservation);
    timeout(Duration::from_secs(1), peer)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn wasm_response_changes_and_chunk_replacement_reach_the_wire() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rev = revision(listener.local_addr().unwrap(), WASM_FIXTURE);
    let peer = tokio::spawn(capture_upstream(listener, WASM_UPSTREAM));
    let wire = wasm_socket(wire_proxy(rev, false), "/modify").await;
    assert!(wire.starts_with("HTTP/1.1 203"), "{wire}");
    let head = wire.split_once("\r\n\r\n").unwrap().0.to_ascii_lowercase();
    assert!(
        head.contains("x-wasm: first\r\nx-wasm: second\r\nx-wasm: third"),
        "{wire}"
    );
    assert!(wire.contains("BODY"), "{wire}");
    timeout(Duration::from_secs(1), peer)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn whole_response_rewrite_drops_upstream_framing() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rev = revision(
        listener.local_addr().unwrap(),
        "plugins: [{ name: rewrite-body }]",
    );
    let peer = tokio::spawn(capture_upstream(listener, WASM_UPSTREAM));
    let wire = wasm_socket(wire_proxy(rev, false), "/").await;
    let (head, body) = wire.split_once("\r\n\r\n").unwrap();
    let head = head.to_ascii_lowercase();
    assert!(!head.contains("content-length:"), "{wire}");
    assert!(head.contains("transfer-encoding: chunked"), "{wire}");
    assert_eq!(body, "4\r\nBODY\r\n0\r\n\r\n");
    peer.await.unwrap();
}

#[tokio::test]
async fn wasm_upstream_body_replacement_reframes_empty_request() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rev = revision(listener.local_addr().unwrap(), WASM_FIXTURE);
    let peer = tokio::spawn(capture_upstream(listener, WASM_UPSTREAM));
    let wire = wasm_socket(wire_proxy(rev, false), "/replace-body?").await;
    assert!(wire.starts_with("HTTP/1.1 200"), "{wire}");
    let (head, body) = timeout(Duration::from_secs(1), peer)
        .await
        .unwrap()
        .unwrap();
    assert!(head.starts_with("get /changed http/1.1\r\n"), "{head}");
    assert_eq!(body, "replacement");
}

#[tokio::test]
async fn wasm_exit_uses_exit_status_and_applies_response_headers() {
    let rev = revision("127.0.0.1:1".parse().unwrap(), WASM_FIXTURE);
    let wire = wasm_socket(wire_proxy(rev, false), "/exit").await;
    assert!(wire.starts_with("HTTP/1.1 401"), "{wire}");
    let head = wire.split_once("\r\n\r\n").unwrap().0.to_ascii_lowercase();
    assert!(
        head.contains("x-wasm-exit: applied") && !head.contains("x-remove:"),
        "{wire}"
    );
    assert!(wire.ends_with("exit"), "{wire}");
}

#[tokio::test]
async fn wasm_filter_rejects_changes_for_the_wrong_phase() {
    for path in [
        "/bad-header-filter",
        "/header-trap",
        "/bad-body-change",
        "/large-body-chunk",
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rev = revision(listener.local_addr().unwrap(), WASM_FIXTURE);
        let peer = tokio::spawn(capture_upstream(listener, WASM_UPSTREAM));
        let wire = wasm_socket(wire_proxy(rev, false), path).await;
        assert!(
            !wire.contains("body") && !wire.ends_with("0\r\n\r\n"),
            "{wire}"
        );
        timeout(Duration::from_secs(1), peer)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn wasm_memory_limit_fails_access_and_discards_the_store() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rev = revision(listener.local_addr().unwrap(), WASM_FIXTURE);
    let proxy = wire_proxy(rev, false);
    let wire = wasm_socket(proxy.clone(), "/memory-limit").await;
    assert!(wire.starts_with("HTTP/1.1 500"), "{wire}");
    assert!(
        timeout(Duration::from_millis(25), listener.accept())
            .await
            .is_err()
    );
    let peer = tokio::spawn(capture_upstream(listener, WASM_UPSTREAM));
    let wire = wasm_socket(proxy, "/default").await;
    assert!(wire.starts_with("HTTP/1.1 200"), "{wire}");
    timeout(Duration::from_secs(1), peer)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn wasm_request_body_limit_fails_after_authentication() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rev = revision(
        listener.local_addr().unwrap(),
        "consumers: [{ username: alice, keyauth_credentials: [{ key: secret }] }]
plugins:
- name: key-auth
  config: { key_names: [Authorization] }
- name: phase-fixture",
    );
    let wire = exchange(
        rev,
        "/default",
        "Content-Length: 1048577
Expect: 100-continue",
        "",
    )
    .await;
    assert!(wire.starts_with("HTTP/1.1 413"), "{wire}");
    assert!(
        timeout(Duration::from_millis(25), listener.accept())
            .await
            .is_err()
    );
}

struct NativeAccessChanges;

#[async_trait::async_trait]
impl PluginInstance for NativeAccessChanges {
    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        ctx.response
            .headers
            .append("x-native", "first".parse().unwrap());
        ctx.response
            .headers
            .append("x-native", "second".parse().unwrap());
        ctx.upstream.set_raw_body("replacement");
        ctx.replay_replacement_body = true;
        Ok(Flow::Continue)
    }
}

#[tokio::test]
async fn native_access_preserves_repeated_outgoing_headers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut rev = revision(listener.local_addr().unwrap(), "");
    probe(&mut rev, Arc::new(NativeAccessChanges));
    let peer = tokio::spawn(upstream(listener, WASM_UPSTREAM));
    let wire = exchange(rev, "/", "Content-Length: 0", "").await;
    assert!(
        wire.to_ascii_lowercase()
            .contains("x-native: first\r\nx-native: second\r\n"),
        "{wire}"
    );
    assert_eq!(peer.await.unwrap(), "replacement");
}

#[tokio::test]
async fn unread_body_replacement_handles_expect_continue() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut rev = revision(listener.local_addr().unwrap(), "");
    probe(&mut rev, Arc::new(NativeAccessChanges));
    let peer = tokio::spawn(capture_upstream(listener, WASM_UPSTREAM));
    let (mut client, server) = wire_connection(wire_proxy(rev, false)).await;
    client.write_all(b"POST / HTTP/1.1\r\nHost: local\r\nConnection: close\r\nExpect: 100-continue\r\nContent-Length: 8\r\n\r\n").await.unwrap();
    let mut interim = vec![0; b"HTTP/1.1 100 Continue\r\n\r\n".len()];
    timeout(Duration::from_secs(2), client.read_exact(&mut interim))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(interim, b"HTTP/1.1 100 Continue\r\n\r\n");
    client.write_all(b"original").await.unwrap();
    let mut wire = String::new();
    timeout(Duration::from_secs(2), client.read_to_string(&mut wire))
        .await
        .unwrap()
        .unwrap();
    assert!(wire.starts_with("HTTP/1.1 200"), "{wire}");
    let (head, body) = peer.await.unwrap();
    assert!(!head.contains("expect:"), "{head}");
    assert_eq!(body, "replacement");
    server.await.unwrap();
}

#[tokio::test]
async fn retained_upstream_headers_do_not_enter_a_gateway_error() {
    use pingora_proxy::{ProxyHttp, Session};
    let proxy = proxy_handler(revision(
        "127.0.0.1:1".parse().unwrap(),
        "plugins: [{ name: phase-fixture }, { name: post-function, config: { header_filter: [return] } }]",
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (stream, _) = listener.accept().await.unwrap();
    let mut session = Session::new_h1(Box::new(Stream::from(stream)));
    client.write_all(b"GET /default HTTP/1.1\r\nHost: local\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").await.unwrap();
    assert!(session.read_request().await.unwrap());
    let mut ctx = proxy.new_ctx();
    assert!(!proxy.request_filter(&mut session, &mut ctx).await.unwrap());

    let mut head = pingora_http::ResponseHeader::build(200, None).unwrap();
    head.insert_header("x-upstream-private", "secret").unwrap();
    head.insert_header("content-length", "4").unwrap();
    proxy
        .response_filter(&mut session, &mut head, &mut ctx)
        .await
        .unwrap();
    assert!(session.response_written().is_none());
    let error = pingora_error::Error::new(pingora_error::ErrorType::ReadError).into_up();
    proxy.fail_to_proxy(&mut session, &error, &mut ctx).await;
    drop(session);

    let mut wire = String::new();
    timeout(Duration::from_secs(2), client.read_to_string(&mut wire))
        .await
        .unwrap()
        .unwrap();
    assert!(wire.starts_with("HTTP/1.1 502"), "{wire}");
    assert!(
        !wire.to_ascii_lowercase().contains("x-upstream-private"),
        "{wire}"
    );
}

#[tokio::test]
async fn configure_secrets_are_redacted_on_start_reload_and_admin_validation() {
    use crate::{
        ConfigSource,
        control::{Admin, Control, Node},
        node_log::ListenerLog,
        reload::{Reload, Source},
    };

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config.yml");
    let valid = "_format_version: '3.0'\nplugins: [{ name: phase-fixture }]\n";
    let encrypted = r#"encrypted-"value""#;
    let document = format!(
        "_format_version: '3.0'\nplugins: [{{name: phase-fixture, config: {{key: '{{vault://env/cargo-pkg-name}}', encrypted: '{encrypted}', reject: true}}}}]\n"
    );
    let assert_redacted = |message: &str| {
        assert!(message.contains("config.key"), "{message}");
        for secret in [env!("CARGO_PKG_NAME"), encrypted, r#"encrypted-\"value\""#] {
            assert!(!message.contains(secret), "{message}");
        }
    };
    let config = Config::parse(&document).unwrap();
    let errors = Revision::build(&config, DefaultsProfile::Kyorux, Arc::default())
        .err()
        .unwrap();
    assert_redacted(&errors.join("\n"));

    let reload = Arc::new(Reload::new(
        Source::Local(ConfigSource::File(file.clone())),
        None,
        DefaultsProfile::Kyorux,
        false,
        Default::default(),
    ));
    let reload = tokio::task::spawn_blocking({
        let document = document.clone();
        move || {
            std::fs::write(&file, &document).unwrap();
            assert!(!reload.load_initial());
            std::fs::write(&file, valid).unwrap();
            assert!(reload.load_initial());
            let active = reload.active.load_full().unwrap();
            std::fs::write(&file, &document).unwrap();
            assert!(!reload.refresh());
            assert!(Arc::ptr_eq(&active, &reload.active.load_full().unwrap()));
            reload
        }
    })
    .await
    .unwrap();

    let node = Node::new(
        Default::default(),
        Default::default(),
        Default::default(),
        &reload,
        std::iter::empty(),
        &[],
    );
    let control = Arc::new(Control(
        Admin(reload, Arc::new(node)),
        Default::default(),
        ListenerLog::Admin,
        crate::Ingress::default().admin,
        Arc::default(),
        Default::default(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (stream, _) = listener.accept().await.unwrap();
    let server = tokio::spawn(async move {
        let (_tx, rx) = tokio::sync::watch::channel(false);
        control
            .process_new(Box::new(Stream::from(stream)), &rx)
            .await;
    });
    let request = format!(
        "POST /config HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/yaml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{document}",
        document.len()
    );
    client.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    timeout(Duration::from_secs(2), client.read_to_string(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.starts_with("HTTP/1.1 400"), "{response}");
    let payload: serde_json::Value =
        serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
    let errors = payload["fields"].as_object().unwrap();
    let (path, message) = errors.iter().next().unwrap();
    assert_redacted(&format!("{path}: {}", message.as_str().unwrap()));
    server.await.unwrap();
}

async fn wasm_status_rewrite_on_reused_connection(h2: bool, from: u16, to: u16, chunked: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rev = revision(listener.local_addr().unwrap(), WASM_FIXTURE);
    let framing = if chunked {
        "Transfer-Encoding: chunked"
    } else if from == 205 {
        "Content-Length: 0"
    } else {
        "Content-Length: 4"
    };
    let body = match (from, chunked) {
        (200, true) => "4\r\nbody\r\n0\r\n\r\n",
        (200, false) => "body",
        (205, true) => "0\r\n\r\n",
        _ => "",
    };
    let peer = tokio::spawn(async move {
        for reply in [
            format!("HTTP/1.1 {from} Test\r\n{framing}\r\nConnection: close\r\n\r\n{body}"),
            WASM_UPSTREAM.to_owned(),
        ] {
            let mut stream = BufReader::new(listener.accept().await.unwrap().0);
            let mut line = String::new();
            loop {
                line.clear();
                assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
            }
            stream.get_mut().write_all(reply.as_bytes()).await.unwrap();
        }
    });
    let (client, server) = wire_connection(wire_proxy(rev, h2)).await;
    if h2 {
        let (mut client, connection) = h2::client::handshake(client).await.unwrap();
        let driver = tokio::spawn(connection);
        for (path, status, expected_body) in [
            (format!("/status/{to}"), to, ""),
            ("/default".into(), 200, "body"),
        ] {
            let request = http::Request::get(format!("http://local{path}"))
                .body(())
                .unwrap();
            let (response, _) = client.send_request(request, true).unwrap();
            let response = response.await.unwrap();
            assert_eq!(response.status().as_u16(), status);
            assert!(
                !response
                    .headers()
                    .contains_key(http::header::TRANSFER_ENCODING)
            );
            if status == 204 {
                assert!(
                    !response
                        .headers()
                        .contains_key(http::header::CONTENT_LENGTH)
                );
            }
            let mut body = response.into_body();
            let mut bytes = Vec::new();
            while let Some(data) = body.data().await {
                bytes.extend_from_slice(&data.unwrap());
            }
            assert_eq!(bytes, expected_body.as_bytes());
        }
        driver.abort();
    } else {
        let mut client = BufReader::new(client);
        client
            .get_mut()
            .write_all(
                format!("GET /status/{to} HTTP/1.1\r\nHost: local\r\nContent-Length: 0\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut head = String::new();
        loop {
            let mut line = String::new();
            assert_ne!(client.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            head.push_str(&line.to_ascii_lowercase());
        }
        assert!(head.starts_with(&format!("http/1.1 {to} ")), "{head}");
        assert!(!head.contains("transfer-encoding:"), "{head}");
        match to {
            204 | 304 => assert!(!head.contains("content-length:"), "{head}"),
            _ => assert!(head.contains("content-length: 0\r\n"), "{head}"),
        }
        client.get_mut().write_all(b"GET /default HTTP/1.1\r\nHost: local\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut second = String::new();
        client.read_to_string(&mut second).await.unwrap();
        assert!(second.starts_with("HTTP/1.1 200"), "{second}");
        assert!(second.ends_with("4\r\nbody\r\n0\r\n\r\n"), "{second}");
    }
    peer.await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn wasm_status_changes_preserve_framing_on_reused_connections() {
    for h2 in [false, true] {
        for chunked in [false, true] {
            for other in [204, 205, 304] {
                for (from, to) in [(200, other), (other, 200)] {
                    timeout(
                        Duration::from_secs(3),
                        wasm_status_rewrite_on_reused_connection(h2, from, to, chunked),
                    )
                    .await
                    .unwrap_or_else(|_| {
                        panic!("timed out: h2={h2} chunked={chunked} {from} -> {to}")
                    });
                }
            }
        }
    }
}

#[test]
fn rejects_folder_plugin_only_when_factory_delegates() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("fixture.wasm"),
        wasm_guests::component(&wasm_guests::guests().fixture),
    )
    .unwrap();
    let settings = crate::RevisionSettings {
        folder_plugins: kyorux_wasm::PluginSet::read(
            dir.path(),
            &Default::default(),
            &Default::default(),
            None,
        )
        .unwrap(),
        ..Default::default()
    };
    let build = |phase: &str| {
        let config = Config::parse(&format!("_format_version: '3.0'\nroutes: [{{name: test, paths: [/]}}]\nplugins: [{{name: load-fixture}}, {{name: panic-probe, route: test, config: {{phase: {phase}}}}}]")).unwrap();
        Revision::build_configured(
            &config,
            DefaultsProfile::Kyorux,
            Arc::default(),
            true,
            &settings,
        )
    };
    let errors = build("sidecar").err().unwrap().join("\n");
    assert!(
        errors.contains("load-fixture") && errors.contains("panic-probe"),
        "{errors}"
    );
    assert!(build("native").is_ok());
}

#[test]
fn data_plane_rescans_the_last_push_and_keeps_its_hash() {
    use crate::reload::{Reload, Source};

    let dir = tempfile::tempdir().unwrap();
    let folder = crate::PluginFolder {
        dir: dir.path().to_owned(),
        limits: Default::default(),
        bundled: Default::default(),
        enabled: None,
    };
    let path = dir.path().join("fixture.wasm");
    let config = r#"
_format_version: '3.0'
routes: [{name: test, paths: [/]}]
plugins: [{name: load-fixture}]
"#;
    let mut reload = Reload::new(
        Source::DataPlane(None),
        None,
        DefaultsProfile::Kyorux,
        false,
        Default::default(),
    );
    reload.initialize_folder_plugins(folder.read().unwrap());
    Arc::make_mut(&mut reload.settings).plugin_folder = Some(folder);
    let errors = reload
        .apply_cluster(config.into(), "first".into())
        .unwrap_err();
    assert!(errors.iter().any(|e| e.message.contains("load-fixture")));
    assert!(reload.active.load().is_none());

    let mut bytes = wasm_guests::component(&wasm_guests::guests().fixture);
    std::fs::write(&path, &bytes).unwrap();
    // A push never scans the folder, even when the previous push was rejected.
    assert!(reload.apply_cluster(config.into(), "first".into()).is_err());
    assert!(reload.refresh());
    reload.apply_cluster(config.into(), "first".into()).unwrap();
    let first = reload.active.load_full().unwrap();

    // Change the component with a valid custom section.
    bytes.extend_from_slice(&[0, 4, 3, b'd', b'p', b'2']);
    std::fs::write(&path, bytes).unwrap();
    assert!(reload.refresh());
    let second = reload.active.load_full().unwrap();
    assert_eq!(first.hash, second.hash);
    assert!(!Arc::ptr_eq(&first.folder_plugins, &second.folder_plugins));
    std::fs::remove_file(path).unwrap();
    assert!(!reload.refresh());
    assert!(Arc::ptr_eq(&second, &reload.active.load_full().unwrap()));
}

fn host_revision(config: &Config, allow: &str) -> Revision {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("host.wasm"),
        wasm_guests::component(&wasm_guests::guests().host),
    )
    .unwrap();
    let settings = crate::RevisionSettings {
        folder_plugins: kyorux_wasm::PluginSet::read(
            dir.path(),
            &Default::default(),
            &Default::default(),
            None,
        )
        .unwrap(),
        pdk: kyorux_pdk::BuildSettings {
            wasm_http_allow: allow.into(),
            ..Default::default()
        },
        ..Default::default()
    };
    Revision::build_configured(
        config,
        DefaultsProfile::Kyorux,
        Arc::default(),
        true,
        &settings,
    )
    .unwrap()
}

#[tokio::test]
async fn wasm_authenticated_consumer_scopes_later_plugins() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = Config::parse(&format!(
        r#"
_format_version: '3.0'
consumers:
- username: alice
  custom_id: external
  tags: [test]
services:
- name: upstream
  url: http://{}
  routes: [{{name: test, paths: [/]}}]
plugins:
- name: host-fixture
- name: rate-limiting
  consumer: alice
  config: {{minute: 1, policy: local, limit_by: consumer}}
"#,
        listener.local_addr().unwrap()
    ))
    .unwrap();
    let id = config.consumers()[0].id.to_string();
    let proxy = wire_proxy(host_revision(&config, ""), false);
    let peer = tokio::spawn(capture_upstream(listener, WASM_UPSTREAM));
    let first = wasm_socket(proxy.clone(), "/authenticate").await;
    assert!(first.starts_with("HTTP/1.1 200"), "{first}");
    let (headers, _) = peer.await.unwrap();
    assert!(
        headers.contains(&format!("x-consumer-id: {id}")),
        "{headers}"
    );
    assert!(headers.contains("x-consumer-username: alice"), "{headers}");
    let second = wasm_socket(proxy, "/authenticate").await;
    assert!(second.starts_with("HTTP/1.1 429"), "{second}");
}

#[derive(Default)]
struct DisconnectLog(std::sync::Mutex<Vec<(String, Option<StatusCode>)>>);

#[async_trait::async_trait]
impl PluginInstance for DisconnectLog {
    fn log(&self, ctx: &HttpCtx, log: &kyorux_pdk::LogContext<'_>) {
        self.0
            .lock()
            .unwrap()
            .push((ctx.request.path.clone(), log.status));
    }
}

#[tokio::test]
async fn wasm_http_client_disconnect_cancels_call_and_logs_request() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let config = Config::parse(&format!(
        r#"
_format_version: '3.0'
routes: [{{name: test, paths: [/]}}]
plugins: [{{name: host-fixture, config: {{url: '{url}'}}}}]
"#
    ))
    .unwrap();
    let mut rev = host_revision(&config, &url);
    let log = Arc::new(DisconnectLog::default());
    probe(&mut rev, log.clone());
    let (mut client, gateway) = wire_connection(wire_proxy(rev, false)).await;
    client
        .write_all(b"GET /http HTTP/1.1\r\nHost: local\r\nContent-Length: 0\r\n\r\n")
        .await
        .unwrap();
    let (mut auth_peer, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    drop(client);
    let mut data = Vec::new();
    timeout(Duration::from_secs(2), auth_peer.read_to_end(&mut data))
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(2), gateway)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        *log.0.lock().unwrap(),
        [("/http".into(), Some(StatusCode::from_u16(499).unwrap()))]
    );
}

#[tokio::test]
async fn wasm_http_close_watcher_preserves_prior_body_replacement() {
    struct CheckReplacement;
    #[async_trait::async_trait]
    impl PluginInstance for CheckReplacement {
        async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
            assert_eq!(ctx.get_raw_body(None)?.as_ref(), b"replacement");
            Ok(Flow::Continue)
        }
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = Config::parse(&format!(
        r#"
_format_version: '3.0'
services:
- name: upstream
  url: http://{}
  routes: [{{name: test, paths: [/]}}]
plugins: [{{name: host-fixture}}]
"#,
        listener.local_addr().unwrap()
    ))
    .unwrap();
    let mut rev = host_revision(&config, "");
    let slots = &mut rev.routes.values_mut().next().unwrap().slots;
    slots.insert(0, probe_slot("replace", Arc::new(NativeAccessChanges)));
    slots.push(probe_slot("check-replacement", Arc::new(CheckReplacement)));
    let peer = tokio::spawn(capture_upstream(listener, WASM_UPSTREAM));
    let body = "x".repeat(8193);
    let response = exchange(rev, "/", &format!("Content-Length: {}", body.len()), &body).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert_eq!(peer.await.unwrap().1, "replacement");
}

#[tokio::test]
async fn wasm_http_h2_reset_cancels_call_with_unread_body() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let config = Config::parse(&format!(
        r#"
_format_version: '3.0'
routes: [{{name: test, paths: [/]}}]
plugins: [{{name: host-fixture, config: {{url: '{url}'}}}}]
"#
    ))
    .unwrap();
    let mut rev = host_revision(&config, &url);
    let log = Arc::new(DisconnectLog::default());
    probe(&mut rev, log.clone());
    let (client, gateway) = wire_connection(wire_proxy(rev, true)).await;
    let (mut client, connection) = h2::client::handshake(client).await.unwrap();
    let driver = tokio::spawn(connection);
    let request = http::Request::post("http://local/http").body(()).unwrap();
    let (response, mut body) = client.send_request(request, false).unwrap();
    let (mut auth_peer, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    body.send_reset(h2::Reason::CANCEL);
    let mut data = Vec::new();
    timeout(Duration::from_secs(2), auth_peer.read_to_end(&mut data))
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(2), async {
        while log.0.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        *log.0.lock().unwrap(),
        [("/http".into(), Some(StatusCode::from_u16(499).unwrap()))]
    );
    drop(response);
    drop(body);
    drop(client);
    driver.abort();
    timeout(Duration::from_secs(2), gateway)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn wasm_http_auth_streams_large_http1_uploads() {
    for expect in [false, true] {
        let auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", auth.local_addr().unwrap());
        let config = Config::parse(&format!(
            r#"
_format_version: '3.0'
consumers: [{{username: alice}}]
services:
- name: upstream
  url: http://{}
  routes: [{{name: test, paths: [/]}}]
plugins: [{{name: http-auth, config: {{url: '{url}'}}}}]
"#,
            upstream.local_addr().unwrap()
        ))
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("auth.wasm"),
            wasm_guests::component(&wasm_guests::guests().http_auth),
        )
        .unwrap();
        let settings = crate::RevisionSettings {
            folder_plugins: kyorux_wasm::PluginSet::read(
                dir.path(),
                &Default::default(),
                &Default::default(),
                None,
            )
            .unwrap(),
            pdk: kyorux_pdk::BuildSettings {
                wasm_http_allow: url,
                ..Default::default()
            },
            ..Default::default()
        };
        let rev = Revision::build_configured(
            &config,
            DefaultsProfile::Kyorux,
            Arc::default(),
            true,
            &settings,
        )
        .unwrap();
        let auth_task = tokio::spawn(capture_upstream(
            auth,
            "HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\n{\"consumer\":\"alice\"}",
        ));
        let peer = tokio::spawn(capture_upstream(upstream, WASM_UPSTREAM));
        let (client, gateway) = wire_connection(wire_proxy(rev, false)).await;
        let mut client = BufReader::new(client);
        let body = "x".repeat(5 * 1024 * 1024);
        client.get_mut().write_all(format!("POST / HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer token\r\nContent-Length: {}\r\nConnection: close\r\n{}\r\n", body.len(), if expect { "Expect: 100-continue\r\n" } else { "" }).as_bytes()).await.unwrap();
        if expect {
            let mut line = String::new();
            timeout(Duration::from_secs(5), client.read_line(&mut line))
                .await
                .unwrap()
                .unwrap();
            assert!(line.starts_with("HTTP/1.1 100"), "{line}");
            loop {
                line.clear();
                assert_ne!(client.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
            }
        }
        timeout(
            Duration::from_secs(5),
            client.get_mut().write_all(body.as_bytes()),
        )
        .await
        .unwrap()
        .unwrap();
        let mut response = String::new();
        timeout(Duration::from_secs(5), client.read_to_string(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        let (upstream_headers, upstream_body) = peer.await.unwrap();
        assert!(!upstream_headers.contains("expect:"), "{upstream_headers}");
        assert_eq!(upstream_body, body);
        auth_task.await.unwrap();
        gateway.await.unwrap();
    }
}

#[tokio::test]
async fn wasm_http_wait_tolerates_pipelined_request() {
    let auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", auth.local_addr().unwrap());
    let config = Config::parse(&format!(
        r#"
_format_version: '3.0'
routes: [{{name: test, paths: [/]}}]
plugins:
- name: host-fixture
  config: {{url: '{url}'}}
- name: request-termination
  config: {{status_code: 200, message: done}}
"#
    ))
    .unwrap();
    let (mut client, gateway) =
        wire_connection(wire_proxy(host_revision(&config, &url), false)).await;
    client
        .write_all(b"GET /http HTTP/1.1\r\nHost: local\r\n\r\n")
        .await
        .unwrap();
    let (mut peer, _) = timeout(Duration::from_secs(2), auth.accept())
        .await
        .unwrap()
        .unwrap();
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = String::new();
    timeout(Duration::from_secs(5), client.read_to_string(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    gateway.await.unwrap();
}

#[test]
fn wasm_counter_namespaces_are_reclaimed_on_publish() {
    use crate::reload::{Reload, Source};
    let config = Config::parse("_format_version: '3.0'\nroutes: [{name: test, paths: [/]}]\nplugins: [{name: host-fixture}]").unwrap();
    let reload = Reload::new(
        Source::Unconfigured,
        None,
        DefaultsProfile::Kyorux,
        false,
        Default::default(),
    );
    let first = reload.publish(host_revision(&config, ""));
    let dict = first.dicts.wasm_counters();
    let id = config.plugins()[0].id.to_string();
    assert_eq!(dict.incr(&id, "c", "k", 1, Duration::ZERO, 1), Ok(1));
    let mut second = host_revision(&Config::parse("_format_version: '3.0'").unwrap(), "");
    second.dicts = first.dicts.clone();
    reload.publish(second);
    assert_eq!(dict.get(&id, "c", "k"), None);
    assert!(dict.incr(&id, "c", "k", 1, Duration::ZERO, 1).is_err());
}

#[tokio::test]
async fn wasm_http_wait_is_cancelled_on_shutdown_after_reload() {
    use pingora_core::apps::HttpServerApp;
    let auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", auth.local_addr().unwrap());
    let config = Config::parse(&format!(
        r#"
_format_version: '3.0'
routes: [{{name: test, paths: [/]}}]
plugins: [{{name: host-fixture, config: {{url: '{url}'}}}}]
"#
    ))
    .unwrap();
    let mut rev = host_revision(&config, &url);
    let log = Arc::new(DisconnectLog::default());
    probe(&mut rev, log.clone());
    let handler = proxy_handler(rev);
    let active = handler.revision.clone();
    let proxy = Arc::new(pingora_proxy::http_proxy(&Arc::default(), handler));
    let (mut client, gateway) = wire_connection(proxy.clone()).await;
    client
        .write_all(b"GET /http HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let (mut peer, _) = timeout(Duration::from_secs(2), auth.accept())
        .await
        .unwrap()
        .unwrap();
    let replacement = Config::parse("_format_version: '3.0'").unwrap();
    active.store(Some(Arc::new(host_revision(&replacement, ""))));
    proxy.http_cleanup().await;
    let mut response = String::new();
    timeout(Duration::from_secs(5), client.read_to_string(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.starts_with("HTTP/1.1 500"), "{response}");
    timeout(Duration::from_secs(1), gateway)
        .await
        .unwrap()
        .unwrap();
    let mut received = Vec::new();
    timeout(Duration::from_secs(1), peer.read_to_end(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        *log.0.lock().unwrap(),
        [("/http".into(), Some(StatusCode::INTERNAL_SERVER_ERROR))]
    );
}

#[tokio::test]
async fn external_authentication_lifts_pre_auth_body_limit_for_native_readers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = Config::parse(&format!(
        r#"
_format_version: '3.0'
consumers: [{{username: alice, custom_id: external, tags: [test]}}]
services:
- name: upstream
  url: http://{}
  routes: [{{name: test, paths: [/]}}]
plugins: [{{name: host-fixture}}]
"#,
        listener.local_addr().unwrap()
    ))
    .unwrap();
    let mut revision = host_revision(&config, "");
    probe(&mut revision, Arc::new(BodyProbe));
    let peer = tokio::spawn(capture_upstream(listener, WASM_UPSTREAM));
    let body = "x".repeat(1024 * 1024 + 1);
    let response = exchange(
        revision,
        "/authenticate",
        &format!("Content-Length: {}", body.len()),
        &body,
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert_eq!(peer.await.unwrap().1, body);
}

#[tokio::test]
async fn h2_body_limit_uses_ingress_bytes_and_preserves_other_streams() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut handler = proxy_handler(revision(backend.local_addr().unwrap(), ""));
    handler.limits.body = 4;
    let mut proxy = pingora_proxy::http_proxy(&Arc::default(), handler);
    let mut options = pingora_core::apps::HttpServerOptions::default();
    options.h2c = true;
    proxy.server_options = Some(options);
    let (client, server) = wire_connection(Arc::new(proxy)).await;
    let (mut client, connection) = h2::client::handshake(client).await.unwrap();
    let driver = tokio::spawn(connection);
    for (declared, accept) in [(true, "*/*"), (false, "*/*"), (false, "application/grpc")] {
        let mut req = http::Request::post("http://local/test")
            .header("content-type", "application/grpc")
            .header("accept", accept);
        if declared {
            req = req.header("content-length", "5");
        }
        let (response, mut stream) = client.send_request(req.body(()).unwrap(), false).unwrap();
        stream
            .send_data(bytes::Bytes::from_static(b"abcde"), true)
            .unwrap();
        let response = timeout(Duration::from_secs(5), response)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), 413);
        if accept == "application/grpc" {
            assert_eq!(response.headers()["grpc-status"], "3");
            assert_eq!(response.headers()["grpc-message"], "Payload too large");
            assert!(response.headers().get("content-type").is_none());
            assert!(response.into_body().data().await.is_none());
            continue;
        }
        assert!(response.headers().get("grpc-status").is_none());
        let body = response.into_body().data().await.unwrap().unwrap();
        if declared {
            assert_eq!(body, crate::ingress::TOO_LARGE_HTML);
        } else {
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body).unwrap()["message"],
                "Payload too large"
            );
        }
    }
    driver.abort();
    server.abort();
}

#[tokio::test]
async fn h2_stalled_upload_times_out_without_closing_other_streams() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut handler = proxy_handler(revision(backend.local_addr().unwrap(), ""));
    handler.limits.body_timeout = Some(Duration::from_millis(200));
    let mut proxy = pingora_proxy::http_proxy(&Arc::default(), handler);
    let mut options = pingora_core::apps::HttpServerOptions::default();
    options.h2c = true;
    proxy.server_options = Some(options);
    let app = Arc::new(crate::ProxyApp {
        proxy: Arc::new(proxy),
        limits: Default::default(),
    });
    let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listen.local_addr().unwrap())
        .await
        .unwrap();
    let (stream, _) = listen.accept().await.unwrap();
    let server = tokio::spawn(async move {
        let (_tx, rx) = tokio::sync::watch::channel(false);
        app.process_new(Box::new(Stream::from(stream)), &rx).await;
    });
    let (mut client, connection) = h2::client::handshake(client).await.unwrap();
    let driver = tokio::spawn(connection);
    let req = || http::Request::post("http://local/test").body(()).unwrap();
    let (response, mut body) = client.send_request(req(), false).unwrap();
    let (mut upstream, _) = backend.accept().await.unwrap();
    for _ in 0..3 {
        body.send_data(bytes::Bytes::from_static(b"a"), false)
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !body
                .poll_reset(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                .is_ready()
        );
    }
    let error = timeout(Duration::from_secs(1), response)
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.reason(), Some(h2::Reason::PROTOCOL_ERROR));
    let mut bytes = Vec::new();
    timeout(Duration::from_secs(1), upstream.read_to_end(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert!(!bytes.ends_with(b"0\r\n\r\n"));
    let (response, _) = client.send_request(req(), true).unwrap();
    let (mut upstream, _) = backend.accept().await.unwrap();
    upstream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(response.await.unwrap().status(), 200);
    driver.abort();
    server.abort();
}

#[tokio::test]
async fn untrusted_peer_cannot_override_forwarding_on_reused_connections() {
    use std::os::fd::AsRawFd;

    use pingora_core::protocols::{GetSocketDigest, SocketDigest};

    timeout(Duration::from_secs(10), async {
        for h2 in [false, true] {
            for proxy_protocol in [false, true] {
                let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let rev = revision(
                    upstream.local_addr().unwrap(),
                    "plugins:\n- name: ip-restriction\n  config: {allow: [127.0.0.1]}\n- name: correlation-id\n  config: {generator: tracker}\n",
                );
                let mut handler = proxy_handler(rev);
                handler.real_ip = Arc::new(crate::RealIp {
                    trusted: vec!["203.0.113.5".parse().unwrap()],
                    proxy_protocol,
                    header: (!proxy_protocol)
                        .then(|| http::HeaderName::from_static("x-forwarded-for")),
                    recursive: true,
                });
                let mut proxy = pingora_proxy::http_proxy(&Arc::default(), handler);
                proxy.server_options = Some(crate::http_options(h2, Default::default()));
                let app = Arc::new(crate::HttpListener {
                    app: Arc::new(crate::ProxyApp {
                        proxy: Arc::new(proxy),
                        limits: Default::default(),
                    }),
                    tls: None,
                    limits: Default::default(),
                    metrics: None,
                    proxy_protocol,
                    error_pages: None,
                });
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap();
                let port = address.port();
                let mut client = TcpStream::connect(address).await.unwrap();
                let (socket, _) = listener.accept().await.unwrap();
                let mut stream = Stream::from(socket);
                stream.set_socket_digest(SocketDigest::from_raw_fd(stream.as_raw_fd()));
                let server = tokio::spawn(async move {
                    let (_tx, rx) = tokio::sync::watch::channel(false);
                    app.process_new(Box::new(stream), &rx).await;
                });
                if proxy_protocol {
                    client
                        .write_all(b"PROXY TCP4 203.0.113.5 192.0.2.2 31234 8443\r\n")
                        .await
                        .unwrap();
                }
                let spoofed = [
                    ("x-forwarded-for", "203.0.113.5"),
                    ("x-real-ip", "203.0.113.5"),
                    ("x-forwarded-host", "spoofed"),
                    ("x-forwarded-proto", "https"),
                    ("x-forwarded-port", "443"),
                    ("x-forwarded-path", "/spoofed"),
                    ("x-forwarded-prefix", "/spoofed"),
                ];
                let peer = tokio::spawn(async move {
                    let mut serial = None;
                    for (n, path) in [(1, "/first"), (2, "/second")] {
                        let (head, _) = capture_upstream(
                            &upstream,
                            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                        let id = head.lines().find_map(|line| line.strip_prefix("kong-request-id: ")).expect("tracker");
                        let parts: Vec<_> = id.split('-').collect();
                        assert_eq!(parts.len(), 6);
                        assert_eq!(parts[0], "127.0.0.1");
                        assert_eq!(parts[1], port.to_string());
                        assert_eq!(parts[3], serial.get_or_insert_with(|| parts[3].to_owned()));
                        assert_eq!(parts[4], n.to_string());
                        for expected in [
                            "x-real-ip: 127.0.0.1".to_owned(),
                            "x-forwarded-for: 203.0.113.5, 127.0.0.1".to_owned(),
                            "x-forwarded-host: local".to_owned(),
                            "x-forwarded-proto: http".to_owned(),
                            format!("x-forwarded-port: {port}"),
                            format!("x-forwarded-path: {path}"),
                        ] {
                            assert!(head.lines().any(|line| line == expected), "{head}");
                        }
                        assert!(!head.contains("x-forwarded-prefix:"), "{head}");
                    }
                });
                if h2 {
                    let (mut sender, connection) = h2::client::handshake(client).await.unwrap();
                    let driver = tokio::spawn(connection);
                    for path in ["/first", "/second"] {
                        let mut request = http::Request::get(format!("http://local{path}"))
                            .header("content-length", "0");
                        for (name, value) in spoofed {
                            request = request.header(name, value);
                        }
                        let (response, _) = sender
                            .send_request(request.body(()).unwrap(), true)
                            .unwrap();
                        assert_eq!(response.await.unwrap().status(), 200);
                    }
                    driver.abort();
                } else {
                    let mut client = BufReader::new(client);
                    for path in ["/first", "/second"] {
                        let mut request =
                            format!("GET {path} HTTP/1.1\r\nHost: local\r\nContent-Length: 0\r\n");
                        for (name, value) in spoofed {
                            request.push_str(&format!("{name}: {value}\r\n"));
                        }
                        request.push_str("\r\n");
                        client
                            .get_mut()
                            .write_all(request.as_bytes())
                            .await
                            .unwrap();
                        let mut head = String::new();
                        while !head.ends_with("\r\n\r\n") {
                            assert_ne!(client.read_line(&mut head).await.unwrap(), 0);
                        }
                        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
                    }
                }
                peer.await.unwrap();
                server.abort();
            }
        }
    })
    .await
    .unwrap();
}
