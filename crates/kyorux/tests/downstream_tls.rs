use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use kyorux_config::Config;
use kyorux_test_support::{
    EPHEMERAL, EPHEMERAL_V6, Gateway, Listen, connect, listen_tcp, serve_command,
};
use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::ssl::{SslConnector, SslMethod, SslStream, SslVerifyMode, SslVersion};
use openssl::x509::{X509, X509NameBuilder, extension::BasicConstraints};
use serde_json::{Value, json};

const TIMEOUT: Duration = Duration::from_secs(10);
const EXACT_ID: &str = "27325b56-1c11-4f4a-a0db-d0ec96a104df";

struct Cert(X509, PKey<Private>);

impl Cert {
    fn new(name: &str, rsa: bool, issuer: Option<&Self>) -> Self {
        let key = if rsa {
            PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
        } else {
            PKey::ec_gen("prime256v1").unwrap()
        };
        let mut subject = X509NameBuilder::new().unwrap();
        subject.append_entry_by_text("CN", name).unwrap();
        let subject = subject.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_subject_name(&subject).unwrap();
        cert.set_issuer_name(issuer.map_or(&subject, |ca| ca.0.subject_name()))
            .unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        if issuer.is_none() {
            cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
                .unwrap();
        }
        cert.sign(issuer.map_or(&key, |ca| &ca.1), MessageDigest::sha256())
            .unwrap();
        Self(cert.build(), key)
    }

    fn pem(&self) -> String {
        String::from_utf8(self.0.to_pem().unwrap()).unwrap()
    }

    fn key(&self) -> String {
        String::from_utf8(self.1.private_key_to_pem_pkcs8().unwrap()).unwrap()
    }

    fn entry(&self, names: &[&str]) -> Value {
        json!({
            "cert": self.pem(),
            "key": self.key(),
            "snis": names.iter().map(|name| json!({"name": name})).collect::<Vec<_>>(),
        })
    }
}

fn tcp(addr: SocketAddr) -> TcpStream {
    connect(addr, TIMEOUT)
}

fn tls(addr: SocketAddr, name: Option<&str>, cipher: Option<&str>) -> SslStream<TcpStream> {
    let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
    connector.set_verify(SslVerifyMode::NONE);
    if let Some(cipher) = cipher {
        connector
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        connector.set_cipher_list(cipher).unwrap();
    }
    connector
        .build()
        .configure()
        .unwrap()
        .use_server_name_indication(name.is_some())
        .verify_hostname(false)
        .connect(name.unwrap_or("localhost"), tcp(addr))
        .unwrap()
}

fn request(
    mut stream: impl Read + Write,
    method: &str,
    path: &str,
    body: &str,
) -> (u16, String, String) {
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: Example.Test:8000\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    ).unwrap();
    let mut stream = BufReader::new(stream);
    let mut head = String::new();
    loop {
        let read = stream.read_line(&mut head).unwrap();
        assert_ne!(read, 0, "missing response headers");
        if head.ends_with("\r\n\r\n") {
            break;
        }
    }
    let status = head
        .split_ascii_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    let mut body = vec![0; length];
    stream.read_exact(&mut body).unwrap();
    (
        status,
        head.to_ascii_lowercase(),
        String::from_utf8(body).unwrap(),
    )
}

fn start(
    dir: &Path,
    config: &str,
    default: &Cert,
    threads: &str,
    router_flavor: &str,
) -> (Gateway, SocketAddr, SocketAddr, SocketAddr) {
    fs::write(dir.join("kong.json"), config).unwrap();
    fs::write(dir.join("default.pem"), default.pem()).unwrap();
    fs::write(dir.join("default.key"), default.key()).unwrap();
    let gateway = Gateway::start(
        serve_command(
            env!("CARGO_BIN_EXE_kyorux"),
            &[Listen::Http, Listen::Https, Listen::Admin],
        )
        .current_dir(dir)
        .args(["--config", "kong.json", "--threads", threads])
        .args(["--listen", EPHEMERAL_V6, "--listen-ssl", EPHEMERAL])
        .args(["--ssl-cert", "default.pem", "--ssl-cert-key", "default.key"])
        .args(["--admin-listen", EPHEMERAL])
        .env("KONG_ROUTER_FLAVOR", router_flavor)
        .env("KONG_KYORUX_ADMIN_ALLOWED_HOSTS", "Example.Test")
        .env_remove("SSL_CERT_FILE"),
    );
    let [http, https, admin] = ["proxy", "proxy_tls", "admin"].map(|kind| gateway.addr(kind));
    (gateway, http, https, admin)
}

fn eventually(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + TIMEOUT;
    while !condition() {
        assert!(Instant::now() < deadline, "condition timed out");
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn selects_certificates_and_reloads_them_without_rebinding() {
    let issuer = Cert::new("issuer", false, None);
    let exact = Cert::new("exact", true, Some(&issuer));
    let alternate = Cert::new("alternate", false, Some(&issuer));
    let prefix = Cert::new("prefix", false, None);
    let suffix = Cert::new("suffix", false, None);
    let default = Cert::new("default", false, None);
    let mut entry = exact.entry(&[]);
    entry["id"] = json!(EXACT_ID);
    entry["cert"] = json!(format!("{}{}", exact.pem(), issuer.pem()));
    entry["cert_alt"] = json!(format!("{}{}", alternate.pem(), issuer.pem()));
    entry["key_alt"] = json!(alternate.key());
    let config = json!({
        "_format_version": "3.0",
        "certificates": [entry, prefix.entry(&["*.example.test"]), suffix.entry(&["exact.example.*", "www.example.*", "other.*"])],
        "snis": [{"name": "exact.example.test", "certificate": {"id": EXACT_ID}}],
    });
    let parsed = Config::parse(&config.to_string()).unwrap();
    assert_eq!(
        parsed.snis()[0].id.to_string(),
        "5bd6ef17-030c-5880-bacb-d2e8cd270ca2"
    );
    let dir = tempfile::tempdir().unwrap();
    let (gateway, _, addr, admin) = start(
        dir.path(),
        &config.to_string(),
        &default,
        "2",
        "traditional_compatible",
    );
    for (name, expected) in [
        (Some("www.example.test"), &prefix),
        (Some("exact.example.org"), &suffix),
        (Some("other.org"), &suffix),
        (Some("a.b.example.test"), &default),
        (None, &default),
    ] {
        let stream = tls(addr, name, None);
        assert_eq!(stream.ssl().version2(), Some(SslVersion::TLS1_3));
        assert_eq!(
            stream.ssl().peer_certificate(),
            Some(expected.0.clone()),
            "{name:?}"
        );
    }
    let rsa = tls(
        addr,
        Some("exact.example.test"),
        Some("DHE-RSA-CHACHA20-POLY1305"),
    );
    assert_eq!(rsa.ssl().version2(), Some(SslVersion::TLS1_2));
    assert_eq!(rsa.ssl().peer_certificate(), Some(exact.0.clone()));
    assert!(
        rsa.ssl()
            .peer_cert_chain()
            .unwrap()
            .iter()
            .any(|cert| cert == issuer.0.as_ref())
    );
    let ecdsa = tls(
        addr,
        Some("exact.example.test"),
        Some("ECDHE-ECDSA-AES128-GCM-SHA256"),
    );
    assert_eq!(ecdsa.ssl().peer_certificate(), Some(alternate.0.clone()));

    let mut invalid = config.clone();
    invalid["certificates"][0]["key_alt"] = json!("redacted-test-value");
    let (status, _, body) = request(tcp(admin), "POST", "/config", &invalid.to_string());
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("certificates[0].key_alt"));
    assert!(!body.contains("redacted-test-value"));
    assert_eq!(
        tls(
            addr,
            Some("exact.example.test"),
            Some("ECDHE-ECDSA-AES128-GCM-SHA256")
        )
        .ssl()
        .peer_certificate(),
        Some(alternate.0.clone())
    );

    let next = json!({
        "_format_version": "3.0",
        "certificates": [suffix.entry(&["exact.example.test"]), prefix.entry(&["*"])],
    });
    assert_eq!(
        request(tcp(admin), "POST", "/config", &next.to_string()).0,
        201
    );
    for (name, expected) in [
        (Some("exact.example.test"), &suffix),
        (Some("unknown.test"), &prefix),
        (None, &default),
    ] {
        assert_eq!(
            tls(addr, name, None).ssl().peer_certificate(),
            Some(expected.0.clone())
        );
    }

    fs::write(
        dir.path().join("kong.json"),
        json!({"_format_version": "3.0"}).to_string(),
    )
    .unwrap();
    gateway.hup();
    eventually(|| {
        tls(addr, Some("exact.example.test"), None)
            .ssl()
            .peer_certificate()
            .as_deref()
            == Some(default.0.as_ref())
    });
}

#[test]
fn routes_by_transport_and_forwards_the_https_scheme() {
    let upstream = listen_tcp("127.0.0.1");
    let config = json!({
        "_format_version": "3.0",
        "services": [{
            "name": "echo",
            "url": format!("http://{}", upstream.local_addr().unwrap()),
            "routes": [
                {"paths": ["/https"], "protocols": ["https"]},
                {"paths": ["/redirect"], "protocols": ["https"], "https_redirect_status_code": 308},
            ],
        }],
    });
    let dir = tempfile::tempdir().unwrap();
    let (_gateway, http, https, _) = start(
        dir.path(),
        &config.to_string(),
        &Cert::new("default", false, None),
        "1",
        "traditional_compatible",
    );

    let (status, headers, body) = request(tcp(http), "GET", "/https", "");
    assert_eq!(status, 426);
    assert!(headers.contains("upgrade: tls/1.2, http/1.1\r\n"));
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["message"],
        "Please use HTTPS protocol"
    );
    let (status, headers, _) = request(tcp(http), "GET", "/redirect?key=value", "");
    assert_eq!(status, 308);
    assert!(headers.contains("location: https://example.test/redirect?key=value\r\n"));

    let echo = thread::spawn(move || {
        let (stream, _) = upstream.accept().unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        let mut stream = BufReader::new(stream);
        let mut forwarded = String::new();
        for line in stream.by_ref().lines() {
            let line = line.unwrap();
            if line.is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("x-forwarded-proto")
            {
                forwarded = value.trim().to_owned();
            }
        }
        write!(
            stream.get_mut(),
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{forwarded}",
            forwarded.len()
        )
        .unwrap();
    });
    let (status, _, body) = request(tls(https, None, None), "GET", "/https", "");
    assert_eq!(status, 200);
    assert_eq!(body, "https");
    echo.join().unwrap();
}

#[test]
fn routes_expressions_with_listener_and_tls_fields_across_reload() {
    let mut config = json!({
        "_format_version": "3.0",
        "routes": [{
            "name": "sni",
            "protocols": ["https"],
            "expression": concat!(
                r#"http.path == "/sni" && net.protocol == "https" && "#,
                r#"tls.sni == "route.test" && net.src.ip == 127.0.0.1 && net.src.port > 0 && "#,
                r#"net.dst.ip == 127.0.0.1 && net.dst.port == 8000"#,
            ),
            "plugins": [{"name": "request-termination", "config": {"status_code": 201}}],
        }],
    });
    let dir = tempfile::tempdir().unwrap();
    let (_gateway, http, https, admin) = start(
        dir.path(),
        &config.to_string(),
        &Cert::new("default", false, None),
        "1",
        "expressions",
    );
    let over_tls = |name, path| request(tls(https, name, None), "GET", path, "").0;
    assert_eq!(over_tls(Some("route.test"), "/sni"), 201);
    assert_eq!(over_tls(Some("other.test"), "/sni"), 404);
    assert_eq!(over_tls(None, "/sni"), 404);
    assert_eq!(request(tcp(http), "GET", "/sni", "").0, 404);

    config["routes"][0]["expression"] = json!(r#"http.path == "/new" && tls.sni == "route.test""#);
    assert_eq!(
        request(tcp(admin), "POST", "/config", &config.to_string()).0,
        201
    );
    assert_eq!(over_tls(Some("route.test"), "/sni"), 404);
    assert_eq!(over_tls(Some("route.test"), "/new"), 201);
}

#[test]
fn validates_certificate_pairs_references_and_sni_names() {
    let cert = Cert::new("test", false, None);
    let other = Cert::new("other", false, None);
    let cases = [
        (json!({"key": other.key()}), "key", "does not match"),
        (
            json!({"cert": "invalid PEM"}),
            "cert",
            "PEM certificate chain",
        ),
        (
            json!({"cert_alt": other.pem()}),
            "key_alt",
            "must be set together",
        ),
        (
            json!({"cert_alt": other.pem(), "key_alt": other.key()}),
            "cert_alt",
            "different key types",
        ),
        (
            json!({"snis": [{"name": "www.*.test"}]}),
            "snis[0].name",
            "leftmost or rightmost",
        ),
        (
            json!({"snis": [{"name": "*.example.*"}]}),
            "snis[0].name",
            "only one wildcard",
        ),
        (
            json!({"snis": [{"name": "127.0.0.1"}]}),
            "snis[0].name",
            "must not be an IP",
        ),
        (
            json!({"snis": [{"name": "example.test:443"}]}),
            "snis[0].name",
            "must not have a port",
        ),
        (
            json!({"snis": [{"name": "example.test", "certificate": EXACT_ID}]}),
            "snis[0].certificate",
            "does not match",
        ),
        (
            json!({"snis": [{"name": "example.test"}, {"name": "example.test"}]}),
            "snis[1].name",
            "duplicate name",
        ),
    ];
    for (overrides, field, message) in cases {
        let mut entry = cert.entry(&[]);
        entry
            .as_object_mut()
            .unwrap()
            .extend(overrides.as_object().unwrap().clone());
        let config = json!({"_format_version": "3.0", "certificates": [entry]});
        let errors = Config::parse(&config.to_string()).unwrap_err();
        assert!(
            errors.errors().iter().any(|error| {
                error.path == format!("certificates[0].{field}") && error.message.contains(message)
            }),
            "{errors}"
        );
    }
    let config = Config::parse(
        &json!({"_format_version": "3.0", "certificates": [cert.entry(&["example.test"])]})
            .to_string(),
    )
    .unwrap();
    assert_eq!(config.certificates()[0].id.get_version_num(), 4);
    assert_eq!(config.snis()[0].certificate, config.certificates()[0].id);
    assert!(!format!("{:?}", config.certificates()).contains("PRIVATE KEY"));
}

#[test]
fn stream_listener_terminates_tls_with_the_revision_certificate() {
    let cert = Cert::new("stream-cert", false, None);
    let backend = listen_tcp("127.0.0.1");
    let upstream = backend.local_addr().unwrap();
    let worker = thread::spawn(move || {
        let (mut socket, _) = backend.accept().unwrap();
        socket.set_read_timeout(Some(TIMEOUT)).unwrap();
        let mut bytes = [0; 5];
        socket.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"hello");
        socket.write_all(b"echo").unwrap();
    });
    let dir = tempfile::tempdir_in(".").unwrap();
    let config = json!({
        "_format_version": "3.0",
        "certificates": [cert.entry(&["end.example.test"])],
        "services": [{
            "protocol": "tcp", "host": upstream.ip().to_string(), "port": upstream.port(),
            "routes": [{"protocols": ["tls"], "snis": ["end.example.test"]}]
        }]
    });
    fs::write(dir.path().join("kong.json"), config.to_string()).unwrap();
    let gateway = Gateway::start(
        serve_command(env!("CARGO_BIN_EXE_kyorux"), &[Listen::Stream])
            .current_dir(dir.path())
            .args(["--config", "kong.json", "--threads", "1"])
            .args(["--stream-listen", &format!("{EPHEMERAL} ssl")]),
    );
    let address = gateway.addr("stream");
    let mut stream = tls(address, Some("end.example.test"), None);
    assert_eq!(
        stream.ssl().peer_certificate().unwrap().to_der().unwrap(),
        cert.0.to_der().unwrap()
    );
    stream.write_all(b"hello").unwrap();
    let mut reply = [0; 4];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"echo");
    worker.join().unwrap();
}

#[path = "downstream_tls/acme.rs"]
mod acme;
