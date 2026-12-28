use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use kyorux_test_support::{EPHEMERAL, Gateway, Listen, connect, listen_tcp, serve_command};
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{NameType, SslAcceptor, SslMethod, SslVerifyMode};
use openssl::x509::{
    X509, X509NameBuilder,
    extension::{BasicConstraints, SubjectAlternativeName},
};
use serde_json::{Value, json};

const TIMEOUT: Duration = Duration::from_secs(10);
type Cert = (X509, PKey<Private>);

fn certificate(name: &str, serial: u32, issuer: Option<&Cert>, ca: bool) -> Cert {
    let key = PKey::ec_gen("prime256v1").unwrap();
    let mut subject = X509NameBuilder::new().unwrap();
    subject.append_entry_by_text("CN", name).unwrap();
    let subject = subject.build();
    let mut cert = X509::builder().unwrap();
    cert.set_subject_name(&subject).unwrap();
    cert.set_issuer_name(issuer.map_or(&subject, |(cert, _)| cert.subject_name()))
        .unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_version(2).unwrap();
    let serial = BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap();
    cert.set_serial_number(&serial).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    if ca {
        cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
    } else {
        let names = SubjectAlternativeName::new()
            .dns(name)
            .dns("valid-name.owner.test")
            .dns("also_valid.owner.test")
            .build(&cert.x509v3_context(issuer.map(|(cert, _)| cert.as_ref()), None))
            .unwrap();
        cert.append_extension(names).unwrap();
    }
    cert.sign(issuer.map_or(&key, |(_, key)| key), MessageDigest::sha256())
        .unwrap();
    (cert.build(), key)
}

struct Upstream {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    requests: Arc<AtomicUsize>,
    thread: Option<JoinHandle<()>>,
}

impl Upstream {
    fn new(cert: &Cert, intermediate: Option<&X509>) -> Self {
        Self::with_client_ca(cert, intermediate, None)
    }

    fn with_client_ca(
        (cert, key): &Cert,
        intermediate: Option<&X509>,
        client_ca: Option<&X509>,
    ) -> Self {
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
        acceptor.set_certificate(cert).unwrap();
        acceptor.set_private_key(key).unwrap();
        if let Some(intermediate) = intermediate {
            acceptor.add_extra_chain_cert(intermediate.clone()).unwrap();
        }
        if let Some(client_ca) = client_ca {
            acceptor
                .cert_store_mut()
                .add_cert(client_ca.clone())
                .unwrap();
            acceptor.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
        }
        let acceptor = Arc::new(acceptor.build());
        // Like Kong, the gateway prefers the IPv4 entry for localhost.
        let listener = listen_tcp("127.0.0.1");
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(AtomicUsize::new(0));
        let received = requests.clone();
        let stopped = stop.clone();
        let thread = thread::spawn(move || {
            for (id, stream) in listener.incoming().enumerate() {
                if stopped.load(Ordering::Relaxed) {
                    break;
                }
                let acceptor = acceptor.clone();
                let received = received.clone();
                thread::spawn(move || {
                    let stream = stream.unwrap();
                    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
                    stream.set_write_timeout(Some(TIMEOUT)).unwrap();
                    let Ok(stream) = acceptor.accept(stream) else {
                        return;
                    };
                    let sni = stream
                        .ssl()
                        .servername(NameType::HOST_NAME)
                        .unwrap_or("")
                        .to_owned();
                    let mut stream = BufReader::new(stream);
                    loop {
                        let mut host = String::new();
                        for line in stream.by_ref().lines() {
                            let Ok(line) = line else { return };
                            if line.is_empty() {
                                break;
                            }
                            if let Some((name, value)) = line.split_once(':')
                                && name.eq_ignore_ascii_case("host")
                            {
                                host = value.trim().to_owned();
                            }
                        }
                        if host.is_empty() {
                            return;
                        }
                        received.fetch_add(1, Ordering::SeqCst);
                        let body = format!("{id} {sni} {host}");
                        if write!(
                            stream.get_mut(),
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                        .is_err()
                        {
                            return;
                        }
                    }
                });
            }
        });
        Self {
            addr,
            stop,
            requests,
            thread: Some(thread),
        }
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect_timeout(&self.addr, TIMEOUT);
        self.thread.take().unwrap().join().unwrap();
    }
}

#[test]
fn outbound_tls_policy_controls_the_handshake() {
    let cert = certificate("localhost", 1, None, false);
    let upstream = Upstream::new(&cert, None);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kong.yml");
    fs::write(&path, format!("_format_version: '3.0'\nservices:\n  - url: https://localhost:{}\n    routes: [{{paths: [/]}}]\n", upstream.addr.port())).unwrap();
    for (protocol, ciphers, command, status) in [
        ("TLSv1.2", "ECDHE-ECDSA-AES128-GCM-SHA256", "", 200),
        ("TLSv1.2", "ECDHE-RSA-AES128-GCM-SHA256", "", 502),
        (
            "TLSv1.3",
            "DEFAULT",
            "Ciphersuites TLS_AES_128_GCM_SHA256",
            200,
        ),
        (
            "TLSv1.2",
            "DEFAULT",
            "CipherString ECDHE-RSA-AES128-GCM-SHA256",
            502,
        ),
    ] {
        let mut cmd = serve_command(env!("CARGO_BIN_EXE_kyorux"), &[Listen::Http]);
        cmd.args(["--listen", EPHEMERAL, "--threads", "1", "--config"])
            .arg(&path)
            .env("KONG_NGINX_PROXY_PROXY_SSL_PROTOCOLS", protocol)
            .env("KONG_NGINX_PROXY_PROXY_SSL_CIPHERS", ciphers);
        if !command.is_empty() {
            cmd.env("KONG_NGINX_PROXY_PROXY_SSL_CONF_COMMAND", command);
        }
        let gateway = Gateway::start(&mut cmd);
        request(gateway.addr("proxy"), "/", "client.test", status);
    }
}

fn start_gateway(
    dir: &Path,
    config: &str,
    roots: Option<&Path>,
    threads: &str,
) -> (Gateway, SocketAddr) {
    let path = dir.join("kong.yml");
    fs::write(&path, config).unwrap();
    let mut command = serve_command(env!("CARGO_BIN_EXE_kyorux"), &[Listen::Http]);
    command
        .args(["--listen", EPHEMERAL, "--threads", threads, "--config"])
        .arg(path);
    if let Some(roots) = roots {
        command.env("SSL_CERT_FILE", roots);
    }
    let gateway = Gateway::start(&mut command);
    let addr = gateway.addr("proxy");
    (gateway, addr)
}

fn request(addr: SocketAddr, path: &str, host: &str, code: u16) -> String {
    let mut stream = connect(addr, TIMEOUT);
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = String::new();
    stream
        .read_to_string(&mut raw)
        .unwrap_or_else(|error| panic!("reading {path} from {addr}: {error}"));
    let (headers, body) = raw.split_once("\r\n\r\n").unwrap();
    assert_eq!(
        headers.split_ascii_whitespace().nth(1),
        Some(code.to_string().as_str()),
        "{path}: {raw}"
    );
    body.to_owned()
}

#[test]
#[cfg(target_os = "linux")]
fn each_worker_reuses_its_own_upstream_tls_connection() {
    let cert = certificate("localhost", 1, None, false);
    let upstream = Upstream::new(&cert, None);
    let dir = tempfile::tempdir().unwrap();
    let config = format!(
        r#"
_format_version: '3.0'
services:
  - name: shared
    url: https://localhost:{}
    routes:
      - paths: [/]
"#,
        upstream.addr.port()
    );
    let (_gateway, proxy) = start_gateway(dir.path(), &config, None, "2");

    // The upstream echoes its connection ID. Fresh clients sample both
    // reuseport sockets, with only one request in flight at a time.
    let connections: std::collections::HashSet<_> = (0..64)
        .map(|_| request(proxy, "/", "client.test", 200))
        .collect();
    assert_eq!(connections.len(), 2, "{connections:?}");
}

#[test]
fn https_uses_service_or_preserved_host_and_separates_verification() {
    let cert = certificate("localhost", 1, None, false);
    let upstream = Upstream::new(&cert, None);
    let port = upstream.addr.port();
    let dir = tempfile::tempdir().unwrap();
    let (_gateway, proxy) = start_gateway(
        dir.path(),
        &format!(
            r#"
_format_version: '3.0'
services:
  - name: default
    url: https://localhost:{port}
    routes:
      - paths: [/default]
      - paths: [/preserve]
        preserve_host: true
  - name: verified
    url: https://localhost:{port}
    tls_verify: true
    routes:
      - paths: [/verify]
"#
        ),
        None,
        "1",
    );

    let default = request(proxy, "/default", "client.test", 200);
    assert!(
        default.ends_with(&format!(" localhost localhost:{port}")),
        "{default}"
    );
    assert_eq!(request(proxy, "/default", "client.test", 200), default);
    let preserved = request(proxy, "/preserve", "preserved.test:8080", 200);
    assert!(
        preserved.ends_with(" preserved.test preserved.test:8080"),
        "{preserved}"
    );
    request(proxy, "/verify", "client.test", 502);
    assert_eq!(upstream.requests.load(Ordering::SeqCst), 3);
}

#[test]
fn https_verification_checks_name_and_separates_depth_limits() {
    let root = certificate("test root", 1, None, true);
    let intermediate = certificate("test intermediate", 2, Some(&root), true);
    let leaf = certificate("localhost", 3, Some(&intermediate), false);
    let upstream = Upstream::new(&leaf, Some(&intermediate.0));
    let port = upstream.addr.port();
    let dir = tempfile::tempdir().unwrap();
    let roots = dir.path().join("roots.pem");
    fs::write(&roots, root.0.to_pem().unwrap()).unwrap();
    let (_gateway, proxy) = start_gateway(
        dir.path(),
        &format!(
            r#"
_format_version: '3.0'
services:
  - name: sufficient-depth
    url: https://localhost:{port}
    tls_verify: true
    tls_verify_depth: 1
    routes:
      - paths: [/allowed]
      - paths: [/wrong-name]
        preserve_host: true
  - name: insufficient-depth
    url: https://localhost:{port}
    tls_verify: true
    tls_verify_depth: 0
    routes:
      - paths: [/denied]
"#
        ),
        Some(&roots),
        "1",
    );

    request(proxy, "/allowed", "client.test", 200);
    request(proxy, "/denied", "client.test", 502);
    request(proxy, "/wrong-name", "wrong.test", 502);
    request(proxy, "/wrong-name", "valid-name.owner.test", 200);
    request(proxy, "/wrong-name", "valid_name.owner.test", 502);
    request(proxy, "/wrong-name", "also_valid.owner.test", 200);
    assert_eq!(upstream.requests.load(Ordering::SeqCst), 3);
}

const CA_ID: &str = "10000000-0000-4000-8000-000000000001";
const OTHER_CA_ID: &str = "10000000-0000-4000-8000-000000000002";
const CLIENT_ID: &str = "10000000-0000-4000-8000-000000000003";
const OTHER_CLIENT_ID: &str = "10000000-0000-4000-8000-000000000004";

fn pem(cert: &Cert) -> String {
    String::from_utf8(cert.0.to_pem().unwrap()).unwrap()
}

fn client_entry(id: &str, cert: &Cert) -> Value {
    json!({
        "id": id, "cert": pem(cert),
        "key": String::from_utf8(cert.1.private_key_to_pem_pkcs8().unwrap()).unwrap()
    })
}

fn admin_config(addr: SocketAddr, config: &Value, status: u16) -> String {
    let body = config.to_string();
    let mut stream = connect(addr, TIMEOUT);
    write!(stream, "POST /config HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    assert_eq!(
        raw.split_ascii_whitespace().nth(1),
        Some(status.to_string().as_str()),
        "{raw}"
    );
    raw
}

#[test]
fn service_ca_list_replaces_system_roots_and_isolates_connections_across_revisions() {
    let ca = certificate("root", 1, None, true);
    let other = certificate("another root", 1, None, true);
    let leaf = certificate("localhost", 2, Some(&ca), false);
    let upstream = Upstream::new(&leaf, None);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kong.json");
    let roots = dir.path().join("roots.pem");
    fs::write(&roots, pem(&ca)).unwrap();
    let mut config = json!({
        "_format_version": "3.0",
        "ca_certificates": [
            {"id": CA_ID, "cert": pem(&ca)},
            {"id": OTHER_CA_ID, "cert": pem(&other)}
        ],
        "services": [
            {"name": "trusted", "host": upstream.addr.ip().to_string(), "protocol": "https", "port": upstream.addr.port(),
             "tls_verify": true, "ca_certificates": [CA_ID], "routes": [{"paths": ["/trusted"], "preserve_host": true}]},
            {"name": "wrong", "host": upstream.addr.ip().to_string(), "protocol": "https", "port": upstream.addr.port(),
             "tls_verify": true, "ca_certificates": [OTHER_CA_ID], "routes": [{"paths": ["/wrong"], "preserve_host": true}]},
            {"name": "empty", "host": upstream.addr.ip().to_string(), "protocol": "https", "port": upstream.addr.port(),
             "tls_verify": true, "ca_certificates": [], "routes": [{"paths": ["/empty"], "preserve_host": true}]},
            {"name": "default", "host": upstream.addr.ip().to_string(), "protocol": "https", "port": upstream.addr.port(),
             "tls_verify": true, "routes": [{"paths": ["/default"], "preserve_host": true}]},
            {"name": "unverified", "host": upstream.addr.ip().to_string(), "protocol": "https", "port": upstream.addr.port(),
             "tls_verify": false, "ca_certificates": [], "routes": [{"paths": ["/unverified"], "preserve_host": true}]}
        ]
    });
    fs::write(&path, config.to_string()).unwrap();
    let gateway = Gateway::start(
        serve_command(env!("CARGO_BIN_EXE_kyorux"), &[Listen::Http, Listen::Admin])
            .args([
                "--listen",
                EPHEMERAL,
                "--admin-listen",
                EPHEMERAL,
                "--threads",
                "1",
                "--config",
            ])
            .arg(&path)
            .env("SSL_CERT_FILE", &roots),
    );
    let proxy = gateway.addr("proxy");
    let admin = gateway.addr("admin");
    // The exported declarative config keeps both the populated and empty
    // list, while the unset service still has a null CA list.
    let mut admin_stream = connect(admin, TIMEOUT);
    write!(
        admin_stream,
        "GET /config HTTP/1.1\r\nHost: {admin}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = String::new();
    admin_stream.read_to_string(&mut raw).unwrap();
    let (headers, body) = raw.split_once("\r\n\r\n").unwrap();
    assert_eq!(headers.split_ascii_whitespace().nth(1), Some("200"));
    let export: Value = serde_json::from_str(body).unwrap();
    let restored = kyorux_config::Config::parse(export["config"].as_str().unwrap()).unwrap();
    let ca_list = |name| {
        restored
            .services()
            .iter()
            .find(|service| service.name.as_deref() == Some(name))
            .unwrap()
            .ca_certificates
            .as_deref()
    };
    assert_eq!(ca_list("trusted").unwrap()[0].to_string(), CA_ID);
    assert_eq!(ca_list("empty"), Some([].as_slice()));
    assert_eq!(ca_list("default"), None);
    let before = request(proxy, "/trusted", "localhost", 200);
    assert_eq!(request(proxy, "/trusted", "localhost", 200), before);
    request(proxy, "/wrong", "localhost", 502);
    request(proxy, "/empty", "localhost", 502);
    assert_ne!(request(proxy, "/default", "localhost", 200), before);
    assert_ne!(request(proxy, "/unverified", "localhost", 200), before);

    // Replacing a certificate under the same entity ID must invalidate the
    // old live pool even if the rest of the service is byte-identical.
    config["ca_certificates"] = json!([{"id": CA_ID, "cert": pem(&other)}]);
    config["services"][1]["ca_certificates"] = json!([CA_ID]);
    admin_config(admin, &config, 201);
    request(proxy, "/trusted", "localhost", 502);
    config["ca_certificates"][0]["cert"] = json!(pem(&ca));
    admin_config(admin, &config, 201);
    assert_ne!(request(proxy, "/trusted", "localhost", 200), before);

    // A missing reference rejects the candidate and preserves the live revision.
    config["services"][0]["ca_certificates"] = json!([OTHER_CA_ID]);
    assert!(admin_config(admin, &config, 400).contains("ca_certificates"));
    request(proxy, "/trusted", "localhost", 200);
}

#[test]
fn mutual_tls_service_upstream_and_node_identity_precedence_and_rotation() {
    let server_ca = certificate("server root", 1, None, true);
    let leaf = certificate("localhost", 2, Some(&server_ca), false);
    let client_ca = certificate("client root", 3, None, true);
    let unrelated = certificate("unrelated root", 3, None, true);
    let good = certificate("client", 4, Some(&client_ca), false);
    let bad = certificate("client", 4, Some(&unrelated), false);
    let upstream = Upstream::with_client_ca(&leaf, None, Some(&client_ca.0));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kong.json");
    let mut config = json!({
        "_format_version": "3.0",
        "ca_certificates": [{"id": CA_ID, "cert": pem(&server_ca)}],
        "certificates": [client_entry(CLIENT_ID, &good), client_entry(OTHER_CLIENT_ID, &bad)],
        "upstreams": [
            {"name": "pool.test", "client_certificate": {"id": CLIENT_ID},
             "host_header": "localhost", "targets": [{"target": upstream.addr.to_string()}]},
            {"name": "wrong.test", "client_certificate": {"id": OTHER_CLIENT_ID},
             "host_header": "localhost", "targets": [{"target": upstream.addr.to_string()}]}
        ],
        "services": [
            {"name": "fallback", "host": "pool.test", "protocol": "https", "port": 443,
             "tls_verify": true, "ca_certificates": [CA_ID], "routes": [{"paths": ["/fallback"]}]},
            {"name": "override", "host": "pool.test", "protocol": "https", "port": 443,
             "tls_verify": true, "ca_certificates": [CA_ID], "client_certificate": {"id": OTHER_CLIENT_ID},
             "routes": [{"paths": ["/override"]}]},
            {"name": "correct", "host": "wrong.test", "protocol": "https", "port": 443,
             "tls_verify": true, "ca_certificates": [CA_ID], "client_certificate": {"id": CLIENT_ID},
             "routes": [{"paths": ["/correct"]}]},
            {"name": "node", "host": upstream.addr.ip().to_string(), "protocol": "https", "port": upstream.addr.port(),
             "tls_verify": true, "ca_certificates": [CA_ID], "routes": [{"paths": ["/node"], "preserve_host": true}]}
        ]
    });
    fs::write(&path, config.to_string()).unwrap();
    let cert_path = dir.path().join("client.pem");
    let key_path = dir.path().join("client.key");
    fs::write(&cert_path, pem(&good)).unwrap();
    fs::write(&key_path, good.1.private_key_to_pem_pkcs8().unwrap()).unwrap();
    let gateway = Gateway::start(
        serve_command(env!("CARGO_BIN_EXE_kyorux"), &[Listen::Http, Listen::Admin])
            .args([
                "--listen",
                EPHEMERAL,
                "--admin-listen",
                EPHEMERAL,
                "--threads",
                "1",
                "--config",
            ])
            .arg(&path)
            .env("KONG_CLIENT_SSL", "on")
            .env("KONG_CLIENT_SSL_CERT", &cert_path)
            .env("KONG_CLIENT_SSL_CERT_KEY", &key_path),
    );
    let proxy = gateway.addr("proxy");
    let admin = gateway.addr("admin");
    let before = request(proxy, "/fallback", "localhost", 200);
    assert_eq!(request(proxy, "/fallback", "localhost", 200), before);
    request(proxy, "/override", "localhost", 502);
    request(proxy, "/correct", "localhost", 200);
    request(proxy, "/node", "localhost", 200);

    // The replacement has the same serial number but a different issuer/key.
    config["certificates"][0] = client_entry(CLIENT_ID, &bad);
    admin_config(admin, &config, 201);
    request(proxy, "/fallback", "localhost", 502);
    request(proxy, "/correct", "localhost", 502);
    request(proxy, "/node", "localhost", 200);
}

#[test]
fn tcp_route_establishes_verified_mutual_tls_to_a_tls_service() {
    let ca = certificate("stream root", 1, None, true);
    let server = certificate("localhost", 2, Some(&ca), false);
    let client = certificate("stream client", 3, Some(&ca), false);
    let upstream = Upstream::with_client_ca(&server, None, Some(&ca.0));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kong.json");
    let mut config = json!({
        "_format_version": "3.0",
        "ca_certificates": [{"id": CA_ID, "cert": pem(&ca)}],
        "certificates": [client_entry(CLIENT_ID, &client)],
        "upstreams": [{"name": "stream.test", "host_header": "localhost", "targets": [{"target": upstream.addr.to_string()}]}],
        "services": [{
            "protocol": "tls", "host": "stream.test", "port": upstream.addr.port(),
            "tls_verify": true, "ca_certificates": [CA_ID], "client_certificate": {"id": CLIENT_ID},
            "routes": [{"protocols": ["tcp"], "sources": [{"ip": "127.0.0.1"}]}]
        }]
    });
    fs::write(&path, config.to_string()).unwrap();
    let gateway = Gateway::start(
        serve_command(
            env!("CARGO_BIN_EXE_kyorux"),
            &[Listen::Stream, Listen::Admin],
        )
        .args([
            "--admin-listen",
            EPHEMERAL,
            "--stream-listen",
            EPHEMERAL,
            "--threads",
            "1",
            "--config",
        ])
        .arg(path),
    );
    let stream = gateway.addr("stream");
    let send = || {
        let mut client = connect(stream, TIMEOUT);
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        BufReader::new(client)
    };
    let mut accepted = String::new();
    send().read_line(&mut accepted).unwrap();
    assert!(accepted.starts_with("HTTP/1.1 200"), "{accepted}");

    config["services"][0]["ca_certificates"] = json!([]);
    admin_config(gateway.addr("admin"), &config, 201);
    let mut rejected = String::new();
    assert!(matches!(send().read_line(&mut rejected), Ok(0) | Err(_)));
    assert!(rejected.is_empty());
    assert_eq!(upstream.requests.load(Ordering::SeqCst), 1);
}
