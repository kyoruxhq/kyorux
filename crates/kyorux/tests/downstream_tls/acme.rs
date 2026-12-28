use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread;

use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    base64::{decode_block, encode_block},
    bn::BigNum,
    hash::MessageDigest,
    pkey::PKey,
    sha::sha256,
    sign::{Signer, Verifier},
    x509::{X509, X509Req},
};
use serde_json::{Value, json};

use super::{Cert, eventually, request, start, tcp, tls};

const HOST: &str = "example.test";
const EAB_SECRET: &[u8] = b"acme mock external binding";

#[test]
fn acme_issues_serves_renews_and_keeps_certificate_across_reload() {
    let dir = tempfile::tempdir().unwrap();
    let default = Cert::new("default", true, None);
    let account = Cert::new("account", true, None);
    let static_cert = Cert::new("static", false, None);
    let ca = kyorux_test_support::listen_tcp("127.0.0.1");
    let ca_addr = ca.local_addr().unwrap();
    let config = json!({
        "_format_version": "3.0",
        "routes": [{"name": "validation", "paths": ["/"]}],
        "keys": [{
            "kid": "account",
            "set": "acme-accounts",
            "pem": {"private_key": account.key()}
        }],
        "key_sets": [{"name": "acme-accounts"}],
        "certificates": [static_cert.entry(&["static.example.test"])],
        "plugins": [
            {"name": "acme", "config": {
                "api_uri": format!("http://{ca_addr}"),
                "account_email": "acme@example.test",
                "account_key": {"key_id": "account", "key_set": "acme-accounts"},
                "domains": [HOST, "static.example.test"],
                "cert_type": "ecc",
                "renew_threshold_days": 90,
                "eab_kid": "test-eab",
                "eab_hmac_key": encode(EAB_SECRET)
            }},
            {"name": "key-auth"}
        ]
    });
    let config = config.to_string();
    let (_gateway, http, https, admin) =
        start(dir.path(), &config, &default, "2", "traditional_compatible");
    let ca = MockCa::start(ca, http, &account);
    assert_eq!(
        tls(https, Some("static.example.test"), None)
            .ssl()
            .peer_certificate(),
        Some(static_cert.0)
    );
    assert_eq!(
        tls(https, Some("unknown.example.test"), None)
            .ssl()
            .peer_certificate(),
        Some(default.0.clone())
    );
    assert_eq!(
        tls(https, Some("EXAMPLE.TEST"), None)
            .ssl()
            .peer_certificate(),
        Some(default.0)
    );
    let first = wait_for_serial(https, 1);
    let (status, _, body) = request(tcp(admin), "GET", "/acme/certificates", "");
    assert_eq!(status, 200);
    let certificates: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(certificates["data"][0]["host"], HOST);
    assert_eq!(certificates["data"][0]["pubkey_type"], "id-ecPublicKey");
    let (status, _, detail) = request(tcp(admin), "GET", &format!("/acme/certificates/{HOST}"), "");
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&detail).unwrap()["data"],
        certificates["data"][0]
    );
    assert!(!body.contains("PRIVATE KEY"));
    assert!(!detail.contains("PRIVATE KEY"));

    let mut invalid_config: Value = serde_json::from_str(&config).unwrap();
    let key_marker = "private-key-must-not-be-echoed";
    invalid_config["keys"][0]["pem"]["private_key"] = json!(key_marker);
    let (status, _, error) = request(tcp(admin), "POST", "/config", &invalid_config.to_string());
    assert_eq!(status, 400);
    assert!(error.contains("invalid PEM private key"));
    assert!(!error.contains(key_marker));

    assert_eq!(request(tcp(admin), "PATCH", "/acme", "").0, 202);
    let renewed = wait_for_serial(https, 2);
    assert!(
        renewed
            .public_key()
            .unwrap()
            .public_eq(&first.public_key().unwrap())
    );
    let (status, _, exported) = request(tcp(admin), "GET", "/config", "");
    assert_eq!(status, 200);
    let exported: Value = serde_json::from_str(&exported).unwrap();
    let (status, _, response) = request(
        tcp(admin),
        "POST",
        "/config",
        exported["config"].as_str().unwrap(),
    );
    assert_eq!(status, 201, "{response}");
    assert_eq!(wait_for_serial(https, 2), renewed);
    let (status, _, _) = request(tcp(http), "GET", "/.well-known/acme-challenge/token-2", "");
    assert_eq!(status, 404);
    ca.stop();
}

fn wait_for_serial(addr: SocketAddr, expected: u32) -> X509 {
    let mut result = None;
    eventually(|| {
        let cert = tls(addr, Some(HOST), None)
            .ssl()
            .peer_certificate()
            .unwrap();
        let serial = cert.serial_number().to_bn().unwrap();
        if serial == BigNum::from_u32(expected).unwrap() {
            result = Some(cert);
        }
        result.is_some()
    });
    result.unwrap()
}

struct MockCa {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl MockCa {
    fn start(listener: TcpListener, proxy: SocketAddr, account: &Cert) -> Self {
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let account_key = account.1.public_key_to_pem().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let worker = thread::spawn(move || {
            let mut state = CaState {
                base,
                proxy,
                account: Cert::new("mock CA", false, None),
                account_public: account_key,
                nonce: 0,
                order: 0,
                ready: false,
                refused_nonce: false,
                cert: Vec::new(),
            };
            for conn in listener.incoming() {
                if stopping.load(Ordering::Acquire) {
                    break;
                }
                state.serve(conn.unwrap());
            }
            assert_eq!(state.order, 2);
        });
        Self {
            addr,
            stop,
            worker: Some(worker),
        }
    }

    fn stop(mut self) {
        self.signal_stop();
        self.worker.take().unwrap().join().unwrap();
    }

    fn signal_stop(&self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
    }
}

impl Drop for MockCa {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            self.signal_stop();
            let _ = worker.join();
        }
    }
}

struct CaState {
    base: String,
    proxy: SocketAddr,
    account: Cert,
    account_public: Vec<u8>,
    nonce: u64,
    order: u32,
    ready: bool,
    refused_nonce: bool,
    cert: Vec<u8>,
}

impl CaState {
    fn serve(&mut self, stream: TcpStream) {
        stream.set_read_timeout(Some(super::TIMEOUT)).unwrap();
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        stream.read_line(&mut line).unwrap();
        let mut req = line.split_whitespace();
        let method = req.next().unwrap();
        let target = req.next().unwrap();
        let mut length = 0;
        loop {
            let mut line = String::new();
            assert_ne!(stream.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            if let Some((key, value)) = line.split_once(':')
                && key.eq_ignore_ascii_case("content-length")
            {
                length = value.trim().parse().unwrap();
            }
        }
        let mut body = vec![0; length];
        stream.read_exact(&mut body).unwrap();
        let payload = if method == "POST" {
            self.verify(target, &body)
        } else {
            Value::Null
        };
        let (code, location, content_type, body) = self.respond(target, payload);
        self.nonce += 1;
        let conn = stream.get_mut();
        write!(conn, "HTTP/1.1 {code}\r\nReplay-Nonce: nonce-{}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
            self.nonce, body.len()).unwrap();
        if let Some(location) = location {
            write!(conn, "Location: {}{location}\r\n", self.base).unwrap();
        }
        conn.write_all(b"\r\n").unwrap();
        conn.write_all(&body).unwrap();
    }

    fn verify(&self, path: &str, body: &[u8]) -> Value {
        let jws: Value = serde_json::from_slice(body).unwrap();
        let protected = jws["protected"].as_str().unwrap();
        let payload = jws["payload"].as_str().unwrap();
        let header: Value = serde_json::from_slice(&decode(protected)).unwrap();
        assert_eq!(header["nonce"], format!("nonce-{}", self.nonce));
        assert_eq!(header["url"], format!("{}{path}", self.base));
        assert_eq!(header["alg"], "RS256");
        let account = PKey::public_key_from_pem(&self.account_public).unwrap();
        let mut verifier = Verifier::new(MessageDigest::sha256(), &account).unwrap();
        verifier
            .update(format!("{protected}.{payload}").as_bytes())
            .unwrap();
        assert!(
            verifier
                .verify(&decode(jws["signature"].as_str().unwrap()))
                .unwrap()
        );
        if path == "/account" {
            assert_eq!(header["jwk"], self.public_jwk());
        } else {
            assert_eq!(header["kid"], format!("{}/account/1", self.base));
        }
        if payload.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&decode(payload)).unwrap()
        }
    }

    fn respond(
        &mut self,
        path: &str,
        payload: Value,
    ) -> (&'static str, Option<&'static str>, &'static str, Vec<u8>) {
        let json = "application/json";
        let (status, location, value) = match path {
            "/directory" => (
                "200 OK",
                None,
                json!({
                    "newNonce": format!("{}/nonce", self.base),
                    "newAccount": format!("{}/account", self.base),
                    "newOrder": format!("{}/new-order", self.base),
                    "meta": {"externalAccountRequired": true}
                }),
            ),
            "/nonce" => ("204 No Content", None, Value::Null),
            "/account" => {
                self.verify_binding(&payload);
                (
                    "201 Created",
                    Some("/account/1"),
                    json!({"status": "valid"}),
                )
            }
            "/new-order" if !self.refused_nonce => {
                self.refused_nonce = true;
                return (
                    "400 Bad Request",
                    None,
                    "application/problem+json",
                    br#"{"type":"urn:ietf:params:acme:error:badNonce"}"#.to_vec(),
                );
            }
            "/new-order" => {
                assert_eq!(
                    payload["identifiers"],
                    json!([{"type": "dns", "value": HOST}])
                );
                self.order += 1;
                self.ready = false;
                ("201 Created", Some("/order"), self.order_state("pending"))
            }
            "/authorization" => (
                "200 OK",
                None,
                json!({
                    "status": "pending", "challenges": [{
                        "type": "http-01", "status": "pending",
                        "token": format!("token-{}", self.order),
                        "url": format!("{}/challenge", self.base)
                    }]
                }),
            ),
            "/challenge" => {
                assert_eq!(payload, json!({}));
                let token = format!("token-{}", self.order);
                let (status, _, body) = request(
                    tcp(self.proxy),
                    "GET",
                    &format!("/.well-known/acme-challenge/{token}"),
                    "",
                );
                let thumbprint = encode(&sha256(self.public_jwk().to_string().as_bytes()));
                assert_eq!((status, body), (200, format!("{token}.{thumbprint}\n")));
                self.ready = true;
                ("200 OK", None, json!({"status": "valid"}))
            }
            "/order" => {
                assert!(payload.is_null());
                (
                    "200 OK",
                    None,
                    self.order_state(if self.ready { "ready" } else { "pending" }),
                )
            }
            "/finalize" => {
                assert!(self.ready);
                self.cert = self.sign(&decode(payload["csr"].as_str().unwrap()));
                ("200 OK", None, self.order_state("valid"))
            }
            "/certificate" => {
                return (
                    "200 OK",
                    None,
                    "application/pem-certificate-chain",
                    self.cert.clone(),
                );
            }
            _ => panic!("unexpected CA resource {path}"),
        };
        let body = if value.is_null() {
            Vec::new()
        } else {
            value.to_string().into_bytes()
        };
        (status, location, json, body)
    }

    fn order_state(&self, status: &str) -> Value {
        json!({
            "status": status, "authorizations": [format!("{}/authorization", self.base)],
            "finalize": format!("{}/finalize", self.base),
            "certificate": format!("{}/certificate", self.base)
        })
    }

    fn public_jwk(&self) -> Value {
        let key = PKey::public_key_from_pem(&self.account_public)
            .unwrap()
            .rsa()
            .unwrap();
        json!({"e": encode(&key.e().to_vec()), "kty": "RSA", "n": encode(&key.n().to_vec())})
    }

    fn verify_binding(&self, payload: &Value) {
        assert_eq!(payload["contact"], json!(["mailto:acme@example.test"]));
        assert_eq!(payload["termsOfServiceAgreed"], true);
        let binding = &payload["externalAccountBinding"];
        let protected = binding["protected"].as_str().unwrap();
        let body = binding["payload"].as_str().unwrap();
        let header: Value = serde_json::from_slice(&decode(protected)).unwrap();
        assert_eq!(
            header,
            json!({"alg": "HS256", "kid": "test-eab", "url": format!("{}/account", self.base)})
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&decode(body)).unwrap(),
            self.public_jwk()
        );
        let hmac = PKey::hmac(EAB_SECRET).unwrap();
        let mut signer = Signer::new(MessageDigest::sha256(), &hmac).unwrap();
        signer
            .update(format!("{protected}.{body}").as_bytes())
            .unwrap();
        assert_eq!(
            signer.sign_to_vec().unwrap(),
            decode(binding["signature"].as_str().unwrap())
        );
    }

    fn sign(&self, csr: &[u8]) -> Vec<u8> {
        let csr = X509Req::from_der(csr).unwrap();
        let key = csr.public_key().unwrap();
        assert!(csr.verify(&key).unwrap());
        assert_eq!(key.id(), openssl::pkey::Id::EC);
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        let serial = Asn1Integer::from_bn(&BigNum::from_u32(self.order).unwrap()).unwrap();
        cert.set_serial_number(&serial).unwrap();
        cert.set_subject_name(csr.subject_name()).unwrap();
        cert.set_issuer_name(self.account.0.subject_name()).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        for ext in csr.extensions().unwrap() {
            cert.append_extension(ext).unwrap();
        }
        cert.sign(&self.account.1, MessageDigest::sha256()).unwrap();
        let mut chain = cert.build().to_pem().unwrap();
        chain.extend(self.account.pem().into_bytes());
        chain
    }
}

fn encode(bytes: &[u8]) -> String {
    encode_block(bytes)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}

fn decode(input: &str) -> Vec<u8> {
    let mut input = input.replace('-', "+").replace('_', "/");
    while !input.len().is_multiple_of(4) {
        input.push('=');
    }
    decode_block(&input).unwrap()
}
