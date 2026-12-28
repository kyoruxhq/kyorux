use bytes::Bytes;
use http::Request;
use kyorux_pdk::client::{ClientConfig, ClientError, HttpClient};
use kyorux_test_support::listen_tcp_async;
use openssl::{
    asn1::Asn1Time,
    hash::MessageDigest,
    pkey::PKey,
    ssl::{Ssl, SslAcceptor, SslMethod},
    x509::{X509, X509NameBuilder, extension::SubjectAlternativeName},
};
use std::{pin::Pin, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader},
    sync::oneshot,
    time::timeout,
};
use tokio_openssl::SslStream;

async fn head<T: AsyncRead + Unpin>(stream: &mut BufReader<T>) -> String {
    let mut headers = String::new();
    while !headers.ends_with("\r\n\r\n") {
        assert!(stream.read_line(&mut headers).await.unwrap() > 0);
    }
    headers
}
fn get(uri: &str) -> Request<Bytes> {
    Request::get(uri).body(Bytes::new()).unwrap()
}

#[tokio::test]
async fn pool_reuses_one_connection_then_closes_it_and_limits_responses() {
    let listener = listen_tcp_async("127.0.0.1");
    let uri = format!("http://{}/path?key=value", listener.local_addr().unwrap());
    let client = HttpClient::new(ClientConfig {
        keepalive: Duration::from_millis(200),
        max_response_bytes: 2,
        ..Default::default()
    })
    .unwrap();
    let (closed, wait_closed) = oneshot::channel();
    let peer = tokio::spawn(async move {
        let mut reader = BufReader::new(listener.accept().await.unwrap().0);
        for _ in 0..2 {
            assert!(
                head(&mut reader)
                    .await
                    .starts_with("GET /path?key=value HTTP/1.1")
            );
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        }
        assert_eq!(reader.read(&mut [0]).await.unwrap(), 0);
        closed.send(()).unwrap();
        let mut next = BufReader::new(listener.accept().await.unwrap().0);
        head(&mut next).await;
        next.get_mut()
            .write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
    });
    for _ in 0..2 {
        assert_eq!(
            client.clone().request(get(&uri)).await.unwrap().body(),
            "ok"
        );
    }
    timeout(Duration::from_secs(5), wait_closed)
        .await
        .expect("idle connection did not expire")
        .unwrap();
    assert!(matches!(
        client.request(get(&uri)).await,
        Err(ClientError::TooLarge)
    ));
    peer.await.unwrap();
}

#[tokio::test]
async fn deadline_includes_permit_wait_and_stalled_body() {
    let listener = listen_tcp_async("127.0.0.1");
    let uri = format!("http://{}/", listener.local_addr().unwrap());
    let client = HttpClient::new(ClientConfig {
        timeout: Duration::from_millis(180),
        max_concurrency: 1,
        ..Default::default()
    })
    .unwrap();
    let peer = tokio::spawn(async move {
        let mut reader = BufReader::new(listener.accept().await.unwrap().0);
        head(&mut reader).await;
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nx")
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_millis(70), listener.accept())
                .await
                .is_err()
        );
        tokio::time::sleep(Duration::from_millis(230)).await;
    });
    let (a, b) = tokio::join!(client.request(get(&uri)), client.request(get(&uri)));
    assert!(matches!(a, Err(ClientError::Timeout)) && matches!(b, Err(ClientError::Timeout)));
    peer.await.unwrap();
}

#[tokio::test]
async fn untrusted_tls_fails_until_the_configured_ca_verifies_the_ip() {
    let key = PKey::ec_gen("prime256v1").unwrap();
    let mut subject = X509NameBuilder::new().unwrap();
    subject.append_entry_by_text("CN", "test").unwrap();
    let name = subject.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    cert.append_extension(
        SubjectAlternativeName::new()
            .ip("127.0.0.1")
            .build(&cert.x509v3_context(None, None))
            .unwrap(),
    )
    .unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    let cert = cert.build();
    let ca = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(ca.path(), cert.to_pem().unwrap()).unwrap();
    let mut tls = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    tls.set_certificate(&cert).unwrap();
    tls.set_private_key(&key).unwrap();
    let tls = tls.build();
    let listener = listen_tcp_async("127.0.0.1");
    let uri = format!("https://{}/", listener.local_addr().unwrap());
    let peer = tokio::spawn(async move {
        for _ in 0..2 {
            let mut socket = SslStream::new(
                Ssl::new(tls.context()).unwrap(),
                listener.accept().await.unwrap().0,
            )
            .unwrap();
            if Pin::new(&mut socket).accept().await.is_ok() {
                let mut reader = BufReader::new(socket);
                head(&mut reader).await;
                reader
                    .get_mut()
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await
                    .unwrap();
            }
        }
    });
    let default = HttpClient::new(Default::default()).unwrap();
    assert!(matches!(
        default.request(get(&uri)).await,
        Err(ClientError::Tls)
    ));
    let trusted = HttpClient::new(ClientConfig {
        ca_file: Some(ca.path().into()),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(trusted.request(get(&uri)).await.unwrap().body(), "ok");
    peer.await.unwrap();
}

#[tokio::test]
async fn provider_proxy_uses_absolute_form_and_tunnels_https() {
    let listener = listen_tcp_async("127.0.0.1");
    let proxy = listener.local_addr().unwrap().to_string().parse().unwrap();
    let peer = tokio::spawn(async move {
        let mut reader = BufReader::new(listener.accept().await.unwrap().0);
        let request = head(&mut reader).await;
        assert!(request.starts_with("GET http://idp.test/keys HTTP/1.1"));
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
        let mut reader = BufReader::new(listener.accept().await.unwrap().0);
        assert!(
            head(&mut reader)
                .await
                .starts_with("CONNECT idp.test:443 HTTP/1.1")
        );
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            .await
            .unwrap();
    });
    let client = HttpClient::new(Default::default()).unwrap();
    assert_eq!(
        client
            .request_idempotent(get("http://idp.test/keys"), Some(&proxy))
            .await
            .unwrap()
            .body(),
        "ok"
    );
    assert!(matches!(
        client
            .request_idempotent(get("https://idp.test/keys"), Some(&proxy))
            .await,
        Err(ClientError::Connect)
    ));
    peer.await.unwrap();
}

#[tokio::test]
async fn provider_retries_once_when_a_reused_connection_is_reset() {
    let listener = listen_tcp_async("127.0.0.1");
    let uri = format!("http://{}/", listener.local_addr().unwrap());
    let peer = tokio::spawn(async move {
        let mut reader = BufReader::new(listener.accept().await.unwrap().0);
        head(&mut reader).await;
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
        // Like an idle-timeout proxy: answer the next request with a reset.
        head(&mut reader).await;
        reader.get_ref().set_zero_linger().unwrap();
        drop(reader);
        let mut reader = BufReader::new(listener.accept().await.unwrap().0);
        head(&mut reader).await;
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
    });
    let client = HttpClient::new(Default::default()).unwrap();
    for _ in 0..2 {
        let response = client.request_idempotent(get(&uri), None).await;
        assert_eq!(response.unwrap().body(), "ok");
    }
    peer.await.unwrap();
}

#[tokio::test]
async fn provider_retries_stale_reuse_once_and_limits_header_lines() {
    let listener = listen_tcp_async("127.0.0.1");
    let uri = format!("http://{}/", listener.local_addr().unwrap());
    let peer = tokio::spawn(async move {
        let mut reader = BufReader::new(listener.accept().await.unwrap().0);
        head(&mut reader).await;
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
        head(&mut reader).await;
        drop(reader);
        let mut reader = BufReader::new(listener.accept().await.unwrap().0);
        head(&mut reader).await;
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
        let mut reader = BufReader::new(listener.accept().await.unwrap().0);
        head(&mut reader).await;
        let oversized = format!(
            "HTTP/1.1 200 OK\r\nX-Test: {}\r\nContent-Length: 0\r\n\r\n",
            "x".repeat(8192)
        );
        reader
            .get_mut()
            .write_all(oversized.as_bytes())
            .await
            .unwrap();
    });
    let client = HttpClient::new(Default::default()).unwrap();
    for _ in 0..2 {
        assert_eq!(
            client
                .request_idempotent(get(&uri), None)
                .await
                .unwrap()
                .body(),
            "ok"
        );
    }
    assert!(matches!(
        client.request_idempotent(get(&uri), None).await,
        Err(ClientError::Http)
    ));
    peer.await.unwrap();
}
