use bytes::Bytes;
use http::{HeaderMap, Method};
use kyorux_pdk::{
    HttpCtx, MemoryStore, RequestInfo,
    body::{CLIENT_BODY_BUFFER_SIZE, ResponseBody},
};
use serde_json::json;
use std::sync::Arc;

fn context() -> HttpCtx {
    HttpCtx::new(
        RequestInfo {
            method: Method::POST,
            scheme: "http".into(),
            host: "test".into(),
            path: "/".into(),
            raw_query: None,
            headers: HeaderMap::new(),
            client_ip: "127.0.0.1".parse().unwrap(),
        },
        Arc::new(MemoryStore::new()),
        Arc::default(),
    )
}

#[tokio::test]
async fn spill_and_explicit_file_read_limits() {
    let mut ctx = context();
    assert!(ctx.get_raw_body(None).is_err());
    ctx.upstream.load_body(Bytes::new());
    assert!(ctx.get_raw_body(None).unwrap().is_empty());
    ctx.upstream
        .load_body(vec![1; CLIENT_BODY_BUFFER_SIZE].into());
    assert_eq!(ctx.get_raw_body(Some(1)).unwrap().len(), 8192);
    ctx.upstream
        .load_body(format!("[1]{}", " ".repeat(8190)).into());
    assert!(
        ctx.get_raw_body(None)
            .unwrap_err()
            .to_string()
            .contains("client_body_buffer_size")
    );
    assert!(ctx.get_raw_body(Some(-1)).is_err());
    assert_eq!(
        ctx.get_raw_body(Some(8192)).unwrap_err().to_string(),
        "request body file too big: 8193 > 8192"
    );
    assert_eq!(ctx.get_raw_body(Some(8193)).unwrap().len(), 8193);
    assert_eq!(
        ctx.get_body(Some("Application/JSON; charset=utf-8"), None, Some(0))
            .await
            .unwrap(),
        (json!([1]), "application/json")
    );
    assert_eq!(
        ctx.get_body(Some("application/x-www-form-urlencoded"), None, Some(0))
            .await
            .unwrap_err()
            .to_string(),
        "request body in temp file not supported"
    );
    ctx.upstream.set_raw_body(vec![9; 9000]);
    assert_eq!(ctx.get_raw_body(None).unwrap().len(), 9000);
}

#[tokio::test]
async fn parse_and_replace_form_json_and_multipart() {
    let mut ctx = context();
    let form = "application/x-www-form-urlencoded";
    ctx.upstream
        .load_body(Bytes::from_static(b"foo=a+b&foo&bar=&flag&skip=x"));
    assert_eq!(
        ctx.get_body(Some(form), Some(4), None).await.unwrap().0,
        json!({"foo":["a b",true],"bar":"","flag":true})
    );
    for n in [0, 1001] {
        assert!(ctx.get_body(Some(form), Some(n), None).await.is_err());
    }
    ctx.upstream.load_body("k=v&".repeat(102).into());
    assert_eq!(
        ctx.get_body(Some(form), None, None).await.unwrap().0["k"]
            .as_array()
            .unwrap()
            .len(),
        100
    );
    ctx.upstream
        .headers
        .insert("transfer-encoding", "chunked".parse().unwrap());
    ctx.upstream
        .set_body(
            &json!({"zzz":true,"foo":"hello world","bar":["baz","bla",true],"blo":""}),
            Some(form),
        )
        .unwrap();
    let data = ctx.get_raw_body(None).unwrap();
    assert_eq!(
        data.as_ref(),
        b"bar=baz&bar=bla&bar&blo=&foo=hello%20world&zzz"
    );
    assert_eq!(
        ctx.upstream.headers["content-length"],
        data.len().to_string()
    );
    assert!(!ctx.upstream.headers.contains_key("transfer-encoding"));
    ctx.upstream
        .set_body(&json!([1, false, {}]), Some("application/json"))
        .unwrap();
    assert_eq!(
        ctx.get_body(None, None, None).await.unwrap().0,
        json!([1, false, {}])
    );
    for invalid in ["null", "true", "123", "{"] {
        ctx.upstream.set_raw_body(invalid);
        assert!(ctx.get_body(None, None, None).await.is_err());
    }
    let multipart = "multipart/form-data; boundary=\"abc\"";
    ctx.upstream
        .set_body(&json!({"z":2,"a":"abc"}), Some(multipart))
        .unwrap();
    assert_eq!(
        ctx.upstream.headers["content-type"],
        "multipart/form-data; boundary=abc"
    );
    assert_eq!(
        ctx.get_body(None, None, None).await.unwrap().0,
        json!({"a":"abc","z":"2"})
    );
    let part = "--abc\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n";
    ctx.upstream
        .set_raw_body(format!("{part}first\r\n{part}second\r\n--abc--\r\n"));
    assert_eq!(
        ctx.get_body(None, None, None).await.unwrap().0,
        json!({"a":["first","second"]})
    );
    ctx.upstream
        .set_body(&json!({"a":"foo\n--abc"}), None)
        .unwrap();
    assert_ne!(
        ctx.upstream.headers["content-type"],
        "multipart/form-data; boundary=abc"
    );
    assert!(ctx.upstream.set_body(&json!({"a":[]}), None).is_err());
    assert!(ctx.get_body(Some("unknown"), None, None).await.is_err());
}

#[test]
fn response_chunks_buffer_and_explicit_eof() {
    let mut response = ResponseBody::default();
    response.buffer();
    assert!(!response.begin("a".into(), false));
    assert!(response.get_raw_body().is_none());
    assert!(response.begin("bc".into(), true));
    assert_eq!(response.get_raw_body().unwrap(), "abc");
    response.set_raw_body("");
    assert_eq!(response.finish(true).unwrap(), "\n");
    let mut response = ResponseBody::default();
    response.chunks();
    assert!(response.begin("a".into(), false));
    response.set_chunk("b");
    assert_eq!(response.finish(false).unwrap(), "b");
    assert!(response.begin("c".into(), false));
    response.set_raw_body("last");
    assert_eq!(response.finish(false).unwrap(), "last");
    assert!(!response.begin("d".into(), true));
}

#[tokio::test]
async fn multipart_preserves_binary_uploads() {
    let mut ctx = context();
    ctx.upstream.load_body(Bytes::from_static(b"--abc\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"data.bin\"\r\n\r\n\xff\x00\r\n--abc--\r\n"));
    let fields = ctx
        .upstream
        .multipart_fields(Some("multipart/form-data; boundary=abc"), None)
        .await
        .unwrap();
    assert_eq!(
        fields,
        [("upload".to_owned(), Bytes::from_static(b"\xff\x00"))]
    );
}
