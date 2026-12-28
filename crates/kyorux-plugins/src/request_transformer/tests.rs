use std::sync::Arc;

use http::{HeaderMap, HeaderName, HeaderValue, Method};
use kyorux_pdk::{HttpCtx, MemoryStore, RequestInfo, SharedDicts};
use serde_json::json;

use super::*;

fn context(method: Method, query: Option<&str>, headers: &[(&str, &str)]) -> HttpCtx {
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        map.append(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    HttpCtx::new(
        RequestInfo {
            method,
            scheme: "http".into(),
            host: "client.test".into(),
            path: "/original".into(),
            raw_query: query.map(str::to_owned),
            headers: map,
            client_ip: "127.0.0.1".parse().unwrap(),
        },
        Arc::new(MemoryStore::default()),
        Arc::new(SharedDicts::default()),
    )
}

// 01-schema_spec.lua and 03-api_spec.lua: method, missing separators and values,
// required arrays, and invalid template format.
#[test]
fn config_errors_name_the_field_and_use_kongs_messages() {
    let errors = RequestTransformerFactory
        .build(
            &json!({
                "http_method": "HELLO!",
                "remove": {"headers": null, "body": [5], "other": true},
                "rename": {"headers": ["valid:bad header"]},
                "replace": {"uri": 4},
                "add": {
                    "headers": ["just_a_key", "bad header:value"],
                    "querystring": ["uri_param2:", "value:$(uri_captures user2)"]
                },
                "append": false
            }),
            PluginScope::default(),
        )
        .err()
        .unwrap();
    let errors: HashMap<_, _> = errors
        .iter()
        .map(|e| (e.path.as_str(), e.message.as_str()))
        .collect();
    for (path, message) in [
        ("config.http_method", "invalid value: HELLO!"),
        ("config.remove.headers", "required field missing"),
        ("config.remove.body[0]", "expected a string"),
        ("config.remove.other", "unknown field"),
        (
            "config.rename.headers[0]",
            "'bad header' is not a valid header",
        ),
        ("config.replace.uri", "expected a string"),
        ("config.add.headers[0]", "invalid value: just_a_key"),
        (
            "config.add.headers[1]",
            "'bad header' is not a valid header",
        ),
        ("config.add.querystring[0]", "key 'uri_param2' has no value"),
        ("config.append", "expected a record"),
    ] {
        assert_eq!(errors[path], message);
    }
    assert!(errors["config.add.querystring[1]"].starts_with("invalid template"));
    let errors = schema::read(&json!({"add": {"body": ["key:$(bad private_marker)"]}}))
        .err()
        .unwrap();
    assert_eq!(errors[0].path, "config.add.body[0]");
    assert!(!errors[0].message.contains("private_marker"));
    let invalid = schema::read(
        &json!({"add": {"headers": ["Authorization:private-marker $(bad expression)"]}}),
    )
    .unwrap();
    let ctx = context(Method::GET, None, &[]);
    let error = invalid.headers[0].value(&Inputs::new(&ctx)).unwrap_err();
    assert!(!error.to_string().contains("private-marker"));
    for operation in ["rename", "replace", "add", "append"] {
        let errors = schema::read(&json!({operation: {"body": ["name:"]}}))
            .err()
            .unwrap();
        assert_eq!(
            errors,
            [ConfigError::new(
                format!("config.{operation}.body[0]"),
                "key 'name' has no value"
            )]
        );
    }
    assert!(schema::read(&json!({"http_method": "GET", "add": {"body": []}})).is_ok());
}

#[tokio::test]
async fn defaults_and_method_preserve_unconfigured_parts() {
    let mut ctx = context(
        Method::GET,
        Some("q=hello+world&flag&escape=%2f"),
        &[("Host", "client.test")],
    );
    let plugin = schema::read(&Value::Null).unwrap();
    assert!(matches!(
        plugin.access(&mut ctx).await.unwrap(),
        Flow::Continue
    ));
    assert_eq!(ctx.upstream.method, Method::GET);
    assert_eq!(
        ctx.upstream.raw_query.as_deref(),
        Some("q=hello+world&flag&escape=%2f")
    );

    let plugin = schema::read(&json!({"http_method": "MKCOL"})).unwrap();
    plugin.access(&mut ctx).await.unwrap();
    assert_eq!(ctx.upstream.method.as_str(), "MKCOL");
    assert_eq!(ctx.request.method, Method::GET);
    let plugin = schema::read(&json!({"http_method": "HELLO"})).unwrap();
    assert_eq!(
        plugin.access(&mut ctx).await.unwrap_err().to_string(),
        "invalid method: HELLO"
    );
}

#[tokio::test]
async fn rename_overwrites_duplicates_and_can_recase_a_header() {
    let mut ctx = context(
        Method::GET,
        Some("x=first&x=second&y=overwritten&flag&repeat&repeat=second"),
        &[
            ("rename", "recased"),
            ("x-old", "first"),
            ("x-old", "second"),
            ("x-NEW", "overwritten"),
        ],
    );
    let plugin = schema::read(&json!({
        "rename": {"headers": ["rename:Rename", "x-old:X-New", "missing:x-new", "identical:identical"],
                   "querystring": ["x:y", "missing:y"]},
        "append": {"querystring": ["flag:replacement", "repeat:last"]}
    })).unwrap();
    plugin.access(&mut ctx).await.unwrap();

    let names = &ctx.upstream.header_name_overrides;
    assert_eq!(names[&HeaderName::from_static("rename")], "Rename");
    assert!(!ctx.upstream.headers.contains_key("x-old"));
    assert_eq!(
        ctx.upstream
            .headers
            .get_all("x-new")
            .iter()
            .collect::<Vec<_>>(),
        ["first", "second"]
    );
    assert_eq!(
        ctx.upstream.raw_query.as_deref(),
        Some("flag=replacement&repeat&repeat=second&repeat=last&y=first&y=second")
    );
}

#[tokio::test]
async fn templates_read_the_snapshot_and_render_missing_or_escaped_values() {
    let mut ctx = context(
        Method::GET,
        Some("q=hello+world&removed=original&dup=1&dup=2"),
        &[("x-old", "before")],
    );
    ctx.uri_captures.extend([
        ("0".into(), "/original".into()),
        ("user".into(), "Jane Doe".into()),
    ]);
    let plugin = schema::read(&json!({
        "remove": {"headers": ["X-Old"], "querystring": ["removed"]},
        "replace": {"uri": "/new$(uri_captures[0])/$(uri_captures.user)"},
        "add": {
            "headers": ["X-Old:after", "result:$(headers.x_old)/$(query_params.removed)/$(query_params.dup[2])",
                        "missing:$(uri_captures.missing or 'fallback')"],
            "querystring": ["snapshot:$(headers['X-Old'])", "empty:$(query_params.missing)", "literal:$('$(uri_captures.user)')"]
        }
    })).unwrap();
    plugin.access(&mut ctx).await.unwrap();
    assert_eq!(
        ctx.upstream.path.as_deref(),
        Some(b"/new/original/Jane Doe".as_slice())
    );
    assert_eq!(ctx.upstream.headers["x-old"], "after");
    assert_eq!(ctx.upstream.headers["result"], "before/original/2");
    assert_eq!(ctx.upstream.headers["missing"], "fallback");
    assert_eq!(
        ctx.upstream.raw_query.as_deref(),
        Some("dup=1&dup=2&empty=&literal=%24(uri_captures.user)&q=hello%20world&snapshot=before")
    );
}

#[tokio::test]
async fn host_operations_follow_kongs_special_cases() {
    let mut ctx = context(Method::GET, None, &[("Host", "client.test")]);
    let plugin = schema::read(&json!({
        "remove": {"headers": ["Host"]}, "add": {"headers": ["Host:ignored.test"]}
    }))
    .unwrap();
    plugin.access(&mut ctx).await.unwrap();
    assert_eq!(ctx.upstream.headers["host"], "client.test");
    assert_eq!(ctx.upstream.host, None);
    let plugin = schema::read(&json!({"replace": {"headers": ["Host:upstream.test"]}})).unwrap();
    plugin.access(&mut ctx).await.unwrap();
    assert_eq!(ctx.upstream.host.as_ref().unwrap(), "upstream.test");

    let plugin = schema::read(&json!({"append": {"headers": ["Host:invalid.test"]}})).unwrap();
    assert!(plugin.access(&mut ctx).await.is_err());
}

#[tokio::test]
async fn json_body_rules_observe_lua_truthiness_and_preserve_arrays() {
    let plugin = schema::read(&json!({
        "remove":{"body":["drop"]},
        "rename":{"body":["old:new","no:renamed"]},
        "replace":{"body":["new:$(headers.x)","nil:value","no:ignored","absent:ignored"]},
        "add":{"body":["no:added","new:ignored"]},
        "append":{"body":["new:second","n:one","list:two"]}
    }))
    .unwrap();
    assert!(plugin.needs_request_body());
    let mut ctx = context(
        Method::POST,
        None,
        &[
            ("Content-Type", "Application/Json; charset=UTF-8"),
            ("X", "first"),
        ],
    );
    ctx.upstream.load_body(
        r#"{"drop":0,"old":1,"no":false,"nil":null,"n":1,"list":["one"],"a":[]}"#.into(),
    );
    plugin.access(&mut ctx).await.unwrap();
    let raw = ctx.get_raw_body(None).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(raw).unwrap(),
        json!({
            "new":["first","second"],"no":"added","nil":"value","n":["one"],"list":["one","two"],"a":[]
        })
    );
    assert_eq!(
        ctx.upstream.headers["content-length"],
        raw.len().to_string()
    );
}

#[tokio::test]
async fn header_changes_select_the_codec_and_unchanged_input_stays_raw() {
    let plugin = schema::read(
        &json!({"add":{"headers":["Content-Type:application/json"],"body":["key:v"]}}),
    )
    .unwrap();
    for (mime, raw, expected) in [
        (None, "", r#"{"key":"v"}"#),
        (Some("text/plain"), "{}", "{}"),
        (Some("application/problem+json"), "{}", "{}"),
        (None, "{bad", "{bad"),
        (None, r#"{ "key": [] }"#, r#"{ "key": [] }"#),
    ] {
        let headers = mime.map(|v| vec![("content-type", v)]).unwrap_or_default();
        let mut ctx = context(Method::POST, None, &headers);
        ctx.upstream.load_body(raw.into());
        plugin.access(&mut ctx).await.unwrap();
        assert_eq!(ctx.get_raw_body(None).unwrap(), expected);
    }
    assert!(
        !schema::read(&json!({"add":{"headers":["test:y"]}}))
            .unwrap()
            .needs_request_body()
    );
}

#[tokio::test]
async fn method_change_copies_original_form_before_editing_body_and_query() {
    for method in ["GET", "HEAD", "TRACE"] {
        let plugin = schema::read(
            &json!({"http_method":method,"replace":{"body":["a:edited"]},
            "add":{"querystring":["b:$(query_params.a[2])"]}}),
        )
        .unwrap();
        let mut ctx = context(
            Method::POST,
            Some("a=old"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
        );
        ctx.upstream.load_body("a=new+value&flag".into());
        plugin.access(&mut ctx).await.unwrap();
        assert_eq!(
            ctx.upstream.raw_query.as_deref(),
            Some("a=old&a=new%20value&b=new%20value&flag")
        );
        assert_eq!(ctx.get_raw_body(None).unwrap(), "a=edited&flag");
    }
}

#[tokio::test]
async fn multipart_renames_before_removal_ignores_append_and_keeps_files() {
    let plugin = schema::read(&json!({"rename":{"body":["a:b"]},"remove":{"body":["a"]},
        "append":{"body":["b:ignored"]},"add":{"body":["c:added"]}}))
    .unwrap();
    let mut ctx = context(
        Method::POST,
        None,
        &[("content-type", "multipart/form-data; boundary=example")],
    );
    let file = b"--example\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"f.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n\xff\0\r\n";
    ctx.upstream.load_body([file.as_slice(), b"--example\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nvalue\r\n--example--\r\n"].concat().into());
    plugin.access(&mut ctx).await.unwrap();
    assert!(ctx.get_raw_body(None).unwrap().starts_with(file));
    let fields = ctx.upstream.multipart_fields(None, None).await.unwrap();
    assert_eq!(
        fields[1..],
        [("b".into(), "value".into()), ("c".into(), "added".into())]
    );
}

#[tokio::test]
async fn transforms_late_headers_and_large_buffered_bodies() {
    // Rust-only: the reference limits its header table and spills large bodies.
    let mut ctx = context(Method::POST, None, &[("content-type", "application/json")]);
    for i in 0..150 {
        ctx.upstream.headers.insert(
            HeaderName::from_bytes(format!("x-padding-{i}").as_bytes()).unwrap(),
            HeaderValue::from_static("value"),
        );
    }
    ctx.upstream
        .headers
        .insert("x-drop", HeaderValue::from_static("old"));
    ctx.upstream
        .headers
        .insert("x-replace", HeaderValue::from_static("old"));
    let padding = "x".repeat(16 * 1024);
    ctx.upstream.load_body(
        json!({"drop": "old", "replace": "old", "padding": padding})
            .to_string()
            .into(),
    );
    let plugin = schema::read(&json!({
        "remove": {"headers": ["x-drop"], "body": ["drop"]},
        "replace": {"headers": ["x-replace:new"], "body": ["replace:new"]}
    }))
    .unwrap();
    plugin.access(&mut ctx).await.unwrap();
    assert!(!ctx.upstream.headers.contains_key("x-drop"));
    assert_eq!(ctx.upstream.headers["x-replace"], "new");
    let body: Value = serde_json::from_slice(ctx.get_raw_body(Some(0)).unwrap()).unwrap();
    assert_eq!(body, json!({"replace": "new", "padding": padding}));
}

#[tokio::test]
async fn large_forms_preserve_unedited_fields() {
    // Rust-only: body operations can read every field of a buffered form.
    let mut ctx = context(
        Method::POST,
        None,
        &[("content-type", "application/x-www-form-urlencoded")],
    );
    let mut form = (0..150)
        .map(|i| format!("field{i}=value"))
        .collect::<Vec<_>>()
        .join("&");
    form.push_str("&drop=old&replace=old&tail=");
    form.push_str(&"x".repeat(16 * 1024));
    ctx.upstream.load_body(form.into());
    let plugin =
        schema::read(&json!({"remove":{"body":["drop"]}, "replace":{"body":["replace:new"]}}))
            .unwrap();
    plugin.access(&mut ctx).await.unwrap();
    let fields = query::parse_with_limit(ctx.get_raw_body(Some(0)).unwrap(), usize::MAX);
    assert!(!fields.contains_key(b"drop".as_slice()));
    assert_eq!(fields[b"replace".as_slice()], vec![Some(b"new".to_vec())]);
    assert_eq!(
        fields[b"field149".as_slice()],
        vec![Some(b"value".to_vec())]
    );
    assert_eq!(
        fields[b"tail".as_slice()][0].as_ref().unwrap().len(),
        16 * 1024
    );
}

#[tokio::test]
async fn lua_expressions_are_isolated_bounded_and_recover() {
    let mut ctx = context(Method::GET, Some("flag&a=one&a=two"), &[("x-id", "abc")]);
    for expression in [
        "io.open('file')",
        "os.execute()",
        "require('socket')",
        "require('ffi')",
        "kong.request.get_path()",
        "ngx.now()",
        "debug.getinfo(1)",
        "loadstring('return 1')",
        "('x'):rep(1100000) .. ('y'):rep(1100000)",
        "('x'):rep(9000000)",
        "(function() while true do end end)()",
    ] {
        let template = Template::parse(&format!("$({expression})"), true).unwrap();
        assert!(template.render(&Inputs::new(&ctx)).is_err(), "{expression}");
    }
    let plugin = schema::read(&json!({"add": {"headers": [
        "X-Values:$(query_params.flag and headers['X-Id']:upper())-$(#query_params.a)-$(query_params.a[2] .. '!')",
        "X-Bool:$(true)-$(false)-$(nil)"
    ]}})).unwrap();
    plugin.access(&mut ctx).await.unwrap();
    assert_eq!(ctx.upstream.headers["x-values"], "ABC-2-two!");
    assert_eq!(ctx.upstream.headers["x-bool"], "true--");
}

#[test]
fn template_environment_respects_node_settings() {
    use kyorux_pdk::{BuildSettings, LuaMode};
    let mut settings = BuildSettings::default();
    let ctx = context(Method::GET, None, &[("x-id", "abc")]);
    let render = |settings: &BuildSettings, text: &str| {
        settings
            .scope(|| Template::parse(text, true).unwrap())
            .render(&Inputs::new(&ctx))
    };
    let text = "$(string.format('%s-%d', headers.x_id, require('bit').band(5, 6)))";
    assert!(render(&settings, text).is_err());
    settings.lua.environment.push("string.format".into());
    settings.lua.requires.push("bit".into());
    assert_eq!(render(&settings, text).unwrap(), b"abc-4");
    assert!(render(&settings, "$(string.upper('a'))").is_err());
    settings.lua.mode = LuaMode::On;
    assert!(render(&settings, "$(os.execute())").is_err());
    settings.lua.mode = LuaMode::Off;
    assert!(render(&settings, "$(headers.x_id)").is_err());
    assert_eq!(render(&settings, "literal").unwrap(), b"literal");
}
