use std::{path::Path, sync::Arc, time::Duration};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use kyorux_pdk::{
    Flow, HttpCtx, LocalBody, LogContext, MemoryStore, PluginFactory, PluginScope, RequestInfo,
    ResponseSource, SharedDicts,
};
use serde_json::{Value, json};

use super::{
    Factory,
    cloud::Identity,
    drivers, log_field, redact_auth,
    schema::{Auth, Model, Provider, Route},
    transport,
};

fn fixture(name: &str) -> Bytes {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../compat/fixtures/ai")
        .join(name);
    Bytes::from(std::fs::read(path).unwrap_or_else(|error| panic!("{name}: {error}")))
}

fn json_fixture(name: &str) -> Value {
    serde_json::from_slice(&fixture(name)).unwrap_or_else(|error| panic!("{name}: {error}"))
}

#[test]
fn provider_requests_and_responses_follow_lua_vectors() {
    use Provider::*;
    use Route::{Chat, Completions};

    // The model settings are from spec/03-plugins/38-ai-proxy/01-unit_spec.lua.
    for (provider, path, route, name, extra) in [
        (OpenAi, "openai", Chat, "gpt-4", json!({})),
        (
            OpenAi,
            "openai",
            Completions,
            "gpt-3.5-turbo-instruct",
            json!({}),
        ),
        (Azure, "azure", Chat, "gpt-4", json!({"top_p": 1.0})),
        (
            Azure,
            "azure",
            Completions,
            "gpt-3.5-turbo-instruct",
            json!({"top_p": 1}),
        ),
        (
            Anthropic,
            "anthropic",
            Chat,
            "claude-2.1",
            json!({"top_p": 1.0}),
        ),
        (
            Anthropic,
            "anthropic",
            Completions,
            "claude-2.1",
            json!({"top_p": 1.0}),
        ),
        (Cohere, "cohere", Chat, "command", json!({"top_p": 1.0})),
        (
            Cohere,
            "cohere",
            Completions,
            "command",
            json!({"top_p": 0.75, "top_k": 5}),
        ),
        (
            Llama2,
            "llama2/raw",
            Chat,
            "llama2",
            json!({"llama2_format": "raw", "top_p": 1, "top_k": 40}),
        ),
        (
            Llama2,
            "llama2/raw",
            Completions,
            "llama2",
            json!({"llama2_format": "raw"}),
        ),
        (
            Llama2,
            "llama2/ollama",
            Chat,
            "llama2",
            json!({"llama2_format": "ollama"}),
        ),
        (
            Llama2,
            "llama2/ollama",
            Completions,
            "llama2",
            json!({"llama2_format": "ollama"}),
        ),
        (
            Mistral,
            "mistral/openai",
            Chat,
            "mistral-tiny",
            json!({"mistral_format": "openai"}),
        ),
        (
            Mistral,
            "mistral/ollama",
            Chat,
            "mistral-tiny",
            json!({"mistral_format": "ollama"}),
        ),
        (
            Gemini,
            "gemini",
            Chat,
            "gemini-pro",
            json!({"max_tokens": 8192, "temperature": 0.8, "top_k": 1, "top_p": 0.6}),
        ),
        (
            Bedrock,
            "bedrock",
            Chat,
            "bedrock",
            json!({"max_tokens": 8192, "temperature": 0.8, "top_k": 1, "top_p": 0.6}),
        ),
    ] {
        let mut options = json!({"max_tokens": 512, "temperature": 0.5});
        options
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let model = Model {
            provider,
            name: Some(name.into()),
            options,
        };
        let request = route.name().replace('/', "-");
        let fixture = format!("{path}/{request}.json");
        let original = json_fixture(&format!("requests/{request}.json"));
        let translated = drivers::to_provider(original, &model, route).unwrap();
        compare_json(
            &translated,
            &json_fixture(&format!("expected-requests/{fixture}")),
            &fixture,
        );

        let body = self::fixture(&format!("real-responses/{fixture}"));
        let output = drivers::from_provider(body, &model, route).unwrap();
        let translated: Value = serde_json::from_slice(&output).unwrap();
        let expected = json_fixture(&format!("expected-responses/{fixture}"));
        // The Lua suite compares the message and model. The checked-in Bedrock
        // response vector predates the end_turn to stop mapping in the driver.
        assert_eq!(
            translated["choices"][0]["message"], expected["choices"][0]["message"],
            "{fixture}"
        );
        // The Ollama completion expectation describes a different response.
        // The Lua driver copies the upstream `response` field verbatim.
        let expected_text = if fixture == "llama2/ollama/llm-v1-completions.json" {
            json_fixture(&format!("real-responses/{fixture}"))["response"].clone()
        } else {
            expected["choices"][0]["text"].clone()
        };
        assert_eq!(translated["choices"][0]["text"], expected_text, "{fixture}");
        assert_eq!(translated["model"], expected["model"], "{fixture}");
        assert_eq!(translated["object"], expected["object"], "{fixture}");
        if provider == Bedrock {
            assert_eq!(translated["choices"][0]["finish_reason"], "stop");
        }
    }
}

fn compare_json(actual: &Value, expected: &Value, path: &str) {
    match (actual, expected) {
        (Value::Object(a), Value::Object(b)) => {
            assert_eq!(a.len(), b.len(), "{path}: {actual} vs {expected}");
            for (name, value) in b {
                compare_json(&a[name], value, &format!("{path}/{name}"));
            }
        }
        (Value::Array(a), Value::Array(b)) => {
            assert_eq!(a.len(), b.len(), "{path}");
            for (index, (a, b)) in a.iter().zip(b).enumerate() {
                compare_json(a, b, &format!("{path}/{index}"));
            }
        }
        (Value::Number(a), Value::Number(b)) => assert_eq!(a.as_f64(), b.as_f64(), "{path}"),
        _ => assert_eq!(actual, expected, "{path}"),
    }
}

#[test]
fn huggingface_generation_and_chat() {
    let model = Model {
        provider: Provider::HuggingFace,
        name: Some("fixture".to_owned()),
        options: json!({"huggingface": {"wait_for_model": true}}),
    };
    for route in [Route::Chat, Route::Completions] {
        let name = route.name().replace('/', "-");
        let input = json_fixture(&format!("requests/{name}.json"));
        let chat = input["messages"].is_array();
        let sent = drivers::to_provider(input, &model, route).unwrap();
        assert_eq!(sent["model"], "fixture");
        assert_eq!(
            sent["options"],
            json!({"use_cache": false, "wait_for_model": true})
        );
        assert_eq!(sent["messages"].is_array(), chat);
        assert_eq!(sent["inputs"].is_string(), !chat);
        let body = fixture(&format!("real-responses/huggingface/{name}.json"));
        let out: Value =
            serde_json::from_slice(&drivers::from_provider(body, &model, route).unwrap()).unwrap();
        assert!(out["choices"][0]["message"]["content"].is_string());
        assert_eq!(out["choices"][0]["finish_reason"], "complete");
        assert_eq!(out["model"], "fixture");
    }
}

fn context(query: Option<&str>, body: &'static str) -> HttpCtx {
    let request = RequestInfo {
        method: Method::POST,
        scheme: "http".into(),
        host: "localhost".into(),
        path: "/test".into(),
        raw_query: query.map(str::to_owned),
        headers: HeaderMap::new(),
        client_ip: "127.0.0.1".parse().unwrap(),
    };
    let mut ctx = HttpCtx::new(
        request,
        Arc::new(MemoryStore::default()),
        Arc::new(SharedDicts::default()),
    );
    ctx.upstream
        .set_raw_body(Bytes::from_static(body.as_bytes()));
    ctx
}

#[test]
fn endpoint_templates_are_limited_to_path_and_query_components() {
    let ctx = context(Some("value=blue%3Fgreen"), "");
    let mut model = Model {
        provider: Provider::OpenAi,
        name: Some("gpt-4".into()),
        options: json!({"upstream_url": "https://provider.test:8443/models/$(query_params.value)"}),
    };
    let resolved = transport::resolve_model(&model, &ctx).unwrap();
    let url = transport::endpoint(&resolved, Route::Chat, false, &Identity::None, None).unwrap();
    assert_eq!(
        url.as_str(),
        "https://provider.test:8443/models/blue%3Fgreen"
    );

    for options in [
        json!({"upstream_url": "https://$(query_params.value)/models"}),
        json!({"upstream_url": "https://provider.test:$(query_params.value)/models"}),
        json!({"upstream_url": "$(query_params.value)://provider.test/models"}),
        json!({"azure_instance": "$(query_params.value)"}),
        json!({"bedrock": {"aws_region": "$(query_params.value)"}}),
        json!({"gemini": {"api_endpoint": "$(query_params.value)"}}),
        json!({"upstream_path": "$(query_params.value)"}),
    ] {
        model.options = options;
        assert!(transport::resolve_model(&model, &ctx).is_err());
    }
}

#[test]
fn huggingface_endpoint_encodes_each_model_segment() {
    let mut model = Model {
        provider: Provider::HuggingFace,
        name: Some("org/model v1".into()),
        options: json!({}),
    };
    for (route, path) in [
        (Route::Chat, "/models/org/model%20v1/v1/chat/completions"),
        (Route::Completions, "/models/org/model%20v1"),
    ] {
        let url = transport::endpoint(&model, route, false, &Identity::None, None).unwrap();
        assert_eq!(url.host_str(), Some("api-inference.huggingface.co"));
        assert_eq!(url.path(), path);
    }
    for name in ["org/./model", "org/../model", "org//model"] {
        model.name = Some(name.into());
        assert!(transport::endpoint(&model, Route::Chat, false, &Identity::None, None).is_none());
    }
}

#[tokio::test]
async fn proxy_returns_bad_request_for_invalid_huggingface_model() {
    let proxy = Factory::Proxy
        .build(
            &json!({"route_type":"llm/v1/chat","model":{"provider":"huggingface"}}),
            PluginScope::default(),
        )
        .unwrap();
    let mut ctx = context(
        None,
        r#"{"model":"org/./model","messages":[{"role":"user","content":"hello"}]}"#,
    );
    ctx.request.headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    let Flow::Exit(response) = proxy.access(&mut ctx).await.unwrap() else {
        panic!("expected the proxy to reject the model");
    };
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    let LocalBody::Json(body) = response.body else {
        panic!("expected a JSON error");
    };
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["error"]["message"], "invalid Hugging Face model name");
}

#[test]
fn provider_credentials_are_removed_from_serialized_logs() {
    let auth = Auth {
        header: Some((
            HeaderName::from_static("x-ai-key"),
            HeaderValue::from_static("fixture-secret"),
        )),
        parameter: Some(("api-key".into(), "fixture param".into(), "query".into())),
        allow_override: true,
        ..Auth::default()
    };
    let mut ctx = context(Some("api-key=caller%20token&api-key=caller%2Fsecond"), "");
    ctx.request
        .headers
        .insert("x-ai-key", HeaderValue::from_static("caller-header"));
    ctx.upstream
        .headers
        .insert("x-ai-key", HeaderValue::from_static("fixture-secret"));
    ctx.upstream.raw_query = Some("api-key=fixture%20param".into());
    redact_auth(&mut ctx, &auth);
    log_field(
        &mut ctx,
        &["proxy", "payload"],
        json!("fixture-secret / caller-header / fixture param / caller token / caller/second"),
    );
    let log = LogContext {
        status: Some(StatusCode::OK),
        source: ResponseSource::Service,
        route: None,
        service: None,
        ingress_bytes: 0,
        egress_bytes: 0,
        request_time: Duration::ZERO,
        gateway_time: Duration::ZERO,
        upstream_time: None,
    }
    .serialize(&ctx);
    assert_eq!(log["request"]["headers"]["x-ai-key"], "REDACTED");
    assert_eq!(log["request"]["querystring"]["api-key"], "REDACTED");
    assert_eq!(
        log["ai"]["proxy"]["payload"],
        "REDACTED / REDACTED / REDACTED / REDACTED / REDACTED"
    );
    assert!(
        log["request"]["uri"]
            .as_str()
            .unwrap()
            .contains("api-key=REDACTED")
    );

    let mut headers = HeaderMap::new();
    headers.insert("x-debug", HeaderValue::from_static("caller/second"));
    let mut body = Bytes::from_static(br#"{"error":{"message":"invalid key caller\/second"}}"#);
    super::sanitize_error_payload(&ctx, &mut headers, &mut body);
    assert_eq!(headers["x-debug"], "REDACTED");
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"error":{"message":"invalid key REDACTED"}}),
    );
}

#[test]
fn schema_checks_nested_names_and_provider_options() {
    let invalid = json!({
        "route_type": "llm/v1/chat",
        "model": {"provider": "anthropic", "options": {"temp": 0.1}},
        "auth": {"header_name": "x-mock"},
    });
    let errors = Factory::Proxy
        .build(&invalid, PluginScope::default())
        .err()
        .unwrap();
    assert!(errors.iter().any(|e| e.path == "config.model.options.temp"));
    assert!(
        errors
            .iter()
            .any(|e| e.message.contains("anthropic_version"))
    );
    assert!(errors.iter().any(|e| e.message.contains("header_value")));

    let mut gemini = json!({"route_type": "llm/v1/chat", "model": {"provider": "gemini"}});
    let errors = Factory::Proxy
        .build(&gemini, PluginScope::default())
        .err()
        .unwrap();
    assert!(
        errors
            .iter()
            .any(|e| e.path == "config.auth.allow_override")
    );
    gemini["auth"] = json!({"allow_override": false});
    assert!(
        Factory::Proxy
            .build(&gemini, PluginScope::default())
            .is_ok()
    );
}

#[tokio::test]
async fn non_reference_prompt_tables_obey_template_policy() {
    let template = Factory::Template
        .build(
            &json!({
                "allow_untemplated_requests": false,
                "templates": [{"name": "python-chat", "template": "{}"}],
            }),
            PluginScope::default(),
        )
        .unwrap();
    let raw = fixture("requests/llm-v1-completion-template.json");
    let mut ctx = context(None, "");
    ctx.upstream.set_raw_body(raw);
    let Flow::Exit(response) = template.access(&mut ctx).await.unwrap() else {
        panic!("expected template rejection")
    };
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    let (_, _, bytes) = response.render([], "");
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["error"]["message"],
        "this LLM route only supports templated requests"
    );
}

#[tokio::test]
async fn prompt_guard_rejects_mixed_input_formats() {
    // Rust-only: the reference selects messages even when the list is empty.
    let plugin = Factory::Guard
        .build(
            &json!({"deny_patterns": ["restricted"]}),
            PluginScope::default(),
        )
        .unwrap();
    for (body, allowed) in [
        (r#"{"messages":[],"prompt":"restricted"}"#, false),
        (
            r#"{"messages":[{"role":"user","content":"hello"}],"prompt":"restricted"}"#,
            false,
        ),
        (r#"{"prompt":"restricted"}"#, false),
        (r#"{"prompt":""}"#, false),
        (r#"{"messages":[]}"#, false),
        (r#"{"prompt":"hello"}"#, true),
        (r#"{"messages":[{"role":"user","content":"hello"}]}"#, true),
    ] {
        let mut ctx = context(None, body);
        assert_eq!(
            matches!(plugin.access(&mut ctx).await.unwrap(), Flow::Continue),
            allowed,
            "{body}"
        );
    }
}
