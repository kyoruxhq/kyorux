use std::fmt::Debug;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::Value;

use crate::{
    case::{Expect, Headers, Normalization},
    echo::Recorded,
    wire::{self, Response},
};

pub fn compare(
    expect: &Expect,
    response: &Response,
    upstream: &[Recorded],
    rules: &Normalization,
) -> Vec<String> {
    let mut diff = Vec::new();
    equal(
        &mut diff,
        "response.status",
        &expect.response.status,
        &response.status,
    );
    compare_headers(
        &mut diff,
        "response.headers",
        &expect.response.headers,
        &response.headers,
        &rules.response_headers,
    );
    compare_headers(
        &mut diff,
        "response.trailers",
        &expect.response.trailers,
        &response.trailers,
        &[],
    );
    if let Some(expected) = &expect.response.body_base64 {
        equal(
            &mut diff,
            "response.body_base64",
            expected,
            &STANDARD.encode(&response.body),
        );
    }
    if let Some(expected) = &expect.response.body {
        if rules.response_body_request_id && expected.contains("${REQUEST_ID}") {
            compare_body_with_request_id(&mut diff, expected, response);
        } else {
            compare_body(&mut diff, "response.body", expected, &response.body);
        }
    }
    if let Some(expected) = &expect.response.json {
        match serde_json::from_slice(&response.body) {
            Ok(actual) => compare_json(
                &mut diff,
                "response.json",
                "",
                expected,
                &actual,
                &rules.response_json,
            ),
            Err(error) => diff.push(format!(
                "response.json: invalid JSON ({error}) in {:?}",
                String::from_utf8_lossy(&response.body)
            )),
        }
    }
    if let Some(expected) = &expect.response.sse {
        let body = String::from_utf8_lossy(&response.body);
        let parsed = body
            .lines()
            .filter_map(|line| line.strip_prefix("data:"))
            .map(|value| match value.trim_start() {
                "[DONE]" => Ok(Value::from("[DONE]")),
                value => serde_json::from_str::<Value>(value),
            })
            .collect::<Result<Vec<_>, _>>();
        match parsed {
            Ok(actual) => compare_json(
                &mut diff,
                "response.sse",
                "",
                &Value::Array(expected.clone()),
                &Value::Array(actual),
                &rules.response_json,
            ),
            Err(error) => diff.push(format!("response.sse: invalid data frame ({error})")),
        }
    }

    equal(
        &mut diff,
        "upstream.count",
        &expect.upstream.count,
        &upstream.len(),
    );
    for (index, request) in upstream.iter().take(expect.upstream.count).enumerate() {
        let path = format!("upstream[{}]", index + 1);
        if let Some(method) = &expect.upstream.method {
            equal(
                &mut diff,
                &format!("{path}.method"),
                method,
                &request.method,
            );
        }
        if let Some(target) = &expect.upstream.target {
            equal(
                &mut diff,
                &format!("{path}.target"),
                target,
                &request.target,
            );
        }
        compare_headers(
            &mut diff,
            &format!("{path}.headers"),
            &expect.upstream.headers,
            &request.headers,
            &rules.upstream_headers,
        );
        if let Some(expected) = &expect.upstream.body {
            compare_body(&mut diff, &format!("{path}.body"), expected, &request.body);
        }
        if let Some(expected) = &expect.upstream.json {
            match serde_json::from_slice(&request.body) {
                Ok(actual) => compare_json(
                    &mut diff,
                    &format!("{path}.json"),
                    "",
                    expected,
                    &actual,
                    &[],
                ),
                Err(error) => diff.push(format!("{path}.json: invalid JSON ({error})")),
            }
        }
        if let Some(expected) = &expect.upstream.body_base64 {
            equal(
                &mut diff,
                &format!("{path}.body_base64"),
                expected,
                &STANDARD.encode(&request.body),
            );
        }
    }
    diff
}

fn equal<T: PartialEq + Debug + ?Sized>(
    diff: &mut Vec<String>,
    path: &str,
    expected: &T,
    actual: &T,
) {
    if actual != expected {
        diff.push(format!("{path}: expected {expected:?}, got {actual:?}"));
    }
}

fn compare_body(diff: &mut Vec<String>, path: &str, expected: &str, actual: &[u8]) {
    match std::str::from_utf8(actual) {
        Ok(actual) => equal(diff, path, expected, actual),
        Err(_) => diff.push(format!(
            "{path}: expected {expected:?}, got non-UTF-8 bytes {actual:?}"
        )),
    }
}

fn compare_body_with_request_id(diff: &mut Vec<String>, expected: &str, response: &Response) {
    let mut ids = wire::header_values(&response.headers, "x-kong-request-id");
    match (
        ids.next().and_then(|id| std::str::from_utf8(id).ok()),
        ids.next(),
    ) {
        (Some(id), None) if !id.is_empty() => compare_body(
            diff,
            "response.body",
            &expected.replace("${REQUEST_ID}", id),
            &response.body,
        ),
        _ => diff.push("response.body: expected one nonempty X-Kong-Request-Id header".into()),
    }
}

fn compare_headers(
    diff: &mut Vec<String>,
    path: &str,
    expected: &Headers,
    actual: &wire::Headers,
    volatile: &[String],
) {
    for (name, values) in &expected.equals {
        let expected = values.as_slice();
        let actual: Vec<_> = wire::header_values(actual, name).collect();
        let normalized = volatile
            .iter()
            .any(|field| field.eq_ignore_ascii_case(name));
        if expected.len() != actual.len()
            || (!normalized
                && !expected
                    .iter()
                    .map(|value| value.as_bytes())
                    .eq(actual.iter().copied()))
        {
            let actual: Vec<_> = actual
                .iter()
                .map(|value| String::from_utf8_lossy(value))
                .collect();
            diff.push(format!(
                "{path}.{name}: expected {expected:?}, got {actual:?}"
            ));
        }
    }
    for name in &expected.absent {
        if let Some(value) = wire::header_values(actual, name).next() {
            diff.push(format!(
                "{path}.{name}: expected absent, got {:?}",
                String::from_utf8_lossy(value)
            ));
        }
    }
    for name in &expected.present {
        if wire::header_values(actual, name).next().is_none() {
            diff.push(format!("{path}.{name}: expected present, got absent"));
        }
    }
}

fn compare_json(
    diff: &mut Vec<String>,
    root: &str,
    pointer: &str,
    expected: &Value,
    actual: &Value,
    volatile: &[String],
) {
    if volatile.iter().any(|field| field == pointer) {
        return;
    }
    let path = format!("{root}{pointer}");
    match (expected, actual) {
        (Value::Object(expected), Value::Object(actual)) => {
            for (key, value) in expected {
                let child = format!("{pointer}/{}", key.replace('~', "~0").replace('/', "~1"));
                if let Some(actual) = actual.get(key) {
                    compare_json(diff, root, &child, value, actual, volatile);
                } else {
                    diff.push(format!(
                        "{root}{child}: expected {value}, got missing field"
                    ));
                }
            }
        }
        (Value::Array(expected), Value::Array(actual)) => {
            equal(
                diff,
                &format!("{path} length"),
                &expected.len(),
                &actual.len(),
            );
            for (index, (expected, actual)) in expected.iter().zip(actual).enumerate() {
                compare_json(
                    diff,
                    root,
                    &format!("{pointer}/{index}"),
                    expected,
                    actual,
                    volatile,
                );
            }
        }
        _ if expected != actual => diff.push(format!("{path}: expected {expected}, got {actual}")),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::case::{Response as ExpectedResponse, Upstream, Values};

    #[test]
    fn reports_status_headers_json_and_upstream_diffs() {
        let expected = Expect {
            response: ExpectedResponse {
                sse: None,
                status: 201,
                headers: Headers {
                    equals: [(
                        "x-repeat".into(),
                        Values::Multiple(vec!["first".into(), "second".into()]),
                    )]
                    .into(),
                    present: vec!["x-required".into()],
                    absent: vec!["x-unwanted".into()],
                },
                json: Some(json!({"nested": [{"id": 8, "message": "ok"}], "missing": true})),
                body: None,
                body_base64: None,
                trailers: Headers::default(),
            },
            upstream: Upstream {
                count: 1,
                method: None,
                target: Some("/kept".into()),
                headers: Headers::default(),
                body: None,
                json: None,
                body_base64: None,
            },
        };
        let response = Response {
            status: 200,
            headers: vec![
                ("X-Repeat".into(), b"second".to_vec()),
                ("x-repeat".into(), b"first".to_vec()),
                ("x-unwanted".into(), b"yes".to_vec()),
            ],
            body: br#"{"nested":[{"id":99,"message":"ok","extra":true}]}"#.to_vec(),
            trailers: Vec::new(),
        };
        let rules = Normalization {
            response_json: vec!["/nested/0/id".into()],
            ..Normalization::default()
        };
        let diff = compare(&expected, &response, &[], &rules).join("\n");
        for mismatch in [
            "response.status",
            "headers.x-repeat",
            "headers.x-required",
            "headers.x-unwanted",
            "response.json/missing",
            "upstream.count",
        ] {
            assert!(diff.contains(mismatch), "{diff}");
        }
        assert!(!diff.contains("/nested/0/id"));
        assert!(!diff.contains("/nested/0/message"));
    }

    #[test]
    fn normalization_keeps_header_presence_and_value_count() {
        let expected = Headers {
            equals: [("date".into(), Values::One("placeholder".into()))].into(),
            ..Headers::default()
        };
        let mut diff = Vec::new();
        let rules = ["DATE".to_owned()];
        compare_headers(
            &mut diff,
            "headers",
            &expected,
            &vec![("Date".into(), b"today".to_vec())],
            &rules,
        );
        assert!(diff.is_empty());
        compare_headers(&mut diff, "headers", &expected, &vec![], &rules);
        assert_eq!(diff.len(), 1);
    }

    #[test]
    fn body_request_id_must_match_the_response_header() {
        let expected = "error\nrequest_id: ${REQUEST_ID}\n";
        let mut response = Response {
            status: 404,
            headers: vec![("X-Kong-Request-Id".into(), b"abc".to_vec())],
            body: b"error\nrequest_id: abc\n".to_vec(),
            trailers: Vec::new(),
        };
        let mut diff = Vec::new();
        compare_body_with_request_id(&mut diff, expected, &response);
        assert!(diff.is_empty());

        response.body = b"error\nrequest_id: wrong\n".to_vec();
        compare_body_with_request_id(&mut diff, expected, &response);
        assert_eq!(diff.len(), 1);

        response.headers.clear();
        compare_body_with_request_id(&mut diff, expected, &response);
        assert_eq!(diff.len(), 2);
    }
}
