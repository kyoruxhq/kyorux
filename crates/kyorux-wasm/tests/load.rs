mod support;

use std::time::Duration;

use kyorux_wasm::{Limits, Module};
use support::{component, guests};

fn header_auth() -> &'static [u8] {
    use std::sync::OnceLock;
    static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    BYTES.get_or_init(|| component(&guests().header_auth))
}

fn replace(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    assert_eq!(from.len(), to.len());
    let mut bytes = bytes.to_vec();
    let mut start = 0;
    let mut found = false;
    while let Some(offset) = bytes[start..].windows(from.len()).position(|w| w == from) {
        let index = start + offset;
        bytes[index..index + to.len()].copy_from_slice(to);
        start = index + to.len();
        found = true;
    }
    assert!(found, "fixture marker {:?}", String::from_utf8_lossy(from));
    bytes
}

fn rejected(bytes: &[u8], limits: &Limits) -> String {
    match Module::load(bytes, limits) {
        Ok(_) => panic!("invalid plugin loaded"),
        Err(error) => error.to_string(),
    }
}

#[test]
fn loads_header_auth() {
    let module = Module::load(header_auth(), &Limits::default()).unwrap();
    assert_eq!(module.name(), "header-auth");
    assert_eq!(module.version(), "1.0.0");
    assert_eq!(module.priority(), 1000);
    assert_eq!(module.schema()["name"], "header-auth");
    assert_eq!(module.sha256(), openssl::sha::sha256(header_auth()));
}

#[test]
fn rejects_truncated_file() {
    let error = rejected(&header_auth()[..16], &Limits::default());
    assert!(error.contains("component"), "{error}");
}

#[test]
fn rejects_core_module() {
    let error = rejected(&guests().header_auth, &Limits::default());
    assert!(error.contains("core module"), "{error}");
}

#[test]
fn rejects_unknown_import() {
    let bytes = replace(
        header_auth(),
        b"kyorux:plugin/request",
        b"wasi:some/api-request",
    );
    let error = rejected(&bytes, &Limits::default());
    assert!(error.contains("wasi:some/api-request@0.1.0"), "{error}");
}

#[test]
fn rejects_unknown_export() {
    let core = replace(&guests().header_auth, b"access", b"custom");
    // Component metadata uses the same export name as the core module.
    let error = rejected(&component(&core), &Limits::default());
    assert!(error.contains("custom"), "{error}");
}

#[test]
fn rejects_newer_contract() {
    let core = replace(
        &guests().fixture,
        b"test-contract:0.1.0",
        b"test-contract:0.2.0",
    );
    let error = rejected(&component(&core), &Limits::default());
    assert!(
        error.starts_with(
            "built for contract 0.2.0, this gateway supports 0.1.0, rebuild the plugin"
        ),
        "{error}"
    );
}

#[test]
fn rejects_invalid_schema() {
    let core = replace(&guests().header_auth, b"\"fields\": [", b"\"fields\": 0");
    let error = rejected(&component(&core), &Limits::default());
    assert!(error.contains("schema"), "{error}");

    let core = replace(
        &guests().header_auth,
        b"\"type\": \"record\"",
        b"\"type\": \"number\"",
    );
    let error = rejected(&component(&core), &Limits::default());
    assert!(
        error.contains("schema") && error.contains("config"),
        "{error}"
    );
}

#[test]
fn rejects_schema_name_mismatch() {
    let core = replace(
        &guests().header_auth,
        b"\"name\": \"header-auth\"",
        b"\"name\": \"header-test\"",
    );
    let error = rejected(&component(&core), &Limits::default());
    assert!(
        error.contains("header-auth") && error.contains("header-test"),
        "{error}"
    );
}

#[test]
fn describe_that_loops_times_out() {
    let core = replace(&guests().fixture, b"load-mode:normal", b"load-mode:loop__");
    let limits = Limits {
        cpu: Duration::from_millis(20),
        ..Limits::default()
    };
    let error = rejected(&component(&core), &limits);
    assert!(
        error.contains("describe") && error.contains("time"),
        "{error}"
    );
}

#[test]
fn memory_above_limit_is_refused() {
    let limits = Limits {
        memory: 64 * 1024,
        ..Limits::default()
    };
    let error = rejected(header_auth(), &limits);
    assert!(
        error.contains("instantiat") && error.contains("memory"),
        "{error}"
    );

    let core = replace(&guests().fixture, b"load-mode:normal", b"load-mode:grow__");
    let bytes = component(&core);
    let error = rejected(&bytes, &Limits::default());
    assert!(
        error.contains("describe") && error.contains("memory"),
        "{error}"
    );

    let limits = Limits {
        memory: 32 * 1024 * 1024,
        ..Limits::default()
    };
    Module::load(&bytes, &limits).unwrap();
}

#[test]
fn rejects_static_rules_over_wit_limits() {
    for (mode, expected) in [
        (b"count_", "63 changes"),
        (b"text__", "64 KiB"),
        (b"body__", "1 MiB"),
    ] {
        let marker = [b"load-mode:", mode.as_slice()].concat();
        let core = replace(&guests().fixture, b"load-mode:normal", &marker);
        let error = rejected(&component(&core), &Limits::default());
        assert!(error.contains(expected), "{error}");
    }
}

#[test]
fn rejects_versions_hybrid_cannot_compare() {
    for version in [b"1.0.x", b"1.2. ", b"+.0.0"] {
        let bytes = replace(header_auth(), b"1.0.0", version);
        assert!(rejected(&bytes, &Limits::default()).contains("x.y.z"));
    }
}

#[test]
fn versioned_import_takes_precedence_over_unknown_import() {
    let core = component(&guests().phases);
    let bytes = replace(&core, b"kyorux:plugin/request", b"wasi:some/api-request");
    let bytes = replace(
        &bytes,
        b"kyorux:plugin/runtime@0.1.0",
        b"kyorux:plugin/runtime@0.2.0",
    );
    let error = rejected(&bytes, &Limits::default());
    assert_eq!(
        error,
        "built for contract 0.2.0, this gateway supports 0.1.0, rebuild the plugin"
    );
}

#[test]
fn versioned_export_takes_precedence_over_missing_describe() {
    let name = b"kyorux:plugin/example@0.1.1";
    let len = u8::try_from(name.len()).unwrap();
    let mut bytes = b"\0asm\x0d\0\x01\0".to_vec();
    bytes.extend([5, 3, 1, 1, 0]); // One instance, built from zero exports.
    bytes.extend([11, len + 6, 1, 0, len]); // One named export.
    bytes.extend(name);
    bytes.extend([5, 0, 0]); // Export instance 0 with no type annotation.
    let error = rejected(&bytes, &Limits::default());
    assert_eq!(
        error,
        "built for contract 0.1.1, this gateway supports 0.1.0, rebuild the plugin"
    );
}
