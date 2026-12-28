#![allow(dead_code, reason = "test binaries use different guest fixtures")]

use std::{fs, path::Path, process::Command, sync::OnceLock};
use wit_component::ComponentEncoder;

pub struct Guests {
    pub header_auth: Vec<u8>,
    pub fixture: Vec<u8>,
    pub phases: Vec<u8>,
    pub host: Vec<u8>,
    pub http_auth: Vec<u8>,
    pub rewrite_body: Vec<u8>,
}

pub fn guests() -> &'static Guests {
    static GUESTS: OnceLock<Guests> = OnceLock::new();
    GUESTS.get_or_init(|| {
        let output = Command::new(env!("CARGO"))
            .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sdk"))
            .args([
                "build",
                "--locked",
                "--release",
                "--target",
                "wasm32-unknown-unknown",
                "-p",
                "header-auth",
                "-p",
                "http-auth",
                "-p",
                "rewrite-body",
                "-p",
                "kyorux-plugin",
                "--lib",
                "--example",
                "load-fixture",
                "--example",
                "phase-fixture",
                "--example",
                "host-fixture",
                "--message-format=json-render-diagnostics",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "guest build failed (install the target with rustup target add wasm32-unknown-unknown)\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let artifacts: Vec<_> = String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|message| message["reason"] == "compiler-artifact")
            .collect();
        let read = |filename: &str| {
            let path = artifacts
                .iter()
                .filter_map(|message| message["filenames"].as_array())
                .flatten()
                .filter_map(serde_json::Value::as_str)
                .find(|path| Path::new(path).file_name().is_some_and(|name| name == filename))
                .unwrap_or_else(|| panic!("missing guest artifact {filename}"));
            fs::read(path).unwrap()
        };
        Guests {
            header_auth: read("header_auth.wasm"),
            fixture: read("load_fixture.wasm"),
            phases: read("phase_fixture.wasm"),
            host: read("host_fixture.wasm"),
            http_auth: read("http_auth.wasm"),
            rewrite_body: read("rewrite_body.wasm"),
        }
    })
}

pub fn component(core: &[u8]) -> Vec<u8> {
    ComponentEncoder::default()
        .module(core)
        .unwrap()
        .validate(true)
        .encode()
        .unwrap()
}
