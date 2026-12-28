#[path = "../../kyorux-wasm/tests/support/mod.rs"]
mod guests;

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::os::unix::{fs::symlink, process::CommandExt};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use kyorux_test_support::{
    EPHEMERAL, Gateway, Listen, command, connect, listen_tcp, serve_command,
};
use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_kyorux");
const TIMEOUT: Duration = Duration::from_secs(15);
const BASE: &str = "_format_version: '3.0'\nroutes: [{name: test, paths: [/]}]\n";
const AUTH: &str = "plugins: [{name: header-auth, config: {keys: [good]}}]\n";

fn auth() -> Vec<u8> {
    guests::component(&guests::guests().header_auth)
}

fn replace(mut bytes: Vec<u8>, old: &[u8], new: &[u8]) -> Vec<u8> {
    assert_eq!(old.len(), new.len());
    let mut count = 0;
    while let Some(i) = bytes.windows(old.len()).position(|w| w == old) {
        bytes[i..i + old.len()].copy_from_slice(new);
        count += 1;
    }
    assert!(count > 0);
    bytes
}

struct Folder(tempfile::TempDir);

impl Folder {
    fn new() -> Self {
        let dir = Self(tempfile::tempdir().unwrap());
        fs::create_dir(dir.path()).unwrap();
        dir
    }

    fn path(&self) -> std::path::PathBuf {
        self.0.path().join("plugins")
    }

    fn install(&self, bytes: &[u8]) {
        fs::write(self.path().join("file.wasm"), bytes).unwrap();
    }

    fn config(&self, document: &str) -> std::path::PathBuf {
        let path = self.0.path().join("config.yml");
        fs::write(&path, document).unwrap();
        path
    }

    fn check(&self, doc: &str) -> Command {
        let mut cmd = command(BIN);
        cmd.args(["config", "check", "--file"])
            .arg(self.config(doc))
            .env("KONG_KYORUX_PLUGIN_DIR", self.path());
        cmd
    }

    fn serve(&self, doc: Option<&str>) -> Command {
        let mut cmd = serve_command(BIN, &[Listen::Http, Listen::Admin]);
        cmd.args([
            "--listen",
            EPHEMERAL,
            "--admin-listen",
            EPHEMERAL,
            "--threads",
            "1",
        ])
        .env("KONG_KYORUX_PLUGIN_DIR", self.path())
        .env("KONG_DATABASE", "off")
        .env("KONG_LOG_LEVEL", "info");
        if let Some(doc) = doc {
            cmd.arg("--config").arg(self.config(doc));
        }
        cmd
    }
}

fn expect(cmd: &mut Command, errors: &[&str]) {
    let output = cmd.output().unwrap();
    let logs = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.status.success(), errors.is_empty(), "{logs}");
    for error in errors {
        assert!(logs.contains(error), "missing {error}: {logs}");
    }
}

#[test]
fn folder_plugin_is_enabled_with_bundled() {
    let dir = Folder::new();
    dir.install(&auth());
    for name in ["README", "metadata", ".hidden.wasm"] {
        fs::write(dir.path().join(name), b"ignored").unwrap();
    }
    let gateway = Gateway::start(&mut dir.serve(Some(&format!("{BASE}{AUTH}"))));
    assert!(get(&gateway).contains("Unauthorized"), "{}", gateway.logs());
    let logs = gateway.logs();
    let warnings: Vec<_> = logs
        .lines()
        .filter(|line| line.contains("ignoring entries"))
        .collect();
    assert_eq!(warnings.len(), 1, "{logs}");
    assert!(warnings[0].contains("README") && warnings[0].contains("metadata"));
    assert!(!warnings[0].contains(".hidden.wasm"));

    assert!(
        logs.lines()
            .any(|line| ["file.wasm", "header-auth", "1.0.0", "sha256"]
                .iter()
                .all(|s| line.contains(s))),
        "{logs}"
    );
    let admin = exchange(gateway.addr("admin"), "GET", "/", "");
    let config: Value = serde_json::from_str(admin.split_once("\r\n\r\n").unwrap().1).unwrap();
    let config = &config["configuration"];
    assert_eq!(config["kyorux_plugin_dir"], dir.path().to_str().unwrap());
    for (key, value) in [
        ("memory", "16777216"),
        ("instances", "128"),
        ("cpu_ms", "50"),
    ] {
        assert_eq!(config[format!("kyorux_plugin_{key}")], value);
    }
}

#[test]
fn explicit_plugins_list_must_name_it() {
    let dir = Folder::new();
    dir.install(&auth());
    for names in ["bundled,jwt", "off"] {
        expect(
            dir.check(BASE).env("KONG_PLUGINS", names),
            &["file.wasm", "header-auth", "plugins"],
        );
    }
    expect(
        dir.check(&format!("{BASE}{AUTH}"))
            .env("KONG_PLUGINS", "header-auth"),
        &[],
    );
}

#[test]
fn bundled_name_is_rejected() {
    let dir = Folder::new();
    dir.install(&replace(auth(), b"header-auth", b"proxy-cache"));
    expect(
        &mut dir.check(BASE),
        &["file.wasm", "proxy-cache", "bundled"],
    );
}

#[test]
fn duplicate_name_names_both_files() {
    let dir = Folder::new();
    dir.install(&auth());
    symlink("file.wasm", dir.path().join("duplicate.wasm")).unwrap();
    expect(
        &mut dir.check(BASE),
        &["file.wasm", "duplicate.wasm", "header-auth"],
    );
}

#[test]
fn invalid_file_prevents_start() {
    let dir = Folder::new();
    dir.install(b"broken");
    expect(
        serve_command(BIN, &[])
            .arg("--config")
            .arg(dir.config(BASE))
            .env("KONG_KYORUX_PLUGIN_DIR", dir.path())
            .arg("--prefix")
            .arg(dir.0.path()),
        &["file.wasm", "component"],
    );
}

#[test]
fn directory_rules_and_size_limits() {
    let dir = Folder::new();
    expect(&mut dir.check(BASE), &[]);
    expect(
        dir.check(BASE)
            .env("KONG_KYORUX_PLUGIN_DIR", dir.path().join("missing")),
        &["missing"],
    );
    fs::create_dir(dir.path().join("nested.wasm")).unwrap();
    fs::write(dir.path().join(".hidden.wasm"), b"invalid").unwrap();
    fs::write(dir.path().join("notes"), b"invalid").unwrap();
    fs::write(dir.path().join("..data"), auth()).unwrap();
    symlink("..data", dir.path().join("file.wasm")).unwrap();
    expect(&mut dir.check(&format!("{BASE}{AUTH}")), &[]);
    let file = fs::File::create(dir.path().join("large.wasm")).unwrap();
    file.set_len((32 << 20) + 1).unwrap();
    expect(&mut dir.check(BASE), &["large.wasm", "32 MiB"]);
    file.set_len(32 << 20).unwrap();
    for i in 0..8 {
        symlink("large.wasm", dir.path().join(format!("{i}.wasm"))).unwrap();
    }
    expect(&mut dir.check(BASE), &["256 MiB"]);
}

#[test]
fn validates_each_limit() {
    let dir = Folder::new();
    for (name, value) in [
        ("memory", "0"),
        ("cpu_ms", "-1"),
        ("instances", "1.5"),
        ("http_allow", "*.example.com:443"),
        ("http_connect_timeout_ms", "0"),
        ("http_timeout_ms", "-1"),
        ("http_calls", "0"),
        ("counter_entries", "0"),
        ("counter_size", "1k"),
    ] {
        let key = format!("kyorux_plugin_{name}");
        expect(
            dir.check(BASE)
                .env(format!("KONG_{}", key.to_uppercase()), value),
            &[&key],
        );
    }
    dir.install(&auth());
    expect(
        dir.check(BASE).env("KONG_KYORUX_PLUGIN_MEMORY", "1"),
        &["file.wasm", "memory"],
    );
}

#[test]
fn config_parse_validates_folder_plugins() {
    let dir = Folder::new();
    dir.install(&auth());
    let conf = dir.0.path().join("kong.conf");
    let file = dir.config(&format!("{BASE}{AUTH}"));
    fs::write(
        &conf,
        format!(
            "database = off\nkyorux_plugin_dir = {}\ndeclarative_config = {}\n",
            dir.path().display(),
            file.display()
        ),
    )
    .unwrap();
    let mut parse = command(BIN);
    parse
        .arg0("kong")
        .args(["config", "parse", "-c"])
        .arg(&conf)
        .arg(file);
    expect(&mut parse, &[]);
    expect(command(BIN).arg0("kong").arg("check").arg(&conf), &[]);
    dir.config(&format!("{BASE}plugins: [{{name: header-auth}}]"));
    expect(&mut parse, &["header-auth", "keys"]);
}

#[test]
fn route_with_folder_and_lua_plugin_is_rejected() {
    let dir = Folder::new();
    dir.install(&auth());
    let base = "_format_version: '3.0'\nconsumers: [{username: alice}]\nservices: [{name: backend, url: 'http://127.0.0.1:9', routes: [{name: a, paths: [/a]}, {name: b, paths: [/b]}]}]\n";
    for (wasm, lua) in [
        ("", "route: a"),
        ("service: backend", "consumer: alice"),
        ("route: b", "service: backend"),
        ("consumer: alice", ""),
        ("route: a", "route: b"),
    ] {
        let doc = format!(
            "{base}plugins: [{{name: header-auth, config: {{keys: [good]}}, {wasm}}}, {{name: custom-lua, {lua}}}]"
        );
        let errors = if lua == "route: b" {
            &[][..]
        } else {
            &["header-auth", "custom-lua", "sidecar"][..]
        };
        expect(
            dir.check(&doc).args(["--lua-sidecar", "127.0.0.1:8000"]),
            errors,
        );
    }
}

#[test]
fn rejects_stream_routes_and_protocols() {
    let dir = Folder::new();
    dir.install(&auth());
    let base = "_format_version: '3.0'\nservices: [{name: tcp, url: 'tcp://127.0.0.1:9', routes: [{name: stream, protocols: [tcp], destinations: [{port: 8000}]}]}]\n";
    expect(
        &mut dir.check(&format!(
            "{base}plugins: [{{name: header-auth, config: {{keys: [good]}}}}]"
        )),
        &[],
    );
    for scope in ["route: stream", "service: tcp", "protocols: [tcp]"] {
        expect(
            &mut dir.check(&format!(
                "{base}plugins: [{{name: header-auth, config: {{keys: [good]}}, {scope}}}]"
            )),
            &["header-auth", "stream"],
        );
    }
}

fn exchange(addr: SocketAddr, method: &str, path: &str, body: &str) -> String {
    exchange_with_headers(addr, method, path, body, "")
}

fn exchange_with_headers(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: &str,
    headers: &str,
) -> String {
    let mut socket = connect(addr, TIMEOUT);
    write!(socket,"{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n{body}",body.len()).unwrap();
    let mut response = String::new();
    socket.read_to_string(&mut response).unwrap();
    response
}

fn get(gateway: &Gateway) -> String {
    exchange(gateway.addr("proxy"), "GET", "/", "")
}

fn wait(gateway: &Gateway, condition: impl Fn() -> bool) {
    let end = Instant::now() + TIMEOUT;
    while !condition() {
        assert!(Instant::now() < end, "{}", gateway.logs());
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn changed_file_is_ignored_until_sighup() {
    let dir = Folder::new();
    dir.install(&auth());
    let gateway = Gateway::start(&mut dir.serve(Some(&format!("{BASE}{AUTH}"))));
    dir.install(&replace(auth(), b"Unauthorized", b"Authenticate"));
    assert!(get(&gateway).contains("Unauthorized"));
    gateway.hup();
    wait(&gateway, || get(&gateway).contains("Authenticate"));
}

#[test]
fn sighup_with_truncated_file_keeps_running_configuration() {
    let dir = Folder::new();
    dir.install(&auth());
    let gateway = Gateway::start(&mut dir.serve(Some(&format!("{BASE}{AUTH}"))));
    dir.install(&auth()[..16]);
    dir.config(BASE);
    gateway.hup();
    wait(&gateway, || {
        gateway
            .logs()
            .lines()
            .any(|l| l.contains("file.wasm") && l.contains("component"))
    });
    assert!(get(&gateway).contains("Unauthorized"));
    fs::rename(dir.path(), dir.0.path().join("gone")).unwrap();
    gateway.hup();
    wait(&gateway, || gateway.logs().contains("No such file"));
    assert!(get(&gateway).contains("Unauthorized"));
}

#[test]
fn removing_a_used_plugin_rejects_reload() {
    let dir = Folder::new();
    dir.install(&auth());
    let gateway = Gateway::start(
        dir.serve(Some(&format!("{BASE}{AUTH}")))
            .args(["--lua-sidecar", "127.0.0.1:9"]),
    );
    fs::remove_file(dir.path().join("file.wasm")).unwrap();
    gateway.hup();
    wait(&gateway, || {
        gateway
            .logs()
            .lines()
            .any(|l| l.contains("rejected") && l.contains("header-auth"))
    });
    assert!(get(&gateway).contains("Unauthorized"));
}

#[test]
fn sighup_rescans_with_post_config() {
    let dir = Folder::new();
    dir.install(&auth());
    let gateway = Gateway::start(&mut dir.serve(None));
    dir.install(&replace(auth(), b"Unauthorized", b"Authenticate"));
    let doc = json!({"_format_version":"3.0","routes":[{"paths":["/"]}],"plugins":[{"name":"header-auth","config":{"keys":["good"]}}]});
    let response = exchange(gateway.addr("admin"), "POST", "/config", &doc.to_string());
    assert!(response.starts_with("HTTP/1.1 201"), "{response}");
    assert!(get(&gateway).contains("Unauthorized"));
    gateway.hup();
    wait(&gateway, || get(&gateway).contains("Authenticate"));
}

#[test]
fn old_requests_finish_on_old_version() {
    let dir = Folder::new();
    let bytes = guests::component(&guests::guests().phases);
    dir.install(&bytes);
    let listener = listen_tcp("127.0.0.1");
    let doc = format!(
        "_format_version: '3.0'\nservices: [{{name: upstream, url: 'http://{}', routes: [{{name: test, paths: [/]}}]}}]\nplugins: [{{name: phase-fixture}}]",
        listener.local_addr().unwrap()
    );
    let gateway = Gateway::start(&mut dir.serve(Some(&doc)));
    let addr = gateway.addr("proxy");
    let old = thread::spawn(move || exchange(addr, "GET", "/informational", ""));
    listener.set_nonblocking(true).unwrap();
    let end = Instant::now() + TIMEOUT;
    let mut socket = loop {
        if let Ok((socket, _)) = listener.accept() {
            break socket;
        }
        assert!(Instant::now() < end, "{}", gateway.logs());
        thread::sleep(Duration::from_millis(10));
    };
    socket.set_read_timeout(Some(TIMEOUT)).unwrap();
    for line in BufReader::new(&socket).lines() {
        if line.unwrap().is_empty() {
            break;
        }
    }
    dir.install(&replace(bytes, b"x-wasm-status", b"x-neww-status"));
    gateway.hup();
    wait(&gateway, || {
        gateway
            .logs()
            .matches("activated configuration revision")
            .count()
            >= 2
    });
    socket
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        .unwrap();
    let wire = old.join().unwrap();
    assert!(wire.to_lowercase().contains("x-wasm-status: 200"), "{wire}");
}

fn admin_json(gateway: &Gateway, method: &str, path: &str, body: &Value, status: u16) -> Value {
    json_response(
        &exchange(gateway.addr("admin"), method, path, &body.to_string()),
        status,
    )
}

fn json_response(response: &str, status: u16) -> Value {
    assert!(
        response.starts_with(&format!("HTTP/1.1 {status} ")),
        "{response}"
    );
    serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap()
}

#[test]
fn schema_of_folder_plugin_is_served() {
    let dir = Folder::new();
    dir.install(&auth());
    let gateway = Gateway::start(&mut dir.serve(None));
    let schema = admin_json(
        &gateway,
        "GET",
        "/schemas/plugins/header-auth",
        &Value::Null,
        200,
    );
    assert_eq!(schema["name"], "header-auth");
    let config = admin_json(
        &gateway,
        "GET",
        "/plugins/schema/header-auth",
        &Value::Null,
        200,
    );
    assert_eq!(
        schema["fields"][0]["protocols"]["default"],
        json!(["grpc", "grpcs", "http", "https"])
    );
    assert_eq!(config, schema["fields"][1]["config"]);
    assert_eq!(config["fields"][0]["keys"]["encrypted"], true);
}

#[test]
fn plugin_is_listed_as_available_and_enabled() {
    let dir = Folder::new();
    dir.install(&auth());
    let gateway = Gateway::start(&mut dir.serve(Some(&format!("{BASE}{AUTH}"))));
    let root = admin_json(&gateway, "GET", "/", &Value::Null, 200);
    assert!(root["plugins"]["available_on_server"]["header-auth"].is_object());
    assert_eq!(
        root["plugins"]["enabled_in_cluster"],
        json!(["header-auth"])
    );
    assert_eq!(root["configuration"]["loaded_plugins"]["header-auth"], true);
    let list = admin_json(&gateway, "GET", "/plugins/enabled", &Value::Null, 200);
    assert!(
        list["enabled_plugins"]
            .as_array()
            .unwrap()
            .contains(&json!("header-auth"))
    );

    // A replacement with a different name must take effect in both parts of the root response.
    dir.install(&replace(auth(), b"header-auth", b"second-auth"));
    dir.config(&format!(
        "{BASE}{}",
        AUTH.replace("header-auth", "second-auth")
    ));
    gateway.hup();
    wait(&gateway, || {
        let root = admin_json(&gateway, "GET", "/", &Value::Null, 200);
        let name = root["plugins"]["enabled_in_cluster"][0].as_str().unwrap();
        assert_eq!(root["configuration"]["loaded_plugins"][name], true);
        assert!(root["plugins"]["available_on_server"][name].is_object());
        name == "second-auth"
    });
}

#[test]
fn invalid_config_reports_field_path() {
    let dir = Folder::new();
    dir.install(&auth());
    let gateway = Gateway::start(&mut dir.serve(None));
    let path = "/schemas/plugins/validate";
    let errors = admin_json(
        &gateway,
        "POST",
        path,
        &json!({
            "name": "header-auth", "config": {"keys": true}
        }),
        400,
    );
    assert!(!errors["fields"]["config"]["keys"].is_null(), "{errors}");
    let errors = admin_json(
        &gateway,
        "POST",
        path,
        &json!({"name": "header-auth", "protocols": ["tcp"], "config": {"keys": ["good"]}}),
        400,
    );
    assert!(!errors["fields"]["protocols"].is_null(), "{errors}");
    admin_json(
        &gateway,
        "POST",
        path,
        &json!({
            "name": "header-auth", "config": {"keys": ["good"]}
        }),
        200,
    );
}

#[test]
fn read_only_token_masks_encrypted_and_referenceable_fields() {
    let dir = Folder::new();
    dir.install(&guests::component(&guests::guests().phases));
    let token = "folder-test-viewer-token";
    let digest = openssl::sha::sha256(token.as_bytes())
        .map(|b| format!("{b:02x}"))
        .join("");
    let doc = format!(
        "{BASE}plugins: [{{name: phase-fixture, route: test, config: {{key: referenceable-value, encrypted: encrypted-value}}}}]"
    );
    let audit = dir.0.path().join("audit.log");
    let writer = "folder-test-writer-token-for-admin";
    let gateway = Gateway::start(
        dir.serve(Some(&doc))
            .env("KONG_KYORUX_ADMIN_AUTH", "on")
            .env(
                "KONG_KYORUX_ADMIN_AUTH_TOKENS",
                format!("viewer:ro:{digest}"),
            )
            .env("KONG_KYORUX_ADMIN_AUTH_TOKEN", writer)
            .env("KONG_NGINX_DAEMON", "off")
            .env("KONG_KYORUX_ADMIN_AUDIT_READS", "on")
            .env("KONG_KYORUX_ADMIN_AUDIT_LOG", &audit),
    );
    let read = |path: &str| {
        json_response(
            &exchange_with_headers(
                gateway.addr("admin"),
                "GET",
                path,
                "",
                &format!("Kong-Admin-Token: {token}\r\n"),
            ),
            200,
        )
    };
    let list = read("/plugins");
    let row = &list["data"][0];
    let id = row["id"].as_str().unwrap();
    let config = json!({"key": "<redacted>", "encrypted": "<redacted>"});
    assert_eq!(row["config"], config);
    assert_eq!(read(&format!("/plugins/{id}"))["config"], config);
    assert_eq!(read("/routes/test/plugins")["data"][0]["config"], config);

    let rejected = json!({
        "_format_version":"3.0", "routes":[{"paths":["/"], "plugins":[{
            "name":"phase-fixture",
            "config":{"key":"referenceable-value", "encrypted":"encrypted-value", "reject":true}
        }]}]
    });
    let response = json_response(
        &exchange_with_headers(
            gateway.addr("admin"),
            "POST",
            "/config?flatten_errors=1",
            &rejected.to_string(),
            &format!("Kong-Admin-Token: {writer}\r\n"),
        ),
        400,
    );
    assert_eq!(
        response["flattened_errors"][0]["entity"]["config"],
        json!({
            "key":"<redacted>", "encrypted":"<redacted>", "reject":true
        })
    );
    assert_eq!(
        response["flattened_errors"][0]["errors"][0]["field"],
        "config.key"
    );
    let audits = fs::read_to_string(audit).unwrap();
    assert!(audits.contains("kyorux.admin_audit"));
    for output in [response.to_string(), audits, gateway.logs()] {
        for secret in ["referenceable-value", "encrypted-value"] {
            assert!(!output.contains(secret), "{output}");
        }
    }
}

#[test]
fn config_export_requires_write_token_with_or_without_folder() {
    let viewer = "folder-test-viewer-token";
    let digest = openssl::sha::sha256(viewer.as_bytes())
        .map(|b| format!("{b:02x}"))
        .join("");
    let writer = "folder-test-writer-token-for-admin";
    for with_folder in [false, true] {
        let dir = Folder::new();
        let (name, config) = if with_folder {
            dir.install(&guests::component(&guests::guests().phases));
            (
                "phase-fixture",
                json!({"key":"referenceable-value", "encrypted":"encrypted-value"}),
            )
        } else {
            ("key-auth", json!({"key_names":["custom-key"]}))
        };
        let doc = format!("{BASE}plugins: [{{name: {name}, route: test, config: {config}}}]");
        let mut cmd = dir.serve(Some(&doc));
        if !with_folder {
            cmd.env_remove("KONG_KYORUX_PLUGIN_DIR");
        }
        let gateway = Gateway::start(
            cmd.env("KONG_KYORUX_ADMIN_AUTH", "on")
                .env(
                    "KONG_KYORUX_ADMIN_AUTH_TOKENS",
                    format!("viewer:ro:{digest}"),
                )
                .env("KONG_KYORUX_ADMIN_AUTH_TOKEN", writer)
                .env("KONG_NGINX_DAEMON", "off"),
        );
        let read = |token, path, status| {
            json_response(
                &exchange_with_headers(
                    gateway.addr("admin"),
                    "GET",
                    path,
                    "",
                    &format!("Kong-Admin-Token: {token}\r\n"),
                ),
                status,
            )
        };
        for path in ["/config", "/config///"] {
            assert_eq!(read(viewer, path, 403), json!({"message":"Forbidden"}));
        }
        let response = read(writer, "/config", 200);
        let exported = kyorux_config::Config::parse(response["config"].as_str().unwrap()).unwrap();
        assert_eq!(exported.routes().len(), 1);
        assert_eq!(exported.plugins().len(), 1);
        let plugin = &exported.plugins()[0];
        assert_eq!(plugin.name, name);
        assert_eq!(plugin.route, Some(exported.routes()[0].id));
        assert_eq!(
            plugin.config,
            read(writer, "/plugins", 200)["data"][0]["config"]
        );
        for (field, value) in config.as_object().unwrap() {
            assert_eq!(&plugin.config[field], value);
        }
    }
}

#[test]
fn comparator_proof_requires_a_completed_request_phase() {
    let dir = Folder::new();
    dir.install(&auth());
    let gateway = Gateway::start(
        dir.serve(Some(&format!("{BASE}{AUTH}")))
            .env("KYORUX_COMPARE_RUN", "00112233445566778899aabbccddeeff"),
    );
    let marker = "wasm-executed 00112233445566778899aabbccddeeff header-auth";
    assert!(!gateway.logs().contains(marker));
    assert!(get(&gateway).contains("Unauthorized"));
    assert!(gateway.logs().contains(marker));
}

#[test]
fn counter_warning_only_for_implicit_ids() {
    let dir = Folder::new();
    dir.install(&guests::component(&guests::guests().host));
    for (field, expected) in [("", 1), (", id: 00112233-4455-4677-8899-aabbccddeeff", 0)] {
        let gateway = Gateway::start(&mut dir.serve(Some(&format!(
            "{BASE}plugins: [{{name: host-fixture{field}}}]"
        ))));
        let logs = gateway.logs();
        assert_eq!(
            logs.lines()
                .filter(|l| l.contains("host-fixture") && l.contains("explicit id"))
                .count(),
            expected,
            "{logs}"
        );
    }
}

#[test]
fn global_folder_plugin_warns_once_when_stream_routes_are_present() {
    let dir = Folder::new();
    dir.install(&auth());
    let config = format!(
        "_format_version: '3.0'\nroutes:\n- {{name: http, paths: [/]}}\n- {{name: tcp, protocols: [tcp], destinations: [{{port: 9000}}]}}\n{AUTH}"
    );
    let gateway = Gateway::start(&mut dir.serve(Some(&config)));
    for _ in 0..2 {
        assert!(get(&gateway).contains("Unauthorized"), "{}", gateway.logs());
    }
    let logs = gateway.logs();
    assert_eq!(
        logs.lines()
            .filter(|line| {
                line.contains("header-auth") && line.contains("does not run on stream routes")
            })
            .count(),
        1,
        "{logs}"
    );
}
