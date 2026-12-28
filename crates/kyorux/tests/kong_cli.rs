//! Kong commands that work on files, the prefix and the database.

// The other tests that start containers use the rest.
#[allow(dead_code)]
mod support;

use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Output};
use std::time::Duration;

use kyorux_config::Config;
use kyorux_test_support::{EPHEMERAL, Gateway, connect};
use openssl::x509::X509;
use serde_json::{Value, json};

use support::{Docker, IMAGE, PG, admin, database, docker, wait};

const BIN: &str = env!("CARGO_BIN_EXE_kyorux");

fn kong(dir: &Path, args: &[&str]) -> Command {
    let mut command = kyorux_test_support::command(BIN);
    command
        .arg0("kong")
        .current_dir(dir)
        .args(args)
        .env("KONG_PREFIX", dir.join("prefix"))
        .env("KONG_DATABASE", "off")
        .env("KONG_STATUS_LISTEN", "off");
    command
}

fn succeed(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{command:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap()
}

fn fail(command: &mut Command, message: &str) -> Output {
    let output = command.output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{command:?}: {output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(message), "{command:?}: {stderr}");
    output
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn hybrid_gen_cert_writes_a_private_pair_once() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let output = succeed(&mut kong(dir, &["hybrid", "gen_cert"]));
    let (cert, key) = (dir.join("cluster.crt"), dir.join("cluster.key"));
    assert!(
        output.starts_with(
            "Successfully generated certificate/key pairs, they have been written to: '"
        ),
        "{output}"
    );
    assert_eq!((mode(&cert), mode(&key)), (0o644, 0o600));
    let pem = fs::read(&key).unwrap();
    assert!(pem.starts_with(b"-----BEGIN PRIVATE KEY-----"));
    let parsed = X509::from_pem(&fs::read(&cert).unwrap()).unwrap();
    let private = openssl::pkey::PKey::private_key_from_pem(&pem).unwrap();
    assert!(parsed.public_key().unwrap().public_eq(&private));
    assert_eq!(
        parsed.not_before().diff(parsed.not_after()).unwrap().days,
        1095
    );
    let name = parsed.subject_name().entries().next().unwrap();
    assert_eq!(name.data().as_slice(), b"kong_clustering");

    fail(
        &mut kong(dir, &["hybrid", "gen_cert"]),
        "already exists.\nWill not overwrite it.",
    );
    assert_eq!(fs::read(&key).unwrap(), pem);
    succeed(&mut kong(
        dir,
        &["hybrid", "gen_cert", "-d", "2", "a.crt", "a.key"],
    ));
    let short = X509::from_pem(&fs::read(dir.join("a.crt")).unwrap()).unwrap();
    assert_eq!(short.not_before().diff(short.not_after()).unwrap().days, 2);
    fail(
        &mut kong(dir, &["hybrid", "gen_cert", "b.crt"]),
        "both cert and key path needs to be provided",
    );
    // An existing key must not leave a certificate without its key behind.
    fail(
        &mut kong(dir, &["hybrid", "gen_cert", "c.crt", "a.key"]),
        "a.key already exists.",
    );
    assert!(!dir.join("c.crt").exists());
}

#[test]
fn config_init_writes_a_file_that_parses() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    succeed(&mut kong(dir, &["config", "init"]));
    let output = succeed(&mut kong(dir, &["config", "parse", "kong.yml"]));
    assert!(output.contains("parse successful"), "{output}");
    fs::write(dir.join("kong.yml"), "mine").unwrap();
    fail(
        &mut kong(dir, &["config", "init"]),
        "kong.yml already exists.\nWill not overwrite it.",
    );
    assert_eq!(fs::read(dir.join("kong.yml")).unwrap(), b"mine");
    succeed(&mut kong(dir, &["config", "init", "other.yml"]));
}

#[test]
fn unknown_commands_and_missing_databases_are_explained() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    for (args, message) in [
        (&["config", "db_export"][..], "only works with a database"),
        (
            &["config", "db_import", "kong.yml"],
            "using the /config endpoint",
        ),
        (&["config", "other"], "No such command for config: other"),
        (&["vault", "other"], "No such command for vault: other"),
        (&["hybrid", "other"], "No such command for hybrid: other"),
        (&["other"], "No such command: other"),
        (&["prepare", "--nginx-conf", "x"], "It has no nginx"),
    ] {
        fail(&mut kong(dir, args), message);
    }
    assert!(!dir.join("kong.yml").exists());
    assert!(succeed(&mut kong(dir, &["roar"])).starts_with("Kong, Monolith destroyer.\n"));
}

#[test]
fn vault_get_prints_only_the_value() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let file = dir.join("kong.yml");
    fs::write(
        &file,
        "_format_version: '3.0'\nvaults: [{name: env, prefix: my-env, config: {prefix: SECRETS_}}]",
    )
    .unwrap();
    for reference in [
        "env/secrets-test",
        "{vault://env/secrets-test}",
        "my-env/test",
    ] {
        let output = kong(dir, &["vault", "get", reference])
            .env("KONG_DECLARATIVE_CONFIG", &file)
            .env("SECRETS_TEST", "a value")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, b"a value\n");
        assert_eq!(output.stderr, b"");
    }
    // Reading a secret leaves nothing in the prefix, logs included.
    assert!(!dir.join("prefix").exists());
    for (args, message) in [
        (
            &["vault", "get"][..],
            "the 'get' command needs a <reference>",
        ),
        (&["vault", "get", "none/x"], "could not find vault (none)"),
        (
            &["vault", "get", "env/kyorux-missing"],
            "could not get value from external vault",
        ),
    ] {
        assert!(fail(&mut kong(dir, args), message).stdout.is_empty());
    }
}

#[test]
fn only_checks_accept_a_secret_that_is_missing_here() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let write = |status: u32, method: &str| {
        let plugins = format!(
            r#"_format_version: "3.0"
plugins:
- name: http-log
  config: {{http_endpoint: "http://log.test", method: {method}, headers: {{x-token: "{{vault://env/kyorux-missing}}"}}}}
- name: request-termination
  config: {{status_code: {status}}}
"#
        );
        fs::write(dir.join("kong.yml"), plugins).unwrap();
    };
    fs::write(
        dir.join("kong.conf"),
        "declarative_config = kong.yml\nadmin_listen = off\nproxy_listen = 127.0.0.1:0\nnginx_daemon = off\n",
    )
    .unwrap();
    let parse = ["config", "parse", "kong.yml"];
    let check = ["check", "kong.conf"];
    write(200, "POST");
    for args in [&parse[..], &check] {
        let output = kong(dir, args).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(stderr.lines().count(), 1, "{stderr}");
        assert!(stderr.contains("config.headers.x-token"), "{stderr}");
        assert!(!stderr.contains("kyorux-missing"), "{stderr}");
        let output = kong(dir, args)
            .env("KYORUX_MISSING", "value")
            .output()
            .unwrap();
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
    }
    // The same plugin and the others are still validated.
    for (status, method, field) in [(9999, "POST", "status_code"), (200, "NOPE", "method")] {
        write(status, method);
        for args in [&parse[..], &check] {
            fail(&mut kong(dir, args), field);
        }
    }
    // A node could not serve this configuration.
    write(200, "POST");
    fail(
        &mut kong(dir, &["start", "-c", "kong.conf"]),
        "no valid configuration",
    );
    fs::write(dir.join("other.yml"), "_format_version: '3.0'\n").unwrap();
    let _node = Gateway::start(
        kong(dir, &["start", "-c", "kong.conf"]).env("KONG_DECLARATIVE_CONFIG", "other.yml"),
    );
    fail(&mut kong(dir, &["restart", "-c", "kong.conf"]), "x-token");
    succeed(&mut kong(dir, &["health"]));
}

#[test]
fn prepare_is_idempotent_and_leaves_a_running_node_alone() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let prepare = || {
        let mut command = kong(dir, &["prepare"]);
        command
            .env("KONG_ADMIN_LISTEN", "off")
            .env("KONG_PROXY_LISTEN", EPHEMERAL);
        command
    };
    fail(
        prepare().env("KONG_ROUTER_FLAVOR", "invalid"),
        "router_flavor",
    );
    assert!(!dir.join("prefix").exists());
    for first in [true, false] {
        let output = prepare().output().unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(!output.stdout.is_empty(), first, "{output:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("Run 'kong start' instead"));
        assert!(dir.join("prefix/logs/error.log").exists());
        assert!(!dir.join("prefix/nginx.conf").exists());
    }
    let gateway = Gateway::start(
        kong(dir, &["start"])
            .env("KONG_NGINX_DAEMON", "off")
            .env("KONG_ADMIN_LISTEN", "off")
            .env("KONG_PROXY_LISTEN", EPHEMERAL),
    );
    succeed(&mut prepare());
    succeed(&mut kong(dir, &["health"]));
    drop(gateway);
}

#[test]
fn restart_replaces_a_node_only_with_a_valid_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let file = dir.join("kong.yml");
    fs::write(&file, "_format_version: '3.0'\n").unwrap();
    let run = |action: &str| {
        let mut command = kong(dir, &[action]);
        command
            .env("KONG_NGINX_DAEMON", "off")
            .env("KONG_ADMIN_LISTEN", "off")
            .env("KONG_PROXY_LISTEN", EPHEMERAL)
            .env("KONG_DECLARATIVE_CONFIG", &file);
        command
    };
    // Kong starts a node that is not running, as a container command does.
    let first = Gateway::start(&mut run("restart"));
    let address = first.addr("proxy");
    fail(
        run("restart").env("KONG_ROUTER_FLAVOR", "invalid"),
        "router_flavor",
    );
    fs::write(&file, "_format_version: '3.0'\nservices: [{name: x}]").unwrap();
    fail(&mut run("restart"), "services[0]");
    succeed(&mut kong(dir, &["health"]));
    drop(connect(address, Duration::from_secs(3)));

    fs::write(&file, "_format_version: '3.0'\n").unwrap();
    let second = Gateway::start(&mut run("restart"));
    drop(connect(second.addr("proxy"), Duration::from_secs(3)));
    succeed(&mut kong(dir, &["health"]));
    assert!(std::net::TcpStream::connect(address).is_err());
}

fn on(mut command: Command, db: SocketAddr, name: &str) -> Command {
    command
        .env("KONG_DATABASE", "postgres")
        .env("KONG_PG_HOST", db.ip().to_string())
        .env("KONG_PG_PORT", db.port().to_string())
        .env("KONG_PG_PASSWORD", "test")
        .env("KONG_PG_DATABASE", name)
        .env("KONG_KYORUX_CREDENTIAL_ENCRYPTION", "on")
        .env("KONG_KYORUX_CREDENTIAL_ENCRYPTION_KEY", MASTER);
    command
}

const MASTER: &str = "S0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0s=";

/// A declarative file in a form that does not depend on order, nulls or the
/// spelling of numbers. Imports set `updated_at`, and only Lua exports the
/// deprecated copies of `config.redis`, so both are left out.
fn normalized(text: &str) -> Value {
    fn clean(value: &mut Value) {
        match value {
            Value::Object(fields) => {
                fields.remove("updated_at");
                fields.retain(|key, value| !value.is_null() && !key.starts_with("redis_"));
                fields.values_mut().for_each(clean);
            }
            Value::Array(items) => items.iter_mut().for_each(clean),
            Value::Number(number) => *value = json!(number.as_f64()),
            _ => {}
        }
    }
    let mut document = Config::declarative_document(text).unwrap();
    clean(&mut document);
    // The first migration leaves this null and every import sets it.
    if let Some(parameter) = document["parameters"][0].as_object_mut() {
        parameter.remove("created_at");
    }
    for rows in document.as_object_mut().unwrap().values_mut() {
        if let Some(rows) = rows.as_array_mut() {
            rows.sort_by_key(|row| row["id"].to_string());
        }
    }
    document
}

#[test]
#[ignore = "requires Docker, curl, the Kyorux oracle and postgres:16-alpine"]
fn database_export_and_import_round_trip() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
    let mut net = Docker::new();
    let (pg, db) = database(&mut net);
    let sql = |name: &str, statement: &str| {
        docker(&[
            "exec", &pg, "psql", "-U", "kong", "-d", name, "-Atqc", statement,
        ])
    };
    for name in ["lua_copy", "rust_copy"] {
        sql("kong", &format!("CREATE DATABASE {name}"));
        succeed(&mut on(
            kong(dir, &["migrations", "bootstrap", "-q"]),
            db,
            name,
        ));
    }

    let node = Gateway::start(
        on(kong(dir, &["start"]), db, "kong")
            .env("KONG_NGINX_DAEMON", "off")
            .env("KONG_PROXY_LISTEN", EPHEMERAL)
            .env("KONG_ADMIN_LISTEN", EPHEMERAL)
            .env("KONG_DB_UPDATE_FREQUENCY", "0.2")
            .env("KONG_DB_UPDATE_PROPAGATION", "0")
            // Only the gateway can read this secret.
            .env("KYORUX_MISSING", "value"),
    );
    let api = node.addr("admin");
    fs::write(
        dir.join("input.yml"),
        r#"
_format_version: "3.0"
services:
- name: on
  url: http://backend.test:8080/base
  tags: ["yes", "1_000"]
  routes:
  - name: route
    paths: [/a]
    headers: {x-version: ["0x1F"]}
  - paths: [/unnamed]
  - name: tcp
    protocols: [tcp]
    sources: [{port: 9000}]
    destinations: [{ip: 10.0.0.0/8}]
  plugins:
  - name: key-auth
  - name: rate-limiting
    config: {minute: 5, policy: redis, redis_host: redis.test, redis_port: 6380}
  - name: response-ratelimiting
    config: {limits: {calls: {minute: 5}}, policy: cluster}
  - name: http-log
    config: {http_endpoint: "http://log.test", headers: {x-token: "{vault://env/kyorux-missing}"}}
consumers:
- username: alice
  keyauth_credentials:
  - key: alice-key
  basicauth_credentials:
  - {username: alice, password: alice-password}
upstreams:
- name: backend.test
  targets: [{target: "127.0.0.1:9000", weight: 10}]
vaults:
- {name: env, prefix: my-env, config: {prefix: SECRETS_}}
"#,
    )
    .unwrap();
    let import = |name: &str, file: &str| on(kong(dir, &["config", "db_import", file]), db, name);
    let output = import("kong", "input.yml").output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let warning = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        warning.matches("config.headers.x-token").count(),
        1,
        "{warning}"
    );
    let output = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        output,
        "parse successful, beginning import\nimport successful\n"
    );
    wait("the running node to notice the import", || {
        admin(api, "GET", "/services/on", Value::Null).status == 200
    });
    let redis = sql(
        "kong",
        "SELECT config->'redis'->>'port', config ? 'redis_port' FROM plugins WHERE name = 'rate-limiting'",
    );
    assert_eq!(redis, "6380|f");
    let stored = sql("kong", "SELECT key FROM keyauth_credentials");
    assert!(stored.starts_with("$kyorux-det$v1$"), "{stored}");

    // Vault aliases come from the database.
    let output = succeed(
        on(kong(dir, &["vault", "get", "my-env/test"]), db, "kong").env("SECRETS_TEST", "value"),
    );
    assert_eq!(output, "value\n");

    // The export matches Lua's, in cleartext where Lua's is.
    let export = |name: &str, file: &str| on(kong(dir, &["config", "db_export", file]), db, name);
    assert_eq!(succeed(&mut export("kong", "rust.yml")), "");
    assert_eq!(mode(&dir.join("rust.yml")), 0o600);
    let rust = fs::read_to_string(dir.join("rust.yml")).unwrap();
    // The oracle's user reads the file through a mount.
    fs::set_permissions(dir.join("rust.yml"), fs::Permissions::from_mode(0o644)).unwrap();
    assert!(rust.contains("alice-key"), "{rust}");
    assert!(!rust.contains("alice-password"), "{rust}");
    let failed = fail(
        &mut export("kong", "rust.yml"),
        "rust.yml already exists. Will not overwrite it.",
    );
    assert!(!String::from_utf8_lossy(&failed.stderr).contains("alice-key"));
    let master = format!("KONG_KYORUX_CREDENTIAL_ENCRYPTION_KEY={MASTER}");
    let mount = format!("{}:/data:ro", dir.display());
    let mut lua = |database: &str, script: &str| {
        let database = format!("KONG_PG_DATABASE={database}");
        let mut args = PG.to_vec();
        args.extend(["-e", "KONG_KYORUX_CREDENTIAL_ENCRYPTION=on"]);
        args.extend(["-e", &master, "-e", &database, "-v", &mount]);
        args.extend([IMAGE, "sh", "-ec", script]);
        net.run(&args)
    };
    let oracle = lua(
        "kong",
        "kong config db_export /tmp/lua.yml && cat /tmp/lua.yml",
    );
    assert_eq!(normalized(&rust), normalized(&oracle));

    // Each engine reads the other's file into an empty database.
    lua("lua_copy", "kong config db_import /data/rust.yml");
    fs::write(dir.join("lua.yml"), &oracle).unwrap();
    succeed(&mut import("rust_copy", "lua.yml"));
    for name in ["lua_copy", "rust_copy"] {
        let file = format!("{name}.yml");
        succeed(&mut export(name, &file));
        let copy = fs::read_to_string(dir.join(file)).unwrap();
        assert_eq!(normalized(&copy), normalized(&rust), "{name}");
    }
    let stored = sql("rust_copy", "SELECT key FROM keyauth_credentials");
    assert!(stored.starts_with("$kyorux-det$v1$"), "{stored}");

    // Named entities keep their IDs. Unnamed ones are new on each import.
    succeed(&mut import("kong", "input.yml"));
    assert_eq!(sql("kong", "SELECT count(*) FROM services"), "1");
    assert_eq!(sql("kong", "SELECT count(*) FROM routes"), "4");
    assert_eq!(sql("kong", "SELECT count(*) FROM keyauth_credentials"), "1");

    // A conflict anywhere in the file leaves the database as it was.
    fs::write(
        dir.join("conflict.yml"),
        "_format_version: '3.0'\nservices:\n- {name: first, host: a.test}\n- {id: 5a5b7f1e-3c0f-4d0e-9d0c-1f2e3d4c5b6a, name: on, host: b.test}\n",
    )
    .unwrap();
    fail(
        &mut import("kong", "conflict.yml"),
        "Failed importing:\nservices: UNIQUE violation",
    );
    fs::write(
        dir.join("invalid.yml"),
        "_format_version: '3.0'\nservices:\n- {name: first, host: a.test}\n- {name: second, port: -1}\n",
    )
    .unwrap();
    fail(
        &mut import("kong", "invalid.yml"),
        "Failed parsing:\nservices[1]",
    );
    assert_eq!(sql("kong", "SELECT count(*) FROM services"), "1");
}
