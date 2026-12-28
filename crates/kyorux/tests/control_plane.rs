mod support;

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use kyorux_test_support::{EPHEMERAL, Gateway, Listen, connect, serve_command};
use openssl::ssl::{SslConnector, SslFiletype, SslMethod};
use serde_json::{Value, json};

use support::{Docker, IMAGE, PG, admin, database, docker, published, request, wait};

const BIN: &str = env!("CARGO_BIN_EXE_kyorux");
const LIST: &str = "/clustering/data-planes";

fn certificates(dir: &Path) {
    let openssl = |args: &[&str]| {
        let out = Command::new("openssl")
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    for name in ["shared", "ca", "cp", "dp", "signed", "unlisted"] {
        let cn = if name == "shared" {
            "kong_clustering"
        } else {
            name
        };
        let key = format!("{name}.key");
        let crt = format!("{name}.crt");
        let csr = format!("{name}.csr");
        let subject = format!("/CN={cn}");
        let mut args = vec![
            "req", "-new", "-nodes", "-newkey", "rsa:2048", "-subj", &subject, "-keyout", &key,
        ];
        if matches!(name, "ca" | "shared") {
            args.extend(["-x509", "-days", "1", "-out", &crt]);
            openssl(&args);
        } else {
            args.extend(["-out", &csr]);
            openssl(&args);
            let issuer = if name == "signed" { "shared" } else { "ca" };
            openssl(&[
                "x509",
                "-req",
                "-in",
                &csr,
                "-days",
                "1",
                "-CA",
                &format!("{issuer}.crt"),
                "-CAkey",
                &format!("{issuer}.key"),
                "-CAcreateserial",
                "-out",
                &crt,
            ]);
        }
    }
    // Only the shared test key is mounted in the oracle containers.
    std::fs::set_permissions(
        dir.join("shared.key"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
}

fn rust_cp(dir: &Path, db: SocketAddr, listen: SocketAddr, pki: bool) -> Gateway {
    let mut cmd = serve_command(BIN, &[Listen::Admin, Listen::Http, Listen::Stream]);
    let cert = if pki { "cp" } else { "shared" };
    if pki {
        cmd.env("KONG_CLUSTER_MTLS", "pki")
            .env("KONG_CLUSTER_CA_CERT", dir.join("ca.crt"))
            .env("KONG_CLUSTER_ALLOWED_COMMON_NAMES", "dp");
    }
    // Both proxy addresses are occupied. A CP must leave them alone.
    Gateway::start(
        cmd.args([
            "--admin-listen",
            EPHEMERAL,
            "--listen",
            &db.to_string(),
            "--stream-listen",
            &db.to_string(),
            "--threads",
            "1",
        ])
        .env("KONG_DATABASE", "postgres")
        .env("KONG_PG_HOST", db.ip().to_string())
        .env("KONG_PG_PORT", db.port().to_string())
        .env("KONG_PG_PASSWORD", "test")
        .env("KONG_ROLE", "control_plane")
        .env("KONG_DB_UPDATE_FREQUENCY", "0.2")
        .env("KONG_CLUSTER_LISTEN", listen.to_string())
        .env("KONG_CLUSTER_DATA_PLANE_PURGE_DELAY", "60")
        .env("KONG_CLUSTER_CERT", dir.join(format!("{cert}.crt")))
        .env("KONG_CLUSTER_CERT_KEY", dir.join(format!("{cert}.key"))),
    )
}

fn rust_dp(dir: &Path, cp: SocketAddr, name: &str, pki: bool) -> Gateway {
    let mut cmd = serve_command(BIN, &[Listen::Http, Listen::Status]);
    let cert = if pki { "dp" } else { "shared" };
    if name == "restricted" {
        cmd.env("KONG_PLUGINS", "key-auth");
    }
    if pki {
        cmd.env("KONG_CLUSTER_MTLS", "pki")
            .env("KONG_CLUSTER_CA_CERT", dir.join("ca.crt"))
            .env("KONG_CLUSTER_SERVER_NAME", "cp");
    }
    Gateway::start(
        cmd.args([
            "--listen",
            EPHEMERAL,
            "--status-listen",
            EPHEMERAL,
            "--threads",
            "1",
        ])
        .env("KONG_DATABASE", "off")
        .env("KONG_ROLE", "data_plane")
        .env("KONG_CLUSTER_CONTROL_PLANE", cp.to_string())
        .env("KONG_CLUSTER_DP_LABELS", format!("deployment:{name}"))
        .env("KONG_CLUSTER_CERT", dir.join(format!("{cert}.crt")))
        .env("KONG_CLUSTER_CERT_KEY", dir.join(format!("{cert}.key"))),
    )
}

fn rejected(addr: SocketAddr, dir: &Path, pki: bool, client: Option<&str>) {
    let mut tls = SslConnector::builder(SslMethod::tls_client()).unwrap();
    tls.set_ca_file(dir.join(if pki { "ca.crt" } else { "shared.crt" }))
        .unwrap();
    if let Some(client) = client {
        tls.set_certificate_file(dir.join(format!("{client}.crt")), SslFiletype::PEM)
            .unwrap();
        tls.set_private_key_file(dir.join(format!("{client}.key")), SslFiletype::PEM)
            .unwrap();
    }
    let socket = connect(addr, Duration::from_secs(3));
    if let Ok(mut stream) = tls
        .build()
        .connect(if pki { "cp" } else { "kong_clustering" }, socket)
    {
        // TLS 1.3 may deliver the server's fatal alert on first read.
        let _ = stream.write_all(
            b"GET /v1/outlet?node_id=00000000-0000-4000-8000-000000000001&node_hostname=test&node_version=3.9.4 HTTP/1.1\r\n\
              Host: cp\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        );
        assert!(!matches!(stream.read(&mut [0;64]),Ok(n) if n>0));
    }
}

fn get(addr: SocketAddr, path: &str) -> Value {
    admin(addr, "GET", path, Value::Null).expect(200)
}

#[test]
#[ignore = "requires Docker, openssl, curl, the Kyorux oracle and postgres:16-alpine"]
fn full_sync() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    certificates(dir);
    let mut net = Docker::new();
    let (pg, db) = database(&mut net);
    let cp = rust_cp(dir, db, SocketAddr::new(net.gateway(), 0), false);
    let api = cp.addr("admin");
    for media in ["application/x-www-form-urlencoded", "application/json"] {
        request(
            api,
            "POST",
            "/services",
            Some((media, String::new())),
            &[("Origin", "https://other.test")],
        )
        .expect(403);
    }
    let cluster = cp.addr("cluster");
    rejected(cluster, dir, false, None);
    rejected(cluster, dir, false, Some("dp"));
    // A chain to the shared certificate does not satisfy the leaf pin.
    rejected(cluster, dir, false, Some("signed"));
    assert_eq!(get(api, LIST), json!({"next":null,"data":[]}));
    let mount = format!("{}:/tmp/cluster.crt:ro", dir.join("shared.crt").display());
    let key = format!("{}:/tmp/cluster.key:ro", dir.join("shared.key").display());
    let common = [
        "-d",
        "-v",
        &mount,
        "-v",
        &key,
        "-e",
        "KONG_CLUSTER_CERT=/tmp/cluster.crt",
        "-e",
        "KONG_CLUSTER_CERT_KEY=/tmp/cluster.key",
        "-e",
        "KONG_NGINX_WORKER_PROCESSES=1",
    ];
    let mut control = common.to_vec();
    control.extend(PG);
    control.extend([
        "-p",
        "127.0.0.1::8001",
        "-p",
        "127.0.0.1::8005",
        "-e",
        "KONG_ROLE=control_plane",
        "-e",
        "KONG_ADMIN_LISTEN=0.0.0.0:8001",
        "-e",
        "KONG_DB_UPDATE_FREQUENCY=0.2",
        IMAGE,
    ]);
    let oracle = net.run(&control);
    let lua_api = published(&oracle, "8001/tcp");
    wait("Lua CP", || {
        admin(lua_api, "GET", LIST, Value::Null).status == 200
    });
    let mut data = common.to_vec();
    let target = format!("KONG_CLUSTER_CONTROL_PLANE={cluster}");
    data.extend([
        "-p",
        "127.0.0.1::8000",
        "-e",
        "KONG_ROLE=data_plane",
        "-e",
        "KONG_DATABASE=off",
        "-e",
        &target,
        "-e",
        "KONG_CLUSTER_DP_LABELS=deployment:lua",
        "-e",
        "KONG_PROXY_LISTEN=0.0.0.0:8000",
        IMAGE,
    ]);
    let lua = net.run(&data);
    let lua_proxy = published(&lua, "8000/tcp");
    let rust = rust_dp(dir, cluster, "rust", false);
    let rust_proxy = rust.addr("proxy");
    wait("initial sync", || {
        let rows = get(api, LIST);
        rows["data"].as_array().is_some_and(|rows| {
            rows.len() == 2
                && rows.iter().all(|r| {
                    r["sync_status"] == "normal"
                        && r["config_hash"] != "00000000000000000000000000000000"
                })
        })
    });
    admin(
        api,
        "POST",
        "/services",
        json!({"name":"example","url":"http://example.test/"}),
    )
    .expect(201);
    admin(api, "POST", "/consumers", json!({"username":"alice"})).expect(201);
    admin(
        api,
        "POST",
        "/consumers/alice/key-auth",
        json!({"key":"sample"}),
    )
    .expect(201);
    admin(
        api,
        "POST",
        "/routes",
        json!({"name":"secured","paths":["/secured"]}),
    )
    .expect(201);
    admin(
        api,
        "POST",
        "/routes/secured/plugins",
        json!({"name":"key-auth"}),
    )
    .expect(201);
    let route = admin(
        api,
        "POST",
        "/routes",
        json!({"name":"test","paths":["/sync"]}),
    )
    .expect(201);
    let plugin = admin(
        api, "POST", "/plugins",
        json!({"name":"request-termination","route":{"id":route["id"]},"config":{"status_code":418}}),
    ).expect(201);
    // Data planes have no database, so neither control plane offers the policy.
    for listener in [api, lua_api] {
        let body = admin(
            listener,
            "POST",
            "/plugins",
            json!({"name":"rate-limiting","config":{"minute":1,"policy":"cluster"}}),
        )
        .expect(400);
        assert_eq!(
            body["fields"]["config"]["policy"],
            "expected one of: local, redis"
        );
    }
    let both = |expected| {
        let start = Instant::now();
        wait("Rust and Lua proxy update", || {
            [lua_proxy, rust_proxy]
                .into_iter()
                .all(|addr| admin(addr, "GET", "/sync", Value::Null).status == expected)
        });
        assert!(start.elapsed() < Duration::from_secs(5));
    };
    both(418);
    for addr in [lua_proxy, rust_proxy] {
        assert_eq!(admin(addr, "GET", "/secured", Value::Null).status, 401);
        // Authentication succeeds and routing then finds no service.
        assert_eq!(
            request(addr, "GET", "/secured", None, &[("apikey", "sample")]).status,
            503
        );
    }
    // An external Admin write takes the cluster_events path.
    admin(
        lua_api,
        "PATCH",
        &format!("/plugins/{}", plugin["id"].as_str().unwrap()),
        json!({"config":{"status_code":409}}),
    )
    .expect(200);
    both(409);
    let reference = rust_dp(dir, published(&oracle, "8005/tcp"), "oracle", false);
    wait("Lua CP export", || {
        admin(reference.addr("proxy"), "GET", "/sync", Value::Null).status == 409
    });
    wait("DP hash acknowledgements", || {
        let rows = get(api, LIST);
        rows["data"].as_array().is_some_and(|peers| {
            peers.len() == 3
                && peers
                    .iter()
                    .all(|r| r["config_hash"] != "00000000000000000000000000000000")
        })
    });
    let rows = get(api, LIST);
    let oracle_rows = get(lua_api, LIST);
    let normalize = |mut list: Value| {
        for row in list["data"].as_array_mut().unwrap() {
            assert!(row["ttl"].as_u64().unwrap() > 0);
            row.as_object_mut().unwrap().remove("ttl");
        }
        list
    };
    assert_eq!(normalize(rows.clone()), normalize(oracle_rows));
    let rows = rows["data"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    for deployment in ["lua", "rust", "oracle"] {
        let row = rows
            .iter()
            .find(|r| r["labels"]["deployment"] == deployment)
            .unwrap();
        assert!(row["cert_details"]["expiry_timestamp"].is_number());
        assert_eq!(row["sync_status"], "normal");
        if deployment != "oracle" {
            assert!(row["ttl"].as_i64().unwrap() <= 60);
        }
    }
    for row in rows {
        assert_eq!(row["config_hash"], rows[0]["config_hash"], "{rows:?}");
    }
    let status = admin(api, "GET", "/clustering/status", Value::Null);
    assert_eq!(status.headers["deprecation"], "true");
    assert_eq!(status.expect(200), get(lua_api, "/clustering/status"));
    let first = get(api, "/clustering/data-planes?size=1");
    assert_eq!(first["data"].as_array().unwrap().len(), 1);
    let next = first["next"].as_str().unwrap();
    assert_eq!(
        normalize(first.clone()),
        normalize(get(lua_api, "/clustering/data-planes?size=1"))
    );
    assert_eq!(normalize(get(api, next)), normalize(get(lua_api, next)));
    let pki = rust_cp(dir, db, EPHEMERAL.parse().unwrap(), true);
    rejected(pki.addr("cluster"), dir, true, None);
    rejected(pki.addr("cluster"), dir, true, Some("shared"));
    rejected(pki.addr("cluster"), dir, true, Some("unlisted"));
    let trusted = rust_dp(dir, pki.addr("cluster"), "pki", true);
    wait("independent client and server leaves", || {
        admin(trusted.addr("proxy"), "GET", "/sync", Value::Null).status == 409
    });
    drop(trusted);
    docker(&[
        "exec",
        &pg,
        "psql",
        "-U",
        "kong",
        "-c",
        "UPDATE clustering_data_planes SET ttl=now()-interval '1 second' WHERE labels->>'deployment'='pki'",
    ]);
    assert_eq!(get(api, LIST)["data"].as_array().unwrap().len(), 3);
    let restricted = rust_dp(dir, cluster, "restricted", false);
    let peer = || {
        get(api, LIST)["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["labels"]["deployment"] == "restricted")
            .cloned()
            .unwrap_or_default()
    };
    wait("missing configured plugin", || {
        peer()["sync_status"] == "plugin_set_incompatible"
    });
    assert_eq!(peer()["config_hash"], "00000000000000000000000000000000");
    admin(
        api,
        "DELETE",
        &format!("/plugins/{}", plugin["id"].as_str().unwrap()),
        Value::Null,
    )
    .expect(204);
    wait("resumed pushes and Lua CP notification", || {
        peer()["sync_status"] == "normal"
            && peer()["config_hash"] != "00000000000000000000000000000000"
            && [restricted.addr("proxy"), reference.addr("proxy")]
                .into_iter()
                .all(|addr| admin(addr, "GET", "/sync", Value::Null).status == 503)
    });
}

#[test]
fn validate_hybrid_node_settings() {
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("shared.crt");
    let key = dir.path().join("shared.key");
    let output = Command::new("openssl")
        .args([
            "req",
            "-new",
            "-nodes",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-days",
            "1",
            "-subj",
            "/CN=kong_clustering",
            "-keyout",
        ])
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .output()
        .unwrap();
    assert!(output.status.success());
    let check = |role: &str, key_name: &str, value: &str| {
        kyorux_test_support::command(BIN)
            .args(["config", "check", "--role", role])
            .env("KONG_CLUSTER_CERT", &cert)
            .env("KONG_CLUSTER_CERT_KEY", &key)
            .env(key_name, value)
            .output()
            .unwrap()
    };
    for (name, value, needle) in [
        ("KONG_DATABASE", "off", "in-memory storage"),
        ("KONG_ADMIN_LISTEN", "off", "admin_listen"),
        ("KONG_CLUSTER_LISTEN", "off", "cluster_listen"),
        (
            "KONG_CLUSTER_LISTEN",
            "127.0.0.1:8005 proxy_protocol",
            "cluster_listen",
        ),
        ("KONG_CLUSTER_MTLS", "pki", "cluster_ca_cert"),
        (
            "KONG_CLUSTER_DATA_PLANE_PURGE_DELAY",
            "59",
            "cluster_data_plane_purge_delay",
        ),
        ("KONG_CLUSTER_MAX_PAYLOAD", "1000", "cluster_max_payload"),
        (
            "KONG_CLUSTER_DP_LABELS",
            "deployment:test",
            "cluster_dp_labels",
        ),
        ("KONG_CLUSTER_RPC", "on", "cluster_rpc"),
        (
            "KONG_CLUSTER_INCREMENTAL_SYNC",
            "on",
            "cluster_incremental_sync",
        ),
        ("KONG_CLUSTER_OCSP", "on", "cluster_ocsp"),
    ] {
        let out = check("control_plane", name, value);
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(needle),
            "{out:?}"
        );
    }
    let out = check("control_plane", "KONG_DATABASE", "postgres");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(out.stdout, b"OK\n");
    let out = check("data_plane", "KONG_DATABASE", "postgres");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("in-memory storage"));

    let check_pki = |mode: &str, extra: Option<(&str, &str)>| {
        kyorux_test_support::command(BIN)
            .args([
                "config",
                "check",
                "--role",
                "control_plane",
                "--cluster-mtls",
                mode,
            ])
            .env("KONG_CLUSTER_CERT", &cert)
            .env("KONG_CLUSTER_CERT_KEY", &key)
            .env("KONG_CLUSTER_CA_CERT", &cert)
            .envs(extra)
            .output()
            .unwrap()
    };
    let out = check_pki("pki", None);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("cluster_allowed_common_names"));
    let out = check_pki(
        "pki_check_cn",
        Some(("KONG_CLUSTER_ALLOWED_COMMON_NAMES", "dp")),
    );
    assert!(out.status.success(), "{out:?}");
    let out = check_pki(
        "pki",
        Some(("KONG_KYORUX_CLUSTER_ALLOW_ANY_COMMON_NAME", "on")),
    );
    assert!(out.status.success(), "{out:?}");
}
