//! Lua and Rust nodes on one database share the counters of the `cluster` policy.
use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::thread;
use std::time::{Duration, Instant};

use kyorux_test_support::{EPHEMERAL, Gateway, Listen, listen_tcp, serve_command};
use serde_json::{Value, json};

mod support;
use support::{Docker, IMAGE, PG, Response, admin, database, docker, published, request, wait};

fn upstream(gateway: std::net::IpAddr) -> SocketAddr {
    let listener = listen_tcp("0.0.0.0");
    let addr = SocketAddr::new(gateway, listener.local_addr().unwrap().port());
    thread::spawn(move || {
        for socket in listener.incoming() {
            let Ok(socket) = socket else { break };
            let mut reader = BufReader::new(socket);
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or_default() > 2 {
                line.clear();
            }
            let _ = write!(
                reader.get_mut(),
                "HTTP/1.1 200 OK\r\nX-Kong-Limit: calls=2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
        }
    });
    addr
}

fn sql(postgres: &str, statement: &str) -> String {
    // The override keeps this session writable while the database is read-only.
    let options = "PGOPTIONS=-cdefault_transaction_read_only=off";
    docker(&[
        "exec",
        "-e",
        options,
        postgres,
        "psql",
        "-U",
        "kong",
        "-Atq",
        "-v",
        "ON_ERROR_STOP=1",
        "-c",
        statement,
    ])
}

fn call(addr: SocketAddr, route: &str, client: &str) -> Response {
    request(
        addr,
        "GET",
        &format!("/{route}"),
        None,
        &[("x-app", client), ("x-real-ip", "10.1.2.3")],
    )
}

#[test]
#[ignore = "requires local Docker, curl, the Kyorux oracle and postgres:16-alpine"]
fn lua_and_rust_share_cluster_counters() {
    let mut net = Docker::new();
    let service = upstream(net.gateway());
    let (pg, db) = database(&mut net);
    // A role without write access stands in for the replica.
    sql(
        &pg,
        "CREATE ROLE reader LOGIN PASSWORD 'test'; GRANT SELECT ON ALL TABLES IN SCHEMA public TO reader",
    );
    let mut args = PG.to_vec();
    args.extend([
        "-d",
        "-p",
        "127.0.0.1::8000",
        "-p",
        "127.0.0.1::8001",
        "-e",
        "KONG_NGINX_WORKER_PROCESSES=1",
        "-e",
        "KONG_PROXY_LISTEN=0.0.0.0:8000",
        "-e",
        "KONG_ADMIN_LISTEN=0.0.0.0:8001",
        "-e",
        "KONG_DB_UPDATE_FREQUENCY=0.2",
        "-e",
        "KONG_PG_TIMEOUT=500",
        "-e",
        "KONG_TRUSTED_IPS=0.0.0.0/0,::/0",
        IMAGE,
    ]);
    let container = net.run(&args);
    let lua = published(&container, "8000/tcp");
    let lua_admin = published(&container, "8001/tcp");
    wait("Lua node", || {
        admin(lua_admin, "GET", "/status", Value::Null).status == 200
    });
    let node = Gateway::start(
        serve_command(env!("CARGO_BIN_EXE_kyorux"), &[Listen::Http, Listen::Admin])
            .args(["--listen", EPHEMERAL, "--admin-listen", EPHEMERAL])
            .env("KONG_DATABASE", "postgres")
            .env("KONG_PG_HOST", db.ip().to_string())
            .env("KONG_PG_PORT", db.port().to_string())
            .env("KONG_PG_PASSWORD", "test")
            .env("KONG_PG_TIMEOUT", "500")
            .env("KONG_PG_RO_HOST", db.ip().to_string())
            .env("KONG_PG_RO_USER", "reader")
            .env("KONG_DB_UPDATE_FREQUENCY", "0.2")
            .env("KONG_TRUSTED_IPS", "0.0.0.0/0,::/0"),
    );
    let (rust, rust_admin) = (node.addr("proxy"), node.addr("admin"));
    wait("Rust node", || {
        admin(rust_admin, "GET", "/status", Value::Null).status == 200
    });

    admin(
        lua_admin,
        "POST",
        "/services",
        json!({"name":"echo","url":format!("http://{service}")}),
    )
    .expect(201);
    let by_app = |limits: Value| {
        let mut config = json!({"policy":"cluster","limit_by":"header","header_name":"x-app"});
        config
            .as_object_mut()
            .unwrap()
            .extend(limits.as_object().unwrap().clone());
        config
    };
    for (route, name, config) in [
        (
            "shared",
            "rate-limiting",
            by_app(json!({"day":4,"year":1000})),
        ),
        ("busy", "rate-limiting", by_app(json!({"day":100000}))),
        (
            "strict",
            "rate-limiting",
            by_app(json!({"day":100000,"fault_tolerant":false})),
        ),
        (
            "response",
            "response-ratelimiting",
            json!({"policy":"cluster","limits":{"calls":{"day":4}}}),
        ),
    ] {
        admin(
            rust_admin,
            "POST",
            "/services/echo/routes",
            json!({"name":route,"paths":[format!("/{route}")]}),
        )
        .expect(201);
        admin(
            rust_admin,
            "POST",
            &format!("/routes/{route}/plugins"),
            json!({"name":name,"config":config}),
        )
        .expect(201);
    }
    for listener in [lua_admin, rust_admin] {
        let body = admin(
            listener,
            "POST",
            "/plugins",
            json!({"name":"rate-limiting","config":{"day":1,"policy":"other"}}),
        )
        .expect(400);
        assert_eq!(
            body["fields"]["config"]["policy"],
            "expected one of: local, cluster, redis"
        );
        let body = admin(
            listener,
            "POST",
            "/plugins",
            json!({"name":"rate-limiting","config":{"day":1,"policy":"cluster","sync_rate":1}}),
        )
        .expect(400);
        assert_eq!(
            body["fields"]["config"],
            "sync_rate can only be used with the redis policy"
        );
    }
    // A policy change can reach the proxies route by route.
    for route in ["shared", "busy", "strict", "response"] {
        for addr in [lua, rust] {
            wait("plugins on both proxies", || {
                call(addr, route, "warm-up")
                    .headers
                    .keys()
                    .any(|name| name.starts_with("x-ratelimit-limit-"))
            });
        }
    }
    // Let the last warm-up increments land, then start from empty tables.
    thread::sleep(Duration::from_secs(1));
    sql(
        &pg,
        "TRUNCATE ratelimiting_metrics, response_ratelimiting_metrics",
    );

    let value = |table: &str, client: &str, period: &str| {
        sql(
            &pg,
            &format!(
                "SELECT coalesce(sum(value), 0) FROM {table} WHERE identifier = '{client}' AND period = '{period}'"
            ),
        )
        .parse::<i64>()
        .unwrap()
    };
    let rate = |client: &str| value("ratelimiting_metrics", client, "day");
    for (index, addr) in [lua, rust, rust, lua].into_iter().enumerate() {
        let response = call(addr, "shared", "it's one");
        assert_eq!(response.status, 200);
        assert_eq!(
            response.headers["x-ratelimit-remaining-day"],
            (3 - index).to_string()
        );
        wait("shared increment", || rate("it''s one") == index as i64 + 1);
    }
    for addr in [lua, rust] {
        let response = call(addr, "shared", "it's one");
        assert_eq!(response.status, 429);
        assert!(response.headers.contains_key("retry-after"));
        assert_eq!(response.headers["ratelimit-remaining"], "0");
        assert_eq!(call(addr, "shared", "another").status, 200);
    }
    // One row per period, with the lifetime set by the first charge.
    assert_eq!(
        sql(
            &pg,
            "SELECT string_agg(period, ',' ORDER BY period),
                    bool_and(ttl BETWEEN now() + interval '23 hours' AND now() + interval '365 days')
             FROM ratelimiting_metrics WHERE identifier = 'it''s one'"
        ),
        "day,year|t"
    );

    // Concurrent increments from both engines lose nothing.
    thread::scope(|scope| {
        for addr in [lua, rust, lua, rust, lua, rust] {
            scope.spawn(move || {
                for _ in 0..15 {
                    assert_eq!(call(addr, "busy", "busy").status, 200);
                }
            });
        }
    });
    wait("every concurrent increment", || rate("busy") == 90);

    for (addr, status, remaining, total) in [
        (lua, 200, "2", 2),
        (rust, 200, "0", 4),
        (lua, 429, "0", 4),
        (rust, 429, "0", 4),
    ] {
        let response = call(addr, "response", "unused");
        assert_eq!(response.status, status);
        assert_eq!(
            response.headers["x-ratelimit-remaining-calls-day"],
            remaining
        );
        wait("shared response cost", || {
            value("response_ratelimiting_metrics", "10.1.2.3", "calls_day") == total
        });
    }
    assert_eq!(
        sql(
            &pg,
            "SELECT string_agg(DISTINCT period, ',' ORDER BY period) FROM response_ratelimiting_metrics"
        ),
        "calls_day,calls_hour,calls_minute,calls_month,calls_second,calls_year"
    );

    // Lookup failures pass or return 500 depending on fault_tolerant.
    sql(
        &pg,
        "ALTER TABLE ratelimiting_metrics RENAME TO hidden_metrics",
    );
    for addr in [lua, rust] {
        let response = call(addr, "busy", "outage");
        assert_eq!(response.status, 200);
        assert!(!response.headers.contains_key("x-ratelimit-limit-day"));
        assert_eq!(call(addr, "strict", "outage").status, 500);
    }
    sql(
        &pg,
        "ALTER TABLE hidden_metrics RENAME TO ratelimiting_metrics",
    );
    for addr in [lua, rust] {
        wait("lookups after recovery", || {
            call(addr, "strict", "recovered").status == 200
        });
    }

    // Slow counters hold up neither the request beyond pg_timeout nor Admin writes.
    thread::scope(|scope| {
        scope.spawn(|| {
            sql(
                &pg,
                "BEGIN; LOCK TABLE ratelimiting_metrics; SELECT pg_sleep(6); COMMIT",
            )
        });
        wait("lock on the counters", || {
            sql(
                &pg,
                "SELECT count(*) FROM pg_locks WHERE granted AND mode = 'AccessExclusiveLock'
                 AND relation = 'ratelimiting_metrics'::regclass",
            ) == "1"
        });
        let began = Instant::now();
        assert_eq!(call(rust, "busy", "slow").status, 200);
        assert_eq!(call(rust, "strict", "slow").status, 500);
        admin(rust_admin, "PATCH", "/services/echo", json!({"retries": 4})).expect(200);
        assert!(began.elapsed() < Duration::from_secs(4));
    });

    // On a read-only primary, lookups work and increments are lost.
    sql(
        &pg,
        "ALTER DATABASE kong SET default_transaction_read_only = on",
    );
    sql(
        &pg,
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
         WHERE pid <> pg_backend_pid() AND backend_type = 'client backend'",
    );
    for addr in [lua, rust] {
        wait("lookups on a read-only database", || {
            call(addr, "strict", "read-only").status == 200
        });
    }
    thread::sleep(Duration::from_secs(1));
    assert_eq!(rate("read-only"), 0);
}

#[test]
#[ignore = "waits for the 5 minute cleanup timer; requires Docker, the Kyorux oracle and postgres:16-alpine"]
fn an_admin_node_deletes_expired_counters() {
    let mut net = Docker::new();
    let (pg, db) = database(&mut net);
    let _node = Gateway::start(
        serve_command(env!("CARGO_BIN_EXE_kyorux"), &[Listen::Admin])
            .args(["--admin-listen", EPHEMERAL])
            .env("KONG_DATABASE", "postgres")
            .env("KONG_PG_HOST", db.ip().to_string())
            .env("KONG_PG_PORT", db.port().to_string())
            .env("KONG_PG_PASSWORD", "test"),
    );
    sql(
        &pg,
        "INSERT INTO ratelimiting_metrics (identifier, period, period_date, value, ttl)
         SELECT 'row-' || n, 'day', now(), 1,
                now() + CASE WHEN n = 1 THEN interval '1 day' ELSE interval '-1 second' END
         FROM generate_series(1, 10) n",
    );
    let rows = || sql(&pg, "SELECT count(*) FROM ratelimiting_metrics");
    // The insert trigger deletes two expired rows and nothing else inserts here.
    assert_eq!(rows(), "8");
    let deadline = Instant::now() + Duration::from_secs(330);
    while rows() != "1" {
        assert!(Instant::now() < deadline, "expired rows remain: {}", rows());
        thread::sleep(Duration::from_secs(5));
    }
}
