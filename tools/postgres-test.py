#!/usr/bin/env python3
"""Test both engines on a Rust-migrated database with the Kyorux Admin API."""

import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

IMAGE = "ghcr.io/kyoruxhq/kyorux-gateway:1.0.2"
FREQUENCY = 0.25
PROPAGATION = 1


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True).strip()


def request(listener, path, method="GET", body=None, headers=None, source=None):
    conn = HTTPConnection("127.0.0.1", listener, timeout=2, source_address=source)
    try:
        data = body if isinstance(body, bytes) or body is None else json.dumps(body)
        conn.request(method, path, data,
                     {"Content-Type": "application/json", **(headers or {})})
        res = conn.getresponse()
        data = res.read()
        if res.getheader("Content-Type", "").startswith("application/json") and data:
            data = json.loads(data)
            if isinstance(data, dict):
                data.pop("request_id", None)
        return res.status, data
    finally:
        conn.close()


def wait(label, check, seconds=25):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            if check():
                print("PASS", label, flush=True)
                return
        except (OSError, HTTPException):
            pass
        time.sleep(0.05)
    raise AssertionError(f"timeout waiting for {label}")


class Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({
            "path": self.path,
            "consumer": self.headers.get("X-Consumer-Username"),
            "apikey": self.headers.get("apikey"),
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def test(root, binary, deck, stack):
    root.chmod(0o755)
    cert, key = root / "postgres.crt", root / "postgres.key"
    subprocess.run([
        "openssl", "req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048",
        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
        "-days", "1", "-out", cert, "-keyout", key,
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    # Entrypoint copies the fixture keys into PGDATA with PostgreSQL ownership.
    for path in (cert, key):
        path.chmod(0o644)
    init = root / "10-tls.sh"
    init.write_text("""cp /test/postgres.crt "$PGDATA/server.crt"
cp /test/postgres.key "$PGDATA/server.key"
chmod 600 "$PGDATA/server.key"
""")
    network = root.name
    docker("network", "create", network)
    stack.callback(docker, "network", "rm", network)
    gateway = docker("network", "inspect", "-f", "{{(index .IPAM.Config 0).Gateway}}", network)
    run = ["run", "--rm", "--network", network]
    if cpuset := os.environ.get("KYORUX_TEST_CPUSET"):
        run += ["--cpuset-cpus", cpuset]
    pg = docker(*run, "-d", "--network-alias", "db", "-p", "127.0.0.1::5432",
                "-e", "POSTGRES_USER=kong", "-e", "POSTGRES_PASSWORD=pg#fixture",
                "-v", f"{root}:/test:ro",
                "-v", f"{init}:/docker-entrypoint-initdb.d/10-tls.sh:ro",
                "postgres:16-alpine")
    stack.callback(docker, "stop", "-t", "1", pg)
    def published(container, number):
        return int(docker("port", container, f"{number}/tcp").rsplit(":", 1)[1])

    pg_port = published(pg, 5432)
    wait("PostgreSQL", lambda: "accepting connections" in docker(
        "exec", pg, "sh", "-c", "pg_isready -h 127.0.0.1 -U kong || true"))

    def sql(statement):
        return docker("exec", "-e", "PGOPTIONS=-csearch_path=gateway,public", pg,
                      "psql", "-U", "kong", "-Atq", "-v", "ON_ERROR_STOP=1", "-c", statement)

    sql("""ALTER SYSTEM SET ssl = on""")
    sql("SELECT pg_reload_conf()")
    sql("CREATE SCHEMA gateway")
    pg_env = {
        "KONG_DATABASE": "postgres",
        "KONG_PG_HOST": "127.0.0.1",
        "KONG_PG_PORT": str(pg_port),
        "KONG_PG_SCHEMA": "gateway",
        "KONG_PG_PASSWORD": "pg#fixture",
        "KONG_DB_UPDATE_FREQUENCY": str(FREQUENCY),
        "KONG_DB_UPDATE_PROPAGATION": str(PROPAGATION),
        "KONG_NGINX_WORKER_PROCESSES": "1",
        "KONG_WORKER_STATE_UPDATE_FREQUENCY": str(FREQUENCY),
        "KONG_STREAM_LISTEN": "off",
    }

    def environment(settings):
        return [arg for key, value in settings.items() for arg in ("-e", f"{key}={value}")]

    editor = "postgres-test-editor-token-for-both-engines"
    viewer = "postgres-test-viewer-token-for-both-engines"
    ui = "postgres-test-kyui-token-for-both-engines"
    auth_env = {
        "KONG_KYORUX_ADMIN_AUTH": "on",
        "KONG_KYORUX_ADMIN_AUTH_TOKEN": editor,
        "KONG_KYORUX_ADMIN_AUTH_TOKENS": "viewer:ro:" + hashlib.sha256(viewer.encode()).hexdigest(),
        "KONG_KYORUX_ADMIN_AUDIT_LOG": "off",
        "KONG_NGINX_DAEMON": "off",
        "KONG_UNTRUSTED_LUA": "sandbox",
    }

    def admin(listener, path, method="GET", body=None, token=editor):
        headers = {"Kong-Admin-Token": token} if token is not None else {}
        return request(listener, path, method, body, headers)

    run += environment(dict(pg_env, KONG_PG_HOST="db", KONG_PG_PORT="5432"))
    subprocess.run([binary, "migrations", "bootstrap", "--quiet"], check=True,
                   env={**os.environ, **pg_env, "KONG_PG_SSL": "on", "KONG_PG_SSL_VERIFY": "on",
                        "KONG_LUA_SSL_TRUSTED_CERTIFICATE": str(cert)})
    docker(*run, IMAGE, "kong", "migrations", "list", "--quiet")
    sql("""
        CREATE ROLE kong_reader LOGIN PASSWORD 'reader#fixture';
        GRANT CONNECT ON DATABASE kong TO kong_reader;
        GRANT USAGE ON SCHEMA gateway TO kong_reader;
        GRANT SELECT ON ALL TABLES IN SCHEMA gateway TO kong_reader;
    """)
    echo = stack.enter_context(ThreadingHTTPServer((gateway, 0), Echo))
    threading.Thread(target=echo.serve_forever, daemon=True).start()
    stack.callback(echo.shutdown)
    lua = docker(*run, "-d", "-p", "127.0.0.1::8000", "-p", "127.0.0.1::8001", "-p", "127.0.0.1::8100",
                 *environment(auth_env), *environment({
        "KONG_ADMIN_LISTEN": "0.0.0.0:8001",
        "KONG_ADMIN_GUI_LISTEN": "off",
        "KONG_PROXY_LISTEN": "0.0.0.0:8000",
        "KONG_STATUS_LISTEN": "0.0.0.0:8100",
        "KONG_KYORUX_READINESS_PG_TIMEOUT": "250",
    }), IMAGE)
    stack.callback(docker, "stop", "-t", "1", lua)
    lua_admin, lua_proxy = published(lua, 8001), published(lua, 8000)
    wait("Lua node", lambda: admin(lua_admin, "/status")[1].get("database", {}).get("reachable"))

    def api(path, body=None, method=None):
        method = method or ("POST" if body is not None else "GET")
        code, result = admin(lua_admin, path, method, body)
        assert code < 300, (method, path, code, result)
        return result

    api("/upstreams", {"name": "echo.test", "tags": ["pg-test"]})
    target = api("/upstreams/echo.test/targets", {"target": f"{gateway}:{echo.server_port}"})
    service = api("/services", {"name": "echo", "url": "http://echo.test/one"})
    route = api("/services/echo/routes", {"name": "echo", "paths": ["/echo"]})
    api("/services/echo/routes", {"name": "basic", "paths": ["/basic"]})
    api("/routes/echo/plugins", {"name": "key-auth", "config": {"hide_credentials": True}})
    api("/routes/basic/plugins", {"name": "basic-auth"})
    api("/routes", {"name": "functions", "paths": ["/functions"]})
    api("/routes/functions/plugins", {"name": "pre-function", "config": {
        "access": ["kong.ctx.shared.fixture = 'from the pre-function'"],
    }})
    functions = api("/routes/functions/plugins", {"name": "post-function", "config": {
        "access": ["return kong.response.exit(200, { message = kong.ctx.shared.fixture })"],
    }})
    function_path = "/plugins/" + functions["id"]
    consumer = api("/consumers", {"username": "alice", "tags": ["pg-test"]})
    api("/consumers/alice/key-auth", {"key": "long-lived"})
    api("/consumers/alice/basic-auth", {"username": "alice", "password": "basic-fixture"})
    api("/consumers/alice/hmac-auth", {"username": "alice", "secret": "hmac-fixture"})
    api("/consumers/alice/jwt", {"key": "alice-jwt", "secret": "jwt-fixture"})
    api("/consumers/alice/acls", {"group": "testers"})
    api("/consumers/alice/oauth2", {"name": "fixture-oauth", "client_id": "test-client",
                                   "client_secret": "fixture", "redirect_uris": ["https://example.test/"]})
    ca = api("/ca_certificates", {"cert": cert.read_text()})
    pair = api("/certificates", {"cert": cert.read_text(), "key": key.read_text()})
    api("/snis", {"name": "example.test", "certificate": {"id": pair["id"]}})
    api("/vaults", {"name": "env", "prefix": "test-env", "config": {"prefix": "TEST_"}})
    keys = api("/key-sets", {"name": "test-set"})
    public_key = subprocess.check_output(["openssl", "pkey", "-in", key, "-pubout"], text=True)
    api("/keys", {"kid": "test-key", "name": "test-key", "set": {"id": keys["id"]},
                  "pem": {"public_key": public_key}})
    sql("""
        INSERT INTO gateway.workspaces (id, name) VALUES (gen_random_uuid(), 'other');
        INSERT INTO gateway.consumers (id, username, ws_id, created_at, updated_at)
        SELECT gen_random_uuid(), 'other-workspace', id, now(), now()
          FROM gateway.workspaces WHERE name = 'other';
        INSERT INTO gateway.consumers (id, username, ws_id, created_at, updated_at)
        SELECT gen_random_uuid(), 'page-test-' || series, id, now(), now()
          FROM gateway.workspaces CROSS JOIN generate_series(1, 1000) series WHERE name = 'default';
    """)

    rust_env = {key: value for key, value in os.environ.items() if not key.startswith("KONG_")}
    audit_log = root / "admin-audit.log"
    rust_env.update(pg_env, **auth_env, KONG_PREFIX=str(root), KONG_PROXY_ERROR_LOG="/dev/stderr",
                    KONG_PG_PASSWORD="{vault://env/pg-test-password}",
                    PG_TEST_PASSWORD="pg#fixture", PG_READER_PASSWORD="reader#fixture",
                    KONG_PG_RO_HOST="127.0.0.1", KONG_PG_RO_USER="kong_reader",
                    KONG_PG_RO_PASSWORD="{vault://env/pg-reader-password}",
                    KONG_PG_SSL="on", KONG_PG_SSL_VERIFY="on", KONG_KYORUX_PG_SSL_REQUIRED="on",
                    KONG_PG_RO_SSL="on", KONG_PG_RO_SSL_VERIFY="on",
                    KONG_LUA_SSL_TRUSTED_CERTIFICATE=str(cert), KONG_PG_TIMEOUT="500",
                    KONG_KYORUX_READINESS_PG_TIMEOUT="250", KONG_PG_MAX_CONCURRENT_QUERIES="1",
                    KONG_PROXY_LISTEN="127.0.0.1:0",
                    KONG_ADMIN_LISTEN="127.0.0.1:0",
                    KONG_ADMIN_GUI_LISTEN="off",
                    KONG_STATUS_LISTEN="127.0.0.1:0")
    rust_env["KONG_KYORUX_ADMIN_AUDIT_LOG"] = str(audit_log)
    rust_env["KONG_KYORUX_ADMIN_AUTH_TOKENS"] += (
        ",kyui:rw:" + hashlib.sha256(ui.encode()).hexdigest() + ":actor"
    )
    log = root / "rust.log"

    def start(env):
        # Use the same startup handshake as kyorux_test_support::Gateway.
        run_dir = Path(tempfile.mkdtemp(prefix="listeners-", dir=root))
        report = run_dir / "listeners"
        with log.open("ab") as out:
            proc = subprocess.Popen([binary, "serve"], env=dict(env, KYORUX_TEST_LISTENERS_FILE=str(report)),
                                    stdout=out, stderr=subprocess.STDOUT)
        stack.callback(proc.wait, 15)
        stack.callback(proc.kill)

        def listeners_ready():
            assert proc.poll() is None, f"Rust exited during startup ({proc.returncode})"
            return report.exists() and report.read_text().endswith("ready\n")

        wait("Rust bound its listeners", listeners_ready)
        listeners = dict(line.split() for line in report.read_text().splitlines()[:-1])
        return proc, *(int(listeners[kind].rsplit(":", 1)[1]) for kind in ("admin", "proxy", "status"))

    # Check live DB-less exports independently of decK's metadata and the
    # shared database. Include nullable fields and both sets of defaults.
    for profile in ("kyorux", "kong"):
        options = dict(auth_env, KONG_DATABASE="off", KONG_KYORUX_PLUGIN_DEFAULTS=profile,
                       KONG_ADMIN_GUI_LISTEN="off")
        peer = docker(*run, "-d", "-p", "127.0.0.1::8001", *environment(options),
                      "-e", "KONG_ADMIN_LISTEN=0.0.0.0:8001", "-e", "KONG_PROXY_LISTEN=off", IMAGE)
        try:
            peer_port = published(peer, 8001)
            wait("DB-less oracle", lambda: admin(peer_port, "/")[0] == 200)
            proc, native, _, _ = start(dict(os.environ, **options, KONG_PREFIX=str(root),
                                          KONG_PROXY_LISTEN="127.0.0.1:0", KONG_ADMIN_LISTEN="127.0.0.1:0",
                                          KONG_STATUS_LISTEN="127.0.0.1:0"))
            test_exports(admin, native, peer_port, profile)
            proc.kill()
            proc.wait(15)
        finally:
            docker("stop", "-t", "1", peer)

    with ExitStack() as diagnostics:
        def dump(on_error, *_):
            if on_error:
                print(log.read_text() if log.exists() else "", file=sys.stderr)
                print(docker("logs", "--tail", "60", lua), file=sys.stderr)

        diagnostics.push(dump)
        node, rust_admin, rust_proxy, status = start(rust_env)
        wait("Rust startup from the default workspace", lambda: request(status, "/status/ready")[0] == 200)
        assert "t" == sql("""SELECT EXISTS (SELECT 1 FROM pg_stat_activity a
            JOIN pg_stat_ssl s USING (pid) WHERE a.usename = 'kong_reader' AND s.ssl)""")
        info = admin(rust_admin, "/")[1]["configuration"]
        assert info["database"] == "postgres" and info["pg_password"] == "******"
        assert info["pg_ro_password"] == "******"
        assert info["kyorux_readiness_pg_timeout"] == 250
        # The published port reaches Lua via Docker's bridge. Bind the Rust
        # client to the bridge IP to exercise a non-loopback transport peer.
        for listener, source in [(published(lua, 8100), None), (status, (gateway, 0))]:
            assert request(listener, "/status/ready", "POST", {"status": "draining"},
                           {"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "127.0.0.1"}, source)[0] == 403
            assert request(listener, "/status/ready")[0] == 200
        print("PASS remote drain denied by both Status listeners", flush=True)
        assert request(status, "/status")[1]["database"] == {"reachable": True}
        for listener in (lua_admin, rust_admin):
            for path in ("/", "/status", "/services", "/not-a-route"):
                assert admin(listener, path, token=None)[0] == 401
            assert admin(listener, "/", token=viewer)[1]["configuration"]["database"] == "postgres"
            assert admin(listener, "/status", token=viewer)[1]["database"] == {"reachable": True}
            for method, path in (("GET", "/config"), ("POST", "/config"), ("POST", "/services")):
                assert admin(listener, path, method, token=viewer)[0] == 403
            for path, field, expected in (
                ("/key-auths/long-lived", "key", "long-lived"),
                ("/hmac-auths/alice", "secret", "hmac-fixture"),
                (f"/certificates/{pair['id']}", "key", key.read_text()),
            ):
                code, entity = admin(listener, path)
                assert code == 200 and entity[field] == expected
                code, entity = admin(listener, path, token=viewer)
                assert code == 200 and entity[field] == "<redacted>"
            code, credentials = admin(listener, "/consumers/alice/key-auth", token=viewer)
            assert code == 200 and [row["key"] for row in credentials["data"]] == ["<redacted>"]
        for path, expected in {
            "/services/echo": service["id"],
            "/routes/echo": route["id"],
            "/consumers/alice": consumer["id"],
            "/snis/example.test": None,
            f"/ca_certificates/{ca['id']}": ca["id"],
            "/vaults/test-env": None,
            "/keys/test-key": None,
            "/key-sets/test-set": keys["id"],
            "/oauth2/test-client": None,
            f"/upstreams/echo.test/targets/{target['id']}": target["id"],
        }.items():
            left, right = admin(lua_admin, path), admin(rust_admin, path)
            assert left[0] == right[0] == 200 and left[1]["id"] == right[1]["id"], (path, left, right)
            assert expected is None or right[1]["id"] == expected
        for path in ("/services", "/config"):
            assert admin(rust_admin, path, "POST", {}, token=None)[0] == 401
        assert admin(rust_admin, "/config") == admin(lua_admin, "/config")
        assert admin(rust_admin, "/consumers/other-workspace")[0] == 404
        code, first = admin(rust_admin, "/consumers?size=1000")
        code_next, last = admin(rust_admin, first["next"])
        assert code == code_next == 200 and len(first["data"]) == 1000 and len(last["data"]) == 1
        for path in ("/routes?size=1", "/services/echo/routes?size=1",
                     "/tags?size=1", "/tags/pg-test?size=1"):
            first = admin(lua_admin, path)
            assert first == admin(rust_admin, path), (path, first, admin(rust_admin, path))
            assert admin(lua_admin, first[1]["next"]) == admin(rust_admin, first[1]["next"])

        good = {"apikey": "long-lived"}
        basic = {"Authorization": "Basic " + base64.b64encode(b"alice:basic-fixture").decode()}
        wait("Lua router and balancer after seeding", lambda: request(lua_proxy, "/echo/ok", headers=good)[0] == 200)
        for path, headers, expected in [
            ("/echo/ok", {}, 401), ("/echo/ok", good, 200),
            ("/basic/ok", basic, 200), ("/missing", {}, 404),
        ]:
            left, right = (request(listener, path, headers=headers) for listener in (lua_proxy, rust_proxy))
            assert left == right and right[0] == expected, (path, left, right)
        print("PASS shared DB proxy responses and Admin reads", flush=True)
        for listener in (lua_proxy, rust_proxy):
            assert request(listener, "/functions") == (200, {"message": "from the pre-function"})

        test_admin_errors(admin, lua_admin, rust_admin, route, pair, cert)
        test_admin_writes(root, admin, lua_admin, rust_admin, lua_proxy, rust_proxy,
                          ui, audit_log, gateway, echo.server_port, cert, key)
        wrote_at = sql("SELECT clock_timestamp()")
        wait("read endpoint resumes polling after Admin writes", lambda: sql(f"""
            SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE usename = 'kong_reader'
                AND query LIKE '%FROM cluster_events%' AND query_start > '{wrote_at}')
        """) == "t")
        if deck:
            test_deck(root, deck, editor, lua_admin, rust_admin)

        def serves(prefix, listener=None, headers=good):
            return request(rust_proxy if listener is None else listener, "/echo/ok", headers=headers) == (
                200, {"path": prefix + "/ok", "consumer": "alice", "apikey": None})

        # Drain the seed events so the timed write is the only reason for a
        # refresh. A refresh triggered by an older event sees all committed rows.
        wait("seed invalidations become due", lambda: sql(
            "SELECT NOT EXISTS (SELECT 1 FROM gateway.cluster_events WHERE nbf > clock_timestamp())"
        ) == "t")
        time.sleep(FREQUENCY * 2)
        began = time.monotonic()
        api("/services/echo", {"path": "/two"}, "PATCH")
        assert serves("/one")
        wait("Lua service update propagated to Rust", lambda: serves("/two"), seconds=PROPAGATION + 2)
        assert time.monotonic() - began >= PROPAGATION - 0.1
        wait("Lua and Rust observe the same updated route", lambda: serves("/two", lua_proxy))

        plugin = api("/routes/echo/plugins", {"name": "request-termination", "config": {"status_code": 418}})
        wait("Lua plugin insertion propagated to Rust",
             lambda: request(rust_proxy, "/echo/ok", headers=good)[0] == 418,
             seconds=PROPAGATION + 2)
        api("/plugins/" + plugin["id"], method="DELETE")
        wait("Lua plugin deletion propagated to Rust", lambda: serves("/two"), seconds=PROPAGATION + 2)

        target_path = f"/upstreams/echo.test/targets/{target['id']}"
        api(target_path, {"weight": 0}, "PATCH")
        wait("Lua target change propagated to Rust",
             lambda: request(rust_proxy, "/echo/ok", headers=good)[0] == 503,
             seconds=PROPAGATION + 2)
        api(target_path, {"weight": 100}, "PATCH")
        wait("Lua target restored", lambda: serves("/two"), seconds=PROPAGATION + 2)

        # Bypass the Lua Admin schema validator to exercise compilation during a Rust rebuild.
        sql(f"""UPDATE gateway.plugins SET config = jsonb_set(config, '{{access}}', '["return )"]')
                WHERE id = '{functions["id"]}'""")
        api("/services/echo", {"path": "/three"}, "PATCH")
        wait("invalid Lua chunk rejects the database revision",
             lambda: "error parsing post-function" in log.read_text())
        assert serves("/two")
        assert request(rust_proxy, "/functions") == (200, {"message": "from the pre-function"})
        api(function_path, {"config": {"access": ["return kong.response.exit(202, { message = 'updated' })"]}},
            "PATCH")
        wait("recovery after fixing an invalid revision", lambda: serves("/three"))
        for listener in (lua_proxy, rust_proxy):
            wait("updated Lua function runs", lambda: request(listener, "/functions") == (202, {"message": "updated"}))

        api("/consumers/alice/key-auth", {"key": "expires", "ttl": 6})
        short = {"apikey": "expires"}
        wait("key with live TTL", lambda: serves("/three", headers=short))
        code, credential = admin(rust_admin, "/key-auths/expires")
        assert code == 200 and 0 <= credential["ttl"] <= 6
        docker("pause", pg)
        try:
            wait("database outage reported", lambda: request(status, "/status")[1]["database"] == {"reachable": False})
            assert admin(rust_admin, "/status", token=viewer)[1]["database"] == {"reachable": False}
            for listener in (status, published(lua, 8100)):
                before = time.monotonic()
                assert request(listener, "/status/ready")[0] == 503
                assert time.monotonic() - before < 0.8
            assert serves("/three")
            wait("TTL still expires during an outage", lambda: request(rust_proxy, "/echo/ok", headers=short)[0] == 401)
            assert serves("/three")
        finally:
            docker("unpause", pg)
        wait("database reachable again", lambda: request(status, "/status/ready")[0] == 200)
        assert admin(rust_admin, "/key-auths/expires")[0] == 404
        node.kill()
        node.wait(15)

        restarted, _, rust_proxy, _ = start(dict(rust_env, KONG_DB_CACHE_TTL="0.5", KONG_PG_RO_HOST=""))
        wait("restart loads committed state", lambda: serves("/three"))
        sql("UPDATE gateway.services SET path = '/four' WHERE name = 'echo'")
        wait("db_cache_ttl refresh without an event", lambda: serves("/four"), seconds=3)
        assert "pg#fixture" not in log.read_text() and "reader#fixture" not in log.read_text()
        restarted.kill()
        restarted.wait(15)

        def encryption_peers(mode, legacy):
            master = base64.b64encode(bytes(range(32))).decode()
            options = {
                "KONG_KYORUX_CREDENTIAL_ENCRYPTION": "on",
                "KONG_KYORUX_CREDENTIAL_ENCRYPTION_KEY": master,
                "KONG_KYORUX_CREDENTIAL_ENCRYPTION_MODE": mode,
                "KONG_KYORUX_CREDENTIAL_ENCRYPTION_LEGACY_LOOKUP": legacy,
            }
            settings = {
                **auth_env, **options, "KONG_ADMIN_LISTEN": "0.0.0.0:8001",
                "KONG_ADMIN_GUI_LISTEN": "off", "KONG_PROXY_LISTEN": "0.0.0.0:8000",
                "KONG_STATUS_LISTEN": "off",
            }
            peer = docker(*run, "-d", "-p", "127.0.0.1::8000", "-p", "127.0.0.1::8001",
                          *environment(settings), IMAGE)
            stack.callback(docker, "stop", "-t", "1", peer)
            peer_admin, peer_proxy = published(peer, 8001), published(peer, 8000)
            wait(f"Lua {mode} node ready", lambda: admin(peer_admin, "/status")[0] == 200)
            proc, encrypted_admin, encrypted_proxy, encrypted_status = start(dict(rust_env, **options))
            wait(f"Rust {mode} node ready", lambda: request(encrypted_status, "/status/ready")[0] == 200)
            try:
                test_key_encryption(admin, sql, mode, legacy, peer_admin, encrypted_admin,
                                    peer_proxy, encrypted_proxy)
                assert master not in log.read_text()
            finally:
                proc.kill()
                proc.wait(15)

        encryption_peers("encrypt", "on")
        encryption_peers("hash", "off")


def test_admin_errors(admin, lua, rust, route, pair, cert):
    missing = "a2368791-0c67-4ce2-a047-90dc84e667f5"
    for method, path, body, status in (
        ("POST", "/config", {}, 400),
        ("POST", "/services", {}, 400),
        ("POST", "/services", {"id": None, "host": None}, 400),
        ("POST", "/services", {"id": None, "host": "example.test"}, 400),
        ("POST", "/services", {"host": "bad:80", "retries": -1}, 400),
        ("POST", "/services", {"url": "http://example.test?x=1"}, 400),
        ("POST", "/services", {"url": "http://example.test/a//b"}, 400),
        ("POST", "/services", {"url": "http://example.test:wrong/a"}, 400),
        ("POST", "/services", {"name": "echo", "host": "example.test"}, 409),
        ("PATCH", "/services/missing", {"host": "example.test"}, 404),
        ("POST", "/routes", {"id": route["id"], "paths": ["/second"]}, 400),
        ("POST", "/routes", {"paths": ["/second"], "service": {"id": missing}}, 400),
        ("POST", "/routes", {"paths": ["/second"], "service": {"id": 123}}, 400),
        ("POST", "/routes", {"paths": ["/second"], "service": {"name": "missing"}}, 400),
        ("DELETE", "/services/echo", None, 400),
        ("DELETE", "/services/echo/routes/functions", None, 404),
        ("POST", "/consumers", {}, 400),
        ("POST", "/consumers", {"username": "alice"}, 409),
        ("POST", "/consumers/alice/key-auth", {"ttl": -1}, 400),
        ("POST", "/routes/echo/plugins", {"name": "key-auth"}, 409),
        ("POST", "/routes/echo/plugins", {"name": "missing"}, 400),
        ("POST", "/routes/echo/plugins", {"name": "syslog", "protocols": ["tcp"]}, 400),
        ("PATCH", f"/plugins/{missing}", {"enabled": False}, 404),
        ("PUT", "/upstreams/echo.test/health", {}, 405),
        ("PUT", "/upstreams/echo.test/targets/all", {}, 405),
        ("POST", "/upstreams/echo.test/targets", {"target": "invalid/target"}, 400),
        ("PUT", "/upstreams/echo.test/targets/missing:1234", {"weight": 100}, 404),
        ("PATCH", f"/certificates/{pair['id']}", {"snis": ["example.test", "example.test"]}, 400),
        ("POST", "/ca_certificates", {"cert": cert.read_text()}, 409),
        ("DELETE", "/services/missing", None, 204),
        ("DELETE", "/cache/missing", None, 204),
    ):
        left, right = (admin(node, path, method, body) for node in (lua, rust))
        assert left == right and right[0] == status, (method, path, left, right)
    print("PASS Admin API status and JSON parity", flush=True)


def test_admin_writes(root, admin, lua, rust, lua_proxy, rust_proxy,
                      ui, audit_log, host, port, cert, key):
    actor = "editor@kyui.test"
    headers = {"Kong-Admin-Token": ui, "X-Kyorux-Actor": actor}

    def write(method, path, body=None, content_type=None):
        extra = {} if content_type is None else {"Content-Type": content_type}
        status, value = request(rust, path, method, body, {**headers, **extra})
        expected = {"POST": 201, "PUT": 200, "PATCH": 200, "DELETE": 204}
        assert status == expected[method], (method, path, status, value)
        return value

    def proxy(label, path, status, headers=None, upstream_path=None):
        def serves(listener):
            code, data = request(listener, path, headers=headers)
            return code == status and (upstream_path is None or data["path"] == upstream_path)

        assert serves(rust_proxy), (label, request(rust_proxy, path, headers=headers))
        wait(label, lambda: serves(lua_proxy))

    up = write("POST", "/upstreams", {
        "name": "write.test", "healthchecks": {"passive": {"unhealthy": {"tcp_failures": 1}}},
    })
    target_path = "/upstreams/write.test/targets"
    target = write("POST", target_path, {"target": f"{host}:{port}", "tags": ["write-phase"]})
    service = write("PUT", "/services/from-rust", {"url": "http://write.test/first"})
    assert write("PUT", "/services/from-rust", {"url": "http://write.test/first"})["id"] == service["id"]
    route = write("POST", f"/services/{service['id']}/routes", {
        "name": "from-rust", "paths": ["/admin-write"], "tags": ["write-phase"],
    })
    route_path = "/routes/" + route["id"]
    proxy("Rust route creation reaches Lua", "/admin-write/ok", 200, upstream_path="/first/ok")
    write("PATCH", "/services/" + service["id"], {"path": "/second"})
    proxy("Rust service patch reaches Lua", "/admin-write/ok", 200, upstream_path="/second/ok")

    target_path += "/" + target["id"]
    status, _ = request(rust, target_path + "/unhealthy", "PUT", {}, headers)
    assert status == 204
    proxy("Rust manual target health reaches Lua", "/admin-write/ok", 503)
    assert admin(lua, target_path + "/healthy", "PUT", {})[0] == 204
    wait("Lua manual target health reaches Rust", lambda: request(rust_proxy, "/admin-write/ok")[0] == 200)
    write("PUT", target_path, {"weight": 0})
    proxy("Rust target weight update reaches Lua", "/admin-write/ok", 503)
    write("PATCH", target_path, {"weight": 100})
    proxy("Rust target restored", "/admin-write/ok", 200, upstream_path="/second/ok")

    cache = write("POST", route_path + "/plugins", {
        "name": "proxy-cache", "config": {"strategy": "memory"},
    })

    def cached_key(port):
        conn = HTTPConnection("127.0.0.1", port, timeout=2)
        try:
            conn.request("GET", "/admin-write/ok")
            response = conn.getresponse()
            response.read()
            return response.getheader("X-Cache-Key")
        finally:
            conn.close()

    wait("Lua enables proxy-cache", lambda: cached_key(lua_proxy))
    cache_key = cached_key(rust_proxy)
    assert cache_key and cache_key == cached_key(lua_proxy)
    entry = "/proxy-cache/" + cache_key
    assert admin(rust, entry)[0] == admin(lua, entry)[0] == 200
    write("DELETE", entry)
    wait("Rust entry purge reaches Lua", lambda: admin(lua, entry)[0] == 404)
    assert cached_key(rust_proxy) == cache_key
    assert admin(lua, "/proxy-cache", "DELETE")[0] == 204
    wait("Lua cache flush reaches Rust", lambda: admin(rust, entry)[0] == 404)
    write("DELETE", route_path + "/plugins/" + cache["id"])

    plugin = write("POST", route_path + "/plugins", {"name": "key-auth"})
    proxy("Rust plugin creation reaches Lua", "/admin-write/ok", 401)
    consumer = write("POST", "/consumers", b"username=from-rust&tags=write-phase&tags=write-test",
                     "application/x-www-form-urlencoded")
    consumer_path = "/consumers/" + consumer["id"]
    credential = write("POST", consumer_path + "/key-auth", {"ttl": 120})
    assert 115 <= credential["ttl"] <= 120
    access = {"apikey": credential["key"]}
    proxy("Lua accepts a Rust-generated key-auth credential", "/admin-write/ok", 200, access, "/second/ok")
    write("PATCH", consumer_path + "/key-auth/" + credential["id"], {"ttl": 0})
    assert admin(rust, "/key-auths/" + credential["id"])[1]["ttl"] is None
    write("PATCH", route_path + "/plugins/" + plugin["id"], {"config": {"hide_credentials": True}})
    wait("Lua sees patched plugin config", lambda: request(lua_proxy, "/admin-write/ok", headers=access)[1].get("apikey") is None)

    basic_route = write("PUT", "/services/from-rust/routes/write-basic", {"paths": ["/write-basic"]})
    write("POST", "/routes/write-basic/plugins", {"name": "basic-auth"})
    basic_path = consumer_path + "/basic-auth"
    basic = write("POST", basic_path, {"username": "rust-basic", "password": "interop-password"})
    stored = write("PATCH", basic_path + "/" + basic["id"], {"tags": ["write-phase"]})
    assert stored["password"] == basic["password"] and stored["password"] != "interop-password"
    auth = {"Authorization": "Basic " + base64.b64encode(b"rust-basic:interop-password").decode()}
    proxy("Lua accepts a Rust Basic Auth hash", "/write-basic/ok", 200, auth, "/second/ok")
    for endpoint, body in (
        ("hmac-auth", {"username": "rust-hmac"}),
        ("jwt", {"key": "rust-jwt"}),
        ("acls", {"group": "rust-acl"}),
    ):
        item = write("POST", consumer_path + "/" + endpoint, body)
        nested = f"{consumer_path}/{endpoint}/{item['id']}"
        updated = write("PATCH", nested, {"tags": ["write-phase"]})
        assert admin(lua, nested) == (200, updated)

    oauth_path = consumer_path + "/oauth2"
    oauth = write("POST", oauth_path, {
        "name": "Rust OAuth client", "client_id": "rust-client", "client_secret": "fixture",
        "hash_secret": True, "redirect_uris": ["https://example.test/"],
    })
    assert admin(lua, oauth_path + "/" + oauth["id"]) == (200, oauth)
    _, algorithm, parameters, salt, digest = oauth["client_secret"].split("$")
    assert algorithm == "pbkdf2-sha512" and parameters == "i=10000,l=32"
    derived = hashlib.pbkdf2_hmac("sha512", b"fixture", base64.b64decode(salt + "=="), 10000, 32)
    assert derived == base64.b64decode(digest + "=")
    assert any(row["entity_id"] == consumer["id"] for row in admin(rust, "/tags/write-phase")[1]["data"])

    pair = write("POST", "/certificates", {
        "cert": cert.read_text(), "key": key.read_text(), "snis": ["write.sni.test"],
    })
    assert admin(lua, "/certificates/write.sni.test") == (200, pair)
    tagged = write("PATCH", "/certificates/write.sni.test", {"tags": ["write-phase"]})
    assert tagged["snis"] == ["write.sni.test"]
    sni = write("POST", "/snis", {"name": "second.write.sni.test", "certificate": {"id": pair["id"]}})
    updated = write("PATCH", "/snis/" + sni["id"], {"tags": ["write-phase"]})
    assert admin(lua, "/snis/second.write.sni.test") == (200, updated)
    write("PATCH", "/certificates/" + pair["id"], {"snis": ["third.write.sni.test"]})
    assert admin(lua, "/snis/second.write.sni.test")[0] == 404
    write("DELETE", "/certificates/" + pair["id"])
    assert admin(lua, "/snis/third.write.sni.test")[0] == 404

    ca_pem = subprocess.check_output([
        "openssl", "req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048",
        "-subj", "/CN=write CA", "-days", "1", "-keyout", root / "write-ca.key",
    ], text=True, stderr=subprocess.PIPE)
    ca = write("POST", "/ca_certificates", {"cert": ca_pem})
    ca_path = "/ca_certificates/" + ca["id"]
    updated = write("PATCH", ca_path, {"tags": ["write-phase"]})
    assert admin(lua, ca_path) == (200, updated)
    code, ca_service = admin(lua, "/services", "POST", {
        "name": "ca-reference", "host": "example.test", "protocol": "https",
        "ca_certificates": [ca["id"]],
    })
    assert code == 201
    left, right = (admin(node, ca_path, "DELETE") for node in (lua, rust))
    assert left == right and right[0] == 400
    write("DELETE", "/services/" + ca_service["id"])
    write("DELETE", ca_path)

    multipart = (
        b'--test\r\nContent-Disposition: form-data; name="host"\r\n\r\nexample.test\r\n'
        b'--test\r\nContent-Disposition: form-data; name="port"\r\n\r\n8080\r\n'
        b'--test--\r\n'
    )
    form_service = write("POST", "/services", multipart, "multipart/form-data; boundary=test")
    assert form_service["port"] == 8080
    write("DELETE", "/services/" + form_service["id"])

    vault = write("POST", "/vaults", {
        "name": "env", "prefix": "write-env", "config": {"prefix": "WRITE_"},
    })
    updated = write("PATCH", "/vaults/write-env", {"description": "Admin write fixture"})
    assert admin(lua, "/vaults/write-env") == (200, updated)
    write("DELETE", "/vaults/" + vault["id"])
    key_set = write("PUT", "/key-sets/write-set", {})
    public_key = subprocess.check_output(["openssl", "pkey", "-in", key, "-pubout"], text=True)
    key_row = write("POST", "/keys", {
        "kid": "write-key", "name": "write-key", "set": {"id": key_set["id"]},
        "pem": {"public_key": public_key},
    })
    updated = write("PATCH", "/keys/write-key", {"tags": ["write-phase"]})
    assert admin(lua, "/keys/write-key") == (200, updated)
    write("DELETE", "/key-sets/write-set")
    assert admin(lua, "/keys/" + key_row["id"])[0] == 404

    write("DELETE", consumer_path)
    proxy("Rust consumer cascade invalidates Lua credentials", "/admin-write/ok", 401, access)
    proxy("Rust consumer cascade invalidates Lua Basic Auth", "/write-basic/ok", 401, auth)
    write("DELETE", route_path + "/plugins/" + plugin["id"])
    proxy("Rust nested plugin deletion reaches Lua", "/admin-write/ok", 200, upstream_path="/second/ok")
    write("DELETE", route_path)
    proxy("Rust route deletion reaches Lua", "/admin-write/ok", 404)
    write("DELETE", "/routes/" + basic_route["id"])
    write("DELETE", "/services/" + service["id"])
    write("DELETE", "/upstreams/" + up["id"])
    assert admin(lua, target_path)[0] == 404

    audit = [json.loads(line) for line in audit_log.read_text().splitlines()]
    ui_rows = [entry for entry in audit if entry["token"] == "kyui"]
    assert {entry["method"] for entry in ui_rows} == {"POST", "PUT", "PATCH", "DELETE"}
    assert all(entry["actor"] == actor and entry["role"] == "rw" for entry in ui_rows)
    audit_text = audit_log.read_text()
    assert credential["key"] not in audit_text and "interop-password" not in audit_text
    print("PASS KyUI-style JSON CRUD and actor audit", flush=True)


def test_exports(admin, rust, lua, profile):
    def normalize_choices(value):
        # Lua builds some tracing propagation enums by iterating a hash table.
        if isinstance(value, dict):
            for key, child in value.items():
                if key == "one_of" and isinstance(child, list):
                    child.sort(key=str)
                else:
                    normalize_choices(child)
        elif isinstance(value, list):
            for child in value:
                normalize_choices(child)

    def remove_rust_only_fields(value):
        if isinstance(value, dict):
            if isinstance(value.get("fields"), list):
                value["fields"] = [
                    entry for entry in value["fields"]
                    if not any(isinstance(spec, dict) and spec.get("rust_only") is True
                               for spec in entry.values())
                ]
            for child in value.values():
                remove_rust_only_fields(child)
        elif isinstance(value, list):
            for child in value:
                remove_rust_only_fields(child)

    names = admin(lua, "/")[1]["plugins"]["available_on_server"]
    assert names == admin(rust, "/")[1]["plugins"]["available_on_server"]
    for name in names:
        schemas = []
        for port in (lua, rust):
            code, schema = admin(port, "/schemas/plugins/" + name)
            assert code == 200, (port, name, code)
            if name == "session":
                # Both nodes generate their own random secret.
                schema["fields"][2]["config"]["fields"][0]["secret"].pop("default", None)
            if port == rust:
                # The Admin fixtures include Rust extensions. Compare the shared schema.
                remove_rust_only_fields(schema)
            normalize_choices(schema)
            schemas.append(schema)
        assert schemas[0] == schemas[1], (profile, name)
    print(f"PASS {len(names)} plugin schemas and defaults ({profile})", flush=True)

    document = {
        "_format_version": "3.0",
        "services": [{"name": "roundtrip", "host": "example.test", "routes": [{"paths": ["/"]}]}],
        "plugins": [
            {"name": "proxy-cache", "config": {"strategy": "memory"}},
            {"name": "rate-limiting", "config": {"minute": 5, "policy": "local"}},
            {"name": "opentelemetry", "config": {"traces_endpoint": "http://example.test/otel",
                                                "set_server_span_status_on_5xx": True}},
            {"name": "kyorux-oidc", "config": {"issuer": "https://issuer.test", "audiences": ["test"],
                                               "session_login_rate_limit": 0}},
        ],
    }
    exports = {}
    for port in (lua, rust):
        code, result = admin(port, "/config", "POST", document)
        assert code == 201, (port, result)
        exports[port] = admin(port, "/config")[1]["config"]
    for port, other in [(rust, lua), (lua, rust)]:
        code, result = admin(port, "/config", "POST", {"config": exports[other]})
        assert code == 201, (port, result)
        plugins = {p["name"]: p["config"] for p in admin(port, "/plugins")[1]["data"]}
        assert plugins["kyorux-oidc"]["session_login_rate_limit"] == 0
        assert plugins["opentelemetry"]["set_server_span_status_on_5xx"] is True
        assert plugins["rate-limiting"]["path_mismatch"] == "fallback"
        assert plugins["proxy-cache"]["cache_set_cookie"] == (profile == "kong")
        assert plugins["proxy-cache"]["respect_authorization"] == (profile == "kyorux")
    print(f"PASS bidirectional DB-less exports ({profile})", flush=True)


def test_deck(root, deck, token, lua, rust):
    path = root / "deck.json"
    tag = "deck-write-test"
    document = {
        "_format_version": "3.0", "_info": {"select_tags": [tag]},
        "services": [{"name": "deck-test", "url": "http://deck.test/path", "routes": [{
            "name": "deck-test", "paths": ["/deck"],
            "plugins": [
                {"name": "key-auth", "config": {"key_names": ["x-test"]}},
                {"name": "proxy-cache", "config": {"strategy": "memory"}},
                {"name": "rate-limiting", "config": {"policy": "local", "day": 10, "limit_by": "path",
                                                    "path": "/deck", "path_mismatch": "skip"}},
                {"name": "request-termination", "config": {"status_code": 418, "message": "tea"}},
            ],
        }]}],
        "upstreams": [{"name": "deck.test", "targets": [{"target": "127.0.0.1:9001"}]}],
        "consumers": [{"username": "deck-user", "keyauth_credentials": [{"key": "deck-test-key"}],
                       "acls": [{"group": "deck-users"}]}],
    }

    def cli(listener, *args):
        return subprocess.check_output([
            deck, "gateway", *args, "--kong-addr", f"http://127.0.0.1:{listener}",
            "--headers", "Kong-Admin-Token:" + token, "--analytics=false", "--no-color",
        ], text=True)

    def apply(listener):
        path.write_text(json.dumps(document))
        assert "Created: 11" in cli(listener, "sync", path)
        document["services"][0]["routes"][0]["plugins"][3]["config"]["status_code"] = 429
        path.write_text(json.dumps(document))
        assert "Updated: 1" in cli(listener, "sync", path)
        diff = cli(listener, "diff", path)
        assert all(f"{action}: 0" in diff for action in ("Created", "Updated", "Deleted")), diff
        return json.loads(cli(listener, "dump", "--format", "json", "--select-tag", tag))

    def clear(listener):
        path.write_text(json.dumps({"_format_version": "3.0", "_info": {"select_tags": [tag]}}))
        cli(listener, "sync", path)

    rust_dump = apply(rust)
    clear(rust)
    document["services"][0]["routes"][0]["plugins"][3]["config"]["status_code"] = 418
    lua_dump = apply(lua)
    assert lua_dump == rust_dump
    for listener, peer_dump in [(lua, rust_dump), (rust, lua_dump)]:
        # The two Admin endpoints share a database. Wait for the complete
        # tagged revision before decK computes the deletion plan.
        wait("peer dump propagated", lambda: json.loads(
            cli(listener, "dump", "--format", "json", "--select-tag", tag)) == peer_dump)
        clear(listener)
        path.write_text(json.dumps(peer_dump))
        assert "Created: 11" in cli(listener, "sync", path)
        diff = cli(listener, "diff", path)
        assert all(f"{action}: 0" in diff for action in ("Created", "Updated", "Deleted")), diff
    print("PASS decK sync, update, empty diff and equivalent oracle dump", flush=True)


def test_key_encryption(admin, sql, mode, legacy, lua, rust, lua_proxy, rust_proxy):
    collection = "/consumers/alice/key-auth"

    def authenticated(listener, key):
        return request(listener, "/echo/ok", headers={"apikey": key})[0] == 200

    for listener in (lua_proxy, rust_proxy):
        assert authenticated(listener, "long-lived") == (legacy == "on")
    if mode == "hash":
        left, right = (admin(node, collection, "POST", {}) for node in (lua, rust))
        assert left == right and left[0] == 400

    prefix = "$kyorux-det$v1$" if mode == "encrypt" else "$kyorux-bi$v1$"
    for writer, reader, writer_name in ((lua, rust, "lua"), (rust, lua, "rust")):
        key = f"{mode}-{writer_name}-secret"
        status, credential = admin(writer, collection, "POST", {"key": key})
        assert status == 201, (writer_name, mode, status, credential)
        path = f"/key-auths/{credential['id']}"
        stored = sql(f"SELECT key FROM gateway.keyauth_credentials WHERE id = '{credential['id']}'")
        assert stored.startswith(prefix) and key not in stored
        expected = key if mode == "encrypt" else stored
        assert credential["key"] == expected
        wait(f"{writer_name} {mode} write readable on peer",
             lambda: admin(reader, path) == (200, credential))
        for node in (lua_proxy, rust_proxy):
            wait(f"{writer_name} {mode} key works on {node}",
                 lambda: authenticated(node, key))
            assert not authenticated(node, stored)
        assert admin(writer, path, "DELETE")[0] == 204
        for node in (lua_proxy, rust_proxy):
            wait(f"{writer_name} {mode} key deletion reaches {node}",
                 lambda: not authenticated(node, key))


if __name__ == "__main__":
    binary = Path(sys.argv[1] if len(sys.argv) > 1 else "target/debug/kyorux").resolve()
    # Retain the fixture and logs under the worktree for inspection.
    root = Path(tempfile.mkdtemp(prefix="postgres-test-", dir="target")).resolve()
    deck = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else shutil.which("deck")
    with ExitStack() as stack:
        test(root, binary, deck, stack)
