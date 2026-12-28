#!/usr/bin/env python3
"""Compare Rust and Kyorux migrations using PostgreSQL 16."""

import difflib
import json
import os
import pty
import re
import subprocess
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path

from importlib import import_module

sys.dont_write_bytecode = True
postgres_test = import_module("postgres-test")
IMAGE = postgres_test.IMAGE
docker = postgres_test.docker
wait = postgres_test.wait


def assert_equal(left, right, label):
    if left != right:
        diff = difflib.unified_diff(
            left.splitlines(), right.splitlines(), fromfile="Rust", tofile="Oracle"
        )
        raise AssertionError(f"{label}\n" + "\n".join(diff))


def compare(root, binary, stack):
    network = root.name
    docker("network", "create", network)
    stack.callback(docker, "network", "rm", network)
    pg = docker(
        "run", "--rm", "-d", "--network", network, "--network-alias", "db",
        "-p", "127.0.0.1::5432", "-e", "POSTGRES_USER=kong",
        "-e", "POSTGRES_PASSWORD=pg#fixture", "postgres:16-alpine",
    )
    stack.callback(docker, "stop", "-t", "1", pg)
    port = docker("port", pg, "5432/tcp").rsplit(":", 1)[1]
    wait("PostgreSQL 16", lambda: "accepting connections" in docker(
        "exec", pg, "sh", "-c", "pg_isready -h 127.0.0.1 -U kong || true"))

    def sql(database, statement):
        return docker("exec", "-e", "PGOPTIONS=-csearch_path=gateway", pg,
                      "psql", "-U", "kong", "-Atq", "-v", "ON_ERROR_STOP=1",
                      "-d", database, "-c", statement)

    def migration_command(engine, db, *args, plugins="bundled", schema="gateway"):
        config = {
            "KONG_DATABASE": "postgres",
            "KONG_PG_USER": "kong",
            "KONG_PG_PASSWORD": "pg#fixture",
            "KONG_PG_DATABASE": db,
            "KONG_PG_SCHEMA": schema,
            "KONG_PLUGINS": plugins,
        }
        if engine == "rust":
            env = dict(os.environ, **config, KONG_PG_HOST="127.0.0.1", KONG_PG_PORT=port)
            return [binary, "migrations", *args], env
        env_args = [arg for key, value in dict(config, KONG_PG_HOST="db", KONG_PG_PORT="5432").items()
                    for arg in ("-e", f"{key}={value}")]
        return ["docker", "run", "--rm", "--network", network, *env_args,
                engine, "kong", "migrations", *args], os.environ

    def migrate(engine, db, *args, code=0, **kwargs):
        command, env = migration_command(engine, db, *args, **kwargs)
        result = subprocess.run(command, env=env, text=True, capture_output=True, timeout=90)
        assert result.returncode == code, (engine, db, args, result.returncode, result.stdout, result.stderr)
        return result.stdout, result.stderr

    def schema(db):
        dump = docker("exec", pg, "pg_dump", "--schema-only", "-U", "kong", db)
        # PostgreSQL 16 can generate a different psql restrict key on each dump.
        return re.sub(r"^\\(?:un)?restrict .*$", "", dump, flags=re.MULTILINE)

    def metadata(db):
        return sql(db, "SELECT row_to_json(m) FROM gateway.schema_meta m ORDER BY key, subsystem")

    def equivalent(rust_db, lua_db):
        assert_equal(schema(rust_db), schema(lua_db), "pg_dump --schema-only")
        assert_equal(metadata(rust_db), metadata(lua_db), "schema_meta")
        lua_list, _ = migrate(IMAGE, rust_db, "list")
        assert "Executed migrations:" in lua_list and "New migrations" not in lua_list
        left = json.loads(migrate("rust", rust_db, "status", "--quiet")[0])
        right = json.loads(migrate(IMAGE, lua_db, "status", "--quiet")[0])
        assert left == right and not left["needs_bootstrap"], (left, right)

    for db in ("rust_fresh", "lua_fresh", "rust_38", "lua_38", "rust_39", "lua_39", "locking", "paths"):
        sql("kong", f"CREATE DATABASE {db} TEMPLATE template0")

    output, _ = migrate("rust", "rust_fresh", "list", code=3)
    assert "Database needs bootstrapping" in output
    assert "not a tty" in migrate("rust", "rust_fresh", "reset", code=1)[1]
    assert "nothing to reset" in migrate("rust", "rust_fresh", "reset", "--yes", code=1)[0]
    assert "Database is up-to-date" in migrate("rust", "rust_fresh", "bootstrap")[0]
    migrate(IMAGE, "lua_fresh", "bootstrap")
    equivalent("rust_fresh", "lua_fresh")
    assert re.fullmatch(r"[a-f0-9-]{36}", sql(
        "rust_fresh", "SELECT value FROM gateway.parameters WHERE key = 'cluster_id'"))
    assert sql("rust_fresh", "SELECT count(*) FROM gateway.workspaces WHERE name = 'default'") == "1"
    assert migrate("rust", "rust_fresh", "bootstrap", "--quiet") == ("", "")
    assert "already bootstrapped" in migrate("rust", "rust_fresh", "bootstrap")[0]
    master, terminal = pty.openpty()
    try:
        command, env = migration_command("rust", "rust_fresh", "reset")
        os.write(master, b"maybe\nno\n")
        result = subprocess.run(command, env=env, stdin=terminal, text=True,
                                capture_output=True, timeout=10)
        assert result.returncode == 0 and result.stdout.count("[y/n]") == 2, result
        assert "cancelled" in result.stdout
    finally:
        os.close(terminal)
        os.close(master)
    migrate(IMAGE, "rust_fresh", "list")

    assert "already up-to-date" in migrate("rust", "lua_fresh", "up")[0]
    assert "No pending migrations to finish" in migrate("rust", "lua_fresh", "finish")[0]
    print("PASS fresh schema, metadata and list/status across both engines", flush=True)

    for version, suffix in (("3.8.0", "38"), ("3.9.4", "39")):
        for db in (f"rust_{suffix}", f"lua_{suffix}"):
            migrate(f"kong:{version}", db, "bootstrap", "--quiet")
            sql(db, "INSERT INTO gateway.services (id, name, host, ws_id) SELECT "
                    "'10000000-0000-4000-8000-000000000001', 'fixture', 'example.test', id "
                    "FROM gateway.workspaces WHERE name = 'default'")
        rust_db, lua_db = f"rust_{suffix}", f"lua_{suffix}"
        if suffix == "38":
            assert "024_380_to_390" in migrate("rust", rust_db, "list", code=5)[0]
        for engine, db in (("rust", rust_db), (IMAGE, lua_db)):
            migrate(engine, db, "up")
            migrate(engine, db, "finish")
        equivalent(rust_db, lua_db)
        assert sql(rust_db, "SELECT host FROM gateway.services WHERE name = 'fixture'") == "example.test"
        print(f"PASS upgrade and retained service from Kong {version}", flush=True)

    # Enable an indexed plugin on an existing core-only schema. Check the
    # published pending state with Lua and finish that migration from Lua.
    migrate("rust", "locking", "bootstrap", plugins="off")
    migrate("rust", "locking", "up", plugins="http-log")
    assert "Pending migrations" in migrate(IMAGE, "locking", "list", plugins="http-log", code=4)[0]
    assert "has pending migrations" in migrate("rust", "locking", "up", plugins="http-log", code=1)[1]
    migrate(IMAGE, "locking", "finish", plugins="http-log")
    migrate("rust", "locking", "list", plugins="http-log")
    migrate("rust", "locking", "reset", "-y")
    migrate("rust", "locking", "list", code=3)
    assert sql("locking", "SELECT count(*) FROM information_schema.tables "
                          "WHERE table_schema = 'gateway'") == "0"
    print("PASS pending state, mixed-engine finish and reset", flush=True)

    # The 3.9 upgrade creates a reference to this table. Block the actual
    # migration statement until both engines observe Rust's mutex.
    migrate("kong:3.8.0", "locking", "bootstrap", "--quiet")
    sql("locking", "CREATE TABLE gateway.clustering_sync_version (version SERIAL PRIMARY KEY)")
    blocker = subprocess.Popen(
        ["docker", "exec", "-i", pg, "psql", "-U", "kong", "-Atq", "-d", "locking"],
        text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    )
    try:
        blocker.stdin.write("BEGIN; LOCK gateway.clustering_sync_version; SELECT 'locked';\n")
        blocker.stdin.flush()
        assert blocker.stdout.readline().strip() == "locked"
        # A timed-out DDL stage must be retryable with the original metadata.
        assert "024_380_to_390" in migrate("rust", "locking", "up", "--db-timeout", "0.3", code=1)[1]
        assert "024_380_to_390" in migrate("rust", "locking", "list", code=5)[0]
        command, env = migration_command("rust", "locking", "up", "--db-timeout", "30",
                                         "--lock-timeout", "20")
        process = subprocess.Popen(command, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            wait("Rust migration holds the shared mutex", lambda: sql(
                "locking", "SELECT count(*) FROM gateway.locks WHERE key = 'migrations'") == "1")
            assert "another node" in migrate(IMAGE, "locking", "finish")[0]
            assert "another node" in migrate("rust", "locking", "finish")[0]
            assert "another node" in migrate("rust", "locking", "reset", "-y", code=1)[0]
            assert "timeout" in migrate("rust", "locking", "up", "--lock-timeout", "0.2", code=1)[1]
        finally:
            blocker.communicate("ROLLBACK;\n", timeout=10)
            out, err = process.communicate(timeout=30)
        assert process.returncode == 0, (out, err)
    finally:
        if blocker.poll() is None:
            blocker.communicate("ROLLBACK;\n", timeout=10)
    migrate(IMAGE, "locking", "list")
    assert sql("locking", "SELECT count(*) FROM gateway.locks") == "0"
    print("PASS two-engine lock contention and timeout recovery", flush=True)

    # These plugins have a Lua teardown that rewrites persisted JSON.
    migrate("rust", "paths", "bootstrap", plugins="off")
    sql("paths", """
        INSERT INTO gateway.plugins (id, name, config, ws_id, enabled)
        SELECT '20000000-0000-4000-8000-000000000001', 'http-log',
               '{"headers":{"drop":[],"join":["a","b"],"keep":"c"}}', id, true
          FROM gateway.workspaces WHERE name = 'default';
        INSERT INTO gateway.plugins (id, name, config, ws_id, enabled)
        SELECT '20000000-0000-4000-8000-000000000002', 'pre-function',
               '{"functions":["return 1"]}', id, true FROM gateway.workspaces WHERE name = 'default';
    """)
    plugins = "http-log,pre-function"
    sql("kong", "CREATE DATABASE paths_lua TEMPLATE paths")
    migrate(IMAGE, "paths_lua", "up", plugins=plugins)
    migrate("rust", "paths", "up", plugins=plugins)
    assert json.loads(sql("paths", "SELECT config FROM gateway.plugins WHERE name = 'pre-function'")) == {
        "functions": ["return 1"], "access": ["return 1"],
    }
    migrate("rust", "paths", "finish", plugins=plugins)
    migrate(IMAGE, "paths_lua", "finish", plugins=plugins)
    assert_equal(sql("paths", "SELECT config FROM plugins ORDER BY name"),
                 sql("paths_lua", "SELECT config FROM plugins ORDER BY name"), "Lua data callbacks")
    assert_equal(metadata("paths"), metadata("paths_lua"), "plugin migration bookkeeping")
    assert json.loads(sql("paths", "SELECT config FROM gateway.plugins WHERE name = 'pre-function'")) == {
        "access": ["return 1"],
    }
    assert json.loads(sql("paths", "SELECT config FROM gateway.plugins WHERE name = 'http-log'")) == {
        "headers": {"join": "a, b", "keep": "c"},
    }
    migrate("rust", "paths", "bootstrap", "--force", plugins="off")
    migrate("rust", "paths", "list", plugins="off")
    sql("paths", "DROP TABLE gateway.locks")
    assert "retrying without cluster lock" in migrate("rust", "paths", "reset", "--yes")[1]
    migrate("rust", "paths", "list", code=3)
    print("PASS data rewrites, forced bootstrap and reset without a locks table", flush=True)

    # An omitted pg_schema resolves against the login's initial search path.
    sql("paths", 'CREATE SCHEMA "Gateway Test"; ALTER ROLE kong IN DATABASE paths '
                 'SET search_path TO "Gateway Test", public')
    conf = root / "kong.conf"
    conf.write_text(f"pg_port = {port}\npg_database = paths\nplugins = off\n")
    env = {key: value for key, value in os.environ.items() if not key.startswith("KONG_")}
    env["KONG_PG_PASSWORD"] = "pg#fixture"
    for command in ("bootstrap", "list"):
        subprocess.run([binary, "migrations", command, "-c", conf, "-p", root, "--quiet"],
                       env=env, check=True, timeout=30)
    assert sql("paths", "SELECT count(*) FROM \"Gateway Test\".schema_meta") == "1"
    print("PASS kong.conf and quoted schema from the PostgreSQL search path", flush=True)


if __name__ == "__main__":
    binary = Path(sys.argv[1] if len(sys.argv) > 1 else "target/debug/kyorux").resolve()
    root = Path(tempfile.mkdtemp(prefix="migrations-test-", dir="target")).resolve()
    with ExitStack() as stack:
        compare(root, binary, stack)
