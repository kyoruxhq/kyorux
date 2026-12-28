#!/usr/bin/env python3
"""Exercise the Rust data plane against a Lua or Rust control plane."""

import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from contextlib import contextmanager, ExitStack
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

IMAGE = "ghcr.io/kyoruxhq/kyorux-gateway:1.0.2"
CP_IMAGE = os.getenv("KYORUX_TEST_CP_IMAGE", IMAGE)
BINARY = Path(sys.argv[1] if len(sys.argv) > 1 else "target/container/debug/kyorux").resolve()


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True).strip()


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def request(listener, path, method="GET", body=None, host=None):
    conn = HTTPConnection("127.0.0.1", listener, timeout=2)
    try:
        headers = {"Content-Type": "application/json"}
        if host is not None:
            headers["Host"] = host
        conn.request(method, path, json.dumps(body) if body else None, headers)
        res = conn.getresponse()
        return res.status, res.read()
    finally:
        conn.close()


def wait(label, check, seconds=30):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            if check():
                print("PASS", label, flush=True)
                return
        except (OSError, HTTPException):
            pass
        time.sleep(0.25)
    raise RuntimeError(f"timeout waiting for {label}")


class Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(self.path.encode())

    def log_message(self, *args):
        pass


def certificates(root):
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=root, check=True, stderr=subprocess.PIPE)

    for name in ("shared", "ca", "other", "cp", "dp", "upstream"):
        cn = "kong_clustering" if name == "shared" else name + ".test"
        args = ["req", "-new", "-nodes", "-newkey", "rsa:2048",
                "-subj", "/CN=" + cn, "-keyout", name + ".key"]
        if name in ("ca", "other", "shared"):
            openssl(*args, "-x509", "-days", "1", "-out", name + ".crt")
        else:
            if name == "upstream":
                args += ["-addext", "subjectAltName=DNS:upstream.test,IP:127.0.0.1"]
            openssl(*args, "-out", name + ".csr")
            openssl("x509", "-req", "-in", name + ".csr", "-days", "1", "-CA",
                    "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
                    "-copy_extensions", "copy", "-out", name + ".crt")
    # Only the test container sees these files inside the private temporary directory.
    for name in ("cp", "shared"):
        (root / (name + ".key")).chmod(0o644)


def test(root, stack):
    certificates(root)
    network = "hybrid-" + uuid.uuid4().hex
    docker("network", "create", network)
    stack.callback(docker, "network", "rm", network)
    run = ["run", "--rm", "--network", network]
    pg = docker(*run, "-d", "--network-alias", "db", "-e", "POSTGRES_USER=kong",
                "-e", "POSTGRES_HOST_AUTH_METHOD=trust", "postgres:16-alpine")
    stack.callback(docker, "stop", "-t", "1", pg)
    wait("Postgres", lambda: "accepting connections" in docker(
        "exec", pg, "sh", "-c", "pg_isready -h 127.0.0.1 -U kong || true"))
    run += ["-e", "KONG_PG_HOST=db", "-e", "KONG_DATABASE=postgres",
            "-e", "KONG_NGINX_WORKER_PROCESSES=1"]
    docker(*run, IMAGE, "kong", "migrations", "bootstrap")

    echo = stack.enter_context(HTTPServer(("127.0.0.1", 0), Echo))
    threading.Thread(target=echo.serve_forever, daemon=True).start()
    stack.callback(echo.shutdown)
    secure = stack.enter_context(HTTPServer(("127.0.0.1", 0), Echo))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(root / "upstream.crt", root / "upstream.key")
    secure.socket = tls.wrap_socket(secure.socket, server_side=True)
    threading.Thread(target=secure.serve_forever, daemon=True).start()
    stack.callback(secure.shutdown)
    admin, cluster, proxy, status = (port() for _ in range(4))

    @contextmanager
    def control(mode):
        cert = "shared" if mode == "shared" else "cp"
        args = ["-p", f"127.0.0.1:{admin}:8001", "-p", f"127.0.0.1:{cluster}:8005",
                "-e", "KONG_ROLE=control_plane", "-e", "KONG_PROXY_LISTEN=off",
                "-e", "KONG_ADMIN_LISTEN=0.0.0.0:8001", "-e", "KONG_DB_UPDATE_FREQUENCY=0.2",
                "-e", "KONG_CLUSTER_INCREMENTAL_SYNC=off", "-e", "KONG_CLUSTER_MTLS=" + mode,
                "-e", "KONG_CLUSTER_CERT=/tmp/node.crt", "-e", "KONG_CLUSTER_CERT_KEY=/tmp/node.key",
                "-v", f"{root}/{cert}.crt:/tmp/node.crt:ro", "-v", f"{root}/{cert}.key:/tmp/node.key:ro"]
        if mode == "pki":
            args += ["-v", f"{root}/ca.crt:/tmp/ca.crt:ro", "-e", "KONG_CLUSTER_CA_CERT=/tmp/ca.crt"]
        cp = docker(*run, "-d", *args, CP_IMAGE)
        try:
            wait(mode + " control plane", lambda: request(admin, "/status")[0] == 200)
            yield
        finally:
            docker("stop", "-t", "2", cp)

    @contextmanager
    def data(mode, server_name="cp.test"):
        env = {k: v for k, v in os.environ.items() if not k.startswith("KONG_")}
        env.update(KONG_DATABASE="off", KONG_PLUGINS="request-termination", KONG_PROXY_ERROR_LOG="/dev/stderr")
        args = [BINARY, "serve", "--prefix", root / ("prefix-" + mode), "--listen", f"127.0.0.1:{proxy}", "--threads", "1",
                "--listen-ssl", "off", "--stream-listen", "off", "--admin-listen", "off",
                "--status-listen", f"127.0.0.1:{status}", "--state-dir", root / mode]
        if mode == "shared":
            args += ["--role", "data_plane", "--cluster-control-plane", f"127.0.0.1:{cluster}",
                     "--cluster-cert", root / "shared.crt", "--cluster-cert-key", root / "shared.key"]
        else:
            env.update(KONG_ROLE="data_plane", KONG_CLUSTER_CONTROL_PLANE=f"127.0.0.1:{cluster}",
                       KONG_CLUSTER_CERT=str(root / "dp.crt"), KONG_CLUSTER_CERT_KEY=str(root / "dp.key"),
                       KONG_CLUSTER_MTLS="pki", KONG_CLUSTER_CA_CERT=str(root / "ca.crt"),
                       KONG_CLUSTER_SERVER_NAME=server_name)
        log = root / (mode + ".log")
        with log.open("w") as out, subprocess.Popen(
            args, env=env, cwd=root, stdout=out, stderr=subprocess.STDOUT
        ) as proc:
            try:
                yield log
            except Exception:
                print(log.read_text(), file=sys.stderr)
                raise
            finally:
                proc.kill()

    def api(path, method="GET", body=None):
        code, result = request(admin, path, method, body)
        if code >= 300:
            raise RuntimeError(f"{method} {path} returned {code}")
        return json.loads(result) if result else None

    def current():
        return json.loads(request(status, "/status")[1])["configuration_hash"]

    def reported(state):
        return any(dp["config_hash"] == current() and dp["sync_status"] == state
                   and dp["version"] == "3.9.4" for dp in api("/clustering/data-planes")["data"])

    def serves(path):
        return request(proxy, "/test/ok") == (200, (path + "/ok").encode())

    with data("shared") as log:
        wait("unready before first push", lambda: request(status, "/status/ready")[0] == 503
             and request(proxy, "/test/ok")[0] == 503 and current() is None)
        with control("shared"):
            wait("first full sync", lambda: request(status, "/status/ready")[0] == 200)
            api("/services", "POST", {"name": "echo", "url": f"http://127.0.0.1:{echo.server_port}/one"})
            api("/services/echo/routes", "POST", {"paths": ["/test"]})
            wait("new route", lambda: serves("/one"))
            api("/services/echo", "PATCH", {"path": "/two"})
            wait("service update", lambda: serves("/two"))
            wait("active hash at CP", lambda: reported("normal"))
            dp = api("/clustering/data-planes")["data"][0]
            wait("periodic heartbeat", lambda: api("/clustering/data-planes")["data"][0]["last_seen"]
                 > dp["last_seen"], seconds=40)
            ca = api("/ca_certificates", "POST", {"cert": (root / "ca.crt").read_text()})
            api("/services", "POST", {
                "name": "secure", "url": f"https://127.0.0.1:{secure.server_port}",
                "tls_verify": True, "ca_certificates": [ca["id"]],
            })
            api("/services/secure/routes", "POST", {"paths": ["/secure"], "preserve_host": True})
            wait("verified upstream from control plane",
                 lambda: request(proxy, "/secure/ok", host="upstream.test") == (200, b"/ok"))
            wait("TLS revision hash at CP", lambda: reported("normal"))
            api("/ca_certificates/" + ca["id"], "PATCH",
                {"cert": (root / "other.crt").read_text()})
            wait("rotated CA rejects upstream", lambda: request(proxy, "/secure/ok", host="upstream.test")[0] == 502)
            api("/ca_certificates/" + ca["id"], "PATCH",
                {"cert": (root / "ca.crt").read_text()})
            wait("restored CA accepts upstream", lambda: request(proxy, "/secure/ok", host="upstream.test") == (200, b"/ok"))
            wait("restored TLS revision hash at CP", lambda: reported("normal"))
            assert serves("/two")
            plugin = api("/plugins", "POST", {"name": "post-function", "config": {"access": ["return"]}})
            wait("CP blocks missing plugin", lambda: reported("plugin_set_incompatible") and serves("/two"))
            api("/plugins/" + plugin["id"], "DELETE")
            wait("compatible again", lambda: reported("normal"))
            plugin = api("/plugins", "POST", {"name": "request-termination", "config": {"status_code": 418}})
            wait("native plugin", lambda: request(proxy, "/test/ok")[0] == 418)
            api("/plugins/" + plugin["id"], "DELETE")
            wait("plugin removal", lambda: serves("/two"))
        assert serves("/two")
        print("PASS serving while disconnected", flush=True)
        with control("shared"):
            api("/services/echo", "PATCH", {"path": "/three"})
            wait("reconnected after CP restart", lambda: serves("/three"))
            wait("same node after reconnect", lambda: reported("normal")
                 and [row["id"] for row in api("/clustering/data-planes")["data"]] == [dp["id"]])
            saved = current()
    with data("shared"):
        wait("DP restart with CP offline", lambda: serves("/three") and current() == saved)
    with control("pki"):
        with data("pki", "wrong.test") as log:
            wait("reject wrong PKI server name", lambda: "certificate verify failed" in log.read_text()
                 and request(status, "/status/ready")[0] == 503)
        with data("pki"):
            wait("PKI with independent client and server certificates", lambda: serves("/three"))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="target") as tmp, ExitStack() as cleanup:
        test(Path(tmp).resolve(), cleanup)
