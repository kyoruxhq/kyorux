#!/usr/bin/env python3
"""Run target/release/kyorux in bare Debian with a private system CA."""

import http.client
import http.server
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
import time


class Upstream(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "7")
        self.end_headers()
        self.wfile.write(b"trusted")


def certificates(root):
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=root, check=True, stdout=subprocess.DEVNULL)

    for name in ("trusted", "unrelated"):
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-days", "1", "-subj", f"/CN={name}", "-addext",
                "basicConstraints=critical,CA:TRUE", "-keyout", f"{name}.key", "-out", f"{name}.crt")
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-subj", "/CN=localhost", "-keyout", "server.key", "-out", "server.csr")
    (root / "extensions").write_text("subjectAltName=DNS:localhost,IP:127.0.0.1\n")
    openssl("x509", "-req", "-in", "server.csr", "-days", "1", "-CA", "trusted.crt",
            "-CAkey", "trusted.key", "-set_serial", "2", "-extfile", "extensions", "-out", "server.crt")


def check(root, port):
    config = root / "kong.yml"
    config.write_text(f"""_format_version: '3.0'
services:
  - name: upstream
    url: https://127.0.0.1:{port}
    tls_verify: true
    retries: 0
    routes:
      - paths: [/service]
        preserve_host: true
routes:
  - name: function
    paths: [/function]
plugins:
  - name: azure-functions
    route: function
    config:
      appname: '127'
      hostdomain: '0.0.1:{port}'
      functionname: test
      https_verify: true
""")
    binary = Path("target/release/kyorux").resolve(strict=True)
    image = "debian:trixie-slim"
    command = ["docker", "run", "--rm", "--network", "host", "--user", f"{os.getuid()}:{os.getgid()}",
               "-v", f"{binary}:/kyorux:ro", "-v", f"{config}:/kong.yml:ro"]
    serve = [image, "/kyorux", "serve", "--config", "/kong.yml", "--prefix", "/tmp",
             "--threads", "1", "--listen", "127.0.0.1:0", "--listen-ssl", "off",
             "--admin-listen", "off", "--status-listen", "off"]
    empty = root / "empty"
    empty.mkdir()
    system = ["-e", "KONG_LUA_SSL_TRUSTED_CERTIFICATE=system"]
    missing = ["-v", f"{empty}:/etc/ssl:ro", "-v", f"{empty}:/etc/pki:ro"]
    message = "lua_ssl_trusted_certificate: unable to locate system bundle"
    checked = subprocess.run(command + system + missing + [
        image, "/kyorux", "config", "check", "--file", "/kong.yml", "--log-level", "info",
    ], capture_output=True, text=True, timeout=20, check=True)
    assert "OK" in checked.stdout and message not in checked.stdout + checked.stderr, checked

    bundle = "/etc/ssl/certs/ca-certificates.crt"
    image_env = ["-e", f"SSL_CERT_FILE={bundle}", "-e", "SSL_CERT_DIR=/etc/ssl/certs"]
    private = ["-v", f"{root / 'unrelated.crt'}:/private.pem:ro"]
    hashed = root / "hashed"
    hashed.mkdir()
    (hashed / "ca.pem").write_bytes((root / "trusted.crt").read_bytes())
    subprocess.run(["openssl", "rehash", hashed], check=True)
    directory_env = ["-v", f"{hashed}:/roots:ro", "-e", "SSL_CERT_DIR=/roots"]
    for name, ca, options, statuses in [
        ("missing-default", None, [], (502, 500)),
        ("missing-system", None, system, (502, 500)),
        ("missing-mixed", None, ["-v", f"{root / 'trusted.crt'}:/private.pem:ro",
                                 "-e", "KONG_LUA_SSL_TRUSTED_CERTIFICATE=system,/private.pem"], (502, 200)),
        ("negative", "unrelated", system, (502, 500)),
        ("system", "trusted", system, (200, 200)),
        ("default", "trusted", [], (200, 200)),
        ("image", "trusted", image_env, (200, 200)),
        ("directory", "unrelated", directory_env, (200, 200)),
        ("override", "trusted", private + ["-e", "SSL_CERT_FILE=/private.pem"], (502, 500)),
        ("private", "trusted", private + ["-e", "KONG_LUA_SSL_TRUSTED_CERTIFICATE=/private.pem"], (200, 500)),
        ("mixed", "trusted", private + ["-e", "KONG_LUA_SSL_TRUSTED_CERTIFICATE=/private.pem,system"], (200, 200)),
    ]:
        report = root / name
        report.mkdir()
        mounts = missing if ca is None else ["-v", f"{root / ca}.crt:{bundle}:ro"]
        if ca is None:
            options = options + ["-e", "KONG_PROXY_ERROR_LOG=stderr", "-e", "KONG_LOG_LEVEL=info"]
        container = subprocess.check_output(command + options + mounts + [
            "-d", "-v", f"{report}:/report", "-e", "KYORUX_TEST_LISTENERS_FILE=/report/listeners",
        ] + serve, text=True).strip()
        try:
            for _ in range(200):
                listeners = report / "listeners"
                if listeners.exists() and listeners.read_text().endswith("ready\n"):
                    break
                time.sleep(0.05)
            else:
                subprocess.run(["docker", "logs", container], check=False)
                raise AssertionError("gateway did not start")
            addr = listeners.read_text().split()[1]
            for path, status in zip(("/service", "/function"), statuses):
                client = http.client.HTTPConnection(addr, timeout=5)
                client.request("GET", path, headers={"Host": "localhost"})
                response = client.getresponse()
                body = response.read()
                client.close()
                assert response.status == status, (name, path, response.status, body)
                if status == 200:
                    assert body == b"trusted", body
            if ca is None:
                logs = subprocess.check_output(["docker", "logs", container],
                                               stderr=subprocess.STDOUT, text=True)
                lines = [line for line in logs.splitlines() if message in line]
                assert len(lines) == 1 and " INFO " in lines[0], (name, logs)
                assert 'consider specifying "lua_ssl_trusted_certificate" manually' in lines[0], lines
        finally:
            subprocess.run(["docker", "kill", container], check=True, stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="target") as tmp, \
            http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream) as server:
        directory = Path(tmp).resolve()
        certificates(directory)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(directory / "server.crt", directory / "server.key")
        server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            check(directory, server.server_port)
        finally:
            server.shutdown()
    print("Debian system trust passed for the HTTPS proxy and Azure Functions")
