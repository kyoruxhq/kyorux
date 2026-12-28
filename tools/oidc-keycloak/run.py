#!/usr/bin/env python3
"""Real IdP smoke test. Run from the repository root with Python 3 and Docker."""

import argparse
import html
import http.client
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import time
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

# Keycloak 26.8.2, as in kyorux/examples/oidc/docker-compose.yml at 8721e38d9.
KEYCLOAK = "quay.io/keycloak/keycloak@sha256:7e66a96e4739239070aeaf72e4c5decf0f7f682cfc725b9f7ea2b336eaba38b3"
APP = "http://kc-web.test"
REALM = Path(__file__).resolve().with_name("realm.json")
SECRETS = {"KC_WEB": json.dumps({"client": "web-secret"}), "KC_SESSION": "s" * 32}


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def container(stack, *args):
    cid = subprocess.check_output(["docker", "run", "-d", *args], text=True,
                                  env={**os.environ, **SECRETS}).strip()
    stack.callback(subprocess.run, ["docker", "rm", "-f", cid], stdout=subprocess.DEVNULL)
    return cid


def request(url, expected, jar, form=None, headers=None, port=None, timeout=10):
    target = urlsplit(url)
    assert target.hostname in ("kc-web.test", "127.0.0.1")
    conn = http.client.HTTPConnection("127.0.0.1", port or target.port, timeout=timeout)
    path = target.path + ("?" + target.query if target.query else "")
    fields = {"Host": target.netloc, **(headers or {})}
    if jar:
        fields["Cookie"] = "; ".join(f"{k}={v}" for k, v in jar.items())
    if form is not None:
        fields["Content-Type"] = "application/x-www-form-urlencoded"
    try:
        conn.request("GET" if form is None else "POST", path,
                     None if form is None else urlencode(form), fields)
        response = conn.getresponse()
        data = response.read()
        if response.status != expected:
            raise RuntimeError(f"{target.path} expected {expected}, got {response.status}")
        for cookie in response.headers.get_all("Set-Cookie", []):
            name, value = cookie.split(";", 1)[0].split("=", 1)
            if value and "max-age=0" not in cookie.lower():
                jar[name] = value
            else:
                jar.pop(name, None)
        return response.headers.get("Location"), data
    finally:
        conn.close()


def ready(url, expected=200, port=None):
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            request(url, expected, {}, port=port, timeout=2)
            return
        except (OSError, http.client.HTTPException, RuntimeError):
            time.sleep(1)
    raise RuntimeError(f"{urlsplit(url).path} never became ready")


class Echo(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps({k: self.headers.get(k) for k in (
            "X-User", "X-Access", "Cookie", "Authorization")}).encode())


def config(issuer, upstream):
    def service(name, path, **settings):
        plugin = dict(issuer=issuer, provider="keycloak", ssl_verify=False, **settings)
        return dict(name=name, url=upstream, routes=[dict(paths=[path], strip_path=False)],
                    plugins=[dict(name="kyorux-oidc", config=plugin)])

    client = dict(client_id="web", client_secret="{vault://env/kc-web/client}")
    return {"_format_version": "3.0", "services": [
        service("bearer", "/bearer", auth_methods=["bearer"], audiences=["web"]),
        service("intro", "/intro", auth_methods=["introspection"], audiences=["web"],
                introspection_cache_ttl=0, **client),
        service("web", "/", auth_methods=["session", "authorization_code"],
                redirect_uri=APP + "/callback", post_logout_redirect_uri=APP + "/bye",
                logout_path="/logout", scopes=["openid", "profile"],
                session_secret="{vault://env/kc-session}", session_cookie_secure=False,
                forward_access_token="X-Access",
                upstream_headers=[dict(header="X-User", claim="preferred_username")], **client)
    ]}


def exercise(port, issuer):
    app, kc = {}, {}
    oidc = issuer + "/protocol/openid-connect"

    def proxy(path, status=200, **kwargs):
        return request(APP + path, status, app, port=port, **kwargs)

    def access():
        _, body = proxy("/app?x=1")
        echo = json.loads(body)
        assert echo["X-User"] == "alice" and echo["X-Access"] and not echo["Cookie"]
        return echo["X-Access"]

    ready(APP + "/bearer", 401, port)
    authorize, _ = proxy("/app?x=1", 302)
    assert authorize.startswith(oidc + "/auth?")
    params = parse_qs(urlsplit(authorize).query)
    assert params["code_challenge_method"] == ["S256"] and params["code_challenge"]
    assert params["state"] and params["nonce"]
    _, page = request(authorize, 200, kc)
    tag = re.search(r'<form[^>]+id="kc-form-login"[^>]*>', page.decode()).group()
    action = html.unescape(re.search(r'action="([^"]+)"', tag)[1])
    callback, _ = request(action, 302, kc, dict(username="alice", password="alice-pass"))
    assert callback.startswith(APP + "/callback?")
    assert parse_qs(urlsplit(callback).query)["state"] == params["state"]
    back, _ = request(callback, 302, app, port=port)
    assert back == "/app?x=1"
    first = access()
    request(callback, 401, app, port=port)
    print("  PKCE, callback, identity and replay rejection passed", flush=True)

    def api(path, token, status):
        # No session cookies on API requests. Each route accepts only one method.
        _, body = request(APP + path, status, {}, port=port,
                          headers={"Authorization": "Bearer " + token})
        if status == 200:
            assert not json.loads(body)["Authorization"]

    for path in ["/bearer", "/intro"]:
        api(path, first, 200)
        api(path, "invalid", 401)
    signed, signature = first.rsplit(".", 1)
    changed = ("A" if signature[0] != "A" else "B") + signature[1:]
    api("/bearer", signed + "." + changed, 401)
    print("  bearer and introspection passed", flush=True)

    time.sleep(11)
    rotated = access()
    assert rotated != first and access() == rotated
    old = app.copy()
    logout, _ = proxy("/logout", 302, form={}, headers={"Origin": APP})
    assert logout.startswith(oidc + "/logout?")
    params = parse_qs(urlsplit(logout).query)
    assert params["id_token_hint"] and params["post_logout_redirect_uri"] == [APP + "/bye"]
    back, _ = request(logout, 302, kc)
    assert back == APP + "/bye"
    request(APP + "/app", 302, old, port=port)
    api("/intro", rotated, 401)
    print("  refresh, provider logout and invalidation passed", flush=True)


def main():
    if not __debug__:
        raise RuntimeError("Run without Python optimization so assertions are enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-bin", default="target/debug/kyorux")
    parser.add_argument("--oracle-image", help="Also test this Lua gateway image")
    args = parser.parse_args()
    start = time.monotonic()
    with ExitStack() as stack:
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="target"))).resolve()
        kc, lua = free_port(), free_port()
        base = f"http://127.0.0.1:{kc}"
        issuer = base + "/realms/kyorux"
        # Lua shares the IdP network namespace so discovery sees the same loopback URL.
        ports = ["-p", f"127.0.0.1:{lua}:8000",
                 "--add-host", "host.docker.internal:host-gateway"] if args.oracle_image else []
        cid = container(stack, "-p", f"127.0.0.1:{kc}:{kc}", *ports,
                        "-v", f"{REALM}:/opt/keycloak/data/import/realm.json:ro",
                        KEYCLOAK, "start-dev", "--import-realm", f"--http-port={kc}",
                        f"--hostname={base}")
        ready(issuer + "/.well-known/openid-configuration")
        echo = stack.enter_context(HTTPServer(("" if args.oracle_image else "127.0.0.1", 0), Echo))
        threading.Thread(target=echo.serve_forever, daemon=True).start()
        stack.callback(echo.shutdown)
        path = tmp / "rust.json"
        path.write_text(json.dumps(config(issuer, f"http://127.0.0.1:{echo.server_port}")))
        rust = free_port()
        proc = stack.enter_context(subprocess.Popen(
            [args.rust_bin, "serve", "--config", path, "--listen", f"127.0.0.1:{rust}",
             "--listen-ssl", "off", "--stream-listen", "off", "--admin-listen", "off", "--status-listen", "off"],
            env={**os.environ, **SECRETS}, stdout=subprocess.DEVNULL))
        stack.callback(proc.kill)
        print("Rust", flush=True)
        exercise(rust, issuer)
        if args.oracle_image:
            print("Lua", flush=True)
            path = tmp / "lua.json"
            path.write_text(json.dumps(config(issuer, f"http://host.docker.internal:{echo.server_port}")))
            path.chmod(0o644)
            container(stack, "--network", "container:" + cid, "-v", f"{path}:/kong.json:ro",
                      "-e", "KONG_DATABASE=off", "-e", "KONG_DECLARATIVE_CONFIG=/kong.json",
                      "-e", "KONG_ADMIN_LISTEN=off", "-e", "KONG_PROXY_LISTEN=0.0.0.0:8000",
                      "-e", "KONG_NGINX_MAIN_WORKER_PROCESSES=1",
                      "-e", "KONG_PROXY_ACCESS_LOG=off",
                      *[f"--env={k}" for k in SECRETS], args.oracle_image)
            exercise(lua, issuer)
    print(f"Keycloak passed in {time.monotonic() - start:.1f}s")


if __name__ == "__main__":
    main()
