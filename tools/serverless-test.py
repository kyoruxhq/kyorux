#!/usr/bin/env python3
"""Exercise serverless plugins with local credential providers and wire-level mocks."""

import argparse
import concurrent.futures
import contextlib
import datetime
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import select
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

STATIC = ("fixture-static-key", "fixture-static-secret", None)
ENV = ("fixture-env-key", "fixture-env-secret", "fixture-env-token")
ECS = ("fixture-ecs-key", "fixture-ecs-secret", "fixture-ecs-token")
IMDS = ("fixture-imds-key", "fixture-imds-secret", "fixture-imds-token")
ROLE = ("fixture-role-key", "fixture-role-secret", "fixture-role-token")
WEB = ("fixture-web-key", "fixture-web-secret", "fixture-web-token")
KEYS = {item[0]: item for item in (STATIC, ENV, ECS, IMDS, ROLE, WEB)}
ECS_AUTH = "fixture-ecs-auth"
IMDS_TOKEN = "fixture-imds-auth"
WEB_TOKEN = "fixture-web-identity"
PROXY_AUTH = "Basic Zml4dHVyZTpwcm94eS1wYXNz"
ROLE_ARN = "arn:aws:iam::123456789012:role/fixture"
INVOKE = "/2015-03-31/functions/arn:aws:lambda:us-east-1:123456789012:function:fixture/invocations"
IAM = "/latest/meta-data/iam/security-credentials/"
AUTH = re.compile(
    r"AWS4-HMAC-SHA256 Credential=([^/]+)/([^,]+), SignedHeaders=([^,]+), Signature=([a-f0-9]{64})"
)


def signature(request, body):
    """Compute SigV4 from the received method, target, headers and body."""
    match = AUTH.fullmatch(request.headers.get("Authorization", ""))
    assert match, "missing or malformed signature"
    key, scope, signed, actual = match.groups()
    assert key in KEYS, "unknown signing key"
    assert request.headers.get("x-amz-security-token") == KEYS[key][2], "wrong session token"
    date, region, service, end = scope.split("/")
    timestamp = request.headers["x-amz-date"]
    assert date == timestamp[:8] and region == "us-east-1" and end == "aws4_request", "wrong signing scope"
    headers = signed.split(";")
    assert headers == sorted(set(headers)), "invalid signed header list"
    assert {"host", "x-amz-date"}.issubset(headers), "required signed headers missing"
    if service == "lambda":
        assert {"x-amz-invocation-type", "x-amz-log-type"} <= set(headers), "unsigned invocation option"
    target = urlsplit(request.path)
    path = "/".join(quote(unquote(part), safe="") for part in target.path.split("/"))
    pairs = sorted((quote(k, safe=""), quote(v, safe="")) for k, values in
                   parse_qs(target.query, keep_blank_values=True).items() for v in values)
    query = "&".join(f"{key}={value}" for key, value in pairs)
    canonical_headers = "".join(
        name + ":" + ",".join(" ".join(v.split()) for v in request.headers.get_all(name)) + "\n"
        for name in headers
    )
    canonical = "\n".join((request.command, path, query, canonical_headers, signed, hashlib.sha256(body).hexdigest()))
    to_sign = "\n".join(("AWS4-HMAC-SHA256", timestamp, scope, hashlib.sha256(canonical.encode()).hexdigest()))
    signing_key = ("AWS4" + KEYS[key][1]).encode()
    for part in scope.split("/"):
        signing_key = hmac.digest(signing_key, part.encode(), "sha256")
    expected = hmac.digest(signing_key, to_sign.encode(), "sha256").hex()
    assert hmac.compare_digest(actual, expected), "signature did not match the wire request"
    if KEYS[key][2]:
        assert "x-amz-security-token" in headers, "unsigned session token"
    return key, service, actual


def expires(seconds):
    return (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


class Mock(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def send(self, body=b"", status=200, content_type="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            pass

    def record(self, *event):
        with self.server.lock:
            self.server.events.append(event)

    def metadata(self, creds):
        key, secret, token = creds
        self.send(json.dumps(dict(AccessKeyId=key, SecretAccessKey=secret, Token=token, Expiration=expires(600))).encode())

    def do_PUT(self):
        assert self.path == "/latest/api/token", "unexpected metadata token path"
        assert self.headers["X-Aws-Ec2-Metadata-Token-Ttl-Seconds"] == "300", "wrong token TTL"
        self.record("imds-token")
        self.send(IMDS_TOKEN.encode() if self.server.imdsv2 else b"", 200 if self.server.imdsv2 else 403)

    def do_GET(self):
        if self.path == "/ecs":
            assert self.headers["Authorization"] == ECS_AUTH, "wrong ECS authorization"
            self.record("ecs")
            self.metadata(ECS)
        elif self.path.startswith(IAM):
            expected = IMDS_TOKEN if self.server.imdsv2 else None
            assert self.headers.get("X-Aws-Ec2-Metadata-Token") == expected, "wrong IMDS token"
            self.record("imds", self.path)
            if self.path == IAM:
                self.send(b"fixture-role")
            else:
                assert self.path == IAM + "fixture-role", "wrong role path"
                self.metadata(IMDS)
        else:
            self.send(status=404)

    def do_CONNECT(self):
        host, port = self.path.rsplit(":", 1)
        assert host == "127.0.0.1" and int(port) == self.server.tunnel_port, "wrong CONNECT target"
        assert self.headers.get("Proxy-Authorization") == PROXY_AUTH, "wrong CONNECT authentication"
        self.record("connect")
        self.close_connection = True
        with socket.create_connection((host, int(port)), timeout=3) as upstream:
            self.send_response_only(200, "Connection established")
            self.end_headers()
            peers = {self.connection: upstream, upstream: self.connection}
            while True:
                ready, _, _ = select.select(list(peers), [], [], 5)
                if not ready:
                    return
                for stream in ready:
                    data = stream.recv(16384)
                    if not data:
                        return
                    peers[stream].sendall(data)

    def do_PATCH(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        target = urlsplit(self.path)
        assert target.path in ("/root/run", "/root/slow") and sorted(target.query.split("&")) == ["flag", "value=a%20b"], "wrong Azure path or query"
        assert self.headers.get("x-functions-key") == "fixture-azure-key", "wrong Azure key"
        assert self.headers.get("x-functions-clientid") == "fixture-azure-client", "wrong Azure client ID"
        assert self.headers.get("Host") != "gateway.test", "Azure forwarded the inbound Host"
        assert self.headers.get_all("x-example") == ["one", "two"], "wrong Azure repeated headers"
        self.record("azure", body)
        if target.path == "/root/slow":
            time.sleep(0.25)
        self.send(body, 418, "application/octet-stream")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        target = urlsplit(self.path)
        if target.path.startswith("/sts"):
            self.sts(target, body)
            return
        assert target.path == INVOKE, "wrong Lambda API path"
        assert parse_qs(target.query) == {"Qualifier": ["alias"]}, "wrong Lambda qualifier"
        assert self.headers.get("x-amz-invocation-type") == "RequestResponse", "wrong invocation type"
        assert self.headers.get("x-amz-log-type") == "None", "wrong log type"
        key, service, signed = signature(self, body)
        assert service == "lambda", "wrong Lambda signing service"
        if target.netloc:
            assert target.netloc == self.headers["Host"], "wrong forward proxy authority"
            assert self.headers.get("Proxy-Authorization") == PROXY_AUTH, "wrong proxy authentication"
        else:
            assert "Proxy-Authorization" not in self.headers, "proxy authorization leaked to the origin"
        self.record("lambda", key, body, bool(target.netloc), signed)
        self.send(body)

    def sts(self, target, body):
        args = parse_qs(target.query or body.decode())
        action = args["Action"][0]
        assert args["RoleArn"] == [ROLE_ARN] and args["Version"] == ["2011-06-15"], "wrong STS request"
        if action == "AssumeRole":
            key, service, signed = signature(self, body)
            assert service == "sts", "wrong STS signing service"
            assert args["RoleSessionName"] == ["fixture-session"], "wrong STS session name"
            creds = ROLE
        else:
            assert action == "AssumeRoleWithWebIdentity", "wrong STS action"
            assert "Authorization" not in self.headers and "WebIdentityToken" not in target.query, "web identity token sent in URL or as authorization"
            assert args["WebIdentityToken"] == [WEB_TOKEN], "wrong web identity token"
            creds, key, signed = WEB, None, None
        self.record("sts", key, signed)
        lifespan = 8 if target.path == "/sts-expiring" else 600
        key, secret, token = creds
        self.send(f"""<{action}Response xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
          <{action}Result><Credentials><AccessKeyId>{key}</AccessKeyId>
          <SecretAccessKey>{secret}</SecretAccessKey><SessionToken>{token}</SessionToken>
          <Expiration>{expires(lifespan)}</Expiration></Credentials></{action}Result></{action}Response>""".encode(), content_type="text/xml")


class Server(ThreadingHTTPServer):
    def handle_error(self, *_):
        error = sys.exc_info()[1]
        # Assertion messages above contain only fixed fixture diagnostics.
        reason = str(error) if isinstance(error, AssertionError) else type(error).__name__
        with self.lock:
            self.errors.append(reason)


@contextlib.contextmanager
def mock(tls=None):
    with Server(("0.0.0.0", 0), Mock) as server:
        server.events, server.errors, server.lock, server.imdsv2 = [], [], threading.Lock(), True
        if tls:
            server.socket = tls.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()
            assert not server.errors, f"mock rejected an outbound request: {server.errors}"


def get_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def request(port, method="POST", path="/invoke", body=None, headers=()):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
    try:
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", "gateway.test")
        if body is not None:
            conn.putheader("Content-Length", str(len(body)))
        for key, value in headers:
            conn.putheader(key, value)
        conn.endheaders(body)
        response = conn.getresponse()
        return response.status, response.read(), {name.lower(): value for name, value in response.getheaders()}
    finally:
        conn.close()


def wait(port, process=None):
    for _ in range(120):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            assert process is None or process.poll() is None, "gateway exited at startup"
            time.sleep(0.05)
    raise AssertionError("gateway did not start")


def write_config(directory, plugin, config):
    path = directory / "kong.json"
    path.write_text(json.dumps({
        "_format_version": "3.0",
        "routes": [{"name": "invoke", "paths": ["/invoke"]}],
        "plugins": [{"name": plugin, "route": "invoke", "config": config}],
    }))
    return path


@contextlib.contextmanager
def gateway(binary, root, plugin, config, env=None, oracle=None):
    directory = Path(tempfile.mkdtemp(dir=root))
    config = write_config(directory, plugin, config)
    if oracle:
        name = "serverless-" + directory.name
        subprocess.run(["docker", "run", "--rm", "--detach", "--name", name,
                        "--add-host", "host.docker.internal:host-gateway",
                        "--publish", "127.0.0.1::8000",
                        "--volume", f"{config}:/compat/kong.json:ro",
                        "--env", "KONG_DATABASE=off", "--env", "KONG_DECLARATIVE_CONFIG=/compat/kong.json",
                        "--env", "KONG_PROXY_LISTEN=0.0.0.0:8000", "--env", "KONG_ADMIN_LISTEN=off",
                        "--env", "KONG_NGINX_MAIN_WORKER_PROCESSES=1",
                        "--env", "KONG_HEADERS=via,x-kong-request-id", oracle], check=True, stdout=subprocess.DEVNULL)
        try:
            bound = subprocess.check_output(["docker", "port", name, "8000"], text=True).strip()
            port = int(bound.rsplit(":", 1)[1])
            for _ in range(120):
                try:
                    if request(port, path="/ready")[0] == 404:
                        break
                except (OSError, http.client.HTTPException):
                    pass
                time.sleep(0.1)
            else:
                raise AssertionError("oracle did not start")
            yield port
        finally:
            subprocess.run(["docker", "container", "stop", "-t", "1", name], check=True, stdout=subprocess.DEVNULL)
        return
    port = get_port()
    environment = {k: v for k, v in os.environ.items() if not k.startswith(("AWS_", "AMAZON_", "KONG_"))}
    environment.update(
        AWS_EC2_METADATA_DISABLED="true",
        AWS_SHARED_CREDENTIALS_FILE=str(directory / "no-shared-credentials"),
        AWS_CONFIG_FILE=str(directory / "no-profile"),
        KONG_HEADERS="via,x-kong-request-id",
        RUST_LOG="debug",
    )
    environment.update(env or {})
    log = directory / "gateway.log"
    with log.open("wb") as stream:
        process = subprocess.Popen([binary, "serve", "--config", config, "--listen", f"127.0.0.1:{port}",
                                    "--listen-ssl", "off", "--stream-listen", "off",
                                    "--admin-listen", "off", "--status-listen", "off"],
                                   env=environment, stdout=stream, stderr=stream)
        try:
            wait(port, process)
            yield port
        finally:
            process.kill()
            process.wait(timeout=10)
    text = log.read_text()
    assert not any(value in text for cred in KEYS.values() for value in cred if value), "gateway logged AWS credential material"
    assert "Signature=" not in text and ECS_AUTH not in text and IMDS_TOKEN not in text and WEB_TOKEN not in text, "gateway logged signing or token material"


def invoke(port, body=b"payload"):
    headers = [("Content-Type", "application/octet-stream"), ("X-Repeat", "one"), ("X-Repeat", "two")]
    status, content, output = request(port, path="/invoke?key=one&key=two&flag", body=body, headers=headers)
    assert status == 200, f"Lambda returned {status}"
    via = output.get("via")
    assert via == "2 kong/3.9.4", f"Lambda Via mismatch: {via!r}"
    return json.loads(content)


def lambda_config(host, port):
    return dict(host=host, port=port, disable_https=True, aws_region="us-east-1",
                function_name="arn:aws:lambda:us-east-1:123456789012:function:fixture", qualifier="alias",
                log_type="None", forward_request_body=True, forward_request_uri=True,
                forward_request_headers=True, skip_large_bodies=True)


def lambda_tests(binary, root, server, tls, certificate, oracle):
    base = lambda_config("127.0.0.1", server.server_port)
    endpoint = f"http://127.0.0.1:{server.server_port}"
    static = dict(base, aws_key=STATIC[0], aws_secret=STATIC[1])
    payload = b"\x00\xff\xfe"
    with gateway(binary, root, "aws-lambda", static) as port:
        expected = invoke(port, payload)
        assert expected["request_body"] == "AP/+" and expected["request_body_base64"] is True, "binary body changed"
        rust_payload = json.loads(server.events[-1][2])
    if oracle:
        config = dict(static, host="host.docker.internal")
        with gateway(binary, root, "aws-lambda", config, oracle=oracle) as port:
            invoke(port, payload)
            assert rust_payload == json.loads(server.events[-1][2]), "Lua and Rust sent different Lambda payloads"
    env = dict(zip(("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"), ENV))
    settings = [
        (dict(base, aws_key="{vault://env/fixture-key}", aws_secret="{vault://env/fixture-secret}"),
         dict(env, FIXTURE_KEY=STATIC[0], FIXTURE_SECRET=STATIC[1]), STATIC),
        ({key: value for key, value in base.items() if key != "aws_region"}, dict(env, AWS_DEFAULT_REGION="us-east-1"), ENV),
        (base, dict(zip(("AMAZON_ACCESS_KEY_ID", "AMAZON_SECRET_ACCESS_KEY", "AMAZON_SESSION_TOKEN"), ENV)), ENV),
        (base, dict(AWS_CONTAINER_CREDENTIALS_FULL_URI=endpoint + "/ecs",
                    AWS_CONTAINER_AUTHORIZATION_TOKEN="wrong-token",
                    AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE=str(root / "ecs-token")), ECS),
        (dict(base, aws_imds_protocol_version="v2"),
         dict(AWS_EC2_METADATA_DISABLED="false", AWS_EC2_METADATA_SERVICE_ENDPOINT=endpoint), IMDS),
        (dict(base, aws_sts_endpoint_url=endpoint + "/sts-web"),
         dict(AWS_ROLE_ARN=ROLE_ARN, AWS_WEB_IDENTITY_TOKEN_FILE=str(root / "web-token")), WEB),
        (dict(static, host="unused.test", proxy_url=f"http://fixture:proxy-pass@127.0.0.1:{server.server_port}"), {}, STATIC),
        (dict(static, skip_large_bodies=False), {}, STATIC),
        (dict(static, base64_encode_body=False), {}, STATIC),
    ]
    (root / "ecs-token").write_text(ECS_AUTH)
    (root / "web-token").write_text(WEB_TOKEN)
    for config, overrides, credential in settings:
        with gateway(binary, root, "aws-lambda", config, overrides) as port:
            value = invoke(port, b"a" * 32768 if config.get("skip_large_bodies") is False else b"payload")
            if config.get("skip_large_bodies") is False:
                assert len(value["request_body"]) == 43692, "large body was truncated"
            if config.get("base64_encode_body") is False:
                assert value["request_body"] == "payload" and "request_body_base64" not in value, "base64 off was ignored"
        last = server.events[-1]
        assert last[0:2] == ("lambda", credential[0]), "incorrect credential source"
        assert last[3] == ("proxy_url" in config), "wrong proxy request form"

    server.tunnel_port = tls.server_port
    config = dict(static, disable_https=False, port=tls.server_port,
                  proxy_url=f"http://fixture:proxy-pass@127.0.0.1:{server.server_port}")
    trust = {"SSL_CERT_FILE": str(certificate)}
    with gateway(binary, root, "aws-lambda", config) as port:
        assert request(port)[0] == 500, "Lambda accepted an untrusted leaf"
    with gateway(binary, root, "aws-lambda", config, trust) as port:
        invoke(port)
        assert server.events[-1] == ("connect",) and tls.events[-1][1] == STATIC[0], "Lambda did not use the HTTPS tunnel"
    with gateway(binary, root, "aws-lambda", dict(config, ssl_verify=False)) as port:
        invoke(port)

    sts_config = dict(base, aws_assume_role_arn=ROLE_ARN, aws_role_session_name="fixture-session",
                      aws_sts_endpoint_url=f"https://127.0.0.1:{tls.server_port}/sts",
                      ssl_verify=False)
    with gateway(binary, root, "aws-lambda", sts_config, env) as port:
        assert request(port)[0] == 500, "STS accepted an untrusted leaf"
    with gateway(binary, root, "aws-lambda", sts_config, dict(env, **trust)) as port:
        invoke(port)
        assert server.events[-1][1] == ROLE[0], "verified STS credentials were not used"

    for engine in [None, oracle] if oracle else [None]:
        config = dict(static, host="host.docker.internal" if engine else "127.0.0.1")
        with gateway(binary, root, "aws-lambda", config, oracle=engine) as port:
            assert invoke(port, b"a" * 32768)["request_body"] == "", "large body was forwarded"

    metadata_env = dict(AWS_EC2_METADATA_DISABLED="false", AWS_EC2_METADATA_SERVICE_ENDPOINT=endpoint)
    server.imdsv2 = False
    with gateway(binary, root, "aws-lambda", base, metadata_env) as port:
        invoke(port)
        assert server.events[-1][1] == IMDS[0], "IMDSv1 fallback failed"
    with gateway(binary, root, "aws-lambda", dict(base, aws_imds_protocol_version="v2"), metadata_env) as port:
        assert request(port)[0] == 500, "IMDSv2 fell back to an unsigned metadata request"

    for path in ["/sts", "/sts-expiring"]:
        config = dict(base, aws_assume_role_arn=ROLE_ARN, aws_role_session_name="fixture-session",
                      aws_sts_endpoint_url=endpoint + path)
        offset = len(server.events)
        with gateway(binary, root, "aws-lambda", config, env) as port:
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                list(pool.map(lambda _: invoke(port), range(6)))
            before = len(server.events)
            invoke(port)
            refreshed = any(event[0] == "sts" for event in server.events[before:])
            assert refreshed == (path == "/sts-expiring"), "unexpected credential refresh"
        events = server.events[offset:]
        sts = [event for event in events if event[0] == "sts"]
        assert sts and all(event[1] == ENV[0] for event in sts), "STS source credentials mismatch"
        if path == "/sts":
            assert len(sts) == 1, "reusable credentials triggered multiple STS calls"
        assert all(event[1] == ROLE[0] for event in events if event[0] == "lambda"), "assumed role did not sign Lambda"


def azure_tests(binary, root, server, certificate, oracle):
    headers = [("X-Example", "one"), ("X-Example", "two"), ("X-Functions-Key", "replace"),
               ("Content-Type", "application/octet-stream")]
    body = b"\x00\xff\xfe"
    for host, verify, engine in [("127.0.0.1", True, None), ("host.docker.internal", False, oracle)]:
        if engine is None and not verify:
            continue
        app, domain = host.split(".", 1)
        config = dict(appname=app, hostdomain=f"{domain}:{server.server_port}",
                      functionname="/run/", routeprefix="/root/", https_verify=verify,
                      apikey="fixture-azure-key", clientid="fixture-azure-client")
        with gateway(binary, root, "azure-functions", config, dict(SSL_CERT_FILE=str(certificate)), engine) as port:
            status, received, output = request(port, "PATCH", "/invoke/ignored?flag&value=a+b", body, headers)
            assert status == 418 and received == body, "Azure TLS response was changed"
            assert output.get("via") == "2 kong/3.9.4", "Azure Via mismatch"
        slow = dict(config, timeout=50, functionname="slow")
        with gateway(binary, root, "azure-functions", slow, dict(SSL_CERT_FILE=str(certificate)), engine) as port:
            status, received, _ = request(port, "PATCH", "/invoke/ignored?flag&value=a+b", body, headers)
            assert status == 500 and json.loads(received) == {"message": "An unexpected error occurred"}, "Azure request did not time out"
        if verify:
            with gateway(binary, root, "azure-functions", config) as port:
                status, received, _ = request(port, "PATCH", "/invoke/ignored?flag&value=a+b", body, headers)
                assert status == 500 and json.loads(received) == {"message": "An unexpected error occurred"}, "Azure accepted an untrusted leaf"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-bin", type=Path, default=Path("target/debug/kyorux"))
    parser.add_argument("--oracle-image")
    args = parser.parse_args()
    root = Path(tempfile.mkdtemp(prefix="serverless-", dir="target")).resolve()
    cert, key = root / "mock.pem", root / "mock-key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", key, "-out", cert], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    with mock() as server, mock(ctx) as tls:
        lambda_tests(args.rust_bin.resolve(), root, server, tls, cert, args.oracle_image)
        azure_tests(args.rust_bin.resolve(), root, tls, cert, args.oracle_image)
    print("Serverless mock tests passed")


if __name__ == "__main__":
    main()
