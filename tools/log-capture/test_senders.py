"""Compare the two gateways on the same host sockets. Run on an isolated Docker host."""
import contextlib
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
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "host.docker.internal"
ORACLE = os.getenv("ORACLE_IMAGE", "ghcr.io/kyoruxhq/kyorux-gateway:1.0.2")
RUST = Path(os.getenv("RUST_BIN", "target/container/debug/kyorux")).resolve()
ROUTE = "5078e19d-a0a2-42d2-8e39-f76799c5077e"


class Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response_only(int(self.path.split("?")[0].strip("/")))
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_):
        pass


@contextlib.contextmanager
def gateway(tmp, bridge, image, config):
    path = tmp / "config.json"
    path.write_text(json.dumps(config))
    path.chmod(0o644)
    args = ["docker", "run", "-d", "--hostname", "logs.test",
            "--add-host", f"{HOST}:{bridge}",
            "-v", f"{path}:/config.json:ro", "-v", f"{tmp}/log:/dev/log"]
    if image:
        args += ["-e", "KONG_DATABASE=off", "-e", "KONG_DECLARATIVE_CONFIG=/config.json",
                 "-e", "KONG_NGINX_MAIN_WORKER_PROCESSES=1", "-e", "KONG_ADMIN_LISTEN=off",
                 "-e", "KONG_PROXY_LISTEN=0.0.0.0:8000", "-e", "KONG_HEADERS=x-kong-request-id",
                 image]
    else:
        # Mount a private /dev/log for Rust as well. Never replace the host socket.
        args += ["-v", f"{RUST}:/kyorux:ro", "kyorux-rust-build:local",
                 "/kyorux", "serve", "--config", "/config.json", "--listen", "0.0.0.0:8000",
                 "--listen-ssl", "off", "--stream-listen", "off",
                 "--admin-listen", "off", "--status-listen", "off", "--headers", "x-kong-request-id"]
    cid = subprocess.check_output(args, text=True).strip()
    try:
        yield subprocess.check_output(
            ["docker", "inspect", "-f", "{{.NetworkSettings.Networks.bridge.IPAddress}}", cid],
            text=True).strip()
    except Exception:
        subprocess.run(["docker", "logs", "--tail", "30", cid])
        raise
    finally:
        subprocess.run(["docker", "rm", "-f", cid], stdout=subprocess.DEVNULL, check=True)


def run():
    # Keep Docker control on the CLI host. The Python listener runs on the Docker
    # host network, including on Docker Desktop where UDP cannot reach WSL.
    bridge = subprocess.check_output(
        ["docker", "network", "inspect", "-f", "{{(index .IPAM.Config 0).Gateway}}", "bridge"],
        text=True).strip()
    with tempfile.TemporaryDirectory(dir="target") as directory:
        tmp = Path(directory).resolve()
        args = ["docker", "run", "--rm", "-i", "--network", "host",
                "--user", f"{os.getuid()}:{os.getgid()}",
                "-v", f"{Path(__file__).resolve()}:/test.py:ro", "-v", f"{tmp}:/capture",
                "kyorux-rust-build:local", "python3", "/test.py", bridge]
        with subprocess.Popen(args, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as test:
            for config in test.stdout:
                for image in (ORACLE, None):
                    with gateway(tmp, bridge, image, json.loads(config)) as ip:
                        print(ip, file=test.stdin, flush=True)
                        if test.stdout.readline().strip() != "done":
                            raise RuntimeError(f"capture failed against {image or RUST}")
            if test.wait():
                raise RuntimeError("capture comparison failed")


class Capture(unittest.TestCase):
    def setUp(self):
        self.tmp = Path("/capture")
        echo = self.enterContext(ThreadingHTTPServer((BRIDGE, 0), Echo))
        threading.Thread(target=echo.serve_forever, daemon=True).start()
        self.addCleanup(echo.shutdown)
        self.sockets = {}
        plugins = []
        self.tls = None
        for name in ("tcp-log", "udp-log", "syslog", "loggly", "datadog", "statsd"):
            local = name == "syslog"
            s = self.enterContext(socket.socket(
                socket.AF_UNIX if local else socket.AF_INET,
                socket.SOCK_STREAM if name == "tcp-log" else socket.SOCK_DGRAM))
            self.sockets[name] = s
            s.settimeout(10)
            if local:
                (self.tmp / "log").unlink(missing_ok=True)
                s.bind(str(self.tmp / "log"))
                (self.tmp / "log").chmod(0o666)
                conf = {"facility": "local2"}
            else:
                s.bind((BRIDGE, 0))
                conf = {"host": HOST, "port": s.getsockname()[1]}
            if name == "tcp-log":
                s.listen()
            if name in ("syslog", "loggly"):
                conf.update(client_errors_severity="warning", server_errors_severity="crit")
            if name == "loggly":
                conf.update(key="capture", tags=["edge", "logs"])
            if name == "statsd":
                conf.update(allow_status_codes=["200-299", "500-599"], udp_packet_size=1400,
                            metrics=[dict(name=n, stat_type="counter", sample_rate=.5)
                                     for n in ("request_count", "status_count", "request_per_user")])
            plugins.append(dict(name=name, config=conf))
        plugins.append(dict(name="key-auth"))
        self.plugins = {p["name"]: p["config"] for p in plugins if "config" in p}
        routes = [dict(name="log-route", id=ROUTE, hosts=["capture.test"], paths=["/"],
                       strip_path=False),
                  dict(name="early", hosts=["early.test"], paths=["/"], strip_path=False,
                       plugins=[dict(name="request-termination", config={"status_code": 418})])]
        self.config = {"_format_version": "3.0",
                       "consumers": [dict(username="bob", custom_id="bob-id",
                                          keyauth_credentials=[dict(key="capture")])],
                       "services": [dict(name="logs.example", plugins=plugins, routes=routes,
                                         url=f"http://{HOST}:{echo.server_port}")]}

    def event(self, name, data, status):
        if name == "syslog":
            pri = 144 + {200: 6, 404: 4, 418: 4, 503: 2}[status]
            header = rf"^<{pri}>[A-Z][a-z]{{2}} [ 0-9]\d \d\d:\d\d:\d\d kong\[\d+\]: "
        elif name == "loggly":
            pri = {200: 14, 404: 12, 418: 12, 503: 10}[status]
            header = (rf"^<{pri}>1 \d{{4}}-\d\d-\d\dT\d\d:\d\d:\d\dZ logs.test "
                      r'kong - - \[capture@41058 tag="edge" tag="logs"\] ')
        else:
            header = ""
        if header:
            self.assertRegex(data, header)
        msg = json.loads(re.sub(header, "", data))
        self.assertIsInstance(msg["tries"], list)
        if status == 418:
            self.assertEqual(msg["tries"], [])
        self.assertEqual(msg["response"]["status"], status)
        self.assertEqual(msg["request"]["headers"]["authorization"], "REDACTED")
        self.assertFalse(data.endswith("\n"))
        return msg

    def stable_fields(self, msg):
        # IDs generated per request, clocks and byte counters vary by engine.
        request = msg["request"]
        return (request["method"], request["uri"], request["url"], request["querystring"],
                request["headers"]["host"], msg["response"]["status"], msg["route"]["id"],
                msg["service"]["name"], msg["service"]["host"], msg["service"]["port"],
                msg["consumer"]["custom_id"], msg["consumer"]["username"], msg["workspace"],
                msg["workspace_name"], msg["source"], msg["upstream_uri"], msg["upstream_status"],
                [(t["ip"], t["port"]) for t in msg["tries"]])

    def capture(self):
        addr = input() + ":8000"
        for _ in range(600):
            try:
                c = http.client.HTTPConnection(addr, timeout=1)
                c.request("GET", "/status/ready")
                if c.getresponse().status == 404:
                    break
            except (OSError, http.client.HTTPException):
                pass
            finally:
                c.close()
            time.sleep(.1)
        else:
            raise TimeoutError(addr)

        result = []
        with contextlib.ExitStack() as stack:
            tcp = stats_stream = None
            names = []
            for status in (200, 404, 503, 418):
                conn = http.client.HTTPConnection(addr, timeout=10)
                host = "early.test" if status == 418 else "capture.test"
                path = "/418" if status == 418 else f"/{status}?q=hello"
                conn.request("GET", path, headers={
                    "Host": host, "apikey": "capture", "Authorization": "secret"})
                response = conn.getresponse()
                self.assertEqual(response.status, status, response.read())
                conn.close()
                if tcp is None:
                    stream = stack.enter_context(self.sockets["tcp-log"].accept()[0])
                    stream.settimeout(10)
                    if self.tls:
                        self.tls.set_servername_callback(lambda _, name, __: names.append(name))
                        stream = stack.enter_context(self.tls.wrap_socket(stream, server_side=True))
                        self.assertEqual(names, ["collector.example"])
                    tcp = stack.enter_context(stream.makefile("rb"))
                line = tcp.readline()
                self.assertTrue(line.endswith(b"\n"))
                event = self.event("tcp-log", line[:-1].decode(), status)
                for name in ("udp-log", "loggly", "syslog"):
                    data = self.sockets[name].recv(65535).decode()
                    self.assertEqual(self.event(name, data, status), event)
                metrics = []
                for _ in range(1 if self.tls else 6):
                    data = self.sockets["datadog"].recv(65535).decode()
                    if self.tls:
                        self.assertEqual(data, "dd.request.count:1|d|@0.25|#svc:logs_example,"
                                         f"code:{status},user:bob,T2:V2:V3,T4")
                    else:
                        self.assertTrue(data.endswith(
                            f"|#name:logs_example,status:{status},consumer:bob-id,app:kong"), data)
                    if not self.tls:
                        name, measurement = data.split("|")[0].split(":")
                        expected = {
                            "kong.request.count": 1,
                            "kong.latency": event["latencies"]["request"],
                            "kong.upstream_latency": event["latencies"]["proxy"],
                            "kong.kong_latency": event["latencies"]["kong"],
                            "kong.request.size": event["request"]["size"],
                            "kong.response.size": event["response"]["size"],
                        }
                        self.assertEqual(float(measurement), expected[name])
                    metrics.append(re.sub(r":\d+\|ms", ":N|ms", data))
                stats = None
                if self.tls:
                    if stats_stream is None:
                        sock = stack.enter_context(self.sockets["statsd"].accept()[0])
                        sock.settimeout(10)
                        stats_stream = stack.enter_context(sock.makefile("rb"))
                    line = stats_stream.readline().decode()
                    self.assertTrue(line.endswith("\n"))
                    metric, tags = line.rstrip().split("|#")
                    # Lua iterates a table with pairs(). Tag ordering is unspecified.
                    stats = (metric, sorted(tags.split(",")))
                    self.assertIn(f"status:{status}", stats[1])
                elif status in (200, 503):
                    stats = self.sockets["statsd"].recv(65535).decode()
                    self.assertEqual(len(stats.splitlines()), 3)
                result.append((self.stable_fields(event), sorted(metrics), stats))
            if not self.tls:
                self.assertFalse(select.select([self.sockets["statsd"]], [], [], .1)[0])
        print("done", flush=True)
        return result

    def test_tls_and_tagged_tcp(self):
        # A self-signed certificate tests the Lua handler's verify=false.
        key, cert = self.tmp / "key", self.tmp / "cert"
        subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048",
                        "-subj", "/CN=untrusted", "-keyout", key, "-out", cert],
                       check=True, stderr=subprocess.DEVNULL)
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.load_cert_chain(cert, key)
        self.plugins["tcp-log"].update(tls=True, tls_sni="collector.example")
        stats = self.enterContext(socket.socket())
        stats.bind((BRIDGE, 0))
        stats.listen()
        stats.settimeout(10)
        self.sockets["statsd"] = stats
        self.plugins["statsd"].update(
            port=stats.getsockname()[1], use_tcp=True, tag_style="dogstatsd",
            allow_status_codes=["200-599"], workspace_identifier_default="workspace_name",
            queue={"max_batch_size": 2, "max_coalescing_delay": .1})
        self.plugins["datadog"].update(
            prefix="dd", service_name_tag="svc", consumer_tag="user", status_tag="code",
            metrics=[dict(name="request_count", stat_type="distribution", sample_rate=.25,
                          consumer_identifier="username", tags=["T2:V2:V3", "T4"])])
        self.compare()

    def test_senders(self):
        self.compare()

    def compare(self):
        print(json.dumps(self.config), flush=True)
        oracle = self.capture()
        self.assertEqual(self.capture(), oracle)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        run()
    else:
        BRIDGE = sys.argv.pop()
        unittest.main(failfast=True)
