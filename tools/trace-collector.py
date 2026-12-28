#!/usr/bin/env python3
"""Exercise both trace reporters against a loopback upstream and collector on Linux."""
import argparse
from collections import defaultdict
from contextlib import contextmanager
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time
import uuid

TRACE = "0123456789abcdef0123456789abcdef"
UNSAMPLED = "1123456789abcdef0123456789abcdef"
PARENT = "a2fb4a1d1a96d312"


def fields(data):
    """Read OTLP protobuf fields without a local protoc or Python dependencies."""
    pos = 0

    def varint():
        nonlocal pos
        value = 0
        for shift in range(0, 70, 7):
            byte = data[pos]
            pos += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError("invalid varint")

    result = defaultdict(list)
    while pos < len(data):
        tag = varint()
        wire = tag & 7
        if wire == 0:
            value = varint()
        elif wire == 1:
            value = struct.unpack_from("<Q", data, pos)[0]
            pos += 8
        elif wire == 2:
            size = varint()
            value = data[pos:pos + size]
            pos += size
        else:
            raise ValueError(f"unexpected wire type {wire}")
        result[tag >> 3].append(value)
    assert pos == len(data)
    return result


def attributes(values):
    result = {}
    for value in values:
        pair = fields(value)
        item = fields(pair[2][0])
        key = pair[1][0].decode()
        if 1 in item:
            result[key] = item[1][0].decode()
        elif 2 in item:
            result[key] = bool(item[2][0])
        elif 3 in item:
            result[key] = item[3][0]
        elif 4 in item:
            result[key] = struct.unpack("<d", struct.pack("<Q", item[4][0]))[0]
        else:
            raise ValueError(item)
    return result


def otlp(body):
    for res in fields(body)[1]:
        resource = fields(res)
        attrs = attributes(fields(resource[1][0])[1])
        for group in resource[2]:
            scope = fields(group)
            name = fields(scope[1][0])
            assert name[1] == [b"kong-internal"] and name[2] == [b"0.1.0"]
            for raw in scope[2]:
                span = fields(raw)
                assert 0 < span[7][0] <= span[8][0]
                yield dict(resource=attrs.copy(), name=span[5][0].decode(), kind=span[6][0],
                           traceId=span[1][0].hex(), id=span[2][0].hex(),
                           parentId=span[4][0].hex() if span[4] else None,
                           tags=attributes(span[9]),
                           status=fields(span[15][0])[3][0] if span[15] and fields(span[15][0])[3] else 0)


class Collector(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.server.headers[self.path] = dict((k.lower(), v) for k, v in self.headers.items())
        self.send_response(503 if self.path.startswith("/opentelemetry") else 200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def do_POST(self):
        data = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.batches.append((self.path, self.headers, data))
        self.send_response(202 if self.path == "/zip" else 200)
        self.end_headers()


@contextmanager
def gateway(args, oracle, port, path):
    env = dict(KONG_TRACING_INSTRUMENTATIONS="all", KONG_TRACING_SAMPLING_RATE="0")
    listen = f"127.0.0.1:{port}"
    if oracle:
        env.update(KONG_DATABASE="off", KONG_ADMIN_LISTEN="off", KONG_STATUS_LISTEN="off",
                   KONG_PROXY_LISTEN=listen, KONG_NGINX_MAIN_WORKER_PROCESSES="1",
                   KONG_DECLARATIVE_CONFIG="/config.yml")
        opts = [arg for k, v in env.items() for arg in ("-e", f"{k}={v}")]
        container = subprocess.check_output(
            ["docker", "run", "--detach", "--rm", "--network", "host", *opts,
             "-v", f"{path.resolve()}:/config.yml:ro", args.image], text=True).strip()
    else:
        proc = subprocess.Popen(
            [args.rust_bin, "serve", "--config", path, "--listen", listen,
             "--listen-ssl", "off", "--stream-listen", "off", "--admin-listen", "off", "--status-listen", "off"],
            env={**os.environ, **env, "RUST_LOG": "warn"})
    try:
        for _ in range(200):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1):
                    break
            except OSError:
                if not oracle and proc.poll() is not None:
                    raise RuntimeError(f"Rust gateway exited with status {proc.returncode}")
                time.sleep(0.1)
        else:
            if oracle:
                subprocess.run(["docker", "logs", container], check=False)
            raise TimeoutError("gateway did not start")
        yield
    finally:
        if oracle:
            subprocess.run(["docker", "stop", "-t", "1", container], check=True,
                           stdout=subprocess.DEVNULL)
        else:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def collect(args, oracle, server, path, mark_errors):
    server.batches = []
    server.headers = {}
    base = f"http://127.0.0.1:{server.server_port}"
    queue = dict(max_batch_size=100, max_coalescing_delay=0.1)
    plugins = {
        "opentelemetry": dict(traces_endpoint=base + "/otel", sampling_rate=1,
                              resource_attributes={"service.name": "edge", "zone": "test"},
                              headers={"X-Test": "otel"}),
        "zipkin": dict(http_endpoint=base + "/zip", local_service_name="edge", sample_ratio=0,
                       static_tags=[dict(name="zone", value="test")], http_span_name="method_path")
    }
    if mark_errors:
        plugins["opentelemetry"]["set_server_span_status_on_5xx"] = True
    routes = [dict(name=name, paths=["/" + name], strip_path=False, protocols=["http"],
                   plugins=[dict(name=name, config=dict(conf, queue=queue,
                                                        http_response_header_for_traceid="X-Trace"))])
              for name, conf in plugins.items()]
    path.write_text(json.dumps(dict(_format_version="3.0", services=[
        dict(name="backend", url=base, routes=routes)])))
    path.chmod(0o644)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with gateway(args, oracle, port, path):
        for name in plugins:
            for sample in ("01", "00"):
                trace_id = TRACE if sample == "01" else UNSAMPLED
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", f"/{name}?sample={sample}", headers={
                    "Host": "example.test", "traceparent": f"00-{trace_id}-{PARENT}-{sample}",
                    "Zipkin-Tags": "bad; team = gateway"})
                response = conn.getresponse()
                assert response.status == (503 if name == "opentelemetry" else 200) and response.getheader("X-Trace") == trace_id, response.read()
                response.read()
                conn.close()
        for _ in range(100):
            if {endpoint for endpoint, _, _ in server.batches} == {"/otel", "/zip"}:
                break
            time.sleep(0.05)
        else:
            raise TimeoutError("collector did not receive both trace exports")
        time.sleep(0.3)
    spans = defaultdict(list)
    batch_sizes = defaultdict(list)
    for endpoint, headers, body in server.batches:
        if endpoint == "/otel":
            assert headers["Content-Type"] == "application/x-protobuf" and headers["X-Test"] == "otel"
            batch = list(otlp(body))
        else:
            assert endpoint == "/zip" and headers["Content-Type"] == "application/json"
            batch = json.loads(body)
        batch_sizes[endpoint].append(len(batch))
        spans[endpoint].extend(batch)
    if args.verbose:
        print(json.dumps(spans, indent=2), server.headers)
    assert max(batch_sizes["/otel"]) > 1 and max(batch_sizes["/zip"]) > 1, batch_sizes
    result = structure(spans, server.headers)
    assert result["otel"]["kong"]["status"] == (2 if mark_errors else 0), result
    return result


def structure(spans, upstream):
    otel_names = {
        "kong", "kong.router", "kong.access.plugin.opentelemetry",
        "kong.header_filter.plugin.opentelemetry", "kong.balancer",
    }
    zipkin_names = {"GET /zipkin", "GET /zipkin (proxy)", "GET /zipkin (balancer try 1)"}
    assert len(spans["/otel"]) == len(otel_names), spans["/otel"]
    assert len(spans["/zip"]) == len(zipkin_names), spans["/zip"]
    otel = {span["name"]: span for span in spans["/otel"]}
    zipkin = {span["name"]: span for span in spans["/zip"]}
    assert set(otel) == otel_names and set(zipkin) == zipkin_names

    zipkin_root = zipkin["GET /zipkin"]
    otel_root = otel["kong"]
    node = otel_root["resource"]["service.instance.id"]
    assert uuid.UUID(node).int and zipkin_root["tags"]["kong.node.id"] == node
    for name in ("opentelemetry", "zipkin"):
        for sample, trace_id in (("01", TRACE), ("00", UNSAMPLED)):
            header = upstream[f"/{name}?sample={sample}"]["traceparent"]
            version, trace, span, flags = header.split("-")
            assert (version, trace, flags) == ("00", trace_id, sample)
            assert len(span) == 16 and int(span, 16)

    assert upstream["/opentelemetry?sample=01"]["traceparent"].split("-")[2] == otel["kong.balancer"]["id"]
    assert upstream["/zipkin?sample=01"]["traceparent"].split("-")[2] == zipkin["GET /zipkin (proxy)"]["id"]
    assert otel_root["tags"].pop("kong.request.id") == upstream["/opentelemetry?sample=01"]["x-kong-request-id"]

    for group, root in ((otel, otel_root), (zipkin, zipkin_root)):
        ids = {span["id"]: name for name, span in group.items()}
        assert len(ids) == len(group), ids
        for span in group.values():
            assert span["traceId"] == TRACE
            assert len(span["id"]) == 16 and int(span["id"], 16)
            assert span["parentId"] == (PARENT if span is root else root["id"])
            span["parentId"] = ids.get(span["parentId"], span["parentId"])
        for span in group.values():
            del span["id"]

    for span in otel.values():
        assert span["resource"].pop("service.instance.id") == node
        assert span["resource"]["service.name"] == "edge"
        assert span["resource"]["zone"] == "test"
    del zipkin_root["tags"]["kong.node.id"]
    assert 0 < zipkin_root["remoteEndpoint"].pop("port") <= 65535
    for span in zipkin.values():
        assert span.pop("timestamp") > 0 and span.pop("duration") >= 0
        assert span["localEndpoint"] == {"serviceName": "edge"}
        for ann in span.get("annotations", []):
            assert ann.pop("timestamp") > 0
    return dict(otel=otel, zipkin=zipkin)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rust-bin", default="target/debug/kyorux")
    parser.add_argument("--image", default="ghcr.io/kyoruxhq/kyorux-gateway:1.0.2")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()
    with ThreadingHTTPServer(("127.0.0.1", 0), Collector) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        path = Path(tempfile.mkdtemp(dir="target")) / "config.json"
        for mark_errors in (False, True):
            reference = collect(args, True, server, path, mark_errors)
            actual = collect(args, False, server, path, mark_errors)
            if reference != actual:
                import difflib
                old = json.dumps(reference, sort_keys=True, indent=2).splitlines(keepends=True)
                new = json.dumps(actual, sort_keys=True, indent=2).splitlines(keepends=True)
                raise AssertionError("".join(difflib.unified_diff(old, new, "Kyorux", "Rust")))
        print("OTLP and Zipkin span structures match on both engines")


if __name__ == "__main__":
    main()
