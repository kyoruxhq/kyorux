#!/usr/bin/env python3
"""Exercise live proxy streams against a local binary and container images.

Install the Python h2 package to run this test. By default run the short
matrix. Use --defaults for the 75-second matrix, and --signal for a reload
or graceful shutdown while the requests are active.
"""

import argparse
import asyncio
from collections import Counter
from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import tempfile
import time

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import (
    ConnectionTerminated, DataReceived, InformationalResponseReceived,
    RequestReceived, ResponseReceived, StreamEnded, StreamReset, TrailersReceived,
)

ORACLE = "ghcr.io/kyoruxhq/kyorux-gateway:1.0.2"
BETA = "ghcr.io/kyoruxhq/kyorux-gateway:2.0.0-beta.3"
RPC = b"\x00\x00\x00\x00\x02\x08\x01"
SERVER_FRAME = b"\x82\x01s"
CLIENT_FRAME = b"\x82\x81abcd\x02"
TLS = ssl.create_default_context()
TLS.check_hostname = False
TLS.verify_mode = ssl.CERT_NONE
H2_TLS = ssl.create_default_context()
H2_TLS.check_hostname = False
H2_TLS.verify_mode = ssl.CERT_NONE
H2_TLS.set_alpn_protocols(["h2"])


async def close(writer):
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), 1)
    except (OSError, TimeoutError):
        writer.transport.abort()


async def headers(reader):
    raw = await reader.readuntil(b"\r\n\r\n")
    first, *fields = raw.decode("latin1").split("\r\n")
    return first, dict((k.lower(), v.strip()) for k, v in
                       (line.split(":", 1) for line in fields if line))


async def body(reader, fields):
    if fields.get("transfer-encoding") == "chunked":
        result = bytearray()
        while True:
            size = int(await reader.readline(), 16)
            if not size:
                await reader.readexactly(2)
                return bytes(result)
            result += await reader.readexactly(size)
            await reader.readexactly(2)
    return await reader.readexactly(int(fields.get("content-length", 0)))


async def answer(writer, data=b"ok"):
    writer.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: " +
                 str(len(data)).encode() + b"\r\n\r\n" + data)
    await writer.drain()


class H2:
    def __init__(self, reader, writer, client):
        self.reader = reader
        self.writer = writer
        self.conn = H2Connection(config=H2Configuration(
            client_side=client, header_encoding="utf-8"))
        self.graceful = client
        self.pending = bytearray()
        self.conn.initiate_connection()
        self.flush()

    def flush(self):
        self.writer.write(self.conn.data_to_send())

    async def events(self):
        data = await self.reader.read(65536)
        if not data:
            raise EOFError("HTTP/2 connection closed")
        if self.graceful:
            self.pending.extend(data)
            events = []
            while len(self.pending) >= 9:
                length = 9 + int.from_bytes(self.pending[:3], "big")
                if len(self.pending) < length:
                    break
                frame = bytes(self.pending[:length])
                del self.pending[:length]
                if (frame[3] == 7 and len(frame) >= 17 and
                        frame[13:17] == b"\0" * 4 and
                        int.from_bytes(frame[9:13], "big") >= 1):
                    continue
                events.extend(self.conn.receive_data(frame))
        else:
            events = self.conn.receive_data(data)
        for event in events:
            if isinstance(event, DataReceived):
                self.conn.acknowledge_received_data(
                    event.flow_controlled_length, event.stream_id)
        self.flush()
        return events

    def request(self, path, method, end, extra=()):
        self.conn.send_headers(1, [
            (":method", method), (":path", path), (":scheme", "https"),
            (":authority", "localhost"), *extra,
        ], end_stream=end)
        self.flush()

    def send(self, stream, data, end=False):
        self.conn.send_data(stream, data, end_stream=end)
        self.flush()


class Matrix:
    def __init__(self, defaults, raised_body_timeout):
        self.defaults = defaults
        self.raised_body_timeout = raised_body_timeout
        self.silence = 75 if defaults else 2.5
        self.span = 75 if defaults else 4
        self.deadline = 92 if defaults else 12
        self.attempts = Counter()
        self.upstream_bytes = Counter()

    async def http_backend(self, reader, writer):
        try:
            request, fields = await headers(reader)
            method, target, _ = request.split()
            path = target.split("?")[0]
            if path.startswith("/ws"):
                await self.ws_backend(target, reader, writer)
                return
            if path.startswith("/backpressure"):
                # Pause transport reads as well as application reads.
                writer.transport.pause_reading()
                await asyncio.sleep(self.silence)
                writer.transport.resume_reading()
            if path.startswith("/expect"):
                await asyncio.sleep(self.silence)
                if fields.get("expect") == "100-continue":
                    writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
                    await writer.drain()
            data = await body(reader, fields)
            self.upstream_bytes[target] += len(data)
            if path.startswith("/retry"):
                key = (method, target)
                self.attempts[key] += 1
                if self.attempts[key] == 1 or path == "/retry-always":
                    return
            if path in ("/sse", "/download"):
                chunk = b"data: event\n\n" if path == "/sse" else b"x" * 32768
                media = b"text/event-stream" if path == "/sse" else b"application/octet-stream"
                writer.write(b"HTTP/1.1 200 OK\r\nX-Accel-Buffering: no\r\n"
                             b"Connection: close\r\nContent-Type: " + media +
                             b"\r\nContent-Length: " + str(len(chunk) * self.span).encode() +
                             b"\r\n\r\n")
                for _ in range(self.span):
                    await asyncio.sleep(1)
                    writer.write(chunk)
                    await writer.drain()
                return
            if path.startswith("/poll"):
                self.attempts[(method, target)] += 1
                if self.attempts[(method, target)] == 1:
                    await asyncio.sleep(self.silence)
            await answer(writer, str(len(data)).encode() if method == "POST" else b"ok")
        except (OSError, EOFError):
            pass
        finally:
            await close(writer)

    async def ws_backend(self, target, reader, writer):
        path = target.split("?")[0]
        writer.write(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
                     b"Upgrade: websocket\r\n"
                     b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
        await writer.drain()
        if path == "/ws-push":
            for _ in range(self.span):
                await asyncio.sleep(1)
                writer.write(SERVER_FRAME)
                await writer.drain()
        elif path == "/ws-send":
            while await reader.readexactly(len(CLIENT_FRAME)) == CLIENT_FRAME:
                self.upstream_bytes[target] += len(CLIENT_FRAME)
        else:
            await asyncio.sleep(self.span + 1)
            writer.write(SERVER_FRAME)
            await writer.drain()

    async def ldap_backend(self, reader, writer):
        try:
            # The real access plugin sends a simple LDAP BindRequest.
            tag, length = await reader.readexactly(2)
            assert tag == 0x30 and length < 128
            request = await reader.readexactly(length)
            assert request[:2] == b"\x02\x01" and request[3] == 0x60
            await asyncio.sleep(self.silence)
            writer.write(b"\x30\x0c" + request[:3] +
                         b"\x61\x07\x0a\x01\x00\x04\x00\x04\x00")
            await writer.drain()
        except (OSError, EOFError):
            pass
        finally:
            await close(writer)

    async def grpc_backend(self, reader, writer):
        h2 = H2(reader, writer, False)
        tasks = set()
        streams = {}

        async def reply(stream, mode, closed):
            if mode != "/client":
                h2.conn.send_headers(stream, [(":status", "200"),
                                              ("content-type", "application/grpc")])
                h2.send(stream, RPC)
                await asyncio.sleep(self.silence)
                h2.send(stream, RPC)
            if mode != "/server":
                await closed.wait()
            if mode == "/client":
                h2.conn.send_headers(stream, [(":status", "200"),
                                              ("content-type", "application/grpc")])
                h2.send(stream, RPC)
            h2.conn.send_headers(stream, [("grpc-status", "0")], end_stream=True)
            h2.flush()

        try:
            while True:
                for event in await h2.events():
                    if isinstance(event, RequestReceived):
                        closed = streams[event.stream_id] = asyncio.Event()
                        task = asyncio.create_task(reply(
                            event.stream_id, dict(event.headers)[":path"], closed))
                        tasks.add(task)
                    elif isinstance(event, StreamEnded):
                        streams[event.stream_id].set()
        except (OSError, EOFError):
            pass
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await close(writer)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def config(matrix, http_port, grpc_port, ldap_port):
    timeouts = {} if matrix.defaults else dict(
        connect_timeout=2000, read_timeout=3000, write_timeout=3000)
    # Backpressure and long polling need upstream budgets above the client gap.
    wait = {} if not matrix.defaults else dict(read_timeout=120000, write_timeout=120000)
    if not matrix.defaults:
        wait.update(read_timeout=3000, write_timeout=3000)

    def service(name, port, paths, protocol="http", protocols=None, **extra):
        routes = [dict(name=p.strip("/"), paths=[p], strip_path=False,
                       protocols=protocols or ["http", "https"],
                       request_buffering=p != "/backpressure",
                       response_buffering=p not in ("/sse", "/download")) for p in paths]
        return dict(name=name, host="127.0.0.1", port=port, protocol=protocol,
                    routes=routes, **(timeouts | extra))

    return {
        "_format_version": "3.0",
        "services": [
            service("main", http_port,
                    ["/ok", "/sse", "/download", "/poll-default", "/expect-default"]),
            service("wait", http_port, ["/poll", "/backpressure", "/backpressure-buffered", "/access", "/expect"], **wait),
            service("websocket", http_port, ["/ws-push", "/ws-send", "/ws-silent"]),
            service("websocket-long", http_port, ["/ws-hour"], read_timeout=3600000),
            service("retry", http_port, ["/retry", "/retry-always"], retries=1),
            service("no-retry", http_port, ["/retry-none"], retries=0),
            service("grpc", grpc_port, ["/server", "/client", "/bidi"],
                    "grpc", ["grpc", "grpcs"]),
        ],
        "plugins": [{
            "name": "ldap-auth", "route": "access",
            "config": {"ldap_host": "127.0.0.1", "ldap_port": ldap_port,
                       "attribute": "cn", "base_dn": "dc=example",
                       "timeout": int(matrix.deadline * 1000)},
        }],
    }


@asynccontextmanager
async def gateway(engine, binary, matrix, upstreams, overrides=None):
    ports = dict(http=free_port(), tls=free_port(), status=free_port())
    with tempfile.TemporaryDirectory(prefix="streaming-", dir="target") as name:
        work = Path(name).resolve()
        work.chmod(0o755)
        routes = work / "routes.json"
        document = config(matrix, *upstreams)
        routes.write_text(json.dumps(document), encoding="utf-8")
        routes.chmod(0o644)
        settings = {
            "KONG_DATABASE": "off",
            "KONG_PROXY_LISTEN": f"127.0.0.1:{ports['http']} http2, 127.0.0.1:{ports['tls']} ssl http2",
            "KONG_STATUS_LISTEN": f"127.0.0.1:{ports['status']}",
            "KONG_ADMIN_LISTEN": "off",
            "KONG_NGINX_MAIN_WORKER_PROCESSES": "1",
            "KONG_LOG_LEVEL": "info",
            "KONG_PROXY_ACCESS_LOG": "/dev/stdout",
            "KONG_PROXY_ERROR_LOG": "/dev/stderr",
            "KONG_STATUS_ACCESS_LOG": "off",
            "KONG_STATUS_ERROR_LOG": "/dev/stderr",
        }
        if not matrix.defaults:
            settings.update(KONG_NGINX_HTTP_CLIENT_HEADER_TIMEOUT="2s",
                            KONG_NGINX_HTTP_CLIENT_BODY_TIMEOUT=(
                                "5s" if matrix.raised_body_timeout else "2s"))
        settings.update(overrides or {})
        container = None
        proc = None
        log_path = work / "gateway.log"
        with log_path.open("wb") as log:
            try:
                if engine == "tree":
                    kong = work / "kong"
                    kong.symlink_to(Path(binary).resolve())
                    proc = subprocess.Popen(
                        [str(kong), "docker-start", "--prefix", str(work / "prefix")],
                        stdout=log, stderr=subprocess.STDOUT,
                        env=os.environ | settings | {"KONG_DECLARATIVE_CONFIG": str(routes)})
                else:
                    docker_env = settings | {"KONG_DECLARATIVE_CONFIG": "/matrix/routes.json"}
                    container = subprocess.check_output([
                        "docker", "run", "--rm", "-d", "--network", "host", "-v", f"{work}:/matrix:ro",
                        *(arg for item in docker_env.items() for arg in ("-e", "=".join(item))),
                        ORACLE if engine == "oracle" else BETA,
                    ], text=True).strip()

                def logs():
                    if container:
                        return subprocess.run(["docker", "logs", container], text=True,
                                              stdout=subprocess.PIPE,
                                              stderr=subprocess.STDOUT).stdout
                    return log_path.read_text(encoding="utf-8")

                def send(sig):
                    if sig == signal.SIGHUP:
                        document["services"][0]["routes"].append({
                            "name": "reload-probe", "paths": ["/reload-probe"],
                            "strip_path": False,
                        })
                        candidate = work / "next-routes.json"
                        candidate.write_text(json.dumps(document), encoding="utf-8")
                        candidate.chmod(0o644)
                        candidate.replace(routes)
                    if container:
                        subprocess.run(["docker", "kill", "-s", sig.name, container],
                                       check=True, stdout=subprocess.DEVNULL)
                    else:
                        proc.send_signal(sig)

                for _ in range(150):
                    try:
                        reader, writer = await asyncio.open_connection("127.0.0.1", ports["status"])
                        writer.write(b"GET /status/ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                        await asyncio.wait_for(headers(reader), 1)
                        await close(writer)
                        break
                    except (OSError, EOFError, TimeoutError):
                        await asyncio.sleep(0.1)
                else:
                    raise RuntimeError(logs())
                yield ports, logs, send
            finally:
                if container:
                    subprocess.run(["docker", "stop", "-t", "1", container],
                                   stdout=subprocess.DEVNULL, check=False)
                if proc and proc.poll() is None:
                    proc.send_signal(signal.SIGINT)
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()


async def tcp(port, tls=None):
    return await asyncio.open_connection("127.0.0.1", port, ssl=tls)


async def http1(port, path, method="GET", data=b"", expect=False):
    reader, writer = await tcp(port)
    try:
        extra = b"Expect: 100-continue\r\n" if expect else b""
        writer.write(f"{method} {path} HTTP/1.1\r\nHost: localhost\r\n".encode() +
                     f"Content-Length: {len(data)}\r\nConnection: close\r\n".encode() +
                     extra + b"\r\n")
        if expect:
            first, _ = await headers(reader)
            if first.split()[1] != "100":
                return first
        writer.write(data)
        first, fields = await headers(reader)
        while first.split()[1] == "100":
            first, fields = await headers(reader)
        return int(first.split()[1]), len(await body(reader, fields))
    finally:
        await close(writer)


async def keepalive(port, idle):
    reader, writer = await tcp(port)
    try:
        writer.write(b"GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n")
        _, fields = await headers(reader)
        await body(reader, fields)
        await asyncio.sleep(idle)
        writer.write(b"GET /ok HTTP/1.1\r\nHost:")
        await writer.drain()
        await asyncio.sleep(0.3)
        writer.write(b" localhost\r\nConnection: close\r\n\r\n")
        first, fields = await headers(reader)
        return int(first.split()[1]), len(await body(reader, fields))
    finally:
        await close(writer)


async def ws(port, context, path, matrix):
    target = f"{path}?protocol={'wss' if context else 'ws'}"
    reader, writer = await tcp(port, context)
    try:
        writer.write(f"GET {target} HTTP/1.1\r\nHost: localhost\r\n".encode() +
                     b"Connection: Upgrade\r\nUpgrade: websocket\r\n"
                     b"Sec-WebSocket-Version: 13\r\n"
                     b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
        first, _ = await headers(reader)
        if first.split()[1] != "101":
            return first
        if path == "/ws-send":
            await asyncio.sleep(0.1)
            for _ in range(matrix.span):
                writer.write(CLIENT_FRAME)
                await writer.drain()
                try:
                    if await asyncio.wait_for(reader.read(1), timeout=1) == b"":
                        return "closed", matrix.upstream_bytes[target] // len(CLIENT_FRAME)
                except TimeoutError:
                    pass
            return "open", matrix.upstream_bytes[target] // len(CLIENT_FRAME)
        else:
            count = matrix.span if path == "/ws-push" else 1
            received = 0
            started = time.monotonic()
            for _ in range(count):
                try:
                    frame = await reader.readexactly(len(SERVER_FRAME))
                except asyncio.IncompleteReadError:
                    if path == "/ws-silent":
                        service_timeout = 60 if matrix.defaults else 3
                        elapsed = time.monotonic() - started
                        if not service_timeout - 0.3 <= elapsed <= service_timeout + 1:
                            return f"closed during silence at {elapsed:.2f}s"
                    return f"closed after {received} frames"
                assert frame == SERVER_FRAME
                received += 1
            return received
    except (BrokenPipeError, ConnectionResetError):
        return "closed"
    finally:
        await close(writer)


async def h2_request(port, path, method, data, pause=0, grpc=False, window=0):
    reader, writer = await tcp(port, H2_TLS)
    try:
        h2 = H2(reader, writer, True)
        if grpc:
            extra = [("content-type", "application/grpc"), ("te", "trailers")]
        else:
            extra = [("content-length", str(len(data)))]
        if path == "/access":
            extra.append(("authorization", "LDAP dXNlcjpwYXNz"))
        h2.request(path, method, not data, extra)
        status = None
        received = 0
        trailers = None
        sent = 0

        async def upload():
            nonlocal sent
            if pause:
                h2.send(1, data[:len(RPC)] if grpc else data[:1])
                sent = len(RPC) if grpc else 1
                await asyncio.sleep(pause)
            if data and not window:
                h2.send(1, data[sent:], True)
                sent = len(data)

        upload_task = asyncio.create_task(upload())
        try:
            for _ in range(100000):
                if window and sent < len(data):
                    while (size := min(h2.conn.local_flow_control_window(1),
                                       h2.conn.max_outbound_frame_size, len(data) - sent)) > 0:
                        chunk = data[sent:sent + size]
                        sent += size
                        h2.send(1, chunk, sent == len(data))
                    await writer.drain()
                for event in await h2.events():
                    if isinstance(event, (ResponseReceived, InformationalResponseReceived)):
                        status = dict(event.headers)[":status"]
                        trailers = dict(event.headers).get("grpc-status", trailers)
                    elif isinstance(event, DataReceived):
                        received += len(event.data)
                    elif isinstance(event, TrailersReceived):
                        trailers = dict(event.headers).get("grpc-status")
                    elif isinstance(event, StreamEnded):
                        return status, received, trailers, sent
                    elif isinstance(event, StreamReset):
                        return f"reset {event.error_code}", status, received, sent
                    elif isinstance(event, ConnectionTerminated) and event.error_code:
                        return f"goaway {event.error_code}", status, received, sent
            raise AssertionError("excess HTTP/2 events")
        finally:
            upload_task.cancel()
            await asyncio.gather(upload_task, return_exceptions=True)
    finally:
        await close(writer)


async def tls_failure(ports, logs, delay):
    async def counts():
        reader, writer = await tcp(ports["status"])
        try:
            writer.write(b"GET /status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            _, fields = await headers(reader)
            return json.loads(await body(reader, fields))["server"]
        finally:
            await close(writer)

    # TLS handshake probes run alone so unrelated accepts cannot affect the delta.
    before = await counts()
    _, writer = await tcp(ports["tls"])
    writer.write(b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00")
    await writer.drain()
    await close(writer)
    reader, writer = await tcp(ports["tls"])
    writer.write(b"\x16\x03\x01\x00\x40")
    await writer.drain()
    try:
        await asyncio.wait_for(reader.read(1), delay)
    except TimeoutError:
        pass
    finally:
        await close(writer)
    after = await counts()
    lines = [line for line in logs().splitlines() if
             any(term in line.lower() for term in ("handshake", "while ssl"))]
    return (after["connections_accepted"] - before["connections_accepted"],
            after["connections_active"], lines)


async def run(engine, args):
    matrix = Matrix(args.defaults, args.raised_body_timeout)
    http = await asyncio.start_server(matrix.http_backend, "127.0.0.1", 0, limit=65536)
    grpc = await asyncio.start_server(matrix.grpc_backend, "127.0.0.1", 0)
    ldap = await asyncio.start_server(matrix.ldap_backend, "127.0.0.1", 0)
    async with gateway(engine, args.binary, matrix,
                       [s.sockets[0].getsockname()[1] for s in (http, grpc, ldap)]) as node:
        ports, logs, send = node
        if args.signal is None:
            async def report_tls():
                result = await report("tls-failure",
                                      tls_failure(ports, logs, 75 if args.defaults else 3),
                                      80 if args.defaults else 5)
                if engine == "tree":
                    accepted, active, lines = result
                    assert (accepted, active) == (0, 0), result
                    for message in ("handshake error", "handshake timeout"):
                        assert any("ERROR" in line and message in line for line in lines), result
            if args.only == "tls":
                await report_tls()
                return
        tests = {}
        for label, port, context in (("ws", ports["http"], None), ("wss", ports["tls"], TLS)):
            for mode in ("push", "send", "silent", "hour"):
                tests[f"{label}-{mode}"] = ws(port, context, f"/ws-{mode}", matrix)
        for path in ("/sse", "/download", "/poll"):
            for method, data in (("GET", b""), ("POST", b"body")):
                tests[f"h1-{path[1:]}-{method}"] = http1(ports["http"], f"{path}?downstream=h1", method, data)
                tests[f"h2-{path[1:]}-{method}"] = h2_request(
                    ports["tls"], f"{path}?downstream=h2", method, data)
        for mode in ("server", "client", "bidi"):
            tests[f"grpc-{mode}"] = h2_request(
                ports["tls"], f"/{mode}", "POST", RPC * 2, matrix.silence, grpc=True)
        for path, data, pause, window in (
            ("/access", b"body", matrix.silence + 0.3, 0),
            ("/backpressure", b"x" * 8 * 1024 * 1024, 0, 1),
            ("/backpressure-buffered", b"x" * 8 * 1024 * 1024, 0, 1),
            ("/ok", b"body", matrix.silence, 0),
        ):
            tests[f"h2-upload-{path[1:]}"] = h2_request(
                ports["tls"], path, "POST", data, pause, window=window)
        tests["expect"] = http1(ports["http"], "/expect", "POST", b"body", expect=True)
        tests["keepalive"] = keepalive(ports["http"], 50 if args.defaults else 3)
        if args.defaults and not args.signal:
            for method, data in (("GET", b""), ("POST", b"body")):
                tests[f"h1-poll-default-{method}"] = http1(
                    ports["http"], "/poll-default?downstream=h1", method, data)
                tests[f"h2-poll-default-{method}"] = h2_request(
                    ports["tls"], "/poll-default?downstream=h2", method, data)
            tests["expect-default"] = http1(
                ports["http"], "/expect-default", "POST", b"body", expect=True)
        if not args.signal:
            for path in ("/retry", "/retry-none", "/retry-always"):
                for method, data in (("GET", b""), ("PUT", b"body"), ("POST", b"body")):
                    target = f"{path}?method={method}"

                    async def retry(path=target, method=method, data=data):
                        result = await http1(ports["http"], path, method, data)
                        return result[0], matrix.attempts[(method, path)]

                    tests[f"{path[1:]}-{method}"] = retry()

        if args.signal:
            async def signal_node():
                await asyncio.sleep(1.2)
                send(signal.SIGHUP if args.signal == "reload" else signal.SIGQUIT)
                if args.signal == "reload":
                    async with asyncio.timeout(5):
                        while await http1(ports["http"], "/reload-probe") != (200, 2):
                            await asyncio.sleep(0.05)
                    print("reload accepted new route while streams were open", flush=True)
            signal_task = asyncio.create_task(signal_node())
        outcomes = await asyncio.gather(*(report(name, action, matrix.deadline)
                                          for name, action in tests.items()))
        verify(engine, args, matrix, dict(zip(tests, outcomes, strict=True)))
        if args.signal:
            await signal_task
        elif not args.no_tls:
            await report_tls()
        print("upstream upload bytes", {k: v for k, v in matrix.upstream_bytes.items()
                                        if k in ("/backpressure", "/access")}, flush=True)
    http.close()
    grpc.close()
    ldap.close()


def verify(engine, args, matrix, results):
    """Assert the oracle and current engine contracts. Beta is observational."""
    if engine == "beta":
        return

    def equals(name, expected):
        assert results[name] == expected, (name, results[name], expected)

    def reset(name, headers, size):
        assert results[name][:3] == (
            "reset 1" if engine == "oracle" or name == "h2-upload-ok" else "reset 8",
            headers, size), (
                name, results[name])

    if args.signal == "drain" and args.defaults and engine == "tree":
        # The container entry point drains for five seconds, as beta 3 does.
        for name in ("h1-sse-GET", "h1-download-POST", "expect", "keepalive"):
            assert str(results[name]).startswith("IncompleteReadError"), (name, results[name])
        for name in ("h2-poll-GET", "grpc-client", "h2-upload-access"):
            assert str(results[name]).startswith("EOFError"), (name, results[name])
        return

    for label in ("ws", "wss"):
        equals(f"{label}-push", matrix.span)
        equals(f"{label}-send", ("open", matrix.span))
        equals(f"{label}-silent", "closed after 0 frames")
        equals(f"{label}-hour", 1)
    for path, size in (("sse", 13 * matrix.span), ("download", 32768 * matrix.span),
                       ("poll", 2)):
        for method in ("GET", "POST"):
            length = 1 if path == "poll" and method == "POST" else size
            equals(f"h1-{path}-{method}", (200, length))
            equals(f"h2-{path}-{method}", ("200", length, None, 4 if method == "POST" else 0))
    equals("h2-upload-access", ("200", 1, None, 4))
    equals("h2-upload-backpressure-buffered", ("200", 7, None, 8388608))
    if args.raised_body_timeout:
        for mode, size in (("server", 14), ("client", 7), ("bidi", 14)):
            equals(f"grpc-{mode}", ("200", size, "0", 14))
        equals("h2-upload-ok", ("200", 1, None, 4))
        equals("h2-upload-backpressure", ("200", 7, None, 8388608))
    else:
        reset("h2-upload-ok", None, 0)
        reset("h2-upload-backpressure", None, 0)
        for mode in ("server", "bidi"):
            reset(f"grpc-{mode}", "200", len(RPC))
        reset("grpc-client", None, 0)
    equals("expect", (200, 1))
    assert matrix.upstream_bytes["/expect"] == 4
    if args.signal == "drain" or engine == "oracle" and args.signal == "reload":
        assert str(results["keepalive"]).startswith("IncompleteReadError"), results["keepalive"]
    else:
        equals("keepalive", (200, 2))
    if args.defaults and not args.signal:
        for method in ("GET", "POST"):
            status = 200 if method == "GET" else 504
            assert results[f"h1-poll-default-{method}"][0] == status
            assert results[f"h2-poll-default-{method}"][0] == str(status)
        assert results["expect-default"][0] == 504
    if not args.signal:
        for path, attempts in (("retry", 2), ("retry-none", 1), ("retry-always", 2)):
            for method in ("GET", "PUT", "POST"):
                status = 200 if path == "retry" and method != "POST" else 502
                equals(f"{path}-{method}", (status, 1 if method == "POST" else attempts))


async def report(name, action, timeout):
    start = time.monotonic()
    try:
        result = await asyncio.wait_for(action, timeout)
    except Exception as error:
        result = f"{type(error).__name__}: {error}"
    print(f"{name:<24} {time.monotonic() - start:6.2f}s {result}", flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engines", default="oracle,beta,tree")
    parser.add_argument("--binary", default="target/debug/kyorux")
    parser.add_argument("--defaults", action="store_true")
    parser.add_argument("--signal", choices=("reload", "drain"))
    parser.add_argument("--raised-body-timeout", action="store_true")
    parser.add_argument("--only", choices=("tls",))
    parser.add_argument("--no-tls", action="store_true")
    args = parser.parse_args()
    if args.defaults and args.raised_body_timeout:
        parser.error("--raised-body-timeout uses the short matrix")
    if args.only and args.signal:
        parser.error("--only and --signal cannot be combined")
    for engine in args.engines.split(","):
        print(f"== {engine} ==", flush=True)
        asyncio.run(run(engine, args))


if __name__ == "__main__":
    main()
