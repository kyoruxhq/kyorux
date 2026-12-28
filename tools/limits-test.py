#!/usr/bin/env python3
"""Wire probes for HTTP ingress. Use the same Python h2 installation as streaming-test.py."""

import argparse
import asyncio
import runpy
import struct
import time
from pathlib import Path

from hpack import Decoder, Encoder

streaming = runpy.run_path(str(Path(__file__).with_name("streaming-test.py")))
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def frame(kind, flags=0, stream=0, data=b""):
    return len(data).to_bytes(3, "big") + struct.pack("!BBI", kind, flags, stream) + data


def request(stream, flags=5, extra=()):
    fields = [(":method", "GET"), (":scheme", "http"), (":authority", "localhost"),
              (":path", "/ok"), *extra]
    return frame(1, flags, stream, Encoder().encode(fields, huffman=False))


async def read_frame(reader):
    head = await reader.readexactly(9)
    kind, flags, stream = struct.unpack("!BBI", head[3:])
    return kind, flags, stream, await reader.readexactly(int.from_bytes(head[:3], "big"))


async def probe(ports, name, data, wait=1, tls=False, active=False):
    reader, writer = await streaming["tcp"](ports["tls" if tls else "http"],
                                            streaming["H2_TLS"] if tls else None)
    start = time.monotonic()
    result = "open"
    decoder = Decoder(max_header_list_size=1024 * 1024)
    try:
        if active:
            writer.write(PREFACE + frame(4) + request(1, 4))
            while (await read_frame(reader))[0] != 1:
                pass
        writer.write(data)
        await writer.drain()
        async with asyncio.timeout(wait):
            while True:
                kind, flags, stream, payload = await read_frame(reader)
                if kind == 4 and not flags and name == "settings":
                    result = dict(struct.iter_unpack("!HI", payload))
                    break
                if kind == 7:
                    result = f"goaway {int.from_bytes(payload[4:8], 'big')}"
                    break
                if kind == 3:
                    result = f"reset {stream} {int.from_bytes(payload, 'big')}"
                    break
                if kind == 1 and name not in ("zero window", "tiny window"):
                    result = dict(decoder.decode(payload)).get(":status")
                    break
    except TimeoutError:
        pass
    except (OSError, EOFError):
        result = "closed"
    finally:
        await streaming["close"](writer)
    print(name, result, round(time.monotonic() - start, 2), flush=True)
    return result


async def http1(port, data):
    reader, writer = await streaming["tcp"](port)
    try:
        writer.write(data + b"\r\nConnection: close\r\n\r\n")
        await writer.drain()
        return (await asyncio.wait_for(reader.readline(), 3)).decode().strip()
    except OSError:
        return "closed"
    finally:
        await streaming["close"](writer)


async def sizes(port, size):
    line = b"GET /ok?" + b"q" * (size - 19) + b" HTTP/1.1\r\nHost: localhost"
    header = b"GET /ok HTTP/1.1\r\nHost: localhost\r\nX: " + b"a" * (size - 5)
    for name, data in [("line", line), ("field", header)]:
        for delta in (-1, 0, 1):
            value = data.replace(b"?" + b"q" * (size - 19), b"?" + b"q" * (size - 19 + delta))
            if name == "field":
                value = data + b"a" if delta == 1 else data[:len(data) + delta]
            status = await http1(port, value)
            print(name, size + delta, status)
            assert status.split()[1] == ("200" if delta <= 0 else "414" if name == "line" else "400")
    for count in (4, 5, 6):
        fields = b"".join(b"\r\nX: " + b"a" * (size - 10) for _ in range(count))
        status = await http1(port, b"GET /ok HTTP/1.1\r\nHost: localhost" + fields)
        print("fields", count, status)
        assert status.split()[1] == "400"
    for count in (256, 257):
        fields = b"\r\nX: v" * (count - 1)
        print("count", count, await http1(port, b"GET /ok HTTP/1.1\r\nHost: localhost" + fields))


async def run(args):
    matrix = streaming["Matrix"](args.defaults, False)
    async def backend(reader, writer):
        try:
            await streaming["headers"](reader)
            await streaming["answer"](writer, b"x" * 65536)
        except (OSError, EOFError):
            pass
        finally:
            await streaming["close"](writer)

    server = await asyncio.start_server(backend, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    settings = {}
    if not args.defaults:
        settings.update(KONG_NGINX_HTTP_KEEPALIVE_TIMEOUT="2s", KONG_NGINX_HTTP_SEND_TIMEOUT="2s")
    if args.explicit:
        settings.update(KONG_NGINX_HTTP_LARGE_CLIENT_HEADER_BUFFERS="4 4k",
                        KONG_NGINX_HTTP_CLIENT_HEADER_BUFFER_SIZE="512")
    async with server, streaming["gateway"](args.engine, args.binary, matrix,
                                            (port, port, port), settings) as (ports, logs, _):
        await sizes(ports["http"], 4096 if args.explicit else 8192)
        start = PREFACE + frame(4)
        advertised = await probe(ports, "settings", start)
        assert advertised[3] == 128
        wait = 80 if args.defaults else 4
        pending = [
            probe(ports, "preface", b"", wait, tls=True),
            probe(ports, "idle", start, wait),
            probe(ports, "continuation", start + request(1, 1), wait),
            probe(ports, "active continuation", frame(1, 1, 3), wait, active=True),
            probe(ports, "zero window", PREFACE + frame(4, data=struct.pack("!HI", 4, 0))
                  + request(1), wait),
            probe(ports, "tiny window", PREFACE + frame(4, data=struct.pack("!HI", 4, 1))
                  + request(1), wait),
        ]
        for kind, data in ((4, b""), (6, b"12345678")):
            pending.append(probe(ports, f"frame {kind}", start + frame(kind, data=data) * 1024))
        pending.extend([
            probe(ports, "rapid reset", start + b"".join(
                request(i, 4) + frame(3, 0, i, b"\0\0\0\x08") for i in range(1, 1024, 2))),
            probe(ports, "continuation flood", start + request(1, 1) + frame(9, 0, 1) * 1024),
            probe(ports, "headers", start + request(1, extra=[("x-test", "a" * 9000)])),
            probe(ports, "header list", start + request(1, extra=[("x-test", "a" * 1000)] * 70)),
            probe(ports, "streams", start + b"".join(request(i, 4) for i in range(1, 300, 2))),
        ])
        result = await asyncio.gather(*pending)
        if args.engine == "tree":
            assert result[:4] == ["closed"] * 4
            assert result[4:6] == ["reset 1 8"] * 2
            assert result[6:8] == ["open"] * 2
            assert result[8:10] == ["goaway 11"] * 2
            list_error = "goaway 11" if args.explicit else "431"
            assert result[10:] == ["reset 1 11", list_error, "reset 257 7"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("engine", choices=["tree", "oracle"])
    parser.add_argument("--binary", default="target/debug/kyorux")
    parser.add_argument("--defaults", action="store_true")
    parser.add_argument("--explicit", action="store_true")
    asyncio.run(run(parser.parse_args()))
