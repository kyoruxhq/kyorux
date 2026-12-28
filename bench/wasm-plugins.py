#!/usr/bin/env python3
"""Measure mounted plugins on real gateway processes. See bench/README.md."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
from statistics import median

import run as bench

RELEASE = Path(os.environ.get("CARGO_TARGET_DIR", bench.ROOT / "target")) / "release"
KEYS = [f"bench-key-{i:05d}-0123456789abcdef" for i in range(32)]
BODIES = {"1k": 1024, "64k": 65536}
ROUTES = ("open", "key", "full")
PAIRS = {"unused": "open", "folder": "native", "chain-folder": "chain-native",
         **{f"current-{route}": f"baseline-{route}" for route in ROUTES}}
VARIANTS = ("open", "unused", "native", "folder", "chain-native", "chain-folder",
            "request-1k", "request-64k", "response-1k", "response-64k", "http-auth")
URL = "http://gateway:8000"


def component(label):
    if label.startswith("response-"):
        return "rewrite-body"
    if label == "http-auth":
        return label
    if label in ("folder", "chain-folder", "unused") or label.startswith("request-"):
        return "header-auth"
    return None


def path(label):
    if label.startswith(("baseline-", "current-")):
        return label.split("-")[1]
    if label.startswith("chain-"):
        return "chain"
    if label in ("native", "folder"):
        return "auth"
    return "open" if label == "unused" else label


def config(label):
    data = json.loads((bench.BENCH / "kong.json").read_text())
    if label.startswith(("baseline-", "current-")):
        data["consumers"] = consumers(200)
        return data
    routes = data["services"][0]["routes"]
    del routes[1:]
    name = path(label)
    if name == "open":
        return data
    if name == "http-auth":
        data["consumers"] = [{"username": "alice"}]
        plugins = [{"name": name, "config": {"url": "http://upstream:8080/verify"}}]
    elif name.startswith("response-"):
        plugins = [{"name": "rewrite-body", "config": {}}]
    else:
        plugins = [{"name": component(label) or "bench-header-auth", "config": {"keys": KEYS}}]
        if name == "chain":
            data["consumers"] = consumers(len(KEYS))
            plugins.insert(0, {"name": "key-auth"})
    routes.append({"name": name, "paths": [f"/{name}"], "strip_path": False, "plugins": plugins})
    return data


def consumers(count):
    return [{"username": f"user{i:05d}", "keyauth_credentials": [
        {"key": f"bench-key-{i:05d}-0123456789abcdef"}]} for i in range(count)]


def prepare(out, labels):
    (out / "keys.txt").write_text("\n".join(KEYS) + "\n")
    (out / "all-keys.txt").write_text("".join(c["keyauth_credentials"][0]["key"] + "\n" for c in consumers(200)))
    (out / "bearer.txt").write_text("test-token\n")
    for label in labels:
        (out / f"{label}.json").write_text(json.dumps(config(label)))
    for plugin in {component(label) for label in labels} - {None}:
        directory = out / plugin
        directory.mkdir()
        shutil.copy(bench.ROOT / "sdk/examples" / plugin / f"{plugin}.wasm", directory)
    for suffix, size in BODIES.items():
        (out / f"response-{suffix}").write_bytes(b"x" * size)
    (out / "nginx.conf").write_text("""
worker_processes auto;
events { worker_connections 4096; }
http {
  access_log off;
  server {
    listen 8080 reuseport backlog=4096;
    default_type application/json;
    location = /verify {
      if ($request_method != POST) { return 400; }
      if ($http_authorization != "Bearer test-token") { return 401; }
      return 200 '{"consumer":"alice"}';
    }
    location = /http-auth {
      if ($http_authorization != "") { return 400; }
      if ($http_x_consumer_username != alice) { return 400; }
      return 200 'BODY';
    }
    location /response- { root /bench; default_type text/plain; }
    location = /chain {
      if ($http_x_consumer_username = "") { return 400; }
      if ($http_apikey != "") { return 400; }
      return 200 'BODY';
    }
    location / {
      if ($http_apikey != "") { return 400; }
      return 200 'BODY';
    }
  }
}
""".replace("BODY", bench.BODY))


def check(client, label):
    name = path(label)
    url = f"{URL}/{name}"
    expected = bench.BODY
    header = None
    if name.startswith("response-"):
        expected = "X" * BODIES[name.split("-")[1]]
    elif name != "open":
        header = "Authorization: Bearer test-token" if name == "http-auth" else f"apikey: {KEYS[0]}"
        for missing in (None, header.split(":")[0] + ": invalid"):
            if bench.probe(client, url, missing)[0] != "401":
                raise RuntimeError(f"{label} failed to reject {missing!r}")
    status, headers, body = bench.probe(client, url, header)
    if (status, body) != ("200", expected):
        raise RuntimeError(f"{label}: HTTP {status}, unexpected response {body[:100]!r}")
    if name == "full" and "x-ratelimit-limit-second: 1000000" not in headers:
        raise RuntimeError("missing rate limit headers")


def load(client, label, args, seconds):
    name = path(label)
    command = ["/bin/kyorux-bench", f"{URL}/{name}", "--seconds", str(seconds),
               "--connections", str(args.connections), "--threads", str(args.load_threads)]
    if name == "http-auth":
        command += ["--bearer-file", "/bench/bearer.txt"]
    elif name != "open" and not name.startswith("response-"):
        keys = "all-keys" if name in ROUTES else "keys"
        command += ["--keys", f"/bench/{keys}.txt"]
    if name.startswith("request-"):
        command += ["--body-bytes", str(BODIES[name.split("-")[1]])]
    sample = json.loads(bench.docker("exec", client, *command).stdout)
    if not bench.clean(sample):
        raise RuntimeError(f"{label} load failed: {sample}")
    return sample


def rss(gateway):
    _, mib = bench.gateway_memory(gateway)
    if mib is None:
        raise RuntimeError("missing gateway RSS")
    return mib


def measure(network, client, out, args, label, binary):
    options = ["--network-alias", "gateway", "-v", f"{out}:/bench:ro",
               "-v", f"{binary}:/bin/kyorux:ro", "-e", "RUST_LOG=warn"]
    if plugin := component(label):
        options += ["-e", f"KONG_KYORUX_PLUGIN_DIR=/bench/{plugin}"]
    if label == "http-auth":
        options += ["-e", "KONG_KYORUX_PLUGIN_HTTP_ALLOW=http://upstream:8080"]
    with bench.container(network + "-gw", network, args.gateway_cpus, *options, args.runtime_image,
                         "/bin/kyorux", "serve", "--config", f"/bench/{label}.json",
                         "--listen", "0.0.0.0:8000", "--threads", str(len(bench.cpu_set(args.gateway_cpus))),
                         "--plugin-defaults", "kyorux", "--headers", "off") as gateway:
        bench.wait_ready(client, URL + "/open")
        idle = rss(gateway)
        check(client, label)
        load(client, label, args, args.warmup)
        result = load(client, label, args, args.seconds)
        return dict(result, variant=label, idle_mib=idle, rss_mib=rss(gateway))


def summarize(samples):
    result = {}
    for label in dict.fromkeys(row["variant"] for row in samples):
        rows = [s for s in samples if s["variant"] == label]
        result[label] = {key: median(r[key] for r in rows)
                         for key in ("rps", "p50_ms", "p99_ms", "idle_mib", "rss_mib") if key in rows[0]}
    for label, base in PAIRS.items():
        if label in result and base in result:
            row, ref = result[label], result[base]
            row.update(reference=base, loss_pct=100 * (1 - row["rps"] / ref["rps"]),
                       extra_mib=row["rss_mib"] - ref["rss_mib"])
    return result


def markdown(samples, summary):
    lines = ["# Folder plugins", "", "| Round | Variant | RPS | p99 ms | Idle MiB | End MiB |",
             "|---|---|---:|---:|---:|---:|"]
    for row in samples + [dict(row, round="Median", variant=label) for label, row in summary.items()]:
        lines.append("| {round} | {variant} | {rps:.0f} | {p99_ms:.3f} | {idle_mib:.2f} | {rss_mib:.2f} |".format(**row))
    lines += ["", "| Variant | Reference | RPS loss | Extra RSS |", "|---|---|---:|---:|"]
    for label, row in summary.items():
        if "reference" in row:
            lines.append(f"| {label} | {row['reference']} | {row['loss_pct']:.2f}% | {row['extra_mib']:.2f} MiB |")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag, default in [("rounds", 5), ("seconds", 60), ("connections", 64),
                          ("warmup", 3), ("load-threads", 3)]:
        parser.add_argument("--" + flag, type=bench.positive, default=default)
    parser.add_argument("--gateway-cpus", default="2")
    parser.add_argument("--load-cpus", default="4-7")
    parser.add_argument("--upstream-cpus", default="8-9")
    parser.add_argument("--runtime-image", default=bench.BUILD_IMAGE)
    parser.add_argument("--binary", type=Path, default=RELEASE / "kyorux")
    parser.add_argument("--bench-bin", type=Path, help="gateway with bench-header-auth (defaults to --binary)")
    parser.add_argument("--baseline-bin", type=Path)
    parser.add_argument("--client", type=Path, default=RELEASE / "kyorux-bench")
    parser.add_argument("--variants", nargs="+", choices=VARIANTS, default=VARIANTS)
    parser.add_argument("--output-dir", type=Path, default=bench.BENCH / "results")
    args = parser.parse_args()
    gateway, load_cpus, upstream = map(bench.cpu_set, (args.gateway_cpus, args.load_cpus, args.upstream_cpus))
    if gateway & load_cpus or gateway & upstream or upstream & load_cpus:
        parser.error("gateway, load and upstream CPUs must be disjoint")
    # Use the same executable for both implementations in each plugin pair.
    runs = {label: (args.bench_bin or args.binary) for label in args.variants}
    if args.baseline_bin:
        for route in ROUTES:
            runs[f"baseline-{route}"] = args.baseline_bin
            runs[f"current-{route}"] = args.binary
    binaries = {p.resolve() for p in [*runs.values(), args.client]}
    report = {"parameters": vars(args), "host": platform.platform(), "samples": [],
              "binaries": {str(p): dict(bytes=p.stat().st_size, sha256=hashlib.sha256(p.read_bytes()).hexdigest())
                           for p in binaries}}
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    out = args.output_dir.resolve() / stamp
    out.mkdir(parents=True)
    print(out, flush=True)
    prepare(out, runs)
    network = "plugin-bench-" + stamp.lower()
    with ExitStack() as stack:
        bench.docker("network", "create", "--internal", network)
        stack.callback(bench.docker, "network", "rm", network, check=False)
        stack.enter_context(bench.container(network + "-upstream", network, args.upstream_cpus,
            "--network-alias", "upstream", "-v", f"{out}:/bench:ro", bench.UPSTREAM_IMAGE,
            "nginx", "-c", "/bench/nginx.conf", "-g", "daemon off;"))
        client = stack.enter_context(bench.container(network + "-load", network, args.load_cpus,
            "-v", f"{out}:/bench:ro", "-v", f"{args.client.resolve()}:/bin/kyorux-bench:ro",
            args.runtime_image, "sleep", "infinity"))
        bench.wait_ready(client, "http://upstream:8080/open")
        for number in range(1, args.rounds + 1):
            for label in runs if number % 2 else reversed(runs):
                row = measure(network, client, out, args, label, runs[label].resolve())
                report["samples"].append(dict(row, round=number))
                report["medians"] = summarize(report["samples"])
                (out / "summary.json").write_text(json.dumps(report, indent=2, default=str) + "\n")
                (out / "summary.md").write_text(markdown(report["samples"], report["medians"]))
                print(f"{number} {label}: {row['rps']:.0f} RPS, {row['rss_mib']:.2f} MiB", flush=True)


if __name__ == "__main__":
    main()
