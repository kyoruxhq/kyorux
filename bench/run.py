import argparse
from base64 import urlsafe_b64encode
from contextlib import ExitStack, contextmanager, nullcontext
from datetime import datetime, timezone
import hashlib
import os
from itertools import cycle
import json
from pathlib import Path
import platform
import statistics
import subprocess
import sys
from tempfile import NamedTemporaryFile
from threading import Thread
import time


BENCH = Path(__file__).resolve().parent
ROOT = BENCH.parent
ORACLE = "ghcr.io/kyoruxhq/kyorux-gateway:1.0.2"
BUILD_IMAGE = "kyorux-rust-build:local"
UPSTREAM_IMAGE = "nginx:1.27-alpine"
ENGINES = ("oracle", "rust")
MIN_CPU = 90
BODY = '{"ok":true,"service":"mock"}'
SINK_LOG = "/bench-logs/sink.log"


def docker_env(host):
    """Environment that points the Docker CLI at an SSH host (None: the local daemon)."""
    return {**os.environ, "DOCKER_HOST": f"ssh://{host}"} if host else None


def docker(*args, check=True, host=None):
    return subprocess.run(
        ["docker", *args], check=check, text=True, capture_output=True, env=docker_env(host)
    )


def ssh(host, command, data=None):
    return subprocess.run(["ssh", host, command], input=data, check=True, text=True,
                          capture_output=True).stdout


@contextmanager
def container(name, network, cpus, *args, host=None):
    result = docker(
        "run", "--pull", "never", "--detach", "--name", name,
        "--network", network, "--cpuset-cpus", cpus, *args, check=False, host=host,
    )
    try:
        result.check_returncode()
        yield name
    except BaseException:
        logs = docker("logs", "--tail", "30", name, check=False, host=host)
        print(result.stderr + logs.stdout + logs.stderr, file=sys.stderr, end="", flush=True)
        raise
    finally:
        # Also release anonymous volumes such as the soak database's PGDATA.
        docker("rm", "-fv", name, check=False, host=host)


def positive(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return number


def cpu_set(value):
    cpus = set()
    for group in value.split(","):
        first, _, last = group.partition("-")
        low, high = int(first), int(last or first)
        if low < 0 or high < low:
            raise ValueError(f"invalid CPU set {value!r}")
        cpus.update(range(low, high + 1))
    return cpus


def arguments():
    parser = argparse.ArgumentParser(description="Compare the DB-less Kyorux and Rust gateways")
    parser.add_argument("--runs", type=positive, default=5)
    parser.add_argument("--seconds", type=positive, default=20)
    parser.add_argument("--warmup", type=positive, default=3)
    parser.add_argument("--connections", type=positive, default=64,
                        help="connections for capacity runs")
    parser.add_argument("--fixed-connections", type=positive, default=256,
                        help="connections for fixed-rate runs")
    parser.add_argument("--load-threads", type=positive, default=3)
    parser.add_argument("--gateway-cpu", type=int, default=2,
                        help="single gateway CPU (ignored with --gateway-cpus)")
    parser.add_argument("--gateway-cpus",
                        help="gateway CPU set, e.g. 2-5; one nginx worker / Rust thread per CPU")
    parser.add_argument("--upstream-cpus", default="8-9")
    parser.add_argument("--load-cpus", default="4-7")
    parser.add_argument("--rate", type=positive, help="override the fixed RPS for every route")
    parser.add_argument("--release-dir", type=Path, default=ROOT / "target/release")
    parser.add_argument("--baseline-bin", type=Path,
                        help="include an earlier Rust gateway binary in every round")
    parser.add_argument("--oracle-image", default=ORACLE, help="local Kyorux on Lua image")
    parser.add_argument("--kong-image", help="include this local Kong Gateway image in every round")
    pgo = parser.add_mutually_exclusive_group()
    pgo.add_argument("--pgo-dir", type=Path,
                     help="collect LLVM profiles from a local instrumented Rust gateway in an empty directory")
    pgo.add_argument("--pgo-bin", type=Path,
                     help="include a profile-guided Rust gateway binary in every local round")
    parser.add_argument("--runtime-image", default=BUILD_IMAGE,
                        help="local glibc image with Bash and curl for Rust and the load client")
    parser.add_argument("--output-dir", type=Path, default=BENCH / "results",
                        help="parent directory for timestamped results")
    parser.add_argument("--extended", action="store_true", help="include /oidc and /transform")
    parser.add_argument("--check-host", action="store_true",
                        help="record host uptime and top before each sample and wait for Cargo")
    parser.add_argument("--engines", nargs="+", choices=ENGINES, default=list(ENGINES),
                        help="engines to run (a single engine skips the comparison columns)")
    parser.add_argument("--gateway-host", help="SSH target (user@host) of a second host that runs "
                        "only the gateway. Load and upstream stay local, on host networking.")
    parser.add_argument("--gateway-addr", help="private address of --gateway-host")
    parser.add_argument("--load-addr", help="private address of this host, as seen by the gateway")
    parser.add_argument("--gateway-release-dir", default="/home/ubuntu/kyorux-bench-bin",
                        help="directory on --gateway-host that holds the kyorux binary")
    parser.add_argument("--gateway-runtime-image", default="debian:trixie-slim",
                        help="image on --gateway-host for the Rust gateway")
    args = parser.parse_args()
    if args.gateway_host and not (args.gateway_addr and args.load_addr) or args.gateway_host and args.baseline_bin:
        parser.error("--gateway-host needs --gateway-addr and --load-addr, and excludes --baseline-bin")
    if args.pgo_dir:
        if args.gateway_host or args.baseline_bin or args.engines != ["rust"]:
            parser.error("--pgo-dir requires a local run with --engines rust and no --baseline-bin")
        if not args.pgo_dir.is_dir() or any(args.pgo_dir.iterdir()):
            parser.error("--pgo-dir must be an existing empty directory")
        args.pgo_dir = str(args.pgo_dir.resolve())
    if args.pgo_bin:
        if args.gateway_host or "rust" not in args.engines:
            parser.error("--pgo-bin requires a local run including rust")
        args.pgo_bin = str(args.pgo_bin.resolve())
    args.gateway_cpus = args.gateway_cpus or str(args.gateway_cpu)
    try:
        args.gateway_workers = len(cpu_set(args.gateway_cpus))
        gateway, upstream, load = map(cpu_set, (
            args.gateway_cpus, args.upstream_cpus, args.load_cpus,
        ))
        if (gateway & upstream or gateway & load) and not args.gateway_host or upstream & load:
            raise ValueError("gateway, upstream and load CPU sets must be disjoint")
    except ValueError as error:
        parser.error(str(error))
    remote = bool(args.gateway_host)
    args.gateway_url = f"http://{args.gateway_addr}:8000" if remote else "http://gateway:8000"
    args.upstream_url = f"http://{args.load_addr}:8080/" if remote else "http://upstream:8080/"
    args.release_dir = str(args.release_dir.resolve())
    if args.baseline_bin:
        args.baseline_bin = str(args.baseline_bin.resolve())
    args.output_dir = str(args.output_dir.resolve())
    return args


def generate_oidc(output):
    def openssl(*command, data=None):
        return subprocess.run(
            ["openssl", *command], input=data, capture_output=True, check=True,
        ).stdout

    def encode(data):
        return urlsafe_b64encode(data).rstrip(b"=")

    key = openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048")
    modulus = openssl("rsa", "-noout", "-modulus", data=key).strip().split(b"=", 1)[1]
    jwks = {"keys": [{
        "kty": "RSA", "kid": "bench", "alg": "RS256", "use": "sig",
        "n": encode(bytes.fromhex(modulus.decode())).decode(), "e": "AQAB",
    }]}
    (output / "jwks.json").write_text(json.dumps(jwks) + "\n")
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=upstream", "-addext", "subjectAltName=DNS:upstream",
            "-keyout", str(output / "jwks-key.pem"), "-out", str(output / "jwks-cert.pem"))
    header = {"alg": "RS256", "typ": "JWT", "kid": "bench"}
    now = int(time.time())
    claims = {"iss": "https://issuer.test", "aud": "bench", "sub": "bench",
              "iat": now, "exp": now + 4 * 60 * 60}
    payload = b".".join(encode(json.dumps(part).encode()) for part in (header, claims))
    # OpenSSL requires a file for the signing key. Keep it in the result directory
    # with exclusive creation and remove the temporary file when signing is done.
    with NamedTemporaryFile(dir=output) as signing_key:
        signing_key.write(key)
        signing_key.flush()
        signature = openssl("dgst", "-sha256", "-sign", signing_key.name, data=payload)
    token = (payload + b"." + encode(signature)).decode()
    (output / "bearer.txt").write_text(token + "\n")
    return token


def generate_config(output, extended):
    config = json.loads((BENCH / "kong.json").read_text())
    keys = [f"bench-key-{index:05d}-0123456789abcdef" for index in range(200)]
    config["consumers"] = [
        {"username": f"user{index:05d}", "keyauth_credentials": [{"key": key}]}
        for index, key in enumerate(keys)
    ]
    routes = config["services"][0]["routes"]
    token = None
    if extended:
        routes.extend(json.loads((BENCH / "extended-routes.json").read_text()))
        token = generate_oidc(output)
    (output / "kong.json").write_text(json.dumps(config, indent=2) + "\n")
    (output / "keys.txt").write_text("\n".join(keys) + "\n")
    return routes, keys[0], token


def probe(client, url, header=None):
    command = ["curl", "--noproxy", "*", "-sS", "--max-time", "2",
               "-i", "-w", "\n%{http_code}", url]
    if header:
        command.extend(["-H", header])
    result = docker("exec", client, *command, check=False)
    response, _, status = result.stdout.rpartition("\n")
    headers, _, body = response.partition("\n\n")
    return status, headers.lower(), body


def wait_ready(client, url):
    for _ in range(60):
        status, _, body = probe(client, url)
        if (status, body) == ("200", BODY):
            return
        time.sleep(0.5)
    raise RuntimeError(f"{url} did not return the static 200 response")


def check_gateway(client, url, routes, key, token):
    wait_ready(client, url + "/open")
    for route in routes:
        path = url + route["paths"][0]
        name = route["name"]
        header = f"apikey: {key}" if uses_keys(route) else None
        if name == "oidc":
            header = f"Authorization: Bearer {token}"
        if header and probe(client, path)[0] != "401":
            raise RuntimeError(f"{path} accepted a request without credentials")
        status, headers, body = probe(client, path, header)
        if (status, body) != ("200", BODY):
            raise RuntimeError(f"{path} did not proxy a valid request (HTTP {status})")
        if name == "full" and "x-ratelimit-limit-second: 1000000" not in headers:
            raise RuntimeError(f"{path} did not report the configured local quota")
        if name == "transform" and ("x-bench-response: transformed" not in headers
                                    or "x-bench-correlation: " not in headers):
            raise RuntimeError(f"{path} did not return the transformed headers")


def load(client, url, args, seconds, route=None, rate=None):
    connections = args.connections if rate is None else args.fixed_connections
    command = ["/bin/kyorux-bench", url, "--seconds", str(seconds),
               "--connections", str(connections), "--threads", str(args.load_threads)]
    if route and uses_keys(route):
        command.extend(["--keys", "/bench/keys.txt"])
    if route and route["name"] == "oidc":
        command.extend(["--bearer-file", "/bench/bearer.txt"])
    if rate is not None:
        command.extend(["--rate", str(rate)])
    result = docker("exec", client, *command, check=False)
    if result.returncode:
        raise RuntimeError(f"load failed for {url}: {result.stderr.strip()}")
    return json.loads(result.stdout)


def wait_for_log(upstream, previous_size, engine):
    for _ in range(20):
        size = int(docker("exec", upstream, "stat", "-c", "%s", SINK_LOG).stdout)
        if size > previous_size:
            last = docker("exec", upstream, "tail", "-n", "1", SINK_LOG).stdout
            if last.startswith("POST 204 "):
                return
        time.sleep(0.1)
    raise RuntimeError(f"{engine} /transform did not deliver a log batch")


@contextmanager
def cpu_samples(container_name, peers=None, host=None):
    # Read the cgroup counter on the Docker host's clock, shared with the load container.
    command = r"""
        while true; do
            timestamp=$EPOCHREALTIME
            for counter in "$@"; do
                read -r _ usage < "$counter" || exit 1
                printf '%s %s\n' "$timestamp" "$usage"
            done
            read -rt 0.25 && break
            [[ $? -gt 128 ]] || break
        done
    """
    counters = {"gateway": "/sys/fs/cgroup/cpu.stat"}
    if peers:
        counters = {}
        for role, name in peers.items():
            pid = docker("inspect", "--format", "{{.State.Pid}}", name).stdout.strip()
            cgroup = docker("exec", container_name, "cat", f"/proc/{pid}/cgroup").stdout.strip()
            counters[role] = f"/sys/fs/cgroup{cgroup.removeprefix('0::')}/cpu.stat"
    samples = {role: [] for role in counters}
    with subprocess.Popen(
        ["docker", "exec", "-i", container_name, "bash", "-c", command, "_", *counters.values()],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=docker_env(host),
    ) as process:
        def collect():
            for line, role in zip(process.stdout, cycle(counters)):
                timestamp, usage = line.split()
                samples[role].append((int(timestamp.replace(".", "")), int(usage)))

        reader = Thread(target=collect)
        reader.start()
        try:
            yield samples
        finally:
            process.stdin.close()
            reader.join()


def cpu_percent(samples, start, seconds):
    end = start + seconds * 1_000_000
    in_window = [(timestamp, usage) for timestamp, usage in samples if start <= timestamp <= end]
    if len(in_window) < 2:
        return None
    (first, before), (last, after) = in_window[0], in_window[-1]
    if last - first < seconds * 500_000:
        return None
    return 100 * (after - before) / (last - first)


def clean(sample):
    return sample["rps"] > 0 and not any(sample["errors"].values())


def uses_keys(route):
    return any(plugin["name"] == "key-auth" for plugin in route.get("plugins", []))


def gateway_memory(gateway, host=None):
    """Read cgroup memory and sum RSS for the Rust process or nginx master and workers."""
    command = """
        cat /sys/fs/cgroup/memory.current
        awk '/^Name:/ { gateway = ($2 == "kyorux" || $2 == "nginx") }
             /^VmRSS:/ && gateway { rss += $2 }
             END { if (rss) print rss }' /proc/[0-9]*/status
    """
    result = docker("exec", gateway, "sh", "-c", command, check=False, host=host)
    values = result.stdout.splitlines()
    if result.returncode or not values:
        return None, None
    return int(values[0]) / 2**20, int(values[1]) / 1024 if len(values) == 2 else None


def check_host(observer, output, label):
    with (output / "host.log").open("a") as log:
        log.write(f"\n{datetime.now(timezone.utc).isoformat()} {label}\n")
        while True:
            log.write(docker("exec", observer, "uptime").stdout)
            compilers = docker("exec", observer, "pgrep", "-x", "cargo|rustc", check=False)
            if compilers.returncode == 1:
                break
            compilers.check_returncode()
            print(f"{label}: waiting for host Cargo or rustc to finish", flush=True)
            log.write(f"Waiting for Cargo or rustc PIDs: {compilers.stdout.split()}\n")
            log.flush()
            time.sleep(10)
        top = docker("exec", observer, "top", "-b", "-d", "0.2", "-n", "2").stdout
        log.write("\n".join(top[top.rfind("top - "):].splitlines()[:16]) + "\n")


def measure(client, cpus, route, args, rate, direct):
    url = f"{args.gateway_url}{route['paths'][0]}"
    warmup = load(client, url, args, args.warmup, route, rate)
    sample = load(client, url, args, args.seconds, route, rate)
    for role, readings in cpus.items():
        sample[f"{role}_cpu_pct"] = cpu_percent(readings, sample["start_unix_us"], args.seconds)
    cpu = sample["gateway_cpu_pct"]
    sample["warmup_errors"] = warmup["errors"]
    reasons = sample["invalid_reasons"] = []
    error_labels = {
        "http": "non-200 responses", "io": "transport errors",
        "timeout": "request timeouts", "dropped": "arrivals expired before starting",
    }
    for kind, count in sample["errors"].items():
        if count:
            reasons.append(f"{count:,} {error_labels[kind]}")
    if not sample["responses"]:
        reasons.append("no successful responses")
    elif not sample["rps"]:
        reasons.append("no successful responses in the measurement window")
    if rate is None:
        if cpu is None:
            reasons.append("gateway CPU sample unavailable")
        elif cpu < MIN_CPU * args.gateway_workers:
            reasons.append(f"gateway CPU below {MIN_CPU * args.gateway_workers}%")
        if not clean(direct) or sample["rps"] >= direct["rps"]:
            reasons.append("direct upstream baseline did not show headroom")
    else:
        expected = args.seconds * rate
        if sample["offered"] != expected:
            reasons.append(f"load scheduled {sample['offered']} requests, expected {expected:,}")
        if sample["responses"] != expected:
            reasons.append(f"{sample['responses']:,}/{expected:,} scheduled requests returned HTTP 200")
    return sample


def reference_rates(report, routes, override):
    rates = {}
    fallback = report["fixed_rate_unqualified_capacity"] = {}
    skipped = report["fixed_rate_skipped"] = {}
    for route in routes:
        name = route["name"]
        baselines = []
        for engine in report["engines"]:
            samples = [row for row in report["samples"]
                       if row["route"] == name and row["engine"] == engine]
            capacity = [row["rps"] for row in samples if not row["invalid_reasons"]]
            if not capacity and override is None:
                # Keep the fixed-rate result labeled when capacity did not qualify.
                fallback.setdefault(name, []).append(engine)
                capacity = [row["rps"] for row in samples if clean(row)]
            baselines.append(capacity)
        if override is None and not all(baselines):
            skipped[name] = [engine for engine, samples in zip(report["engines"], baselines) if not samples]
            continue
        rates[name] = override or max(1, int(0.75 * min(map(statistics.median, baselines))))
    return rates


def benchmark(args, output, images, routes, key, token, report):
    remote = args.gateway_host
    network = f"kyorux-bench-{output.name.lower()}"
    with ExitStack() as stack:
        if remote:
            # Load and upstream use host networking and the gateway runs on the other host.
            network_name = "host"
            alias = []
            ssh(remote, f"mkdir -p /tmp/{network}")
            ssh(remote, f"cat > /tmp/{network}/kong.json", (output / "kong.json").read_text())
        else:
            network_name = network
            alias = ["--network-alias", "upstream"]
            docker("network", "create", "--internal", network)
            stack.callback(docker, "network", "rm", network, check=False)
        jwks_mount = (["-v", f"{BENCH / 'upstream-jwks.conf'}:/etc/nginx/bench.d/jwks.conf:ro"]
                      if args.extended else [])
        upstream = stack.enter_context(container(
            network + "-upstream", network_name, args.upstream_cpus, *alias,
            "-v", f"{BENCH / 'upstream.conf'}:/etc/nginx/nginx.conf:ro", "-v", f"{output}:/bench:ro",
            "--tmpfs", "/bench-logs", *jwks_mount, images["upstream"]["Id"],
        ))
        client = stack.enter_context(container(
            network + "-load", network_name, args.load_cpus, "-v", f"{output}:/bench:ro",
            "-v", f"{Path(args.release_dir) / 'kyorux-bench'}:/bin/kyorux-bench:ro",
            images["build"]["Id"], "sleep", "infinity",
        ))
        observer = None
        if args.check_host:
            observer = stack.enter_context(container(
                network + "-observe", network_name, args.load_cpus, "--pid", "host", "--cgroupns", "host",
                images["build"]["Id"], "sleep", "infinity",
            ))
            check_host(observer, output, "direct upstream")
        peers = {"load": client, "upstream": upstream}
        url = args.upstream_url
        wait_ready(client, url)
        direct = report["direct_upstream"] = probe_upstream(client, url, args, observer, peers)
        print(f"Direct upstream: {direct['rps']:.0f} RPS", flush=True)

        for mode_index, mode in enumerate(("capacity", "fixed")):
            rates = reference_rates(report, routes, args.rate) if mode == "fixed" else {}
            if rates and observer:
                check_host(observer, output, "direct upstream at fixed rate")
                rate = max(rates.values())
                report["direct_upstream_fixed"] = probe_upstream(client, url, args, observer, peers, rate)
            for round_number in range(1, args.runs + 1):
                engines = report["engines"]
                if args.baseline_bin or args.pgo_bin or args.kong_image:
                    # Rotate all participating builds through the first position.
                    offset = (round_number + mode_index - 1) % len(engines)
                    order = engines[offset:] + engines[:offset]
                else:
                    order = engines if (round_number + mode_index) % 2 else engines[::-1]
                for engine in order:
                    config = f"/tmp/{network}/kong.json" if remote else output / "kong.json"
                    flags = ["--no-healthcheck", "--ulimit", "nofile=4096:4096",
                             "-v", f"{config}:/bench/kong.json:ro"]
                    if remote:
                        flags.extend(["--add-host", f"upstream:{args.load_addr}"])
                    else:
                        flags.extend(["--network-alias", "gateway"])
                    if engine in ("oracle", "kong"):
                        env = {
                            "KONG_DATABASE": "off",
                            "KONG_DECLARATIVE_CONFIG": "/bench/kong.json",
                            "KONG_ROUTER_FLAVOR": "traditional_compatible",
                            "KONG_NGINX_MAIN_WORKER_PROCESSES": str(args.gateway_workers),
                            "KONG_PROXY_LISTEN": "0.0.0.0:8000 reuseport backlog=16384",
                            "KONG_PROXY_ACCESS_LOG": "off",
                            "KONG_ADMIN_LISTEN": "off",
                            "KONG_STATUS_LISTEN": "off",
                            "KONG_HEADERS": "off",
                        }
                        if engine == "oracle":
                            env["KONG_KYORUX_PLUGIN_DEFAULTS"] = "kyorux"
                        for name, value in env.items():
                            flags.extend(["-e", f"{name}={value}"])
                        flags.append(images[engine]["Id"])
                    else:
                        if remote:
                            binary = f"{args.gateway_release_dir}/kyorux"
                        elif engine == "baseline":
                            binary = args.baseline_bin
                        elif engine == "pgo":
                            binary = args.pgo_bin
                        else:
                            binary = Path(args.release_dir) / "kyorux"
                        if args.pgo_dir:
                            profile = f"{mode}-{round_number}"
                            flags.extend(["-v", f"{args.pgo_dir}:/profiles",
                                          "-e", f"LLVM_PROFILE_FILE=/profiles/{profile}-%m.profraw"])
                        flags.extend([
                            "-e", "RUST_LOG=warn", "-v", f"{binary}:/bin/kyorux:ro",
                            images["gateway"]["Id"], "/bin/kyorux", "serve",
                            "--config", "/bench/kong.json", "--listen", "0.0.0.0:8000",
                            "--threads", str(args.gateway_workers), "--plugin-defaults", "kyorux", "--headers", "off",
                        ])
                    with (
                        container(network + "-gateway", network_name, args.gateway_cpus, *flags,
                                  host=remote) as gw,
                        cpu_samples(gw, host=remote) if remote else nullcontext({}) as gateway_cpus,
                        sampler(observer, gw, peers, remote) as local_cpus,
                    ):
                        cpus = {**gateway_cpus, **local_cpus}
                        if args.extended:
                            sink_size = int(docker("exec", upstream, "stat", "-c", "%s",
                                                   SINK_LOG).stdout)
                        check_gateway(client, args.gateway_url, routes, key, token)
                        if args.extended:
                            wait_for_log(upstream, sink_size, engine)
                        for route in routes:
                            name = route["name"]
                            if mode == "fixed" and name not in rates:
                                continue
                            label = f"{mode} {round_number} {engine} /{name}"
                            if observer:
                                check_host(observer, output, label)
                            rate = rates.get(name)
                            sample = measure(client, cpus, route, args, rate, direct)
                            sample["gateway_mem_mib"], sample["gateway_rss_mib"] = gateway_memory(gw, remote)
                            sample = dict(
                                sample, engine=engine, route=name, mode=mode,
                                round=round_number, offered_rps=rate,
                            )
                            report["samples"].append(sample)
                            with (output / "samples.jsonl").open("a") as log:
                                log.write(json.dumps(sample) + "\n")
                            errors = sum(sample["errors"].values())
                            cpu = sample["gateway_cpu_pct"]
                            cpu = "n/a" if cpu is None else f"{cpu:.0f}%"
                            details = ""
                            if rate is not None:
                                lag = sample["p99_start_delay_ms"]
                                lag = "n/a" if lag is None else f"{lag:.2f} ms"
                                details = (f", {sample['started_in_window']:,}/{sample['offered']:,} "
                                           f"started in window, p99 start delay {lag}")
                            invalid = ", ".join(sample["invalid_reasons"])
                            if invalid:
                                invalid = f" (excluded: {invalid})"
                            print(f"{label}: {sample['rps']:.0f} RPS, "
                                  f"{cpu} CPU, {errors} errors{details}{invalid}", flush=True)
                        if args.pgo_dir:
                            # LLVM writes counters at process exit. The normal container
                            # cleanup forcibly removes the gateway and loses the profile.
                            docker("stop", "--signal", "SIGINT", "-t", "40", gw)
                            status = docker("inspect", "--format", "{{.State.ExitCode}}", gw).stdout.strip()
                            files = Path(args.pgo_dir).glob(f"{profile}-*.profraw")
                            if status != "0" or not any(path.stat().st_size for path in files):
                                raise RuntimeError(f"PGO collection failed for {profile} (gateway exit {status})")


def sampler(observer, gateway, peers, remote):
    """Sample the gateway through the observer, or only the load and upstream when it is remote."""
    if remote:
        return cpu_samples(observer, peers) if observer else nullcontext({})
    return cpu_samples(observer or gateway, {"gateway": gateway, **peers} if observer else None)


def probe_upstream(client, url, args, observer, peers, rate=None):
    load(client, url, args, args.warmup, rate=rate)
    sampler = cpu_samples(observer, peers) if observer else nullcontext({})
    with sampler as cpus:
        sample = load(client, url, args, args.seconds, rate=rate)
        for role, readings in cpus.items():
            sample[f"{role}_cpu_pct"] = cpu_percent(readings, sample["start_unix_us"], args.seconds)
    return sample


def summarize(report, routes):
    results = {}
    for name in routes:
        row = results[name] = {}
        for mode in ("capacity", "fixed"):
            row[mode] = {}
            for engine in report["engines"]:
                samples = [
                    sample for sample in report["samples"]
                    if (sample["route"], sample["mode"], sample["engine"]) == (name, mode, engine)
                    and not sample["invalid_reasons"]
                ]
                row[mode][engine] = {"valid_runs": len(samples)}
                for metric in ("rps", "p50_ms", "p95_ms", "p99_ms", "max_ms",
                               "gateway_cpu_pct", "gateway_rss_mib", "gateway_mem_mib"):
                    values = [sample.get(metric) for sample in samples]
                    values = [value for value in values if value is not None]
                    row[mode][engine][metric] = statistics.median(values) if values else None
        if not all(engine in row["capacity"] for engine in ENGINES):
            continue
        oracle, rust = (row["capacity"][engine]["rps"] for engine in ENGINES)
        row["capacity_ratio"] = rust / oracle if oracle and rust is not None else None
        row["capacity_target_met"] = (
            row["capacity_ratio"] >= 0.90 if row["capacity_ratio"] is not None else None
        )
        oracle, rust = (row["fixed"][engine]["p99_ms"] for engine in ENGINES)
        row["fixed_p99_ceiling_ms"] = limit = None if oracle is None else (
            oracle + 0.2 if oracle < 1 else oracle * 1.15
        )
        row["fixed_p99_target_met"] = rust <= limit if rust is not None and limit is not None else None
    return results


def markdown(report):
    def show(value, digits):
        return "n/a" if value is None else f"{value:.{digits}f}"

    def target(value):
        return "n/a" if value is None else ("met" if value else "missed")

    lines = [
        "# Local Kyorux benchmark", "",
        f"{report['host']}. Single-host results are indicative only.",
        "The milestone gate requires five valid runs on the specified two-host Graviton setup.", "",
        f"Gateway CPUs: {report.get('gateway_cpus', 'n/a')} "
        f"({report.get('gateway_workers', 1)} nginx workers / Rust threads).", "",
        "| Mode | Route | Engine | Valid runs | Median RPS | p50 ms | p95 ms | p99 ms | Max ms | CPU % | RSS MiB | Errors |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name, row in report["medians"].items():
        for mode in ("capacity", "fixed"):
            for engine, medians in row[mode].items():
                values = [show(medians["rps"], 0)] + [
                    show(medians[metric], 3) for metric in ("p50_ms", "p95_ms", "p99_ms", "max_ms")
                ] + [show(medians["gateway_cpu_pct"], 1), show(medians["gateway_rss_mib"], 1)]
                errors = sum(
                    sum(sample["errors"].values()) for sample in report["samples"]
                    if (sample["route"], sample["mode"], sample["engine"]) == (name, mode, engine)
                )
                lines.append(f"| {mode} | /{name} | {engine} | {medians['valid_runs']} | "
                             + " | ".join(values) + f" | {errors} |")
    lines.extend(["", "| Route | Fixed offered RPS | Rust/oracle capacity | 90% target | "
                  "Fixed p99 ceiling (ms) | p99 target |",
                  "|---|---:|---:|---|---:|---|"])
    for name, row in report["medians"].items():
        rate = next((sample["offered_rps"] for sample in report["samples"]
                     if sample["route"] == name and sample["mode"] == "fixed"), None)
        row = {"capacity_ratio": None, "capacity_target_met": None, "fixed_p99_ceiling_ms": None,
               "fixed_p99_target_met": None, **row}
        lines.append(f"| /{name} | {show(rate, 0)} | {show(row['capacity_ratio'], 3)} | "
                     f"{target(row['capacity_target_met'])} | {show(row['fixed_p99_ceiling_ms'], 3)} | "
                     f"{target(row['fixed_p99_target_met'])} |")
    for route, engines in report.get("fixed_rate_unqualified_capacity", {}).items():
        if route not in report.get("fixed_rate_skipped", {}):
            lines.append(f"\n/{route} fixed rate uses unqualified capacity for {', '.join(engines)}.")
    for route, engines in report.get("fixed_rate_skipped", {}).items():
        lines.append(f"\n/{route} fixed rate skipped because {', '.join(engines)} had no clean capacity samples.")
    invalid = [sample for sample in report["samples"] if sample["invalid_reasons"]]
    if invalid:
        lines.extend(["", "Excluded runs", ""])
        for sample in invalid:
            lines.append(f"- {sample['mode']} {sample['round']} {sample['engine']} /{sample['route']}"
                         f" ({', '.join(sample['invalid_reasons'])})")
    return "\n".join(lines) + "\n"


def main():
    args = arguments()
    names = ("kyorux-bench",) if args.gateway_host else ("kyorux", "kyorux-bench")
    binaries = {name: Path(args.release_dir) / name for name in names}
    engines = tuple(args.engines)
    if args.baseline_bin:
        binaries["baseline-kyorux"] = Path(args.baseline_bin)
        engines = ("oracle", "baseline", "rust")
    if args.pgo_bin:
        binaries["pgo-kyorux"] = Path(args.pgo_bin)
        engines += ("pgo",)
    if args.kong_image:
        engines += ("kong",)
    for binary in binaries.values():
        if not binary.is_file():
            raise RuntimeError(f"missing release binary {binary}. See bench/README.md.")
    images = {}
    remote = args.gateway_host
    for role, reference, host in (
        *((("oracle", args.oracle_image, remote),) if "oracle" in engines else ()),
        *((("kong", args.kong_image, remote),) if args.kong_image else ()),
        ("build", args.runtime_image, None), ("upstream", UPSTREAM_IMAGE, None),
        ("gateway", args.gateway_runtime_image if remote else args.runtime_image, remote),
    ):
        result = docker("image", "inspect", reference, check=False, host=host)
        if result.returncode:
            raise RuntimeError(f"Docker image {reference} is unavailable: {result.stderr.strip()}")
        image = json.loads(result.stdout)[0]
        images[role] = dict(reference=reference, Id=image["Id"], digests=image["RepoDigests"])
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    output = Path(args.output_dir) / timestamp
    output.mkdir(parents=True)
    routes, key, token = generate_config(output, args.extended)
    report = {
        "timestamp_utc": timestamp, "host": platform.platform(), "parameters": vars(args),
        "engines": engines,
        "images": images, "binaries_sha256": {
            name: hashlib.sha256(binary.read_bytes()).hexdigest() for name, binary in binaries.items()
        } | ({"kyorux": ssh(args.gateway_host, f"sha256sum {args.gateway_release_dir}/kyorux").split()[0]}
             if args.gateway_host else {}),
        "samples": [],
        "gateway_host": args.gateway_host, "gateway_cpus": args.gateway_cpus, "gateway_workers": args.gateway_workers,
    }
    try:
        benchmark(args, output, images, routes, key, token, report)
    finally:
        report["medians"] = summarize(report, [route["name"] for route in routes])
        (output / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
        (output / "summary.md").write_text(markdown(report))
        print(f"Results: {output}", flush=True)


if __name__ == "__main__":
    main()
