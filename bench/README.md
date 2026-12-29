# Local Kyorux benchmark

The harness compares the local Kyorux oracle image
`ghcr.io/kyoruxhq/kyorux-gateway:1.0.2` in DB-less mode with a release
`kyorux serve`. It uses Docker, Bash and Python 3 from the host, plus a
local glibc runtime image with Bash and curl and the local
`nginx:1.27-alpine` image. Docker needs cgroup v2 for the gateway CPU
measurement.

Follow the [OpenSSL setup](../README.md#development), then build and run
from the worktree root.

```bash
cargo build --release --locked -p kyorux -p kyorux-bench
bash bench/run.sh --runtime-image node:26 --runs 3 --seconds 6 --warmup 2
```

The runner defaults to `kyorux-rust-build:local` for the runtime image
and `target/release` for the binaries. Use `--release-dir` to select an
alternate build directory. To compare a Rust change against both its previous
build and the oracle, save the previous `kyorux` binary and pass it with
`--baseline-bin`. Each round then runs all three gateways with the same
configuration and CPU set. The runner rotates their order and calibrates one
fixed rate per route from the lowest capacity among all three engines.
`--kong-image` adds a Kong Gateway image to every round, with the same
settings and configuration, and `--oracle-image` selects another Kyorux on Lua.
Use `--check-host` on a dedicated Linux host
to record `uptime` and `top` before each sample and wait for Cargo or rustc
processes to finish. It also measures load and upstream cgroup CPU during
each sample, and runs an extra direct-upstream probe at the highest fixed
rate to help interpret client scheduling delay. This option needs
`uptime`, `top` and `pgrep` in the runtime image and access to the Docker
host's PID and cgroup namespaces.

By default the harness runs five 20-second samples per mode, scenario and
engine, with a 3-second warmup before each sample. Both modes use three Tokio
load threads by default. Capacity uses 64 persistent HTTP/1.1 connections
(`--connections`), and fixed rate uses 256 (`--fixed-connections`).
The gateways take turns on logical CPU 2. Load runs on CPUs 4-7, and the static
nginx upstream runs on CPUs 8-9. Set `--gateway-cpu` (or `--gateway-cpus 0-3` for several CPUs: one nginx worker
and one Rust thread per CPU), `--load-cpus` and
`--upstream-cpus` for your Docker host's topology. Keep the gateway's SMT
siblings idle. Both gateways take turns in containers with the same cpuset,
network path and per-worker proxy listener. Gateway container health checks
are disabled during measurements. The benchmark publishes no ports.

## Scenarios

Both engines load the same declarative JSON generated from [kong.json](kong.json).
The generator adds 200 consumers and writes their credentials for the client.
Authenticated requests cycle through those credentials in the `apikey` header.
Both engines use Kyorux plugin defaults, the traditional-compatible router
and disabled gateway diagnostic headers. The harness checks that every route
returns the static body, authenticated routes return 401 without credentials,
and `/full` returns the configured quota header.

| Route | Plugins |
|---|---|
| `/open` | None |
| `/key` | `key-auth` |
| `/full` | `key-auth` then `rate-limiting`, local policy with 1,000,000 requests per second |

The `/full` quota keeps normal runs on the rate limiter's successful request
path. The workload covers warm cache, small GET responses and HTTP/1.1.

Use `--extended` to include two more routes and generate disposable credentials
with OpenSSL.

| Route | Plugins and workload |
|---|---|
| `/oidc` | `kyorux-oidc` validates an RS256 bearer token against a JWKS served over local HTTPS. Each request verifies the signature with a warm key cache and the verified-token cache disabled. |
| `/transform` | `request-transformer` and `response-transformer` add headers, `correlation-id` adds a request ID, and `http-log` batches logs to an nginx sink. The readiness check verifies the headers and one delivered batch. |

The baseline workload comes from `kyorux/perf/kong.yml`, `kyorux/perf/run.sh`,
`kyorux/perf/README.md` and the scripts in `kyorux/perf/wrk/` at
`cda855a6c595521c26e5268d158e4ad72c04afab` in `kyorux-gateway`.
That checkout has no `kyorux/perf/aws/README.md`. The auth and local-quota probes
follow `kong/plugins/key-auth/handler.lua`,
`kong/plugins/rate-limiting/handler.lua`,
`spec/03-plugins/09-key-auth/02-access_spec.lua` and
`spec/03-plugins/23-rate-limiting/04-access_spec.lua` at the same SHA.

## Measurement and reports

- **Capacity.** Each connection sends its next request after reading the
  previous response. RPS counts successful responses completed in the
  measurement window. A sample is valid at zero HTTP and transport errors,
  at least 90% gateway CPU usage averaged between cgroup readings inside the
  measurement window, and throughput below the clean direct-upstream baseline.
- **Fixed rate.** Each route targets 75% of the lower median valid capacity,
  or the common rate set with `--rate`. If an engine has zero valid capacity
  samples, the runner flags any rate calibrated from its error-free samples
  as using unqualified capacity. The runner skips fixed-rate measurements
  for a route if any engine has no clean capacity sample to calibrate
  from and no override was supplied. Each connection owns
  interleaved arrivals on the same absolute timeline. If a connection is busy,
  its arrivals wait and latency still starts at the intended arrival, including
  timer wakeup and queueing. Connections drain pending arrivals after the
  measurement window. Each arrival has two seconds from its intended time to
  complete. Arrivals expired before a connection can start them count as drops.
  Fixed RPS counts successful responses for scheduled arrivals, including
  completions during the drain, divided by the measurement window. A round
  is valid when every scheduled request returns HTTP 200 within its budget.
- **Comparison.** Engine order alternates by round, or rotates with a baseline
  build. The report compares medians across valid samples. Rust's capacity
  target is 90% of the oracle's RPS. At fixed rate, the p99 ceiling is 1.15
  times the oracle p99, or oracle p99 plus 0.2 ms when the oracle is below 1 ms.

Each invocation writes `summary.md`, `summary.json`, incremental
`samples.jsonl` and the generated inputs under `bench/results/<UTC timestamp>/`.
Use `--output-dir` to change the parent directory. JSON includes each run's RPS, p50,
p95, p99, maximum latency, HTTP and transport errors, timeouts, drops, and
gateway CPU and RSS. RSS sums the resident memory of the gateway processes
immediately after the sample, counting shared pages in each process.
Fixed-rate results include the scheduled count, starts and
successful completions inside the measurement window, and p99 and maximum
delay from intended arrival to submission to the HTTP client. Tokio's
millisecond timer granularity contributes to this delay. JSON also records
image IDs and registry digests where available, binary hashes, the
direct-upstream probe and run parameters. The runner resolves the oracle tag to
an immutable local image ID before launching any round.

The [22 December 2026 request path report](results/2026-12-22-request-path.md)
has the current five-route comparison. The
[21 December 2026 optimisation report](results/2026-12-21-optimisation.md)
compares the previous release, fat LTO and a profile-guided build with
Kyorux 1.0.0 on all five routes. Earlier results cover the
[two-host tests](results/2026-12-20-two-host.md),
[18 December capacity investigation](results/2026-12-18.md) and
[13 December engine comparison](results/2026-12-13.md).

`wrk-local:latest` was available locally. Its closed-loop client lacks a fixed
rate option, so the harness uses one Hyper HTTP/1.1 client for both modes.
This reuses workspace dependencies. Hyper's existing `client` feature adds
its transitive `want` and `try-lock` packages to the lockfile. The runner
generates JSON with the Python standard library.

Single-host results are specific to their test setup. To evaluate the milestone
gate in [rust-engine.md](../docs/specs/rust-engine.md), run the pinned oracle and Rust
sequentially on the same Graviton gateway host and place load and upstream on
the second host. Use the same config and rate per scenario and collect five
valid runs per engine and mode. The `kyorux-bench` binary accepts remote HTTP
URLs and the generated credentials, while `run.sh` handles local orchestration.

## Profile-guided release build

The local harness can train an instrumented Rust gateway on all five
routes. Use a matching `llvm-profdata` (`rustup component add llvm-tools-preview`)
and `cargo-pgo` 0.3.0 (`cargo install cargo-pgo --version 0.3.0 --locked`).
These tools are only needed for training. The commands below use the
21 December host's CPU layout and runtime image. Adjust them for your
machine. Specifying the host target explicitly keeps instrumentation out
of build scripts.

```bash
set -eu
host=$(rustc -vV | sed -n 's/^host: //p')
cargo build --locked --release -p kyorux-bench
profiles=$(mktemp -d -p "$PWD/target")
bin="$PWD/target/$host/release"
cargo pgo build --keep-profiles --profiles-dir "$profiles" -- --locked -p kyorux --target "$host"
cp target/release/kyorux-bench "$bin/"
taskset -c 4,5 python3 bench/run.py --engines rust --pgo-dir "$profiles" --release-dir "$bin" \
  --runtime-image kyorux-perf-runtime:local --extended --gateway-cpus 0 \
  --load-cpus 4,5,12,13 --upstream-cpus 6,7 --load-threads 4 \
  --connections 128 --runs 1 --warmup 1 --seconds 3
cargo pgo optimize --profiles-dir "$profiles" -- --locked -p kyorux --target "$host"
```

Use an empty profile directory for each build. The harness mounts it
writable only in the instrumented gateway container, stops the gateway
with SIGINT after each round, and checks for a clean exit and a nonempty
profile. Treat the training run as workload generation. Measure the final
`$bin/kyorux` with `--release-dir "$bin"` and omit `--pgo-dir`. To compare
against the normal release, build that first and pass `--pgo-bin "$bin/kyorux"`
with the default release directory. This adds a `pgo` row, rotates engine
order and includes PGO in the common fixed-rate calibration. It can also
be combined with `--baseline-bin` to measure all four builds in one run.
Check the optimized binary against the compatibility corpus before packaging it.
The normal release build and the image workflow continue to work without
training. Repeat training after code, toolchain or target changes.

## Folder plugins

`bench/wasm-plugins.py` runs the real gateway with `KONG_KYORUX_PLUGIN_DIR`.
Every sample starts a new gateway, checks the responses, including the
rejected ones, warms up and measures. The order reverses in even rounds.

| Variant | Compared with | What it measures |
| --- | --- | --- |
| `open` | | No plugin and no folder |
| `unused` | `open` | A folder with a plugin that no route uses |
| `folder` | `native` | `header-auth` as a file and built into the gateway |
| `chain-folder` | `chain-native` | The same after `key-auth` |
| `request-1k`, `request-64k` | | `header-auth` with a request body it does not read |
| `response-1k`, `response-64k` | | A plugin that rewrites the response body |
| `http-auth` | | A plugin that asks a local HTTP service |
| `current-*` | `baseline-*` | `/open`, `/key` and `/full` on this and an earlier gateway |

The native twin of `header-auth` exists only with the `bench-header-auth`
feature. Release images never have it.

```bash
cargo build --locked --release -p kyorux -p kyorux-bench
cp target/release/kyorux target/kyorux-current
cargo build --locked --release -p kyorux -p kyorux-plugins --features kyorux-plugins/bench-header-auth
cp target/release/kyorux target/kyorux-twin
cargo build --locked --manifest-path sdk/Cargo.toml --target-dir target/sdk -p kyorux-plugin-cli
for plugin in header-auth http-auth rewrite-body; do
  (cd "sdk/examples/$plugin" && ../../../target/sdk/debug/kyorux-plugin build)
done
bench/wasm-plugins.py --binary target/kyorux-current --bench-bin target/kyorux-twin \
  --client target/release/kyorux-bench --baseline-bin /path/to/earlier/kyorux
```

The default is five rounds of 60 seconds with 64 connections, the gateway on
CPU 2, load on 4-7 and the upstream on 8-9. Leave the sibling of the gateway
CPU idle. `--gateway-cpus 0-3` measures four CPUs, `--variants` selects
some of them. `--runtime-image` names an image whose glibc fits the binaries. The
results go to `bench/results/<time>/summary.{json,md}` with every round, the
medians, and the memory when idle and after the load.

## Traditional PostgreSQL soak

On a Linux host with local Docker, Python 3, taskset, PostgreSQL 16 Alpine
and the nginx image above, build the release binaries and run from the root.

```bash
cargo build --locked --release -p kyorux -p kyorux-bench
bench/soak
```

The default is eight measured hours. Use `--minutes 360` for six hours or
`--minutes 10` to smoke test the first nginx restart and burst. The gateway
uses four workers on CPUs 0-3. The two-thread load client, harness, nginx
and PostgreSQL share CPUs 4-5. The containers use a private bridge. The
native gateway uses loopback listeners and the repository's
`migrations bootstrap` on an empty database. The harness imports the three
base routes and 200 consumers via the Admin API and checks the responses,
auth challenges and local quota before calibration.

The client cycles equally across the paths on persistent connections.
Three 15-second closed-loop runs with 64 connections set an upper bound
from their median throughput. Starting there, 15-second fixed-rate trials
step down by five percentage points until all requests succeed with p99
below 50 ms. This measures sustainable throughput of the whole setup.
Fixed-rate trials and the soak use 256 connections. The client schedules
60% of that rate, then 100% in the last minute of each ten-minute cycle.
Connections stay open across rate and sample boundaries. Each worker
hands off one interval at a time through a bounded channel.

The harness prints its directory under `target/soak-*`. It saves the binary
hashes and all calibration trials in `calibration.json`, with one row per
30 seconds in `samples.jsonl`. Each row includes the following measurements.

- Load percentiles from scheduled arrival to complete HTTP 200 response.
  HTTP errors count all other statuses. `non_2xx` is a subset. Transport
  failures, timeouts and expired arrivals have separate counts.
- RSS and anonymous RSS in KiB, descriptors, threads and established TCP
  sockets owned by the gateway PID, sampled at second 27 via procfs.
  Live mimalloc heap usage is unavailable. The Linux brk region omits
  allocator mappings.
- Admin PATCH latency and elapsed time from starting that write until
  the proxy returns a unique request-termination body. Once per minute
  `crud_ms` also records 15 write latencies for creating, updating and
  deleting a service, route, consumer, key and key-auth plugin. Probes
  check the rotated key, previous key rejection and route deletion.
- Every 15 minutes nginx restarts. Once an hour PostgreSQL restarts.
  Recovery runs from issuing the Docker command to a correct proxied
  response or a new successful Admin write observed at the proxy.
  The harness logs recovery retries and fails after collection if recovery
  exceeds five seconds or any load error falls outside that interval.
  It checks the first and last failure timestamps in each sample.
  Unexpected control or probe failures abort the run.

For a long run, compare the hour-one endpoint RSS to the final RSS
(<5% growth). Check hourly median descriptor counts alongside established
sockets, non-connection descriptors and thread ranges. Compare hourly
medians of sample p99 at steady load against hour one (<20% drift).
Report burst and restart windows separately to show transient effects.
Check propagation medians and tails for sustained increases.
