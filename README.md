<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/kyoruxhq/kyorux-gateway/main/docs/brand/png/kyorux-logo-dark-1024.png">
    <img src="https://raw.githubusercontent.com/kyoruxhq/kyorux-gateway/main/docs/brand/png/kyorux-logo-light-1024.png" alt="Kyorux API Gateway" width="620">
  </picture>
</p>

<p align="center">
  <strong>Your Kong Gateway OSS configuration on a Rust engine.</strong>
</p>

<p align="center">
  <a href="https://kyorux.com/articles/kong-gateway-oss-vs-kyorux-rust-benchmark/">
    <img src="https://kyorux.com/media/kyorux-rust-vs-kong.gif" width="800"
      alt="Kong OSS 3.9.5 and Kyorux 2.0 beta 5 run the same kong.yml on one CPU each. At 10,000 requests per second, Kong uses 96% CPU and 205 MiB, and Kyorux 38% and 47 MiB. At full speed, Kong serves 11,644 requests per second and Kyorux 36,178.">
  </a>
  <br>
  <sub>One short run with an API key and a rate limit on every request. The <a href="https://kyorux.com/articles/kong-gateway-oss-vs-kyorux-rust-benchmark/">full benchmark</a> has the method, the other routes and the limits.</sub>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-1.100-dea584" alt="Rust 1.100">
  <img src="https://img.shields.io/badge/Pingora-0.9-f38020" alt="Pingora 0.9">
  <img src="https://img.shields.io/badge/behaviour-Kong%20OSS%203.9.4-3f7d4e" alt="Based on Kong OSS 3.9.4 behaviour">
  <img src="https://img.shields.io/badge/status-beta-orange" alt="Beta">
  <img src="https://img.shields.io/badge/license-Apache%202.0-e63946" alt="Apache 2.0">
</p>

<p align="center">
  <a href="https://kyorux.com/lab/rust/">Kyorux LAB</a> ·
  <a href="#benchmarks">Benchmarks</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#compatibility">Compatibility</a>
</p>

# Kyorux 2.0

The engine of Kyorux 2.0, an API gateway built in Rust on
[Pingora](https://github.com/cloudflare/pingora). It targets configuration and
behaviour compatibility with Kong OSS 3.9.4 and Kyorux 1.0, using the
Kyorux 1.0.2 image as its reference for compatibility tests.

**Status: beta, not ready for production.** Use
[Kyorux 1.0 on Lua](https://github.com/kyoruxhq/kyorux-gateway) in production.

## Which Kyorux do I need?

Both read your Kong Gateway OSS 3.x configuration and share one image name.
**The tag selects the engine.**

| | Kyorux 1.0 | Kyorux 2.0 beta |
| --- | --- | --- |
| Use it for | **Production** | Staging and tests |
| Engine | Lua on nginx, like Kong OSS | Rust on Pingora |
| Image | `ghcr.io/kyoruxhq/kyorux-gateway:1.0.5` | `ghcr.io/kyoruxhq/kyorux-gateway:2.0.0-beta.7` |
| Source | [kyorux-gateway](https://github.com/kyoruxhq/kyorux-gateway) | This repository |
| Your Lua plugins | Yes | Through a [Lua sidecar](#lua-sidecar), or [ported](docs/plugins.md) |
| Custom nginx template | Yes | No |
| Memory with one worker | About 210 MiB | 30 to 46 MiB |

Not sure? Start with 1.0. You can test 2.0 later with the same configuration.

## Highlights

- **46/46 bundled plugins** implemented natively, including authentication,
  OIDC, rate limiting, transformations, logging, AI plugins, and ACME.
  The native serverless plugins execute Lua chunks in an embedded runtime.
- **Three router flavors** - `traditional_compatible` (default),
  `traditional`, and `expressions`.
- **Protocols** - HTTP/1.1, HTTP/2, gRPC and gRPC-Web, plus TCP, UDP and TLS
  stream proxying, including TLS passthrough.
- **Configuration** - Kong declarative YAML/JSON, `kong.conf` and `KONG_*`
  environment variables, with live declarative reloads and recovery snapshots.
- **Admin API** - DB-less configuration imports and PostgreSQL entity writes,
  Kyorux token authentication with `ro` and `rw` roles, and audit logging.
- **PostgreSQL and hybrid mode** - a database shared with Kyorux 1.0, schema
  migrations, and native control plane and data plane roles using v1 full sync.
- **Your own plugins** - one `.wasm` file for each plugin in a mounted folder,
  written in Rust, isolated and limited. See [plugins from a folder](docs/plugins.md).
- **Lua extensibility** - sandboxed LuaJIT for `pre-function`, `post-function`
  and supported custom vault modules, with optional Lua sidecar delegation
  for customer plugins.
- **Kubernetes** - Kong Ingress Controller 3.5.15 verified in DB-less mode,
  including Ingress, Gateway API HTTPRoute, plugins, TLS, TCP/UDP and updates.
  See the [guide](docs/kubernetes.md) and the [integration results](docs/kic.md).

## Benchmarks

One CPU, the same declarative file on all three, 28 December 2026. Median of
five 15-second rounds on an AWS `c7i.4xlarge`, with no failed requests.

| Requests per second at 100% CPU | Kong OSS 3.9.5 | Kyorux 1.0.3 (Lua) | 2.0.0-beta.5 (Rust) | Rust / Kong |
| --- | ---: | ---: | ---: | ---: |
| No plugins | 44,586 | 44,789 | 52,194 | 1.17x |
| `key-auth` | 33,460 | 33,315 | 43,539 | 1.30x |
| `key-auth` and `rate-limiting` | 13,437 | 14,089 | 39,929 | 2.97x |

At a fixed 10,077 requests per second on the last route:

| | Kong OSS 3.9.5 | Kyorux 1.0.3 (Lua) | 2.0.0-beta.5 (Rust) |
| --- | ---: | ---: | ---: |
| CPU | 91% | 83% | 34% |
| Memory | 199 MiB | 210 MiB | 46 MiB |
| p99 latency, with the wait in the client | 43.5 ms | 42.2 ms | 2.6 ms |

The [article](https://kyorux.com/articles/kong-gateway-oss-vs-kyorux-rust-benchmark/)
has the method and the limits. Repeat it with the [benchmark tools](bench/README.md).
The published image uses a [profile-guided build](bench/README.md#profile-guided-release-build),
and a plain `cargo build --release` is slower. Earlier results are in [bench/results](bench/results).

## Quick start

Run the Rust image with your existing Kong container settings:

```sh
docker run --rm -p 8000:8000 -p 8100:8100 \
  -e KONG_DATABASE=off \
  -e KONG_DECLARATIVE_CONFIG=/kong.yml \
  -e KONG_STATUS_LISTEN=0.0.0.0:8100 \
  -v "$PWD/kong.yml:/kong.yml:ro" \
  ghcr.io/kyoruxhq/kyorux-gateway:2.0.0-beta.7
```

In Compose or Helm, change the gateway image reference and keep your commands,
environment and mounts for supported settings. The image defaults to
`kong docker-start` and runs as UID and GID 1000. With a read-only root
filesystem, mount a writable volume at `KONG_PREFIX` (default
`/usr/local/kong`). See the [container migration guide](docs/migrate-from-kyorux-lua.md#container-images).

With the `kyorux` Rust binary on your PATH and an existing `kong.yml`:

```sh
kyorux config check --file kong.yml
kyorux serve --config kong.yml --listen 0.0.0.0:8000
```

The default plugin profile is `kyorux`. Use `--plugin-defaults kong` on both
commands if you need Kong plugin defaults.

To use a Kong node configuration file instead:

```sh
kyorux config check --conf kong.conf
kyorux serve -c kong.conf
```

Explicit CLI flags take precedence over `KONG_*` environment variables,
then file values and defaults. Send `SIGHUP` to reload a declarative file.
An invalid update leaves the last valid revision serving. Use `--state-dir`
to persist it for recovery after a restart. Node settings require a restart.

### Admin API and status

```sh
kyorux serve --config kong.yml --state-dir ./state \
  --admin-listen 127.0.0.1:8001 --status-listen 127.0.0.1:8100
curl -H 'Content-Type: application/yaml' --data-binary @kong.yml \
  'http://127.0.0.1:8001/config?check_hash=1'
curl http://127.0.0.1:8100/status/ready
```

The direct CLI defaults leave both control listeners off. Admin authentication
defaults to off, and the default exposure policy warns but permits unauthenticated
non-loopback access. Enable [Admin authentication](docs/compatibility.md#admin-access-control)
before exposing the Admin listener beyond loopback. The Status listener serves
status and metrics without Admin authentication. See the
[startup and reload spec](docs/specs/rust-engine.md#milestone-2-basics).

### PostgreSQL

Set `database = postgres` and the existing Kong `pg_*` settings in `kong.conf`.
Rust can share a migrated database with Kyorux 1.0 using the default workspace.
The migration CLI supports `bootstrap`, `up`, `finish`, `list`, `status` and
`reset`.

```sh
kyorux migrations list -c kong.conf
kyorux serve -c kong.conf
```

See [PostgreSQL support](docs/compatibility.md#postgresql) and
[database migrations](docs/compatibility.md#database-migrations) for schema,
upgrade and shared database details.

### Hybrid data plane

Connect to a Lua or Rust Kyorux control plane with v1 full sync enabled.
For shared mTLS, use the same PEM certificate and key on both nodes. The
certificate must cover `kong_clustering`.

```sh
kyorux serve --role data_plane --cluster-control-plane cp.example:8005 \
  --cluster-cert cluster.crt --cluster-cert-key cluster.key \
  --state-dir ./dp-state --status-listen 127.0.0.1:8100
```

For separate DP identities, add `--cluster-mtls pki --cluster-ca-cert ca.crt`
with the DP's own certificate and key. `--cluster-server-name` defaults to
the host in the CP address. These settings also accept their `KONG_*`
environment equivalents.

The proxy and readiness endpoint return 503 until a revision is available.
The DP keeps serving through CP outages and can recover a saved revision
from its private state directory after restart. A saved revision takes
precedence over an optional `--config` bootstrap file in this role.

### Hybrid control plane

Use `role = control_plane` and `database = postgres` in `kong.conf`, with a
migrated database, an enabled Admin listener, and an enabled cluster listener.
Configure shared or PKI mTLS and restrict the cluster listener to the cluster
network. Start with `kyorux serve -c kong.conf`. See the
[hybrid full-sync documentation](docs/compatibility.md#hybrid-full-sync)
for authentication, plugin checks and protocol limits.

### Your own plugins

Mount a folder with `.wasm` plugins and set `KONG_KYORUX_PLUGIN_DIR` to it. The
[plugin guide](docs/plugins.md) shows how to write one, or port one from Lua.

### Lua sidecar

For Lua plugins that you have not ported. A route cannot combine them with
folder plugins.

Run a private DB-less Kyorux instance with the same declarative config, router
flavor and plugin defaults. Enable the customer Lua plugins in that instance,
for example with `KONG_PLUGINS=bundled,customer-plugin`.

```sh
kyorux config check --file kong.yml --lua-sidecar 127.0.0.1:8002
kyorux serve --config kong.yml --lua-sidecar 127.0.0.1:8002
```

The check command lists delegated routes. The sidecar handles their entire
plugin chain and response headers. A connection failure returns 502. Update
both configurations together on reload. Configure the sidecar's `trusted_ips`
with the Rust peer's IP, `real_ip_header` with `X-Real-IP`, and leave
`real_ip_recursive` off. The listener must be reachable only from the Rust
engine. Earlier `X-Forwarded-For` entries can come from the client. See the
[sidecar spec](docs/specs/rust-engine.md#lua-sidecar-delegation).

## Compatibility

- **125/125 (100%)** oracle-valid declarative configurations accepted
  natively, out of 184 scanned. This measures DB-less validation and revision
  build acceptance. See the [coverage report](docs/compatibility-coverage.md).
- **288 shared compatibility cases** in [compat/cases](compat/cases), covering
  configuration, routing, plugins, protocols and the Admin API. The
  2.0.0-beta.7 image passes all of them on amd64 and arm64.
- [Compatibility notes](docs/compatibility.md) describe supported settings,
  omissions and differences from the Lua engine. Plugin availability is
  broader than full option-by-option parity.

### Compatibility corpus

Run the compatibility corpus against both engines using the
[corpus instructions](compat/README.md).

```sh
cargo run --locked -p kyorux-compat -- run --engines kyorux,rust --rust-bin target/debug/kyorux
```

## Documentation

- [Migrating from Kyorux 1.0 (Lua) to the Rust engine](docs/migrate-from-kyorux-lua.md)
- [Plugins from a folder](docs/plugins.md)
- [Configuration and behaviour compatibility](docs/compatibility.md)
- [Declarative configuration coverage](docs/compatibility-coverage.md)
- [Kubernetes](docs/kubernetes.md) and [Kong Ingress Controller results](docs/kic.md)
- [Benchmark harness and reproduction](bench/README.md)
- [Plugin porting guide](PORTING.md) and [source provenance](docs/provenance.tsv)
- [Rust engine specification](docs/specs/rust-engine.md)

## Development

Use the Rust 1.100.1 toolchain pinned in `rust-toolchain.toml` and Pingora 0.9.1
as pinned in `Cargo.toml`. Linux builds need CMake for zlib-ng and a C toolchain,
Make, Perl, curl, tar, patch and pkg-config for OpenSSL 3.5.10 LTS and PCRE2 10.50.

From the repository root, run this once per shell and again after changing the
native build script or OpenSSL patches. The script verifies both tarballs,
applies `ci/openssl/*.patch` in order and caches the static libraries in
`target/native`. Leave `PCRE2_SYS_STATIC` unset so that `pcre2-sys` uses
pkg-config to find the prepared library.

```sh
OPENSSL_DIR=$(ci/build-native.sh) && export OPENSSL_DIR OPENSSL_STATIC=1 OPENSSL_NO_VENDOR=1
export PKG_CONFIG_PATH="$OPENSSL_DIR/lib/pkgconfig" LIBPCRE2_8_STATIC=1
```

Install the guest target once with `rustup target add wasm32-unknown-unknown`.
The workspace test command builds the SDK test guests from source and finds
them through Cargo's artifact output, including when `CARGO_TARGET_DIR` is set.
CI installs the same target before running the workspace tests.

```sh
cargo build --locked -p kyorux
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

All changes go through pull requests with green CI.

## License

[Apache-2.0](LICENSE). See [NOTICE](NOTICE) for attributions.
