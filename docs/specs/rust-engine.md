# Rust engine: scope and PoC criteria

Status: draft, to be agreed by maintainers before milestone 1 closes.

## Goal

A complete Kyorux gateway in Rust (Pingora) that accepts Kong 3.9 / Kyorux
configuration and reproduces its observable behaviour. Bundled plugins are
ported to native Rust. The current Kyorux image (pinned by digest) is the
behaviour oracle; Kong 3.9.5 is a secondary reference.

## Milestone 1 (PoC) scope

- DB-less declarative config (`_format_version: "3.0"`): services, routes,
  consumers, plugins, key-auth credentials.
- HTTP/1.1 proxying to a single upstream per service, with timeouts.
- Router flavor `traditional_compatible` on top of `atc-router`: hosts,
  methods, paths (prefix and regex), priorities, `strip_path`,
  `preserve_host`, service path.
- Plugins: `key-auth`, `rate-limiting` (policy `local`),
  `request-termination`.
- `kyorux config check --file kong.yml` and `kyorux serve --config kong.yml`.
- Unsupported entities, fields or plugins are rejected at load time with an
  error naming the offending item. Never silently ignored.

Out of scope for milestone 1: Admin API, PostgreSQL, hybrid mode, TLS,
`expressions` and `traditional` router flavors, and in-process Lua plugins.
See [Lua sidecar delegation](#lua-sidecar-delegation) for the opt-in path.

## Additional HTTP routers

`serve` and `config check` accept `--router-flavor` or `KONG_ROUTER_FLAVOR`,
defaulting to `traditional_compatible`. The `expressions` flavor supports
explicit ATC expressions, priority, and translation of field-based routes.
The `traditional` flavor ports the legacy HTTP category and candidate
selection and supports both path handling versions. See
[HTTP routers](../compatibility.md#http-routers) for supported fields and the
traditional regex dialect.

All three flavors accept declarative formats `"1.1"`, `"2.1"` and `"3.0"`.
Legacy prefix normalization and implicit regex migration run before the
selected router validates the route.

## Compatibility corpus

YAML cases (config + requests + expected response + what the upstream
received) under `compat/cases/`, executed by `tools/kyorux-compat` against
both engines. A case is valid only after it passes against the oracle image.

## Go/no-go at the end of milestone 1

- At least 40 mandatory corpus cases green on both engines, including the
  `key-auth` then `rate-limiting` chain, `429`, configuration errors and
  upstream verification.
- `kyorux/test/kong.yml` from kyorux-gateway loads and serves unchanged.
- Benchmark on the same Graviton host (two-host setup): Rust reaches at least
  90 % of Kyorux sustainable RPS and p99 at most 1.15x Kyorux at fixed rate
  (0.2 ms absolute margin for sub-millisecond p99), five valid runs.

## Milestone 2 basics

The gateway builds a complete revision before publishing it. Every request
holds its starting revision through routing, upstream selection and plugin
phases. Shared dictionaries and the DNS cache span revisions. SIGHUP reads
`--config` again, and a read, parse or build error leaves the active revision
in service.

With `--state-dir`, the gateway saves `last-revision.json` with the original
configuration and its hash in one atomic rename. The snapshot can contain
credentials and is written with owner-only permissions. Use a separate state
directory per gateway process. Startup prefers a valid primary file and logs a
warning when it falls back to the saved revision. An Admin-managed node without
a primary file can also restore its saved revision. If neither source is usable,
`serve` exits unless an admin or status listener is enabled. With either
listener enabled it starts unready, and the proxy returns 503 until a valid
revision is activated. A persistence error is logged after activation. The
new revision keeps serving, and the saved revision may lag behind it.

- `--admin-listen IP:PORT` enables an Admin listener subject to
  [Kyorux Admin access control](../compatibility.md#admin-access-control).
  `POST /config` accepts raw UTF-8 YAML or JSON. URL-encoded and JSON envelopes
  accept a serialized document in the `config` string. HTTP/1.x multipart
  uploads accept the same document in a `config` field or file part. The
  filename and part media type do not affect parsing. A valid multipart
  boundary on HTTP/2 results in Kyorux 1.0.2's 500 response. The default request body
  limit is 10 MiB. When authentication is off, all Admin routes validate the
  request host and writes with an `Origin` header require a same-origin
  match. See the [Admin access settings](../compatibility.md#admin-access-control)
  for form uploads and custom hostnames.
- An activated POST returns 201 with imported entities grouped by collection
  and ID. Invalid configs return 400 with Kong's `code`, `name`, `message` and
  `fields` envelope. With `flatten_errors=1`, errors associated with submitted
  entities move into `flattened_errors` with their IDs, names, and tags when
  present. A competing reload can return 429 with `Retry-After`.
- With `check_hash=1`, a byte-identical serialized upload with the active raw
  document checksum returns 304 with an empty body. The option applies to raw
  uploads and decoded `config` strings. A declarative object submitted as
  `application/json` is validated on each POST. Use a POST without
  `check_hash` to retry persistence if a prior activation succeeded but its
  save failed. POSTs leave the primary file untouched. `GET /config` returns
  the active declarative export as a YAML string in a JSON `config` property.
- The Admin and Status listeners serve `GET /status` with node counters and
  the active `configuration_hash`. An unconfigured or empty DB-less
  traditional node reports 32 zeroes. `GET /status/ready` on the Status
  listener returns 503 while that node waits for a nonempty configuration.
  See [the KIC check](../kic.md) for controller discovery and reconciliation.

`arc-swap` provides atomic publication and owned request snapshots without
a reader lock. `md5` implements Kong's document hash for change detection,
with no authentication role. Readiness follows
`kong/status/ready.lua`, and the API follows `kong/api/routes/config.lua`
at `8721e38d9`. Kyorux PR #249 (`9b7d95c2f`) preserves active state when a
candidate import fails. PR #250 (`7f5cb1f1b`) uses the live revision for hash
short-circuiting. Rust publishes directly to request workers via the
atomic swap.

## PostgreSQL traditional nodes

Phase 3 reads a Kyorux 1.0 database using the Lua node's migrated schema.
A background reader takes repeatable-read snapshots, validates them through
the declarative model and publishes complete revisions through the existing
atomic swap. Configuration changes arrive from Lua's cache and balancer
events. Database probes and rebuilds run outside proxy request handling.
The [PostgreSQL compatibility notes](../compatibility.md#postgresql) cover
connection options, the default workspace, expiration and Admin behavior.

The test in `tools/postgres-test.py` starts PostgreSQL 16, bootstraps it
with Rust over verified TLS, and exercises both gateways against that schema.
Run it after building the gateway.

Phase 4 adds transactional Admin writes for entities the PostgreSQL reader
supports. An authorized Rust Admin request builds the candidate revision
from the primary transaction, commits it with Kong's cluster notifications
and publishes it locally. The integration harness compares error envelopes
and tests both directions of proxy convergence, KyUI-style CRUD with
actor audit, key-auth encryption interoperability and, with a decK binary,
sync and diff against Rust and the oracle.

The migration CLI installs the complete Kyorux 1.0 PostgreSQL schema,
including the indexed migrations for enabled bundled plugins. It preserves
Kong's `schema_meta` and shared `locks` table. The acceptance test compares
normalized PostgreSQL 16 schema dumps and migration metadata for bootstrap
and upgrades from Kong 3.8.0 and 3.9.4. It also checks lock contention and
cross-engine migration commands. See [database migrations](../compatibility.md#database-migrations).

## Hybrid data plane

`serve --role data_plane` starts one background client per process. The
default control plane address is `127.0.0.1:8005`. Shared mTLS verifies
`kong_clustering` and pins the exact shared leaf. PKI verifies the chain
against the supplied cluster CA or the node's Lua trust roots and checks
the configured name or CP host. Both modes require PEM files and an
unencrypted private key. The cluster trust store is separate from upstream
TLS. Restart to replace key material.

The client connects to `wss://HOST:PORT/v1/outlet` with a per-process UUID,
hostname and Kong version 3.9.4. The binary JSON `basic_info` lists the
native factories with their handler versions. With `--lua-sidecar`, it also
lists names from `plugins` that have no factory. It omits their `version` field.
Each binary `reconfigure` is one gzip member containing a JSON envelope.
The WebSocket message limit is 16 MiB. The inflated limit is 64 MiB.
The authenticated CP supplies a 32-digit hexadecimal `config_hash`.
Component hashes are optional and checked for format and consistency of
`hashes.config` with the overall hash.
Rust rebuilds the full revision and skips a repeat of the active hash.
Legacy messages without `config_hash` are rejected.

A single writer builds revisions off the network loop. During a slow build
only the latest queued full snapshot is needed. The same atomic publication,
plugin tasks and owner-only state file as local reloads apply. The snapshot
binds the CP hash and normalized document in a local checksum. Status and
pings use the CP hash for pushed revisions, the document hash for a local
seed, and null (status) or 32 zeroes (ping) before activation. A saved
revision wins over the seed. Disconnects leave readiness unchanged.

The DP sends a WebSocket ping on connection, after an update and every 30
seconds while idle. After 45 seconds without CP traffic it reconnects.
Connect and write operations have a five-second timeout. Retries back off
from one to ten seconds. An invalid update leaves the last hash and
revision active. Check the [compatibility notes](../compatibility.md#hybrid-full-sync)
before interpreting CP sync status. Incremental RPC, Konnect error
reporting and certificate hot rotation are outside v1 scope. The DP
supports HTTP and HTTPS CONNECT proxies for the control-plane connection.

Run `python3 tools/hybrid-test.py target/container/debug/kyorux` from the
repository root with Docker, OpenSSL and a built binary. The test bootstraps
PostgreSQL 16, starts Kyorux 1.0.2, checks real Admin API updates,
upstream TLS and CA rotation, incompatibility, heartbeats, reconnect and
offline restart, then verifies PKI with independent certificates and a
negative name check. Set `KYORUX_TEST_CP_IMAGE` to a local Rust gateway
image to repeat the workflow with a Rust control plane. The harness uses
ephemeral ports and a private Docker network.

The reference is `kong/clustering/{data_plane,control_plane,utils,tls,config_helper}.lua`
and `kong/clustering/compat/init.lua` at `8721e38d9`. The client uses
`tokio-tungstenite` for the HTTP upgrade, WebSocket framing, masking and
control frames over the existing Tokio OpenSSL transport. The existing
`flate2` dependency handles gzip.

## Lua sidecar delegation

`serve --lua-sidecar HOST:PORT` enables delegation for enabled HTTP-subsystem
plugins with no native factory. A route is delegated if an unsupported plugin
matches its route and service scope. Global plugins apply to every route.
Consumer-scoped plugins apply conservatively to every route within their
route and service constraints because authentication occurs after routing.
Native plugin schemas and the Rust declarative config restrictions still
apply. Without the option, enabled unsupported plugins are rejected.
`config check --lua-sidecar HOST:PORT` lists the routes by name or ID without
contacting the sidecar.

After routing, the proxy forwards delegated requests over HTTP/1.1 using
their original method, raw target, Host, end-to-end headers and body. Rust
removes client identity assertions before routing on both paths. It
appends the TCP peer address to `X-Forwarded-For`, sets
`X-Forwarded-Proto`, `X-Forwarded-Host`, `X-Forwarded-Port`,
`X-Forwarded-Path` and `X-Real-IP`. It clears the client-supplied
`X-Forwarded-Prefix` so Kyorux computes it when it routes the request and
removes underscore aliases of these forwarding headers. The
sidecar owns every plugin phase and its response headers. A sidecar failure
before the response starts returns a Kong-style 502. The debug log records
`lua_sidecar=true` on delegation. Rust skips the Prometheus plugin samples
for those requests. Connection and ingress counters remain per process.
Each delegated request uses a fresh connection. This avoids stale sockets
when the Lua gateway reloads. Each connection attempt has a 2-second limit
including DNS, with at most one retry. A POST is not retried once it was
sent. Service read and write timeouts still apply.

In traditional mode, both gateways can use the same PostgreSQL database.
There is no second configuration to keep in sync. In DB-less mode, keep both configurations
in sync at startup, on SIGHUP and after Admin API updates. A hybrid push
configures only the Rust data plane.

Run the Lua gateway on a private listener.
Set its `trusted_ips` to the Rust source address and `real_ip_header` to
`X-Real-IP`. Leave `real_ip_recursive` off. Only the Rust engine should be
able to reach the sidecar proxy listener. The incoming portion of
`X-Forwarded-For` remains client-controlled. If routes match the listener
port, use the sidecar's `port_maps` to map the Rust listen port to the
sidecar listen port, for example `8000:8002`.
Rust does not distribute config or check sidecar readiness during builds.

The forwarding rules use `kong/runloop/handler.lua`,
`kong/templates/nginx_kong.lua`, and
`spec/02-integration/05-proxy/03-upstream_headers_spec.lua` at `cda855a6c`.

## HTTPS upstreams

HTTP routes can proxy to HTTPS services. The outgoing Host supplies the TLS
name without its port, and IP literals omit SNI. Verification defaults to off.
When a service enables it, the proxy verifies the certificate and name against
the configured CA list or the [system CA bundle](../compatibility.md#system-ca-discovery).
`tls_verify_depth` optionally limits the number of intermediates to a value
from 0 to 64. Service, Upstream and node client certificate precedence and
revision-scoped connection reuse follow the [upstream TLS notes](../compatibility.md#upstream-tls).

## HTTPS proxy listener

`proxy_listen` in `kong.conf` and `KONG_PROXY_LISTEN` select HTTP proxy
listeners. The `ssl` flag defaults to TLS 1.2 and 1.3 with Kyorux's intermediate
cipher policy. The `http2` flag enables HTTP/2 on that address, including
cleartext prior knowledge. `--listen` and `--listen-ssl` replace the
cleartext and TLS listener groups respectively.
Declarative certificate and SNI entities are validated with the configuration
and bound to its revision. New handshakes select from the active revision.
See [configuration compatibility](../compatibility.md) for lookup precedence,
reload behavior and limitations.

## gRPC proxy

The HTTP proxy streams native `grpc` and `grpcs` RPCs and response trailers.
The `grpc-gateway` and `grpc-web` plugins translate requests on HTTP
routes. See [gRPC compatibility](../compatibility.md#grpc) for the Kong
route, service and plugin settings.

## Stream proxy

Kong stream listeners declared with `stream_listen` in `kong.conf`,
`KONG_STREAM_LISTEN`, or `--stream-listen` proxy TCP, TLS and UDP
connections. The stream
listener uses the selected Kong router flavor and the same declarative
revision, DNS cache, balancers, plugins and certificate store as the HTTP
proxy. See [stream compatibility](../compatibility.md#stream-listeners-and-routes)
for the supported Kong options and transport behavior.
The Admin root reports the effective stream listeners and transport flags
for [KIC Gateway API discovery](../kic.md).

## HTTP tracing

The native `opentelemetry` and `zipkin` plugins propagate W3C, B3, B3 single,
Jaeger, OpenTracing, AWS X-Ray, GCP and Datadog context. OpenTelemetry sends
OTLP/HTTP protobuf spans and Zipkin sends JSON v2 spans through revision-scoped
batch queues. Configure instrumentation and sampling with the Kong
environment variables described in [HTTP tracing](../../PORTING.md#http-tracing).
A revision without a tracing plugin does not allocate request trace state or
collect tracing timestamps. Propagation and exporter structure are checked
against Kyorux 1.0.2.

## Pinned dependencies

Add these to `[workspace.dependencies]` when the first crate uses them:

- `atc-router = { git = "https://github.com/Kong/atc-router", rev = "ffd11db657115769bf94f0c4f915f98300bc26b6", default-features = false }`
  (same commit as Kyorux `.requirements` `ATC_ROUTER`; its manifest says 1.6.1,
  `default-features = false` disables the C FFI layer).
- `pingora`, `pingora-core`, `pingora-proxy` pinned to `=0.9.1`.
