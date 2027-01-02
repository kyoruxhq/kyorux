# Porting Kong Lua plugins to Rust

This is the equivalence table between the Kong PDK / OpenResty APIs used by
Lua plugins and the `kyorux-pdk` crate. It grows with every ported plugin:
add the calls you needed, never speculative ones.

## Customer Lua plugins

A customer plugin without a native factory can run in a Lua Kyorux
sidecar via `kyorux serve --lua-sidecar HOST:PORT`. Rust routes the request,
then sends it to the sidecar to run the entire chain. This preserves the
interaction between authentication and consumer-scoped plugins. Use
`kyorux config check --file kong.yml --lua-sidecar HOST:PORT` to see which
routes will take this path. Install the plugin in the sidecar and validate
its schema there.

In traditional mode, the Rust engine and Lua gateway can share one PostgreSQL
database. There is no second configuration to keep in sync. In DB-less mode, give both gateways the same
configuration. See [forwarding and trust settings](docs/specs/rust-engine.md#lua-sidecar-delegation).

## Hybrid plugin checks

Register native factories in the registry used by `revision::plugin_factories`.
The v1 handshake advertises each factory's `name()` and `version()`. Use
the version from the corresponding Lua handler. With `--lua-sidecar`, the DP
also advertises names in its `plugins` setting that have no factory. It
omits the `version` field for those names.

The CP checks that configured plugins are present. It compares versions
only when both sides provide one. Major versions must match. The DP minor
version must be no newer than the CP's. The CP may also rewrite fields
for older gateway versions.
Test the full CP export with defaults, nulls and flattened UUID references.
A matching version alone cannot establish that every option is supported.

The DP validates each push and delegates matching routes. The push does
not configure the sidecar. See
`kong/clustering/init.lua`, `kong/clustering/compat/init.lua` and
`spec/02-integration/09-hybrid_mode/{01-sync,09-config-compat}_spec.lua` at `8721e38d9`.

## Hybrid control plane

`crates/kyorux-proxy/src/hybrid/control_plane.rs` accepts the v1 outlet
over Tokio OpenSSL and tokio-tungstenite. The plugin inventory comes
from the same factory registry as the Rust DP. The CP checks the client
certificate before the upgrade and consumes only the inventory and
labels from `basic_info`. Keep peer frames and configuration out of logs.

PostgreSQL prepares the export alongside the validated revision. The
Admin writer publishes after commit. External changes arrive through
cache invalidations and `clustering:push_config`. Each connection subscribes
before reading its first revision and coalesces pending notifications to
the latest full configuration. Heartbeats use a separate connection to
the primary for `clustering_data_planes` and never generate config events.

When adding an entity or plugin, check the export in
`postgres/entities.rs` for DAO defaults, nulls and foreign UUIDs. Update
`hybrid/compat.rs` for version thresholds in the Lua checkers and removed
fields. Calculate hashes before applying downgrades. Kong's sorted encoding
uses a trailing semicolon only for arrays longer than five and reduces
large buffers with binary MD5. The hashes identify revisions. TLS provides
authentication. The reference is `kong/clustering/{control_plane,config_helper,events}.lua`,
`kong/clustering/compat/` and `kong/db/declarative/export.lua` at `8721e38d9`.

Run the Docker integration test with the Kyorux 1.0.2 and PostgreSQL 16
Alpine images, curl and OpenSSL. It starts Rust and Lua CPs on one
database, checks pushes to both DP implementations, compares the Admin
responses, and exercises shared and PKI authentication, plugin gating
and expiry. The test uses private bridge addresses and ephemeral ports.

```sh
cargo test --locked -p kyorux --test control_plane -- --include-ignored
```

## Plugin structure

| Lua | Rust |
|---|---|
| `handler.lua` table with `PRIORITY`, `VERSION` | `impl PluginFactory` (`name`, `priority`, `version`) |
| `schema.lua` | `PluginFactory::build` validates `config` with `schema::ConfigReader` (defaults, Kong error strings, unknown fields) |
| `kyorux_defaults.pick(kyorux, kong)` | `DefaultsProfile::pick(kyorux, kong)` (factory receives the profile) |
| `typedefs.header_name` | `schema::validate_header_name` |
| `handler:rewrite(conf)` / `handler:access(conf)` | `PluginInstance::rewrite` / `access` returning `Flow` |
| `handler:header_filter(conf)` | `PluginInstance::header_filter` |
| `handler:body_filter(conf)` | `PluginInstance::body_filter(ctx, chunk, end)` when a header filter opts in |
| `handler:log(conf)` | `PluginInstance::log(&HttpCtx, &LogContext)` |
| `conf` argument | typed config stored in the instance at `build` time |
| `conf.route_id`, `conf.service_id`, and `conf.consumer_id` | `PluginScope` passed by the caller to `PluginFactory::build` |

## PDK calls

| Lua | Rust |
|---|---|
| `kong.request.get_header(name)` | `ctx.request.get_header(name)` |
| First request header as raw bytes | `ctx.request.headers.get(name)`, for values that must be matched or reflected byte for byte |
| First request header after service request edits (Basic Auth) | `ctx.upstream.headers.get(name)`, for the live OpenResty request header |
| `kong.request.get_headers()[name]` | `ctx.request.headers.get_all(name)`; Lua falls back to `_` to `-` on a miss, and returns a table for repeated headers |
| `kong.request.get_query_arg(name)` | `ctx.request.get_query_arg(name)` |
| `kong.request.get_headers()[name]` / `kong.request.get_query()[name]` after service request edits | Check `ctx.upstream.headers` (including `_` to `-` fallback) and decoded keys from `ctx.upstream.raw_query`. An empty header or valueless query argument still triggers termination. |
| `kong.request.get_method()` | `ctx.request.method` |
| `kong.request.get_path()` | `ctx.request.path` |
| `ngx.var.request` in proxy-cache and `kong.request.get_path_with_query()` in hmac-auth | `ctx.request_line` contains the bytes of the downstream HTTP request line |
| `kong.client.get_forwarded_ip()` / `get_ip()` | `ctx.request.client_ip` |
| `kong.client.load_consumer(id)` for session restoration | `ctx.entities().select("consumers", id)` on the request revision |
| `ngx.ctx.authenticated_groups` in the session plugin | `ctx.shared.get::<acl::AuthenticatedGroups>()` on save and `ctx.shared.insert(...)` on restore |
| `kong.ctx.shared.authenticated_session` | `session::Restored` in `ctx.shared` records the restored consumer and credential for the header filter |
| `kong.client.authenticate(consumer, cred)` | `ctx.client.authenticate(Some(consumer), Some(cred))` |
| `kong.client.get_consumer()` / `get_credential()` | `ctx.client.consumer()` / `credential()` |
| `kong.router.get_route()` / `get_service()` | Matched entity IDs in `ctx.route`, populated by the proxy after routing |
| `ngx.ctx.router_matches.uri_captures` | `ctx.uri_captures` holds named and numbered regex captures from the route match |
| `kong.service.request.set_header(k, v)` | `ctx.upstream.set_header(k, v)` |
| `kong.service.request.clear_header(k)` | `ctx.upstream.clear_header(k)` |
| `kong.service.request.set_headers(t)` | `ctx.upstream.headers` holds all values per name, `header_name_overrides` supplies explicit HTTP/1 spelling, and `host` overrides the router's upstream Host |
| `kong.service.request.set_method(method)` | Set `ctx.upstream.method` after routing |
| `kong.service.request.set_path(path)` | Set `ctx.upstream.path` to the unescaped replacement path, starting with `/`. The proxy escapes it and appends the query. |
| `kong.service.request.set_query(args)` | Set `ctx.upstream.raw_query` to the encoded arguments. Request-transformer sorts encoded groups and preserves repeated values and bare flags. |
| removing a query arg (`hide_credentials`) | `ctx.upstream.clear_query_arg(name)` |
| `kong.response.set_header(k, v)` | `ctx.response.set_header(k, v)` |
| `kong.response.add_header(k, v)` | `ctx.response.headers.append(k, v)`. Repeated values queued during access are sent in order, as in `kong/pdk/response.lua` at `add22e447`. |
| `kong.response.clear_header(k)` | `ctx.response.headers.remove(k)`, removing all values |
| Empty CORS header values and OpenResty escaping | Store a space for an empty value and percent-escape ASCII controls other than tabs in configured values. A configured NUL is rejected. |
| `kong.response.get_status()` in `header_filter` | `ctx.response.status`, the status of the response being filtered |
| `kong.response.get_raw_body()` in proxy-cache | Set `ctx.filter_response_body` for eligible responses and collect slices in `body_filter` until end of stream |
| `kong.log.serialize()` in `log` | Return true from `needs_log_serialization()`, then call `log.serialize(ctx)`. |
| `kong.pdk.private.rate_limiting` response headers | Set on `ctx.response` during access and copied to the local block response |
| `return kong.response.exit(status)` | `Flow::Exit(LocalResponse::new(status))` with any pending response headers and a zero content length |
| `return kong.response.exit(status, { message = m })` | `return Ok(Flow::Exit(LocalResponse::message(status, m)))` |
| `return kong.response.exit(status, nil)` | `return Ok(Flow::Exit(LocalResponse::new(status)))` |
| `return kong.response.exit(status, string, headers)` | `LocalResponse::new(status).with_body(string).with_header(..)` for raw bytes and optional headers |
| `return kong.response.exit(status, table, headers)` | `LocalResponse::json(status, &value).with_header(..)` |
| `return kong.response.error(status, msg, headers)` | `return Ok(Flow::Exit(LocalResponse::error(status, Some(msg)).with_header(..)))` (body negotiated from `Accept` at send time) |
| `kong.ctx.shared.x = v` | `ctx.shared.insert(MyType(v))` (typed, one value per type) |
| `kong.ctx.plugin.skip_response_headers` in CORS | Private marker type in `ctx.shared`, scoped to the request |
| ACL `kong.ctx.shared.authenticated_groups` | `ctx.shared.insert(acl::AuthenticatedGroups(groups))` from an authentication plugin |
| `kong.db.<entity>:select({id = id})` | `ctx.entities().select("<entity>", id)` |
| `kong.db.<entity>:select_by_<field>(v)` | `ctx.entities().select_by("<entity>", "<field>", v)` |
| `kong.db.hmacauth_credentials:select_by_username(v)` | `ctx.entities().select_by("hmacauth_credentials", "username", v)` |
| `kong.db.basicauth_credentials:select_by_username(v)` | `ctx.entities().select_by("basicauth_credentials", "username", v)` |
| `kong.client.load_consumer(v, true)` in auth plugins | Look up `consumers` by ID, then by username in the active revision |
| `kong.db.acls:each_for_consumer({id = id})` and `acl.groups.get_consumer_groups(id)` | `ctx.entities().acl_groups(id)`, a revision-local index of group names in DB-less DAO order |
| `kong.cache:get(key, opts, loader, ...)` | DB-less: direct `ctx.entities()` lookup (no cache needed) |
| error returned by a DAO / `kong.response.error(500)` | `Err(PdkError::Internal(..))` |

## OpenResty calls

| Lua | Rust |
|---|---|
| `ngx.shared.DICT:get(k)` | `ctx.shared_dict("DICT").get(k)` (byte string keys, numeric values) |
| `ngx.shared.DICT:incr(k, by, init, init_ttl)` | `ctx.shared_dict("DICT").incr(k, by, init, ttl)` |
| `ngx.shared.DICT:set(k, v, exptime)` | `ctx.shared_dict("DICT").set(k, v, ttl)` |
| `ngx.now()` / `ngx.time()` | `std::time::SystemTime::now()` (inject a clock in tests) |
| `timestamp.get_timestamps(now)` | UTC period starts in `rate_limiting::period_starts`, using `time` for Gregorian calendar arithmetic |
| `ngx.timer.at` | A Tokio task schedules each Redis rate-limiting flush |
| cosockets (`ngx.socket.tcp`) | An async Redis connection pooled by the rate limiter |
| `ngx.re.*` (PCRE) | `regex` crate; check the dialect, PCRE features like lookaround are not supported |

The local rate limiter increments synchronously at the end of access. Kong
schedules the increment on a zero-delay timer, so concurrent requests can
observe different counts. Counters use a fixed TTL from the first increment.
The PDK dictionary has no size cap and provides `flush_expired` for cleanup.

## Reading and replacing bodies

The following APIs use Kyorux main `8721e38d9`. The PDK maps to
`kong/pdk/request.lua`, `kong/pdk/service/request.lua` and
`kong/pdk/response.lua`. All body operations are opt-in. The proxy resolves
the plugin scope first, including any consumer selected during access.

| Phase | Plugin API |
|---|---|
| Before access | Override `PluginInstance::needs_request_body_for(&self, ctx: &HttpCtx)` for conditional reads. Session checks the method, query and cookie names before buffering a possible logout body. The default calls `needs_request_body()`. |
| Before access | Implement `PluginInstance::needs_request_body(&self) -> bool` returning true. The proxy reads once, immediately before this instance runs. |
| Access | `ctx.get_raw_body(max_file: Option<i64>) -> PdkResult<&Bytes>` returns the current body, including earlier edits. Empty input yields empty bytes. |
| Access | `ctx.get_body(mime: Option<&str>, max_args: Option<usize>, max_file: Option<i64>).await` returns `PdkResult<(serde_json::Value, &'static str)>`. Pass `None` to use Content-Type and default limits. |
| Access | `ctx.upstream.multipart_fields(mime, max_file).await` returns `PdkResult<Vec<(String, Bytes)>>` for binary uploads and duplicate field names in wire order. |
| Access | `ctx.upstream.set_raw_body(impl Into<Bytes>)` and `ctx.upstream.set_body(&Value, Option<&str>) -> PdkResult<()>` replace the upstream body. Both update Content-Length and remove transfer coding. The structured setter also updates Content-Type. |
| Access | `ctx.upstream.set_multipart_fields(fields, mime)` writes binary field values using the same sorted simple parts as `set_body`. Key-auth uses this to remove a credential alongside a binary upload. |
| Size checks | Set `ctx.buffer_request_body = true` in access and return `Flow::Continue`. The proxy calls that instance's `request_body_filter(&HttpCtx, bytes_read: usize) -> Option<LocalResponse>` on cumulative input before forwarding. Return a rejection to stop reading immediately. An earlier buffered read supplies its final byte count. |
| Header filter | Call `ctx.response_body.buffer()` for a single EOF callback or `ctx.response_body.chunks()` for streaming edits. A buffer request wins across the chain. For observation only, the existing `ctx.filter_response_body` flag preserves framing. |
| Body filter | Read `ctx.response_body.get_raw_body() -> Option<&Bytes>` or the `chunk` argument. `set_chunk(impl Into<Bytes>)` replaces this chunk. `set_raw_body(impl Into<Bytes>)` replaces the remaining output, signals EOF and maps an empty replacement to a newline. Subsequent filters see the edit. |

The defaults in `kong/templates/kong_defaults.lua` give an 8 KiB client
body buffer and a 100 MiB request limit. In Rust, when a plugin triggers
buffering before a credential is established, the proxy returns 413 above
1 MiB. Set `kyorux_pre_auth_body_limit` to a byte count from 1 through
104857600. Set it to 104857600 to restore the earlier buffering limit.
Requests with an established credential use the effective proxy body limit.
Requests that do not need a buffered body stream to the upstream with the
same transport limit. The pre-authentication limit and individual plugin
caps apply independently. See [request limits](docs/compatibility.md#request-limits-and-access-rules).
Lua rewrite and access handlers request buffering before their scripts run.
The in-memory replay copy models the temporary file threshold at 8 KiB.
Above it, a missing
or negative file allowance produces the client buffer error, zero permits
any accepted length and a positive allowance limits the whole file in bytes.
Form decoding always rejects a spilled body. Pingora 0.9.1 has a separate
64 KiB retry buffer. Larger pre-read requests use a custom downstream
session for replay and close the downstream HTTP/1 connection afterward.

Form arguments default to 100, with an explicit range of 1 through 1000.
Bare flags become true and repeated keys become arrays. Form writes sort
encoded groups. JSON accepts objects and arrays. Multipart writes sort
scalar fields, reuse a supplied boundary when possible and regenerate it on
collision. Structured text uses UTF-8. Use the byte APIs for binary content.
`multer` handles multipart boundaries and field headers. `futures-util`
supplies its input stream, Pingora's custom session stream type and queue
handler panic isolation.

Local responses pass through the same body filters with a recalculated
length. For mutable proxied responses the proxy uses chunked framing once
the headers have been sent. HEAD, informational, 204 and 304 responses
skip body processing. Buffered mode holds the whole response in memory.
Use chunk mode for unbounded streams.

### Response filter errors

An `Err` from `header_filter` or `body_filter` aborts the response for every
plugin, matching `execute_collected_plugins_iterator` in `kong/init.lua` at
`8721e38d9`, which calls handlers without pcall. Later plugins do not run in
that phase, the failed chunk is dropped and no error page is sent. The proxy
closes an HTTP/1 connection and resets an HTTP/2 stream with INTERNAL_ERROR.
Log plugins still run and see the status that would have been sent. Handle
recoverable errors inside the plugin and return `Ok`.

After a body error the client can receive the response head and any earlier
chunks. How much arrives depends on output buffering, so it can differ from
nginx. For a header-filter error on a local HTTP/1 response, the oracle
leaves the connection open without sending anything. Rust closes it.

Native plugin panics use the same dispatch boundary as phase errors. In
rewrite, access and request-body checks, the gateway discards staged output,
returns the generic 500 with its request ID, and retains the collected log
chain. Header, after-header and body filter panics abort the response.
Certificate panics fail the handshake. Stream preread panics close the
session with status 500. HTTP and stream log panics are recorded and the
remaining log hooks run. Runtime tracing predicates fall back to disabled
when they panic.

The boundary records the plugin, phase and source location when available.
It suppresses the default panic hook for guarded callbacks so their payload
does not reach logs, configuration errors or client responses. Async access
and rewrite use the existing plugin future allocation; the guard scopes each
poll to the current thread. Release builds use panic unwinding.

Factory build, init and plugin predicates evaluated during revision
construction reject the candidate on panic. The proxy evaluates
`needs_service_response_headers`, `needs_log_response_headers`,
`needs_log_serialization`, `may_suspend_access` and `request_body_limit`
once per configured instance after init. These answers depend only on the
instance configuration. The request-aware `needs_request_body_for` runs
before access, after the proxy resolves the instance for the request.
A rejected candidate leaves the running revision active and never starts
its queued tasks. Already spawned revision tasks are supervised by a Tokio
JoinSet. A panic ends that task and is logged. Siblings keep running.
Restart requires a new revision.

Request-local plugin values may retain partial changes for diagnostics.
Plugins must maintain their own shared-state invariants across unwind.
The gateway can recover a poisoned lock only where its owner knows that
the protected state is still valid or can rebuild it safely.

## Outbound HTTP and revision tasks

Construct `kyorux_pdk::client::HttpClient::new(ClientConfig { ..Default::default() })`
once per policy and clone it to share the pool. Call
`client.request(http::Request<Bytes>).await` with an absolute HTTP or
HTTPS URI to get `Result<http::Response<Bytes>, ClientError>`. Hyper handles
HTTP/1.1 framing, and tokio-openssl uses the workspace OpenSSL. Verification
of the chain and hostname defaults on. `ca_file: Option<PathBuf>` adds a PEM
trust bundle and `verify_depth: Option<u32>` selects the verification depth.
The defaults are 32 concurrent requests per client, 5 seconds for connection
and TLS, 10 seconds total including admission, 60 seconds of idle reuse,
and a 512 KiB response limit. Use `keepalive: Duration::ZERO` to disable
pooling. Pools separate origins and client instances. Callers handle retry
policy. Redirects are unsupported. For idempotent provider reads,
`request_idempotent(req, proxy)` accepts an optional HTTP proxy authority,
uses CONNECT for TLS, and retries a stale pooled connection once on a fresh
connection within the same deadline. OIDC opts in for discovery, JWKS and
introspection only.

Implement `PluginInstance::init(&self, tasks: &mut RevisionTasks) -> PdkResult<()>`
to register work once per enabled instance during construction. An init
error rejects the candidate. `tasks.spawn(future)` accepts a Send, static
future returning unit. `tasks.interval(period, || async { ... })?` first
runs after one period, skips missed ticks and prevents overlap. Registration
works outside a runtime. Publication starts the futures in the reload
service's Tokio JoinSet alongside balancer probes. A failed reload leaves
them running. Replacement or shutdown cancels them, even if requests still
hold the old revision. Pending batches can be lost. Blocking file writes
already in progress can finish.

## Batch queues and log plugins

`kyorux_pdk::queue::QueueConfig::parse(&Value)` validates the queue record.
In init, call `tasks.queue(name: String, config: QueueConfig, handler:
Arc<dyn BatchHandler>) -> BatchQueue` and retain the handle. Call
`queue.enqueue(Bytes) -> bool` without awaiting. A discarded incoming
entry returns false. Implement
`async fn send(&self, batch: &[Bytes]) -> bool` with `async_trait`. A false
result or panic retries the same batch.

The defaults are one entry per batch, one second maximum coalescing delay,
10000 queued entries, a 64 MiB limit on serialized entries, a 60 second retry
budget and exponential delay from 10 ms to 60 seconds. The byte limit includes
batches in delivery. Queues evict the oldest waiting entries as needed and
discard an incoming entry if the byte budget still cannot fit it. Both
discards produce a warning. For plugins that accept `queue`, set
`queue.max_bytes` to a positive byte count to override the default or to
`unlimited` to use only the entry limit for waiting entries.
Negative `max_retry_time` disables retries. As in
`kong/tools/queue.lua`, delays below 50 ms cause immediate individual
delivery. Serial queues share a name within a revision and use the latest
enqueuer's handler. The first registration sets capacity and timing for the
revision. `concurrency_limit: -1` sends individual entries in parallel,
with a Rust safety cap of 32 active deliveries per queue.

Return true from `PluginInstance::needs_log_serialization()` to collect
transport details. In `log(&HttpCtx, &LogContext)`, `log.serialize(ctx)`
returns a JSON value following `kong/pdk/log.lua`. It includes the request,
response, latencies in milliseconds, upstream URI and status, attempts,
matched entities, identity, client IP, start timestamp, source and default
workspace. It redacts Authorization, Proxy-Authorization and credential
fields marked as private by plugins. Size and time measurements use
Pingora's counters and phase boundaries. Entity projections cover fields
represented by the Rust config model.

Log factories are registered during proxy revision construction.
Nonempty `custom_fields_by_lua` is rejected by name. The HTTP endpoint and
individual HTTP header values accept `env` vault references.

* `file-log` (priority 9) requires `path`, appends one JSON line per request,
  and caches descriptors by path. `reopen: true` reopens before each append.
  A bounded writer queue moves file I/O to the blocking pool.
* `http-log` (priority 12) requires `http_endpoint`. It defaults to POST,
  application/json, 10000 ms timeout and 60000 ms keepalive. PUT, PATCH,
  JSON with UTF-8 charset, custom headers and Basic auth from URL userinfo
  are supported. The handler uses only the URL path. Batch size one sends
  an object. Larger batch settings send arrays even for a partial batch.
  Responses below 300 succeed. Legacy `queue_size` and `flush_timeout`
  override the modern fields when changed from their old defaults.
  `retry_count` is obsolete. Matching endpoint, method, content type,
  timeout, keepalive, retry count, TLS verification, resolved headers and
  queue settings share a queue across scopes. Set `ssl_verify: true` with
  an HTTPS endpoint to verify the certificate and endpoint name using the
  node's Lua trust roots. The default is `false` for HTTP and HTTPS, matching
  `kong/plugins/http-log/handler.lua` at `add22e447de89917a46c156e3523f27e11fe7352`.
  The native schema also reserves Transfer-Encoding to protect request framing.

### Socket loggers and metrics

These HTTP log handlers follow Kyorux main `8721e38d9`. The two defaults
profiles agree for all six plugins. The transport in
`crates/kyorux-proxy/src/log_plugins/transport.rs` uses Tokio sockets.
The equivalents of zero-delay timers use individual revision queue jobs
without retries, with at most 32 concurrent sends and 64 MiB of entries
per instance. Socket errors leave the downstream response unchanged.

* `udp-log` (8) sends one serialized JSON object per datagram. `tcp-log`
  (7) adds a newline and reuses a connection. Both require `host` and
  `port` and default to a 10000 ms timeout. TCP has one idle slot per
  instance, with a default lifetime of 60000 ms and no expiry at zero.
  With `tls: true`, set `ssl_verify: true` to verify the certificate using
  the node's Lua trust roots. The expected name is `tls_sni` when supplied
  and `host` otherwise. The default is `false`, matching
  `kong/plugins/tcp-log/handler.lua` at `b8d9ead6fc0bf1281f9bcae3f4fb9596299687a0`.
* `syslog` (4) writes a local Unix datagram to `/dev/log` with facility
  `user`, an RFC 3164 timestamp in UTC and the `kong[pid]` sender.
  `loggly` (6) sends UDP to `logs-01.loggly.com:514` by default, with a
  10000 ms timeout, a required `key`, and the default tag `kong`.
  It uses a version 1 syslog header with the node hostname, UTC time
  and structured data under `key@41058`. The three severity fields
  select responses below 400, from 400 to 499, and 500 or higher.
  Their defaults and the minimum severity `log_level` are all `info`.
* `statsd` (11) and `datadog` (10) default to `localhost:8125` over UDP
  and the prefix `kong`. Queue names use the plugin ID. Legacy queue
  settings follow `http-log`. Each entry is one request, with retry on
  socket setup failure. Rust counts the serialized bytes of each request
  record against the queue byte budget. Datadog
  sends one metric per packet. An explicit null host or port selects
  `KONG_DATADOG_AGENT_HOST` or `KONG_DATADOG_AGENT_PORT` when available.
  StatsD supports status ranges, identifier overrides, UDP packing,
  newline-delimited TCP and all four tag styles. Tag order is unspecified
  for StatsD. Shared dictionary gauges report the byte budgets and
  remaining space of native dictionaries, including `kong`. The PDK has
  no nginx-only dictionaries or slab allocator.

Run `python3 tools/log-capture/test_senders.py` after building the gateway.
The harness defaults to `target/container/debug/kyorux` and
`ghcr.io/kyoruxhq/kyorux-gateway:1.0.2`. Set `RUST_BIN` or `ORACLE_IMAGE`
to override them. It requires the local `kyorux-rust-build:local` image
and a Docker host with the default bridge. It runs the listeners in
the Docker host network namespace on the bridge address, maps
`host.docker.internal` there and mounts a temporary Unix socket at
`/dev/log` inside each gateway. Run it on an isolated test host. It
compares framing, stable JSON fields, priorities, tags and metric
packets. Request IDs, timings, byte counts and PIDs can vary by engine.

## Proxy cache

`strategy: memory` uses one process-local store across request workers
and configuration revisions. Entries are partitioned by
`memory.dictionary_name`. The plugin stores the status, captured headers
and raw response bytes once the body finishes. Cache hits filter the headers
before replay. Admin reads use the original metadata and the public digest
from the same entry. A full purge detaches the LRU under the mutex and
releases its responses on a blocking worker. Selective purges remove small
batches and check the response identity to avoid deleting a concurrent
replacement. The plugin streams the first response downstream while
capturing up to 1 MiB. On overflow it drops
the capture. Other routes and responses leave capture inactive.

The store budgets 64 MiB for body allocations and estimated entry and
header storage, with up to 4,096 entries across all dictionaries. A lookup
discards an expired entry. Inserting under byte or entry pressure evicts
least recently used entries. The fixed process budget and typed entries
replace nginx's configured shared-memory slab zones and JSON payloads.
An in-flight response can hold a reference after eviction. A restart
starts with an empty store.

The digest follows `kong/plugins/proxy-cache/cache_key.lua` at
`add22e447`. With a query string, the request-line component ends at
the first `?`. Without one, the component includes the HTTP version.
The public SHA-256 digest includes Consumer and route scope as well as the
live method and selected arguments. Rust uses a separate storage digest
with the authenticated identity, Authorization policy, request authority
and structured query and header values. Repeated configured header values
retain their order in the storage digest. The stored response also records
exact request values for fields named by Vary in either response head.
Unconfigured Vary fields are supported. A mismatch refreshes the entry,
with one variant per storage key. Star, invalid field names and fields
generated after lookup prevent storage.
The v2 SHA-256 digest includes Consumer and route scope, the live method,
selected arguments, the authenticated identity digest, the presence of
authorization headers and the three cache policy flags. The `Expires`
parser follows [nginx's HTTP date formats](https://github.com/nginx/nginx/blob/master/src/core/ngx_parse_time.c)
and uses `time` for calendar validation. The `lru` crate, already in the
workspace lockfile, supplies constant-time recency updates.

## Redis rate limiting

`policy: redis` uses the shared `config.redis` record. `host` is required.
`port` defaults to 6379, `timeout` to 2000 milliseconds, and `database` to 0.
`username`, `password`, and `server_name` are optional. A nonempty password
triggers AUTH, with the username when supplied. `ssl` and `ssl_verify`
default to false. The deprecated flat `redis_*` settings also work with
the Redis policy. The shared Redis reader resolves `env` vault references
for the username and password before constructing the pool.

The pool reuses connections across plugin instances with identical Redis
settings within a configuration revision. redis-rs provides maintained Tokio
RESP handling and Redis pipelines. `tokio-openssl` adapts the workspace
OpenSSL TLS stream so `server_name` can set SNI independently of the connection
host. With `ssl_verify: true`, OpenSSL uses the node's Lua trust roots and
checks the name when `server_name` is supplied.
Client certificates and Redis version telemetry are outside this port.
[redis-rs async connections](https://docs.rs/redis/latest/redis/aio/struct.MultiplexedConnection.html)

The shared key is `ratelimit:<route-id>:<service-id>:<identifier>:<UTC-window-start-ms>:<period>`.
An unset scope ID is `00000000-0000-0000-0000-000000000000`. For example,
`ratelimit:00000000-0000-0000-0000-000000000000:00000000-0000-0000-0000-000000000000:127.0.0.1:1704067200000:day`
is the global IP bucket at 2024-01-01 00:00 UTC. Gateways share counters when
their scope IDs, identifier bytes and Redis database match.

`sync_rate: -1` is the default. The usage lookup atomically increments the
key, sets its TTL when the result is 1, and returns the previous count.
Rejected requests also increment the configured periods. The TTLs are 1, 60,
3600, 86400, 2592000 and 31536000 seconds, applied on first increment.

`sync_rate >= 0.02` batches accepted-request deltas in a process-local
cache. The first lookup reserves a Redis increment and the cache offsets it
by one before counting accepted requests. The cold lookup and the first
cache hit can both see the original count, allowing an extra request before
the first flush. Timers flush via `INCRBY`. Keys
that still exist keep their expiry. For a key recreated during a flush,
the Lua policy passes the millisecond window start plus the TTL in seconds
to `EXPIREAT`. Rust preserves the same absolute value, which Redis interprets
as seconds. Related cache entries and timers are per worker in Kong and
shared across Rust workers with the same Redis configuration. Pending
deltas are in memory and may be lost at shutdown. Failed flushes clear the
cache without replaying a possibly partially applied pipeline.

When usage lookup fails, the default `fault_tolerant: true` logs the error
and proxies the request without rate-limit headers. Rust skips batching
increments for that request. Strict mode returns Kong's generic 500.
The Redis policy follows `kong/plugins/rate-limiting/policies/init.lua`,
`handler.lua`, `schema.lua`, and `kong/tools/redis/schema.lua` at
`cda855a6c`. See `docs/provenance.tsv` for test sources.

The Docker integration test runs with
`cargo test -p kyorux-plugins redis_docker -- --nocapture` on a host with
Docker. If Docker or `redis:7-alpine` is unavailable, the test prints why it
skipped. The optional HTTP corpus in `compat/redis-cases/` uses a fresh
`redis:7-alpine` with `redis-server --requirepass rl-redis-test` and port
16379 published to the host and the oracle's `host.docker.internal`. The two
engines use their respective client IPs as identifiers. Copy the
`rate-limiting` area into a fresh `mktemp -d -p target` directory and run the
compatibility runner with `--engines kyorux,rust --cases <directory>`.

## Basic auth

`basic-auth` runs at priority 1100, after `key-auth`. With `anonymous` set,
it accepts an existing authenticated credential or falls back to the named
consumer by ID or username. It sends the Basic credential's username in
`X-Credential-Identifier` and retains its UUID in the request's authentication
state. The header parser follows the Lua access handler, including when a
known proxy username takes precedence over `Authorization`. The Kyorux
profile defaults to hiding processed credentials. The Kong profile defaults
to forwarding them.

DB-less import resolves the consumer ID before applying `crypto.hash`. The
revision stores lowercase hex SHA-1 of the password bytes followed by the
consumer ID. With `_transform: false`, import requires a precomputed lowercase
SHA-1 digest. Kong also accepts other strings in this mode, which cannot match
the computed digest. This restriction keeps unhashed passwords out of the
revision. `--state-dir` still persists the original submitted config under
owner-only permissions as described in the engine spec.

`sha1_smol` computes the legacy Kong digest, `base64` decodes the wire
credentials, and `subtle` compares digests in constant time. All three are
already in the workspace lockfile. The Basic Auth DAO's `encrypted = true`
is a Kong Enterprise marker. Kyorux's AES-SIV, AES-GCM, and blind-index
support in `kong/kyorux/encryption.lua` is separate from the Basic Auth
transformation. Kyorux uses it in `key-auth`; Basic Auth only uses `crypto.lua`.
The PostgreSQL Admin writer applies the same Basic Auth transformation
when a password changes. Enterprise encryption remains outside the port.
Source paths and the reference SHA are recorded in `docs/provenance.tsv`.

## CORS origin patterns

CORS defaults are identical in both profiles. The native plugin compiles its
origin patterns at configuration load using the byte-oriented Rust `regex`
engine. It anchors the complete pattern at both ends, including all alternatives. A colon anywhere in a pattern selects the full
normalized origin as the match subject. Patterns without a colon match the
host. The port and authority handling follows LuaSocket's `socket.url.parse`.
Rust and PCRE have different regex dialects. Patterns Rust cannot compile,
including lookaround and backreferences, produce the Kong-style invalid-regex
error on the offending origin. Stacked quantifiers are also rejected because
Rust treats them as nested repetition, while PCRE rejects invalid stacks and
assigns possessive quantifiers different semantics. The `regex-syntax` parser
already used by `regex` lets the plugin detect these cases at load time.

## Correlation ID

For the `tracker` generator, the proxy supplies the local socket, connection
identifier and request number to the selected plugin in `ctx.shared`.
HTTP/1 uses Pingora's keepalive reuse counter. HTTP/2 streams share the
connection digest and increment its counter while a tracker is configured.
Other generators keep their original UUID and process counter paths.

## Body transformations

`request-transformer` runs at priority 801. URI, header, body and query
templates support dot and quoted bracket lookups, numeric capture and
repeated-value indexes, quoted string literals and `or 'fallback'`.
For example, `$(headers['x-id'])` and `$(uri_captures[1])` retrieve a
header and the first regex capture. Each header or query table is captured
at its first template lookup. Index repeated values explicitly, as Lua's
direct table interpolation yields a process-local address. The
[template sandbox](docs/compatibility.md#request-transformer-templates)
uses the serverless compiler and worker limits for other expressions.
It reads `shared` from the saved `kong.ctx.shared` table.

GET, HEAD and TRACE overrides copy form fields to the query before body
edits. Body rules use the Content-Type after header edits. JSON objects and
URL-encoded forms support remove, rename, replace, add and append in order.
Multipart renames first, then removes, replaces and adds simple parts. Lua
skips multipart append. Untouched parts retain their headers and bytes.
Replacements update Content-Length through `set_raw_body`. The native
plugin reads the complete buffered body within the proxy body limit.

`response-transformer` runs at priority 800. Header conditions use the
original response headers. JSON rules buffer only matching responses,
including `application/*+json`. Type hints in `replace`, `add` and `append`
apply by position. Removal, renaming and replacement request an identity
encoded, complete response. Encoded JSON and partial replies return an empty
502. Malformed JSON found after the head is sent is replaced with a generic
JSON error. There is no decompression step. Both transformers use serde_json, so object
key order and numeric formatting may differ from Lua CJSON. Form output
uses sorted groups where OpenResty's `ngx.encode_args` uses table order.
Account for these differences when signing an edited body.

## Body authentication

`key-auth` (1250) checks the header, query and optional body for each key
name. With `key_in_body` enabled, hiding a credential removes the selected
name from the parsed body even when the header wins. Repeated form fields
and JSON table values trigger the duplicate key challenge.

`hmac-auth` (1030) resolves nested or flat `hmacauth_credentials` by username.
The UUID v5 seed is `hmacauth_credentials:*:<username>`. An omitted secret is
generated at load time. Kyorux defaults hide the chosen header, require a
signed date and target, and allow SHA-256, SHA-384 and SHA-512. The Kong
profile also allows SHA-1 and disables those three requirements. Each signed
date must pass the skew check when `require_signed_date` is enabled. The
target pseudo-headers use their canonical spelling. Only
`validate_request_body` requires a body read. To require the Digest header
itself to be signed, include `digest` in `enforce_headers`.

`standard-webhooks` (760) signs the webhook ID, numeric timestamp and
current raw body separated by dots. It uses the literal or vault-resolved
`secret_v1`. As in Lua, tolerance limits the age of past timestamps and
allows future timestamps. Both plugins use OpenSSL and constant-time
comparisons through `subtle`. Source paths for these plugins and their
tests are recorded at `8721e38d9` in `docs/provenance.tsv`.

## Access controls and redirects

These plugins use the same schema defaults under both defaults profiles.
The source paths and Lua spec vectors are pinned at `8721e38d9` in
`docs/provenance.tsv`.

* `ip-restriction` (990) checks the socket peer against IPv4 and IPv6
  addresses and CIDRs. CIDRs can contain host bits. Deny matches take
  precedence. A failed check returns 403 with
  `IP address not allowed: <address>` by default, using the configured
  `status` and `message` when present. Rust uses the socket peer for
  `ngx.var.remote_addr` and `ngx.var.binary_remote_addr`. Kong's
  `trusted_ips` and real-IP processing are outside the native listener's
  scope.
* `request-size-limiting` (951) defaults to 128 MiB and
  `require_content_length: false`. It checks Content-Length upfront. A
  lengthless request with `require_content_length: true` receives 411
  unless it uses chunked transfer. The PDK request-body hook counts decoded
  bytes cumulatively during access. It returns 413 at the first over-limit
  read before an upstream connection is opened, or 417 with
  `Expect: 100-continue`. At the exact limit the request passes. Accepted
  buffered requests use the proxy's replay path and 100 MiB body-read cap.
* `bot-detection` (2500) trims the original User-Agent and checks custom
  allow rules, custom deny rules, then the 14 built-in patterns. A match
  against a deny or bot rule produces Kong's 403. Repeated User-Agent
  headers return 400. Consumer scopes are rejected. The byte-oriented regex
  engine preserves ASCII character classes. Custom PCRE constructs that
  cannot be represented, including lookaround and backreferences, are
  rejected at load time. Rust compiles the built-ins once and matches
  without Kong's per-worker User-Agent cache.
* `redirect` (779) defaults to 301, sends `redirecting` and uses the
  configured Location verbatim. With `keep_incoming_path: true`, use
  `kyorux_router::normalize_path` for `kong.request.get_path()` and
  `ctx.upstream.raw_query` for the live raw query. The `url` crate, already
  in the lockfile, supplies the WHATWG URL setters used in place of
  `resty.ada`. Replacing the path and query retains the configured fragment.
  Validation requires a host and scheme and applies the Rust URL parser's
  validity rules.

## Response rate limiting

`response-ratelimiting` (900) reads counters in access and sends the smallest
remaining value across periods to the Service as
`X-RateLimit-Remaining-<name>`. Buckets use the configured route and service
IDs, UTC period starts, and the consumer, credential, or socket peer IP.
The default consumer mode tries the credential before falling back to IP.

The header filter reads the first `X-Kong-Limit` field or the configured
`header_name` from `ctx.service_response_headers`, the original Service
headers available to plugins that implement `needs_service_response_headers`. A comma-separated list such
as `video=2, image=1` charges the named metrics. The filter clears the cost
header and sends per-metric, per-period limit and remaining headers unless
`hide_client_headers` is set. A positive charge against an already depleted
metric yields an empty 429 and discards all charges from that response.
Set `ctx.suppress_response_body` in header_filter to discard the upstream
body and send Content-Length: 0. With `block_on_first_violation: true`, a
remaining count of zero or less triggers the named 429 error in access.

The local policy uses `SharedDict::{get_float,incr_float}` for fractional
increments and retains keys until dictionary eviction, matching Kong's
local policy. Rust increments in log, while Lua schedules a zero-delay
timer. Redis uses the shared `redis_pool` configuration and transport,
supports both nested and legacy fields, and increments asynchronously with
the same keys as Kong. Redis counters accept integer increments. Each key's
creation and expiration are atomic. At most 100 increment jobs are active
per pool. A saturated pool drops a charge and logs a warning. Failed
lookups follow `fault_tolerant`, which defaults to true. Redis
server-version telemetry is outside this port.

## Cluster rate-limiting policy

`rate-limiting` and `response-ratelimiting` implement `policy: cluster` through
the `ClusterCounters` trait in the PDK. `BuildSettings::cluster_counters`
carries the store to the plugin factories. It is set on traditional
PostgreSQL nodes only, so the schema accepts the policy where Kong's
`is_dbless()` check does. `postgres/counters.rs` implements the store on
`ratelimiting_metrics` and `response_ratelimiting_metrics`, which the
bundled migrations already create.

Identifiers, period names, window starts, scope IDs, the upsert and the row
lifetime follow `kong/plugins/*/policies/cluster.lua` at
`add22e447de89917a46c156e3523f27e11fe7352`. These parts differ:

- One query reads all periods and one statement writes them. Lua sends a
  query per period and a transaction with a statement per period. Both lock
  the rows in period order. The cleanup trigger on `ratelimiting_metrics` runs
  once per statement, so it deletes at most two expired rows per charge.
- Pending charges for the same rows merge into one upsert. Four connections
  write and 4096 distinct charges can wait. Further charges are dropped with
  an error log. Failed charges are not replayed, as in Kong.
- `pg_timeout` bounds the whole lookup, and the server also cancels
  statements at that limit. Kong applies it to each socket operation.

Run the store test against a migrated database and the shared-counter test
with Docker and the oracle image. The first one truncates both tables, so
use a disposable database. The second one also waits five minutes for the
cleanup timer.

```sh
KYORUX_TEST_PG_PORT=5432 cargo test --locked -p kyorux-proxy --lib shared_tables_follow_kongs_queries -- --ignored
cargo test --locked -p kyorux --test cluster_rate_limiting -- --ignored
```

The optional Redis corpus case under
`compat/redis-cases/response-ratelimiting` uses database 5 of the disposable
Redis instance described above. Copy the area under a fresh directory
created with `mktemp -d -p target` and run the corpus against both engines.

## HTTPS upstreams

Kong sets `proxy_ssl_name` to `$upstream_host`. A direct HTTPS service uses
its configured host, and a `preserve_host` route or a plugin Host override
can replace that name. The TLS name omits the port and IP literals omit SNI.
Pingora hashes the socket address, scheme, TLS name and effective verification
flags. The Rust proxy assigns a distinct pool group key to explicitly configured
service TLS policies on each revision build. This covers CA lists, verification
settings and certificates, including rotations under the same entity IDs.

Pingora's OpenSSL backend uses the same TLS library family as Kong and exposes
the verified chain needed to apply `tls_verify_depth`. Rust counts intermediates
in that chain before writing an upstream HTTP request. Integration tests reuse
the OpenSSL crate to generate their certificates and serve HTTPS. Kong's default
`lua_ssl_trusted_certificate = system` configures Lua cosockets. Its HTTP proxy
starts with verification off and no proxy CA bundle. Rust keeps verification
off by default and uses the [system CA bundle](docs/compatibility.md#system-ca-discovery)
for verified upstreams. `kyorux_pdk::ClientTrust` snapshots system roots for
both the proxy and plugins. The path order follows `kong/tools/system.lua`
at `8721e38d9`. The node loader expands `system` alongside explicit Lua roots.
Service CA lists replace that store when present, including an empty trust
store for an empty list. Missing references are configuration errors.
The service client identity takes precedence over the Upstream identity
and then the node identity. These rules follow
`kong/runloop/upstream_ssl.lua`, `kong/runloop/certificate.lua` and
`kong/runloop/balancer/healthcheckers.lua` at
`add22e447de89917a46c156e3523f27e11fe7352` (v1.0.2).
Rust builds parsed CA lists and client keys with the revision. Pingora
installs the trust store on each new HTTP connection. Stream and probe
TLS connectors are built with the revision. Nginx directive injection
remains outside this HTTP subset.

Run the release test on Linux with Docker, OpenSSL and Python 3. It tests a
missing bundle, an unrelated CA and the local server's CA in Debian's bundle
for both HTTPS proxying and a verified Azure Functions request.

```sh
cargo build --locked --release -p kyorux
python3 tools/system-trust-test.py
```

## Prometheus

The `prometheus` plugin runs in the log phase at priority 13. Pingora's
`logging` hook dispatches once to the plugin instances collected from the
request's starting revision. When an access plugin selects a local response,
the proxy continues collecting downstream phases and skips further access
handlers. Log handlers see the final response given to Pingora and the
authenticated consumer, including on early exits and upstream failures.
Use `GET /metrics` on `--status-listen` for Prometheus text exposition.
The status listener always exposes node, DB-less datastore and proxy
connection metrics. Status, bandwidth and latency metrics default to off
and appear once the enabled families have observations. `per_consumer` adds
the authenticated username to status and bandwidth only. The workspace label
is `default`. The process keeps its node ID and recorded series across
configuration reloads. When the active revision has no Prometheus
configuration, scrapes expose only the node-local families.
Gateway latency runs through local response selection or upstream peer
selection. Upstream latency measures connection and response-header wait
time after peer selection. Request latency runs from the parsed request head
through completion. Byte counts include the incoming HTTP head, the final
response head, and body bytes reported by Pingora. Informational response
headers, chunk framing and trailers are outside that accounting.
The connection gauges describe accepted, handled and active proxy
connections and total proxy requests. Pingora has no nginx reading,
writing, waiting or timer gauges. The exporter omits nginx collector errors,
Lua VM and shared-memory metrics, and hybrid metrics.
`upstream_health_metrics` accepts Kong's boolean setting. Its target
enumeration is empty because declarative Upstream and Target entities are
outside the Rust engine's current scope. Direct Services have no Kong
upstream target series. With `ai_metrics: true`, the exporter reads the AI
namespaces in request-local `LogFields` and charges their series to the
same HTTP metrics budget.

## JWT
The access handler runs at priority 1450 and reports Kong version 3.9.4.
`kong.db.jwt_secrets:select_by_key(key)` uses the revision's
`ctx.entities().select_by("jwt_secrets", "key", key)`. The credential
UUID goes into client authentication state through the shared auth helpers.
The JWT key goes into `X-Credential-Identifier`.
`kong.ctx.shared.authenticated_jwt_token` maps to
`jwt::AuthenticatedJwtToken` in `ctx.shared`.
The JWT parser validates the original compact signing input and handles the
claim and error semantics in `kong/plugins/jwt/jwt_parser.lua` at
`cda855a6c`. JWT reuses the workspace `openssl` dependency used by the HTTPS
proxy. It covers ES512, Ed25519, and Ed448 in addition to the HMAC,
RSA, and PSS variants. OpenSSL also converts the two fixed-width ECDSA
components to DER. The reference tree delegates this conversion to
`lua-resty-openssl`. Builds use the [pinned OpenSSL](README.md#development).
The existing `base64` dependency provides the URL-safe alphabet and
OpenResty's permissive trailing-bit handling.

## Checklist per plugin

1. Inventory: name, version, priority, phases, protocols, schema, entities,
   `kong.*` / `ngx.*` calls.
2. Fix behaviour first: corpus cases (`compat/cases/<plugin>/`) green against
   the Kyorux image.
3. Implement with only the PDK calls the plugin uses; extend this table.
4. Verify ordering with neighbour plugins, early exits, config errors and
   failure of dependencies.
5. Add a row per ported file to `docs/provenance.tsv`.

## Upstreams and targets
A service host matching an upstream name uses that revision's target pool.
Target ports default to 8000, weights default to 100, and zero-weight targets
are excluded. The selected target supplies the outgoing authority, with
`host_header` replacing its hostname and `preserve_host` retaining the request
Host. Failed connections consume the service's retry budget and advance to
another available target when possible. For a request already sent upstream,
Pingora limits replay to eligible idempotent requests with a complete retry
buffer.
The port uses smooth weighted round-robin. Kong shuffles a weighted wheel, so
the visit order differs at the same weights. Least-connections minimizes
`(in-flight + 1) / weight`. Latency uses Kong's ten-second decay and weighted
EWMA score with the elapsed time of the Rust attempt as its sample. The initial
score is zero, including for a newly resolved address. The order of ties can
differ from Kong. Rust applies the upstream health threshold to all
algorithms and prefers untried peers for all algorithms on retry, including
consistent hashing.
`xxhash-rust` supplies XXH32 with seed zero, equivalent to `luaxxhash`. The
ring uses Kong's lexical target order, proportional points, address labels,
collision retries and counterclockwise lookup. Lua oracle vectors cover
weighted literal targets and mixed IPv4 and IPv6 pools. Hostname parity
requires the same resolved addresses. Rust uses the shared DNS cache's first
A/AAAA address per name. For SRV it adds the usable records at the lowest
numeric priority, uses each record's nonzero port and weight, and uses the
minimum effective TTL to refresh the pool on use or during active health
checks. A zero SRV port inherits the configured port and a zero weight
becomes one. Direct service hosts select SRV records by weight and retain the
configured name in their authority. SRV members of a pool use the pool
target's name by default and the selected SRV name with `use_srv_name: true`.
The selected SRV record's hostname, port and weight also appear in upstream
health details. Rust uses deterministic weighted selection for direct SRV
hosts and resolves each SRV record to the first usable address. Chained SRV
dereferencing and the Lua DNS client's exact stale and refresh timing can
differ. If the configured ring saturates, Rust keeps the points already placed and logs a warning. Kong
keeps its previous ring. Increase `slots` for larger pools.
Hash inputs support consumer or credential ID, client IP, headers, cookies,
the normalized request path, sorted URL-decoded query values, and router
captures. A missing input uses the configured fallback or the empty key.
Cookie affinity generates a UUID and replaces an upstream Set-Cookie with the
same name when needed. Named and numeric keys exposed by the Rust router are
available for capture hashing.
Passive status, connection failure and timeout reports share counters with
active probes. A qualifying success clears all failure counters. A qualifying
failure clears the success counter. An unhealthy peer stays out of normal
traffic until active successes recover it or a new revision resets its state.
Active probes use the upstream's intervals, concurrency and timeout. HTTP
probes send a GET and read the first status line over HTTP/1.1. TCP probes
check whether the connection opens. HTTPS probes add the selected client
certificate and use the Lua node trust bundle. SNI defaults to the upstream
host header or target hostname and can be set explicitly. Kong's HTTP
version negotiation is outside this subset. The 1.0.2 image's
lua-resty-healthcheck 3.1.2 accepts TCP, HTTP and HTTPS at runtime.
The native GRPC and GRPCS implementation uses HTTP/2 and the standard
health RPC with a bounded protobuf response, mapping SERVING to 200
and an unsuccessful RPC to 503. It directly uses the already locked
`h2` and `prost` dependencies for HTTP/2 framing and protobuf decoding.
A successful reload cancels active probes for the old revision while in-flight
requests can still finish using their original revision.
## HTTPS proxy listener
The certificate and SNI schemas, host rules and declarative ID generation
follow `kong/db/schema/entities/{certificates,snis}.lua`,
`kong/db/schema/typedefs.lua`, `kong/tools/ip.lua` and
`kong/db/schema/others/declarative_config.lua` at `cda855a6c`. Certificates
without IDs have no deterministic seed. SNIs use their name, including for
nested entries as exercised in `spec/01-unit/01-db/10-declarative_spec.lua`.
Declaring a pair parses the PEM and compares public keys with the workspace
OpenSSL. Both leaf and intermediate certificates are retained for handshakes.
`kong/runloop/certificate.lua` supplies lookup order and fallback behavior.
Pingora's OpenSSL SNI callback reads the active revision and loads both
available key types into the connection. The `*` entry applies only to
clients that send SNI. The listener requires a single fallback pair at
startup. Kong can generate RSA and ECDSA fallback pairs, as described in
`kong.conf.default` and implemented by `kong/cmd/utils/prefix_handler.lua`.
There is no downstream TLS override in `kong/kyorux/` at the pinned revision.
The default intermediate protocols, cipher list, client cipher preference and
ffdhe2048 group follow `kong/conf_loader/constants.lua`. Session resumption
is disabled so each new connection selects a currently active certificate.
`kong/runloop/handler.lua` selects the HTTP route before enforcing
`https_redirect_status_code`. The proxy takes its scheme from Pingora's
downstream TLS digest for routing, plugins and forwarded headers. The
tests follow the selected certificate and HTTPS enforcement cases in
`spec/02-integration/05-proxy/06-ssl_spec.lua`. The TLS digest also carries
the handshake SNI for expression matching and route-level `snis`. The ATC
routers apply the same HTTPS condition for HTTP and gRPC routes, skip the
comparison on cleartext connections, and include this field in priority.
They accept v1 declarations and call the v0 upstream URI setter. The
reference paths are `kong/router/transform.lua`, `kong/router/compat.lua`,
`kong/router/atc.lua`, and `kong/db/schema/entities/routes.lua` at
`add22e447de89917a46c156e3523f27e11fe7352`.

## Additional declarative configuration

Explicit consumer references on ACL and JWT fail their plugin schemas.
The Lua declarative loader accepts these plugins when nested under a consumer,
then the iterator omits them from execution due to `no_consumer`. Rust validates
the configuration, logs that the instance is inactive, and preserves the
nesting on declarative export. Reference paths are
`kong/db/schema/others/declarative_config.lua`, `kong/db/dao/plugins.lua`,
and `kong/runloop/plugins_iterator.lua` at
`add22e447de89917a46c156e3523f27e11fe7352`.

Key Auth declarative TTLs use absolute Unix expiry for authentication and
relative seconds for Admin reads. Expiry is checked after cache lookup.
Both rate limiting plugins validate configured Redis fields for the local
policy without creating a Redis connection. The AWS Lambda proxy connector
accepts a complete HTTP URL and uses its authority, following the Lua image's
`resty/http_connect.lua`.

## OIDC and shared plugin facilities

These mappings follow `kong/plugins/kyorux-oidc/` at `8721e38d9`.

* **P11**. Hold a typed `kyorux_pdk::state::Store<K,V>` in a static
  `LazyLock` to share state across workers and revisions. Use
  `Capacity::Reject` for coordination records or `Capacity::EvictLru` for a
  cache. `add` requires an absent or expired key. `compare_exchange` checks
  the exact `Arc` returned by `get` under the same mutex as the write.
  A zero duration deletes a matching entry. `Flights::enter` returns an
  owned async guard or `None` at capacity. Bound the wait with a timeout,
  recheck the cache after admission and hold the guard through publication.
  Dropping the future releases the guard. Process state ends on restart.
* **P12**. `kyorux_plugins::redis_pool` contains the crate-internal Redis
  record reader, bounded connection pool, TLS, AUTH and SELECT. Keep the
  permit through checkout and use, then return healthy connections with
  `put_back`. Drop a failed connection. Rate limiting owns its batch and
  scripts. OIDC uses the same transport for its native session store and
  refresh coordination.
* **P13**. `kyorux_pdk::cookies::{first,chunks,retain}` reads the first
  case-insensitive match, joins suffixes 2 through 9 or filters all Cookie
  fields. Use `LocalResponse::append_header` for repeated Set-Cookie on
  local exits. During access, append each value to
  `ctx.response.headers` with `http::header::SET_COOKIE`. Local and
  proxied responses preserve their own cookies and append the queued ones.
* **P15**. For a Lua string field marked `referenceable`, use
  `ConfigReader::referenceable` in the factory. For map values and array
  elements use `resolve_reference` with the element path. Validate the
  result like a literal and keep it out of error messages and logs. The
  reader leaves the input document intact. Ordinary fields retain literal
  strings. This follows `kong/pdk/vault.lua` and `kong/vaults/env/init.lua`
  at `8721e38d9`. The PDK uses `percent-encoding`, already in the lockfile,
  to decode URI path components separately from form query parameters.
* **P16**. Override `PluginFactory::build_for_revision` to validate the
  raw config with its scope, plugin ID and protocols. Return
  `PluginSupport::Native(instance)` or `PluginSupport::Sidecar(reason)`.
  A schema error always rejects the revision. Delegation requires
  `--lua-sidecar` and applies to the whole matching route. Other factories
  inherit the existing `build` behavior.
* **F1**. Read `ctx.shared.get::<oidc::OidcIdentity>()` for verified
  claims, scopes and method. ACL reads `acl::AuthenticatedGroups`.
  Consumer lookups use the revision indexes for ID, username and custom
  ID. No additional consumer TTL is needed in DB-less mode. Treat claims
  as sensitive. The plugin logs fixed provider failures at most once per
  minute per instance and method, without URL, token or response text.

### Checking OIDC against Keycloak

Build the gateway and run the test from the repository root with Python 3
and Docker. Omit `--oracle-image` for Rust alone. Use `--rust-bin` to select
a different executable, including `target/container/debug/kyorux`.

```sh
cargo build --locked -p kyorux
python3 tools/oidc-keycloak/run.py --oracle-image ghcr.io/kyoruxhq/kyorux-gateway:1.0.2
```

The test imports a disposable realm into Keycloak 26.8.2 pinned by digest.
It uses test credentials, S256 PKCE, a ten-second access token, rotating
refresh tokens and the real logout endpoint. It checks the upstream identity,
bearer and introspection routes, callback replay and logout invalidation.
The IdP and proxy ports are published on loopback. With the oracle enabled,
the temporary echo listener binds all interfaces for Docker host access.
Use an isolated test host. The fixture belongs in development and CI only.

### Measuring OIDC locally

```sh
cargo test --locked --release --config profile.release.lto=false -p kyorux-plugins oidc_hot_paths -- --ignored --nocapture
```

The harness primes discovery and JWKS, asserts a single fetch of each and
times 20,000 iterations per path. It measures verified-token hits, RS256
verification with `jwt_cache_ttl: 0` and opening and touching a session
cookie. It excludes gateway transport and IdP latency. Run the separate
`crates/kyorux-session/tests/oracle.sh` for bidirectional Lua cookie and
Redis checks.

## LDAP authentication

`ldap-auth` (priority 1200) follows `kong/plugins/ldap-auth/{schema,handler,access,ldap}.lua`
at `8721e38d9`. The plugin tries Proxy-Authorization first, then Authorization.
It matches the configured scheme case-insensitively and splits decoded UTF-8
credentials at the first colon. Passwords must be nonempty. The bind DN is
`<attribute>=<username>,<base_dn>`, with RFC 4514 escaping applied to the
username value. There is no service account search or
`bind_dn` configuration field in this schema. Success supplies a credential
with the Lua cache key as its ID and the username in X-Credential-Identifier.
It clears consumer headers. The Kyorux profile removes both authorization
headers on success and the Kong profile forwards them. With `anonymous`,
an earlier credential wins and a failed authentication selects the configured
consumer by ID or username.

`ldap3` handles async simple bind, BER, LDAPS and StartTLS. Its `tls-native`
feature uses the workspace OpenSSL on Linux. A direct `native-tls` dependency
lets the plugin supply the node's Lua trust roots to LDAP's connector.
Both TLS modes use `verify_ldap_host` (default false). A rejected bind or
failed TLS handshake produces the configured 401 challenge. A directory connection error produces
the generic 500. Rust limits each instance to 32 concurrent binds and applies
`timeout` to admission, connect and bind together. A socket is checked out
exclusively for one bind. A revision-local LRU stores up to 4096 positive or
negative results keyed by the SHA-256 digest, without keeping plaintext
passwords. Zero `cache_ttl` disables expiration. Separate instances isolate
connection pools and cache entries even where Lua shares them across TLS
settings. The scheme pattern uses Rust byte regex syntax.

## Session authentication

`session` (priority 1900) follows `kong/plugins/session/{schema,handler,access,session,header_filter}.lua`
at `8721e38d9`. Configure a downstream auth plugin such as key-auth with an
anonymous fallback so it can accept an existing session. Access restores the
current consumer by ID and the stored credential ID and authenticated groups.
A missing consumer logs out that audience. On first login or identity change
the header filter saves a cookie only when both consumer and credential are
present. LDAP alone supplies no consumer. The subject uses the username,
custom ID or consumer ID in that order. Configured Session-* response headers
are available on issue and restore. Request headers are set on restore.

Use the same explicit `secret` (including an environment vault reference),
cookie names and audience across engines. The generated default is local to
one process. The session plugin's codec preserves the Lua array of audience
records, each containing session data, audience and subject. OIDC retains
its separate single-object validation and secret length requirement.
`remember` uses the library's Medium PBKDF2 setting for the persistent cookie.
`httpdate` formats its Expires attribute. Timeouts use nonnegative whole
seconds. The legacy cookie shorthands follow the schema, including the retired
`cookie_renew` option. Cookie storage has no server record for `stale_ttl`.
`storage=kong` fails configuration validation because it requires a database.

Logout requires an open session and an allowed method (POST and DELETE by
default). The query argument wins even when empty. Body lookup requires
`read_body_for_logout` and uses the PDK body limits. Logout returns an
empty 200 and removes the current audience, expiring the cookies when it
was the last one. As in Lua, a previously copied cookie can still be replayed
until expiry.

### Checking LDAP and session interoperability

From the repository root on Linux with Docker, run the following commands.
The LDAP script starts a disposable OpenLDAP server on the default Docker
bridge without publishing directory ports. The session cases use the
compatibility browser to replay both engines' regular and persistent cookies
against the other engine.

```sh
cargo build -p kyorux -p kyorux-compat
cases=$(mktemp -d -p target)
cp -r compat/cases/ldap-auth compat/cases/session "$cases"
./target/debug/kyorux-compat run --engines kyorux,rust --rust-bin target/debug/kyorux --cases "$cases"
tools/ldap-test.sh
```

## HTTP tracing

| Lua | Rust |
|---|---|
| `kong.tracing.start_span` / `span:finish` | `ctx.trace.as_deref_mut()` gives the request trace, with `start` and `finish` for spans. |
| `span:set_attribute` / `span:record_error` | Write to the span's `attributes` map or call `record_error` with the trace clock. |
| `tracing_context.add_trace_id_formats` | The shared propagator updates `trace.formats`. Log serialization includes the resulting `trace_id` map. |
| `kong.tools.queue` | Both reporters use the revision's PDK batch queue with one serialized span per entry. |

`KONG_TRACING_INSTRUMENTATIONS` defaults to `off`. A non-off setting
enables the request span. Select `router`, `dns_query`, `balancer`,
`plugin_access` and `plugin_header_filter` individually or use `all`.
`KONG_TRACING_SAMPLING_RATE` defaults to 0.01 and the OpenTelemetry plugin
can override it with `sampling_rate`. The process accepts `db_query` and
`plugin_rewrite` for compatibility. The DB-less proxy has no database
connector and the current native plugins have no rewrite handlers.
Explicit `http_client` instrumentation is unsupported.

The proxy allocates trace state and span IDs only when a tracing plugin can
run. A revision without a tracing plugin also skips tracing timestamps.
The exporter sees the request, router, DNS lookup,
plugin handlers and balancer attempts using the proxy's phase timings.
The final successful balancer span uses the ID reserved before access so it
can be propagated to the upstream. With instrumentation off, OpenTelemetry
still propagates context with a false sampling decision. B3 debug flags
are preserved independently.
Zipkin always uses its own sampling decision and emits the request, proxy
and balancer try spans. B3 and Jaeger reuse the incoming server span ID
for Zipkin. Zipkin also supports propagation without an `http_endpoint`.

Both plugins extract in order, then clear the configured headers, then
inject each selected format independently. A supplied `propagation`
record requires `default_format`. An explicit empty strategy disables
that strategy and selects modern propagation over the legacy parameters.
The access handler sees the live request headers, including changes by
earlier plugins.

`opentelemetry-proto` supplies the generated OTLP trace and resource
messages. `prost` encodes them for HTTP POST and decodes the queued span
messages for batching. Delivery uses the PDK HTTP client and does not
instantiate an OpenTelemetry SDK pipeline or gRPC client. Zipkin sends
JSON v2 arrays using the existing `serde_json` dependency. The PDK
combines configured connect, send and read timeouts into an overall
deadline and applies the connect timeout separately. The shared queue's
byte limit counts encoded span entries. Revision replacement and shutdown can
discard pending batches. The `logs` feature of `opentelemetry-proto`
supplies the OTLP log messages. The log phase drains diagnostics into
a separate batch queue using the same HTTP reporter. Like
`Queue.can_enqueue`, `BatchQueue::enqueue_if_space` preserves older logs
when the queue fills.

Run `python3 tools/trace-collector.py` after building the gateway.
The harness starts both engines and compares OTLP and Zipkin attributes,
span relationships, resource and endpoint fields and the link to the
headers received by a loopback upstream. OpenTelemetry's unsampled
parent and Zipkin's unsampled request produce no reports. Per-request IDs,
timestamps and ephemeral ports are verified independently.

## Custom Lua vaults

Custom strategies in `kong.vaults.<name>` and their schema modules use the
same sandbox VM and invocation budget as the serverless functions. The
node starts a dedicated vault thread to own Lua state, synchronous initial
lookups and periodic rotation. Request workers read the bounded shared
cache. The session plugin retains the selected codec for the duration of a
request and obtains the updated secret on subsequent requests. Node settings
and other referenceable native plugin fields resolve during construction.
The reference is `kong/pdk/vault.lua`, `kong/db/dao/vaults.lua`,
`kong/db/schema/vault_loader.lua`, `kong/api/arguments.lua` and
`kong/runloop/plugins_iterator.lua` at `8721e38d9`.

The DB-less start/stop spec loads `mocksocket` to simulate an external vault
that uses cosockets. The corpus fixture implements the same successful and
missing secret lookups with sandbox-compatible Lua. The coverage tool
installs this fixture for that spec's direct references, where the source
spec explicitly enables the custom strategy. See [custom Lua vault
modules](docs/compatibility.md#custom-lua-vault-modules) for the supported
schema fields and execution boundaries.

## Serverless functions

`pre-function` (priority 1000000) and `post-function` (priority -1000)
share the runner in `kyorux-plugins/src/lua_function/`. Both report
the gateway's Kong version. They follow `kong/plugins/pre-function/_schema.lua`,
`_handler.lua`, `kong/tools/sandbox.lua`, and
`kong/tools/kong-lua-sandbox.lua` at `8721e38d9`.

The embedding uses `mlua` with vendored LuaJIT for Lua 5.1 semantics and
OpenResty-compatible syntax diagnostics. Its safe Rust API provides scoped
callbacks that borrow the PDK for one invocation. Vendoring makes the VM
version reproducible, at the cost of building LuaJIT with the gateway.
The factory syntax-checks text and emits bytecode without running it. Workers
only load bytecode produced by that compiler. Each OS worker thread lazily
owns one VM and caches loaded chunks by plugin instance and revision. A
chunk's first returned function is cached and run with its upvalues intact.
Requests without a matching instance do not enter the VM.
[mlua Lua API](https://docs.rs/mlua/0.12.3/mlua/struct.Lua.html)

The VM caps each plugin phase at 500,000 interpreted instructions and 50 ms
of elapsed time checked at instruction hooks. The allocator caps each
invocation's additional Lua allocation at 8 MiB and the worker VM at
64 MiB total. The JIT compiler is disabled so compiled traces cannot skip
hooks. Standard library C calls and blocking I/O in trusted mode cannot be
preempted by an instruction hook. Request-local Lua context crosses worker
threads as bounded JSON-compatible table data. It supports nested data,
with a 32-level depth and 2 MiB copy budget per table. Functions, metatables,
cycles and non-JSON data cannot cross phase boundaries. Lua-side response
body aggregation also has a 2 MiB limit.

| Lua | Rust |
|---|---|
| `kong.request`, `kong.service.request` | `RequestInfo`, the live `UpstreamRequest`, and the PDK header, query and buffered-body APIs |
| `kong.response.exit`, `kong.response.error` | `Flow::Exit(LocalResponse)`, including JSON and gRPC formatting on the request path |
| `kong.response`, `kong.service.response`, `ngx.arg` | The downstream response head, original upstream headers and status, and PDK body filters |
| `kong.ctx.shared`, `kong.ctx.plugin`, `ngx.ctx` | Request-local PDK extensions storing the shared and per-plugin Lua tables |
| `kong.client`, `kong.ip.is_trusted` | Client authentication state, revision entity lookups, and the proxy's trusted IP matcher |
| `kong.log`, `ngx.log`, `kong.cache:get` | Rust tracing, PDK log fields and serialization, and a bounded shared dictionary |

Certificate and rewrite run for global instances. A certificate error fails
the TLS handshake. Access and rewrite errors return the gateway's generic
500. Access honors the configured plugin order and stops at a local
response. HTTP filters and log run on the collected plugin chain.
Header-filter and body-filter errors abort the response as described in
[Response filter errors](#response-filter-errors). Log errors are recorded
after the response.
The synchronous callbacks reuse the PDK request-body buffer before Lua
rewrite or access for requests with bodies. This also applies when the chunk
does not read the body. Scoped plugin handlers cannot run in certificate or
rewrite. A global rewrite is rejected with routes delegated to a Lua
sidecar, where the sidecar owns all phases.

The worker VM exposes a subset of the PDK and OpenResty. Unsupported calls
raise an error naming the member. The native port does not implement stream
protocols, OpenResty cosockets, timers, subrequests, arbitrary ngx globals,
or certificate replacement from Lua. See [process configuration
compatibility](docs/compatibility.md#embedded-serverless-functions) for the
Lua modes and deliberate differences from the oracle.

To measure warmed access dispatch and a trivial chunk on the same thread,
run the following from the repository root. The measurement excludes HTTP
transport, request-body I/O, and first use of a worker VM.

```sh
cargo test --locked --release --config profile.release.lto=false -p kyorux-plugins lua_access_overhead -- --ignored --nocapture
```

`aws-lambda` (priority 750) and `azure-functions` (749) use the PDK HTTP
client during access and return local responses. This supports serviceless
routes and lets downstream plugins run their header, body and log phases.
The proxy supplies the request ID, start time, downstream HTTP version and
escaped router path for API Gateway event metadata. Lambda invocation time
is recorded separately from gateway response time. Both handlers reproduce
the oracle's `Via: 2 kong/3.9.4` on HTTP/1 when Via is enabled and recalculate
Content-Length after response mapping.

The Lambda schema and handler follow `kong/plugins/aws-lambda/` at
`8721e38d9`. Region comes from `aws_region`, `AWS_REGION` or
`AWS_DEFAULT_REGION`. The default endpoint uses HTTPS on port 443, and
`disable_https` changes the scheme while retaining the configured port.
Lambda HTTPS invocations verify the certificate and endpoint name by default.
Set `config.ssl_verify: false` to restore the previous invocation behavior.
AWS STS HTTPS always verifies the certificate and endpoint name, including for
Bedrock. Explicit HTTP endpoints continue to use plain HTTP.
An HTTP `proxy_url` supports absolute-form requests and HTTPS CONNECT via
`HttpClient::request_with_proxy`. Proxy Basic authentication from URL userinfo
is sent only on the proxy hop. This method does not replay a failed request.

Static keys and an optional role ARN support `env` vault references resolved
when the revision is built. Without static keys, the chain checks AWS and
AMAZON environment variables, a shared profile, ECS task credentials, web
identity, then EC2 metadata. An explicitly configured proxy selects web
identity before environment keys when its environment variables are present,
as in Lua. ECS honors relative and allowed full URIs and prefers the token
file to the token variable. EC2 attempts IMDSv2 first. `v1` permits fallback
and `v2` requires a token. `AWS_EC2_METADATA_DISABLED` disables the EC2 step,
and `AWS_EC2_METADATA_SERVICE_ENDPOINT` can set its endpoint origin. Source
and assumed credentials are cached per plugin instance with a single refresh
in flight and a 15-second expiry window. Concurrent requests can use cached
credentials until they expire. Failed refreshes are cached for five seconds.
STS AssumeRole uses a signed AWS
Query POST and parses its XML with `roxmltree`. Web identity uses the same
protocol with an unsigned form body so the token stays out of the URL.
OpenSSL supplies SHA-256 and HMAC-SHA256 for the Lambda and STS SigV4 requests.
Credential values, signed headers and provider response text are excluded
from error messages and logs.

The default Lambda payload merges query arguments with form, JSON or
multipart arguments, with body fields taking precedence. The forwarding
flags select method, original target, live headers and arguments, and raw
body. Unknown body types are base64-encoded by default. API Gateway mode
uses the routed path, named captures and first-value and multivalue maps.
With `skip_large_bodies` on, the PDK's 8 KiB spill threshold applies to the
raw payload. Turning it off includes the raw body and retains the PDK limit
for parsing structured arguments. For byte-exact binary data use base64.
The result maps proxy envelopes, base64 responses and multivalue headers.
Outside proxy integration, `unhandled_status` applies to Lambda's Unhandled
error header and legacy empty-array mode converts empty arrays in decoded
JSON to objects. Correct mode preserves arrays.

Azure builds the endpoint from `appname.hostdomain` and the slash-trimmed
route prefix and function name. It forwards the method, encoded query,
in-memory raw body and repeated headers, replacing Host and the two
`X-Functions-*` authorization fields. An unset credential removes the
corresponding incoming header. Both credentials accept `env` vault
references. HTTPS defaults on, and `https_verify` enables OpenSSL certificate
and name checks with the node's Lua trust roots, which default to `system`.
Rust removes downstream framing and connection headers before invocation.
The outbound client derives `Content-Length` from the actual body. If the
request body does not fit the 8 KiB request buffer, Azure Functions responds
with 413 before sending an invocation.
Connection and request failures return the Lua plugin's generic 500.

The PDK applies configured timeouts as a total outbound request deadline
and also as a connection cap. Lua applies the socket timeout separately to
socket operations. The PDK bounds buffered responses to 8 MiB for Lambda and
100 MiB for Azure. Credential profiles cover static INI keys and session
tokens. AWS credential-process commands, SSO, additional vault backends and
process-wide AWS proxy discovery are outside this port. Environment vault
references resolve again and credential caches restart on a config revision.

The corpus verifies payloads and responses through the same HTTP mock on
both engines. The Python harness independently verifies SigV4 against each
received target, signed header and raw body. It also checks credential
selection, expiry and concurrent refresh, proxy CONNECT, binary bodies and
Azure TLS verification. Run from the repository root.

```sh
cargo build -p kyorux -p kyorux-compat
cases=$(mktemp -d -p target)
cp -r compat/cases/aws-lambda compat/cases/azure-functions "$cases"
./target/debug/kyorux-compat run --engines kyorux,rust --rust-bin target/debug/kyorux --cases "$cases"
python3 tools/serverless-test.py --oracle-image ghcr.io/kyoruxhq/kyorux-gateway:1.0.2
```

## Native AI plugins

The AI factories follow `kong/plugins/ai-*/` and `kong/llm/` at
`8721e38d9`. They use the existing request body buffer, header and body
filters, DNS cache, outbound HTTP transport and serializer. AI request
state is allocated only after an AI plugin resolves. The shared provider
code covers model options, endpoint and auth selection, native format
adapters, and OpenAI-shaped request and response translation. It has no
declarative fields of its own.

| Lua | Rust |
|---|---|
| `kong.service.set_target` and `kong.service.request.set_scheme` in the AI drivers | An AI request carries the provider URI. The HTTP proxy connects directly to that target. |
| Buffered Service response used by AI header filters | `BufferedProxy` completes the outbound request after access and transforms its response before running the downstream filters. |
| `ngx.arg[1]` and shared stream filter state | The AI body filter incrementally decodes the provider frames and emits translated chunks through the PDK. |
| `kong.log.set_serialize_value("ai.*", value)` | Request-local `LogFields` supplies the AI fields to `LogContext::serialize`. |
| `ngx.re.find` and `ngx.re.match` | `pcre2` compiles the guard and extraction patterns with their respective Lua flags. |
| `resty.aws` and `resty.gcp.request.credentials.accesstoken` | Bedrock reuses the Lambda credential chain and SigV4 signer. Gemini exchanges an RS256 service-account JWT for a cached access token over verified HTTPS. |

`pcre2` preserves PCRE features such as lookaround and backreferences
used by existing Kong configs. The plugin crate also reuses the workspace
`flate2` dependency for compressed requests from providers and encoded
responses to clients. AI provider connections use the shared DNS cache and
the existing TLS trust settings. Buffered proxy requests and transformer
subrequests use the PDK client's total deadline. Lua applies timeouts to
socket operations. Buffered provider responses are limited to 100 MiB.
Incomplete stream frames, retained stream payloads, and streamed error
bodies awaiting credential redaction are limited to 8 MiB. Configured vault
references resolve at revision build time.

The JSON provider translations have request and response vectors under
`compat/fixtures/ai/`, copied from the Lua specs. Corpus cases verify
provider paths, model interpolation, auth injection, response normalization
and errors, OpenAI, Cohere and Gemini streaming, HTTP log analytics, prompt
processing, and transformer subrequests against both engines. The Ollama
completion vector checks the content in the upstream fixture because the
Lua expectation contains a completion from a different response. Bedrock
signing is exercised against the mock upstream. Live cloud credential
exchange and remaining provider streaming combinations need end-to-end
coverage. See [Prometheus](#prometheus) for the AI series.

## gRPC

The proxy follows `kong/templates/nginx_kong.lua`, `kong/runloop/handler.lua`,
`kong/runloop/balancer/init.lua`, `kong/error_handlers.lua` and
`kong/pdk/response.lua` at `8721e38d9`. Pingora provides HTTP/2 plaintext
and TLS sessions, body streaming, flow control and trailer forwarding.
The proxy selects HTTP/2-only upstream peers for `grpc` and `grpcs`, with
a separate reuse key from HTTP/1.1. It rejects a TLS upstream that fails
to negotiate `h2`. The usual HTTP route selection, plugin execution and
balancer apply. Unchanged HTTP/1.1 listeners perform no HTTP/2 preface
probe. Regular HTTP requests allocate no gRPC translation state.
The node configuration loader resolves the `proxy_listen` flags and
the upstream `client_ssl` identity before the proxy starts.

The native `grpc-gateway` (priority 998) and `grpc-web` (priority 3) follow
their Lua schemas and handlers and `kong/tools/grpc.lua` at `8721e38d9`.
The PDK's existing body API replaces buffered requests and filters response
chunks. A transcoder receives upstream response trailers at EOF through
typed request state. gRPC-Web appends binary trailer frames, or separately
base64-encodes each emitted chunk and trailer frame in text mode.

The existing `prost` crate provides the wire codec. `protox` compiles
application proto files and imports in pure Rust at revision build time,
without a `protoc` executable. `prost-reflect` reads method options and
provides descriptor-driven messages and JSON conversion. The descriptors
and compiled path bindings live with the plugin instance. The resolver
checks the working directory, Kong's system and application include
directories and the configured file's directory. Bundled Protobuf
descriptors cover standard `google/protobuf` imports. Supply
`google/api/annotations.proto` and `google/api/http.proto` with the API
definition. [protox](https://docs.rs/protox/0.10.0/protox/)
[prost-reflect](https://docs.rs/prost-reflect/0.16.5/prost_reflect/)

Native RPCs and protobuf gRPC-Web payloads can carry opaque compressed
messages. JSON transcoders handle uncompressed frames and use the PDK
request body limit for individual decoded response messages. The gateway
supports primary annotations, first-level additional bindings, path
captures, query fields and named or wildcard body bindings. JSON
transcoding retains some differences from Lua protobuf for unusual values,
including invalid UTF-8 bytes, duplicate oneof members and well-known
types other than Timestamp. A malformed or missing configured proto file
rejects the revision. Lua first attempts to load such a file during access.

The corpus uses Hyper's HTTP/2 support in the harness only. An in-process
fixture echoes RPC frames, sends status headers and trailers and can delay
its response. The cases cover HTTP/2 on cleartext and TLS listeners,
authority, repeated messages, route errors, upstream timeouts, retries,
annotated REST requests, and gRPC-Web over HTTP/1.1. The HTTP/2 cases
configure the proxy listener through `kong.conf` on both engines.

## Stream proxy

The stream listener follows `kong/templates/nginx_kong_stream.lua`,
`kong/init.lua` and `kong/runloop/handler.lua` at `8721e38d9`. SSL
preread selects the transport before the plugin chain runs. TLS termination
and pass-through use the same revision through route selection, preread,
upstream selection and log. There is one native session and no internal
Unix hop. TCP EOF closes just the corresponding write half. UDP tracks
both endpoint addresses, and Linux packet info preserves the local IP of
wildcard listeners.

| Lua | Rust |
|---|---|
| `handler:preread(conf)` | `PluginInstance::preread(client_ip)` returns a status to end the session or continues. |
| `kong.log.serialize()` in stream | `StreamLog::serialized` supplies the session, upstream bytes, latencies, route, service and balancer attempts. |
| Stream `handler:log(conf)` | `PluginInstance::stream_log(&StreamLog)` uses the same revision tasks and delivery queues as HTTP. |
| `ngx.balancer.set_more_tries` | `connect_tcp` and `connect_udp` reuse the service attempt limit and skip failed targets when another is eligible. |

ATC stream schemas and translated priorities follow `kong/router/fields.lua`,
`transform.lua`, `compat.lua` and `expressions.lua`. The traditional
stream router orders match categories by cardinality and category bits,
then reduces indexed candidates by SNI, IP or port. Stream plugins use
Kong's subsystem-based protocol filter. The plugin's configured protocol
list admits its instance to the stream iterator. The iterator resolves the
instance by scope. IP restriction returns a raw stream status, which ends
preread before lower-priority scoped log handlers are collected.

The Zipkin stream log path uses the existing reporter and queue for server,
proxy and balancer try spans, with preread timing and no HTTP propagation.
Prometheus records the log-phase stream session families without a consumer
label. The fixed TCP/UDP session and queue bounds are local to the listener.

The stream corpus uses real TCP, UDP and TLS echo backends. It asserts the
selected upstream and payload and can check the upstream TLS SNI. Use a
fresh case parent when running the stream cases on the oracle.

```sh
cargo build -p kyorux -p kyorux-compat
cases=$(mktemp -d -p target)
cp -r compat/cases/ai-* compat/cases/grpc compat/cases/stream "$cases"
./target/debug/kyorux-compat run --engines kyorux,rust --rust-bin target/debug/kyorux --cases "$cases"
```

## DB-less Admin API

The Admin listener reads the same atomically published revision as the
proxy. The reload path builds its entity view from validated configuration
and runs export transformations before publishing. The request dispatcher
and serializers live under `crates/kyorux-proxy/src/control/`. Target health
uses the current balancer and its existing checker state.

When refreshing `crates/kyorux-proxy/admin-fixtures/`, run
`ghcr.io/kyoruxhq/kyorux-gateway:1.0.2` with `KONG_DATABASE=off` and
the bundled plugins. Capture `/schemas/{entity}` for the core and plugin
DAOs, and `/schemas/plugins/{name}` for each entry in
`GET /`'s `plugins.available_on_server`. Capture `/schemas/routes` for the
three router flavors, and capture plugin schema differences with
`KONG_KYORUX_PLUGIN_DEFAULTS=kong`. Configuration and endpoint fixtures
come from `GET /` and `GET /endpoints` on an empty node without any
operator-supplied secrets. Omit the generated session secret default, which
is filled at runtime. The capture used image ID
`sha256:6eade52ce67befb5fa0a72783791fa39b9959237ca3c041823b663dd0fee725a`.
Run `tools/postgres-test.py` with the native binary and decK to compare all
plugin schemas, exchange DB-less exports in both profiles and cross-import
decK dumps on a shared database. The harness compares unordered `one_of`
choices as sets and excludes the generated session secret value.
The corresponding Lua code paths at `add22e447` are in
[`docs/provenance.tsv`](docs/provenance.tsv).

Corpus cases under `compat/cases/admin` select the managed Admin listener
with `admin: true`. They compare the same JSON expectations on both engines.
The cases pin IDs for cursor assertions and normalize process fields and
timestamps.

```sh
cargo build -p kyorux -p kyorux-compat
cases=$(mktemp -d -p target)
cp -r compat/cases/admin "$cases"
./target/debug/kyorux-compat run --engines kyorux,rust --rust-bin target/debug/kyorux --cases "$cases"
```

## PostgreSQL datastore

`tokio-postgres` supplies the async PostgreSQL protocol, parameter binding,
UUID and JSONB decoding, read-only repeatable-read snapshots and serializable
Admin write transactions.
`postgres-openssl` connects it to the existing OpenSSL stack for TLS, SNI,
server verification and client certificates. There is one serialized reader
per node. With `pg_ro_host`, it reads on the replica and probes the primary
for status. The proxy uses its existing request-scoped revision pointer.

The entity reader follows `kong/db/declarative/export.lua` and
`kong/db/strategies/postgres/init.lua` at `8721e38d9`. It pages by UUID,
maps SQL foreign keys to declarative references and sets `_transform: false`
so values such as stored Basic Auth hashes stay intact. The migrated
`sm_vaults` table maps to `vaults`. Runtime rows use the default workspace
and omit expired key-auth credentials. The Admin view keeps the
stored IDs, timestamps and foreign references.

`kong/cluster_events`, `kong/global.lua` and `kong/runloop/events.lua` at
`8721e38d9` define the polling channels, overlap and not-before timestamps.
Rust rebuilds the whole revision after a due event or cache TTL. Rejected
snapshots leave the last valid revision in place.

The schema endpoint exposes Rust-only plugin options. Fields marked
`rust_only` in the schema fixture have runtime defaults but are populated
into Admin entities and declarative exports only when explicitly supplied.
A null value clears the optional field.
These include `ssl_verify` for `aws-lambda`, `http-log` and `tcp-log`, and
`kyorux_max_dynamic_orders_per_hour` and `kyorux_require_dynamic_route` for
`acme`. Leave these settings unset when sharing a database with Lua.

Admin writes use the captured Kong schema and the existing validators to
build DAO rows, resolve endpoint keys and foreign keys, and apply defaults
and transformations. PostgreSQL's migrated foreign keys, indexes and tag
triggers enforce storage constraints. The writer projects bound JSON into
those table types with `jsonb_populate_record`. Table and column names come
from the compiled schema. The same transaction records the cache keys and
balancer messages consumed by Lua. Rust publishes the validated revision
after commit.

Key Auth uses OpenSSL HKDF-SHA256 with the Kyorux labels, AES-256-SIV with
the DAO's additional authenticated data, and HMAC-SHA256 for blind
indexes. The runtime index looks up the stored representation, and the
Admin view decrypts reversible keys. `multer`, which is already in the
workspace for the PDK, parses multipart Admin bodies with JSON parts.
The [OAuth2 port](#oauth2) shares this Admin write path for credentials and tokens.

```sh
cargo build -p kyorux -p kyorux-compat
python3 tools/postgres-test.py target/debug/kyorux /path/to/deck
cases=$(mktemp -d -p target)
cp -r compat/cases/postgres "$cases"
./target/debug/kyorux-compat run --engines kyorux,rust --rust-bin target/debug/kyorux --cases "$cases"
```

## PostgreSQL migrations

`crates/kyorux-proxy/src/postgres/migrations/catalog.rs` follows
`kong/db/migrations/core/init.lua` and the bundled plugin migration indexes
at `8721e38d9`. SQL files contain the PostgreSQL statements from the
indexed Lua migrations, including the expanded workspace operations.
The runner creates UUIDs for the default workspace and cluster ID. Rust
ports the data callbacks for upstream algorithms, CA certificate digests,
legacy route paths and plugin configuration. The request-transformer
migration files use the pre-1.0 DAO interface and have no index loaded
by Kong 3.9.

`kong/db/init.lua`, `kong/db/migrations/state.lua`, and the PostgreSQL
connector at that SHA define migration ordering and `schema_meta`
bookkeeping. Rust commits each phase and its bookkeeping together. It
holds the shared `locks` row in a transaction on a second PostgreSQL
session while executing migrations. This prevents a live Rust migration
from being overtaken when its lease expires. A session advisory lock
serializes Rust bootstrap attempts before the shared table exists.

Run the migrations and PostgreSQL integration harnesses from the repository
root after building the binary. The first uses the Kyorux 1.0.2, Kong 3.8.0,
Kong 3.9.4, and PostgreSQL 16 images. The second runs both engines on the
verified-TLS Rust bootstrap. It accepts a decK path for the optional sync
and diff checks.

```sh
cargo build -p kyorux -p kyorux-compat
python3 tools/migrations-test.py target/debug/kyorux
python3 tools/postgres-test.py target/debug/kyorux
```

## OAuth2

`kong/plugins/oauth2/{handler,schema,access,daos,secret}.lua` at
`8721e38d9` defines the HTTP phases, DAO fields and PBKDF2-SHA512 format.
The priority-1400 factory validates the plugin config once per revision.
The access handler uses the existing PDK body decoders, identity headers
and log redaction. The proxy supplies the trust decision from
`trusted_ips` and the effective remote address.

The PostgreSQL adapter uses the existing connector settings and a bounded
set of primary connections. The authorization-code exchange deletes the
validated code and inserts the token in one transaction. Native codes use
an `r1.` prefix and an encoded digest of the registered redirect selected at
authorization. Rust validates the binding during exchange. Unprefixed codes
issued by Lua or earlier Rust releases use the existing registered-URI check,
even for clients with multiple URIs. Kyorux 1.0.2 looks up the complete code
without a fixed length or character format in `kong/plugins/oauth2/access.lua`
and `kong/plugins/oauth2/daos.lua` at `add22e447de89917a46c156e3523f27e11fe7352`.
The shared code column is `TEXT`, so Lua can redeem native codes using its
existing redirect registration rule. Refresh exchanges
replace the access token and either rotate the refresh token or update the
existing row. The write checks the validated token state before committing
issuance. Access expiration uses `created_at` and `expires_in`, while
the DAO TTL controls row validity, including refresh. The oracle's
migrations own constraints and cleanup triggers. Rust also uses its existing
Admin-node cleanup timer for expired OAuth2 rows. Token mutations
broadcast invalidations under `oauth2_tokens:<sha1>` in the same transaction.
The Rust access path reads current rows, and token invalidations leave the
configuration revision alone. DB-less lookups use the revision entity store
and validate the declarative TTL and access expiration before use.

Run the shared-database integration test with Docker and the oracle image.
The DB-less corpus checks validation, endpoint and authentication errors,
and anonymous upstream identity.

```sh
cargo test --locked -p kyorux --test oauth2 -- --ignored
cargo build -p kyorux -p kyorux-compat
cases=$(mktemp -d -p target)
cp -r compat/cases/oauth2 "$cases"
./target/debug/kyorux-compat run --engines kyorux,rust --rust-bin target/debug/kyorux --cases "$cases"
```

## ACME

The global `acme` plugin has priority 1705. The access handler answers
HTTP-01 challenges on matched HTTP routes before key authentication. The
OpenSSL certificate callback gives declarative SNI entries precedence and
asks ACME for a certificate before selecting the listener default. Orders
run in the background. Each revision owns a bounded queue and a cache of
parsed certificate pairs. The shared dictionary retains account keys,
challenge replies and certificates across reloads. Background work follows
the active revision.

The Rust-only `kyorux_max_dynamic_orders_per_hour` setting defaults to 50
and limits automatic new orders for names admitted by wildcard or hostless
HTTP routes. Exact plugin domains and exact HTTP route hosts do not use this
budget. The process-local counter survives reloads. Set the limit to zero
to disable it. `kyorux_require_dynamic_route` defaults to true. Set it to
false to allow dynamic orders without a matching route. Renewal and explicit
Admin orders retain their existing behavior.

The ACME client uses the existing PDK HTTP client and OpenSSL for RFC 8555
requests, RS256 and ES256 signing, RFC 7638 thumbprints and CSRs. Kong
generates 4096-bit RSA account keys and persists them as PEM. The maintained
`instant-acme` crate accepts only P-256 account keys, so it cannot reuse those
RSA accounts. The implementation adds no dependencies. [instant-acme 0.8.5
account key support](https://docs.rs/crate/instant-acme/0.8.5).

Redis reuses the shared pool with the node's Lua TLS trust configuration.
The namespace is concatenated directly with Lua's logical keys.
`kong_acme:account:<api_uri>:<base64_email>` stores a JSON object with
`key`. `kong_acme:cert_key:<host>` stores `cert` and `key`.
`kong_acme:renew_config:<host>` stores `host` and `expire_at`. Challenges
use `<token>#http-01`. The timer runs daily and checks both the renewal
record and the leaf's expiration before reusing its key for a new order.
Rust uses an owner-checked lock with a three-minute lease and a timed
order. It releases the lease when the order finishes and checks the
stored certificate again after acquiring it. This keeps slower orders from
overlapping while using the shared Kong lock key.

The end-to-end TLS test exercises a local mock CA, challenge retrieval from
the running proxy, bad nonce retry, external account binding, account and
certificate key reuse, and renewal followed by a declarative reload. The
reference is `kong/plugins/acme/{schema,handler,client,api}.lua` at
`add22e447` and `lua-resty-acme` 0.16.0 from the Kyorux 1.0.2 image.

## Node logging and shared dictionaries

The access formats follow `kong/templates/nginx_kong.lua` and
`kong/templates/nginx_kong_stream.lua` at `8721e38d9`. The Admin dispatcher
uses the same route patterns as its audit log. The proxy uses its effective
client address and existing Kong request ID. It reads the original request
line only when a configured format needs it. `SIGUSR1` rotates node logs
independently of declarative reloads. The log workers keep bounded queues and
count records they drop. See the [node settings](docs/compatibility.md#node-logs-and-shared-dictionaries)
for the defaults, formats and native differences.

The node's named dictionary budgets follow `kong/templates/nginx_kong.lua`,
`kong/templates/nginx_kong_stream.lua`, `kong/global.lua` and the Prometheus
injections in `kong/conf_loader/init.lua` at `8721e38d9`. Entity lookups have
LRUs over revision-owned indexes. Counter and byte string dictionaries
keep their existing TTLs. Prometheus stores client series and route
latencies in independently evictable records. Cluster-event deduplication
and target health histories use fixed-size records charged against their
zones. The health store allocates records only for targets with history.

The binary reuses `tracing` to direct diagnostics to the configured listener
sink. The corpus runner reuses `regex` to validate and normalize access log
fields. The existing `time` crate uses its `local-offset` feature, which pulls
in `num_threads` to initialize the process time zone safely before the log
writers start.

Run the oracle cases and the loopback microbenchmark from the repository root.
The benchmark reuses a parsed HTTP request and measures formatting and
enqueue time. It reports the median of five runs per setting with 12,800
records per run. The writer drains between batches outside the measured
interval, and the benchmark verifies that every enabled record was written.

```sh
cargo build -p kyorux -p kyorux-compat
cases=$(mktemp -d -p target)
cp -r compat/cases/access-log "$cases"
./target/debug/kyorux-compat run --engines kyorux,rust --rust-bin target/debug/kyorux --cases "$cases"
cargo test --locked -p kyorux-proxy --lib access_log_overhead -- --ignored --nocapture
```
