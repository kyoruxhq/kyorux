# Configuration compatibility

## Node configuration

`kyorux serve -c kong.conf` and `kyorux config check --conf kong.conf` load
Kong node settings. Without an explicit path, the loader looks for
`/etc/kong/kong.conf` and then `/etc/kong.conf`. Explicit CLI flags take
precedence over `KONG_*` environment variables, which take precedence over
file values and Kyorux 1.0 defaults. A canonical property takes precedence over
its deprecated alias when both are supplied. The older direct
`serve --config kong.yml` workflow keeps its DB-less, HTTP-only defaults when
there is no node file and the environment only supplies settings already
available to that workflow.

```ini
database = off
declarative_config = kong.yml
proxy_listen = 127.0.0.1:8000 reuseport backlog=16384
admin_listen = off
status_listen = 127.0.0.1:8007
nginx_worker_processes = 2
```

Relative paths are resolved from the process working directory as in Kong.
Use `#` for file comments and `\#` for a literal hash. Environment values
keep literal hashes. Quote characters in a file value are literal. Lists
split at commas and trim each item. Boolean properties recognize `on` and
`true`. Nginx boolean directives recognize `on`. Numeric TTLs and upstream
keepalive timeouts use seconds. Byte counts such as `cluster_max_payload`
take a number. Nginx directives retain their native strings such as `24m`
and `1h 30m`. Unimplemented directives are accepted and reported by name.

- `declarative_config` selects a file, and `declarative_config_string` supplies
  an inline document. A file wins when both are set. `--config` on serve and
  `--file` on check replace the file selection. With `database=off` and no
  document, a traditional node serves an empty configuration.
- `proxy_listen`, `admin_listen`, and `status_listen` accept multiple
  endpoints or `off`. Proxy listeners support `ssl`, `http2`, `reuseport`,
  `ipv6only`, and Linux `backlog`. Cleartext proxy HTTP/2 uses prior
  knowledge. `--listen` and `--listen-ssl` replace their respective
  groups and accept the same per-address flags, including `http2`.
  Status listeners accept any address, as in Kong, and serve only status
  and metrics endpoints. [Admin exposure](#admin-access-control)
  follows the configured authentication policy. Node configuration changes
  require a restart. Declarative reloads continue through SIGHUP or the Admin API.
- Listener certificate and key lists accept paths, PEM, or base64-encoded
  PEM. The loader looks for the standard fallback pairs under `prefix/ssl`
  and otherwise uses an ephemeral self-signed certificate. `client_ssl`
  configures the upstream client identity for HTTPS and `grpcs`.
  `lua_ssl_trusted_certificate` and `lua_ssl_verify_depth` configure the
  shared PDK HTTP client used by native plugins and verified Redis TLS
  connections. A failed Redis connection or verification is logged as
  `failed to connect to Redis`. See [system CA discovery](#system-ca-discovery)
  for trust sources and startup checks.
- `router_flavor`, `headers`, `headers_upstream`, `port_maps`,
  `log_level`, and `nginx_main_worker_processes` apply to the existing
  proxy settings. `real_ip_header` and `real_ip_recursive` are aliases
  for their `nginx_proxy_*` forms. `trusted_ips` authorizes address rewriting
  for the configured header.
- `proxy_protocol` on an HTTP listener requires a PROXY v1 or v2 preamble
  before HTTP, h2c or TLS. The header deadline includes this read. Rust
  caps v1 at 107 bytes and v2 at 4096 bytes including the preamble. UNKNOWN
  and LOCAL keep the socket peer. Set `real_ip_header = proxy_protocol`
  and restrict `trusted_ips` to the immediate load balancers to use the
  asserted source. Proxy routing, IP restrictions, rate limits and access
  logs use the effective address. The original peer is appended to an
  existing X-Forwarded-For chain. X-Real-IP uses the effective address.
  Trusted peers can supply X-Forwarded-Proto, Host, Port, Path and Prefix.
  The listener port mapping supplies the default forwarded port. Admin and
  Status consume the preamble and retain the socket peer for access checks
  and logging.
- `error_template_html`, `error_template_json`, `error_template_xml` and
  `error_template_plain` select proxy error pages by file path. Both engines
  interpret values that start with `inline:` or `base64:` as paths.
  Rust reads and validates the files once at startup. Each missing, unreadable
  or invalid template produces one warning and uses the built-in page.
  `kong check` prints the same warning and keeps its usual exit status.
  Restart to replace a template. Kyorux 1.0.2 reads each file on first use
  per worker and falls back on read failure.
  The first optional argument is the message and the second is the request ID.
  Use `%%` for a literal percent. As a deliberate difference, Rust escapes
  messages inserted with `%s` in built-in and custom HTML, XML and JSON error
  pages. Plain text stays verbatim and `%q` retains Lua string quoting.
  Explicit response bodies, JSON table exits and the HTTP/2 oversized-body
  page use their own formats. Rust percent-encodes gRPC exit messages in
  the `grpc-message` header.
- `dns_resolver`, `dns_hostsfile`, `dns_order`, and `dns_*_ttl` settings
  configure the proxy resolver and cache. `new_dns_client=on` selects the
  corresponding `resolver_*` properties. Both use the Rust DNS resolver.
  The resolver also applies to standalone `serve --config` nodes. To select
  address records only, set `dns_order = LAST,A,AAAA,CNAME`.
- `upstream_keepalive_pool_size` controls the Pingora idle pool budget,
  with zero disabling reuse. `kyorux_upstream_keepalive_max_idle` can set
  the budget explicitly. Pingora uses a total per-worker pool budget.
  `upstream_keepalive_idle_timeout` controls idle expiry.
- `plugins=bundled` selects the Kyorux bundled names. Explicit names and
  `off` restrict which plugins may appear in a declarative revision.
  Native plugin support and Lua sidecar delegation still determine execution.
  `vaults=bundled` includes the `env` vault. `vaults=env` enables it explicitly.
  `vaults=off` disables the backend and its declarative aliases.
  `vault_env_prefix` (or `KONG_VAULT_ENV_PREFIX`) supplies the default
  prefix for direct `env` references in node and plugin settings. List custom
  Lua vault modules in `vaults` and install them on `lua_package_path` as
  described under [plugin vault references](#plugin-vault-references).
- `role=control_plane` enables the [hybrid v1 outlet](#hybrid-full-sync)
  and PostgreSQL Admin API. HTTP, HTTPS and stream proxy listeners stay off.
- `role=data_plane` configures the hybrid full-sync client. Its cluster
  settings select the control plane address, identity, trust mode, TLS
  name and payload limit. An explicit `cluster_ca_cert` supplies PKI roots.
  Without it, a data plane uses the Lua trust roots, which default to
  `system`. `prefix` supplies the default snapshot directory for a
  node-configured data plane. `--state-dir` overrides it.

Startup, `config check` and `kong check` report explicitly supplied settings
that the native gateway cannot apply. One info line lists settings such as
nginx worker tuning and TLS session timeouts. Each behavior change gets
its own warning with the property and its effect. Unknown nginx directives
get individual warnings. Checks still succeed for accepted properties.
Invalid settings fail validation with the property name. Diagnostics name
skipped TLS selections and redact resolved vault values.

### Request limits and access rules

The HTTP body limit defaults to 100 MiB. `nginx_proxy_client_max_body_size`
overrides `nginx_http_client_max_body_size`. The latter also supplies the
Status limit unless overridden. Admin uses `nginx_admin_client_max_body_size`
with its own 10 MiB default. Sizes use decimal bytes, K or M (either case,
powers of 1024). Zero disables the transport limit. The gateway warns about
`client_max_body_size` and `nginx_client_max_body_size` and ignores both,
as Kyorux 1.0.2 does. Use `nginx_http_client_max_body_size`.

A declared oversize fails before routing and access. Proxy HTTP/1 uses
Kong's negotiated 413 error, and HTTP/2 sends the nginx HTML page. Global
response and log handlers can run. For an unknown length, the proxy counts
decoded input as it reads. An overflow aborts an in-progress upstream upload
without sending a final chunk or END_STREAM. Retries reuse the ingress count.
If a fresh upstream closes or times out before response headers, an idempotent request
can retry within the Service's `retries` budget. A bodyless request needs
no replay buffer. For an upload, Pingora retains up to 64 KiB for replay.
With `request_buffering: false`, forwarding part of an unfinished upload
prevents replay. Non-idempotent methods are never replayed after sending.
WebSocket frames after the upgrade are outside the body limit. Early local
responses can finish before the client sends the entire body. Buffering
plugins still enforce `kyorux_pre_auth_body_limit` and folder plugins retain
their independent 1 MiB cap. Admin uses nginx's HTML 413. Raw `POST /config`
also needs to fit `nginx_admin_client_body_buffer_size` (10 MiB by default)
or returns 400. Rust holds uploads in memory, including multipart data.

HTTP, proxy, Admin and Status `allow` and `deny` directives match an IP,
CIDR or `all`. A server with either rule replaces the inherited pair.
Allow runs first, and unmatched clients pass. Proxy rules use the effective
client address. Admin and Status use the socket peer. `allow_debug_header`
enables route and service metadata when the client sends `Kong-Debug`.

The HTTP and server contexts accept `client_header_timeout` and
`client_body_timeout`, both defaulting to 60 seconds. Each HTTP/1 header
has one deadline. The first includes TLS negotiation or the cleartext
protocol probe. On reuse, the next header deadline starts after the first
read. Idle keepalive connections have a separate 60-second timeout.
Explicit HTTP and server `keepalive_requests` limits apply to HTTP/1.
Admin and Status can reuse connections for requests without a body.

The HTTP/1 body timer resets on reads. The gateway acknowledges HTTP/1
`Expect: 100-continue` when it starts reading the upload and forwards the
body without asking the upstream to send another acknowledgment. After
an accepted WebSocket upgrade, Service `read_timeout` governs upstream
silence. Completed uploads can receive streamed responses while the
client stays idle.

HTTP/2 proxy uploads use per-stream timers. Access work runs before the
proxy upload timer starts. On ordinary HTTP routes with request buffering
enabled, the timeout applies when polling for the next body bytes.
Unbuffered routes can time out under upstream backpressure, as in Kyorux
1.0.2. The Rust engine streams ordinary request bodies to the upstream.
Admin body parsers also have a 30-second overall deadline.

### Header buffers and HTTP/2 limits

The HTTP, proxy, Admin and Status contexts accept `client_header_buffer_size`
and `large_client_header_buffers`. The defaults are 1 KiB and four 8 KiB
buffers. When a line crosses a boundary, the whole line must fit in the
next large buffer. The terminating CRLF counts. A line of exactly 8,192
bytes passed the wire test on both engines. One extra byte produced 414 for
a request line and 400 for a field. Nginx uses internal status 494 for
oversized fields. With `4 4k` and an initial buffer of 512 bytes, the
boundary was 4,096. Rust closes with an empty error body. The Pingora
HTTP/1 parser additionally limits the field count to 256 and the header
block to approximately 1 MiB. The oracle accepted 257 short fields.

HTTP/2 uses the same header deadline for the post-TLS preface and for
incomplete frames and header blocks. A CONTINUATION does not renew the
deadline. The connection closes on expiry because h2 exposes only complete
header blocks. Nginx can reset the incomplete stream instead. Pingora
starts the idle timer when the last active stream finishes. The default
`keepalive_timeout` and `send_timeout` are 60 seconds. A blocked socket
write closes the connection. A response waiting for flow-control credit
times out per stream. With zero or one byte of stream credit, the test
observed CANCEL in Rust and PROTOCOL_ERROR in Kyorux 1.0.2. Progress
renews the write timer. The timeout does not cap total response duration.

Both engines advertise 128 concurrent streams and refuse stream 257 when
128 earlier streams are open. Rust advertises the product of the large
buffer count and size as its decoded header-list limit. h2 counts 32 bytes
of overhead per field. Excessive lists can produce 431 or GOAWAY with
ENHANCE_YOUR_CALM. A decoded field larger than one large buffer resets
the stream. Nginx sent GOAWAY for a 9,000-byte field and for a list of
70 fields of 1,000 bytes. It does not advertise a decoded list limit.

Rust caps pending remote resets and local error resets at 32 and sets
h2's send buffer to 64 KiB per stream. h2 also bounds CONTINUATION
frames. The connection closes after 1,000 RST_STREAM frames in a
one-second window. PING and SETTINGS frames have no rate limit, because
gRPC clients use PING to measure bandwidth. h2 answers one at a time. In
the wire test, 512 rapid resets caused GOAWAY in Rust and REFUSED_STREAM
in the oracle.

Run `python3 tools/limits-test.py tree` and `python3 tools/limits-test.py oracle`
with the same Python environment as the streaming suite. Use `--explicit`
for the smaller header buffers and `--defaults` for the default timeouts.

### Lua argument limits

The four `lua_max_*` settings default to 100 and accept 1 through 1,000.
`lua_max_req_headers` and `lua_max_resp_headers` bound request and response
tables. `lua_max_uri_args` bounds decoded query arguments and
`lua_max_post_args` bounds URL-encoded form fields. Repeated entries count
separately. Explicit PDK maxima override the node defaults. Individual
request header lookups, raw bodies, JSON and multipart parsing use their
own rules. Header maps group repeated names, so their order can differ
from nginx's wire order.

The limits apply to Lua functions, key-auth, standard-webhooks,
OAuth2 parameter reads, request-termination echo, AWS Lambda and Azure
Functions payloads, request-transformer templates, response-transformer
header snapshots and query-based balancer affinity. The proxy still uses
the full request for forwarding, route selection, hop-by-hop cleanup,
request size checks, bot detection and request-termination triggers. Cache storage
keys and credential cleanup retain full inputs. Native plugins that read
raw headers or implement their own decoders can differ from Lua.

Run `python3 tools/streaming-test.py` from the repository root with Docker,
a built gateway and the Python `h2` package to check short wire cases against
Kyorux 1.0.2, beta 3 and the current binary. Use `--defaults` for the
75-second scenarios, `--signal reload` or `--signal drain` for process
lifecycle checks, and `--raised-body-timeout` for the successful gRPC and
HTTP/2 uploads with a longer client body timeout.

### Downstream TLS policy

The default remains intermediate with TLS 1.2 and 1.3. `modern` selects
TLS 1.3, `fips` selects Kong's TLS 1.2 cipher expression, and `old` enables
legacy TLS with OpenSSL security level zero. The FIPS profile selects
ciphers and does not enable a FIPS provider. Named profiles replace global
and shared protocol and preference settings and the global cipher list.
They also replace DH parameters except under `old`. The modern profile
leaves shared cipher directives available for servers that enable TLS 1.2.
Rust treats a shared cipher directive as overridden when a named profile
supplies its own list. Kyorux 1.0.2 can reject that configuration as a
duplicate nginx directive. Checks and startup warn once per overridden
key whose value differs from the profile. Use `ssl_cipher_suite = custom` for
`ssl_protocols`, `ssl_ciphers`, `ssl_prefer_server_ciphers` and
`ssl_dhparam`. HTTP and stream context directives override custom settings.
The proxy, Admin, Status and stream server prefixes (`nginx_proxy_`,
`nginx_admin_`, `nginx_status_`, `nginx_sproxy_`) take precedence.
`ssl_ciphers` controls TLS through 1.2. TLS 1.3 uses the existing suite list.
DH parameters accept PEM files, base64 PEM and standard FFDHE and MODP
groups. OpenSSL accepts mixed cipher expressions and the gateway warns
about skipped names, including TLS 1.3 names in `ssl_ciphers`. When the
security level blocks TLS 1.0 and 1.1, the gateway warns and retains the
usable protocols. A custom cipher expression that explicitly selects
`@SECLEVEL=0` preserves requested legacy protocols as on Kyorux 1.0.2.
A list with no usable selection fails startup.

Session tickets and the session cache stay off. Every connection must
authenticate against the active revision.

## Folder plugins

`kyorux_plugin_dir` names a folder with your own plugins as WebAssembly files.
They work without a Lua sidecar, next to the bundled plugins, and in DB-less,
PostgreSQL and hybrid nodes. See [plugins from a folder](plugins.md) for the
settings, the limits and how to port a Lua plugin.

| Your plugin | How to run it |
| --- | --- |
| Ported to Rust | Folder plugin |
| Lua, not ported | [Lua sidecar](specs/rust-engine.md#lua-sidecar-delegation) |
| Lua code in `pre-function` or `post-function` | Built in, no sidecar |
| Uses stream or certificate phases, its own entities, migrations or Admin API endpoints | Not supported. Stay on Kyorux 1.0 |

The sidecar runs the entire plugin chain of a route. It does not know folder
plugins, so a route cannot combine a folder plugin with a plugin that needs
the sidecar. The configuration is rejected with both names. Lua files in
the folder are ignored.
Each delegated request uses a fresh connection. Each connection attempt
has a 2-second limit including DNS, with at most one retry. A POST is not
retried once it was sent. Service read and write timeouts still apply.

## System CA discovery

`lua_ssl_trusted_certificate` defaults to `system`. The gateway snapshots
system certificates once at startup, including for `serve --config`.
Restart after changing trust files. The engine first loads `SSL_CERT_FILE`
(a PEM bundle) and `SSL_CERT_DIR` (colon-separated OpenSSL hash directories).
Both can contribute certificates. Unreadable explicit paths and malformed
bundles cause an error. If neither source supplies certificates, the engine
uses the first installed bundle in Kyorux order.

1. `/etc/ssl/certs/ca-certificates.crt` (Debian, Ubuntu, Gentoo)
2. `/etc/pki/tls/certs/ca-bundle.crt` (Fedora, RHEL, Amazon Linux)
3. `/etc/ssl/ca-bundle.pem` (openSUSE)
4. `/etc/pki/tls/cacert.pem` (OpenELEC)
5. `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem` (CentOS, RHEL)
6. `/etc/ssl/cert.pem` (Alpine, OpenBSD)

If `system` is requested and no bundle is found, the gateway logs at
`info` and continues startup with any explicit roots in the list.
`config check` accepts the missing bundle silently. Verified TLS connections
to public endpoints fail unless another configured source trusts the issuer.
Install `ca-certificates` or supply a trust source explicitly. For private roots alone, set
`lua_ssl_trusted_certificate = /path/to/ca.pem`. To include both sets, use
`lua_ssl_trusted_certificate = system,/path/to/ca.pem`.

This list supplies verified native plugin HTTP requests (including OIDC,
AI, Azure Functions and ACME), Redis, PostgreSQL, LDAP and hybrid PKI
connections without a cluster CA. Shared cluster mode still pins its leaf.
Each client retains its verification settings, including disabled verification
for HTTP Log. Verified HTTPS, gRPC and stream upstreams use the configured
service CA list or system certificates independently of the Lua list.
On a private-only node without system roots or service CAs, verified
upstream connections fail closed.

## Node logs and shared dictionaries

Kong node configurations use these destinations and access formats by default.
Relative destinations resolve under `prefix`. Use `off` to disable a log and
`/dev/stdout` or `/dev/stderr` to use the process streams. Access destinations
accept a format name after the path.

| Listener | Access setting and default | Error setting and default |
| --- | --- | --- |
| HTTP proxy | `proxy_access_log = logs/access.log` (`kong_log_format`) | `proxy_error_log = logs/error.log` |
| Stream proxy | `proxy_stream_access_log = logs/access.log basic` | `proxy_stream_error_log = logs/error.log` |
| Admin API | `admin_access_log = logs/admin_access.log` (`kyorux_admin_log_format`) | `admin_error_log = logs/error.log` |
| Status | `status_access_log = off` (`combined` if a path is set) | `status_error_log = logs/status_error.log` |

- The default proxy format logs the method, normalized path, protocol,
  status, body bytes, referer, user agent and Kong request ID. Set
  `kyorux_access_log_query = on` to use the original request line.
- Admin access logs use route patterns like `/consumers/:consumers/key-auth`.
  `admin_access_log = logs/admin_access.log combined` restores the original
  request line and standard combined fields. The Admin audit log has its own
  settings and format.
- `basic` reports the stream transport, status, bytes in both directions and
  session duration. Rust records one line per native TLS session. Kyorux can
  log the external and internal Unix socket sessions separately.
- `nginx_http_log_format` and `nginx_stream_log_format` accept a named format
  built from supported access log variables. Supported HTTP fields include
  request headers, request targets, status, body bytes, upstream address and
  status, and request, upstream connect, header and response durations.
  Upstream fields describe the latest attempt. nginx `escape=default`,
  `escape=json`, and `escape=none` are available. Unsupported variables,
  destinations with variables, and extra directive arguments produce a
  configuration error naming the property.
- `log_level` filters native diagnostics. Error messages and context use the
  Rust handlers and Pingora's failure types. File destinations reopen on
  `SIGUSR1`. A failed reopen keeps the old file descriptor. Each worker queue
  holds up to 256 records, with a 16 KiB limit per record. A full queue or
  failed write increments `kyorux_node_log_dropped_total` for the relevant log
  at `/metrics`. Disk and process stream writes run on dedicated writers.
  The direct CLI workflow keeps access logging off and diagnostics on stdout
  when it uses its legacy defaults.

`mem_cache_size` sets the byte capacity of each of the two lookup caches
`kong_core_db_cache` and `kong_db_cache`. A lookup that misses or was evicted
can still read the active revision's entity index. Lookups by ID, and by API
key without credential encryption, always use that index. Miss dictionaries have
independent budgets. The node shares configured budgets across its workers.
The native entity caches and health history belong to the revision that uses
them.

`nginx_http_lua_shared_dict` and `nginx_stream_lua_shared_dict` accept
`name size` and additional declarations separated by `; lua_shared_dict`.
For example, `nginx_http_lua_shared_dict = prometheus_metrics 10m` resizes the
HTTP metrics store. Use `stream_prometheus_metrics` in the stream property
for the stream metrics store. `resolver_mem_cache_size` sizes the DNS cache.
Native dictionaries charge for keys, values and entry metadata and evict
least recently used entries under pressure. nginx's slab allocator can evict
at a different point. Healthchecks and cluster-event deduplication use the
configured `kong_healthchecks` and `kong_cluster_events` budgets. Rust also
accepts sizes for the reserved Kong zones. With the stock Lua templates,
re-declaring a built-in zone in an injected directive produces a duplicate
zone error. Use `mem_cache_size` for the two built-in entity caches when
sharing node config with the oracle.

Worker coordination uses native synchronization. OIDC's typed caches and
coordination stores use the limits described in the
[OIDC section](#native-kyorux-oidc). Those stores have independent admission and
expiry rules for live login and logout records.

## PostgreSQL

Traditional nodes run with `database = postgres` and Kong's existing
`pg_*` settings. Rust and Kyorux 1.0 Lua nodes can share a database
migrated by either engine. Configuration reads
use read-only, repeatable-read transactions. With no `pg_schema`, Rust honors
PostgreSQL's search path. The default workspace and global CA certificates are
loaded.
The `--config` option selects DB-less operation unless `database` was
set explicitly. In PostgreSQL mode, a declarative source in `kong.conf`
has no effect and `--state-dir` is unavailable.

The primary connection uses `pg_host`, `pg_port`, `pg_user`, `pg_password`,
`pg_database` and `pg_schema`. An environment vault reference can supply
the password. Set `pg_ro_host` to direct configuration and event reads to a
replica. Replica connection values inherit their primary counterparts
unless set. The replica TLS flags `pg_ro_ssl` and `pg_ro_ssl_verify`
default to off, as on Kyorux 1.0.
In Rust, `pg_ssl = on` requires TLS on the primary connection.
`pg_ro_ssl = on` does the same on the replica. If the endpoint cannot
negotiate TLS, connection setup fails. For an endpoint that uses plaintext,
explicitly set its SSL flag to `off`. The existing
`kyorux_pg_ssl_required` and `kyorux_pg_ro_ssl_required` settings also
require TLS and must be off or unset to use plaintext.
`pg_ssl_verify` and `pg_ro_ssl_verify` still default to off. Turn on the
endpoint's verify flag to check the server certificate and hostname using
`lua_ssl_trusted_certificate`. Client certificate pairs use `pg_ssl_cert`
and `pg_ssl_cert_key` and their replica counterparts.

`pg_timeout` bounds connection setup and individual reads, in milliseconds.
`pg_keepalive_timeout` controls how long an idle connection is retained.
Zero keeps it indefinitely. A zero `pg_pool_size` disables reuse. The
reader uses one serialized connection per endpoint, within any positive
`pg_max_concurrent_queries` or `pg_pool_size` limit. It has no query or
connection pool. The `cluster` rate-limiting policy uses its own connections. Admin writes use a bounded queue on the same actor.

`db_update_frequency` sets the polling interval. The reader overlaps
polls by at least one second or `db_update_propagation`, whichever is larger,
and honors each event's stored not-before timestamp. Each refresh reads
the committed state visible to its database endpoint. A positive
`db_cache_ttl` also triggers full snapshot refreshes. Initial startup and
recovery after a failed database poll load a full snapshot. A failed
read or revision build leaves the last valid revision active. Known
key-auth expiration times still apply during an outage. A node without
an active revision returns 503 from the proxy until its first valid load.
`rate-limiting` and `response-ratelimiting` accept `policy: cluster` on
traditional PostgreSQL nodes. Lua and Rust nodes on the same database share
the counters. As in Kong, DB-less nodes, control planes and data planes
reject the policy with `expected one of: local, redis`, and `sync_rate` must
stay at -1.

- Usage is read before each request from `pg_ro_host` when it is set, so
  replica lag delays the counters. Increments always go to the primary
  after the decision. Concurrent requests can exceed a limit, as in Kong.
- The node clock selects the window and the database clock sets the row
  lifetime. Keep node clocks synchronized, above all for `second` limits.
- When a lookup fails or exceeds `pg_timeout`, `fault_tolerant: true` lets the
  request pass without rate-limit headers and `false` returns 500. Failed
  increments are logged and lost. On a read-only primary, the counters stop.
- Lookups use up to 8 connections and increments up to 4, apart from the
  configuration reader. They open on first use. A positive
  `pg_max_concurrent_queries` lowers each of these limits.
- As in Kong, a row expires one period length after its first charge. In a
  31-day month, a `month` counter can restart on the last day.
- A node with an Admin listener deletes expired `ratelimiting_metrics` rows
  every 5 minutes. Kong has no expiry for `response_ratelimiting_metrics`,
  so delete old rows from that table yourself.

Embedded pre-function and post-function chunks compile before a PostgreSQL
revision is activated, using the node's `untrusted_lua` settings.

The Admin API reads the active revision and applies the same
[access control](#admin-access-control) as DB-less nodes. `GET /` identifies
`configuration.database` as `postgres`. `GET /status` on either
listener reports `database.reachable` from the last primary probe.
Readiness requires a revision and a reachable primary. The data plane
continues serving its last valid revision when readiness fails.
`kyorux_readiness_pg_timeout` accepts 0 to 2147483647 milliseconds. Zero
(the default) retains the normal polling behavior. A positive budget bounds
the readiness query including time queued on the primary connection.
Concurrent callers share the result for one second. A failed or timed-out
probe returns 503. DB-less nodes ignore the database budget.

On the Status listener, `POST /status/ready` accepts changes from loopback
or a peer matching the local socket address. Forwarding headers cannot
grant access. Other peers receive 403. Use `status=draining` to return 503
from readiness for an hour. An optional integer `ttl` of 1 to 2147483 sets
the duration in seconds. Zero keeps the node draining until a local
`status=ready` POST resumes normal checks.

The traditional Admin API supports collection POST, entity PATCH, PUT
and DELETE, and nested writes for services, routes, consumers, plugins,
upstreams, targets, certificates, SNIs, CA certificates, keys, key sets,
environment vaults and the credential tables read by Rust. PUT replaces
an entity or creates it under the requested ID or endpoint key. The
target PUT follows Kong's PATCH behavior. PATCH merges record fields and
replaces arrays, sets and maps. Entity pages keep Kong's tag filters and
pagination. Admin writes accept JSON, URL-encoded and multipart forms.
With Admin authentication enabled, writes require an `rw` token. The
existing audit logger captures the token identity and the actor from a
trusted KyUI token. Both GET and POST `/config` return 400 in PostgreSQL mode.

Writes target the primary, including nodes configured with `pg_ro_host`.
Rust validates the candidate revision and commits the mutations and Kong
cluster events in the same transaction. The new revision is published
locally before the success response, and other nodes consume the events
through their normal pollers. The local reader uses the primary until
the replica has replayed through the write. Manual upstream target health
uses the `balancer:post_health` channel. A node with an Admin listener
also clears expired key-auth rows, OAuth2 tokens and authorization codes,
rate-limiting counters and cluster events periodically.

Key Auth accepts the existing Kyorux encryption settings in PostgreSQL
mode. Use the same `kyorux_credential_encryption_key`, mode and legacy
lookup settings across the cluster. In `encrypt` mode the database stores
deterministic AES-256-SIV ciphertext and the authorized Admin API returns
the original key. In `hash` mode it stores and returns the HMAC-SHA256 index,
and creation requires an explicit key. Both modes address key-auth
credentials by UUID and reject stored ciphertext or indexes as proxy
credentials. Kong's cluster cache invalidation keys use plaintext in
`encrypt` mode and the index in `hash` mode. Basic Auth and OAuth2 credential
writes store the Lua DAO's password and optional client-secret hashes.

Additional workspaces remain outside this phase. Plugin and entity feature
limits still apply. `DELETE /cache` and
`DELETE /cache/{key}` refresh the local snapshot. Native lookup-cache entries
are internal. `GET /cache/{key}` returns 404.

### Database migrations

`kyorux migrations bootstrap` installs the Kong 3.9 schema and the
migrations for the plugins selected by the Kong `plugins` setting. The default
`bundled` selects all bundled migrations. A database bootstrapped by
Kong 3.8.0 or 3.9.4 can be upgraded with `kyorux migrations up` and
`kyorux migrations finish`. Either engine can finish migrations started by
the other. `list` reports executed, pending and available migrations and
returns 3 for an unbootstrapped database, 4 for pending migrations, and 5
when new migrations are available. `status` emits JSON.

Migrations use the primary `pg_*` connection settings and honor `-c` /
`--conf` and the normal `KONG_*` overrides. They share the `migrations`
row in Kong's `locks` table. `--db-timeout` overrides `pg_timeout` in
seconds. `--lock-timeout` controls the lock lease and the wait in `up`
and defaults to 60 seconds. `reset` prompts on a terminal and requires
`--yes` for non-interactive use. It drops and recreates the selected schema
or drops the tables when the database role lacks schema-level privileges.
`bootstrap --force` resets a bootstrapped database before reinstalling.

Custom Lua migration modules, pre-1.0 migration commands, and Lua's Nginx
prefix preparation and stack traces are outside the Rust command's scope.

### Configuration commands

`kong config db_export [file]` and `kong config db_import file` use the primary
database. Without `-c`, they and `kong vault get` read the node configuration
file of the gateway that runs in the prefix. Lua reads `.kong_env` there. Rust
does not see `KONG_*` variables that were set only for the running process.

The export has Kong's format: flat entities, foreign IDs and
`_transform: false`. Both engines import it. decK rejects every file with
`_transform: false`, including the ones Lua writes: use `deck gateway dump`
against the Admin API instead. The file contains credentials. As a deliberate
difference from Kong, which leaves the mode to the umask, it is created with
mode 0600 and one line on stderr says that it contains credentials. To read it
from another account, for example in a job that shares a volume, change its
mode or owner. Compared with Lua's file it leaves out the null `ttl` and
certificate `snis` fields and the deprecated `redis_*` copies of
`config.redis`, which Lua adds again on read.

With `kyorux_credential_encryption` in `encrypt` mode the file holds API keys
in cleartext, as in Lua. In `hash` mode it holds their index, which only a node
with the same master key accepts. The command does not replace a file. ACME storage rows, disabled filter chains and additional workspaces
are not exported. Enabled filter chains make the command fail.

The import upserts by ID and leaves other entities in the database. IDs follow
Kong's rules, so an entity without an ID or a name is new on each import. The
command differs from Lua in these points:

- One transaction covers the whole file. Lua keeps the rows it stored before
  an error.
- The resulting configuration must be valid together with the rows already in
  the database.
- Running nodes of both engines receive cluster events and apply the change.
  Lua sends none.
- With credential encryption on, API keys are stored encrypted. Lua stores
  the cleartext of a file with `_transform: false`.
- The absolute expiration in `ttl` is kept. Lua drops it, so the API
  keys it imports never expire.
- References to secrets that the command cannot read are stored with a warning
  on stderr. Lua does not check them. Other plugin errors reject the file.
- OAuth2 authorization codes are rejected. Kong never exports them.
- No anonymous report is sent.

For a DB-less node, `kong vault get` finds named vaults in the configured
declarative file, not in a configuration received through `POST /config`.

## Embedded serverless functions

The HTTP `pre-function` and `post-function` plugins accept Kong's
`certificate`, `rewrite`, `access`, `header_filter`, `body_filter`, and
`log` arrays. Certificate and rewrite use only global instances. A
consumer scope is invalid. The Rust declarative loader accepts the legacy
`config.functions` alias for `config.access` when `access` is absent, logs
a deprecation warning, and exports the canonical field. Kyorux 1.0.2
rejects the legacy name in a declarative document.

- `untrusted_lua = sandbox` is the default. The baseline uses Kong's
  restricted Lua library entries, including the clock and calendar
  functions in `os`. There is no filesystem or process access through
  those libraries. The sandbox blocks dynamic loading, debugger access,
  FFI, and access to the native string metatable.
- `untrusted_lua_sandbox_requires` enables individual modules from
  `bit`, `cjson`, `cjson.safe`, `table.clear`, and `table.new`.
  The JSON modules expose encode, decode, and the null value.
  `untrusted_lua_sandbox_environment` allows `bit`, `print`,
  `rawequal`, `rawget`, `setmetatable`, `table.clear`, `table.new`,
  and paths to the baseline functions. Other entries are rejected by name.
- `untrusted_lua = off` rejects serverless plugin configuration using
  Kong's disabled-Lua error text. Kyorux 1.0.2 can accept the declarative
  file and raise that error when the plugin runs.
- `untrusted_lua = on` enables ordinary Lua standard libraries and Lua
  module loading, including filesystem and subprocess access. The
  embedding omits debug, FFI, native modules, LuaJIT control, and
  process-wide exit and locale setters. The sandbox lists have no effect
  in this mode.

The native runtime uses [the PDK mappings and resource limits in
PORTING.md](../PORTING.md#serverless-functions). Control access to serverless
configuration as code deployment. LuaJIT's library isolation and quotas
run inside the gateway process.

## DB-less Admin API

Set `admin_listen` in `kong.conf`, `KONG_ADMIN_LISTEN`, or
`--admin-listen` to select listeners. `GET /`, `GET /status`, and
`GET /endpoints` provide node metadata with Kong's configuration redaction.
`GET /plugins/enabled` lists the configured plugin inventory. The Prometheus
exporter is also available on the Admin listener at `/metrics` when the
plugin is loaded.

The API reads services, routes, consumers, plugins, upstreams, targets,
certificates, CA certificates, SNIs, ACLs, vaults, keys, key sets, and
key-auth, basic-auth, hmac-auth, JWT, and OAuth2 credentials from the active
revision. Collections
support Kong's `size`, `offset`, and `tags` parameters. Commas require all
tags and slashes require any tag. A filtered page can be empty and still
include a continuation link. The oracle can return 500 when a filtered
page includes a row whose tags are null. Explicit empty tag arrays are
preserved. The standalone `/tags` index uses deterministic entity order.
Nested collections and foreign-entity links use the same revision as
top-level reads. With authentication off or an `rw` token, the API exposes
credential values with the transformations applied at import, including basic-auth
password hashes and opted-in OAuth2 secret hashes. Referenceable plugin
configuration returns the original vault references.

`GET /config` returns a `config` string containing declarative YAML with
foreign IDs and `_transform: false`. Use `GET /status` for
`configuration_hash`. Entity mutations use Kong's DB-less errors.
`POST /config` returns imported entity maps on success and supports
`flatten_errors=1` for problems tied to submitted entities. The
[KIC check](kic.md) covers the controller workflow and tested payloads.
Operational target health overrides use `PUT .../healthy` and
`PUT .../unhealthy` on the active balancer. An activated revision starts
with fresh health state.

Entity and plugin schema reads use captured oracle responses. Validation
combines schema checks with Rust's existing declarative and native plugin
validation. Lua-only custom validators, API operations outside the
DB-less management surface and Kyorux credential encryption at rest
are outside this port. CA certificate entities and service-level CA references
are available in reads, configuration imports and exports. Other backends
and unsupported runtime options remain subject to the engine's existing
config validation. Pingora reports
its proxy counters and has no Lua VM or Nginx memory statistics. DNS
balancer reporting reflects the peer selected by the Rust resolver.

### Admin access control

**Authentication defaults to off.** On a non-loopback Admin listener,
`kyorux_admin_exposure = warn` (default) permits unauthenticated access
and prints a warning. Anyone with access can read secrets and replace the
configuration. Set `error` to refuse startup, even with TLS. This check runs
at startup and skips `config check` and data planes. With auth enabled, a
non-loopback cleartext listener prints a TLS notice. Use TLS or a private
network behind a TLS terminator.

Example node settings for a DB-less gateway with a mounted token file and
a writable prefix follow. The corresponding `KONG_*` environment variables
work too.

```ini
database = off
admin_listen = 127.0.0.1:8001
kyorux_admin_exposure = error
kyorux_admin_auth = on
kyorux_admin_auth_tokens_file = /run/secrets/admin-tokens
kyorux_admin_audit_log = logs/admin_audit.log
kyorux_admin_audit_reads = off
```

Use one `name:role:sha256-hex` per line, with blank lines and whole-line
`#` comments allowed. `kyorux_admin_auth_tokens` takes a comma-separated
list. Names match `[a-z0-9][a-z0-9._-]{0,62}`. Use high-entropy tokens and
hash the exact bytes without a trailing newline. A plaintext bootstrap
token in `KONG_KYORUX_ADMIN_AUTH_TOKEN` must be at least 32 bytes and
replaces an inline `env` entry with role `rw`. Duplicate names or digests,
invalid entries, unreadable files and enabling auth without tokens fail
validation. Rust also rejects malformed security booleans. Restart to
rotate tokens. `GET /` masks token hashes, the request debugging token and
any configured credential encryption key. It omits the plaintext Admin token
and reports the audit, exposure, encryption mode and legacy lookup settings.
Credential encryption is available for DB-backed Key Auth.

Send exactly one `Kong-Admin-Token` or `Authorization: Bearer` credential.
Authentication covers all Admin endpoints, including plugins and local
requests. Missing, unknown and ambiguous credentials return 401 with
`WWW-Authenticate: Bearer realm="kong-admin"`. Kyorux has no lockout or
Admin rate limiter. The separate Status listener requires no token.

- `rw` reaches the normal handlers. `ro` allows GET and HEAD only.
  Other methods return 403 before body parsing or dispatch, including
  KyUI's `POST /schemas/services/validate` probe. Export, raw cache entries,
  ACME storage, session storage and proxy-cache reads require an `rw` token.
  Read-only JSON masks schema secrets and their legacy field names, ACME
  storage credentials, OIDC authorization parameters, transformer values,
  active healthcheck header values and configured Lua source with `<redacted>`.
  This field-based filter cannot detect secrets embedded in arbitrary strings.
  Unexpected text bodies are
  withheld except for Prometheus metrics.
- With auth enabled, only origins derived from `admin_gui_url` receive
  CORS credentials. A matching OPTIONS request with
  `Access-Control-Request-Method` and neither credential header receives
  204 without authentication or auditing.
- With auth off, the Admin API refuses requests that a web page could send
  through a browser. On a loopback connection, `Host` must be `localhost`, an
  IP literal or a name listed in `kyorux_admin_allowed_hosts` (comma-separated,
  without ports or wildcards). Other listeners accept any name, so Compose and
  Kubernetes service names work. A configured list applies to every
  connection. An absolute request target must agree with the connection scheme
  and any `Host` header. When a write includes `Origin`, its scheme, host and
  effective port must match the request, and `Sec-Fetch-Site`, if present, must
  be `same-origin`. Command-line tools and controllers send neither header and
  can use form-encoded, multipart, JSON and YAML bodies.
- Authenticated nodes append one JSON line per write and every 401/403,
  plus GET and HEAD with `kyorux_admin_audit_reads = on`. Paths are relative
  to `prefix` unless absolute. Use `off` to disable the log. Standard output
  and error require `nginx_daemon = off`. The `kyorux.admin_audit` event
  contains UTC time, token name and role, method, route pattern, status,
  peer IP, request ID and hostname. Unauthenticated attempts use `-` for
  name and role. Paths, queries, bodies and credentials stay out of the log.
- **KyUI extension**. The optional fourth field in
  `console:rw:<sha256-hex>:actor` follows `docs/specs/admin-console.md`
  section 7 at `8721e38d9`. Only flagged tokens can supply an audit
  `actor` via a single `X-Kyorux-Actor` matching `[A-Za-z0-9._@+-]{1,128}`.
  The pinned Lua implementation and 1.0.2 image reject fourth fields.
  Use three fields for configurations shared with that image.

The reference is `kong/kyorux/admin_auth.lua`, `kong/kyorux/redact.lua`
and `kong/api/api_helpers.lua` at `add22e447`. The shared cases under
`compat/cases/admin-auth` use the same Admin environment on both engines.
The Rust process tests cover trusted actor attribution separately.

## Declarative configuration

`kyorux config check --file kong.yml` validates the supported subset of Kong
DB-less formats `"1.1"`, `"2.1"`, and `"3.0"`. It accepts YAML and JSON, including
flattened exports and nested declarations. References resolve by the target's
name (username for consumers) or by UUID. An explicit reference inside a nested
entity must agree with the enclosing entity. Errors use zero-based input paths.
Repeated mapping keys use the last value in YAML and JSON, including nested
plugin settings. The `cluster_id` entry under `parameters` is retained as Kong
export metadata. Null upstream `client_certificate` and active health check
`https_sni` fields count as unset.

For `"1.1"` and `"2.1"`, the loader normalizes prefix paths and detects
implicit regex paths on both top-level and nested routes. It applies Kong's
legacy percent decoding for regexes, including escaping decoded regex
metacharacters. This migration runs before validation for every HTTP router
flavor, even with `_transform: false`. Use a `~/` prefix to mark regex paths
in `"3.0"`.
The loader accepts OAuth2 client credentials in declarative configuration.

Kong's UUID v5 namespace and seeds apply to named services, routes, consumers
and plugins with string references or implicit nesting. Plugin UUID references
written as `{id: ...}` fill the same seed slot as a string UUID. Kong omits
object-valued references from its seed, which can collapse distinct scopes.
UUIDs for entries that Kong assigns a random ID depend on their input paths
here. Moving or reordering such entries changes their generated IDs. Supply
explicit IDs where stability across edits matters. An omitted key-auth key
produces a random 32-character hexadecimal key at load time.

Service `url` supplies the scheme, host, port and path and replaces explicit
values for those fields. As in Kong's LuaSocket shorthand, URL userinfo and
path parameters, query and fragment after a slash have no effect. An absent
path stays absent. An explicit `https` protocol without a URL uses the service
schema's default port of 80, while an HTTPS URL defaults to 443.

HTTP routes can proxy to HTTP, HTTPS, gRPC and gRPC over TLS services.

### Upstream TLS

HTTPS (including secure WebSocket upgrades), GRPCS and TLS services accept
`tls_verify`, `tls_verify_depth` (0 to 64 intermediates), `ca_certificates`
and `client_certificate`. Verification defaults to off. An explicit CA list
uses the Nginx default of one intermediate when the depth is unset. With verification
enabled, the service's CA UUID list replaces the node's upstream trust
store. An empty list trusts no CA. A missing or null list uses
[system CA discovery](#system-ca-discovery), preserving the engine's
existing default. Kyorux 1.0 starts with an empty HTTP proxy trust store.
Declare private roots explicitly for portable configurations. A missing CA
or client certificate reference rejects the candidate configuration.
HTTP certificate or name verification failures return 502 and log the
upstream connection error.

The HTTP, gRPC and stream upstream policies use the following directive
prefixes. The server setting takes precedence over the shared setting.

| Transport | Shared prefix | Server prefix |
| --- | --- | --- |
| HTTPS | `nginx_http_proxy_ssl_` | `nginx_proxy_proxy_ssl_` |
| GRPCS | `nginx_http_grpc_ssl_` | `nginx_proxy_grpc_ssl_` |
| Stream TLS | `nginx_stream_proxy_ssl_` | `nginx_sproxy_proxy_ssl_` |

Append `protocols`, `ciphers` or `conf_command`. The same protocol and
cipher validation as the downstream policy applies. A configured
`CipherString` overrides the TLS 1.2 and earlier cipher list.
`Ciphersuites` selects TLS 1.3 suites. Unsupported OpenSSL commands
produce a named startup and check warning. Explicit HTTP and gRPC
policies use Pingora's virtual socket interface, which omits the native
TLS digest and socket descriptor. The gateway checks certificate depth,
names and gRPC ALPN before handing the connection to Pingora. The stock
connector remains the default for unconfigured HTTP and gRPC services.
Virtual sockets can limit connection reuse.

`lua_ssl_protocols` and its HTTP override `nginx_http_lua_ssl_protocols`
control the shared plugin HTTP client, Redis, PostgreSQL, TLS log
transport and active TLS probes. This applies even when verification
is disabled. The stream Lua override and other Lua SSL directives
retain warnings. Independent clients such as hybrid clustering and
LDAP use their own transport settings.

The service client certificate takes precedence over the matching
Upstream's `client_certificate`, followed by the configured node
`client_ssl` identity. Certificate entities can include an intermediate
chain. The selected Host supplies the TLS name for HTTP proxying. Stream
TLS uses the selected target, upstream host header or preserved incoming
SNI. Configured TLS connection pools are isolated by service and revision,
in addition to the upstream address, TLS name and transport. Reloading a
CA or client identity entity creates a fresh pool namespace. Established
requests retain their starting revision. Node-level identity and system
trust file changes require a restart.

Service CA and client certificate references are preserved by declarative
imports, Admin API reads and exports, PostgreSQL and full hybrid snapshots.
Kyorux 1.0.2 limits service TLS fields to HTTPS and TLS in its schema.
Rust additionally accepts these fields for GRPCS.

On Linux with more than one proxy thread, each worker accepts HTTP and HTTPS
connections on its own socket and keeps its own upstream connection pool.
Linux distributes new connections with `SO_REUSEPORT`. A persistent client
stays on one worker, so a few busy clients may not use every core. As with
nginx, a listener with `reuseport` sets the option before binding, so another
gateway on the same host can bind the same address with `reuseport` too.

The direct CLI workflow uses an idle connection pool of 128 per worker.
Node configuration can set the pool budget. Uneven traffic can increase
upstream reconnects and TLS handshakes. Pool keys isolate TLS names and verification settings.
All workers share the active revision, DNS cache, balancers, metrics,
shared dictionaries, proxy cache and OIDC state. Tracing and log plugins
run on the request's worker and enqueue into the request revision's shared
export queues. Single-thread and non-Linux deployments retain one Pingora
proxy service. The Linux binary uses mimalloc for Rust allocations at all
thread counts. See the
[worker scaling measurements](../bench/scaling.md).

Enable HTTPS alongside HTTP with an explicit PEM fallback pair.

```sh
kyorux serve --config kong.yml --listen-ssl 0.0.0.0:8443 \
  --ssl-cert default-chain.pem --ssl-cert-key default-key.pem
```

Declarative `certificates` accept a leaf-first PEM chain and a matching
unencrypted PEM key. An optional `cert_alt` and `key_alt` pair must use a
different key type. Nest SNI objects under their certificate, or put them
in the top-level `snis` list with a certificate UUID reference. Omitted
certificate IDs are random, and omitted SNI IDs derive from the SNI name
using Kong's UUID v5 namespace. SNI lookup uses the exact name, a wildcard
replacing the first label of names with at least three labels, a wildcard
replacing the last label, then the literal `*` entry. With no SNI or no
match, the listener serves the CLI fallback. SIGHUP and `POST /config` update
declarative pairs for subsequent handshakes. Restart the process to change
the CLI fallback files.

See [downstream TLS policy](#downstream-tls-policy) for listener overrides.
A node listener with `http2` enables HTTP/2 negotiation. HTTPS requests forward `X-Forwarded-Proto: https` based on the
actual connection. Plain HTTP on an HTTPS-only route produces the
configured redirect or a 426 with an `Upgrade` header and Kong's error
message. Pingora writes the HTTP/1.1 `Connection` header from its keepalive
state. Redirect responses have an empty body.

Kyorux key encryption at
rest applies to PostgreSQL mode.

### gRPC

Use the Service protocols `grpc` for cleartext HTTP/2 or `grpcs` for
HTTP/2 over TLS. Both use port 80 when the Service omits a port, including
in the `url` shorthand. Both protocols require a null `path`.
Upstream `grpcs` uses SNI from the selected upstream authority and supports
the Rust [upstream TLS settings](#upstream-tls). Verification defaults to off.

Enable HTTP/2 per proxy address in `kong.conf`.

```ini
proxy_listen = 127.0.0.1:8000 http2, 127.0.0.1:8443 ssl http2
```

`KONG_PROXY_LISTEN` replaces the file value. `--listen` replaces the
cleartext addresses and `--listen-ssl` replaces the TLS addresses. Include
`http2` on each CLI address that should accept HTTP/2. With the Kong node
defaults, HTTP/2 is enabled on the TLS proxy address at port 8443.
Cleartext HTTP/2 uses prior knowledge, and TLS clients select `h2` via ALPN.
Both listeners also accept HTTP/1.1. Use the node certificate settings
for TLS identities. The gRPC upstream policy uses the `grpc_ssl_*` directives.

Native Routes use `protocols: [grpc]`, `[grpcs]`, or `[grpc, grpcs]`.
A gRPC Route requires a Content-Type beginning with `application/grpc`
and an HTTP/2 request. A mismatch returns HTTP 415 or 426, respectively.
For a selected `grpcs`-only Route on a cleartext connection, the traditional
and traditional-compatible routers return HTTP 200 with gRPC Canceled.
The expressions router filters the Route by the TLS scheme. As in Kong,
the native proxy preserves the incoming RPC path and query unless a plugin
changes them. `preserve_host` forwards the incoming authority. The selected
Service or balancer target supplies the default authority.

Native RPCs stream data in both directions and relay response trailers.
Connection attempts use the Service's retry budget. POSTs are not
replayed once sent upstream. Connect, write and read timeouts use the
Service's millisecond values. Gateway-generated errors can carry status
and message in gRPC headers with an empty response body. Pingora writes
the HTTP/1.1 `Connection` header from its keepalive state, including on 426.

An open client half can time out between request DATA frames even while
the RPC is delivering responses. Raise `nginx_proxy_client_body_timeout`
or the inherited `nginx_http_client_body_timeout` to allow longer client
silences, and set Service `read_timeout` for the expected upstream silence.
After the client sends END_STREAM, the client body timer stops. For a
stalled native RPC, Kyorux 1.0.2 resets the stream with `PROTOCOL_ERROR`.
Pingora drops the stalled stream with `CANCEL` while keeping the
connection available to other RPCs.

Use HTTP Route protocols with these plugins for clients using REST or
gRPC-Web.

- `grpc-gateway` reads `google.api.http` method annotations from
  `config.proto`. It maps paths, URL arguments and JSON bodies to
  protobuf, rewrites the upstream request to the RPC path, and emits JSON.
  Fields bound by the HTTP path take precedence over JSON and query fields,
  including nested fields. Other fields retain their existing mappings.
  The plugin maps `grpc-status` in initial upstream headers to HTTP status.
- `grpc-web` accepts binary protobuf and base64 text with or without the
  `+proto` suffix. Its `+json` variants and plain `application/json` use the
  configured proto. It exposes response trailers as gRPC-Web body frames
  and preserves status already present in initial headers. It supports
  `pass_stripped_path`, `allow_origin_header` and OPTIONS preflight.

Both plugins preserve proto3 `optional` presence during JSON transcoding.
For example, an omitted optional boolean stays absent, while an explicit
`false` survives the protobuf round trip.

The proto path is a server-side file. Rust compiles it while building a
revision. Use absolute paths or install the same proto and imports in the
process's include directories on both engines. See the [porting notes](../PORTING.md#grpc)
for translation limits and the compatibility cases.

### HTTP routers

`serve` and `config check` select the first supplied value from
`--router-flavor`, `KONG_ROUTER_FLAVOR`, and `router_flavor` in
`kong.conf`. The default is `traditional_compatible`. The selection applies
to startup, reloads, persisted snapshots and data plane updates.

- `traditional_compatible` uses ATC for declarative host, method, path,
  header and SNI matches.
- `expressions` accepts explicit ATC `expression` routes with `priority` from
  0 through 70368744177663 and also translates field-based routes. Explicit
  expressions take precedence over translated routes. Expressions can use
  the method, host, normalized path, path segments with zero-based indices
  and inclusive ranges, headers, decoded query arguments, source and
  destination IPs and ports, TLS SNI and the connection scheme. An explicit
  Host port takes precedence over the local port for `net.dst.port`.
- `traditional` uses Kong's HTTP match categories and candidate ordering for
  legacy routes. It accepts both `path_handling: v0` and `v1`. Path regexes
  are anchored at the start. A singleton header value beginning with `~*`
  can match the lowercased header value anywhere, after a literal comparison.
  Shared byte regex syntax uses Rust's linear-time matcher. PCRE2, with JIT
  where available, handles patterns such as lookaround, backreferences, atomic
  groups and possessive quantifiers. Invalid path regexes produce Kong-style
  PCRE diagnostics. An invalid header regex can still match as a literal.
  Fully tied traditional candidates retain their configuration order.

The two ATC flavors use the Rust regex dialect. Lookaround, backreferences
and atomic groups fail validation there. ATC parses stacked quantifiers
such as `a++` with Rust repetition semantics. Run the traditional prefix
and shared-syntax regex benchmark with
`cargo bench --locked -p kyorux-router --bench plain_routes`.
On the build host, the median of five runs pinned to one logical CPU was
121.8 to 121.0 ns per prefix match and 716.3 to 675.8 ns per match with a
shared-syntax path and header regex. Each run timed one million matches
per scenario. The baseline and updated builds ran in alternating order.

Both engines distinguish missing and empty query values in the route cache.
Repeated values retain their request order for expression captures.
The expressions router accepts grammar whitespace between `not` and `in`.

For both ATC routers, `snis` requires `https` or `grpcs` among the route's
protocols. Configure exact names or a single wildcard at either edge.
A final dot in a configured name is omitted from the comparison. The SNI
condition is skipped on plain HTTP and gRPC, and the SNI field still counts
toward field-based route priority. The expressions flavor also translates
declarative `sources` and `destinations` on HTTP routes. ATC captures and
traditional path captures are available to plugins.

Both ATC routers accept `path_handling: v1` and use v0 joining, as in
Kyorux 1.0.2. Select the `traditional` router to retain legacy v1 joining.

Plugin names, scope, base fields and protocol names are checked. Plugin names
outside the milestone can pass this check. Plugin-specific `config` is
preserved as JSON, with an empty object for an omitted config. Validation
against the installed plugin and its schema belongs to the plugin registry.
`_transform` is preserved for downstream use.

The native HTTP `request-termination` plugin uses the same defaults under both
defaults profiles. It can return a JSON message, a raw body with an optional
Content-Type, or an exit with no plugin-supplied body. Trigger names are checked
against the current headers and query, including edits by earlier plugins. The
Rust lookup does not apply OpenResty's configurable header and query table caps.
Set `echo: true` to return the current request headers and query, available
request body, route captures, matched entities and process metadata. Echo
applies the gateway's request buffering limits and renders non-UTF-8 body
bytes as replacement characters. It is off by default. A configured
Content-Type must be representable as an HTTP header value. Nginx wire behavior such as
adding the default charset to HTML and generating special response pages for
some bodyless statuses is outside this plugin port.

YAML uses serde_norway scalar parsing. Legacy lyaml spellings such as unquoted
`on` and `off` remain strings, so boolean fields require `true` or `false`.
Aliases and merge keys are accepted. Explicit entries override merged values,
and earlier merges take precedence over later ones. Custom tags, non-string
mapping keys and non-finite numbers are rejected.

serde_norway was selected for its maintained YAML reader and libyaml fork.
serde_json handles strict JSON input and plugin values, uuid supplies
Kong-compatible v5 IDs and random keys, and regex uses the same syntax
as the pinned ATC router for validating route patterns.

## Stream listeners and routes

Enable Kong TCP, TLS and UDP listeners with `stream_listen` in `kong.conf`.
`KONG_STREAM_LISTEN` overrides the file, and `--stream-listen` overrides
both. The default is `off`. Use a comma-separated list of addresses and
space-separated flags.

```ini
stream_listen = 0.0.0.0:9000 proxy_protocol reuseport backlog=1024, 0.0.0.0:9443 ssl, 0.0.0.0:9001 udp
```

A TCP listener with `proxy_protocol` consumes a PROXY v1 or v2 header.
`trusted_ips` and `KONG_TRUSTED_IPS` accept comma-separated IP addresses
or CIDRs. A header supplies client IP and port only when the immediate peer
is trusted. IPv4 rules in `trusted_ips` and `ip-restriction` also match
the corresponding IPv4-mapped IPv6 addresses. `reuseport` enables the
operating system socket option.
`backlog` sets the TCP listen queue length. Stream sockets also accept
`bind`, `ipv6only=on|off` and `so_keepalive=on|off`. Numeric keepalive
tuning is unsupported. Use `proxy_listen = off` to disable HTTP and HTTPS
for a stream-only gateway.

Stream routes use `protocols: [tcp]`, `[tls]`, `[udp]`, a combination of
those three, or `[tls_passthrough]` alone. `sources` and `destinations`
contain IP or CIDR and port records. Values within each list are alternatives.
`snis` is available on TLS and passthrough routes. The two ATC flavors
support edge wildcards, and `traditional` uses exact SNI matching.
`expressions` also accepts explicit expressions over
`net.src.ip`, `net.src.port`, `net.dst.ip`, `net.dst.port`, `net.protocol`
and `tls.sni`. Field translation and priority follow the selected Kong
router flavor.

The SSL listener inspects the ClientHello. It forwards the original bytes
for a passthrough route, or completes a downstream TLS handshake using the
revision's declarative certificate and SNI store. HTTP and stream TLS share
the fallback pairs configured by `ssl_cert` and `ssl_cert_key` or their
environment and CLI overrides. The loader looks for the standard pairs in
`prefix/ssl` when no identity is configured. If no pair is available and
stream TLS is enabled, Rust generates self-signed RSA and ECDSA certificates
for the process.

A `tls` service opens upstream TLS, using the target hostname, an
Upstream's `host_header`, or the incoming SNI when `preserve_host` applies.
It accepts the [upstream TLS settings](#upstream-tls), including a service
CA list and the service, Upstream or node client identity. A TCP route can
select a TLS service to terminate plaintext TCP and establish upstream TLS.
Stream sessions use the shared DNS cache, Upstream target selection, active
health checks and passive failure counters. TCP forwards both directions
through a write half-close. Connect and write timeouts bound upstream
connection setup and writes. The service read timeout bounds idle sessions.
Retries apply before application bytes are forwarded. UDP keeps a
connected upstream socket per client and local destination until idle. An
ICMP refusal after the first datagram closes the upstream session, without
replaying the datagram.

Stream plugin configuration follows Kong's subsystem filtering and
route/service/global precedence. IP restriction runs during preread. File,
HTTP, TCP and UDP logging, Loggly, Datadog, Prometheus and Zipkin receive
stream session data when enabled for the subsystem. Log plugins and
Prometheus default to HTTP protocols in Kong. Set `protocols` explicitly
for stream use. Syslog and StatsD accept stream protocols in the oracle's
schemas, but their Lua delivery code requires HTTP log fields and does
not emit stream records. Rust likewise emits no records for those senders.

A listener tracks up to 4096 concurrent sessions. UDP queues up to 16
pending datagrams per session. Linux wildcard listeners retain the
destination IP of each datagram for routing and replies. The native stream
port excludes Unix listeners, stream Lua sidecar dispatch, per-Service CA
entities, and Nginx stream directive injection. Stream listener configuration
is a startup setting. Declarative reloads apply to new sessions.

## Native Key Auth expiry

Declarative Key Auth credentials can include `ttl` as an absolute Unix
expiration timestamp, as in a Lua hybrid export. The proxy stops accepting
the credential at expiry, including after reload. PostgreSQL Admin writes
keep the existing relative TTL input.

## Native ACL

Declare `acls` at the top level with a consumer reference, or nest them under
`consumers`. Each row assigns one group. UUID v5 generation uses the original
string reference, the enclosing consumer ID for implicit nesting, or just the
group slot for an object reference, as in Kong. Use explicit ACL IDs when rows
for different consumers share the same group and use object references. The
Rust parser rejects duplicate ACL IDs and duplicate memberships.

ACL runs after key-auth and requires one non-empty allow or deny list. An
authenticated consumer who fails the rule gets 403. With an allow list, an
anonymous consumer with no memberships gets 401, while an anonymous consumer
with memberships outside the list gets 403. A deny list permits a known consumer
with no memberships and forwards an empty `X-Consumer-Groups` value by default.
`hide_groups_header: true` suppresses the header ACL would generate.
Lua preserves an incoming value in this case. Rust reserves `X-Consumer-*`,
`X-Credential-Identifier`, `X-Anonymous-Consumer` and `X-Authenticated-Groups`
for the gateway. It removes client values and underscore aliases before
routing, including on delegated and unauthenticated requests. ACL only accepts
protocols from Kong's HTTP subsystem. An empty `protocols` list leaves the
instance inactive.

YAML group names containing `\0` follow the Rust YAML reader's scalar
semantics. Rust preserves the NUL for group matching and encodes it as `%00`
in the upstream header. The Kyorux YAML reader truncates the scalar at the NUL.

ACL accepts authenticated groups from trusted plugins through the request
context. The current native authentication chain supplies consumer identities
through key-auth, so `always_use_authenticated_groups: true` falls back to
consumer memberships there. Kyorux 1.0.2 has no `include_consumer_groups`
field. The plugin schema rejects explicit consumer references. Nested
consumer declarations load and remain inactive. The native ACL index is
built with each revision. PostgreSQL ACL updates made on a Lua node arrive through cluster
invalidation.

## Native JWT

Declare `jwt_secrets` under a consumer or at the top level with a consumer
reference. An omitted `key` or `secret` generates a 32-character
alphanumeric value on each load. Kong's UUID v5 seed generation skips
credentials whose cache key is an auto field, even when the key is explicit.
The native engine follows that rule and generates a v4 ID for these rows.
Supply explicit IDs, keys, and secrets where separate revisions must have
the same values.

The default algorithm is HS256. The native engine verifies HS256/384/512,
RS256/384/512, ES256/384/512, PS256/384/512, and EdDSA with Ed25519 and Ed448
keys. Asymmetric credentials require a supported PEM key of the matching
type and, for ES algorithms, curve. PSS uses 2048-bit RSA keys, matching
Kong's 256-byte signature check. JWK and DER key inputs are unsupported.
`secret_is_base64` decodes the HMAC secret with Kong's URL-safe alphabet.
The asymmetric key is read directly from the PEM.

The Kyorux profile checks `exp` and uses an empty query parameter list by
default. The Kong profile checks claims only when requested and looks for
`jwt` in the query by default. Both profiles accept the Authorization
header by default. The native plugin preserves the JWT in any query,
cookie, or header passed upstream, as Kong does. Its schema has no
`hide_credentials` or `leeway` option. Time comparisons use integer UTC
seconds with zero tolerance, and a positive `maximum_expiration` requires
the `exp` check. An authenticated consumer receives the issuer key in
`X-Credential-Identifier` and anonymous fallback clears that header and sets
`X-Anonymous-Consumer: true`. The plugin schema rejects an explicit consumer
reference. Nested consumer declarations load and remain inactive.

Malformed token shapes and incorrect ECDSA or PSS signature lengths are
rejected with 401, including inputs that can raise a Lua error. JWT
credentials appear in PostgreSQL revisions and the Admin API.

The plugin checks all configured cookies, headers and query parameters,
even beyond `lua_max_req_headers` and `lua_max_uri_args`. Kong 3.9.4 checks
only the first matching cookie or header. Different tokens now trigger
401 `Multiple tokens provided`. If a header carries a bearer token, all
repeats of that header must be identical. Empty cookie values are ignored.

## OAuth2

The bundled `oauth2` plugin issues tokens on traditional PostgreSQL nodes.
It uses the Kyorux migrations for credentials, authorization codes and
tokens. A DB-less node loads the plugin schema and declarative credentials,
tokens and codes. It can authenticate requests with preloaded access tokens.
Requests that reach token or authorization code creation in DB-less mode
return Kong's generic 500, and the DAO reports that the operation requires
a database.

Send POST to `/oauth2/authorize` or `/oauth2/token` within a matched route.
Authorization returns a JSON `redirect_uri`. A successful implicit grant
adds the token to its fragment. Authorization codes and redirect errors
use the query string. The endpoints require TLS. With
`accept_http_if_already_terminated`, a trusted client IP may send a single
`X-Forwarded-Proto: https` value. The protected resource accepts Bearer
and Token authorization schemes, a raw token in `auth_header_name`, or an
`access_token` query or body argument when the header is absent.

The plugin supports authorization code, implicit, client credentials,
password and refresh exchanges, including provision keys, scopes,
registered redirect URIs, and S256 PKCE. Rust binds each newly issued code
to the selected redirect URI. Codes are opaque strings and may be longer
than the earlier 32-character format. A different registered URI at exchange
returns 400 on Rust. Codes issued by Lua or by earlier Rust releases retain
the registered-URI check, including clients with multiple registered URIs.
The existing PostgreSQL schema is used. Lua nodes can redeem Rust-issued
codes during migration, applying their existing registered-URI check.
On both engines, `client_credentials`
requires a confidential client. Public clients receive `unauthorized_client`
for that grant and can continue using authorization code with PKCE. The
`reuse_refresh_token` setting keeps the refresh token while rotating the
access token. The pinned Kyorux schema rejects the field
`persistent_refresh_token`. Kyorux defaults
`hide_credentials` to true. This clears a recognized token header or
removes the query and URL-encoded body credential. Authenticated requests
set `X-Authenticated-Scope` and `X-Authenticated-UserId` when present.
Anonymous fallback follows Kong's authentication-plugin precedence.

Kong's Admin endpoints include `/oauth2`,
`/consumers/{consumer}/oauth2`, `/oauth2_tokens` and its credential and
service relationships. The runtime reads current OAuth2 rows on the
primary. Token writes and revocations publish Kong's hashed cache keys
through `cluster_events`. Authorization code consumption and token
issuance commit together on Rust. Exchanging a code on an unchanged Lua
node still follows the Lua handler's own transaction boundaries.

## Plugin vault references

The native referenceable fields include `session.secret`,
`kyorux-oidc.client_secret`, `kyorux-oidc.session_secret`, each
`kyorux-oidc.session_secret_fallbacks` entry, Redis `username` and `password`
in OIDC and rate limiting, `http-log.http_endpoint`, each HTTP log header
value, `loggly.key` and `datadog.host`. Quote references in YAML.

* `"{vault://env/oidc-client}"` reads `OIDC_CLIENT`. Names are uppercased
  and hyphens become underscores. `"{vault://env/oidc/client_secret}"`
  reads the string field `client_secret` of the JSON object in `OIDC`.
  Only one flat key is selected. `?prefix=APP_` prefixes the variable
  name and version `#2` appends `_PREVIOUS`.
* A declarative `vaults` entry such as
  `{name: env, prefix: app-env, config: {prefix: APP_}}` registers an alias.
  `"{vault://app-env/oidc-client}"` reads `APP_OIDC_CLIENT`. A `?prefix=`
  option with a valid value overrides the variable prefix for either kind of
  reference. An alias without `config.prefix` reads unprefixed variables.
* Configuration checks and every new revision read the process environment.
  SIGHUP and an unconditional admin update rebuild the revision. An unchanged
  `check_hash=1` update skips the build. Changing a parent shell's environment
  requires restarting the gateway to inherit it. The saved snapshot and hash
  use the original document. Resolution errors identify the field without
  printing its value.
* Missing variables, non-UTF-8 values, invalid JSON, missing or non-string
  keys and unknown backends reject the candidate revision. Resolved
  secrets must pass the native field checks, including the 32-byte minimum
  for OIDC session keys. Named vault support is limited to the `env`
  backend. Environment secret resolution runs during revision builds.

### Custom Lua vault modules

Use Kong's existing `vaults = bundled,my-vault` and `lua_package_path`
settings (also `KONG_VAULTS` and `KONG_LUA_PACKAGE_PATH`). Place the strategy
at `kong/vaults/my-vault.lua` or `kong/vaults/my-vault/init.lua` and its
schema at `kong/vaults/my-vault/schema.lua` under a Lua package path root.
The strategy returns a table with `get(config, resource, version)` and an
optional `init()` function. A listed strategy or schema that cannot load
fails node initialization. References to unknown vaults fail by name.

Direct references support percent-encoded resources and flat JSON subfields,
query overrides and numeric versions. The schema's scalar string, boolean,
integer and number fields select the supported `vault_my_vault_<field>`
node settings and `KONG_VAULT_MY_VAULT_<FIELD>` environment settings.
Required defaults, `match`, `one_of`, `between` and `custom_validator` are
supported. The vault receives only validated fields. A `get` result of
`value, err, ttl` provides a string secret or a retrieval error and optional
TTL. A node-local bounded cache shares results across revisions and request
workers. The rotation interval defaults to 60 seconds and honors
`KONG_VAULT_ROTATION_INTERVAL`. Rotation uses provider TTLs, `ttl`,
`min_ttl`, `max_ttl`, `neg_ttl` and `resurrect_ttl` when declared in the
schema. Missing values are negatively cached and retried on rotation.
Related JSON subfields share a provider lookup during rotation.

The strategy and schema execute with the embedded serverless LuaJIT sandbox,
including its instruction, time and memory limits. `init` and initial
lookups run with `ngx.get_phase() == "init"`; background rotation uses
`"timer"`. `ngx.now()` is available. The sandbox's configured module
allowlist applies. OpenResty cosockets, FFI, arbitrary Lua dependencies,
custom vault entities and their Admin schema endpoints are outside this
subset. The custom vault `session.secret` is read from the cache per
request and kept consistent through the header filter. A missing or empty
secret allows the revision to activate with session restore and save
inactive until the vault supplies a secret. Other referenceable native
plugin and node settings consume the resolved value at construction time.
Restart the node to install or change vault code and node-level settings.


## Native kyorux-oidc

The reference is `kong/plugins/kyorux-oidc/` at `add22e447`. Its Lua files
match those in the tested Kyorux 1.0.2 image. The plugin runs at priority
1050 and rejects consumer scope. A minimal bearer configuration is

```yaml
plugins:
  - name: kyorux-oidc
    config:
      issuer: https://idp.example.org
      audiences: [orders]
      required_scopes: [orders.read]
```

* `auth_methods` defaults to `[bearer]`. The resource server supports
  `bearer` and `introspection`, alone or together. With both, a compact JWS is verified
  locally unless `introspect_jwts` is true. Invalid signatures never fall
  through to introspection. Client authentication supports
  `client_secret_basic`, `client_secret_post` and `none`.
* The schema recognizes generic, keycloak, okta, auth0, cognito, entra and
  google. The latter four reject introspection. Cognito uses `client_id`
  for audience and `cognito:groups` for groups. Keycloak, Okta and Entra
  use `groups`. Cognito uses `logout_uri` and omits the ID token hint.
  Auth0 and Cognito default to revoking only the refresh token when
  revocation is enabled. Explicit settings win, including false flags.
* Browser routes run natively with `auth_methods: [session, authorization_code]`
  and the default `refresh_tokens: true`. Session-only routes and combinations
  with the resource server also support refresh. A bearer credential takes
  precedence over the session. All supported OIDC configurations, including
  [env references](#plugin-vault-references), run without a sidecar.
  Another unsupported plugin can still cause whole-route delegation.
* Login uses S256 PKCE by default and stores up to three pending attempts
  for five minutes in a separate encrypted cookie. The callback path is
  reserved for every method and accepts GET. The plugin checks state,
  issuer, ID token signature, client audience, authorized party, times,
  subject and nonce. Return paths are limited to 512 bytes. Code exchange, refresh
  and revocation each use a fresh connection with no retry.
* `kyorux-session` reads and writes the Lua 4.2 identity and grant records.
  Keep the configured discovery and JWKS URL strings, verification policy,
  client ID, cookie prefix and secrets consistent across engines. Activity
  extends only the identity. Session authorization rechecks issuer and
  audience, uses the granted scopes, and omits expired access tokens.
* Each login, refresh token and refresh deadline shares one lease. Refresh
  starts a quarter of the lifetime early, capped at ten seconds. An omitted
  refresh token keeps the previous one. Microsoft Entra sends the issuing
  login's scope even on a different route. The new grant can narrow scopes.
  A replacement ID token must keep the subject and any supplied nonce.
* Routes with `refresh_tokens: false` also follow sealed results for 30
  seconds. An unreadable marker or a ninth generation returns the configured
  unavailable status. Provider failures, including an unknown signing key,
  back off for five seconds. A route without `forward_access_token` can keep
  the earlier identity after rechecking logout. Rejection ends the login.
  Logout revokes the newest shared tokens when configured. A refresh that
  observes a concurrent logout revokes its late tokens under the same policy.
* For mixed Lua and Rust nodes, use the same Redis database with
  `noeviction`. Both engines use the same `kyorux_oidc:` keys, atomic Lua
  scripts and AES-GCM result format. A pending result can be used for
  revocation immediately. A browser waits up to the smaller of five seconds
  and `timeout` for the grant cookie. Every sibling returns that same cookie.
* Use POST on `logout_path`. The plugin compares Origin against the original
  Host and port, requires HTTPS on TLS connections, checks Sec-Fetch-Site
  and honors `logout_allowed_origins`. With no native trusted proxy list it
  ignores client-supplied forwarding headers. Clients that supply neither
  header can log out. Logout records the login ID before best-effort RFC 7009
  revocation and session destruction. The end-session redirect honors
  explicit settings and presets, including Cognito hosted logout.
  If recording fails, the gateway still expires local cookies and reports
  `X-Kyorux-Logout-Status: partial`. It keeps the provider redirect when
  available. Other copies of the session may remain valid.
* `session_login_rate_limit` limits verified browser logins per issuer,
  client and subject to 20 per minute per node by default. Values range
  from 0 (disabled) to 1000000. Excess logins receive 429 and
  `Retry-After: 60`.
* Cookie storage keeps up to 65,536 used states. Terminated logins use
  the separate `kyorux_oidc_state` shared dictionary (16 MiB by default).
  Set `nginx_http_lua_shared_dict = kyorux_oidc_state 32m` to double it.
  A full dictionary refuses new markers without evicting live ones. Restarts clear
  these tables. For replay protection and logout across nodes, use shared
  Redis with `noeviction`. Redis also stores the session and grant, while
  the browser retains the encrypted pending login and sealed login ID.
* Issuer and advertised endpoints require HTTPS. Plain HTTP is allowed
  only on loopback with `ssl_verify: false`. Provider verification uses
  `lua_ssl_trusted_certificate`. The client sets verification depth 3, a 512 KiB body
  limit and a total request timeout including pool admission. HTTP proxies
  use absolute targets or CONNECT. Both the issuer and target must be
  loopback for the proxy bypass. Hyper handles wire framing. Rust checks
  decoded header field lengths, without reproducing every nginx raw line,
  chunk extension and trailer parsing rule.
* Discovery and JWKS use 128 process-wide snapshots. They refresh on
  demand in a revision task after `jwks_cache_ttl` (3600 seconds by
  default), with 24 hours of stale grace. Unknown key IDs have an
  independent forced refresh interval of 30 seconds by default. A changed
  body digest replaces the generation. The 10000-entry verified-token LRU
  requires the same generation and configuration and holds at most 4096
  bytes of claims per token until the earlier of expiry and `jwt_cache_ttl`.
  The introspection cache holds 512 verdicts with at most one 512 KiB body
  per active answer. Defaults are 60 seconds for active answers and 5 for
  inactive answers. Cache keys use SHA-256.
* The gateway rechecks claims, scopes and identity for every request.
  Missing or invalid credentials produce 401, insufficient scope produces
  403 and provider failure defaults to 503. Only authentication failures
  can use a configured anonymous consumer. With `hide_credentials` enabled,
  bearer credentials and OIDC cookies from all instances are stripped.
  Configured identity and token destinations, along with standard consumer
  identity headers, are cleared regardless of case or separator spelling.
  Configured destinations must be distinct from each other and from reserved
  names under the same comparison.
  As elsewhere in the Rust engine, validation errors use flat paths and
  zero-based array indices. Invalid stored settings fail the revision build.

### OIDC differences from Lua

| Area | Native behavior and reason |
| --- | --- |
| Vaults | Resolution and validation happen before publication. A missing or short fallback rejects the revision. Lua can refresh references at runtime and skip an unusable fallback. Other backends fail validation even with a sidecar. |
| Proxy trust | The native engine has no trusted proxy list. Logout checks the original Host and connection scheme. Forwarding headers cannot establish the public origin. |
| HTTP | The engine serves HTTP/1.1. The provider client bounds decoded responses and uses Hyper framing, so raw nginx header, chunk and trailer limits can differ. |
| Caches | Discovery, verification, introspection and refresh budgets are shared by the process. Lua uses both worker-local and shared caches. Eviction and request counts can differ across workers. |
| Cookie storage | Like Lua shared memory, coordination is local to one process and survives configuration reloads. Rust reserves 8,192 live leases and limits the separate result cache to 16,384 entries and 32 MiB of values. This bounds memory independently of logout records. Under pressure the eviction point can differ from nginx shared memory. |
| Lease release | A process-local CAS can release a matching lease even in its final second. Lua waits for expiry in that interval to avoid deleting a successor across workers. Rust checks the exact owner atomically. Both engines enforce the publication margin. |

## Upstream pools

A matching upstream name takes precedence over direct service DNS. The target
port supplies the connection port even if the service declares another port.
Target records may be nested or declared at the top level and referenced by
upstream name or ID. UUID seeds use the original target string, before default
port and address normalization. As in Kong, flat object references omit the
foreign key slot from generated IDs. Use explicit target IDs if that omission
would generate duplicate IDs. If several target rows share a normalized
address, the latest timestamp and then ID determines the effective weight.

Intervals and counters default to zero, which leaves passive ejection and
active health probing disabled. When health checks are enabled, a pool whose
available weight is at or below its configured threshold returns 503. Each
successful configuration reload starts peers with fresh health state.

Service hosts and upstream targets support SRV records. DNS lookup follows
`dns_order`, and `LAST` tries the last successful record type while the
cache retains it. Rust uses the lowest numeric SRV priority, the SRV port
when nonzero, and the SRV weight with a minimum of one. Records refresh by
TTL on use and during active health checks. Direct services keep the
configured hostname and use the selected port in the upstream authority.
For pooled targets, `use_srv_name: true` selects the SRV target name for the
authority. Its default is `false`. `host_header` takes precedence over that
selection, and `preserve_host` retains the incoming authority.

Active probes support TCP, HTTP, HTTPS, GRPC and GRPCS. HTTPS and GRPCS use
`https_verify_certificate` (default true), `https_sni` (otherwise the upstream
host header or target hostname), and the configured headers. Like Lua
health checks, probes use the node's Lua trust configuration
(`lua_ssl_trusted_certificate`, `lua_ssl_verify_depth`) and the Upstream
client certificate or node `client_ssl` identity. Probes operate on an
Upstream shared by multiple services, independently of service CA and
client certificate overrides.

The 1.0.2 healthcheck library implements TCP, HTTP and HTTPS even though
Kong's schema accepts GRPC and GRPCS. Rust implements the standard unary
gRPC health RPC, using `/grpc.health.v1.Health/Check` when `http_path` is
`/`. A successful SERVING response counts as HTTP 200 and a non-serving
or failed RPC counts as HTTP 503. Configure the health status lists
accordingly. See
[the porting notes](../PORTING.md#upstreams-and-targets) for differences
in DNS, retry order, latency and round-robin.

Local Rate Limiting and Response Rate Limiting accept valid Redis connection
settings. The local policy keeps counters in memory.

## Native proxy-cache

The memory strategy uses Kong's request keys and reports Hit, Miss,
Refresh or Bypass with the configured diagnostic headers. Kong-Debug
enables these headers on the current request. With `cache_control: true`,
both engines use response `s-maxage`, `max-age` or `Expires` to determine
freshness. Rust partitions stored responses by authenticated Consumer,
credential, OAuth2 user and scope, and group membership. OIDC requests require
a verified subject for caching. The `X-Cache-Key` header exposes the v2
digest of Kyorux 1.0.2, including the identity and cache policy. Rust also partitions stored responses by request authority,
upstream Host override, and individually encoded query and header values.
The stored key distinguishes the order of repeated configured header values,
while the public digest retains the sorted representation.
Rust stores the exact request header values named by `Vary` in both the
original and filtered response headers, including fields absent from
`vary_headers`. Field names are case-insensitive. An absent request header
is distinct from an empty value, and repeated values are compared in order.
A mismatch triggers `Refresh` and replaces the cached variant. Responses
with `Vary: *`, invalid field names or fields generated after cache lookup
(for example `X-Forwarded-For` or `X-Kong-Request-Id`) are served without
caching.

The plugin follows the caching policy of Kyorux 1.0.2, with the same two
options:

- `respect_authorization` (default `true`): a request with `Authorization` or
  `Proxy-Authorization` requires response `Cache-Control` with `public`,
  `s-maxage` or `must-revalidate`, even with `cache_control: false`.
  Responses marked `private`, `no-store` or `no-cache` are ineligible, and
  explicit freshness limits apply. `cache_control: true` applies the same rule.
- `cache_set_cookie` (default `false`): allow storing responses with
  `Set-Cookie`. The client that caused the request receives the cookies. Cached
  responses omit them.

`kyorux_plugin_defaults = kong` reverses both defaults. In every mode, a request
with either header and no verified credential bypasses the cache.

Bodies larger than 1 MiB pass through and remain uncached. Rust streams
eligible misses while capturing them, so chunked responses can reach
the client earlier than with Kong's Lua body filter. Malformed response
freshness directives make the response ineligible. Cache-Control
request values that require a number produce an error when evaluated
against a hit, as in Kong. Cache size and eviction are described in the
[porting notes](../PORTING.md#proxy-cache).

The Admin API uses the public `X-Cache-Key` value. With Admin authentication
enabled, all of these paths require an `rw` token.

| Method | Path | Result |
| --- | --- | --- |
| GET | `/proxy-cache/{plugin_id}/caches/{cache_key}` | 200 with the cached record from the plugin's dictionary |
| GET | `/proxy-cache/{cache_key}` | 200 with a cached record from a configured proxy-cache dictionary |
| DELETE | `/proxy-cache/{plugin_id}/caches/{cache_key}` | 204 after purging the key from the plugin's dictionary |
| DELETE | `/proxy-cache/{cache_key}` | 204 after purging the key from the first matching dictionary |
| DELETE | `/proxy-cache` | 204 after flushing all configured proxy-cache dictionaries |

The record includes `status`, `headers`, `body`, `body_len`, `timestamp`,
`ttl`, `version` and an optional `req_body`. Rust serves its native version 2
records. Kyorux 1.0.0 uses version 1 and a different key formula. A missing or expired entry
returns 404. The plugin ID selects a shared dictionary, so plugins using
the same dictionary can inspect and purge each other's entries. When several
Rust storage variants share a public key, GET returns the most recently used
live variant and DELETE removes all matching variants. A PostgreSQL node
broadcasts purges on Kong's `proxy-cache:purge` channel. Each node applies
them to its local store using its current plugin configuration. DB-less
purges are local to the process.

Redis and custom nginx dictionary names are unsupported. The store survives
configuration updates.
The internal storage key also includes the service ID. Changes that retain
both the service and route IDs can leave earlier entries eligible until
their TTL or eviction. Optional
request-body capture for Lua logging plugins and caching gRPC are outside the
native port.


## Request transformer templates

`request-transformer` evaluates `$(...)` in URI, header, body and query
values. Simple lookups and literal fallbacks stay native. Other expressions
run in a separate sandbox using the embedded LuaJIT interpreter. Header
and query snapshots are lazy. Repeated values are one-based arrays and
bare query flags are true. A false or nil result renders as an empty string.

The previous native parser in `request_transformer/template.rs` accepted
plain quoted strings, static keys on `headers`, `query_params` and
`uri_captures`, numeric indexes and a quoted `or` fallback. The following
expressions previously failed validation. The
[expression case](../compat/cases/request-transformer/expressions.yaml)
checks them against Kyorux 1.0.0 and Rust.

| Expression | Result in the case |
| --- | --- |
| `$(shared.my_version)` | `v2` from a pre-function |
| `$(10 * uri_captures.user)` | `70` for capture `7` |
| `$(type(headers.x_foo) == "table" and headers.x_foo[1] .. "-first" or headers.x_foo)` | `abc-first` |
| `$(query_params[headers.key] or query_params.default)` | `other` |
| `$(#query_params.q)` | `2` |
| `$(query_params.flag and true)-$(false)-$(nil)` | `true--` |
| `$((function(v) return v:upper() end)(query_params.q[2]))` | `TWO` |
| `$("a\098")` | `ab` |

The default sandbox exposes `type`, the four data tables and allowlisted
`require`. String methods such as `:sub()` work. The global `string.sub`
requires a node sandbox environment entry. Without it both engines return
500. With `untrusted_lua = off`, rendering an expression fails, while plain
text still works. Kong checks syntax for body and query values at load
time and for headers and the URI at use time. Rust omits template source
and tokens from errors because they may contain credentials.

Even with `untrusted_lua = on`, templates cannot access files, sockets,
processes, the PDK, FFI, dynamic loaders or the debugger. Pattern methods
such as `:gsub()` and `:match()` work as in Kong. They run in C, where the
time limit cannot interrupt them, so avoid patterns with several unbounded
repetitions on client data. The sandbox omits `print` and
`setmetatable`. Return a scalar and index repeated values explicitly.
Direct table and function results would expose process-specific addresses.
Each expression sees a fresh copy of the requested data, so mutations
do not propagate to another expression or back to `kong.ctx.shared`.

The [serverless limits](../PORTING.md#serverless-functions) apply to
each expression. Lua execution across edits also has a 50 ms elapsed
budget and a 2 MiB output limit. Time is checked at hooks and on return.
Exceeding a limit fails the request with 500.

## Correlation IDs and telemetry

- `correlation-id` accepts `generator: tracker`. The default remains
  `uuid#counter`. A missing or empty `Kong-Request-ID` generates
  `server-address-port-pid-connection-request-number-seconds.milliseconds`.
  The address and port belong to the local socket. Linux supplies the
  connection cookie. The counter includes other routes on that connection
  while tracking is enabled. Enabling tracking on an existing connection
  can start the count at one. A supplied ID is preserved. The tracker ID
  appears in `correlation_id` in serialized logs and in the response when
  `echo_downstream` is true (default false).
- `opentelemetry` accepts `logs_endpoint`, `traces_endpoint` (legacy
  `endpoint`), or both. The endpoints have no defaults. Logs alone leave
  trace propagation and the response trace header untouched. The log
  exporter posts OTLP/HTTP protobuf using the same resource attributes,
  headers, timeouts and queue settings as traces, with a separate queue.
  The log phase sends worker diagnostics followed by request diagnostics,
  including `kong.log.*` and `ngx.log` calls up to the configured log level.
  Request records include `request.id` and available trace and span context.
  Lua introspection can include the script source. Use a trusted collector.
  Native messages and source locations reflect Rust code. Each buffer
  holds up to 1,000 records or 2 MiB. Full buffers and queues drop new logs.
- `prometheus` accepts `ai_metrics` (default false). With AI statistics
  enabled, `/metrics` exposes `kong_ai_llm_requests_total`,
  `kong_ai_llm_cost_total`, `kong_ai_llm_tokens_total` and the
  `kong_ai_llm_provider_latency_ms` histogram. Each AI log namespace
  contributes a request. Series use `ai_provider`, `ai_model` (request
  model), `cache_status`, `vector_db`, `embeddings_provider`,
  `embeddings_model` and `workspace`. Missing AI labels are empty.
  Tokens also have `token_type` set to `prompt_tokens`,
  `completion_tokens` or `total_tokens`. Only positive costs and token
  counts contribute. Zero latency is a valid observation.

## Native AI plugins

The six bundled AI plugins use the Kong 3.9 declarative configuration
records and run at Kong's priorities. `ai-proxy` uses the matched Service
and replaces its destination with the model endpoint. It supports
`llm/v1/chat`, `llm/v1/completions`, and `preserve`. Available operations
depend on the provider. The driver set includes OpenAI, Azure OpenAI,
Anthropic, Cohere, Mistral, Llama 2, Gemini, Bedrock, and Hugging Face.
Gemini and Bedrock also accept their native chat formats through
`llm_format`. Streaming uses the provider's SSE, newline-delimited JSON,
JSON array, or AWS EventStream framing and uses SSE downstream for
OpenAI-shaped requests.

The two transformer plugins use the nested `llm` record. The request
transformer replaces the outgoing bytes with the LLM's first completion.
The response transformer issues a Service subrequest using the method,
headers and request target prepared by earlier plugins. Like Azure Functions,
it rebuilds framing from the forwarded bytes, strips hop-by-hop headers
and returns 413 if it cannot read the original body. It can interpret
`status`, `headers`, and `body` from the generated JSON. The prompt template,
decorator, and guard run in that order. Template substitutions JSON-escape
string properties. Guard patterns use PCRE2 and check denials before
allowing a match. The guard returns 400 for requests containing both a
messages array and a string prompt, or when there is no nonblank text
to inspect. By default only user-role messages are checked; set
`match_all_roles: true` to also inspect system and assistant messages.

The native log serializer includes AI statistics and payloads according
to the plugin's logging options. Referenceable authentication fields
accept the supported environment vault backends. Configured credentials
are redacted from provider errors and serialized logs, including payloads,
authorization headers and query arguments. Bedrock and Gemini require the
`auth` record, where `allow_override` defaults to `false`. See the
[porting notes](../PORTING.md#native-ai-plugins) for transport, analytics,
limits and coverage.

AI provider URLs use a configured scheme, host and port. Client templates
can fill model names and path or query components. A template in the
authority of `upstream_url` or in `azure_instance`, `bedrock.aws_region`,
or `gemini.api_endpoint` is rejected. Templated `upstream_path` values
must resolve to a path beginning with `/`. The built-in Hugging Face URL
accepts slash-separated model names under `/models/`. Each segment is
percent-encoded, and empty or dot segments are rejected.

## Rust hardening limits

- Harden upstream TLS configuration and pool reuse. Support service CA
  lists, service and Upstream client certificates, and HTTPS and gRPC
  active probes. Reloaded certificate entities take effect on new connections.

- HTTP/1.1 requires a valid Host. The proxy accepts only chunked transfer
  coding. Pingora reconciles framing before the request filter runs.
- Harden HTTP request header handling by removing headers named by the
  client's `Connection` field before routing and plugins run. The proxy
  preserves validated body framing and forwards identity headers generated
  during plugin execution. This requires no configuration changes.
- Route path and header regex sources and CORS origin patterns are limited
  to 8192 bytes each. The regex compiler also enforces its own limits.
- With `hide_credentials`, key-auth clears all configured key names in
  headers and query arguments, including dashed header lookups for names
  with underscores. It redacts their query values from plugin logs, node
  access logs and trace URLs. Lua clears the selected name. Rust rejects
  invalid UTF-8 keys instead of replacing bytes during comparison.
- Harden log, metrics and trace delivery with a 64 MiB default queue
  byte budget and warnings for discarded entries. See the [queue and
  collector settings](../PORTING.md#batch-queues-and-log-plugins).
- Harden AWS HTTPS clients and add TLS verification options for HTTP and
  TCP log collectors. See the [Lambda settings](../PORTING.md#serverless-functions)
  and [collector settings](../PORTING.md#batch-queues-and-log-plugins).
- Harden request-transformer body operations by reading the complete buffered
  request, within the existing proxy body limit, including forms over 100
  fields. Existing header operations already use the full header map. Large
  JSON, form and multipart requests now receive the configured edits.
- Harden response-transformer JSON removal, replacement and renaming by
  clearing `Accept-Encoding`, `Range` and `If-Range` on upstream requests.
  Encoded JSON or partial responses that still arrive are returned as an
  empty 502. If malformed JSON is discovered after the response head has
  been sent, the original status is retained and the body is replaced with
  a generic JSON error. Add-only and append-only rules retain their handling
  of malformed and encoded bodies.
- Harden CORS origin regular expressions with whole-pattern anchoring.
  Every alternative must match the complete origin or host.
- Harden LDAP bind DN construction with RFC 4514 escaping of username values.
  Usernames containing DN punctuation are treated as literal attribute values.
- Fix response-ratelimiting with `block_on_first_violation: true` to return
  429 in access when remaining quota is zero or negative.
- Harden HMAC signed-target checks. `@request-target` and `request-line` must
  use their canonical spelling when `require_signed_target` is enabled. The
  canonical pseudo-headers always sign the actual request target.
- Harden HTTP log delivery. HTTPS endpoints verify certificates and endpoint
  names when `ssl_verify: true` is set. The default remains `false` for HTTP
  and HTTPS endpoints, including private collectors. Queues share delivery
  only with matching resolved headers, endpoint and delivery settings.
- Keep Rust-only plugin settings absent from default-populated Admin API
  entities and declarative exports. The schema endpoint advertises these
  settings, and explicit values are preserved. Setting a Rust-only option
  to null clears it. For a database shared with Lua, leave Rust-only
  settings unset.
- Pin GitHub Actions to versioned commits.
- Local rate-limiting counters default to a 12 MiB byte budget. Eviction
  can reset an active window. Batched Redis usage flushes early at 4096
  keys per pool.
- For `rate-limiting` with `limit_by: path`, `path_mismatch: fallback`
  remains the default and applies an IP quota to nonmatching paths.
  Set `path_mismatch: skip` to skip nonmatching paths. In this mode,
  paths that match after case-sensitive normalization share the configured
  path's quota. Normalization removes segment parameters, resolves encoded
  slashes and dot segments, and ignores repeated or trailing slashes.
- Set `opentelemetry.config.set_server_span_status_on_5xx: true` to export
  an `ERROR` status on the server span for HTTP 5xx responses. The option
  defaults to `false`.
- Prometheus splits the HTTP byte budget among up to 32 shards. Its stream
  series have a separate budget. Labels over 1024 bytes roll up under empty labels.
- The CLI suppresses Pingora HTTP diagnostics that may contain raw requests.
  Gateway failure logs retain the error kind and response status.

## Hybrid full sync

### Control plane

Set `role = control_plane` with `database = postgres` on a migrated Kyorux
database. Both `admin_listen` and `cluster_listen` must be enabled. For
example, a shared certificate deployment can use this Kong configuration.

```ini
role = control_plane
database = postgres
admin_listen = 127.0.0.1:8001
cluster_listen = 0.0.0.0:8005
cluster_mtls = shared
cluster_cert = /etc/kong/cluster.crt
cluster_cert_key = /etc/kong/cluster.key
```

The default cluster address is `0.0.0.0:8005`. Restrict it to the cluster
network. Each listener requires mutual TLS before the WebSocket upgrade
at `/v1/outlet`. Every authenticated DP can receive credentials in the
configuration. Protect the cluster private key and the Admin API.

- In `shared` mode use the same certificate and key on every node. The
  DP verifies `kong_clustering`. Both Rust roles pin the exact leaf.
- In `pki` and `pki_check_cn` modes the CP requires `cluster_ca_cert`
  and checks client chains with verification depth four. Set
  `cluster_allowed_common_names` on the CP to a comma-separated list of
  permitted client certificate subject common names. The client certificate
  must have exactly one subject common name, with an exact,
  case-sensitive match. To keep the earlier CA-only policy, use
  `cluster_mtls = pki` with `kyorux_cluster_allow_any_common_name = on` and
  omit the list. The DP verifies `cluster_server_name` or the host in
  `cluster_control_plane`.
- The default `cluster_max_payload` is 16777216 bytes, minimum 4194304.
  This bounds incoming WebSocket frames and messages and the gzip payload
  sent to each DP. An oversized push is withheld. The Rust DP also limits
  the decompressed document to 64 MiB.

A DP sends its version and plugin inventory at connection time. The CP
accepts Kong 3.x through minor 9, including later 3.9 patches. It checks
configured plugins again on each update and applies Kong's field removals
and translations for older releases. Mixed expression and traditional
routes require a DP at least 3.7. Disabled services, their routes and
associated plugins, and disabled plugin instances are excluded. The
export uses the PostgreSQL reader's supported entities and default
workspace. DP validation limits still apply to incompatible protected
Key Auth rows. Credential expiry timestamps are preserved.

`GET /clustering/data-planes` returns the paged PostgreSQL inventory,
including the last reported hash, sync status, labels, certificate expiry
and remaining TTL. `GET /clustering/status` returns the deprecated map by
node ID. Disconnects retain the last report. Expired records disappear
from reads after `cluster_data_plane_purge_delay` seconds (default 1209600,
minimum 60) and are deleted during database cleanup. Only DPs may set
`cluster_dp_labels`, for example `region:us-east-1,deployment:blue`.

This implementation supports the default v1 full sync. Leave `cluster_rpc`,
`cluster_incremental_sync`, `cluster_ocsp` and `cluster_cjson` off.
Cluster listeners support TCP addresses with
optional `ssl`, `reuseport`, `backlog` and `ipv6only` flags. TLS is always
enabled. Restart the node to replace cluster certificates.

### Data plane

Set `cluster_use_proxy = on` and `proxy_server = https://proxy.example:443`
on the DP to tunnel the control-plane WebSocket through HTTP CONNECT.
Kyorux 1.0.2 uses this setting only for hybrid clustering. Upstream
requests, plugin HTTP clients, telemetry and database connections use
their own settings. Both HTTP and HTTPS proxy URLs default to port 443.
Percent-encoded user and password components supply Basic authentication
on CONNECT. HTTPS verifies the proxy using the Lua trust roots by default.
`proxy_server_ssl_verify = off` disables that outer verification only.
The CP still requires its own verified mTLS connection. The native
five-second connection budget covers both handshakes, CONNECT and the
WebSocket upgrade. Rejections report the status without credentials.

Selecting `--role data_plane` or setting `KONG_ROLE=data_plane` makes the
connected Lua or Rust CP the only live configuration writer. Data planes
have no Admin listener and SIGHUP cannot overwrite a pushed revision.
An optional `--config` seeds
startup only when no valid saved revision exists. Use separate state
directories per role and cluster. Snapshots can contain credentials. The
default local role still requires `--config` and prefers the primary file.

The DP accepts the built-in default workspace and `cluster_id` reporting
metadata from a full export. Other workspaces, unknown parameters and
unsupported entities or plugin options reject the update. A rejection
leaves the old routing and security policy in effect, even if the change
would have revoked access. Monitor the active hash and DP logs.

Under `GET /clustering/data-planes` on the CP, a missing configured plugin
produces `plugin_set_incompatible` and a version conflict can produce
`plugin_version_incompatible`. The CP withholds that snapshot. With
`--lua-sidecar`, the DP also advertises names in `plugins` that have no
factory. It omits their versions, so the CP checks only their presence.
If a snapshot fails local validation, the DP logs the failing item and
continues reporting the previous `config_hash`. **The CP can still show
`sync_status: normal` in this case.** The self-managed v1 reader accepts only
32-byte pings after the handshake. A binary error report would disconnect
the DP. Compare the hash with a current peer and check DP logs to diagnose
a local rejection. See `kong/clustering/control_plane.lua` and
`kong/clustering/data_plane.lua` at `8721e38d9`.

## ACME in DB-less mode

The global `acme` plugin uses Kong's declarative schema for HTTP-01.
Configure an HTTP route that matches the challenge URL on each requested
host. Use `domains` or `allow_any_domain` to select hosts. A matching SNI
without a declarative certificate triggers a background order. The listener
serves its default certificate while the order is pending. Issued and renewed
certificates become available on new TLS connections without a restart.

Automatic new orders for wildcard domains or `allow_any_domain` are limited
by `kyorux_max_dynamic_orders_per_hour` (default 50 per node, shared across
reloads). Set it to 0 to disable the limit. `kyorux_require_dynamic_route`
(default true) requires a compatible HTTP route for these orders. Hosts
listed exactly in the plugin domains or in any HTTP route's `hosts` are
exempt from the limit. Hostless, wildcard and expression routes are treated
conservatively as potentially matching and their dynamic names use the
budget. Set `kyorux_require_dynamic_route: false` to allow automatic orders
for hosts without such a route. Existing certificates, renewals and
Admin-initiated orders retain their existing behavior. The order counter
is process-local, including when certificate storage is shared. Both options
are Rust-only and are omitted from Admin entities and exports unless set.

The default `shm` backend lives for the lifetime of the process and survives
declarative reloads. Use `redis` to share state with other gateways, including
Kyorux 1.0.2. HTTP-01 errors use the request media type or the node's
`error_default_type`. Redis accepts the legacy `auth`, `ssl_server_name`, `namespace`
and `scan_count` aliases. The Consul KV and Vault KV v2 adapters use the Kong
`storage_config` records. `storage: kong` is rejected in DB-less mode.
A configured `account_key` looks up private PEM or RSA/P-256 JWK material
from the declared Kong `keys` and optional named `key_sets`.

The Admin API supports `POST /acme` to issue a certificate or
test HTTP-01 and `PATCH /acme` to trigger renewal.
`GET /acme/certificates` lists certificates and
`GET /acme/certificates/{certificates}` looks up a hostname. The plugin handles
HTTP proxy TLS and follows native route execution. Run the challenge on a native route
when using a Lua sidecar on other routes. Live CA, Consul and Vault
interoperability have yet to be verified. For the client and storage format,
see [ACME porting notes](../PORTING.md#acme).
