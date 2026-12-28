# Migrating from Kyorux 1.0 (Lua) to the Rust engine

## 1. Status and support

**Kyorux 1.0 on Lua/nginx remains the supported product.** The Rust engine
uses Pingora and is [experimental](../README.md#kyorux-rust). It targets
Kyorux 1.0 and Kong Gateway OSS 3.9.4 behaviour and is not ready for production.

Start with one Rust node in staging. Keep the Lua deployment available and
compare the same requests on both engines before moving more traffic.
Choose the path that matches who supplies your configuration.

| Configuration source | Trial |
| --- | --- |
| Local `kong.yml` or Admin uploads | [DB-less](#db-less) |
| Kyorux PostgreSQL database | [Mixed fleet](#postgresql) |
| Hybrid control plane | [Data plane first](#hybrid) |
| Kong Ingress Controller | [Kubernetes rolling update](#kubernetes-with-kic) |

## 2. What stays the same

- **Declarative configuration.** Keep your nested or flattened YAML or JSON.
  Rust accepts `_format_version` values `"1.1"`, `"2.1"` and `"3.0"` and
  migrates legacy paths before validation. Use `~/` for regex paths in 3.0.
- **Node settings.** From highest to lowest precedence, Rust uses explicit
  CLI flags, `KONG_*` variables, `kong.conf` values and Kyorux defaults.
  Canonical names win over deprecated aliases. Without `-c`, Rust looks for
  `/etc/kong/kong.conf` then `/etc/kong.conf`. Relative config paths start
  at the working directory.
- **Admin API.** DB-less nodes support entity reads, `GET /config` and
  `POST /config`. PostgreSQL nodes support entity writes. Keep
  [Kyorux token authentication](compatibility.md#admin-access-control) and
  audit settings. Send exactly one `Kong-Admin-Token` or `Authorization: Bearer`
  credential. Use `rw` for writes. `ro` restricts access to GET and HEAD,
  redacts known secrets and blocks exports and proxy-cache reads. Share
  three-field `name:role:sha256-hex` token entries. Lua 1.0.2 rejects the
  optional Rust KyUI `actor` field.
- **Database and hybrid.** Both engines can share the same migrated Kyorux
  1.0 PostgreSQL schema in the default workspace. Lua and Rust control planes
  (CPs) can push v1 full snapshots to Lua and Rust data planes (DPs) over
  mutual TLS. See the [mixed-engine tests](../PORTING.md#hybrid-control-plane).
- **Plugins and routing.** All 46 bundled plugins have native implementations.
  Keep the hardened `kyorux` plugin defaults and your existing `router_flavor`.
  If you already use Kong defaults, pass `--plugin-defaults kong` to both
  `config check` and `serve`.
  Rust supports `traditional_compatible` (default), `traditional` and
  `expressions`. Check individual options below.

## 3. Differences and unsupported features

### Read the entire check result

When `kyorux config check` rejects a declarative entity, field, enabled
plugin or plugin option, it exits nonzero and names the offending item.
Array indices start at zero. Fix the reported problem and rerun the check.
A parse error can hide later plugin or router errors.

Some node properties pass validation even though Rust cannot apply them
fully. For example, a [CLI test](../crates/kyorux/tests/node_config.rs)
checks for this successful result.

```text
OK
Info: nginx and Lua settings without a native equivalent: ssl_session_timeout
Warning: nginx_proxy_limit_req: nginx request rate limiting is not applied
```

`serve` warns about the same properties at startup. Review every name.
If you rely on the missing behaviour, keep that traffic on Lua.

Check [request limits](compatibility.md#request-limits-and-access-rules)
and [downstream TLS](compatibility.md#downstream-tls-policy) before
switching images. Use `nginx_http_client_max_body_size` for shared configs
and check server overrides. The proxy defaults to 100 MiB and Admin to
10 MiB. Session tickets and caching stay off to force authentication on
each connection. Check the [upstream TLS settings](compatibility.md#upstream-tls)
for HTTPS, gRPC, stream TLS and plugin clients. Verify any
`ssl_conf_command` warnings before switching.

Review [header buffers and HTTP/2 limits](compatibility.md#header-buffers-and-http2-limits)
and [Lua argument limits](compatibility.md#lua-argument-limits). The HTTP/2
preface and incomplete header blocks share the header deadline. Rust can
close the connection when a header block stalls.
Pingora's HTTP/1 parser has a 256-field ceiling. Request debugging and
nginx rate or connection zones still require separate review.

### Node settings and operations

- **[nginx settings](compatibility.md#node-configuration).** Rust has no
  custom nginx template step. Admin GUI listeners,
  `upstream_keepalive_max_requests` and unimplemented nginx
  tuning directives are accepted with warnings. Some mappings work,
  including worker count, real IP settings and named log formats. TCP stream
  and HTTP listeners support PROXY v1/v2. Unix stream listeners, numeric keepalive
  tuning and nginx stream directive injection are unsupported.
- **Proxy headers and error pages.** Preserve `proxy_protocol` on each
  listener behind a load balancer that sends the preamble. Keep the
  balancer CIDRs in `trusted_ips` and use `real_ip_header = proxy_protocol`
  for the proxy client address. Admin and Status retain the peer address.
  Mount each `error_template_*` file before starting Rust. A missing,
  unreadable or invalid template produces a startup warning and uses the
  built-in page. Use file paths with both engines. In Rust, the message
  inserted with `%s` is escaped in JSON, HTML and XML error pages.
- **[Logs](compatibility.md#node-logs-and-shared-dictionaries).**
  Direct CLI defaults disable access logs and send diagnostics to stdout.
  Relative node log paths start at `prefix`. Check parsers against normalized
  proxy paths, Admin route patterns, native errors and one record per stream
  TLS session. Unsupported log variables or dynamic destinations fail
  validation. Use `SIGUSR1` to reopen files and monitor
  `kyorux_node_log_dropped_total`. Status reports native
  counters without Lua VM or nginx memory statistics. Prometheus rolls
  labels over 1,024 bytes into empty labels.
- **Shared dictionaries.** `mem_cache_size` sizes each entity cache.
  `nginx_http_lua_shared_dict` and `nginx_stream_lua_shared_dict` accept
  `name size`. Budgets span workers. Native byte accounting and LRU eviction
  differ from nginx slabs. Redeclaring built-in zones can break the Lua
  templates. Use `mem_cache_size` for shared configurations and
  `resolver_mem_cache_size` for DNS. OIDC has independent cache limits.
- **[Admin and Status](compatibility.md#db-less-admin-api).** Direct CLI
  defaults leave both listeners off. Admin authentication defaults to off.
  The default exposure policy warns but permits unauthenticated remote
  access. Keep Admin private, enable `kyorux_admin_auth` and set
  `kyorux_admin_exposure = error` to refuse unauthenticated non-loopback
  listeners at startup. Status has no authentication. DB-less entity
  writes are unavailable.
  The default Admin transport and raw config buffer limits are 10 MiB. Multipart uploads with a boundary over HTTP/2 return 500.

### Container images

The Rust image uses the Kong container command line. In an existing Compose
file or Helm chart, replace the gateway image repository and tag. Keep the
environment, mounted configuration, migration jobs and probes for settings
the Rust engine supports. The image runs as `kong` (UID and GID 1000) and
defaults to `kong docker-start`. With a read-only root filesystem, mount a
per-container writable volume at `KONG_PREFIX` (default `/usr/local/kong`).
If your chart's wait-for-db init container uses `mktemp`, keep its writable
`/tmp` mount.

The entrypoint resolves `KONG_*_FILE` for direct `kong` and `kyorux` commands.
Set either the variable or its file form. Native file settings such as
`KONG_KYORUX_ADMIN_AUTH_TOKENS_FILE` and `KONG_RESOLVER_HOSTS_FILE` remain paths.
Other commands pass through directly. The image exposes 8000, 8443, 8001,
8444 and 8100. Keep your existing listener settings to select the addresses
and ports you need.

| Commands | Behaviour |
| --- | --- |
| `kong docker-start`, `kong start` | `docker-start` always runs in the foreground. `start` also runs in the foreground by default in the image. Set `KONG_NGINX_DAEMON=on` for a background `start`, as the chart's wait-for-db init container does. |
| `kong migrations bootstrap\|up\|finish\|list\|status\|reset` | Uses the same migration implementation and flags as `kyorux migrations`. `list` reports bootstrap, pending and new migrations with exit codes 3, 4 and 5, respectively. |
| `kong check [kong.conf]`, `kong config parse kong.yml` | Validates node settings or declarative YAML and JSON. `check` defaults to `/etc/kong/kong.conf`. Both accept plugin fields whose vault secret is missing from their environment, with a warning on stderr. `start` and `restart` do not. |
| `kong health`, `kong reload`, `kong stop`, `kong quit` | Uses the running gateway's prefix. `health` checks the process. Use `/status/ready` to check traffic readiness. `reload` and `SIGHUP` reread the configured declarative file or request a PostgreSQL refresh. Restart to apply node settings. |
| `kong drain --ttl 3600`, `kong drain --resume` | Drain returns HTTP 503 from `/status/ready` until the TTL expires or you resume. Use `--ttl 0` for a persistent drain. Proxy traffic and `/status` continue to work. |
| `kong restart` | Accepts the options of `start`. It stops the node and starts it again, and also starts a node that is not running. An invalid node configuration or declarative file fails first and leaves the running node alone. Lua also keeps the node when `kong.conf` is invalid, but stops it for an invalid declarative file or a rejected Admin exposure. |
| `kong prepare` | Validates the configuration and creates the prefix and its log files. It can run any number of times, also next to a running node. |
| `kong config init\|parse\|db_export\|db_import` | Same files and messages as Kong. `db_export` creates its file with mode 0600 because it contains credentials. See [configuration commands](compatibility.md#configuration-commands). |
| `kong vault get env/name` | Prints the value and writes it nowhere else. Accepts `env`, custom Lua vaults and the env vaults defined as entities. |
| `kong hybrid gen_cert [cert key]` | Writes a P-384 pair for shared mTLS, the key with mode 0600, and never replaces a file. One line on stderr names the private key file. |
| `kong version`, `kong kyorux admin-token --name admin --role rw` | `kong version` prints the Kong compatibility version. The token command prints the secret and its hashed configuration entry. |

`kong reload -c` accepts the node configuration used at startup. Choose a
different node configuration by restarting the gateway.

`SIGQUIT` and `SIGTERM` both request graceful shutdown. The image sets
`STOPSIGNAL SIGQUIT`. The gateway gives in-flight work five seconds during
graceful shutdown. Use `kong quit --wait` to delay shutdown and
`--timeout` to bound the command's graceful wait.

The gateway is process 1 in a container that runs the default command. There,
`docker exec ... kong restart` ends the container, as it does with the Lua
image, and the container's restart policy starts it again. The `docker exec` call
itself then usually exits with 137. Used as the
container command, `kong restart` runs in the foreground like `kong start`.

Scripts that call `kong prepare` and then start nginx themselves need one
change. The image has no nginx and `prepare` writes no `nginx.conf` or
`.kong_env`, so `nginx -p /usr/local/kong -c nginx.conf` fails. `prepare` prints
this on stderr and exits with 0. Replace the nginx call with `kong start`, or
with `kong docker-start` to stay in the foreground.

`--help` prints to stdout and exits with 0, where Lua prints to stderr and exits
with 1. Other usage errors exit with 1 in both.

Custom nginx templates (`--nginx-conf` and `--nginx-conf-flags`) return an
error. Move their settings to `kong.conf` properties. The native `kyorux` CLI
remains available.

To build the image, place a release binary named `kyorux-amd64` or
`kyorux-arm64` in the Docker build context for each target platform. For a
single-platform build an unqualified `kyorux` binary also works. Pass
`--build-arg VERSION=<version>` and `--build-arg REVISION=<commit>` for the
OCI labels. Run `bash ci/container-smoke.sh IMAGE` against the built image.

### Routes, upstreams and plugins

| Check | What to test before switching |
| --- | --- |
| [Declarative data](compatibility.md#declarative-configuration) | Use YAML `true` and `false` for booleans. `on` and `off` are strings. Custom tags, non-string keys and non-finite numbers fail. Supply explicit IDs and credentials where reordering or reloading must preserve them. |
| [Routers](compatibility.md#http-routers) | Both ATC routers accept `path_handling: v1` and use v0 joining. Select `traditional` for legacy v1 joining or PCRE features such as lookaround and backreferences. HTTP and gRPC route `snis` works with the corresponding TLS protocol in the route's protocol set. |
| [TLS](compatibility.md#upstream-tls) | Preserve explicit Service CA UUID lists, verification depth, and client certificate references. Check the service, Upstream, and node client identity precedence. Rust uses system roots when no list is set, while Lua starts with an empty HTTP proxy trust store. Reload rotates entity certificates. Restart after node trust or identity file changes. TLS resumption remains outside the supported subset. |
| [Balancing](compatibility.md#upstream-pools) | SRV records supply ports and weights for service hosts and upstream targets. `use_srv_name: true` uses the selected SRV hostname for the upstream authority. DNS selection, retries and round-robin order can differ. Keepalive budgets apply per worker. Reload resets peer health. Active TCP, HTTP, HTTPS and gRPC probes work. HTTPS and GRPCS probes use the node Lua trust bundle, Upstream client identity and optional `https_sni`. The Lua 1.0.2 library only runs TCP, HTTP and HTTPS probes. |
| [gRPC](compatibility.md#grpc) and [streams](compatibility.md#stream-listeners-and-routes) | Enable `http2` per listener and install translation proto files and imports locally. Select stream plugin protocols explicitly. Syslog and StatsD emit no stream records. Limits are 4,096 sessions per listener and 16 queued UDP datagrams per session. |
| [Request handling](compatibility.md#rust-hardening-limits) | HTTP/1.1 requires Host. Only chunked transfer coding is accepted. Route and CORS regex sources are capped at 8,192 bytes. Rust strips client identity headers before routing. Key Auth with `hide_credentials` clears all configured key names. Local rate counter eviction can reset a window. |
| [Plugin options](compatibility.md#native-acl) | `request-termination` supports `echo: true`. Both engines reject explicit consumer references on ACL and JWT. Nested ACL and JWT instances are accepted in declarative configuration and remain inactive. ACL `include_consumer_groups` is absent from the Lua schema. JWT JWK/DER inputs are outside the Rust JWT port. [OAuth2](compatibility.md#oauth2) can verify preloaded DB-less tokens. Creating tokens or codes requires PostgreSQL. |
| [OIDC](compatibility.md#oidc-differences-from-lua) | Test logout behind proxies using the original Host and scheme. Cache eviction, lease release and vault validation differ. For mixed nodes match provider URLs, verification policy, client ID, cookie prefix and secrets. Share a Redis database with `noeviction` for cross-node coordination. |
| [Proxy cache](compatibility.md#native-proxy-cache) | Memory only. Bodies over 1 MiB bypass storage. Entries can survive reloads. No Redis, custom dictionary names, purge endpoints, cluster invalidation or gRPC caching. |
| [ACME](compatibility.md#acme-in-db-less-mode) and [AI](compatibility.md#native-ai-plugins) | Keep HTTP-01 on a native route. DB-less ACME rejects `storage: kong`. Live CA, Consul and Vault interoperability remains unverified. Check AI operation and streaming support for your provider. |

### Configuration still requiring changes

These frequency estimates are qualitative. The fixture corpus measures
acceptance, and deployment prevalence is unknown.

| Configuration | Typical use | Load behavior |
| --- | --- | --- |
| Logging `custom_fields_by_lua` and templates outside the [sandbox limits](compatibility.md#request-transformer-templates) | Occasional in customized deployments | Embedded logging expressions require Lua. Check template library calls and output types. |
| Non-native plugins, custom migrations and vault schema features outside the native subset | Occasional in extended installations | Use a compatible Lua sidecar for eligible HTTP plugins. Custom migrations run on Lua. Vault fields must pass the Rust Lua vault loader. |
| Key Auth protected-row metadata in hybrid exports | Occasional where credential protection is enabled | Rust rejects the unsupported export fields. Declarative expiry timestamps are supported. |
| Custom Nginx stream listener options, log variables and additional hybrid workspaces | Uncommon | Rust accepts the documented listener, log format and workspace subset. |

The load audit checked 207 configurations, including 184 from the
Kyorux 1.0.2 source and 23 targeted probes. Rust accepted 139 of the 144 configurations the
oracle accepted, with four other configurations unverified. Since that audit, Rust has added
[request transformation expressions](compatibility.md#request-transformer-templates),
[OpenTelemetry log export, Prometheus AI metrics and the tracker generator](compatibility.md#correlation-ids-and-telemetry).
The logging Lua limitation remains.
See [coverage methodology](compatibility-coverage.md#inputs-and-validation).

### Custom code

[Serverless `pre-function` and `post-function`](compatibility.md#embedded-serverless-functions) and
[supported vault modules](compatibility.md#custom-lua-vault-modules) use
embedded LuaJIT with a restricted sandbox by default. Check module allowlists,
PDK calls and [resource limits](../PORTING.md#serverless-functions).
`untrusted_lua = off` rejects serverless configuration at load time.
Use `config.access` for compatibility with Lua.
Named vault entities support `env` only. Custom modules have no OpenResty
cosockets or FFI.

For customer Lua plugins without a native implementation, use the optional
[HTTP sidecar](#check-custom-lua-plugins). Rust does not run a Go, Python or
JavaScript pluginserver. The [parser](../crates/kyorux/src/node_config/parse.rs)
recognizes `pluginserver_*` properties. Rust
[lists them as unsupported](../crates/kyorux/src/node_config.rs).
Keep routes that require an external pluginserver on Lua until you verify
a replacement.

## 4. Pre-flight checklist

1. Save the current Lua image, startup arguments, node settings and active
   configuration. Record a successful request and an expected denial for
   each critical route. Keep secrets and snapshots private.
2. Run the Rust binary with the intended working directory, mounted files,
   `KONG_*` variables, vault environment and router settings. Choose the
   matching check. The last command overrides the declarative file in
   a DB-less node configuration.

   ```sh
   kyorux version
   kyorux config check --file kong.yml
   kyorux config check --conf kong.conf
   kyorux config check --conf kong.conf --file kong.yml
   ```

3. Resolve errors and review all warnings. Check the plugin inventory,
   custom code, TLS identities and CA bundles. The check validates node
   settings and any selected document. It skips Admin exposure enforcement
   and can pass without a system CA bundle. It does not fetch PostgreSQL
   rows or a CP snapshot. Verify those when the node starts.
4. Compare both engines in staging. The [coverage report](compatibility-coverage.md)
   scanned 184 documents. Rust accepted all 125 that passed on Kyorux 1.0.2.
   That measures parsing and revision building only. Follow the
   [corpus approach](specs/rust-engine.md#compatibility-corpus) with a small
   YAML case per workflow. Run it against Kyorux 1.0.2 first, then Rust.
   Compare status, headers, body and what actually reached the upstream.
   Include rejected credentials, quota exhaustion and a configuration update.

   To run the shared cases from the repository root with the debug binaries
   already built, use the [compatibility runner](../README.md#compatibility-corpus).

   ```sh
   ./target/debug/kyorux-compat run --engines kyorux,rust --rust-bin target/debug/kyorux
   ```

### Check custom Lua plugins

Install and validate the plugin on a private DB-less Lua gateway. Use the
same document, router and plugin defaults on both nodes. Include the custom
name in `plugins` on both when using node settings, for example
`plugins = bundled,customer-plugin`. With the sidecar listening on
`127.0.0.1:8002` and a DB-less `kong.conf` on Rust, run the following.

```sh
kyorux config check -c kong.conf --file kong.yml --lua-sidecar 127.0.0.1:8002
kyorux serve -c kong.conf --config kong.yml --lua-sidecar 127.0.0.1:8002
```

Review every `Delegated to Lua sidecar:` line. The check lists routes
without contacting Lua. A global plugin can delegate every route. Consumer
scope can delegate every route in the matching service or route scope.
Lua runs the entire chain and owns response headers. Native schema checks
still apply. Stream delegation is unavailable. A global serverless rewrite
cannot coexist with delegated routes.

Allow only Rust to reach that listener. Set the sidecar's `trusted_ips` to
the Rust peer, `real_ip_header = X-Real-IP` and `real_ip_recursive = off`.
Keep both configurations synchronized on each update. Test the sidecar
directly from the Rust host. Connection failure returns 502, and delegated
requests skip Rust Prometheus plugin samples. See the
[sidecar trust and port mapping rules](specs/rust-engine.md#lua-sidecar-delegation).

## 5. Migration paths

Use separate staging hosts or containers to avoid listener collisions.
For each `serve` example with Status on port 8100, run these checks in
another shell on that node. Require readiness and the expected route and
authentication results before sending a small share of staging traffic.
Increase it only while responses, errors and latency match your criteria.

```sh
curl -fsS http://127.0.0.1:8100/status/ready
curl -fsS http://127.0.0.1:8100/status
```

### DB-less

Swap the gateway binary or image on one node and mount the same `kong.yml`.
For an HTTP trial with direct CLI defaults, use the Rust entry point.

```sh
kyorux config check --file kong.yml
kyorux serve --config kong.yml --listen 0.0.0.0:8000 \
  --status-listen 127.0.0.1:8100 --state-dir ./rust-state
```

If you use node settings, keep `database = off` and
`declarative_config = kong.yml` in `kong.conf` and preserve your proxy listeners.

```sh
kyorux config check --conf kong.conf
kyorux serve -c kong.conf --status-listen 127.0.0.1:8100 --state-dir ./rust-state
```

Use a private state directory per process. Send `SIGHUP` to reload the file.
For an Admin-managed node with Admin on loopback and an `rw` token in
`ADMIN_TOKEN`, upload locally. Discard the response body because the
imported entity maps can contain secrets.

```sh
curl -fsS -o /dev/null -w '%{http_code}\n' -H "Kong-Admin-Token: $ADMIN_TOKEN" \
  -H 'Content-Type: application/yaml' \
  --data-binary @kong.yml 'http://127.0.0.1:8001/config?check_hash=1'
```

An activated upload returns 201. An identical serialized upload can
return 304. A rejected update leaves
the last valid revision active. Admin uploads leave the file untouched.
A valid primary file wins over saved state on restart. Restart for node
setting changes.

### PostgreSQL

Add a traditional Rust node to the same **already migrated** staging database.
Keep `database = postgres`, `pg_*`, the plugin list and Key Auth encryption
key, mode and legacy lookup settings consistent with Lua. Use the default
workspace. Omit `--config` and `--state-dir`.

```sh
kyorux config check --conf kong.conf
kyorux migrations list -c kong.conf
```

Stop and inspect any nonzero result. `list` returns 3 for an unbootstrapped
database, 4 for pending migrations and 5 for new migrations. Use
`kyorux migrations status -c kong.conf` for JSON. Adding a node to a current
schema needs no bootstrap. Plan any upgrade separately with
[`up` and `finish`](compatibility.md#database-migrations). Both engines share
the migration lock. Rust cannot run custom Lua migrations. **Never run
`reset` or `bootstrap --force` on the shared database during this trial.**

```sh
kyorux serve -c kong.conf --status-listen 127.0.0.1:8100
```

Check `database.reachable` and readiness. Test a reversible Admin entity
change on Lua and observe it on Rust, then repeat in reverse. Allow for
`db_update_frequency` and replica lag. Writes go to the primary and affect
both fleets. GET and POST on `/config` return 400. Shift traffic gradually.
A failed poll can leave the old revision serving even when readiness fails.
Rate Limiting and Response Rate Limiting with `policy: cluster` share their
counters between Lua and Rust nodes, so a gradual shift keeps the quotas.
See [PostgreSQL behaviour](compatibility.md#postgresql).

### Hybrid

Start one Rust DP under the existing Kyorux CP. Use v1 full sync. Leave
`cluster_rpc`, `cluster_incremental_sync`, `cluster_ocsp` and `cluster_cjson`
off. For shared mTLS, use the same PEM certificate
covering `kong_clustering` and unencrypted key on every node. Replace
`cp.example` with the CP host. Use a fresh private directory for this DP.

For a proxied DP, retain `cluster_use_proxy = on` and the HTTP or HTTPS
`proxy_server` URL. Allow CONNECT to the CP address and port. Install the
proxy CA in `lua_ssl_trusted_certificate` for verified HTTPS. The cluster
certificate still authenticates the CP inside the tunnel. This setting
applies only to clustering traffic.

```sh
kyorux serve --role data_plane --cluster-control-plane cp.example:8005 \
  --cluster-cert cluster.crt --cluster-cert-key cluster.key \
  --state-dir ./dp-state --status-listen 127.0.0.1:8100
```

With a DP node file, set `database = off`. For PKI use the DP's own pair
and add `--cluster-mtls pki --cluster-ca-cert ca.crt`. The CP host is the
default verification name. Override it with `--cluster-server-name` if needed.
Restart to rotate cluster certificates.

The DP has no Admin listener. With no saved or seed revision it returns
503 until the first valid push. A saved revision takes precedence over
`--config`. The CP is the only live writer. Test an update, compare the DP
`configuration_hash` with a current peer and check the CP Admin inventory
using your token in `ADMIN_TOKEN` on the CP host.

```sh
curl -fsS -H "Kong-Admin-Token: $ADMIN_TOKEN" \
  http://127.0.0.1:8001/clustering/data-planes
```

**Check DP logs even if `sync_status` is `normal`.** A rejected snapshot
can leave previously granted access in effect after a revocation. Check for
`plugin_set_incompatible` or `plugin_version_incompatible`. The CP can
withhold a push even if the missing plugin runs in a sidecar. Check for
incompatible Key Auth protected-row formats, other workspaces and oversized
payloads. The default wire limit is 16 MiB and Rust limits decompressed
documents to 64 MiB. See [hybrid limits](compatibility.md#hybrid-full-sync).

To try a Rust CP, copy the PostgreSQL node configuration to `cp.conf`.
Keep the Admin token settings and set the following values. Restrict port 8005
to the cluster network. Authenticated DPs can receive secrets.

```ini
role = control_plane
database = postgres
admin_listen = 127.0.0.1:8001
cluster_listen = 0.0.0.0:8005
cluster_mtls = shared
cluster_cert = /etc/kong/cluster.crt
cluster_cert_key = /etc/kong/cluster.key
```

```sh
kyorux config check --conf cp.conf
kyorux serve -c cp.conf
```

A Rust CP disables proxy listeners. Point one test DP at the new CP and
repeat the push, hash and request checks before moving other DPs. For PKI
the CP requires `cluster_mtls = pki` and `cluster_ca_cert`.

### Kubernetes with KIC

The [19 December 2026 KIC report](kic.md) tested DB-less KIC 3.5.15
with the Kong Ingress Helm chart 0.24.0. To reproduce the Lua-to-Rust
rolling update in kind, run the harness from the repository root on a
Linux Docker host with the [prerequisites](kic.md#reproduce) and
`ghcr.io/kyoruxhq/kyorux-gateway:1.0.2` loaded. This builds a local
Rust image and keeps the test cluster.

```sh
KIC_KEEP_CLUSTER=1 ./tools/kic-test.sh
```

For an existing staging release, follow the same sequence.

1. Keep KIC separate, the HTTPS Admin Service internal and Status probes
   enabled. Use two gateway replicas with `maxSurge: 1` and `maxUnavailable: 0`.
   Replace the chart's Lua lifecycle hook with a five-second `preStop` sleep.
2. Establish the Lua baseline. For cross-engine hash comparisons, use KIC's
   `kong_admin_header` to send `Content-Type: application/yaml` for the JSON
   document during rollout. Default JSON hashes can differ across replicas.
3. Change the gateway image in the same release to your tested Rust image.
   Send authenticated Ingress requests over fresh connections throughout.
   Check the image, readiness and original nonzero hash on every ready pod.
   Restore the JSON header before reapplying resources via admission.

The Lua-to-Rust run recorded zero failures in 1,380 requests, 701 during
rollout. It covered a single-node kind cluster. Test cloud load balancers
and long-lived connections separately.

## 6. Rollback

Stop increasing traffic on any unexpected denial, grant, stale update or
error spike. Repeat the pre-flight success and denial checks after rollback.

| Path | Restore Lua service |
| --- | --- |
| DB-less | Return traffic to Lua. Restore its image, arguments and last known good document. Reapply any required Admin-only updates from your saved configuration. Keep Rust snapshots separate. |
| PostgreSQL | Route back to the Lua nodes and stop the Rust node. Check recent writes on Lua and undo unwanted staging changes through the Admin API. Removing a node does not undo committed changes. Leave the shared schema in place. |
| Hybrid | For a DP trial, drain the Rust DP and restore the Lua DP. For a CP trial, point affected DPs back to the original CP with its trust settings and restart them. Verify a fresh push, hashes and current access policy. Disconnected DPs keep serving cached state. |
| KIC | Roll the gateway image back to the pinned Lua image in the same release. Keep surge capacity and the sleep hook during replacement. Verify KIC reconciliation, readiness, hashes and authenticated responses on every replica. Restore the original controller header setting. |

## 7. Performance expectations

The [22 December 2026 benchmark](../bench/results/2026-12-22-request-path.md)
compared Kyorux 1.0.0 with the Rust release and an optional build trained
with profile-guided optimisation (PGO). The ratios below use median
capacity over five rounds of persistent HTTP/1.1 traffic, or nine for
four-CPU `/transform`, which varies between runs. Each sample
had a two-second warmup and a ten-second measurement.

| Route | Release / Lua, 1 CPU | Release / Lua, 4 CPUs | PGO / Lua, 1 CPU | PGO / Lua, 4 CPUs |
| --- | ---: | ---: | ---: | ---: |
| `/open` | 1.06x | 1.10x | 1.20x | 1.22x |
| `/key` | 1.23x | 1.32x | 1.39x | 1.47x |
| `/full` | 2.57x | 3.13x | 2.94x | 3.54x |
| `/oidc` | 1.74x | 1.71x | 1.90x | 1.84x |
| `/transform` | 1.96x | 1.69x | 2.23x | 1.88x |

See the [workloads](../bench/README.md#scenarios) for the plugin chain
on each route. Use the release columns for an ordinary build. The
[PGO recipe](../bench/README.md#profile-guided-release-build) needs a
representative training workload. Check throughput and fixed-rate p99
with your own traffic mix before sizing the deployment.

The [19 December 2026 eight-hour soak](../bench/results/soak-2026-12-19.md)
ran one four-worker Rust node with PostgreSQL. RSS grew 0.13% after hour one.
Hourly median steady p99 moved from 3.236 to 3.204 ms. All 54,177 load
failures occurred during nginx upstream restarts. PostgreSQL restarts caused
no proxy failures, though some Admin recovery writes needed retries.

Both tests shared a single Xeon host between the gateway and workload,
with access logging off. Formal benchmark qualification requires two
Graviton hosts. The soak measured local publication only. Recheck latency,
capacity and cross-node convergence with your plugins, logging and traffic.

## 8. Reporting problems

Give the maintainers a minimal, sanitized case that passes on Lua and
reproduces the difference on Rust. Include the following details.

- Lua image tag or digest, `kyorux version`, Rust revision, deployment path,
  router flavour, plugin defaults and any delegated routes.
- Relevant node settings, declarative fragment, flags, check output and
  warnings. Replace credentials, tokens, private keys and personal data.
  Diagnostics can contain source values. Never attach a state directory.
- Exact request, expected and actual responses and the upstream observation.
  For update failures include timestamps, hashes, readiness and relevant
  logs from both sides. For KIC include controller and chart versions and
  the rollout stage.
