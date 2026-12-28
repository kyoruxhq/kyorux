# Gateway compatibility corpus

From the repository root, run the corpus against the Kyorux oracle and the
Rust engine.

```sh
cargo build --locked -p kyorux
cargo run --locked -p kyorux-compat -- run --engines kyorux,rust --junit target/compat.xml
```

The runner reports pass, fail with field-level diffs, skipped for missing
capabilities, or engine unavailable for each case and engine. JUnit represents
the last two outcomes with distinct skip messages. The suite exits with failure
when a mandatory case fails or its engine is unavailable. Cases are mandatory
unless they set `mandatory: false`.

## GitHub Actions

The `ci` workflow runs the Rust corpus on pull requests and pushes to `main`
and uploads `compat-rust`. The `HTTP compatibility (oracle)` workflow runs
both engines at 02:23 UTC each night and on manual dispatch. It uploads
`compat-oracle`. Both artifacts contain JUnit XML and are uploaded when a
corpus run produces a report, including on case failure.

The default oracle is the public `ghcr.io/kyoruxhq/kyorux-gateway:1.0.2`
image from tag `v1.0.2` at `add22e447`. See [PORTING.md](../PORTING.md)
for the image ID used to capture Admin fixtures. The existing oracle workflow
overrides the image on its command line. Its separate `compat/oracle-cases`
path points to the shared ACL regression now that both engines clear group
header aliases.

## Engines and echo networking

Both engines get the same Kong `headers` setting (`--headers`, default
`x-kong-request-id`), because the oracle image and the Rust engine have
different defaults and cases correlate the request id header with error
bodies.

- **Kyorux.** The default image is
  `ghcr.io/kyoruxhq/kyorux-gateway:1.0.2`. Use `--kyorux-image` to select
  another tag or digest. The runner mounts each case's config read-only in a
  fresh DB-less container, sets the case's router flavor and plugin defaults
  profile, and waits for `/status/ready`. It removes the
  container after the case. Docker must be able to bind-mount this worktree.
- **Rust.** The runner uses `target/debug/kyorux` by default. Override with
  `--rust-bin path/to/kyorux`. It starts a fresh
  `kyorux serve --config <file> --listen 127.0.0.1:<port>` for each case.
  A missing binary or a failed `serve --help` probe is reported as engine
  unavailable.
- **Echo.** The runner listens on `0.0.0.0` on an ephemeral port by default.
  Use `--echo-port PORT` to choose a fixed port. In managed configs it expands
  `${ECHO_HOST}` and `${ECHO_PORT}` in string values. A value consisting solely
  of `${ECHO_PORT}` becomes a YAML integer, so it can also be used in a Service
  `port` field. The Rust adapter uses `127.0.0.1`. The Docker adapter uses
  bridge networking with `host.docker.internal` mapped to Docker's host
  gateway and publishes the proxy and status ports on ephemeral loopback
  ports. This is the setup used on the Ubuntu Actions runners. Use
  `--echo-host HOST` if the Docker engine reaches the runner through a
  different address.

A case can include a multiline `kong_conf` string. Both adapters start with
that file. The runner supplies DB-less mode, the declarative config path,
router flavor, plugin defaults and downstream headers. To configure the
managed proxy listener in the file, set `proxy_listen` and use
`${PROXY_PORT}` for the port. The runner publishes that port on Kyorux and
uses an ephemeral port on Rust. For gRPC cases, set `grpc.downstream` to
the protocol the client should use with that listener.

For SRV cases, `dns_resolver = ${DNS_FIXTURE}` starts a local DNS fixture
and points the engine at it. On Docker, the fixture runs on loopback
inside the oracle container. It serves SRV records for
`srv-service.compat.test` and `srv-target.compat.test`, both targeting the
echo port on `srv-endpoint.compat.test`. Exact expected upstream header
values can use `${ECHO_PORT}`.


Use an already running engine to debug a case. In this example,
`compat/debug-cases` is a directory containing one area subdirectory and one
case YAML. Load that case's config into the engine yourself and substitute
the host from the engine's perspective and port `18080` for the echo.

```sh
cargo run --locked -p kyorux-compat -- run --engines kyorux \
  --cases compat/debug-cases --engine-url kyorux=http://127.0.0.1:8000 \
  --echo-port 18080
```

The URL override uses the existing config and engine state for all selected
cases. Start that engine with the case's router flavor and plugin defaults profile. Use a fresh
instance when debugging stateful cases. Cases and steps
run sequentially and all echo records between steps are attributed to the
active step. Keep the echo dedicated to the runner for the duration of a run.
The echo records a request before responding with a JSON object containing
`ok: true`, `method`, `target`, `headers`, and `body`.

## Case format

Put each case in `compat/cases/<area>/<id>.yaml`. The
[JSON Schema](case.schema.json) describes the format. Each case has a unique
`id`, a `description`, a Lua `source.path` and `source.scenario`, a
`requires` list, a Kong declarative `config` in format `"1.1"`, `"2.1"`, or `"3.0"`,
and one or more ordered `steps` for HTTP cases. Use `config_error` in place
of steps to assert that a managed engine refuses to start and reports the
listed diagnostic fragments. Both adapters recognize `http`, `router`, `key-auth`,
`rate-limiting-local`, `kyorux-oidc`, and `kyorux-plugin-defaults` as corpus capabilities.
An unknown requirement skips that case.

Set `profile: kong` to use Kong plugin defaults for a case. The managed Kyorux
adapter sets `KONG_KYORUX_PLUGIN_DEFAULTS` to the profile, and the managed Rust
adapter adds `--plugin-defaults kong` for this profile. The default profile is
`kyorux`.

Set `router_flavor` to `expressions` or `traditional` to exercise those
routers. It defaults to `traditional_compatible`. The managed Kyorux adapter
sets `KONG_ROUTER_FLAVOR` and the managed Rust adapter passes `--router-flavor`.

Use the optional `step_interval_ms` to wait between requests in a case
that observes asynchronously updated state. The local rate-limit case uses
this to give the oracle's counter increment timer time to run.

Each request has a method, a literal HTTP/1.1 target, ordered `headers` as
`[[name, value], ...]`, and an optional UTF-8 `body`. Header order and
repeated names are carried on the wire. The runner supplies `Host`,
`Connection: close`, and a body length when needed and absent. The
runner sends unencoded request bodies with Content-Length and supports HTTP
origins. To exercise chunked transfer, use `request.chunks` with an array of
nonempty UTF-8 strings. The runner frames each entry as a chunk and writes
the terminating chunk. Omit the body and Content-Length when using chunks.

The echo fixture handles `/response-headers?x-kong-limit=video%3D1` by
returning the query values as a comma-separated X-Kong-Limit response
header. Request records and their JSON bodies use the normal echo format.

A step asserts `expect.response.status` and `expect.upstream.count`. Specify
`response.json` for a structural subset comparison or `response.body` for
a byte-for-byte comparison with a YAML string. JSON objects can have additional
actual keys. Arrays must have the expected length and order, and any objects
inside them still use subset matching. Upstream method, target, headers and
body assertions apply to each request when the expected count is positive.
Use `upstream.json` for the same structural comparison on the request body.
Use `response.sse` to match the ordered SSE data values as JSON, with
`"[DONE]"` for the terminal marker.

For response and upstream headers, `equals` maps each header name to one
string or an ordered list of strings. Header names are case-insensitive.
Values for that header must match exactly, including their count. Use
`present` and `absent` lists to assert presence or absence without inspecting
values. Quote numeric-looking header values in YAML.

Declare volatile values only where comparisons need them. Optional
`normalize.response_headers`, `normalize.upstream_headers` and
`normalize.response_json` list header names or exact JSON pointers whose values
may vary. Header multiplicity and field presence are still checked.
With `normalize.response_body_request_id: true`, the runner substitutes
`${REQUEST_ID}` in `response.body` with the single, nonempty
`X-Kong-Request-Id` response header and compares the resulting body byte for
byte. There is no implicit normalization of headers, JSON, bodies or targets.
The rate-limit cases check presence for time-dependent `Retry-After` and
`RateLimit-Reset` values.

## Lua references

The cases cite scenarios from `kyorux-gateway` at
`cda855a6c595521c26e5268d158e4ad72c04afab`.
[Provenance](../docs/provenance.tsv) also records the Lua code used to confirm
expected behavior. Kyorux's key-auth schema defaults `hide_credentials` to
`true`, as documented in the Lua repo's
`docs/guides/migrate-from-kong.md` under hardening changes in plugin defaults.
Kyorux also disables query credentials by default. The corpus checks header
forwarding and query authentication under both profiles, plus explicit
`hide_credentials` and `key_in_query` settings.

## CI

- `ci.yml` runs the corpus against the Rust engine on every pull request and
  push to `main`.
- `compat-oracle.yml` (manual) runs both engines on the self-hosted AWS runner
  (label `kyorux-rust`), which has the oracle image preloaded.
- The repository variable `KYORUX_RUST_SELF_HOSTED=true` sends the regular CI
  jobs to that runner too; any other value uses GitHub-hosted runners. Set it
  back when the runner is stopped, or jobs wait in the queue.

## Local Status requests

Use `http://127.0.0.1:${STATUS_PORT}` as a service URL to exercise local
Status requests from inside the managed gateway. The PostgreSQL harness
also sends remote requests to verify that forwarded headers cannot enable
a drain.

## OIDC fixture

Managed cases using `${OIDC_PROVIDER}` or requiring `kyorux-oidc` start an ephemeral Rust HTTPS provider
on the runner host. `${OIDC_PROVIDER}` in config uses the same host as the
echo, including `host.docker.internal` for Docker. The test certificate is
self-signed, so these cases explicitly disable provider verification.
`${OIDC_JWT_A}` and `${OIDC_JWT_B}` in request headers are signed in memory.
The first JWKS fetch returns A and subsequent fetches return B. The
introspection fixture validates client authentication and uses the token
`once` to expose repeated calls. Each case and engine gets fresh state.
External `--engine-url` instances do not receive managed configuration or
fixture substitution.

The runner uses workspace OpenSSL and tokio-openssl for TLS and signing,
base64 for JWK and JWS encoding, and form_urlencoded for introspection.
Build it with the OpenSSL development headers installed or run the
container-built binary on the host. YAML continues to use serde_norway.

### Browser flow steps

A step with `browser: {}` sends the current case's app.test cookies and
stores each Set-Cookie field, including chunk deletions. The fixture checks
HttpOnly and Path=/. Use `save` and `restore` to copy or replay a named
cookie jar and its callback. The jar models one application origin.

`browser: {authorize: success}` handles the provider Location with the local
mock's authorization handler. The next request can use
`target: '${OIDC_CALLBACK}'`. The mock checks S256 at the HTTPS token
endpoint and issues an RSA-signed ID token. Other outcomes are `bad_nonce`,
`denied`, `down`, `rejected` and `expired` (access token). `end_session`
checks the logout Location and final destination. `revoked` checks the
ordered list of token types received so far. The mock handles browser
redirects in process and never follows arbitrary external URLs.

With both managed engines selected, `cross_check: true` sends the same
request and cookie to the other engine and checks the same expectations.
Use this for session reads that need no provider connection, since each
engine has its own address for the host. A single-engine run always checks
the primary response. The optional `compat/redis-cases/oidc` area uses
database 4 on the disposable Redis described in PORTING.md, with
`noeviction`. Copy the area under a temporary case root to run it alone.

### Refresh coordination

Use `authorize: expired` to make the first session request due for refresh.
The browser option `refresh` selects `rotate` (default), `keep` (two seconds,
no rotation), `narrow`, `expired`, `throttle`, `rejected`, `malformed`,
`unknown_key` or `changed_subject`. The provider checks client authentication
and the Entra scope. `refresh_calls` checks the cumulative provider count.
`wait_ms` delays one step by up to ten seconds.

`during_refresh: replay` sends the same cookies in a second request once the
provider receives the first refresh. Both responses and both upstream
observations must meet the step expectations. With `cross_check: true` the
other managed engine sends the competing request, and both must return the
same Redis grant cookie on success. Run both engines to exercise both owner
directions. `during_refresh: logout` holds the provider reply until a POST
to `/logout` returns. The revocation list distinguishes `rotated_refresh_token`
and `rotated_access_token` from the original pair.

## Stream cases

Stream cases use a `stream` record in place of HTTP `steps`. Its `listen`
selects `tcp`, `udp`, or `tls`. By default the managed oracle sets
`KONG_STREAM_LISTEN` and the Rust runner passes `--stream-listen`. To test
node-file configuration, set `stream_listen` in `kong_conf` with
`${STREAM_PORT}` and the corresponding transport flags. The managed oracle
publishes the allocated port in either mode. Each `backends` entry starts
an echo server of the listed transport, with a temporary certificate for TLS.

The runner expands `${STREAM_PORT}` to the gateway's listen port, and
`${STREAM_BACKEND_1_PORT}`, `${STREAM_BACKEND_2_PORT}`, and subsequent
numbered tokens to the backend ports. Use `${ECHO_HOST}` for backend hosts.
Each exchange sends a line and checks the echo against the selected
1-based `backend`. A TCP or TLS exchange without a `backend` expects the
connection to close. A UDP exchange without a `backend` expects no reply
within 500 milliseconds. Set `sni` for the TLS client, or `upstream_sni` to
assert the name received at a TLS backend. An empty `upstream_sni` expects
the name to be absent.

Set `admin: true` for HTTP steps addressed to the Admin API. The managed
engines publish the loopback Admin listener as the case destination.
Use `proxy: true` on individual steps to send them to the same node's proxy
listener. In later request targets and the expected JSON field
`headers.X-Cache-Key`, `${X_CACHE_KEY}` uses the last proxy response's cache key.

### HTTPS upstream fixtures

Set `upstream_tls: {}` to start an HTTPS echo server with a fresh CA and
server certificate for `upstream.test`. Use `preserve_host: true` with that
Host, or set the Upstream host header. The configuration tokens
`${TLS_CA}`, `${TLS_OTHER_CA}`, `${TLS_CLIENT_CERT}`, `${TLS_CLIENT_KEY}`,
`${TLS_WRONG_CERT}` and `${TLS_WRONG_KEY}` denote generated PEM material.
Set `require_client_certificate: true` to require mutual TLS at the server.
