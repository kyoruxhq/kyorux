# Plugins from a folder

Kyorux Rust can run your own plugins. A plugin is one `.wasm` file. Put it in
a folder, mount the folder in the gateway, and use it in `kong.yml` like any
bundled plugin. The same file works on amd64 and arm64.

You write the plugin in Rust with the plugin SDK. A Lua plugin has to be
ported. The `compare` command shows whether the port behaves like the original.

The plugin contract is 0.1.0. A 0.x contract can change in a gateway update.
If it does, rebuild your plugins with the SDK for the new gateway.
`kyorux-plugin check` says which gateway versions a file works with.

## Your first plugin in ten minutes

You need Docker, the Rust toolchain 1.100.1 or later, and Linux or macOS.
Install the tool once.

```sh
rustup target add wasm32-unknown-unknown
cargo install --locked --git https://github.com/kyoruxhq/kyorux-plugin-sdk --tag v0.1.0 kyorux-plugin-cli
```

Create a plugin, test it and build it.

```sh
kyorux-plugin new my-guard
cd my-guard
cargo test
kyorux-plugin build
```

`build` compiles the plugin, checks it and writes `my-guard.wasm`. The template
rejects requests that do not have an `x-api-key` header. The code is in
`src/lib.rs`:

```rust
fn access(&self, ctx: &mut Ctx) -> Result<Flow> {
    match ctx.request().header(&self.header) {
        Ok(Some(value)) if !value.is_empty() => Ok(Flow::Continue),
        _ => Ok(Flow::exit(401, "Missing header")),
    }
}
```

Create a directory with `mkdir -p gateway/plugins`. Save this as
`gateway/kong.yml`. Mount the directory so that editors that replace the file
on save do not leave the container reading the old file.

```yaml
_format_version: "3.0"
services:
  - name: example
    url: http://upstream:80
    routes:
      - name: demo
        paths: [/demo]
    plugins:
      - name: my-guard
        config: {header: x-api-key}
```

Start an upstream and the gateway.

```sh
cp my-guard.wasm gateway/plugins/
docker network create demo
docker run -d --name upstream --network demo nginx:1.27-alpine
docker run -d --name kyorux --network demo -p 8000:8000 \
  -e KONG_DATABASE=off \
  -e KONG_DECLARATIVE_CONFIG=/gateway/kong.yml \
  -e KONG_KYORUX_PLUGIN_DIR=/gateway/plugins \
  -v "$PWD/gateway:/gateway:ro" \
  ghcr.io/kyoruxhq/kyorux-gateway:2.0.0-beta.3
```

Try it.

```sh
curl -i http://localhost:8000/demo                        # 401
curl -i -H 'x-api-key: example' http://localhost:8000/demo # 200
```

After a change, build again, copy the file and reload:

```sh
kyorux-plugin build && cp my-guard.wasm gateway/plugins/
docker exec kyorux kong reload
```

The gateway never picks up a changed file by itself. It reads the folder at
start and on `kong reload` or `SIGHUP`. Remove the example with
`docker rm -f kyorux upstream` and `docker network rm demo`.

## Mount the folder

The gateway loads every `.wasm` file directly inside `kyorux_plugin_dir`.
The files must be readable by user 1000. The folder can be read-only.

With the default `plugins = bundled`, the folder is enough. If you list plugins
yourself, add each folder plugin: `KONG_PLUGINS=bundled,my-guard`.

### Docker Compose

```yaml
services:
  gateway:
    image: ghcr.io/kyoruxhq/kyorux-gateway:2.0.0-beta.3
    environment:
      KONG_DATABASE: "off"
      KONG_DECLARATIVE_CONFIG: /gateway/kong.yml
      KONG_KYORUX_PLUGIN_DIR: /gateway/plugins
    volumes:
      - ./gateway:/gateway:ro
    ports: ["8000:8000"]
  upstream:
    image: nginx:1.27-alpine
```

```sh
docker compose up -d
docker compose exec gateway kong reload
```

### A derived image

This works everywhere and gives the plugin files the same version as the image.

```dockerfile
FROM ghcr.io/kyoruxhq/kyorux-gateway:2.0.0-beta.3
COPY gateway/plugins/*.wasm /plugins/
ENV KONG_KYORUX_PLUGIN_DIR=/plugins
```

```sh
docker build -t my-gateway .
```

### Kubernetes

A ConfigMap is enough for small plugins. **A ConfigMap can hold at most 1 MiB**,
for all its files together. For more, use a derived image or a volume.

```sh
kubectl create configmap kyorux-plugins --from-file=my-guard.wasm
```

```yaml
spec:
  containers:
    - name: proxy
      image: ghcr.io/kyoruxhq/kyorux-gateway:2.0.0-beta.3
      env:
        - {name: KONG_KYORUX_PLUGIN_DIR, value: /plugins}
      volumeMounts:
        - {name: plugins, mountPath: /plugins, readOnly: true}
  volumes:
    - name: plugins
      configMap: {name: kyorux-plugins}
```

A changed ConfigMap reaches the pod after a while, and the gateway still needs a
reload. Restarting the deployment does both:
`kubectl rollout restart deployment/kyorux`.

In hybrid mode, mount the same files on the control plane and on every data
plane.

## Port a Lua plugin

Use test credentials only: reports and case files contain headers and bodies.

1. **Export the schema** from the gateway that runs the Lua plugin.

   ```sh
   curl -s http://localhost:8001/schemas/plugins/header-auth > header-auth.json
   ```

2. **Create the project** from it. The tool writes the `Config` type for you.

   ```sh
   kyorux-plugin new header-auth --from-schema header-auth.json
   cd header-auth
   ```

3. **Copy the Lua files** for the comparison.

   ```sh
   mkdir -p lua/kong/plugins/header-auth
   cp /path/to/header-auth/handler.lua /path/to/header-auth/schema.lua lua/kong/plugins/header-auth/
   ```

4. **Port the logic** in `src/lib.rs`. Use the same `PRIORITY` as in Lua.

   | Lua | Rust |
   |---|---|
   | `kong.request.get_header("x")` | `if let Ok(Some(x)) = ctx.request().header("x")` |
   | `kong.service.request.set_header("x", "v")` | `ctx.upstream().set_header("x", "v")` |
   | `kong.service.request.clear_header("x")` | `ctx.upstream().clear_header("x")` |
   | `return kong.response.exit(401, { message = "No" })` | `return Ok(Flow::exit(401, "No"))` |
   | `kong.response.set_header("x", "v")` | `ctx.response().set_header("x", "v")` |
   | `kong.client.authenticate(consumer)` | `ctx.authenticate(&consumer)?` |
   | `resty.http` | `ctx.http().send(request)` |

5. **Describe the requests** in `compare/example.yaml`. Fill `config` and list
   the requests that matter: valid, missing, wrong, empty and repeated values.

6. **Compare.** This starts Kyorux 1.0.2 with the Lua plugin and the Rust
   gateway with your file, sends the same requests to both, and compares the
   responses and what the upstream received. It needs Docker on Linux.

   ```sh
   kyorux-plugin build
   kyorux-plugin compare
   ```

   It exits with 1 on any difference. A pass covers only the requests you
   wrote. It says nothing about speed or security.

A complete port with its Lua original is in `examples/header-auth` of the SDK.
`examples/http-auth` calls an authentication service.

## Settings

Set them in `kong.conf`, or as environment variables with the `KONG_` prefix in
capitals. A change needs a restart.

| Setting | Default | Meaning |
|---|---|---|
| `kyorux_plugin_dir` | not set | Folder with the `.wasm` files |
| `kyorux_plugin_memory` | `16777216` | Memory in bytes for one instance |
| `kyorux_plugin_cpu_ms` | `50` | Time in ms for plugin code in one phase of one request. The clock also runs while a busy machine delays it. Loading a plugin has at least one second |
| `kyorux_plugin_instances` | `128` | Requests that one configured plugin can run at once |
| `kyorux_plugin_http_allow` | empty | Destinations that plugins can call |
| `kyorux_plugin_http_connect_timeout_ms` | `5000` | Time to connect to a destination |
| `kyorux_plugin_http_timeout_ms` | `10000` | Time for a whole outbound call |
| `kyorux_plugin_http_calls` | `4` | Outbound calls for one request and plugin |
| `kyorux_plugin_counter_entries` | `1024` | Counters for one configured plugin |
| `kyorux_plugin_counter_size` | `12m` | Memory for the counters of all plugins |

One file can have up to 32 MiB, and all files together up to 256 MiB.

For the `limit-clients` and `block-failures` examples, size
`kyorux_plugin_counter_entries` per configured plugin and
`kyorux_plugin_counter_size` for all plugins on the node. Allow for the
expected distinct clients per window. Both examples count each IPv4 address
and each IPv6 /64 separately. IPv4-mapped IPv6 counts as IPv4. When a quota
is full, a new counter cannot be created until space is available.
`limit-clients` answers 503 if an increment fails. Existing counters can
still be incremented when the quota is full.

`block-failures` is best effort. Its `window_seconds` starts with the first
counted 401. It can miss failures when a quota is full or the log pool is
busy. Parallel attempts can pass before their failures are counted.

`block-probes` blocks a client for `block_seconds` after its first request for
one of the `paths`. List only paths that the service never uses. Set `log_only`
first and read the log before you block. Clients behind one address share the
block, so add known addresses to `trusted`. A full quota lets new clients pass.
The plugin reduces noise from scanners. It does not replace authentication.

## What a plugin can do

- Read the request, including the body up to 1 MiB, and change what the
  upstream receives.
- Answer the request itself.
- Change response headers and status, and rewrite the response body by chunks.
- Look up a consumer and authenticate it, so that `rate-limiting`, `acl` and
  other consumer plugins work after it.
- Keep counters. They belong to one node and are lost on restart.
- Call HTTP services that the operator allows, before the request is proxied.
- Read the authenticated consumer with `ctx.consumer()` and the gateway's Unix
  time in milliseconds with `ctx.now()`.
- Keep up to 1 MiB of private state per request across phases and chunks with
  `ctx.set_state(bytes)?` and `ctx.state()`. The gateway holds this state
  outside `kyorux_plugin_memory` and outside the instance limit. At worst,
  budget for concurrent requests × configured plugins using state × 1 MiB.
- Write diagnostics with `log::debug`, `log::info`, `log::warn` and `log::error`.
  The gateway escapes control characters and allows 16 visible messages of
  1 KiB per phase, with room for one more error. Disabled levels use no slots.
  Panic messages include the source file and line. Keep secrets out of all messages.
- Read raw request and response header values with `header_bytes`,
  `headers_bytes` and `all_headers_bytes`. The text methods return an error
  if a value they read contains invalid UTF-8. Header changes, local responses
  and outbound requests also support byte values. The gateway validates them
  before using them.
- Use `ctx.request().path()` for normalized path checks. `raw_path()` preserves
  the client spelling and can have several spellings for the same resource.

It works on `http`, `https`, `grpc` and `grpcs` routes, next to bundled plugins,
globally or on a service, route or consumer. Priority decides the order. The
Admin API serves its schema, so Kyorux UI and decK treat it like any other.
If a revision has stream routes, the gateway warns at load for each global
folder plugin because it runs only on HTTP and gRPC. A global folder plugin
with a `log` hook runs only for requests with a matching route.

The `block-requests` example answers 400 for a normalized path that still
contains a percent escape when `paths` is set and nonempty. This includes
valid paths such as `/users/a%40b.com`.

## What a plugin cannot do

- Open files or sockets, read environment variables, generate system random
  numbers or start timers. There is no WASI clock. Use `ctx.now()` for time.
- Read the credentials of other plugins, or a vault. The gateway resolves vault
  references in fields marked `referenceable` before the plugin gets them.
- Keep request data in global variables. An instance serves many requests.
- Add Admin API endpoints or database entities, or run on TCP, UDP and TLS
  stream routes or in the certificate phase.
- Share a route with a plugin that needs the
  [Lua sidecar](compatibility.md#folder-plugins). The gateway rejects that
  configuration.

## When a plugin fails

A failure affects only its own request. The gateway discards the instance and
logs the reason. It never lets the request through unchecked.

| What happens | Result |
|---|---|
| Request exceeds the plugin body limit | 413 |
| Error, crash or limit reached before proxying (`access`) | 500, and the upstream receives nothing |
| All instances busy before proxying | 503 after 10 ms |
| Error, crash or limit reached in a response filter | The response is aborted |
| Error or crash while logging | Only the log entry is lost |
| Invalid file at start | The gateway does not start and names the file |
| Invalid file on reload | The running configuration stays, and the log names the file |
| A removed file that is still in use, on reload | The same: nothing changes |

## What it costs

Measured on one gateway CPU with 64 connections and a plugin that checks an API
key, against the same code built into the gateway:

| | Fewer requests per second | More memory |
|---|---:|---:|
| One folder plugin | 4.8% | 14.5 MiB |
| After `key-auth` | 4.4% | 14.4 MiB |

With four gateway CPUs the same plugin cost 5.5% and 15.0 MiB. Most of the memory
is for the runtime: it is used as soon as a plugin is in the folder, even if no route uses it.

A plugin that rewrites response bodies costs more, because it gets every chunk.
The [benchmark](../bench/README.md#folder-plugins) has the details.

## Security

**A plugin sees everything that passes through it**: passwords, tokens, API keys
and bodies. It can change or reject any of those requests.

- Only install files that you trust, from someone you trust. Prefer to build
  them from source that you have read.
- `kyorux-plugin check` shows that a file is compatible and stays within the
  limits. It does not show that it is honest.
- Mount the folder read-only, and control who can write to it. Whoever can
  replace a file controls the traffic after the next reload.
- With `KONG_LOG_LEVEL=info`, the log shows the name, version and first
  characters of the SHA-256 of each loaded file. Compare them with
  `sha256sum my-guard.wasm`.

### Outbound calls

A plugin cannot call anything until you allow it. List each destination with its
port. HTTPS is the default. Plain HTTP must be written out.

```sh
KONG_KYORUX_PLUGIN_HTTP_ALLOW=auth.example.com:443,http://identity:8080
```

- The list applies to all folder plugins of the node.
- The gateway checks the address that a name resolves to, and connects to that
  same address. A listed name cannot lead to the machine itself or to the
  metadata service of a cloud provider. A private address is allowed, because
  that is where many internal services are.
- Redirects are not followed. The plugin gets the redirect, and a new call is
  checked again.
- A refused call returns an error to the plugin and writes a log line with the
  destination.

An allowed destination can receive anything the plugin sees. Keep the list short.
