# Kong Ingress Controller compatibility

The DB-less integration uses the official Kong Ingress Helm chart 0.24.0
and KIC 3.5.15. Kong lists the KIC 3.5 series as compatible with Gateway
3.9. The test pins kind 0.31.0, Kubernetes 1.34.3, Helm 3.19.5, and the
Gateway API 1.3.0 experimental CRDs. The Lua oracle is
`ghcr.io/kyoruxhq/kyorux-gateway:1.0.2`, image ID
`sha256:6eade52ce67befb5fa0a72783791fa39b9959237ca3c041823b663dd0fee725a`.
The Rust image uses the repository runtime Dockerfile and a stripped local
debug build. [Kong compatibility matrix](https://developer.konghq.com/kubernetes-ingress-controller/version-compatibility/)
[KIC 3.5.15 release](https://github.com/Kong/kubernetes-ingress-controller/releases/tag/v3.5.15)
[Official chart release](https://github.com/Kong/charts/releases/tag/ingress-0.24.0)

## Reproduce

Run from the repository root on a Linux Docker host with the oracle image
loaded. The script uses native Cargo, Python 3, OpenSSL, curl, and binutils.
It downloads Kubernetes and Helm tools into `target/kic-bin` and keeps the
run artifacts in a new `target/kic.*` directory. The kind node and runtime
build containers use CPUs 10–15 by default. Override the range with
`KIC_CPUSET` on a host with different CPU numbering.

```sh
./tools/kic-test.sh
```

The chart deploys the controller separately from the gateway and discovers
each gateway pod's HTTPS Admin API through EndpointSlices. The script runs
the oracle before switching the same release to the local Rust image.
Both deployments use the chart's dual IPv4 and IPv6 listeners and Status
probes. A five-second Kubernetes `preStop` sleep replaces the chart's Lua
hook and gives kube-proxy time to remove terminating endpoints before
signaling either gateway. Early runs without the sleep observed connection
refusals when replacing oracle pods, both in the oracle baseline and the
Lua-to-Rust migration. The fixture publishes TCP and UDP NodePorts and sets
`CONTROLLER_PUBLISH_SERVICE_UDP` to the UDP Service. KIC 3.5.15 uses the
`GatewayAlpha` gate for TCPRoute, UDPRoute, and TLSRoute. The TLS listener
uses the `ssl` stream parameter for SNI inspection. The Admin Service remains
internal and the script uses loopback port-forwards for direct assertions.
The Admin API accepts service DNS names on listeners outside loopback. If you
set `kyorux_admin_allowed_hosts`, include the names your controller uses.
Set `KIC_KEEP_CLUSTER=1` to keep the kind cluster after the run.
[KIC stream route migration guide](https://developer.konghq.com/kubernetes-ingress-controller/migrate/ingress-to-gateway/)
[KIC TLSRoute listener configuration](https://developer.konghq.com/kubernetes-ingress-controller/routing/tcp-by-sni/)
[Kubernetes container lifecycle hooks](https://kubernetes.io/docs/concepts/containers/container-lifecycle-hooks/)

The rollout stage uses two replicas with one surge pod and zero allowed
unavailable replicas. Each engine rolls to a new tag of its pinned image.
The same deployment also rolls from the Lua image to the Rust image.
A client sends authenticated Ingress requests over fresh connections
throughout each update, then compares failed request counts with the oracle
baseline. The script queries Admin and Status directly on every ready pod
before and after each rollout and records the image and active hash. All
replicas must agree and retain the original hash through each rollout,
including the Lua-to-Rust image change. The artifact directory contains the
individual request results, hash checks, and rollout summaries.

The rollout stage uses KIC's `kong_admin_header` option to label its JSON
document bytes `Content-Type: application/yaml`. JSON is valid YAML, and
this header selects the serialized document hash in both engines. With KIC's
default `application/json` posts, the oracle computes its hash from the
imported entity table, and two replicas serving the same KIC configuration
can report different hashes. The single-replica stage exercises the default
JSON path on both engines. The header applies through the controller's Admin
HTTP transport, so the script restores JSON before reapplying resources
through the admission webhook. [KIC 3.5.15 Admin header transport](https://github.com/Kong/kubernetes-ingress-controller/blob/v3.5.15/internal/adminapi/header_roundtripper.go)

## Results

Both engines passed the single-replica checks on the AWS Docker host on
2026-12-19. The rollout checks also passed, including an additional rollout
to the final Rust build after the stream listener metadata correction.
Each pair of replicas reported the same nonzero hash before and after the
image update. All four updates retained that hash.

| Rollout | Requests sampled | During rollout | Failed requests |
| --- | ---: | ---: | ---: |
| Kyorux to Kyorux | 909 | 694 | 0 |
| Kyorux to Rust | 1380 | 701 | 0 |
| Rust to Rust | 2090 | 1258 | 0 |
| Rust to final Rust build | 1763 | 932 | 0 |

The full Rust compatibility corpus passed 223 cases, and all three KIC
Admin cases passed against each engine.

| Check | Assertion |
| --- | --- |
| Ingress | Host and prefix match, prefix stripping, and published Ingress address |
| Gateway API | Gateway is Programmed. HTTPRoute is Accepted, ResolvedRefs, and Programmed. TCPRoute, UDPRoute, and TLSRoute are Accepted and Programmed. Traffic reaches the selected backends. TLSRoute passes through TLS for the configured SNI and rejects an unmatched SNI. |
| KongPlugin and KongConsumer | Key Auth rejects a missing key and identifies the consumer from a credential Secret. Request Transformer adds an upstream header. CORS handles preflight. Local Rate Limiting returns 429 after two authenticated requests. |
| TLS | The HTTPS listener serves the certificate from the Ingress TLS Secret. The client verifies the certificate and hostname. |
| TCPIngress and UDPIngress | Both transports echo through their stream listeners to the backend. |
| DB-less updates | A plugin update changes live traffic and the active hash. Invalid JSON and HTTP/1.1 multipart POSTs return tagged entity errors and preserve the active configuration. A multipart upload with a boundary over HTTP/2 returns 500 as on Kyorux 1.0.2. KIC's normal JSON pushes and Admin status polls still succeed over HTTP/2. |
| Restarts and status | KIC pushes the latest revision to the replacement gateway pod. Ingress and HTTPRoute work after KIC restarts. The harness checks Admin `/status`, the Status listener and readiness, and gateway access log entries for KIC config POSTs and status polling. |
| Rolling updates | The client validates the authenticated response body and counts request failures. Replacement pods report a shared nonzero config hash and the previous pods terminate. |

The initial Rust deployment hit bind conflicts on the chart's IPv6 wildcard
listeners. The native TCP listeners now default to IPv6-only and honor
`ipv6only=off`. This lets the chart bind both address families on the same
port. An IPv4-only diagnostic run confirmed that KIC could already discover
Rust over HTTPS and push valid routes and plugins.

Rust's Admin root now includes the effective `stream_listeners` and their
UDP and SSL flags. KIC uses these flags and the proxy Service's target
ports to discover Gateway API listeners. The response includes Kong's
normalized IPv6 addresses, literal wildcard and host names with string
ports, and `stream_proxy_ssl_enabled`.

Rust now returns Kong-style entity maps for successful config imports and
reports the active hash on both listeners. A DB-less traditional node with
an empty configuration reports the zero hash and stays unready. Validation
errors with `flatten_errors=1` carry the original entity identity and
Kubernetes tags, including errors inside nested plugin configuration.
Validation or build failures leave the last revision active. Serialized
replays honor `check_hash=1`. Direct JSON object posts follow the oracle's
201 behavior, and JSON string envelopes retain the serialized upload
semantics. Multipart `config` fields and file parts keep the same document
bytes regardless of the filename or part media type. A multipart body
field overrides the corresponding query parameter and the last part with a
given name wins. An empty `config` part returns a declarative parsing error.
If the multipart reader consumes a malformed upload without producing
`config`, the endpoint falls back to query parameters and otherwise returns
`expected a declarative configuration`.

## Known gaps

- The fixture covers fresh HTTP connections during a single-node kind
  rollout. Cloud load balancers, long-lived stream sessions during pod
  termination, and the chart's Lua `kong quit` lifecycle hook are outside
  the run.
- Rust reports native connection counters and empty Lua memory groups.
  The parsed JSON hash is local to each engine. Clients can compare hashes
  across revisions of the same gateway.
- The imported entity payload uses the native Admin snapshot, whose
  defaults and timestamps can differ from Lua's import intermediate.
  Rust emits native validation messages, including YAML parser diagnostics.
  Remaining document-level errors use flat paths.

Lua reference files at `8721e38d9` are recorded in
[`provenance.tsv`](provenance.tsv). The Admin compatibility cases cover
[JSON and raw uploads](../compat/cases/kic/config.yaml) and
[multipart uploads](../compat/cases/kic/multipart.yaml), hash checks, error
attribution and unchanged active state after a rejected update. The
[listener case](../compat/cases/kic/stream-listeners.yaml) checks the Admin
discovery fields against both engines.
