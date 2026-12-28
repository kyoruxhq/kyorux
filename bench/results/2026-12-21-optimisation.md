# HTTP proxy optimisation, 21 December 2026

The standard release gained 1.9% on `/open` with one CPU and 2.5% with
four. On `/key` it gained 2.8% at both CPU counts. Fat link-time
optimisation (LTO) helped across routes. Avoiding unnecessary log queue
wakeups also raised one-CPU `/transform` capacity by 8.5% in isolation.

The largest gains on the two lightest routes came from the
[optional profile-guided build](../README.md#profile-guided-release-build).
It reached 1.25x and 1.21x Kyorux capacity on `/open` and 1.44x on
`/key` at both CPU counts. PGO lowered median fixed-rate p99 on every
route compared with the previous Rust build. For the standard release,
the initial `/open` p99 increase reversed in a separate test. See the
[five-round comparison](#final-five-round-comparison) for the latency
measurements and sample exclusions.

## Setup

This is a single-host capacity and fixed-rate comparison against Kyorux
1.0.0. It uses the [extended workload](../README.md#scenarios) on a
c7i.4xlarge with eight Xeon Platinum 8488C cores, SMT, Linux 7.0.0-1021-aws
and glibc 2.39. The starting revision was
`fb3be3ce25fa1542f4129a85710347a45196e900`. The starting binaries used
native Rust 1.100.1, LLVM 23.1.5, release defaults with thin LTO, unwinding
and the generic x86-64 target. All tests used the same release load client.

The gateway used CPU 0 or CPUs 0-3. Its SMT siblings stayed idle. Four
client threads shared CPUs 4,5,12,13 and two nginx workers ran on CPUs 6,7.
Each gateway ran alone on the same Docker bridge with one worker per assigned
CPU, 128 persistent HTTP/1.1 connections for capacity and 256 for fixed rate.
Access logging and diagnostic response headers were off. Upstream request
IDs stayed on. The fixture has 200 rotating API keys, a high local quota,
uncached RS256 token verification with a warm JWKS, and a batched HTTP log
sink on the transformer route. Client and proxy traffic used cleartext.
Only JWKS retrieval used TLS.

## Reproduction of the starting point

One three-second capacity sample after a one-second warmup per cell, followed
by one fixed-rate round. All 40 samples qualified. Direct upstream capacity
was 312,018 and 306,330 RPS respectively.

| CPUs | Route | Kyorux RPS | Rust RPS |
|---:|---|---:|---:|
| 1 | /open | 39,507 | 41,356 |
| 1 | /key | 26,965 | 34,630 |
| 1 | /full | 11,610 | 31,194 |
| 1 | /oidc | 11,704 | 19,056 |
| 1 | /transform | 13,228 | 22,083 |
| 4 | /open | 161,334 | 162,976 |
| 4 | /key | 109,193 | 134,242 |
| 4 | /full | 34,019 | 122,334 |
| 4 | /oidc | 44,575 | 75,301 |
| 4 | /transform | 47,649 | 87,274 |

## Profiling

The installed perf 7.0.14 could not open hardware or software events at
`kernel.perf_event_paranoid=4`. Approval requests for changing the kernel
settings and running elevated perf failed. The host retained that setting
and `kernel.kptr_restrict=1`. I used GNU gprofng clock sampling at high
frequency, strace and allocation counters in separate runs. There are no
hardware counter or kernel stack measurements.

The profiling build inherited the original release with debug level 1.

```bash
cargo build --locked --profile profiling -p kyorux \
  --config 'profile.profiling.inherits="release"' --config 'profile.profiling.debug=1'
```

I ran `gprofng collect app -p hi -a off -F off` on this build. The native
gateway ran on CPU 0 with the same client, nginx fixture and CPU partition,
using loopback downstream and the nginx container IP upstream. This skips
the hostname cache. Profiling throughput is excluded from all comparisons.
Each flamegraph came from the call tree for a six-second run, with no build
running. The table shows inclusive percentages of sampled CPU time.
Frames can overlap. Socket costs include time attributed to libc syscall
wrappers.

| Frame | /open | /key | /full | /oidc | /transform |
|---|---:|---:|---:|---:|---:|
| send | 29.3 | 26.0 | 24.9 | 15.8 | 21.6 |
| recv | 7.1 | 5.9 | 5.4 | 3.6 | 4.5 |
| HTTP/1 read_request | 7.2 | 6.5 | 5.9 | 4.0 | 4.3 |
| Upstream build_request | 7.7 | 8.4 | 7.5 | 3.9 | 5.0 |
| Reused stream acquisition | 3.2 | 2.5 | 2.5 | 1.4 | 1.8 |
| HTTP session release | 5.3 | 5.4 | 4.4 | 2.6 | 3.3 |
| New request context | 1.8 | 1.4 | 1.3 | 0.9 | 1.0 |
| Logging hook | 0.02 | 0.5 | 0.6 | 0.3 | 20.9 |

- Pingora clones the incoming request and the proxy rebuilds upstream
  headers, preserving original spelling, plugin overrides, repeated fields
  and forwarding rules. The append closure alone accounted for 5.4% on
  /open. Both header names and values go through Pingora's maps. The
  worker-local route cache lookup and early request counter each took
  about 0.2%. Plugin-free requests already skip PDK context creation.
- Pingora 0.9.1 starts HTTP/1 header buffers at 4 KiB. The request and
  response parse frames in httparse each took under 0.5% on /open. The
  generic binary sampled AVX2 routines. There was no reason to change
  HTTP/1 parsing, the socket buffers or the pool limit of 128 per worker.
  Linux reuseport workers already have independent pools on four CPUs.
- Key authentication took 4.4% in the authenticate frame on /key. On
  /oidc the OpenSSL routines bn_sqrx8x_internal and bn_mulx4x_mont alone
  accounted for 25.3% combined. On /transform, building the JSON log
  object accounted for 9.9%, before converting it to the queue payload.

### Allocation and syscall counts

A temporary diagnostic binary wrapped mimalloc with stats_alloc 0.1.10.
Two-second intervals followed a one-second warmup. These are per-response
process totals, including background jobs and connection churn. Bytes
measure cumulative allocation requests, distinct from resident memory.
The last two columns come from separate two-second `strace -fc` runs,
including startup and shutdown.

| Route | Allocations | Reallocations | Bytes | Traced responses | epoll_wait calls |
|---|---:|---:|---:|---:|---:|
| /open | 107 | 1 | 109,434 | 26,609 | 887 |
| /key | 146 | 3 | 116,076 | 25,512 | 851 |
| /full | 170 | 10 | 120,506 | 24,706 | 825 |
| /oidc | 161 | 3 | 119,943 | 19,152 | 647 |
| /transform | 323 | 14 | 137,795 | 18,436 | 19,071 |

/open had 53,219 sends, 53,352 receives, 26,630 getrandom calls,
26,481 getpeername calls and just 128 connects. /key had 51,025 sends,
51,158 receives, 25,533 getrandom calls, 25,384 getpeername calls and
128 connects. Pingora checks the socket peer on reuse. Both runs had
87 futex calls and 210 clock_nanosleep calls. The request ID remained a
fresh UUID. /transform had 17,827 write calls versus nine on /key, in
addition to socket traffic. The batch queue notified its waiting task on
every entry even while the batch was still filling.

## Build and allocator trials

I built each variant from the starting revision. A temporary wrapper around
`bench/run.py` selected just /open and /key for measurement, kept all five
readiness checks and ran capacity only. The table gives medians of three
rotating rounds on CPU 0 with three seconds measured and one second of
warmup per route. All 42 samples qualified. The direct probe reached
313,944 RPS. Percentages use the stock binary measured in the same trials.

| Change from stock | /open RPS | Change | /key RPS | Change |
|---|---:|---:|---:|---:|
| Thin LTO, release defaults | 42,079 | | 34,622 | |
| Fat LTO | 42,843 | +1.8% | 35,709 | +3.1% |
| One codegen unit | 42,674 | +1.4% | 35,014 | +1.1% |
| Abort on panic | 44,298 | +5.3% | 36,522 | +5.5% |
| x86-64-v3 | 41,943 | -0.3% | 34,357 | -0.8% |
| Profile-guided optimisation (PGO) | 47,984 | +14.0% | 40,336 | +16.5% |
| MIMALLOC_PURGE_DELAY=-1 | 42,053 | -0.1% | 34,359 | -0.8% |

PGO improved both routes by more than 13% in every paired round. Training
used cargo-pgo 0.3.0 and the pinned Rust toolchain's llvm-profdata on one
round of the five extended routes in capacity and fixed-rate modes. Each
sample used a one-second warmup and three seconds of load. See the
[profile-guided build instructions](../README.md#profile-guided-release-build).
Training uses a separate instrumented executable. All reported PGO rates
use the optimised binary.

I rejected abort despite the gain. With `http.host notin "a"` from the
router regression test, `config check --router-flavor expressions` returned a
field error and status 1 under unwind. The abort binary exited with status
134 at the same atc-router panic. Queue delivery also catches panics to
support retries. One codegen unit, v3 and disabling mimalloc purging missed
the 2% threshold. The generic binary also remains usable on older CPUs.

### Follow-up trials

Three rotating four-second capacity samples with one-second warmups
confirmed fat LTO and PGO on CPUs 0-3. Fat LTO gained 3.1% on /open
(164,977 to 170,117 RPS) and 4.1% on /key (133,198 to 138,648).
It beat stock in all six pairs on four CPUs and all six on one CPU.
The release profile now uses fat LTO. The fat LTO trial built the gateway
in 3m42s and produced a 35.9 MB executable. The initial build of both
gateway and client took 1m33s with a 43.7 MB gateway. Those elapsed times
include different amounts of cached compilation. The original thin LTO
build with PGO reached 185,384 RPS (+12.4%) and 153,830 RPS (+15.5%) on
four CPUs. The final PGO build below was trained again with fat LTO.

Two more trials on one CPU kept the same four-second samples. Turning
off work stealing for the one-thread service changed /open by +0.5%
and /key by -0.4%. Omitting Pingora's disabled downstream compression
module changed them by +0.2% and -0.4%. Both were reverted.

I tested two independent changes to the /transform log path with the
same three-round design.

| CPUs | Starting RPS | Move JSON fields and encode directly to bytes | Change | Suppress unnecessary queue wakeups | Change |
|---:|---:|---:|---:|---:|---:|
| 1 | 22,266 | 22,530 | +1.2% | 24,166 | +8.5% |
| 4 | 87,340 | 88,569 | +1.4% | 95,901 | +9.8% |

One four-CPU JSON trial used only 358% CPU and was excluded. The JSON
change missed the threshold and was reverted. All six queue pairs improved.
The retained change keeps the coalescing deadline under the queue mutex.
An idle consumer wakes on the first entry. During a batch it wakes for
a full batch, an arrival with less than 50 ms left, or its existing deadline.
The same eligibility check runs on both sides. The change keeps drop-oldest
eviction, the latest handler, singleton deliveries, retries and cancellation.
A paused-time regression test covers early completion, late arrivals and
the exact 50 ms boundary.

A second pair of native two-second traces checked the effect on /transform.
The starting release made 18,925 epoll_wait calls and 17,696 write calls
for 18,331 responses. The new release made 1,340 and 384 respectively for
23,204 responses. That is a reduction from 1.03 to 0.058 epoll_wait calls
per response. The log sink still received batches during harness checks.

## Final five-round comparison

The unmodified gateway, the new release and the optional PGO build ran
sequentially with Kyorux 1.0.0 in rotating order. All four used the
same fixtures.
Each sample had a two-second warmup and a ten-second measurement, following
the [18 December protocol](2026-12-18.md). The observer checked the host
before each sample. Nothing was compiling during measurements. Each fixed
rate was 75% of the lowest qualifying median across all four binaries for
that CPU count and route, rounded down. The latency clock starts at the
scheduled arrival, including client scheduling delays.

The Kyorux 1.0.0 image ID was
`sha256:014c4e7ddc3e66263a030b7d49578cee219f903c13c129a562bf251d2068719a`.
The Debian trixie Rust runtime and load client image ID was
`sha256:265c533cb6abf2b36a8e6ded05271d0318e0c01413e1c831b63f01ba2c7504c7`.
The nginx:1.27-alpine image ID was
`sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`.

The runtime image contains curl, procps and libssl3t64 on debian:trixie-slim.
The final PGO build used two raw profiles totalling 23.72 MiB. The
instrumented and optimised builds took 5m36s and 4m40s respectively.

### Reproduction

Build the starting revision with
`cargo build --locked --release -p kyorux -p kyorux-bench` and save its
gateway as `target/opt/before`. Keep that load client for every comparison.
With the changes applied, run `cargo build --locked --release -p kyorux`.
Follow the [training recipe](../README.md#profile-guided-release-build),
omitting the client build to keep the saved client. Use the same Docker
images for training and measurement.

```bash
for cpus in 0 0-3; do
  taskset -c 4,5 python3 bench/run.py --extended --check-host \
    --runtime-image kyorux-perf-runtime:local --gateway-cpus "$cpus" \
    --load-cpus 4,5,12,13 --upstream-cpus 6,7 --load-threads 4 \
    --connections 128 --fixed-connections 256 --runs 5 --seconds 10 --warmup 2 \
    --output-dir "target/opt/final-$cpus" --baseline-bin target/opt/before \
    --pgo-bin target/x86_64-unknown-linux-gnu/release/kyorux
done
```

### Capacity

The table gives median successful requests per second. Both percentage
columns compare with the previous Rust build. Both ratios compare with
Kyorux 1.0.0. PGO includes both release changes and profile-guided
optimisation. Percentages use unrounded rates.

| CPUs | Route | Kyorux | Before | Release | Change | PGO | Change | Release / Kyorux | PGO / Kyorux |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | /open | 39,146 | 42,046 | 42,840 | +1.9% | 49,118 | +16.8% | 1.09x | 1.25x |
| 1 | /key | 28,674 | 35,026 | 36,019 | +2.8% | 41,290 | +17.9% | 1.26x | 1.44x |
| 1 | /full | 13,253 | 31,533 | 32,398 | +2.7% | 37,774 | +19.8% | 2.44x | 2.85x |
| 1 | /oidc | 11,243 | 19,042 | 19,618 | +3.0% | 21,662 | +13.8% | 1.74x | 1.93x |
| 1 | /transform | 13,215 | 21,853 | 24,903 | +14.0% | 29,155 | +33.4% | 1.88x | 2.21x |
| 4 | /open | 157,891 | 166,611 | 170,823 | +2.5% | 190,656 | +14.4% | 1.08x | 1.21x |
| 4 | /key | 110,331 | 137,600 | 141,386 | +2.8% | 158,335 | +15.1% | 1.28x | 1.44x |
| 4 | /full | 40,273 | 124,042 | 127,483 | +2.8% | 144,952 | +16.9% | 3.17x | 3.60x |
| 4 | /oidc | 45,273 | 77,236 | 78,826 | +2.1% | 85,526 | +10.7% | 1.74x | 1.89x |
| 4 | /transform | 49,507 | 81,549 | 87,110 | +6.8% | 94,386 | +15.7% | 1.76x | 1.91x |

On /open and /key the release beat the previous build in all 20 paired
capacity samples. Only one of the ten release medians improved by less
than 2% (one-CPU /open). Adding PGO to the new release gained another
14.7% and 11.6% on /open and 14.6% and 12.0% on /key on one and four
CPUs respectively. The training and test routes match. The effect on
different traffic mixes is unknown.

Grouped cells below list Kyorux, Rust before, release and PGO in that
order. RSS sums the resident sizes of the gateway processes, including
shared pages once per process.

| CPUs | Route | Capacity p99 (ms) | Capacity RSS (MiB) |
| ---: | --- | ---: | ---: |
| 1 | /open | 8.199 / 3.768 / 3.713 / 3.261 | 214.6 / 42.5 / 39.8 / 33.7 |
| 1 | /key | 13.718 / 4.501 / 4.376 / 3.818 | 214.9 / 43.2 / 40.7 / 34.5 |
| 1 | /full | 51.574 / 4.963 / 4.847 / 4.195 | 216.1 / 47.5 / 45.5 / 38.4 |
| 1 | /oidc | 27.838 / 8.779 / 8.450 / 7.691 | 229.0 / 46.0 / 43.3 / 36.7 |
| 1 | /transform | 42.156 / 6.782 / 6.012 / 5.136 | 220.5 / 50.9 / 48.4 / 42.6 |
| 4 | /open | 2.717 / 1.200 / 1.176 / 0.961 | 646.9 / 42.5 / 40.2 / 35.8 |
| 4 | /key | 4.143 / 1.475 / 1.372 / 1.237 | 649.6 / 46.3 / 43.9 / 39.2 |
| 4 | /full | 15.815 / 1.562 / 1.426 / 1.368 | 653.9 / 50.3 / 48.4 / 43.2 |
| 4 | /oidc | 7.859 / 2.467 / 2.448 / 2.441 | 711.0 / 49.8 / 47.2 / 42.6 |
| 4 | /transform | 11.805 / 3.976 / 4.124 / 4.034 | 682.3 / 75.8 / 72.6 / 68.8 |

Median RSS fell for every route at both CPU counts. Capacity p99 also
fell for both new binaries except on four-CPU /transform. There it rose
from 3.976 ms to 4.124 ms for release and 4.034 ms for PGO.

### Fixed rate

The p99 and CPU columns show Kyorux, Rust before, release and PGO.

| CPUs | Route | Offered RPS | p99 (ms) | Gateway CPU (%) |
| ---: | --- | ---: | ---: | ---: |
| 1 | /open | 29,359 | 63.598 / 4.663 / 5.703 / 3.340 | 78.4 / 79.0 / 77.4 / 70.3 |
| 1 | /key | 21,505 | 65.065 / 3.664 / 4.310 / 3.295 | 83.1 / 71.6 / 69.8 / 63.8 |
| 1 | /full | 9,939 | 74.256 / 2.840 / 2.812 / 2.732 | 99.6 / 45.1 / 43.7 / 39.2 |
| 1 | /oidc | 8,432 | 99.185 / 3.089 / 3.086 / 3.013 | 83.8 / 55.4 / 54.7 / 50.6 |
| 1 | /transform | 9,911 | 72.350 / 2.967 / 2.863 / 2.799 | 87.2 / 56.1 / 50.6 / 45.9 |
| 4 | /open | 118,418 | 61.209 / 5.929 / 8.042 / 4.337 | 319.8 / 309.4 / 302.9 / 274.2 |
| 4 | /key | 82,748 | 55.481 / 3.612 / 3.547 / 3.262 | 327.2 / 269.7 / 261.6 / 234.8 |
| 4 | /full | 30,205 | 49.868 / 2.803 / 2.783 / 2.719 | 368.7 / 141.6 / 136.9 / 121.4 |
| 4 | /oidc | 33,954 | 75.964 / 3.337 / 3.188 / 3.211 | 323.8 / 222.7 / 217.8 / 202.0 |
| 4 | /transform | 37,130 | 60.099 / 2.905 / 2.873 / 2.843 | 326.4 / 192.1 / 183.5 / 164.5 |

Both new binaries used less median gateway CPU than the previous Rust
build at every fixed rate. Both met the p99 ceiling on every route.
PGO lowered fixed-rate p99 against the previous build in every case.
The standard release recorded higher p99 on /open at both CPU counts
and on one-CPU /key. Release round two on four CPUs recorded a p99 of
74.44 ms on /open. The p99 delay before starting requests in that sample
was 72.28 ms. These timings include queueing behind busy connections
and client scheduling. They do not measure service time in isolation.

### Fixed-rate repeat

I repeated /open and /key with just the previous and standard Rust
binaries, alternating their order over five new rounds. A temporary
wrapper selected fixed rate only and reused the rates above. The
fixtures, readiness checks, warmups, durations, cpusets and connection
counts stayed the same. All 40 samples qualified with zero errors.
These measurements are separate from the main comparison.

| CPUs | Route | Original p99 ms, before / release | Repeat p99 ms, before / release |
| ---: | --- | ---: | ---: |
| 1 | /open | 4.663 / 5.703 | 3.399 / 3.331 |
| 1 | /key | 3.664 / 4.310 | 3.268 / 3.246 |
| 4 | /open | 5.929 / 8.042 | 8.158 / 5.517 |
| 4 | /key | 3.612 / 3.547 | 3.573 / 3.522 |

The higher p99 on /open and one-CPU /key did not repeat. The two
comparisons do not establish a consistent latency change on these
paths. The raw repeat data is under `target/opt/p99-0` and
`target/opt/p99-0-3`.

### Run quality

Each median uses the first five qualifying samples in chronological
order for the given mode, CPU count, route and build. Of 400 original
samples, four failed the gateway CPU floor. I ran two more complete
four-CPU capacity rounds across all four binaries and all five routes
using a temporary wrapper around `bench/run.py` to skip fixed rate and
continue the rotation at round six. It kept the same binaries, image IDs,
CPU sets, warmups, load and checks. The new direct probe reached 316,737
RPS. Kyorux had five qualifying samples in the original run and set the
lowest median for every fixed rate. The extra rounds left these rates
unchanged.

Across all 440 samples there were zero HTTP or transport errors, timeouts,
drops or warmup errors. The last column counts samples used in the tables,
all qualifying samples, and all samples taken. CPU extrema refer to the
selected samples.

| CPUs | Direct upstream RPS | Lowest capacity CPU (%) | Peak load CPU (%) | Peak upstream CPU (%) | Used / qualified / total |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 311,465 | 99.9 | 70.4 | 51.0 | 200 / 200 / 200 |
| 4 | 312,313 | 360.3 | 260.2 | 143.1 | 200 / 235 / 240 |

Five four-CPU /transform capacity samples missed the 360% CPU floor.
They were PGO round 1 (359.1%), previous Rust rounds 2 and 7 (353.6%
and 356.9%) and release rounds 4 and 5 (355.4% and 354.8%). This was
the most variable route. The release's five qualifying samples ranged
from 69,537 to 95,410 RPS. Treat the size of the gain with caution.

| Four-CPU /transform capacity | Kyorux | Before | Release | PGO |
| --- | ---: | ---: | ---: | ---: |
| Qualifying medians from rounds 1-5 | 49,507 | 77,744 | 87,110 | 92,193 |
| First five qualifying samples per build | 49,507 | 81,549 | 87,110 | 94,386 |
| All qualifying samples from rounds 1-7 | 49,507 | 81,549 | 87,110 | 98,731 |

The local raw run directories under `target/opt` are
`final-0/20261221T213636.834894Z`, `final-0-3/20261221T222118.758495Z`
and `extra/20261221T230602.770593Z`. The user-space flamegraphs are in
`target/opt/steady/stacks-<route>.svg`. These local files are ignored.

### Binary SHA-256 values

| Binary | SHA-256 |
| --- | --- |
| kyorux | `a6cd03f0d24bfd250c654fb53530b584695eaed62a90bdf2f63fa36ff854d01c` |
| kyorux-bench | `41fc9bdd5e7394eeb8db8270dcef2ee6d262f7394823fde02bfed14adefd4cfe` |
| baseline-kyorux | `3e870ff64c3ed48b57bd60650fd7424f9071454eb06d908d9e16e5155abec43e` |
| pgo-kyorux | `0a2b45735c1620431bda6fa174c6483d751dcf2af5c2d19d2825739b7c3166e8` |

## Compatibility

Formatting, locked workspace clippy across all targets with warnings denied,
the locked workspace test suite (459 passed, six ignored), and the debug
build of both gateway and compatibility runner passed. The full Rust
corpus passed separately on debug, release and PGO builds, each with
226 passes and no failures, skips or unavailable engines. A fresh copy of
the logging case area also passed on Kyorux and the PGO binary, covering
file-log reopen and delayed HTTP batch delivery on local responses.

One intermediate workspace run failed the existing OIDC test
`provider_reads_share_idle_connections_across_instances`. It observed
two TCP connections where it expected one. The test passed in five
isolated runs and in the full workspace runs before and after the
failure. The cause remains unconfirmed. The OIDC client and connection
pool are unchanged.

The change adds no gateway configuration, dependencies or Lua ports.
The existing [queue contract](../../PORTING.md#batch-queues-and-log-plugins)
preserves the batch size and the 50 ms cutoff from `kong/tools/queue.lua`.
I checked that code and the batching and coalescing tests in
`spec/01-unit/27-queue_spec.lua` at `8721e38d9`.

## Graviton3 build investigation

The [20 December two-host run](2026-12-20-two-host.md) used a native
arm64 build in Rust's Bookworm image. Both one-CPU gateways used 100%
CPU. On /open that corresponds to about 53 microseconds of gateway CPU
per response on Graviton3 and 24 on Xeon. On /key the estimates are
69 and 29 microseconds. The two architectures used different build
environments.

Neither the workspace release profile nor `.github/workflows/image.yml`
sets a CPU or target features. Both Linux
architectures select mimalloc with `no_thp` in Cargo.toml and
`crates/kyorux/src/main.rs`. There is no architecture-specific allocator
fallback in the gateway. The mimalloc C build uses the target C compiler,
so a Rust CPU setting alone does not establish how that code was compiled.

I cross-compiled a small atomic probe with the matching 1.100.1 arm64
standard library and inspected the assembly and compiler builtins with
`llvm-objdump`. The probe used a relaxed increment, release decrement and
acquire compare-exchange on AtomicU64, representative of counters, reference
counts and locks.

| Target options for aarch64-unknown-linux-gnu | Generated instructions or calls |
|---|---|
| Default | `__aarch64_ldadd8_relax`, `__aarch64_ldadd8_rel`, `__aarch64_cas8_acq` |
| `-Ctarget-feature=+lse` | `ldadd`, `ldaddl`, `casa` |
| `-Ctarget-cpu=neoverse-v1` | `ldadd`, `ldaddl`, `casa` |

Generic `rustc --print cfg` lists NEON alone, but the atomics are outlined.
The runtime initializer reads bit 8 of `getauxval(16)` into
`__aarch64_have_lse_atomics`. The increment helper tests that flag and uses
either `ldadd` or an `ldxr` / `stxr` retry loop. On a host advertising LSE,
inlining can remove a call and a flag check. The generic build already
has the LSE path. Neoverse V1 also enables other features including SVE.
Neither specialised build should replace a generic arm64 image.

This inspection does not explain the observed 40-45% one-core ratio.
The previous four-core /open and /key samples also failed the CPU floor,
so they cannot establish per-core capacity. A follow-up on the same c7g
should check the advertised features, compare generic, +lse and Neoverse V1
with identical compiler and runtime images, and record cycles, instructions,
softirq time and per-queue network interrupt distribution. Repeat with
more connections and a local upstream to separate saturation from
network wait. No arm64 throughput was measured here.
