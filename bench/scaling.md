# Linux worker scaling

The [21 December 2026 optimisation report](results/2026-12-21-optimisation.md)
measures all five routes on one and four CPUs. It also examines how the
generic arm64 build selects atomic instructions on Graviton.

The [18 December 2026 capacity investigation](results/2026-12-18.md)
profiles an earlier gateway and compares it with its preceding Rust build
and Kyorux 1.0.0 on one and four CPUs.

The [13 December 2026 engine comparison](results/2026-12-13.md) adds
20-second capacity and fixed-rate measurements on one and four workers.
On four workers, Rust reached 169,762 RPS on `/open` (1.08x Kyorux)
and 120,806 RPS on `/full` (2.66x Kyorux). The load client approached
its two-CPU ceiling on `/open`.

On 12 December 2026 we measured the gateway on one AWS x86-64 host with
eight physical Xeon Platinum 8488C cores. We used the [local harness](README.md)
capacity workload, including its response checks and rejection criteria.
The baseline uses the proxy from `ff20498`, before worker isolation.
Both builds used native Cargo release binaries, the same Rust load generator
and a local runtime image with glibc 2.39. The oracle was Kyorux 1.0.0
(image digest `sha256:014c4e7ddc3e66263a030b7d49578cee219f903c13c129a562bf251d2068719a`).

## Capacity

The load generator used three threads and 64 persistent connections on
CPUs 4,5,12,13. The upstream used CPUs 6,7. The gateway used
`--gateway-cpus 2` or `--gateway-cpus 0-3`, with its SMT siblings reserved.
Each round had a one-second warmup and a five-second measurement. The
table shows median successful requests per second across valid rounds.

| Route | Rust before, 1 CPU | Rust after, 1 CPU | Rust before, 4 CPUs | Rust after, 4 CPUs | Rust scaling | Kyorux, 4 CPUs | Rust / Kyorux, 4 CPUs |
|---|---:|---:|---:|---:|---:|---:|---:|
| /open | 34,846 | 40,693 | 72,628 | 167,626 | 4.12x | 156,701 | 107% |
| /key | 27,921 | 33,603 | 56,027 | 141,647 | 4.22x | 104,831 | 135% |
| /full | 24,944 | 30,524 | n/a | 127,976 | 4.19x | 25,399 | 504% |

We ran two baseline rounds at each CPU count. Both four-thread /full
samples were below 360% CPU. We then alternated the oracle and Rust with
default mimalloc settings for three rounds on one CPU and five on four.
Only three /open and two /key oracle rounds met the four-CPU threshold.
Even the fastest valid oracle samples reached 168,642 and 115,486 RPS,
respectively. All five oracle /full runs qualified.

The final Rust build with `no_thp` ran separately for three rounds on one
CPU and five on four. Every sample passed with zero errors and the four
workers averaged over 398% CPU on each route. Direct upstream capacity
exceeded 245k RPS. Some single-CPU rounds overlapped builds on separate
physical cores. Treat ratios just above 4x as near-linear scaling. The
milestone still requires fixed-rate latency tests and five valid rounds
per engine on two Graviton hosts.

## What changed

With four threads on the original shared runtime, a four-second `perf stat`
on the gateway during /open recorded 1,533,632 futex calls and 265,041
context switches. In a separate trace, 13,601 of the first 13,933 complete
futex stacks included glibc allocation or free functions. Changing only
the allocator via LD_PRELOAD raised /open to 108k RPS with jemalloc and
93k with mimalloc 2.1, still well below the target.

A separate Pingora service per Linux worker keeps accepted connections,
upstream pools and their I/O tasks on one runtime. With glibc unchanged,
the four-second counters fell to 198 futex calls and 1,162 context switches.
The remaining futex stacks mainly involved the DNS cache. We kept it
shared so workers and revisions see the same cached resolutions.

Short four-thread trials isolate the incremental changes. Each entry is
one four-second sample, in successful requests per second. The first two
rows used the same worker layout and different Tokio runtime flavors.

| Configuration | /open | /key |
|---|---:|---:|
| One socket and pool per worker, one-thread work-stealing runtime | 149,399 | 120,750 |
| Same workers with current-thread runtimes | 152,118 | 124,634 |
| Same workers with linked mimalloc 3, default settings | 169,440 | 142,824 |

With default mimalloc settings, /open reached median rates of 42,038
and 170,512 RPS on one and four CPUs. Disabling mimalloc's explicit
transparent huge page requests reduced median cgroup memory on /open
from 27.8 to 15.0 MiB on one CPU and from 36.3 to 16.5 MiB on four.
The original glibc baseline used 11.5 and 14.4 MiB respectively.

The Linux binary uses mimalloc for Rust allocations, including with one
thread. The workspace libraries leave allocator choice to the executable.
The Linux proxy uses socket2 to bind the first socket exclusively before
enabling port sharing, keeping a second gateway from joining the group.
See [configuration compatibility](../docs/compatibility.md) for pool
budgets and persistent connection distribution.
