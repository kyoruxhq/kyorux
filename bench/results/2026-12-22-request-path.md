# HTTP request path, 22 December 2026

This round follows the [21 December build and queue work](2026-12-21-optimisation.md)
and looks at per-request work in our own code. Two changes were kept.

- Log plugins no longer copy the route, service and consumer for every
  record. One-CPU `/transform` capacity rose 6-7%.
- Key-auth requests read entities directly from the revision index and
  prepare fewer header values. `/key` rose 2.4% on four CPUs and 1.4%
  on one.

`/open` gained 0.5-0.8%, below the 2% threshold for keeping a change on
its own. Most of its remaining cost is in socket calls and Pingora.

Compared with the original Rust build, the release is now 2.9-4.3% faster
on the first four routes and 22.6% faster on one-CPU `/transform`. These
totals include fat LTO, the queue change and the merged security changes.

## Setup

The host, images, CPU layout, load client, fixtures and commands match the
[previous report](2026-12-21-optimisation.md#setup). The starting revision
was `59f9ce0`, which also merged pending security and logging changes.

Trials ran capacity only, with four-second samples after a one-second
warmup in rotating rounds. Percentages compare medians with the starting
revision in the same trial. Wins count rounds faster than that build.

## Effect of the merged security changes

The previous release `a6cd03f0` predates the merge. Against it, the merged
build was 1.6% slower on `/key` (slower in five of six rounds), 0.5% faster on
`/open` and 0.5% faster on `/transform`. The previous report counted 146
allocations per response on `/key` and 107 on `/open`. The merged build made
156 and 109, using a different counter. The checks remain.

## Kept changes

| Change | CPUs | /open | /key | /transform |
| --- | ---: | ---: | ---: | ---: |
| Log records | 1 | -0.4% (2/9) | -0.3% (5/9) | +6.5% (9/9) |
| Log records | 4 | -0.6% (3/9) | -0.6% (3/9) | |
| Log records and key-auth path | 1 | +0.5% (8/9) | +1.4% (9/9) | +7.4% (9/9) |
| Log records and key-auth path | 4 | +0.8% (7/9) | +2.4% (9/9) | |
| Repeat | 1 | +0.5% (7/9) | +1.4% (9/9) | |
| Repeat | 4 | +0.8% (9/9) | +2.3% (9/9) | |

**Log records.** The serializer cloned three entity trees and copied the
header maps through `json!`, then printed the result. It now borrows the
entities and encodes straight to bytes. A record with secret values to
redact still uses an owned copy, so redaction has a single code path.
A test compares the bytes with the previous value for borrowed entities,
overridden fields and secrets inside an entity. The log change does not
run on `/open` or `/key`. The small differences there show how much a new
binary layout alone can move a result.

**Key-auth path.** Every lookup by ID or API key hashed its input and
took a process-wide lock on an LRU cache in front of an index already in
memory. Lookups by ID and by API key without credential encryption now
use that index. API keys are still matched by comparing SHA-256 digests
in constant time. Lookups by other fields, including OAuth2 tokens, and
encrypted API keys keep the cache. The plugin also parses its header
names once, and the proxy formats each client address once.

The first version gained nothing. OpenSSL 3's one-shot SHA-256 fetches
the algorithm on every call and took 251 ns against 67 ns for the
streaming interface, which offset the saving.

## Rejected trials

| Trial | CPUs | /open | /key | /transform |
| --- | ---: | ---: | ---: | ---: |
| Direct lookups with the one-shot hash | 1 | -0.3% | -0.4% | -0.3% |
| The same with address and header constants | 1 | -0.3% | -1.1% | -0.5% |
| The same with buffered request ID randomness | 1 | -0.4% | -1.0% | 0.0% |
| Final key-auth set without the header value changes | 1 | -0.8% | +0.1% | |
| Final key-auth set without the header value changes | 4 | -0.4% | +1.8% | |

- The benchmark image has glibc 2.41, which can serve `getrandom` without
  a system call. Buffering random bytes for request IDs gave no gain, so
  each ID still draws fresh randomness.
- Pingora's `append_header` parses and copies every custom name. That is
  16 of the 109 allocations on `/open`. Its public API offers no way to
  pass a parsed name with preserved spelling.
- Pingora's own hop-by-hop filter takes about 1.5% on `/open`. The proxy
  rebuilds those headers afterwards, but the filter is a security check
  and stays on. This was not measured.
- On `/oidc` the RSA key is already cached. The remaining candidates were
  1-2% each and one touched signature verification. Not tried.

## Final comparison

Five rotating rounds of ten-second samples after two-second warmups, with
Kyorux 1.0.0, the original Rust build, the release and a newly trained PGO
build. Percentages compare with the original Rust build.

| CPUs | Route | Kyorux | Original | Release | Change | PGO | Change | Release / Kyorux | PGO / Kyorux |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | /open | 40,950 | 42,058 | 43,401 | +3.2% | 49,269 | +17.1% | 1.06x | 1.20x |
| 1 | /key | 29,707 | 35,307 | 36,412 | +3.1% | 41,379 | +17.2% | 1.23x | 1.39x |
| 1 | /full | 12,900 | 31,727 | 33,106 | +4.3% | 37,907 | +19.5% | 2.57x | 2.94x |
| 1 | /oidc | 11,642 | 19,476 | 20,245 | +4.0% | 22,111 | +13.5% | 1.74x | 1.90x |
| 1 | /transform | 13,839 | 22,155 | 27,166 | +22.6% | 30,900 | +39.5% | 1.96x | 2.23x |
| 4 | /open | 157,050 | 167,613 | 172,449 | +2.9% | 192,343 | +14.8% | 1.10x | 1.22x |
| 4 | /key | 109,488 | 139,153 | 144,012 | +3.5% | 161,321 | +15.9% | 1.32x | 1.47x |
| 4 | /full | 41,358 | 125,471 | 129,484 | +3.2% | 146,415 | +16.7% | 3.13x | 3.54x |
| 4 | /oidc | 46,828 | 77,369 | 80,280 | +3.8% | 86,272 | +11.5% | 1.71x | 1.84x |
| 4 | /transform | 49,435 | 74,551 | 83,394 | +11.9% | 92,892 | +24.6% | 1.69x | 1.88x |

Release and PGO beat the original in every paired sample except one each
on four-CPU `/transform`. The cells below list Kyorux, original, release
and PGO.

| CPUs | Route | Capacity p99 (ms) | Capacity RSS (MiB) |
| ---: | --- | ---: | ---: |
| 1 | /open | 7.642 / 3.763 / 3.660 / 3.257 | 214.4 / 44.4 / 39.7 / 33.6 |
| 1 | /key | 14.576 / 4.458 / 4.309 / 3.808 | 214.9 / 45.3 / 40.5 / 34.5 |
| 1 | /full | 48.000 / 4.942 / 4.736 / 4.152 | 215.5 / 48.6 / 45.1 / 39.1 |
| 1 | /oidc | 24.715 / 8.564 / 8.230 / 7.518 | 229.0 / 47.9 / 43.2 / 36.8 |
| 1 | /transform | 37.428 / 6.734 / 5.518 / 4.865 | 221.3 / 52.9 / 48.3 / 42.0 |
| 4 | /open | 2.586 / 1.281 / 1.166 / 1.065 | 648.9 / 44.7 / 39.4 / 34.6 |
| 4 | /key | 3.910 / 1.435 / 1.264 / 1.157 | 651.3 / 48.6 / 43.9 / 39.2 |
| 4 | /full | 15.955 / 1.546 / 1.550 / 1.378 | 656.7 / 52.5 / 48.3 / 43.6 |
| 4 | /oidc | 7.059 / 2.455 / 2.416 / 2.343 | 715.1 / 51.7 / 47.1 / 42.2 |
| 4 | /transform | 11.210 / 4.740 / 2.749 / 2.381 | 680.8 / 74.4 / 70.0 / 66.6 |

| CPUs | Route | Offered RPS | Fixed-rate p99 (ms) | Gateway CPU (%) |
| ---: | --- | ---: | ---: | ---: |
| 1 | /open | 30,712 | 51.670 / 4.810 / 3.437 / 3.174 | 78.5 / 77.9 / 75.6 / 67.7 |
| 1 | /key | 22,280 | 54.169 / 3.282 / 3.181 / 3.043 | 79.2 / 68.7 / 66.6 / 59.0 |
| 1 | /full | 9,675 | 60.299 / 2.704 / 2.712 / 2.588 | 92.6 / 39.5 / 38.5 / 33.9 |
| 1 | /oidc | 8,731 | 73.923 / 3.030 / 2.973 / 2.876 | 82.3 / 53.6 / 52.1 / 47.7 |
| 1 | /transform | 10,379 | 62.878 / 2.856 / 2.734 / 2.669 | 84.8 / 54.1 / 45.6 / 40.1 |
| 4 | /open | 117,787 | 53.750 / 5.848 / 5.750 / 3.955 | 314.4 / 309.0 / 301.8 / 270.9 |
| 4 | /key | 82,116 | 52.056 / 3.520 / 3.585 / 3.239 | 322.8 / 268.6 / 257.1 / 229.8 |
| 4 | /full | 31,018 | 48.919 / 2.750 / 2.691 / 2.692 | 380.8 / 143.6 / 138.9 / 121.7 |
| 4 | /oidc | 35,121 | 75.587 / 3.327 / 3.194 / 3.220 | 331.7 / 226.7 / 221.1 / 201.8 |
| 4 | /transform | 37,076 | 56.733 / 2.972 / 2.844 / 2.811 | 322.7 / 205.9 / 175.0 / 156.3 |

At fixed rate the release used less CPU than the original on every route.
Its p99 was slightly higher on one-CPU `/full` (2.712 against 2.704 ms) and
four-CPU `/key` (3.585 against 3.520 ms), and lower elsewhere. PGO lowered
p99 on every route.

### Four-CPU /transform

Treat this row with caution. Every Rust build, including the original,
alternates between a slow and a fast mode on this route. The release gave
77,012-83,394 RPS in five rounds and 100,511-108,526 in the other four.
The cause is unknown.

Four of the original's slow samples used 355.7-359.4% CPU and missed the
harness's 360% floor, while the slow samples of the new builds passed.
Dropping them would leave mainly fast samples for the original and make
the release look slower. This row therefore uses every sample from nine
rounds, five from the main run and four extra capacity rounds across all
binaries and routes.

| Four-CPU /transform median RPS (samples) | Kyorux | Original | Release | PGO |
| --- | ---: | ---: | ---: | ---: |
| Qualifying samples, rounds 1-5 | 49,435 (5) | 74,551 (1) | 78,212 (5) | 92,892 (5) |
| All samples, rounds 1-5 | 49,435 (5) | 65,665 (5) | 78,212 (5) | 92,892 (5) |
| All samples, all rounds | 49,435 (9) | 74,551 (9) | 83,394 (9) | 92,892 (9) |

### Run quality

All other cells use the first five qualifying samples. Of 480 samples, the
four above were the only ones to miss a check. There were no HTTP or
transport errors. Direct upstream capacity was 317,705 and 315,369 RPS.
The load client peaked at 262% of its four CPUs and the upstream at 143%
of two. Nothing was compiling during measurements. Raw data is under
`target/opt/final-0`, `target/opt/final-0-3` and `target/opt/extra-0-3`.

| Binary | SHA-256 |
| --- | --- |
| Release | `8a054834177672e989e9946c2d001d9ae901239922f21801fa41835cea17ddc3` |
| PGO | `3770b0ded0d99b19eccb8ba08ca96216633c78afb223c9d2c4f7d412a8c4ffce` |
| Original | `3e870ff64c3ed48b57bd60650fd7424f9071454eb06d908d9e16e5155abec43e` |
| Load client | `41fc9bdd5e7394eeb8db8270dcef2ee6d262f7394823fde02bfed14adefd4cfe` |

## Compatibility

Formatting and clippy passed. The workspace tests gave 483 passes, six
ignored and one failure that was already present in the starting revision,
`bundled_plugin_schemas_cover_credential_like_fields`. The Rust corpus
passed 229 of 229 cases on both the release and PGO builds.
