# Kyorux OIDC sessions

This crate implements the single-audience, non-remembered sessions used by
`kong/plugins/kyorux-oidc/login.lua` at `8721e38d9`. The plugin supplies a
validated policy, resolved secrets and an already connected Redis client.
Callers pass Unix seconds at open and again at write. A session is a snapshot.
Apply the action returned by `refresh()` once per request and send each
returned Set-Cookie field separately. Send Redis cookies only after a successful
write. Use `Config::retire` only to authenticate a login for termination.

## Wire format

`kong-3.9.4-0.rockspec` pins lua-resty-session 4.2.0. The installed
`resty/session.lua`, `resty/session/utils.lua`, `resty/session/redis.lua` and
`resty/session/redis/common.lua` in the oracle match the upstream release
`bungle/lua-resty-session@9c7e43735b62819b69927b3104c9e1f47696c30a`.
The oracle runs without FIPS. Its separate FIPS and remember-me derivations,
binding flags, revocation store, subject metadata and multi-audience sessions
are outside this profile.

The header uses 82 bytes and unsigned little-endian integers.

| Byte range, end excluded | Field |
| --- | --- |
| 0..1 | Type 1 |
| 1..3 | Flags, storage 0x01 and raw DEFLATE 0x10 |
| 3..35 | Random session ID |
| 35..40 | Creation time |
| 40..44 | Rolling offset from creation |
| 44..47 | Length of the encoded ciphertext |
| 47..63 | AES-256-GCM tag |
| 63..66 | Idle offset from last save |
| 66..82 | First 16 bytes of HMAC-SHA256 over bytes 0..66 |

IKM is SHA-256 of the secret. HKDF-SHA256 uses empty salt and the literal
`encryption:` followed by the raw ID for 32 key bytes and 12 IV bytes.
The GCM AAD is bytes 0..47. The independent 32-byte MAC key uses
`authentication:` followed by the same ID. A touch changes only idle and MAC
in the first cookie, using the key that opened it. A save rotates the ID and
uses the primary secret. A zero timeout disables its check. Equality with the
timeout still opens. Refresh rolls after the ceiling of three quarters of the
rolling timeout, otherwise it touches after the idle touch threshold.

The plaintext is JSON `[[data, audience]]`. JSON object ordering and number
spelling may vary between serde and cjson. Above the default 1024-byte
threshold, use raw DEFLATE (window bits -15, default level, memory level 8)
only if smaller. A threshold of zero disables compression. The separate
pinned flate2 source keeps stock zlib independent of Pingora's zlib-ng feature,
which changes compressed bytes. The zeroize dependency wipes stored and
derived key bytes on drop.

Header and ciphertext use separate unpadded base64url encodings, concatenated
without a separator. Each name, equals sign and value together fit 4096 bytes.
Continuation names append 2 through 9. Attributes do not count. Parsing
requires canonical encoding and exact chunk lengths. Inflated plaintext is
capped at 16,777,215 bytes as a defensive limit.

Redis always has one 110-character header cookie. The record key is
`name:base64url(raw ID)` and the value is a JSON array containing the encoded
ciphertext alone. The Lua wrapper caps the library's TTL at the remaining
login deadline, preserves issuing-route retention and only renews current
grants. The three scripts in `src/` are verbatim from `session_redis.lua`.

Login IDs and shared refresh results use a separate AES-256-GCM seal,
`base64url(IV || tag || ciphertext)`. The key hashes the literal
`kyorux-oidc refreshed-session marker|` followed by the secret. A login ID
uses `kyorux-oidc login id|` followed by the session audience as AAD. A
shared result uses the exact refresh marker key as AAD.

## Reproducing the oracle tests

Run `cargo test --locked -p kyorux-session` for offline tests against
`tests/oracle.jsonl`. From the workspace root, run
`crates/kyorux-session/tests/oracle.sh` for the live test. It uses Docker,
`kyorux-rust-build:local`, a disposable Redis 7 and
`ghcr.io/kyoruxhq/kyorux-gateway:1.0.2` (tested digest
`sha256:6eade52ce67befb5fa0a72783791fa39b9959237ca3c041823b663dd0fee725a`).

The Lua harness fixes time and randomness to generate synthetic fixtures.
Rust opens those sessions, exercises the storage scripts, and generates
fresh seals with production randomness. The second oracle invocation opens
them with a fallback secret. Both directions use real Redis. Generated
files are under `target/session-oracle/`. The login ID has two JSON fields
whose order can change, so the test compares its authenticated content.
