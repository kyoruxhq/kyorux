# Fuzzing

Coverage-guided fuzz targets (cargo-fuzz / libFuzzer) for the engine. This crate
is excluded from the main workspace, so stable builds and CI are unaffected.
The nightly toolchain is pinned in `rust-toolchain.toml`.

## Run

```sh
cargo install cargo-fuzz --locked
OPENSSL_DIR=$(ci/build-native.sh) && export OPENSSL_DIR OPENSSL_STATIC=1 OPENSSL_NO_VENDOR=1
export PKG_CONFIG_PATH="$OPENSSL_DIR/lib/pkgconfig" LIBPCRE2_8_STATIC=1
cd fuzz
cargo fuzz run <target> corpus/<target> -- -max_total_time=300 -rss_limit_mb=2048 -timeout=5 -report_slow_units=1
```

Failing inputs land in `fuzz/artifacts/<target>/`. Minimize with
`cargo fuzz tmin <target> <file>`, then add a unit test in the owning crate.
The weekly `fuzz` workflow runs every target for 5 minutes and uploads failing
inputs as artifacts.

Library code reachable only for fuzzing sits behind `cfg(fuzzing)`, which
cargo-fuzz sets (`kyorux_proxy::fuzz`, `kyorux::fuzz_kong_conf`).

## Targets

| Target | Covers |
| --- | --- |
| `proxy_headers` | Host, X-Forwarded-*, real IP, ingress validation, upstream request build, target escaping |
| `uri_path` | Path normalization and legacy route path migration |
| `router_expression` | Expression parser/validator (HTTP and stream), traditional regex paths |
| `router_match` | Route building and matching for all three router flavors with structured routes and requests (strip_path, query, headers) |
| `config_declarative` | Declarative YAML/JSON parsing and validation, all `_format_version` values, all flavors |
| `kong_conf` | kong.conf parsing, defaults merge and node settings validation |
| `plugin_config` | Config validation and build for request-transformer, rate-limiting, cors, openid-connect |
| `plugin_request` | 22 bundled plugins that need no network, through every phase. Authentication plugins must reject every input |
| `proxy_protocol` | PROXY protocol v1 and v2 headers, without reading past them |
| `http2` | HTTP/2 frames through our guard, the h2 handshake, request headers and bodies |

Seeds under `corpus/` come from `compat/cases`.

## Bugs found and fixed

- `crates/kyorux-plugins/src/lib.rs` `escape_header_value`: panicked on any
  non-ASCII character (for example a CORS `exposed_headers` entry), because
  `HeaderValue::from_str` accepts only ASCII. Now uses `from_bytes`, matching
  OpenResty, which passes bytes of 0x80 and above through. Regression test:
  `header_value_tests`.
- `crates/kyorux-router/src/atc.rs` (`parse`, used by `validate_expression`,
  `Router::add_route`) and `stream.rs`: the pinned atc-router parser hits
  `unreachable!()` (`parser.rs:262`) when `not` and `in` are not separated by
  exactly one space (for example `http.host notin "a"`). A route expression in
  declarative config could abort the process. Parsing now goes through
  `catch_unwind` and returns an error. Regression test:
  `parser_panic_tests`. libFuzzer aborts on any panic, so the router targets
  call `kyorux_fuzz::allow_atc_router_panics()` to let this one through.

## Last local run (20 min per target, 4 workers)

| Target | Executions |
| --- | --- |
| `plugin_config` | 1.85 M |
| `proxy_headers` | 13.5 M |
| `uri_path` | 144.2 M |
| `router_expression` | 2.11 M, plus 2.19 M after the fix |
| `router_match` | 4.47 M, plus 1.58 M (10 min) after the fix |
| `config_declarative` | 3.02 M |
| `kong_conf` | 1.79 M |

No slow inputs (> 1 s) and no out-of-memory findings (limit 2 GB).
