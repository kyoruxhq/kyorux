# Contributing

Bug reports with a small configuration and one request that shows the problem
help the most. For a large change, open an issue first.

Contributions are under the Apache License 2.0 (section 5).

Before you open a pull request:

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

- Kong Gateway 3.9 and Kyorux on Lua define the expected behavior. The cases in
  [compat](compat/README.md) compare both engines.
- Code ported from another project needs a row in [docs/provenance.tsv](docs/provenance.tsv).
- Configuration that the engine does not support must be rejected with an error
  that names it.
- No `unsafe` in our crates.
