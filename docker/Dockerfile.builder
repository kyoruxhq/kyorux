# Toolchain for release images: pinned Rust, cmake for vendored OpenSSL,
# LLVM tools and cargo-pgo for the profile-guided build, and cargo-about for
# the licence texts of the linked crates. Also runs the training workload.
FROM rust:1.100.1-bookworm
RUN apt-get update \
  && apt-get install -y --no-install-recommends cmake procps \
  && rm -rf /var/lib/apt/lists/*
RUN rustup component add rustfmt clippy llvm-tools \
  && rustup target add wasm32-unknown-unknown \
  && cargo install --locked cargo-pgo@0.3.0 \
  && cargo install --locked --features cli cargo-about@0.9.3 \
  && rm -rf /usr/local/cargo/registry
