#!/bin/bash
# From the workspace root. Only the two test containers share this Redis.
set -euo pipefail
out="$PWD/target/session-oracle"
mkdir -p "$out"
server=$(docker run --rm -d redis:7-alpine)
trap 'docker stop "$server" >/dev/null' EXIT
network="container:$server"

oracle() {
    docker run --rm --network "$network" -v "$PWD:/work:ro" --entrypoint resty \
        ghcr.io/kyoruxhq/kyorux-gateway:1.0.2 \
        /work/crates/kyorux-session/tests/oracle.lua 6379 "$@"
}

oracle > "$out/lua.jsonl"
docker run --rm --network "$network" --user "$(id -u):$(id -g)" \
    -v "$PWD:$PWD" -w "$PWD" -e ORACLE_DIR="$out" \
    -v "$HOME/.cargo/registry:/usr/local/cargo/registry" \
    -v "$HOME/.cargo/git:/usr/local/cargo/git" \
    -e CARGO_TARGET_DIR="$PWD/target/container" -e RUSTUP_TOOLCHAIN=1.100.1 \
    kyorux-rust-build:local cargo test --locked -p kyorux-session live_oracle -- --ignored
oracle /work/target/session-oracle/rust.json
