#!/usr/bin/env bash
# Build the release image for this machine's architecture: an instrumented
# build, a training run with the benchmark routes, the final profile-guided
# build, the compatibility corpus on that binary, then the image.
# Needs Docker, Python 3, openssl and at least seven CPUs.
#
#   ci/build-image.sh IMAGE
set -euo pipefail

image=${1:?Usage: build-image.sh IMAGE}
cd "$(dirname "${BASH_SOURCE[0]}")/.."
root=$PWD
arch=$(docker version --format '{{.Server.Arch}}')
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)
builder=kyorux-rust-release-builder:local
docker build --pull -t "$builder" -f docker/Dockerfile.builder docker

mkdir -p target/cargo-home
build() {
    docker run --rm --user "$(id -u):$(id -g)" --sysctl net.ipv6.conf.all.disable_ipv6=0 \
        -v "$root:$root" -w "$root" -e HOME=/tmp -e CARGO_HOME="$root/target/cargo-home" \
        -e CARGO_TARGET_DIR="$root/target" -e OPENSSL_DIR -e PKG_CONFIG_PATH "$builder" "$@"
}
OPENSSL_DIR=$(build ci/build-native.sh)
export OPENSSL_DIR PKG_CONFIG_PATH="$OPENSSL_DIR/lib/pkgconfig"
context=$(mktemp -d "$root/target/image-XXXXXX")
cp LICENSE NOTICE crates/kyorux-session/LICENSE.lua-resty-session "$context/"
build cargo about generate --locked --fail docker/licenses.hbs > "$context/THIRD-PARTY-LICENSES.txt"
{
    version_key=${OPENSSL_DIR##*/}
    printf '\nOpenSSL %s (with upstream patches)\n' "${version_key%%-*}"
    cat "$OPENSSL_DIR/LICENSE.txt"
    printf '\nPCRE2 and SLJIT\n'
    cat "$OPENSSL_DIR/PCRE2-LICENSE.txt"
} >> "$context/THIRD-PARTY-LICENSES.txt"
# The crates that bundle C libraries carry only their own licence file.
for library in 'luajit-src-*/luajit2/COPYRIGHT' 'libmimalloc-sys-*/c_src/mimalloc/*/LICENSE'; do
    files=$(compgen -G "$root/target/cargo-home/registry/src/*/$library")
    while IFS= read -r file; do
        printf '\n%s\n%s\n\n' "$(printf '=%.0s' {1..80})" "${file#*/registry/src/*/}"
        cat "$file"
    done <<<"$files" >> "$context/THIRD-PARTY-LICENSES.txt"
done
host=$(build rustc -vV | sed -n 's/^host: //p')
bin="$root/target/$host/release"
profiles=$(mktemp -d "$root/target/pgo-XXXXXX")

build cargo build --locked --release -p kyorux-bench -p kyorux-compat
build cargo pgo build --keep-profiles --profiles-dir "$profiles" -- --locked -p kyorux --target "$host"
cp target/release/kyorux-bench "$bin/"
docker pull -q nginx:1.27-alpine
# One short round is enough to collect counters. The figures are not a benchmark.
python3 bench/run.py --engines rust --pgo-dir "$profiles" --release-dir "$bin" \
    --runtime-image "$builder" --extended --gateway-cpus 0 --load-cpus 1-4 --upstream-cpus 5,6 \
    --load-threads 4 --connections 128 --runs 1 --warmup 1 --seconds 3 --output-dir "$root/target/pgo-results"
build cargo pgo optimize --profiles-dir "$profiles" -- --locked -p kyorux --target "$host"

dynamic=$(build readelf -d "$bin/kyorux")
if [[ $dynamic == *libpcre2* ]]; then
    echo "The release binary must link PCRE2 statically" >&2
    exit 1
fi
build target/release/kyorux-compat run --engines rust --rust-bin "$bin/kyorux" --junit target/compat-image.xml

cp "$bin/kyorux" "$context/kyorux-$arch"
docker build --pull -f docker/Dockerfile --build-arg "VERSION=$version" \
    --build-arg "REVISION=$(git rev-parse HEAD)" -t "$image" "$context"
