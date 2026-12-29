#!/usr/bin/env bash
# Print the native OpenSSL prefix on stdout. Keep build output on stderr.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
version=3.5.10
sha256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
patches=(ci/openssl/*.patch)
key=$(sha256sum ci/build-openssl.sh "${patches[@]}" | sha256sum | cut -d' ' -f1)
cache="$root/target/openssl"
prefix="$cache/$version-$(uname -m)-$key"

# openssl-sys checks target-specific variables before the unprefixed ones.
if [[ ${1:-} == --check ]]; then
    target=${TARGET^^}
    echo "cargo::rerun-if-env-changed=OPENSSL_DIR"
    echo "cargo::rerun-if-env-changed=OPENSSL_STATIC"
    echo "cargo::rerun-if-env-changed=OPENSSL_NO_VENDOR"
    for var in OPENSSL_{LIB_DIR,INCLUDE_DIR,LIBS} \
        "${target//-/_}"_OPENSSL_{DIR,STATIC,NO_VENDOR,LIB_DIR,INCLUDE_DIR,LIBS}; do
        echo "cargo::rerun-if-env-changed=$var"
        if [[ -v $var ]]; then
            echo "Unset $var" >&2
            exit 1
        fi
    done
    [[ ${OPENSSL_DIR:-} == "$prefix" && ${OPENSSL_STATIC:-} == 1 && ${OPENSSL_NO_VENDOR:-} == 1 ]]
    [[ -f $prefix/lib/libssl.a && -f $prefix/lib/libcrypto.a ]]
    exit 0
fi

# The CI cache can restore the directory without the libraries.
if [[ ! -f $prefix/lib/libssl.a || ! -f $prefix/lib/libcrypto.a ]]; then
    mkdir -p "$cache"
    work=$(mktemp -d "$cache/build.XXXXXXXX")
    trap 'rm -rf "$work"' EXIT
    archive="$cache/openssl-$version.tar.gz"
    if [[ ! -f $archive ]]; then
        archive="$work/openssl-$version.tar.gz"
        curl -fsSL --retry 3 "https://github.com/openssl/openssl/releases/download/openssl-$version/openssl-$version.tar.gz" -o "$archive"
    fi
    printf '%s  %s\n' "$sha256" "$archive" | sha256sum --check >&2
    tar -xzf "$archive" -C "$work"
    (
        cd "$work/openssl-$version"
        for file in "${patches[@]}"; do
            patch --batch --forward --fuzz=0 -p1 < "$root/$file"
        done
        # Identify the actual patched sources in OpenSSL_version(OPENSSL_CFLAGS).
        digest=$(sha256sum crypto/x509/{v3_addr,v3_asid,v3_ncons}.c ssl/ssl_local.h \
            ssl/statem/{statem_dtls,extensions_srvr,statem_clnt,statem_srvr}.c | sha256sum | cut -d' ' -f1)
        # Match openssl-src on Linux. openssl-sys enables its legacy feature.
        ./Configure --prefix=/usr/local --libdir=lib --openssldir=/usr/local/ssl \
            threads no-shared no-module no-tests no-comp no-zlib no-zlib-dynamic \
            no-ssl3 no-md2 no-rc5 no-weak-ssl-ciphers no-camellia no-idea no-seed \
            -O2 -fPIC -ffunction-sections -fdata-sections "-DKYORUX_OPENSSL_PATCHES=$digest"
        make -s -j"${CARGO_BUILD_JOBS:-$(nproc)}" install_dev DESTDIR="$work"
        sed -n '/^Copyright (c)/,/^All rights reserved\./p' README.md > "$work/usr/local/LICENSE.txt"
        cat LICENSE.txt >> "$work/usr/local/LICENSE.txt"
        rm -rf "$prefix"
        mv -T "$work/usr/local" "$prefix"
    ) >&2
fi
if [[ -n ${GITHUB_ENV:-} ]]; then
    printf 'OPENSSL_DIR=%s\nOPENSSL_STATIC=1\nOPENSSL_NO_VENDOR=1\n' "$prefix" >> "$GITHUB_ENV"
fi
echo "$prefix"
