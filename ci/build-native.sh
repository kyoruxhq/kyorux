#!/usr/bin/env bash
# Print the shared OpenSSL and PCRE2 prefix on stdout. Keep build output on stderr.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
openssl=3.5.10
pcre2=10.50
patches=(ci/openssl/*.patch)
key=$(sha256sum ci/build-native.sh "${patches[@]}" | sha256sum | cut -d' ' -f1)
cache="$root/target/native"
prefix="$cache/$openssl-$(uname -m)-$key"
pcdir="$prefix/lib/pkgconfig"

# CI can restore a directory without all its files.
complete() {
    [[ -s $prefix/lib/libssl.a && -s $prefix/lib/libcrypto.a && -s $prefix/include/openssl/ssl.h &&
       -s $prefix/lib/libpcre2-8.a && -s $pcdir/libpcre2-8.pc && -s $prefix/include/pcre2.h &&
       -s $prefix/LICENSE.txt && -s $prefix/PCRE2-LICENSE.txt ]]
}

# openssl-sys and pkg-config check target-specific overrides first.
if [[ ${1:-} == --check ]]; then
    target=${TARGET^^}
    echo "cargo::rerun-if-changed=$prefix/lib/libpcre2-8.a"
    echo "cargo::rerun-if-changed=$pcdir/libpcre2-8.pc"
    for var in OPENSSL_DIR OPENSSL_STATIC OPENSSL_NO_VENDOR PKG_CONFIG PKG_CONFIG_PATH LIBPCRE2_8_STATIC; do
        echo "cargo::rerun-if-env-changed=$var"
    done
    for var in OPENSSL_{LIB_DIR,INCLUDE_DIR,LIBS} PCRE2_SYS_STATIC LIBPCRE2_8_NO_PKG_CONFIG \
        HOST_PKG_CONFIG{,_PATH} PKG_CONFIG{,_PATH}_{"$TARGET","${TARGET//-/_}"} \
        "${target//-/_}"_OPENSSL_{DIR,STATIC,NO_VENDOR,LIB_DIR,INCLUDE_DIR,LIBS}; do
        echo "cargo::rerun-if-env-changed=$var"
        if printenv "$var" >/dev/null; then
            echo "Unset $var" >&2
            exit 1
        fi
    done
    [[ ${OPENSSL_DIR:-} == "$prefix" && ${OPENSSL_STATIC:-} == 1 && ${OPENSSL_NO_VENDOR:-} == 1 ]]
    complete
    probe=${PKG_CONFIG-pkg-config}
    [[ ${LIBPCRE2_8_STATIC:-} == 1 && $("$probe" --variable=pcfiledir libpcre2-8) == "$pcdir" ]]
    exec "$probe" --static --exact-version="$pcre2" libpcre2-8
fi

extract() {
    local repo=$1 release=$2 sha256=$3 archive="$cache/$2.tar.gz"
    if [[ ! -f $archive ]]; then
        archive="$work/$release.tar.gz"
        curl -fsSL --retry 3 "https://github.com/$repo/releases/download/$release/$release.tar.gz" -o "$archive"
    fi
    printf '%s  %s\n' "$sha256" "$archive" | sha256sum --check >&2
    tar -xzf "$archive" -C "$work"
}

if ! complete; then
    mkdir -p "$cache"
    work=$(mktemp -d "$cache/build.XXXXXXXX")
    trap 'rm -rf "$work"' EXIT
    extract openssl/openssl "openssl-$openssl" 809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
    extract PCRE2Project/pcre2 "pcre2-$pcre2" 6b82c13aec938cc8187e31d067277160ebd2262524c3ecd2dbf392511d623e4d
    jobs=${CARGO_BUILD_JOBS:-$(nproc)}
    stage="$work/usr/local"
    (
        cd "$work/openssl-$openssl"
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
        make -s -j"$jobs" install_dev DESTDIR="$work"
        sed -n '/^Copyright (c)/,/^All rights reserved\./p' README.md > "$stage/LICENSE.txt"
        cat LICENSE.txt >> "$stage/LICENSE.txt"
    ) >&2
    (
        cd "$work/pcre2-$pcre2"
        ./configure --disable-shared --enable-static --enable-pic --enable-jit --enable-unicode
        make -s -j"$jobs" libpcre2-8.la
        cp .libs/libpcre2-8.a "$stage/lib/"
        cp src/pcre2.h "$stage/include/"
        # A restored cache can live under a different checkout path.
        sed 's|^prefix=.*|prefix=${pcfiledir}/../..|' libpcre2-8.pc > "$stage/lib/pkgconfig/libpcre2-8.pc"
        cat LICENCE.md deps/sljit/LICENSE > "$stage/PCRE2-LICENSE.txt"
    ) >&2
    rm -rf "$prefix"
    mv -T "$stage" "$prefix"
fi
if [[ -n ${GITHUB_ENV:-} ]]; then
    printf 'OPENSSL_DIR=%s\nOPENSSL_STATIC=1\nOPENSSL_NO_VENDOR=1\n' "$prefix" >> "$GITHUB_ENV"
    printf 'PKG_CONFIG_PATH=%s\nLIBPCRE2_8_STATIC=1\n' "$pcdir" >> "$GITHUB_ENV"
fi
echo "$prefix"
