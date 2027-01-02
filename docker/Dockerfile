# syntax=docker/dockerfile:1
# The build context holds kyorux-amd64 and/or kyorux-arm64, or a single kyorux
# built for the target platform, plus the licence files. ci/build-image.sh
# links OpenSSL and PCRE2 statically.
FROM debian:trixie-slim
RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates \
  && rm -rf /var/lib/apt/lists/* \
  && groupadd --gid 1000 kong \
  && useradd --uid 1000 --gid kong --home-dir /usr/local/kong --no-create-home kong \
  && install -d -o kong -g kong -m 0775 /usr/local/kong
ARG VERSION=dev
ARG REVISION=unknown
ARG TARGETARCH
LABEL org.opencontainers.image.title="Kyorux API Gateway (Rust)" \
      org.opencontainers.image.version=$VERSION \
      org.opencontainers.image.source=https://github.com/kyoruxhq/kyorux-gateway \
      org.opencontainers.image.revision=$REVISION \
      org.opencontainers.image.licenses=Apache-2.0
RUN --mount=type=bind,target=/context <<'INSTALL'
set -eu
binary="/context/kyorux-${TARGETARCH}"
if [ ! -f "$binary" ]; then
    binary=/context/kyorux
fi
install -m 0755 "$binary" /usr/local/bin/kyorux
if [ -f /context/NOTICE ]; then
    install -D -m 0644 -t /usr/share/doc/kyorux /context/LICENSE* /context/NOTICE /context/THIRD-PARTY-LICENSES.txt
fi
ln -s kyorux /usr/local/bin/kong
ln -s /entrypoint.sh /docker-entrypoint.sh
INSTALL

# Keep the entrypoint here so existing binary-only build contexts still work.
COPY --chmod=0755 <<'ENTRYPOINT' /entrypoint.sh
#!/bin/bash
set -euo pipefail

file_env() {
    local file_var="$1" var="${1%_FILE}" value
    [[ -n "${!file_var}" ]] || return 0
    if [[ -n "${!var:-}" ]]; then
        printf 'error: both %s and %s are set (but are exclusive)\n' "$var" "$file_var" >&2
        exit 1
    fi
    if ! value="$(cat -- "${!file_var}" 2>/dev/null)"; then
        printf 'error: could not read %s\n' "$file_var" >&2
        exit 1
    fi
    export "$var=$value"
    unset "$file_var"
}

case "${1##*/}" in
    kong|kyorux)
        while IFS= read -r var; do
            case "$var" in
                KONG_KYORUX_ADMIN_AUTH_TOKENS_FILE|KONG_RESOLVER_HOSTS_FILE) ;;
                KONG_*_FILE) file_env "$var" ;;
            esac
        done < <(compgen -e KONG_)
        export KONG_PREFIX="${KONG_PREFIX:-/usr/local/kong}"
        ;;
esac
export KONG_NGINX_DAEMON="${KONG_NGINX_DAEMON:-off}"
exec "$@"
ENTRYPOINT

# Kong's image has this command, and charts use it as the liveness probe.
COPY --chmod=0755 <<'HEALTH' /usr/local/bin/kong-health
#!/bin/sh
exec kong health "$@"
HEALTH

# OpenSSL looks for the system trust store under /usr/local/ssl.
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    SSL_CERT_DIR=/etc/ssl/certs \
    KONG_PREFIX=/usr/local/kong \
    KONG_NGINX_DAEMON=off

USER kong
EXPOSE 8000 8443 8001 8444 8100
STOPSIGNAL SIGQUIT
HEALTHCHECK --interval=30s --timeout=5s --retries=5 CMD ["kong", "health"]
ENTRYPOINT ["/entrypoint.sh"]
CMD ["kong", "docker-start"]
