#!/usr/bin/env bash
set -euo pipefail

image=${1:?Usage: container-smoke.sh IMAGE [POSTGRES_IMAGE]}
postgres=${2:-postgres:16-alpine}
# Built with "kyorux-plugin build" before this script.
plugin="$(dirname "${BASH_SOURCE[0]}")/../sdk/examples/header-auth/header-auth.wasm"
[[ -f $plugin ]] || { echo "Build $plugin first" >&2; exit 1; }
fixtures=$(mktemp -d)
name="kyorux-smoke-$$-$RANDOM"
network="$name"
db="$name-db"
dbless="$name-dbless"
gateway="$name-gateway"
folder="$name-folder"
cleanup() {
    local code=$?
    if (( code != 0 )); then
        docker logs "$dbless" >&2 || true
        docker logs "$gateway" >&2 || true
        docker logs "$folder" >&2 || true
        docker logs "$db" >&2 || true
    fi
    docker rm -fv "$dbless" "$folder" "$gateway" "$db" >/dev/null 2>&1 || true
    docker network rm "$network" >/dev/null 2>&1 || true
    rm -rf "$fixtures"
}
trap cleanup EXIT

retry() {
    for ((attempt = 0; attempt < 60; attempt++)); do
        if "$@"; then
            return
        fi
        sleep 1
    done
    printf 'Timed out waiting for %s\n' "$*" >&2
    return 1
}

http_status() {
    local address=$1 path=$2 expected=$3
    [[ $(curl -sS -o /dev/null -w '%{http_code}' --max-time 2 "http://$address$path") == "$expected" ]]
}

cat >"$fixtures/kong.yml" <<'YAML'
_format_version: "3.0"
services:
  - name: example
    url: http://127.0.0.1:8000
    routes:
      - name: example
        paths: [/example]
YAML
printf '%s\n' 'smoke-password' >"$fixtures/pg_password"
chmod 0644 "$fixtures/kong.yml" "$fixtures/pg_password"

docker network create "$network" >/dev/null
common=(
    --read-only
    --network "$network"
    -v /usr/local/kong
    -e KONG_NGINX_WORKER_PROCESSES=1
    -e KONG_PROXY_LISTEN=0.0.0.0:8000
    -e KONG_ADMIN_LISTEN=off
    -e KONG_STATUS_LISTEN=0.0.0.0:8100
)
chmod 0755 "$fixtures"
fixture_mount=(--mount "type=bind,source=$fixtures,target=/config,readonly")
docker run --rm "$image" sh -ec 'test "$(id -u)" = 1000 && test "$(id -g)" = 1000'
docker run --rm "${fixture_mount[@]}" -e KONG_DATABASE=off "$image" kong config parse /config/kong.yml
docker run --rm "${common[@]}" "$image" bash -ec '
    export KONG_DATABASE=off
    kong prepare
    kong prepare
    cd "$KONG_PREFIX"
    kong hybrid gen_cert
    test "$(stat -c %a cluster.key)" = 600
    kong config init
    kong config parse kong.yml
    test "$(SMOKE=value kong vault get env/smoke)" = value
'
docker run -d --name "$dbless" "${common[@]}" "${fixture_mount[@]}" \
    -e KONG_DATABASE=off -e KONG_DECLARATIVE_CONFIG=/config/kong.yml \
    -p 127.0.0.1::8100 "$image" >/dev/null
retry docker exec "$dbless" kong health
docker exec "$dbless" kong-health
docker exec "$dbless" bash -ec 'read -rd "" name </proc/1/cmdline; test "${name##*/}" = kong'
dbless_status=$(docker port "$dbless" 8100/tcp)
retry http_status "$dbless_status" /status/ready 200
status_contains() {
    curl -fsS --max-time 2 "http://$dbless_status/status" | grep -q "\"configuration_hash\":\"$1\""
}
sed -i 's|/example]|/reloaded]|' "$fixtures/kong.yml"
docker exec "$dbless" kong reload
status_contains "$(md5sum "$fixtures/kong.yml" | cut -d ' ' -f1)"
sed -i 's|/reloaded]|/signalled]|' "$fixtures/kong.yml"
docker kill --signal=HUP "$dbless" >/dev/null
retry status_contains "$(md5sum "$fixtures/kong.yml" | cut -d ' ' -f1)"
docker exec "$dbless" kong drain --ttl=2
http_status "$dbless_status" /status/ready 503
http_status "$dbless_status" /status 200
retry http_status "$dbless_status" /status/ready 200
docker exec "$dbless" kong drain --ttl=0
http_status "$dbless_status" /status/ready 503
docker exec "$dbless" kong drain --resume
http_status "$dbless_status" /status/ready 200
quit() {
    local container=$1 code=0
    shift
    docker exec "$container" kong quit "$@" || code=$?
    # PID 1 can exit before Docker collects the exec command's exit status.
    (( code == 0 || code == 137 ))
    [[ $(timeout 20 docker wait "$container") == 0 ]]
}
quit "$dbless" --wait=0 --timeout=10

# A folder plugin protects a route to the gateway's own status page. The root
# filesystem and the folder are read-only and the user is 1000, as above.
mkdir "$fixtures/plugins"
install -m 0644 "$plugin" "$fixtures/plugins/header-auth.wasm"
cat >"$fixtures/plugins.yml" <<'YAML'
_format_version: "3.0"
services:
  - name: status
    url: http://127.0.0.1:8100/status
    routes:
      - name: status
        paths: [/protected]
        plugins:
          - name: header-auth
            config: {keys: [smoke-key]}
YAML
docker run -d --name "$folder" "${common[@]}" "${fixture_mount[@]}" \
    -e KONG_DATABASE=off -e KONG_DECLARATIVE_CONFIG=/config/plugins.yml \
    -e KONG_KYORUX_PLUGIN_DIR=/config/plugins \
    -p 127.0.0.1::8000 "$image" >/dev/null
retry docker exec "$folder" kong health
[[ $(docker exec "$folder" id -u) == 1000 ]]
[[ $(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$folder") == true ]]
folder_proxy=$(docker port "$folder" 8000/tcp)
with_key() {
    [[ $(curl -sS -o /dev/null -w '%{http_code}' --max-time 2 -H "apikey: $1" "http://$folder_proxy/protected") == "$2" ]]
}
folder_works() {
    http_status "$folder_proxy" /protected 401 && with_key wrong 401 && with_key smoke-key 200
}
retry folder_works
# A half copied file must not replace the plugin that is running.
head -c 1000 "$plugin" >"$fixtures/plugins/header-auth.wasm"
docker kill --signal=HUP "$folder" >/dev/null
rejected() { docker logs "$folder" 2>&1 | grep -q '/config/plugins/header-auth.wasm: '; }
retry rejected
folder_works
quit "$folder" --timeout=10

docker run -d --name "$db" --network "$network" \
    -e POSTGRES_USER=kong -e POSTGRES_PASSWORD=smoke-password -e POSTGRES_DB=kong \
    "$postgres" >/dev/null
retry docker exec "$db" pg_isready -h 127.0.0.1 -U kong -d kong
pg=(
    -e KONG_DATABASE=postgres
    -e "KONG_PG_HOST=$db"
    -e KONG_PG_USER=kong
    -e KONG_PG_DATABASE=kong
    -e KONG_PG_PASSWORD_FILE=/pg_password
    --mount "type=bind,source=$fixtures/pg_password,target=/pg_password,readonly"
)
docker run --rm "${common[@]}" "${pg[@]}" "$image" kong migrations bootstrap
docker run --rm "${common[@]}" "${pg[@]}" "$image" kong migrations list --quiet
docker run --rm "${common[@]}" "${pg[@]}" "$image" kong migrations up
docker run --rm "${common[@]}" "${pg[@]}" "$image" kong migrations finish

# Exercise the chart's daemon start/stop in a shell with a temporary prefix.
docker run --rm "${common[@]}" "${pg[@]}" --tmpfs /tmp "$image" bash -ec '
    export KONG_NGINX_DAEMON=on KONG_PREFIX=$(mktemp -d) KONG_KEYRING_ENABLED=off
    export KONG_PG_PASSWORD=$(cat "$KONG_PG_PASSWORD_FILE")
    unset KONG_PG_PASSWORD_FILE
    kong start
    kong health
    if KONG_ROUTER_FLAVOR=invalid kong restart; then exit 1; fi
    kong health
    kong restart
    kong health
    kong stop
'

docker run --rm "${common[@]}" "${pg[@]}" "${fixture_mount[@]}" "$image" bash -ec '
    export KONG_PG_PASSWORD=$(cat "$KONG_PG_PASSWORD_FILE")
    unset KONG_PG_PASSWORD_FILE
    cd "$KONG_PREFIX"
    kong config db_import /config/kong.yml
    kong config db_export
    kong config db_import kong.yml
'

docker run -d --name "$gateway" "${common[@]}" "${pg[@]}" \
    -p 127.0.0.1::8100 "$image" kong restart >/dev/null
retry docker exec "$gateway" kong health
pg_status=$(docker port "$gateway" 8100/tcp)
retry http_status "$pg_status" /status/ready 200
docker exec "$gateway" kong reload
docker exec "$gateway" kong drain --ttl=0
http_status "$pg_status" /status/ready 503
docker exec "$gateway" kong drain --resume
http_status "$pg_status" /status/ready 200
quit "$gateway" --timeout=10

for signal in TERM QUIT; do
    docker rm -v "$gateway" >/dev/null
    docker run -d --name "$gateway" "${common[@]}" "${pg[@]}" "$image" >/dev/null
    retry docker exec "$gateway" kong health
    docker kill --signal="$signal" "$gateway" >/dev/null
    [[ $(timeout 20 docker wait "$gateway") == 0 ]]
done
