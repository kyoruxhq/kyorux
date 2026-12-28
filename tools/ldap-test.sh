#!/bin/bash
# Run from the repository root on an isolated Docker host.
set -euo pipefail
cases=$(mktemp -d -p target)
mkdir "$cases/ldap-auth"
image=osixia/openldap@sha256:18742e9c449c9c1afe129d3f2f3ee15fb34cc43e5f940a20f3399728f41d7c28
server=$(docker run --rm -d --network bridge -e LDAP_TLS_VERIFY_CLIENT=never \
    -e LDAP_ADMIN_PASSWORD=fixture "$image")
trap 'docker stop -t 2 "$server" >/dev/null' EXIT
for attempt in {1..60}; do
    if docker exec "$server" ldapwhoami -x -H ldap://localhost -D cn=admin,dc=example,dc=org -w fixture >/dev/null 2>&1; then
        break
    fi
    sleep 1
done
docker exec -e LDAPTLS_REQCERT=never "$server" ldapwhoami -ZZ -x -H ldap://localhost -D cn=admin,dc=example,dc=org -w fixture
# Both native Rust and the oracle container can reach the default Linux bridge.
host=$(docker inspect -f '{{.NetworkSettings.Networks.bridge.IPAddress}}' "$server")
test -n "$host"
sed "s/LDAP_HOST/$host/g" compat/ldap-cases/ldap-auth/openldap.yaml > "$cases/ldap-auth/openldap.yaml"
./target/debug/kyorux-compat run --rust-bin target/debug/kyorux \
    --engines "${ENGINES:-kyorux,rust}" --cases "$cases"
