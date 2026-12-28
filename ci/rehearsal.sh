#!/usr/bin/env bash
# Move Kong 3.8, Kong 3.9 and Kyorux 1.0.2 deployments to a local image and
# back, in PostgreSQL and DB-less mode, with the public Kyorux harness.
#
#   ci/rehearsal.sh IMAGE HARNESS_CHECKOUT OUTPUT_DIR
set -euo pipefail

image=${1:?Usage: rehearsal.sh IMAGE HARNESS_CHECKOUT OUTPUT_DIR}
harness=${2:?}/kyorux/test/upgrade-rehearsal/rehearsal.sh
output=${3:?}
# CI sets this to the private copy, so that our runs do not count as public downloads.
oracle=${ORACLE_REPOSITORY:-ghcr.io/kyoruxhq/kyorux-gateway}
case "$(docker version --format '{{.Server.Arch}}')" in
    amd64) sources=(
        kong-3.8.0=docker.io/library/kong@sha256:fe16fd2e42e826f5e7c08803ec31f7aada79317de299c7f39d3736eed2c1db43
        kong-3.9.4=docker.io/library/kong@sha256:18d9e718c3c261ee03fa914ae0895868b3b19d9c645958cff2da8d64acd409a7
        "kyorux-1.0.2=$oracle@sha256:d46790fcb38680116881bbe7a20ec2453de3876d2b8d76ba8be91ff9043aef2c"
    ) ;;
    arm64) sources=(
        kong-3.8.0=docker.io/library/kong@sha256:8387236eb9a0f561949236ea73904985b5f0c4304d2b939414cde45d914bcc4b
        kong-3.9.4=docker.io/library/kong@sha256:cea32d4678607a46cd74cb82af48a1fa5e49eb3cfaf4eb20b600be8699b78b60
        "kyorux-1.0.2=$oracle@sha256:66344c0111b199419d85f8afe4553a65de7f02a14b2170258d2f9a5d08ff1520"
    ) ;;
esac
mkdir -p "$output"
REHEARSAL_RESULTS=$(mktemp -d)
export REHEARSAL_RESULTS
failed=()
# The fixture expects Kong's plugin defaults, which Kyorux hardens. Use the
# compatibility setting on both sides, as a migrated deployment would.
kyorux=$(mktemp -d)
cp -R "$(dirname "$harness")" "$kyorux/harness"
sed -i 's/^  KONG_LOG_LEVEL: warn$/&\n  KONG_KYORUX_PLUGIN_DEFAULTS: kong/' "$kyorux/harness/compose.yml"
[[ $(grep -c 'KONG_KYORUX_PLUGIN_DEFAULTS' "$kyorux/harness/compose.yml") == 2 ]]
for source in "${sources[@]}"; do
    for mode in dbless postgres; do
        name="${source%%=*}-$mode"
        # The harness only accepts a local target outside CI. This image is
        # pushed after this test, so it has no digest yet.
        script=$harness
        if [[ $name == kyorux-* ]]; then script=$kyorux/harness/rehearsal.sh; fi
        if ! env -u CI REHEARSAL_DEVELOPMENT=1 bash "$script" \
            --source "${source#*=}" --target "$image" --mode "$mode" >"$output/$name.log" 2>&1; then
            failed+=("$name")
            grep -E 'FAIL|did not become ready|config:' "$output/$name.log" || true
            tail -n 20 "$output/$name.log"
        fi
        printf '%s: %s\n' "$name" "$(grep 'passed,' "$output/$name.log" || echo 'did not finish')"
    done
done
if ((${#failed[@]})); then
    printf 'Failed: %s\n' "${failed[*]}" >&2
    exit 1
fi
