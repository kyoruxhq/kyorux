#!/usr/bin/env bash
set -euo pipefail
shopt -s inherit_errexit

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
cpus=${KIC_CPUSET:-10-15}
oracle=ghcr.io/kyoruxhq/kyorux-gateway:1.0.2
controller=kong/kubernetes-ingress-controller:3.5.15
echo_image=python:3.13.3-alpine
node_image=kindest/node:v1.34.3@sha256:08497ee19eace7b4b5348db5c6a1591d7752b164530a36f855cb0f2bdcbadd48
gateway_selector='app.kubernetes.io/instance=kic,app.kubernetes.io/name=gateway'

k() { "$bins/kubectl" "$@"; }

gateway_pods() {
    k -n kong get pods -l "$gateway_selector" -o json |
        python3 -c 'import json, sys
for pod in json.load(sys.stdin)["items"]:
    if not pod["metadata"].get("deletionTimestamp") and any(
        condition["type"] == "Ready" and condition["status"] == "True"
        for condition in pod["status"].get("conditions", [])
    ):
        print(pod["metadata"]["name"])'
}

gateway_pod() {
    local pod
    pod=$(gateway_pods)
    [[ -n "$pod" && "$pod" != *$'\n'* ]] && echo "$pod"
}

pod_deleted() {
    local remaining
    remaining=$(k -n kong get "pod/$1" --ignore-not-found -o name) && [[ -z "$remaining" ]]
}

wait_for() {
    local description=$1
    shift
    local log=${wait_log:-"$run/wait.log"}
    local deadline=$((SECONDS + 120))
    until "$@" >"$log" 2>&1; do
        if (( SECONDS >= deadline )); then
            echo "Timed out waiting for $description" >&2
            cat "$log" >&2
            return 1
        fi
        sleep 2
    done
    echo "$description"
}

download() {
    local url=$1 file=$2
    if [[ ! -s $file ]]; then
        curl --fail --silent --show-error --location --retry 3 "$url" -o "$file.download"
        mv "$file.download" "$file"
    fi
}

prepare() {
    local arch=$1
    mkdir -p "$bins"
    download "https://kind.sigs.k8s.io/dl/v0.31.0/kind-linux-$arch" "$bins/kind"
    download "https://dl.k8s.io/release/v1.34.3/bin/linux/$arch/kubectl" "$bins/kubectl"
    download "https://get.helm.sh/helm-v3.19.5-linux-$arch.tar.gz" "$bins/helm.tar.gz"
    tar -xzf "$bins/helm.tar.gz" -C "$bins" --strip-components=1 "linux-$arch/helm"
    chmod +x "$bins/kind" "$bins/kubectl"
    download https://github.com/Kong/charts/releases/download/ingress-0.24.0/ingress-0.24.0.tgz "$bins/ingress-0.24.0.tgz"
    download https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.3.0/experimental-install.yaml "$bins/gateway-api.yaml"
}

load_image() {
    # Import just the platform present locally, even for a multi-platform tag.
    docker save --platform "linux/$arch" "$1" |
        docker exec --privileged -i "$node" ctr -n k8s.io images import --platform "linux/$arch" -
}

install_gateway() {
    local image=$1
    local replicas=${2:-1}
    local -a options=()
    if (( replicas > 1 )); then
        # KIC sends JSON bytes. JSON is also valid YAML, and this media type
        # selects Kong's raw document hash instead of its locally parsed hash.
        options+=(--set-string 'controller.ingressController.env.kong_admin_header=Content-Type:application/yaml')
    fi
    "$bins/helm" upgrade --install kic "$bins/ingress-0.24.0.tgz" \
        --namespace kong --create-namespace -f tools/kic/values.yaml \
        --set "gateway.replicaCount=$replicas" \
        --set-string "gateway.image.repository=${image%:*}" \
        --set-string "gateway.image.tag=${image##*:}" "${options[@]}"
}

proxy() {
    local host=$1
    shift
    curl -sS --noproxy '*' --max-time 5 -H "Host: $host" "$@"
}

secured() {
    local expected=$1
    proxy ingress.kic.test --fail -H 'apikey: kic-alice-key' "http://$node_ip:32080/ingress/hello" |
        python3 -c 'import json, sys; assert json.load(sys.stdin) == {
            "path": "/hello", "consumer": "alice", "transformed": sys.argv[1]
        }' "$expected"
}

http_route() {
    proxy route.kic.test --fail "http://$node_ip:32080/route" |
        python3 -c 'import json, sys; assert json.load(sys.stdin)["path"] == "/route"'
}

stream() {
    python3 - "$node_ip" "$1" "$run/stream.crt" <<'PY'
import socket
import ssl
import sys

host, mode, cert = sys.argv[1:]
payload = b"kic stream"

def echo(conn):
    conn.sendall(payload)
    with conn.makefile("rb") as reader:
        assert reader.read(len(payload)) == payload

tcp_port, udp_port = (32090, 32091) if mode == "ingress" else (32190, 32191)
with socket.create_connection((host, tcp_port), timeout=5) as conn:
    echo(conn)
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(5)
    sock.connect((host, udp_port))
    sock.send(payload)
    assert sock.recv(256) == payload
if mode == "route":
    context = ssl.create_default_context(cafile=cert)
    with socket.create_connection((host, 32192), timeout=5) as conn:
        with context.wrap_socket(conn, server_hostname="stream.kic.test") as tls:
            echo(tls)
    with socket.create_connection((host, 32192), timeout=5) as conn:
        try:
            with context.wrap_socket(conn, server_hostname="unmatched.kic.test"):
                raise AssertionError("TLSRoute matched the wrong SNI")
        except (ssl.SSLEOFError, ConnectionResetError):
            pass
PY
}

forward() {
    local log="$run/$1-forward.log"
    local wait_log="$run/$1-forward-wait.log"
    local pod=${2:-}
    if [[ -z "$pod" ]]; then
        pod=$(gateway_pod)
    fi
    "$bins/kubectl" -n kong port-forward "pod/$pod" :8444 :8100 >"$log" 2>&1 &
    forward_pid=$!
    wait_for 'Admin and Status port forwards' awk '/Forwarding from 127.0.0.1:/{n++} END {exit n < 2}' "$log" || return 1
    admin_port=$(sed -n 's/^Forwarding from 127.0.0.1:\([0-9]*\) -> 8444$/\1/p' "$log")
    status_port=$(sed -n 's/^Forwarding from 127.0.0.1:\([0-9]*\) -> 8100$/\1/p' "$log")
}

stop_forward() {
    if [[ -n ${forward_pid:-} ]]; then
        kill "$forward_pid" 2>/dev/null || true
        wait "$forward_pid" 2>/dev/null || true
        forward_pid=
    fi
}

admin() {
    curl -skS --noproxy '*' --max-time 8 "https://127.0.0.1:$admin_port$1" "${@:2}"
}

check_status() {
    local hash
    hash=$(admin /status --fail | python3 -c 'import json, re, sys
j = json.load(sys.stdin)
h = j["configuration_hash"]
assert re.fullmatch("[0-9a-f]{32}", h) and int(h, 16) and "server" in j
print(h)') || return 1
    curl -fsS --noproxy '*' --max-time 8 "http://127.0.0.1:$status_port/status" |
        python3 -c 'import json, sys
j = json.load(sys.stdin)
assert j["configuration_hash"] == sys.argv[1] and "server" in j and "memory" in j' "$hash" || return 1
    curl -fsS --noproxy '*' --max-time 8 "http://127.0.0.1:$status_port/status/ready" |
        python3 -c 'import json, sys; assert json.load(sys.stdin)["message"] == "ready"' || return 1
    echo "$hash"
}

check_rejection() {
    local candidate='{"_format_version":"3.0","services":[{"id":"4e3cb785-a8d0-5866-aa05-117f7c64f24d","name":"wrong","host":"localhost","protocol":"bogus","tags":["k8s-name:fixture","k8s-kind:Ingress"]}]}'
    local response="$run/$label-$1-rejection.json"
    local args=(-H 'Content-Type: application/json' --data-binary "$candidate")
    local path='/config?check_hash=1&flatten_errors=1'
    if [[ $1 == multipart ]]; then
        local upload="$run/$label-invalid-config.json"
        printf '%s' "$candidate" >"$upload"
        path='/config?check_hash=1'
        args=(-F "config=@$upload;type=application/json" -F flatten_errors=1)
        if [[ $label == rust ]]; then
            args+=(-H "Origin: https://127.0.0.1:$admin_port")
        fi
        [[ $(admin "$path" --http2 "${args[@]}" -o "$run/$label-multipart-h2-rejection.json" \
            -w '%{http_version} %{http_code}') == '2 500' ]]
        python3 -c 'import json, sys; assert json.load(sys.stdin) == {
            "message": "An unexpected error occurred"
        }' <"$run/$label-multipart-h2-rejection.json"
        args+=(--http1.1)
    fi
    [[ $(admin "$path" "${args[@]}" -o "$response" -w '%{http_code}') == 400 ]]
    python3 - "$response" <<'PY'
import json
import sys

with open(sys.argv[1]) as response:
    error = json.load(response)
assert error["code"] == 14
entry, = error["flattened_errors"]
assert entry["entity_type"] == "service"
assert entry["entity_name"] == "wrong"
assert entry["entity_id"] == "4e3cb785-a8d0-5866-aa05-117f7c64f24d"
assert entry["entity_tags"] == ["k8s-name:fixture", "k8s-kind:Ingress"]
problem, = entry["errors"]
assert problem["type"] == "field" and problem["field"] == "protocol" and problem["message"]
PY
}

plugins_applied() {
    admin /plugins --fail | python3 -c 'import json, sys
plugins = {p["name"] for p in json.load(sys.stdin)["data"]}
assert plugins >= {"cors", "key-auth", "rate-limiting", "request-transformer"}'
}

route_accepted() {
    k -n kic-test get "$1/echo" -o json |
        python3 -c 'import json, sys
route = json.load(sys.stdin)
generation = route["metadata"]["generation"]
parents = route["status"]["parents"]
assert any(p["controllerName"] == "konghq.com/kic-gateway-controller"
           and p["parentRef"]["name"] == "kic"
           and {c["type"] for c in p["conditions"]
                if c["status"] == "True" and c["observedGeneration"] == generation}
           >= set(sys.argv[1:]) for p in parents), parents' "${@:2}"
}

check_gateway() {
    label=$1
    k -n kong rollout status deploy/kic-controller --timeout=150s
    k -n kong rollout status deploy/kic-gateway --timeout=150s
    k -n kic-test rollout status deploy/echo --timeout=100s
    wait_for 'Ingress, Key Auth, and Request Transformer' secured before
    wait_for 'HTTPRoute reaches backend' http_route
    wait_for 'TCPIngress and UDPIngress echo' stream ingress
    wait_for 'TCPRoute, UDPRoute, and TLSRoute echo' stream route
    k -n kic-test wait --for=condition=Programmed gateway/kic --timeout=60s
    k -n kic-test get ingress secured -o json |
        python3 -c 'import json, sys; assert json.load(sys.stdin)["status"]["loadBalancer"]["ingress"]'
    wait_for 'HTTPRoute status' route_accepted httproute Accepted ResolvedRefs Programmed
    local route
    for route in tcproute udproute tlsroute; do
        wait_for "$route status" route_accepted "$route" Accepted Programmed
    done
    forward "$label"
    wait_for 'All KongPlugin resources are active' plugins_applied
    local url="http://$node_ip:32080"
    [[ $(proxy ingress.kic.test -o /dev/null -w '%{http_code}' "$url/ingress/hello") == 401 ]]
    local code
    for code in 200 200 429; do
        [[ $(proxy ingress.kic.test -H 'apikey: kic-alice-key' -o /dev/null -w '%{http_code}' "$url/limited") == "$code" ]]
    done
    proxy ingress.kic.test -D - -o /dev/null -X OPTIONS         -H 'Origin: https://client.kic.test' -H 'Access-Control-Request-Method: GET' "$url/ingress/hello" |
        tr -d '\r' | awk 'tolower($0) == "access-control-allow-origin: https://client.kic.test" {found=1} END {exit !found}'
    curl -fsS --noproxy '*' --max-time 5 --cacert "$run/ingress.crt"         --resolve "ingress.kic.test:32443:$node_ip" -H 'apikey: kic-alice-key'         https://ingress.kic.test:32443/ingress/hello >/dev/null

    local initial updated
    initial=$(check_status)
    check_rejection json
    check_rejection multipart
    [[ $(check_status) == "$initial" ]]
    secured before

    k -n kic-test patch kongplugin transform --type merge -p '{"config":{"add":{"headers":["X-KIC-Test:after"]}}}'
    wait_for 'Updated configuration takes effect' secured after
    updated=$(check_status)
    [[ $updated != "$initial" ]]
    stop_forward

    local previous_pod
    previous_pod=$(gateway_pod)
    k -n kong rollout restart deploy/kic-gateway
    k -n kong rollout status deploy/kic-gateway --timeout=150s
    wait_for 'Previous gateway pod has terminated' pod_deleted "$previous_pod"
    wait_for 'KIC restores the updated revision after gateway pod restart' secured after
    wait_for 'HTTPRoute reaches the replacement gateway' http_route
    wait_for 'TCPIngress and UDPIngress reach the replacement gateway' stream ingress
    wait_for 'TCPRoute, UDPRoute, and TLSRoute reach the replacement gateway' stream route
    forward "$label-restarted"
    check_status >/dev/null
    stop_forward
    k -n kong logs deploy/kic-controller >"$run/$label-controller.log"
    k -n kong logs "pod/$(gateway_pod)" -c proxy >"$run/$label-gateway.log"
    grep -q 'successfully applied Kong configuration' "$run/$label-controller.log"
    grep -qE '"GET /status HTTP/[^"]+" 200 .*kong-ingress-controller/3.5.15' "$run/$label-gateway.log"
    grep -qE '"POST /config[^"]* HTTP/[^"]+" (201|304) .*Go-http-client' "$run/$label-gateway.log"
    if grep -Ei 'failed (posting new config to /config|to (reload declarative configuration|parse flat entity errors|apply Kong configuration))' "$run/$label-controller.log"; then
        return 1
    fi
    k -n kong rollout restart deploy/kic-controller
    k -n kong rollout status deploy/kic-controller --timeout=150s
    wait_for 'Ingress reaches the gateway after KIC restarts' secured after
    wait_for 'HTTPRoute reaches the gateway after KIC restarts' http_route
    k -n kong logs deploy/kic-controller >"$run/$label-controller-restarted.log"
    echo "$label passed"
}

replica_hashes() {
    local image=$1 phase=$2
    local pods pod hash
    local -a ready
    pods=$(gateway_pods) || return 1
    mapfile -t ready <<<"$pods"
    [[ -n "$pods" && ${#ready[@]} == "$replicas" ]] || return 1
    for pod in "${ready[@]}"; do
        local pod_image
        pod_image=$(k -n kong get "pod/$pod" -o jsonpath='{.spec.containers[?(@.name=="proxy")].image}') || return 1
        [[ "$pod_image" == "$image" ]] || return 1
        forward "$label-$phase-$pod" "$pod" >&2 || { stop_forward; return 1; }
        hash=$(check_status) || { stop_forward; return 1; }
        stop_forward
        printf '%s\t%s\t%s\n' "$pod" "$pod_image" "$hash"
    done >"$run/$label-$phase-hashes.tsv"
    [[ $(cut -f3 "$run/$label-$phase-hashes.tsv" | sort -u | wc -l) == 1 ]]
}

stop_traffic() {
    if [[ -n ${traffic_pid:-} ]]; then
        local pid=$traffic_pid
        traffic_pid=
        kill "$pid" 2>/dev/null || true
        wait "$pid"
    fi
}

check_rollout() {
    local label=$1 image=$2 replacement=$3
    local replicas=2
    install_gateway "$image" "$replicas"
    k -n kong rollout status deploy/kic-controller --timeout=150s
    k -n kong rollout status deploy/kic-gateway --timeout=150s
    wait_for 'All replicas have the same active configuration before rollout' replica_hashes "$image" before
    wait_for 'Updated Ingress on the scaled deployment' secured after

    local traffic="$run/$label-rollout-traffic.tsv"
    python3 tools/kic/rollout-traffic.py "$node_ip" >"$traffic" &
    traffic_pid=$!
    wait_for 'Rollout traffic is running' awk -F '\t' '$2 == "ok" {found=1} END {exit !found}' "$traffic"
    local first
    first=$(wc -l <"$traffic")
    install_gateway "$replacement" "$replicas"
    k -n kong rollout status deploy/kic-gateway --timeout=150s
    local last
    last=$(wc -l <"$traffic")
    wait_for 'Every replacement replica has the same active configuration' replica_hashes "$replacement" after
    [[ $(cut -f3 "$run/$label-before-hashes.tsv" | sort -u) == \
       "$(cut -f3 "$run/$label-after-hashes.tsv" | sort -u)" ]]
    while IFS=$'\t' read -r pod _; do
        wait_for "Previous gateway pod $pod has terminated" pod_deleted "$pod"
    done <"$run/$label-before-hashes.tsv"
    wait_for 'Ingress reaches the replacement replicas' secured after
    wait_for 'Gateway API stream routes reach the replacement replicas' stream route
    stop_traffic
    awk -F '\t' -v first="$first" -v last="$last" '
        $2 != "ok" {failed++}
        NR > first && NR <= last {during++}
        END {
            printf "%d samples, %d during rollout, %d failures\n", NR, during, failed
            if (during < 10) exit 1
        }
    ' "$traffic" | tee "$run/$label-rollout-summary.txt"
}

make_certificate() {
    local name=$1 host=$2
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$host" \
        -addext "subjectAltName=DNS:$host" -keyout "$run/$name.key" \
        -out "$run/$name.crt" 2>"$run/$name-openssl.log"
}

main() {
    case $(uname -m) in
        x86_64) arch=amd64 ;;
        aarch64) arch=arm64 ;;
        *) echo "Unsupported architecture" >&2; return 1 ;;
    esac
    mkdir -p target
    run=$(mktemp -d "$root/target/kic.XXXXXX")
    bins="$root/target/kic-bin"
    cluster="kyorux-${run##*/}"
    cluster=${cluster//./-}
    cluster=${cluster,,}
    node="$cluster-control-plane"
    export KUBECONFIG="$run/kubeconfig"
    export HELM_CACHE_HOME="$run/helm-cache" HELM_CONFIG_HOME="$run/helm-config" HELM_DATA_HOME="$run/helm-data"
    local docker_path
    docker_path=$(command -v docker)
    # kind does not expose a cpuset option. Apply it when Docker launches the
    # node so kubelet and every container inside it inherit the same CPUs.
    mkdir "$run/bin"
    cat >"$run/bin/docker" <<'SH'
#!/bin/sh
if [ "$1" = run ]; then
    shift
    exec "$KIC_DOCKER" run --cpuset-cpus "$KIC_CPUS" "$@"
fi
exec "$KIC_DOCKER" "$@"
SH
    chmod +x "$run/bin/docker"
    export KIC_DOCKER="$docker_path" KIC_CPUS="$cpus"
    export PATH="$run/bin:$PATH" KIND_EXPERIMENTAL_PROVIDER=docker
    cleanup() {
        local status=$?
        stop_forward
        stop_traffic || true
        if ((status != 0)); then
            k get pods -A >&2 || true
            k -n kong logs deploy/kic-controller --tail=80 >&2 || true
            k -n kong logs deploy/kic-gateway -c proxy --tail=80 >&2 || true
        fi
        if [[ ${KIC_KEEP_CLUSTER:-0} != 1 && -x "$bins/kind" ]]; then
            "$bins/kind" delete cluster --name "$cluster" || true
        fi
        echo "KIC artifacts are in $run"
    }
    trap cleanup EXIT
    prepare "$arch"
    docker image inspect "$oracle" >/dev/null
    docker pull "$controller"
    docker pull "$echo_image"
    "$bins/kind" create cluster --name "$cluster" --image "$node_image" --kubeconfig "$KUBECONFIG" --wait 120s
    [[ $(docker inspect --format '{{.HostConfig.CpusetCpus}}' "$node") == "$cpus" ]]
    node_ip=$(docker inspect --format '{{(index .NetworkSettings.Networks "kind").IPAddress}}' "$node")
    load_image "$oracle"
    load_image "$controller"
    load_image "$echo_image"
    k apply -f "$bins/gateway-api.yaml"
    install_gateway "$oracle"
    k create namespace kic-test
    make_certificate ingress ingress.kic.test
    make_certificate stream stream.kic.test
    k -n kic-test create secret tls ingress-tls --cert="$run/ingress.crt" --key="$run/ingress.key"
    k -n kic-test create secret tls stream-tls --cert="$run/stream.crt" --key="$run/stream.key"
    k -n kic-test apply -f tools/kic/resources.yaml
    check_gateway oracle
    local oracle_rollout="kyorux-kic-$cluster:oracle-rollout"
    docker tag "$oracle" "$oracle_rollout"
    load_image "$oracle_rollout"
    check_rollout oracle "$oracle" "$oracle_rollout"

    OPENSSL_DIR=$(taskset -c "$cpus" ci/build-native.sh)
    export OPENSSL_DIR OPENSSL_STATIC=1 OPENSSL_NO_VENDOR=1
    export PKG_CONFIG_PATH="$OPENSSL_DIR/lib/pkgconfig" LIBPCRE2_8_STATIC=1
    taskset -c "$cpus" cargo build --locked -p kyorux -p kyorux-compat
    mkdir "$run/image"
    strip -o "$run/image/kyorux" target/debug/kyorux
    local rust_image="kyorux-kic-$cluster:rust"
    docker build -f docker/Dockerfile -t "$rust_image" "$run/image"
    load_image "$rust_image"
    check_rollout migration "$oracle_rollout" "$rust_image"
    install_gateway "$rust_image"
    k -n kong rollout status deploy/kic-controller --timeout=150s
    k -n kic-test apply -f tools/kic/resources.yaml
    check_gateway rust
    local rust_rollout="kyorux-kic-$cluster:rust-rollout"
    docker tag "$rust_image" "$rust_rollout"
    load_image "$rust_rollout"
    check_rollout rust "$rust_image" "$rust_rollout"
    local oracle_failures rollout_failures rollout
    oracle_failures=$(awk -F '\t' '$2 != "ok" {n++} END {print n+0}' "$run/oracle-rollout-traffic.tsv")
    for rollout in migration rust; do
        rollout_failures=$(awk -F '\t' '$2 != "ok" {n++} END {print n+0}' "$run/$rollout-rollout-traffic.tsv")
        if (( rollout_failures > oracle_failures )); then
            echo "$rollout rollout had $rollout_failures failed requests versus $oracle_failures for Kyorux" >&2
            return 1
        fi
    done
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    main "$@"
fi
