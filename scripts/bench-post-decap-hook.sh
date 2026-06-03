#!/usr/bin/env bash
# Benchmark post-decap hook overhead with the same iperf3 workload:
#   1. raw TCP baseline
#   2. TNG egress netfilter without hook
#   3. TNG egress netfilter with Unix-socket post_decap_hook
#
# Usage:
#   TNG_BIN=target/release/tng scripts/bench-post-decap-hook.sh
#
# Dependencies: ip, iptables, iperf3, python3
set -euo pipefail

TNG_BIN="${TNG_BIN:-$(cd "$(dirname "$0")/.." && pwd)/target/release/tng}"
IPERF_DURATION="${IPERF_DURATION:-10}"
IPERF_ROUNDS="${IPERF_ROUNDS:-3}"
IPERF_STREAMS="${IPERF_STREAMS:-1,8}"
TNG_MULTIPLEX="${TNG_MULTIPLEX:-false}"

CLIENT_NS="tng_hook_bench_client"
SERVER_NS="tng_hook_bench_server"
VETH_C="vhb_c"
VETH_S="vhb_s"
IP_C="10.201.1.1"
IP_S="10.201.1.2"
IPERF_PORT=5201
TNG_EGRESS_LISTEN=40000
TNG_INGRESS_LISTEN=50000
HOOK_SOCK="/tmp/tng-post-decap-hook-bench.sock"
BENCH_TMP=""

log() { echo -e "\033[1;34m[$(date +%T)]\033[0m $*"; }
fail() { echo -e "\033[1;31m  x\033[0m $*" >&2; }
c_ns() { ip netns exec "$1" "${@:2}"; }

cleanup() {
    kill_variant_processes
    ip netns exec "$SERVER_NS" pkill -f "iperf3 -s -D -p $IPERF_PORT" 2>/dev/null || true
    ip netns del "$CLIENT_NS" 2>/dev/null || true
    ip netns del "$SERVER_NS" 2>/dev/null || true
    rm -rf "$BENCH_TMP" 2>/dev/null || true
    rm -f "$HOOK_SOCK" 2>/dev/null || true
}

kill_variant_processes() {
    ip netns exec "$CLIENT_NS" pkill -f "tng launch --config-file /tmp/tng-hook-bench" 2>/dev/null || true
    ip netns exec "$SERVER_NS" pkill -f "tng launch --config-file /tmp/tng-hook-bench" 2>/dev/null || true
    ip netns exec "$SERVER_NS" pkill -f "post-decap-hook-bench.py" 2>/dev/null || true
    sleep 0.5
}

run_iperf_one() {
    local streams="$1"
    local json_output
    json_output=$(ip netns exec "$CLIENT_NS" iperf3 -c "$IP_S" -p "$IPERF_PORT" -t "$IPERF_DURATION" -P "$streams" -J 2>/dev/null)
echo "$json_output" | python3 -c '
import json, sys
d = json.load(sys.stdin)
print("%.2f" % (d["end"]["sum_sent"]["bits_per_second"] / 1e9))
'
}

run_iperf_median() {
    local label="$1"
    local streams="$2"
    local -a results=()
    for round in $(seq 1 "$IPERF_ROUNDS"); do
        local value
        value=$(run_iperf_one "$streams") || {
            fail "$label round $round failed"
            return 1
        }
        results+=("$value")
        echo "  $label round $round: ${value} Gbps" >&2
    done
    printf '%s\n' "${results[@]}" | sort -g | python3 -c '
import sys
vals = [float(line.strip()) for line in sys.stdin if line.strip()]
n = len(vals)
print(f"{vals[n // 2] if n % 2 else (vals[n // 2 - 1] + vals[n // 2]) / 2:.2f}")
'
}

start_tng_pair() {
    local egress_config="$1"
    c_ns "$SERVER_NS" "$TNG_BIN" launch --config-file "$egress_config" >/tmp/tng-hook-bench-egress.log 2>&1 &
    c_ns "$CLIENT_NS" "$TNG_BIN" launch --config-file /tmp/tng-hook-bench/ingress.json >/tmp/tng-hook-bench-ingress.log 2>&1 &
    sleep 2
}

if [ "$(id -u)" -ne 0 ]; then
    echo "Error: must run as root" >&2
    exit 1
fi
for cmd in ip iptables iperf3 python3; do
    command -v "$cmd" >/dev/null || {
        echo "Error: $cmd not found" >&2
        exit 1
    }
done
if [ ! -x "$TNG_BIN" ]; then
    echo "Error: TNG binary not found at $TNG_BIN. Build with: cargo build --release -p tng" >&2
    exit 1
fi

BENCH_TMP=$(mktemp -d /tmp/tng-hook-bench.XXXXXX)
trap cleanup EXIT

ip netns del "$CLIENT_NS" 2>/dev/null || true
ip netns del "$SERVER_NS" 2>/dev/null || true
ip netns add "$CLIENT_NS"
ip netns add "$SERVER_NS"
ip link del "$VETH_C" 2>/dev/null || true
ip link add "$VETH_C" type veth peer name "$VETH_S"
ip link set "$VETH_C" netns "$CLIENT_NS"
ip link set "$VETH_S" netns "$SERVER_NS"
c_ns "$CLIENT_NS" ip addr add "${IP_C}/24" dev "$VETH_C"
c_ns "$SERVER_NS" ip addr add "${IP_S}/24" dev "$VETH_S"
c_ns "$CLIENT_NS" ip link set lo up
c_ns "$SERVER_NS" ip link set lo up
c_ns "$CLIENT_NS" ip link set "$VETH_C" up
c_ns "$SERVER_NS" ip link set "$VETH_S" up
c_ns "$CLIENT_NS" ping -c 1 -W 1 "$IP_S" >/dev/null

mkdir -p "$BENCH_TMP/client" "$BENCH_TMP/server"
cat > "$BENCH_TMP/client/ingress.json" <<EOF
{
  "add_ingress": [
    {
      "netfilter": {
        "capture_dst": [{"host": "$IP_S", "port": $IPERF_PORT}],
        "listen_port": $TNG_INGRESS_LISTEN
      },
      "rats_tls": {"multiplex": $TNG_MULTIPLEX},
      "no_ra": true
    }
  ]
}
EOF

cat > "$BENCH_TMP/server/egress-no-hook.json" <<EOF
{
  "add_egress": [
    {
      "netfilter": {
        "capture_dst": [{"port": $IPERF_PORT}],
        "capture_local_traffic": false,
        "listen_port": $TNG_EGRESS_LISTEN
      },
      "rats_tls": {"multiplex": $TNG_MULTIPLEX},
      "no_ra": true
    }
  ]
}
EOF

cat > "$BENCH_TMP/server/egress-hook.json" <<EOF
{
  "add_egress": [
    {
      "netfilter": {
        "capture_dst": [{"port": $IPERF_PORT}],
        "capture_local_traffic": false,
        "listen_port": $TNG_EGRESS_LISTEN
      },
      "post_decap_hook": {
        "match": {"ports": [$IPERF_PORT]},
        "endpoint": {"type": "unix", "path": "$HOOK_SOCK"},
        "fail_mode": "closed"
      },
      "rats_tls": {"multiplex": $TNG_MULTIPLEX},
      "no_ra": true
    }
  ]
}
EOF

cat > "$BENCH_TMP/server/post-decap-hook-bench.py" <<'PY'
import os, socket, sys, threading

sock_path = sys.argv[1]
try:
    os.unlink(sock_path)
except FileNotFoundError:
    pass

listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
listener.bind(sock_path)
listener.listen(128)

def parse_headers(head):
    lines = head.decode().split("\r\n")
    if lines[0] != "CONNECT /cai/post-decap HTTP/1.1":
        raise RuntimeError(lines[0])
    out = {}
    for line in lines[1:]:
        if not line:
            continue
        k, v = line.split(":", 1)
        out[k.strip().lower()] = v.strip()
    return out

def copy_until_eof(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                return
            dst.sendall(data)
    except OSError:
        return

def relay(a, b):
    left = threading.Thread(target=copy_until_eof, args=(a, b))
    right = threading.Thread(target=copy_until_eof, args=(b, a))
    left.start()
    right.start()
    left.join()
    right.join()

def handle(client):
    upstream = None
    try:
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = client.recv(4096)
            if not chunk:
                raise RuntimeError("closed before headers")
            buf += chunk
        head, rest = buf.split(b"\r\n\r\n", 1)
        headers = parse_headers(head)
        upstream = socket.create_connection((headers["x-tng-dst-host"], int(headers["x-tng-dst-port"])))
        client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        if rest:
            upstream.sendall(rest)
        relay(client, upstream)
    finally:
        client.close()
        if upstream is not None:
            upstream.close()

while True:
    client, _ = listener.accept()
    threading.Thread(target=handle, args=(client,), daemon=True).start()
PY

c_ns "$SERVER_NS" mkdir -p /tmp/tng-hook-bench
c_ns "$CLIENT_NS" mkdir -p /tmp/tng-hook-bench
c_ns "$SERVER_NS" cp "$BENCH_TMP/server/egress-no-hook.json" /tmp/tng-hook-bench/egress-no-hook.json
c_ns "$SERVER_NS" cp "$BENCH_TMP/server/egress-hook.json" /tmp/tng-hook-bench/egress-hook.json
c_ns "$SERVER_NS" cp "$BENCH_TMP/server/post-decap-hook-bench.py" /tmp/tng-hook-bench/post-decap-hook-bench.py
c_ns "$CLIENT_NS" cp "$BENCH_TMP/client/ingress.json" /tmp/tng-hook-bench/ingress.json

c_ns "$SERVER_NS" iperf3 -s -D -p "$IPERF_PORT"
sleep 0.5

IFS=',' read -ra STREAM_COUNTS <<< "$IPERF_STREAMS"
printf '\n%-10s %-12s %-12s %-12s\n' "streams" "raw_gbps" "tng_gbps" "hook_gbps"
for streams in "${STREAM_COUNTS[@]}"; do
    log "streams=$streams raw TCP"
    raw=$(run_iperf_median "raw" "$streams")

    log "streams=$streams TNG no-hook"
    kill_variant_processes
    start_tng_pair /tmp/tng-hook-bench/egress-no-hook.json
    no_hook=$(run_iperf_median "tng-no-hook" "$streams")

    log "streams=$streams TNG hook"
    kill_variant_processes
    c_ns "$SERVER_NS" python3 /tmp/tng-hook-bench/post-decap-hook-bench.py "$HOOK_SOCK" >/tmp/tng-hook-bench-hook.log 2>&1 &
    sleep 0.5
    start_tng_pair /tmp/tng-hook-bench/egress-hook.json
    hook=$(run_iperf_median "tng-hook" "$streams")

    printf '%-10s %-12s %-12s %-12s\n' "$streams" "$raw" "$no_hook" "$hook"
done

kill_variant_processes
c_ns "$SERVER_NS" pkill iperf3 2>/dev/null || true
