#!/usr/bin/env bash
# Exit 8 of issue 1533: the per-IP cap, the overall inbound cap, and a
# checkpoint state that mismatches the two-provider anchor.
#
# The run starts the unchanged Kurtosis args file gloas-genesis.yaml, launches
# the node with cl-node launch, and writes logs against the build SHA.
#
# Usage: testing/kurtosis/exit8.sh
# Env: ENCLAVE (default exit8), KEEP=1 leaves the enclave running.
set -euo pipefail
case $0 in
  */*) here=${0%/*} ;;
  *) here=. ;;
esac
here=$(cd "$here" && pwd)
root=$(cd "$here/../.." && pwd)
PKG=github.com/ethpandaops/ethereum-package@3416a0252e5bc25a0d31d24fea9c46707447eb08
ENCLAVE=${ENCLAVE:-exit8}
out="$root/target/kurtosis/exit8"
listen_ip=10.87.0.1
listen="/ip4/${listen_ip}/tcp/9000"
per_ip_cap=8
overall_cap=128

usage() {
  cat <<'EOF'
usage: testing/kurtosis/exit8.sh
       testing/kurtosis/exit8.sh --help

Runs the three exit 8 tests on a Kurtosis Gloas enclave:
  1. The 9th inbound connection from one IP is refused. The first 8 stay up.
  2. The inbound connection after the overall cap of 128 is refused.
  3. Two MismatchStateRoot providers make the node refuse the anchor install.
EOF
}

if [[ ${1:-} == --help || ${1:-} == -h ]]; then
  usage
  exit 0
fi
if [[ $# -ne 0 ]]; then
  usage >&2
  exit 2
fi

# wipe_node deletes these paths. The marker says this script created the tree.
# Tests set EXIT8_NODE_ROOT to a temp directory. A real run leaves it empty.
node_root=${EXIT8_NODE_ROOT:-}
node_root=${node_root%/}
MARKER=$node_root/etc/ethswarm/.exit8-fixture
NODE_PATHS=(
  "$node_root/etc/ethswarm"
  "$node_root/run/ethswarm"
  "$node_root/var/lib/ethswarm-chain"
  "$node_root/var/lib/ethswarm-verify"
  "$node_root/var/lib/ethswarm-discv5"
  "$node_root/var/lib/ethswarm-p2p"
  "$node_root/var/lib/ethswarm-sync"
)

# A production path without the marker belongs to a node this script did not create.
refuse_foreign_node() {
  local marker=$1
  shift
  local path found=0
  for path in "$@"; do
    if [[ -e "$path" ]]; then
      found=1
      break
    fi
  done
  if [[ $found -eq 0 || -f "$marker" ]]; then
    return 0
  fi
  echo "exit8.sh refuses to delete node files that it did not create." >&2
  echo "A production path exists and has no exit-8 marker." >&2
  echo "Run this script on a throwaway host only." >&2
  return 2
}

# Tests source this file and call refuse_foreign_node. They do not start a run.
if [[ ${EXIT8_LIB_ONLY:-} == 1 ]]; then
  if [[ ${BASH_SOURCE[0]} != "$0" ]]; then
    return 0
  fi
  exit 0
fi

need() {
  command -v "$1" >/dev/null || {
    echo "missing $1" >&2
    exit 2
  }
}

# sudo can drop cargo from PATH. Look in the runner and the local rustup dirs.
if ! command -v cargo >/dev/null; then
  for dir in /home/runner/.cargo/bin /usr/local/cargo/bin "${HOME}/.cargo/bin"; do
    if [[ -x $dir/cargo ]]; then
      PATH="$dir:$PATH"
      export PATH
      break
    fi
  done
fi
if [[ -z ${CARGO_HOME:-} && -d /home/runner/.cargo ]]; then
  export CARGO_HOME=/home/runner/.cargo
fi
if [[ -z ${RUSTUP_HOME:-} && -d /home/runner/.rustup ]]; then
  export RUSTUP_HOME=/home/runner/.rustup
fi

# Exit before the first wipe when a production path is not this script's tree.
refuse_foreign_node "$MARKER" "${NODE_PATHS[@]}"

need kurtosis
need docker
need curl
need cargo
need python3
need ip

if [[ $(id -u) -ne 0 ]]; then
  echo "exit8.sh needs root" >&2
  exit 2
fi

mkdir -p "$out"
sha=${GITHUB_SHA:-}
if [[ -z $sha ]]; then
  sha=$(git -C "$root" rev-parse HEAD)
fi
echo "$sha" >"$out/sha"

cleanup() {
  local pid
  for pid in ${node_pid:-} ${el_pid:-} ${prov_a:-} ${prov_b:-} ${hold_pids:-}; do
    if [[ -n ${pid:-} ]]; then
      kill "$pid" 2>/dev/null || true
    fi
  done
  if [[ ${KEEP:-0} != 1 ]]; then
    kurtosis enclave rm -f "$ENCLAVE" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

if ! kurtosis enclave ls | awk '$2 == "'"$ENCLAVE"'" {found=1} END {exit !found}'; then
  kurtosis run --enclave "$ENCLAVE" "$PKG" --args-file "$here/gloas-genesis.yaml" \
    | tee "$out/kurtosis-run.log"
fi
kurtosis enclave inspect "$ENCLAVE" | tee "$out/kurtosis-inspect.log"
api=$(kurtosis port print "$ENCLAVE" cl-1-lighthouse-geth http | awk '/^http:\/\// {print; exit}')
for _ in $(seq 1 90); do
  curl -sf "$api/eth/v1/node/health" >/dev/null && break
  sleep 2
done
curl -sf "$api/eth/v1/node/health" >/dev/null

genesis="$out/kurtosis-genesis"
rm -rf "$genesis"
kurtosis files download "$ENCLAVE" el_cl_genesis_data "$genesis"
chmod go-w "$genesis/config.yaml" "$genesis/genesis.ssz"

echo "building the node and the fixture binaries"
(
  cd "$root"
  cargo build --locked -p cl-node -p cl-verify -p cl-engine -p cl-chain -p cl-store \
    -p cl-discv5 -p cl-p2p -p cl-sync -p cl-api
  cargo build --locked -p testkit --features checkpoint-server,exit8-dial \
    --bin checkpoint-server --bin exit8-dial
)
# Children drop to unit users. Those users must be able to execute the binaries.
# The Actions workspace can sit under a directory that those users cannot enter.
bin_dir=/usr/local/lib/ethswarm-exit8
mkdir -p "$bin_dir"
chmod 0755 "$bin_dir"
for bin in cl-node cl-verify cl-engine cl-chain cl-store cl-discv5 cl-p2p cl-sync cl-api \
  checkpoint-server exit8-dial; do
  cp "$root/target/debug/$bin" "$bin_dir/$bin"
  chmod 0755 "$bin_dir/$bin"
done

ensure_users() {
  getent group ethswarm-chain-store >/dev/null || groupadd --system ethswarm-chain-store
  local user
  for user in verify engine chain store discv5 p2p sync api; do
    if ! id "ethswarm-$user" >/dev/null 2>&1; then
      useradd --no-create-home --user-group --shell /usr/sbin/nologin "ethswarm-$user"
    fi
  done
  usermod -aG ethswarm-chain-store ethswarm-chain || true
  usermod -aG ethswarm-chain-store ethswarm-store || true
}
ensure_users

uid_of() { id -u "ethswarm-$1"; }
gid_of() { id -g "ethswarm-$1"; }
chain_store_gid() { getent group ethswarm-chain-store | awk -F: '{print $3}'; }

write_file() {
  local path=$1 mode=$2
  cat >"$path"
  chown root:root "$path"
  chmod "$mode" "$path"
}

methods() {
  local service=$1 callers=$2
  shift 2
  local method
  for method in "$@"; do
    printf '"/ethswarm.%s/%s" = %s\n' "$service" "$method" "$callers"
  done
}

write_service() {
  local svc=$1 port=$2 callers=$3 methods=$4 table=$5
  # Command substitution drops the last newline of methods. Put it back so the
  # next TOML table starts on its own line.
  {
    printf 'network_dir = "/etc/ethswarm/network"\nmetrics_port = %s\n' "$port"
    printf '[socket]\ngroup = %s\n[callers]\n%s[methods]\n%s\n%s' \
      "$(gid_of "$svc")" "$callers" "$methods" "$table"
  } | write_file "/etc/ethswarm/cl-${svc}.toml" 0644
}

start_el() {
  python3 - <<'PY' &
import http.server, json
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n) or b"{}")
        reqs = body if isinstance(body, list) else [body]
        out = []
        for req in reqs:
            out.append({"jsonrpc": "2.0", "id": req.get("id"),
                        "result": ["engine_newPayloadV5", "engine_forkchoiceUpdatedV4"]})
        data = json.dumps(out[0] if not isinstance(body, list) else out).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def log_message(self, *_args):
        return
http.server.HTTPServer(("127.0.0.1", 8551), H).serve_forever()
PY
  el_pid=$!
}

wipe_node() {
  if [[ -n ${node_pid:-} ]]; then
    kill "$node_pid" 2>/dev/null || true
    wait "$node_pid" 2>/dev/null || true
    node_pid=
  fi
  refuse_foreign_node "$MARKER" "${NODE_PATHS[@]}"
  rm -rf "${NODE_PATHS[@]}"
}

install_network() {
  local src=$1
  mkdir -p /etc/ethswarm/network /etc/ethswarm/credentials
  chmod 0755 /etc/ethswarm /etc/ethswarm/network
  chmod 0700 /etc/ethswarm/credentials
  printf '%s\n' 'exit8 fixture' | write_file "$MARKER" 0644
  cp "$src/config.yaml" /etc/ethswarm/network/config.yaml
  cp "$src/genesis.ssz" /etc/ethswarm/network/genesis.ssz
  chmod 0644 /etc/ethswarm/network/config.yaml /etc/ethswarm/network/genesis.ssz
  cp "$root/crates/bn/crypto-kzg/data/trusted_setup_4096.json" \
    /etc/ethswarm/trusted_setup_4096.json
  cp "$root/crates/bn/cl-p2p/gossip-topics.toml" /etc/ethswarm/gossip-topics.toml
  chmod 0644 /etc/ethswarm/trusted_setup_4096.json /etc/ethswarm/gossip-topics.toml
  printf '%s' "$(python3 -c 'print("11"*32)')" | write_file /etc/ethswarm/credentials/jwt 0600
  python3 -c 'import os; open("/etc/ethswarm/credentials/nodekey","wb").write(bytes(31)+b"\x01")'
  chmod 0600 /etc/ethswarm/credentials/nodekey
}

make_state() {
  local chain store
  chain=$(uid_of chain)
  store=$(chain_store_gid)
  # cl-chain creates columns/env. A root-owned env makes MDBX fail.
  mkdir -p /var/lib/ethswarm-chain/store /var/lib/ethswarm-chain/columns
  chown "$chain:$(gid_of chain)" /var/lib/ethswarm-chain
  chmod 0710 /var/lib/ethswarm-chain
  chown "$chain:$store" /var/lib/ethswarm-chain/store
  chmod 0700 /var/lib/ethswarm-chain/store
  chown "$chain:$store" /var/lib/ethswarm-chain/columns
  chmod 0710 /var/lib/ethswarm-chain/columns
  local svc
  for svc in verify discv5 p2p sync; do
    mkdir -p "/var/lib/ethswarm-$svc"
    chown "$(uid_of "$svc"):$(gid_of "$svc")" "/var/lib/ethswarm-$svc"
    chmod 0700 "/var/lib/ethswarm-$svc"
  done
}

write_configs() {
  local el=$1 checkpoint=${2:-}
  local verify engine chain store discv5 p2p sync api
  verify=$(uid_of verify); engine=$(uid_of engine); chain=$(uid_of chain)
  store=$(uid_of store); discv5=$(uid_of discv5); p2p=$(uid_of p2p)
  sync=$(uid_of sync); api=$(uid_of api)
  write_service engine 9104 "cl-chain = $chain
" "$(methods engine.v1.EngineService '["cl-chain"]' OpenSession NewPayload ForkchoiceUpdatedGated)" \
    "[engine]
url = \"$el\"
"
  write_service chain 9102 "cl-p2p = $p2p
cl-store = $store
cl-sync = $sync
cl-api = $api
" "$(methods chain.v1.ReqRespService '["cl-p2p"]' GetStatus BlocksByRange BlocksByRoot PayloadEnvelopesByRange PayloadEnvelopesByRoot DataColumnsByRange DataColumnsByRoot)
$(methods chain.v1.GossipService '["cl-p2p"]' WatchSubscriptions Validate)
$(methods chain.v1.EventsService '["cl-store", "cl-api"]' Subscribe)
$(methods chain.v1.ImportService '["cl-sync"]' BootstrapStream ImportBatch)
$(methods chain.v1.ImportService '["cl-sync", "cl-api"]' GetChainStatus)
$(methods chain.v1.QueryService '["cl-api"]' GetStateSummary NoteNodeValidators)" \
    "[chain]
mode = \"node\"
node_id = \"0xc0a6c424ac7157ae408398df7e5f4552091a69125d5dfcb7b8c2659029395bdf\"
verify_socket = \"/run/ethswarm/cl-verify/cl-verify.sock\"
verify_uid = $verify
[chain.engine]
uid = $engine
"
  write_service store 9106 "cl-api = $api
cl-sync = $sync
cl-p2p = $p2p
" "$(methods store.v1.StoreService '["cl-api", "cl-sync", "cl-p2p"]' GetBlock GetState GetValidators GetStateSsz GetDataColumns GetPayloadEnvelope GetBlocksByRange GetDataColumnsByRange GetChainHead GetBlocksByHead GetBlocksByRoot GetEnvelopesByRange GetEnvelopesByRoot)" \
    "[store]
store_dir = \"/var/lib/ethswarm-chain/store\"
columns_dir = \"/var/lib/ethswarm-chain/columns/env\"
chain_uid = $chain
"
  write_service discv5 9103 "cl-p2p = $p2p
" "$(methods discv5.v1.DiscoveryService '["cl-p2p"]' WatchPeers GetLocalEnr FindPeers UpdateEnr SetBannedNodes)" \
    "[discv5]
mode = \"local\"
bootnodes = []
listen_ip = \"127.0.0.1\"
"
  write_service p2p 9101 "cl-chain = $chain
cl-sync = $sync
" "$(methods p2p.v1.NetworkService '["cl-sync"]' ListPeers RequestBlocksByRange RequestPayloadEnvelopesByRange RequestDataColumnsByRange ReportPeer)
$(methods p2p.v1.NetworkService '["cl-chain"]' RequestBlocksByRoot RequestDataColumnsByRoot RequestPayloadEnvelopesByRoot ConfirmDataColumns DisconnectPeer)" \
    "[p2p]
listen = [\"$listen\"]
mode = \"local\"
chain_uid = $chain
discv5_uid = $discv5
store_socket = \"/run/ethswarm/cl-store/cl-store.sock\"
store_uid = $store
serve_envelopes = true
"
  local sync_table="[sync]
chain_uid = $chain
p2p_uid = $p2p
"
  if [[ -n $checkpoint ]]; then
    sync_table+="ws_checkpoint = \"$checkpoint\"
checkpoint_config = \"/etc/ethswarm/anchor-fetch.toml\"
"
  fi
  write_service sync 9108 "cl-api = $api
" "$(methods sync.v1.SyncService '["cl-api"]' GetSyncProgress StartBackfill)" "$sync_table"
  write_service api 9105 "supervisor = 0
" "$(methods api.v1.ApiService '["supervisor"]' GetHealth)" \
    "[api]
http_listen = \"127.0.0.1:5052\"
chain_uid = $chain
store_socket = \"/run/ethswarm/cl-store/cl-store.sock\"
store_uid = $store
"
}

launch_node() {
  local log=$1
  "$bin_dir/cl-node" launch --foreground --network replay-minimal \
    --bin-dir "$bin_dir" --ready-timeout 120 --stop-grace 30 \
    >"$log.stdout" 2>"$log" &
  node_pid=$!
}

wait_genesis() {
  local cfg=$1 t now left
  t=$(awk '/^MIN_GENESIS_TIME:/ {print $2; exit}' "$cfg")
  if [[ ! $t =~ ^[0-9]+$ ]]; then
    echo "MIN_GENESIS_TIME is missing in $cfg" >&2
    return 1
  fi
  now=$(date +%s)
  if (( now < t )); then
    left=$((t - now + 1))
    echo "waiting ${left} s for genesis"
    sleep "$left"
  fi
}

wait_ready() {
  local log=$1
  for _ in $(seq 1 180); do
    if grep -Fq 'cl-api is connected to cl-chain' "$log"; then
      return 0
    fi
    if [[ -n ${node_pid:-} ]] && ! kill -0 "$node_pid" 2>/dev/null; then
      echo "cl-node exited before ready" >&2
      cat "$log" >&2
      return 1
    fi
    sleep 1
  done
  echo "cl-node did not become ready" >&2
  cat "$log" >&2
  return 1
}

inbound() {
  curl -sf http://127.0.0.1:9101/metrics \
    | awk '/^p2p_peers\{direction="inbound",transport="tcp"\}/ {print $2; exit}'
}

wait_inbound() {
  local want=$1
  local got
  for _ in $(seq 1 60); do
    got=$(inbound || true)
    if [[ $got == "$want" ]]; then
      return 0
    fi
    sleep 1
  done
  echo "inbound peers stayed at ${got:-none}, want $want" >&2
  return 1
}

add_ip() {
  ip addr add "$1/32" dev lo 2>/dev/null || true
}

hold_pids=
dial_hold() {
  local source=$1 count=$2 log=$3
  "$bin_dir/exit8-dial" --listen "$listen" --source "$source" --count "$count" --hold \
    >"$log" 2>"$log.err" &
  hold_pids="$hold_pids $!"
}

stop_holds() {
  local pid
  for pid in $hold_pids; do
    kill "$pid" 2>/dev/null || true
  done
  hold_pids=
}

pass=0
fail=0
record() {
  local name=$1 ok=$2
  if [[ $ok == 1 ]]; then
    echo "PASS $name" | tee -a "$out/results"
    pass=$((pass + 1))
  else
    echo "FAIL $name" | tee -a "$out/results"
    fail=$((fail + 1))
  fi
}

# --- caps on the Kurtosis network ---
add_ip "$listen_ip"
wipe_node
start_el
el=http://127.0.0.1:8551
install_network "$genesis"
make_state
write_configs "$el"
wait_genesis /etc/ethswarm/network/config.yaml
launch_node "$out/caps-node.log"
wait_ready "$out/caps-node.log"

dial_hold 127.0.0.1 "$per_ip_cap" "$out/per-ip-hold.log"
wait_inbound "$per_ip_cap"
before=$(inbound)
"$bin_dir/exit8-dial" --listen "$listen" --source 127.0.0.1 --count 1 \
  >"$out/per-ip-extra.log" 2>"$out/per-ip-extra.log.err" || true
after=$(inbound)
if grep -Fq 'established=0 refused=1' "$out/per-ip-extra.log" && [[ $before == "$per_ip_cap" && $after == "$per_ip_cap" ]]; then
  record per_ip_cap 1
else
  record per_ip_cap 0
  cat "$out/per-ip-extra.log" "$out/per-ip-extra.log.err" >&2 || true
fi
stop_holds
wait_inbound 0

# 16 source IPs, 2 per /24, 8 connections each: 128. The subnet cap is 16.
n=0
s=0
while [[ $n -lt 16 ]]; do
  a="10.88.${s}.1"
  b="10.88.${s}.2"
  add_ip "$a"
  add_ip "$b"
  dial_hold "$a" "$per_ip_cap" "$out/overall-${n}.log"
  wait_inbound $(( (n + 1) * per_ip_cap ))
  n=$((n + 1))
  dial_hold "$b" "$per_ip_cap" "$out/overall-${n}.log"
  wait_inbound $(( (n + 1) * per_ip_cap ))
  n=$((n + 1))
  s=$((s + 1))
done
wait_inbound "$overall_cap"
add_ip 10.88.8.1
"$bin_dir/exit8-dial" --listen "$listen" --source 10.88.8.1 --count 1 \
  >"$out/overall-extra.log" 2>"$out/overall-extra.log.err" || true
after=$(inbound)
if grep -Fq 'established=0 refused=1' "$out/overall-extra.log" && [[ $after == "$overall_cap" ]]; then
  record overall_cap 1
else
  record overall_cap 0
  cat "$out/overall-extra.log" "$out/overall-extra.log.err" >&2 || true
fi
stop_holds
wipe_node

# --- mismatch on the fixture network ---
replay="$out/replay-network"
mkdir -p "$replay"
cp "$root/testing/replay/config.yaml" "$replay/config.yaml"
# The export config leaves out the values that the node compiles in. cl-chain
# refuses a start without them.
cat >>"$replay/config.yaml" <<'EOF'
MIN_VALIDATOR_WITHDRAWABILITY_DELAY: 256
SHARD_COMMITTEE_PERIOD: 64
INACTIVITY_SCORE_BIAS: 4
INACTIVITY_SCORE_RECOVERY_RATE: 16
EJECTION_BALANCE: 16000000000
MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA: 64000000000
CHURN_LIMIT_QUOTIENT_GLOAS: 16
CONSOLIDATION_CHURN_LIMIT_QUOTIENT: 32
MAX_PER_EPOCH_ACTIVATION_CHURN_LIMIT_GLOAS: 128000000000
MIN_BUILDER_WITHDRAWABILITY_DELAY: 2
MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS: 1000000000000
DEPOSIT_CHAIN_ID: 1
DEPOSIT_CONTRACT_ADDRESS: 0x0000000000000000000000000000000000000000
EOF
cp "$root/testing/replay/minimal-gloas/genesis_state.ssz" "$replay/genesis.ssz"
chmod 0644 "$replay/config.yaml" "$replay/genesis.ssz"

"$bin_dir/checkpoint-server" --mode mismatch-state-root --ip 127.0.0.1 \
  >"$out/provider-a.log" 2>"$out/provider-a.err" &
prov_a=$!
"$bin_dir/checkpoint-server" --mode mismatch-state-root --ip ::1 \
  >"$out/provider-b.log" 2>"$out/provider-b.err" &
prov_b=$!
for _ in $(seq 1 50); do
  [[ -s $out/provider-a.log && -s $out/provider-b.log ]] && break
  sleep 0.2
done
url_a=$(awk -F= '/^url=/{print $2}' "$out/provider-a.log")
url_b=$(awk -F= '/^url=/{print $2}' "$out/provider-b.log")
ws=$(awk -F= '/^ws_checkpoint=/{print $2}' "$out/provider-a.log")

install_network "$replay"
make_state
write_configs "$el" "$ws"
{
  echo 'allow_insecure_http = true'
  echo '[[provider]]'
  echo 'name = "a"'
  echo 'operator = "operator-a"'
  echo "url = \"$url_a\""
  echo '[[provider]]'
  echo 'name = "b"'
  echo 'operator = "operator-b"'
  echo "url = \"$url_b\""
} > /etc/ethswarm/anchor-fetch.toml
chown "root:ethswarm-sync" /etc/ethswarm/anchor-fetch.toml
chmod 0640 /etc/ethswarm/anchor-fetch.toml

launch_node "$out/mismatch-node.log"
wait_ready "$out/mismatch-node.log"
ok=0
for _ in $(seq 1 60); do
  if grep -Eq 'state_root_mismatch|provider_mismatch' "$out/mismatch-node.log" \
    && [[ ! -f /var/lib/ethswarm-sync/anchor/anchor.json ]]; then
    ok=1
    break
  fi
  sleep 1
done
record anchor_mismatch "$ok"
# The service directory is private. The artifact upload runs as the runner,
# so the copy must be readable.
if [[ -d /var/lib/ethswarm-sync ]]; then
  mkdir -p "$out/sync-state"
  cp -a /var/lib/ethswarm-sync/. "$out/sync-state/"
  chmod -R a+rX "$out/sync-state"
fi

{
  echo "# Exit 8"
  echo
  echo "Build SHA: \`$sha\`"
  echo
  echo "| Case | Result |"
  echo "|---|---|"
  awk '{print "| "$2" | "$1" |"}' "$out/results"
  echo
  echo "Kurtosis args: \`testing/kurtosis/gloas-genesis.yaml\` (size unchanged)."
} >"$out/summary.md"
cat "$out/summary.md"
if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
  cat "$out/summary.md" >>"$GITHUB_STEP_SUMMARY"
fi

[[ $fail -eq 0 && $pass -eq 3 ]]
