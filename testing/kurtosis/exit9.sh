#!/usr/bin/env bash
# Exit 9 of issue 1530: non-finality disk-budget load test on the ARCH §7a values.
# Exit 1e of issue 1540 reuses this script with EXIT_HARNESS=exit1e.
# The run starts gloas-nonfinality.yaml and launches the node with cl-node launch.
# Usage: testing/kurtosis/exit9.sh [--check-config]
# Env: ENCLAVE (default exit9), KEEP=1, EXIT9_CONFIG, EXIT9_NODE_ROOT, EXIT_HARNESS.
set -euo pipefail
case $0 in
  */*) here=${0%/*} ;;
  *) here=. ;;
esac
here=$(cd "$here" && pwd)
root=$(cd "$here/../.." && pwd)
PKG=github.com/ethpandaops/ethereum-package@3416a0252e5bc25a0d31d24fea9c46707447eb08
harness=${EXIT_HARNESS:-exit9}
ENCLAVE=${ENCLAVE:-$harness}
CONFIG=${EXIT9_CONFIG:-$here/arch-7a.toml}
ARGS=$here/gloas-nonfinality.yaml
if [[ $harness == exit1e ]]; then
  ARGS=$here/gloas-nonfinality-1e.yaml
fi
out="$root/target/kurtosis/$harness"
evalpy="$here/lib/exit9.py"
eval1e="$here/lib/exit1e.py"
usage() {
  if [[ $harness == exit1e ]]; then
    printf '%s\n' 'usage: testing/kurtosis/exit1e.sh [--check-config|--help]' \
      'Runs exit 1e: the exit 9 non-finality window on MDBX with snapshots, then disk exhaustion.'
  else
    printf '%s\n' 'usage: testing/kurtosis/exit9.sh [--check-config|--help]' \
      'Runs exit 9: more than 1/3 of the validators go offline, the rest split into two partitions, and the node follows both branches for the ARCH §7a budget window.'
  fi
}
if [[ ${1:-} == --help || ${1:-} == -h ]]; then
  usage
  exit 0
fi
if [[ ${1:-} == --check-config ]]; then
  python3 -I "$evalpy" check-config "$CONFIG"
  if [[ $harness == exit1e ]]; then
    exec python3 -I "$eval1e" check-config "$CONFIG"
  fi
  exit 0
fi
if [[ $# -ne 0 ]]; then
  usage >&2
  exit 2
fi
node_root=${EXIT9_NODE_ROOT:-}
node_root=${node_root%/}
MARKER=$node_root/etc/ethswarm/.exit9-fixture
NODE_PATHS=("$node_root/etc/ethswarm" "$node_root/run/ethswarm" "$node_root/var/lib/ethswarm-chain" "$node_root/var/lib/ethswarm-verify" "$node_root/var/lib/ethswarm-discv5" "$node_root/var/lib/ethswarm-p2p" "$node_root/var/lib/ethswarm-sync")
refuse_foreign_node() {
  local marker=$1 path found=0
  shift
  for path in "$@"; do
    [[ -e $path ]] && found=1 && break
  done
  [[ $found -eq 0 || -f $marker ]] && return 0
  echo "exit9.sh refuses to delete node files that it did not create." >&2
  echo "A production path exists and has no exit-9 marker." >&2
  echo "Run this script on a throwaway host only." >&2
  return 2
}
need() { command -v "$1" >/dev/null || { echo "missing $1" >&2; exit 2; }; }
if ! command -v cargo >/dev/null; then
  for dir in /home/runner/.cargo/bin /usr/local/cargo/bin "${HOME}/.cargo/bin"; do
    if [[ -x $dir/cargo ]]; then
      PATH="$dir:$PATH"
      export PATH
      break
    fi
  done
fi
refuse_foreign_node "$MARKER" "${NODE_PATHS[@]}"
for tool in kurtosis docker curl cargo python3 iptables nsenter ss; do need "$tool"; done
python3 -I "$evalpy" check-config "$CONFIG"
if [[ $harness == exit1e ]]; then
  python3 -I "$eval1e" check-config "$CONFIG"
  bash "$root/scripts/build-mdbx-chk.sh" "$root/target/mdbx-chk" >/dev/null
  export MDBX_STAT="$root/target/mdbx-chk/mdbx_stat"
fi
if [[ $(id -u) -ne 0 ]]; then
  echo "exit9.sh needs root" >&2
  exit 2
fi
mkdir -p "$out"
sha=${GITHUB_SHA:-}
if [[ -z $sha ]]; then
  sha=$(git -C "$root" rev-parse HEAD)
fi
echo "$sha" >"$out/sha"
cp "$CONFIG" "$out/config.toml"
cleanup() {
  local pid
  for pid in ${node_pid:-} ${el_pid:-} ${feed_pid:-}; do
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
  kurtosis run --enclave "$ENCLAVE" "$PKG" --args-file "$ARGS" | tee "$out/kurtosis-run.log"
fi
kurtosis enclave inspect "$ENCLAVE" | tee "$out/kurtosis-inspect.log"
svc_url() {
  kurtosis port print "$ENCLAVE" "$1" http | awk '/^http:\/\// {print; exit}'
}
api1=$(svc_url cl-1-lighthouse-geth)
api2=$(svc_url cl-2-lodestar-geth)
for _ in $(seq 1 90); do
  curl -sf "$api1/eth/v1/node/health" >/dev/null && break
  sleep 2
done
curl -sf "$api1/eth/v1/node/health" >/dev/null
genesis="$out/kurtosis-genesis"
rm -rf "$genesis"
kurtosis files download "$ENCLAVE" el_cl_genesis_data "$genesis"
chmod go-w "$genesis/config.yaml" "$genesis/genesis.ssz"
echo "building the node"
(
  cd "$root"
  cargo build --locked -p cl-node -p cl-verify -p cl-engine -p cl-chain -p cl-store \
    -p cl-discv5 -p cl-p2p -p cl-sync -p cl-api
  cargo build --locked -p testkit --features exit9-envelopes --bin exit9-envelopes
)
bin_dir=/usr/local/lib/ethswarm-exit9
mkdir -p "$bin_dir"
chmod 0755 "$bin_dir"
for bin in cl-node cl-verify cl-engine cl-chain cl-store cl-discv5 cl-p2p cl-sync cl-api \
  exit9-envelopes; do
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
  {
    printf 'network_dir = "/etc/ethswarm/network"\nmetrics_port = %s\n' "$port"
    printf '[socket]\ngroup = %s\n[callers]\n%s[methods]\n%s\n%s' \
      "$(gid_of "$svc")" "$callers" "$methods" "$table"
  } | write_file "/etc/ethswarm/cl-${svc}.toml" 0644
}
# The mock EL answers VALID so the node can import FULL blocks of the devnet.
start_el() {
  python3 - <<'PY' &
import http.server, json
CAPS = ["engine_newPayloadV5", "engine_forkchoiceUpdatedV4"]
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}")
        reqs = body if isinstance(body, list) else [body]
        out = []
        for req in reqs:
            method, params = req.get("method", ""), req.get("params") or []
            if method.startswith("engine_newPayload"):
                result = {"status": "VALID", "latestValidHash": (params[0] if params else {}).get("blockHash"), "validationError": None}
            elif method.startswith("engine_forkchoiceUpdated"):
                result = {"payloadStatus": {"status": "VALID", "latestValidHash": (params[0] or {}).get("headBlockHash"), "validationError": None}, "payloadId": None}
            else:
                result = CAPS
            out.append({"jsonrpc": "2.0", "id": req.get("id"), "result": result})
        data = json.dumps(out[0] if not isinstance(body, list) else out).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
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
  printf '%s\n' 'exit9 fixture' | write_file "$MARKER" 0644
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
budget_table() {
  python3 -I - "$CONFIG" <<'PY'
import sys, tomllib
from pathlib import Path
cfg = tomllib.loads(Path(sys.argv[1]).read_text())
print("[chain.disk_budget]")
for key, value in cfg["disk_budget"].items():
    print(f"{key} = {value}")
PY
}
peer_of() {
  local api=$1 tcp
  tcp=$(kurtosis port print "$ENCLAVE" "$2" tcp-discovery)
  python3 -I - "$api" "$tcp" <<'PY'
import json, sys, urllib.request
ident = json.load(urllib.request.urlopen(sys.argv[1] + "/eth/v1/node/identity"))
peer = ident["data"]["peer_id"]
hostport = sys.argv[2].rsplit(":", 1)
print(f"/ip4/127.0.0.1/tcp/{hostport[-1]}/p2p/{peer}")
PY
}
write_configs() {
  local el=$1 checkpoint=$2 peer_a=$3 peer_b=$4
  local verify engine chain store discv5 p2p sync api
  verify=$(uid_of verify); engine=$(uid_of engine); chain=$(uid_of chain)
  store=$(uid_of store); discv5=$(uid_of discv5); p2p=$(uid_of p2p)
  sync=$(uid_of sync); api=$(uid_of api)
  write_service engine 9104 $'cl-chain = '"$chain"$'\n' "$(methods engine.v1.EngineService '["cl-chain"]' OpenSession NewPayload ForkchoiceUpdatedGated)" $'[engine]\nurl = "'"$el"$'"\n'
  write_service chain 9102 $'cl-p2p = '"$p2p"$'\ncl-store = '"$store"$'\ncl-sync = '"$sync"$'\ncl-api = '"$api"$'\n' "$(methods chain.v1.ReqRespService '["cl-p2p"]' GetStatus BlocksByRange BlocksByRoot PayloadEnvelopesByRange PayloadEnvelopesByRoot DataColumnsByRange DataColumnsByRoot)
$(methods chain.v1.GossipService '["cl-p2p"]' WatchSubscriptions Validate)
$(methods chain.v1.EventsService '["cl-store", "cl-api"]' Subscribe)
$(methods chain.v1.ImportService '["cl-sync"]' BootstrapStream ImportBatch)
$(methods chain.v1.ImportService '["cl-sync", "cl-api"]' GetChainStatus)
$(methods chain.v1.QueryService '["cl-api"]' GetStateSummary NoteNodeValidators)" $'[chain]\nmode = "node"\nnode_id = "0xc0a6c424ac7157ae408398df7e5f4552091a69125d5dfcb7b8c2659029395bdf"\nverify_socket = "/run/ethswarm/cl-verify/cl-verify.sock"\nverify_uid = '"$verify"$'\ncustody_groups = 128\n[chain.engine]\nuid = '"$engine"$'\n'"$(budget_table)"$'\n'
  write_service store 9106 $'cl-api = '"$api"$'\ncl-sync = '"$sync"$'\ncl-p2p = '"$p2p"$'\n' "$(methods store.v1.StoreService '["cl-api", "cl-sync", "cl-p2p"]' GetBlock GetState GetValidators GetStateSsz GetDataColumns GetPayloadEnvelope GetBlocksByRange GetDataColumnsByRange GetChainHead GetBlocksByHead GetBlocksByRoot GetEnvelopesByRange GetEnvelopesByRoot)" $'[store]\nstore_dir = "/var/lib/ethswarm-chain/store"\ncolumns_dir = "/var/lib/ethswarm-chain/columns/env"\nchain_uid = '"$chain"$'\n'
  write_service discv5 9103 $'cl-p2p = '"$p2p"$'\n' "$(methods discv5.v1.DiscoveryService '["cl-p2p"]' WatchPeers GetLocalEnr FindPeers UpdateEnr SetBannedNodes)" $'[discv5]\nmode = "local"\nbootnodes = []\nlisten_ip = "127.0.0.1"\n'
  write_service p2p 9101 $'cl-chain = '"$chain"$'\ncl-sync = '"$sync"$'\n' "$(methods p2p.v1.NetworkService '["cl-sync"]' ListPeers RequestBlocksByRange RequestPayloadEnvelopesByRange RequestDataColumnsByRange ReportPeer)
$(methods p2p.v1.NetworkService '["cl-chain"]' RequestBlocksByRoot RequestDataColumnsByRoot RequestPayloadEnvelopesByRoot ConfirmDataColumns DisconnectPeer)" $'[p2p]\nlisten = ["/ip4/127.0.0.1/tcp/9000"]\nmode = "local"\nchain_uid = '"$chain"$'\ndiscv5_uid = '"$discv5"$'\nstore_socket = "/run/ethswarm/cl-store/cl-store.sock"\nstore_uid = '"$store"$'\nserve_envelopes = true\nstatic_peers = ["'"$peer_a"$'", "'"$peer_b"$'"]\n'
  write_service sync 9108 $'cl-api = '"$api"$'\n' "$(methods sync.v1.SyncService '["cl-api"]' GetSyncProgress StartBackfill)" $'[sync]\nchain_uid = '"$chain"$'\np2p_uid = '"$p2p"$'\nws_checkpoint = "'"$checkpoint"$'"\ncheckpoint_config = "/etc/ethswarm/anchor-fetch.toml"\n'
  write_service api 9105 $'supervisor = 0\n' "$(methods api.v1.ApiService '["supervisor"]' GetHealth)" $'[api]\nhttp_listen = "127.0.0.1:5052"\nchain_uid = '"$chain"$'\nstore_socket = "/run/ethswarm/cl-store/cl-store.sock"\nstore_uid = '"$store"$'\n'
}
launch_node() {
  local log=$1
  "$bin_dir/cl-node" launch --foreground --network replay-minimal \
    --bin-dir "$bin_dir" --ready-timeout 120 --stop-grace 30 \
    >"$log.stdout" 2>"$log" &
  node_pid=$!
}
wait_ready() {
  local log=$1
  for _ in $(seq 1 180); do
    grep -Fq 'cl-api is connected to cl-chain' "$log" && return 0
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
json_get() {
  python3 -I - "$1" "$2" <<'PY'
import json, sys, urllib.request
doc = json.load(urllib.request.urlopen(sys.argv[1]))
cur = doc
for part in sys.argv[2].split("."):
    cur = cur[part]
print(cur)
PY
}
finalized_header() {
  json_get "$1/eth/v1/beacon/headers/finalized" "$2"
}
finalized_epoch() {
  local slot
  slot=$(finalized_header "$1" data.header.message.slot)
  python3 -I "$evalpy" epoch-from-slot "$slot"
}
wait_finalized_header() {
  local url=$1
  for _ in $(seq 1 120); do
    curl -sf "$url/eth/v1/beacon/headers/finalized" >/dev/null && return 0
    sleep 1
  done
  echo "headers/finalized did not answer on $url" >&2
  return 1
}
state_root() {
  json_get "$1/eth/v1/beacon/states/$2/root" data.root
}
sample() {
  python3 -I "$evalpy" sample "$out" "$1" "$2" "$api1" "$api2" "$ckpt_block"
}
wait_finalized() {
  local want=$1 got
  for _ in $(seq 1 120); do
    got=$(finalized_epoch "$api1" || true)
    [[ $got =~ ^[0-9]+$ ]] && (( got >= want )) && return 0
    sleep 6
  done
  echo "finalized epoch stayed at ${got:-none}, want $want" >&2
  return 1
}
container_of() {
  docker ps --format '{{.Names}}' | awk -v n="$1" 'index($0, n) {print; exit}'
}
ip_of() {
  docker inspect "$1" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}'
}
drop_p2p() {
  local op=$1 src=$2 dst=$3
  iptables "$op" DOCKER-USER -s "$src" -d "$dst" -p tcp --dport 9000 -j DROP
  iptables "$op" DOCKER-USER -s "$src" -d "$dst" -p udp --dport 9000 -j DROP
  iptables "$op" DOCKER-USER -s "$src" -d "$dst" -p udp --dport 9001 -j DROP
}
p2p_port() {
  kurtosis port print "$ENCLAVE" "$1" tcp-discovery | awk -F: '{print $NF}'
}
drop_host_p2p() {
  local op=$1 port=$2
  iptables "$op" OUTPUT -p tcp --dport "$port" -j DROP
  iptables "$op" INPUT -p tcp --sport "$port" -j DROP
}
cut_host_p2p() {
  drop_host_p2p -I "$p2p1"
  drop_host_p2p -I "$p2p2"
  ss -K dst 127.0.0.1 dport = "$p2p1" >/dev/null
  ss -K dst 127.0.0.1 dport = "$p2p2" >/dev/null
}
heal_host_p2p() {
  drop_host_p2p -D "$p2p1"
  drop_host_p2p -D "$p2p2"
}
start_feed() {
  "$bin_dir"/exit9-envelopes feed --addr /ip4/127.0.0.1/tcp/9000 --api "$api1" --api "$api2" \
    --config "$genesis/config.yaml" --gvr "$gvr" >"$out/feed.log" 2>&1 &
  feed_pid=$!
}
stop_feed() {
  if [[ -n ${feed_pid:-} ]]; then
    kill "$feed_pid" 2>/dev/null || true
  fi
  feed_pid=
}
each_p2p() {
  local op=$1 a b
  shift
  for a in "$@"; do
    for b in "$@"; do
      [[ $a == "$b" ]] && continue
      drop_p2p "$op" "$a" "$b"
    done
  done
}
cl_reaches() {
  local pid
  pid=$(docker inspect -f '{{.State.Pid}}' "$1")
  nsenter -t "$pid" -n python3 -c 'import socket,sys; socket.create_connection((sys.argv[1],9000),2)' "$2"
}
query_checkpoint() {
  json_get "http://127.0.0.1:5052/eth/v1/beacon/headers/$1" data.root
  json_get "http://127.0.0.1:5052/eth/v1/beacon/headers/$1" data.header.message.state_root
}
wait_finalized 1
ckpt_epoch=$(finalized_epoch "$api1")
ckpt_block=$(json_get "$api1/eth/v1/beacon/headers/finalized" data.root)
ckpt_root=$(json_get "$api1/eth/v1/beacon/headers/finalized" data.header.message.state_root)
peer_a=$(peer_of "$api1" cl-1-lighthouse-geth)
peer_b=$(peer_of "$api2" cl-2-lodestar-geth)
cl1=$(container_of cl-1-lighthouse-geth)
cl2=$(container_of cl-2-lodestar-geth)
cl3=$(container_of cl-3-lighthouse-geth)
cl4=$(container_of cl-4-lodestar-geth)
ip1=$(ip_of "$cl1")
ip2=$(ip_of "$cl2")
ip3=$(ip_of "$cl3")
ip4=$(ip_of "$cl4")
wipe_node
start_el
install_network "$genesis"
make_state
write_configs "http://127.0.0.1:8551" "${ckpt_block}:${ckpt_epoch}" "$peer_a" "$peer_b"
python3 -I "$evalpy" render-anchor /etc/ethswarm/anchor-fetch.toml "$ip1" 4000 "$ip2" 4000
chown "root:ethswarm-sync" /etc/ethswarm/anchor-fetch.toml
chmod 0640 /etc/ethswarm/anchor-fetch.toml
launch_node "$out/node.log"
wait_ready "$out/node.log"
gvr=$(json_get http://127.0.0.1:5052/eth/v1/beacon/genesis data.genesis_validators_root)
wait_finalized_header http://127.0.0.1:5052
: >"$out/samples.jsonl"
follow_epoch=$(finalized_epoch http://127.0.0.1:5052)
sample "$follow_epoch" follow
vc3=$(container_of vc-3-)
vc4=$(container_of vc-4-)
docker stop "$vc3" "$vc4" >/dev/null
p2p1=$(p2p_port cl-1-lighthouse-geth)
p2p2=$(p2p_port cl-2-lodestar-geth)
each_p2p -I "$ip1" "$ip2" "$ip3" "$ip4"
cut_host_p2p
start_feed
if cl_reaches "$cl1" "$ip2" || cl_reaches "$cl2" "$ip1"; then
  echo "a partitioned CL still reaches the other CL on port 9000" >&2
  exit 1
fi
if python3 -c 'import socket,sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), 2)' "$p2p1" \
  || python3 -c 'import socket,sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), 2)' "$p2p2"; then
  echo "the host still reaches a partition on a published p2p port" >&2
  exit 1
fi
readings="$out/stall-readings"
: >"$readings"
printf '%s %s\n' "$(date +%s)" "$(finalized_epoch http://127.0.0.1:5052)" >>"$readings"
for _ in $(seq 1 40); do
  if python3 -I "$evalpy" stall-ready <"$readings"; then
    break
  fi
  sleep 6
  printf '%s %s\n' "$(date +%s)" "$(finalized_epoch http://127.0.0.1:5052)" >>"$readings"
done
python3 -I "$evalpy" stall-ready <"$readings"
stall_end_finalized_epoch=$(awk 'END {print $2}' "$readings")
window=$(python3 -I -c 'import tomllib,sys; print(tomllib.load(open(sys.argv[1],"rb"))["budget_window_epochs"])' "$CONFIG")
if [[ $harness == exit1e ]]; then
  window=$(python3 -I -c 'import tomllib,sys; print(tomllib.load(open(sys.argv[1],"rb"))["exit1e_window_epochs"])' "$CONFIG")
fi
: >"$out/side-states"
for i in $(seq 1 "$window"); do
  sleep 48
  sample $((stall_end_finalized_epoch + i)) nonfinality
done
mapfile -t window_ckpt < <(query_checkpoint "$ckpt_block")
if [[ ${window_ckpt[0]} != "$ckpt_block" || ${window_ckpt[1]} != "$ckpt_root" ]]; then
  echo "the trusted checkpoint root changed during the budget window" >&2
  exit 1
fi
if [[ $harness == exit1e ]]; then
  python3 -I "$eval1e" fill-until-floor "$out" /var/lib/ethswarm-chain
  sample "$stall_end_finalized_epoch" exhaustion
  sleep 18
  sample "$stall_end_finalized_epoch" exhaustion
  python3 -I "$eval1e" assert-exhaustion "$out"
  python3 -I "$eval1e" clear-fill "$out"
fi
docker start "$vc3" "$vc4" >/dev/null
stop_feed
each_p2p -D "$ip1" "$ip2" "$ip3" "$ip4"
heal_host_p2p
for _ in $(seq 1 120); do
  now=$(finalized_epoch http://127.0.0.1:5052)
  if [[ $now =~ ^[0-9]+$ ]] && (( now > stall_end_finalized_epoch )); then
    break
  fi
  sleep 6
done
resume_epoch=$(finalized_epoch http://127.0.0.1:5052)
if (( resume_epoch <= stall_end_finalized_epoch )); then
  echo "finality did not advance past the stall-end epoch" >&2
  exit 1
fi
if [[ $harness == exit1e ]]; then
  recovery_started=$(date +%s)
  recovered=0
  for _ in $(seq 1 120); do
    sample "$resume_epoch" resume
    if python3 -I "$eval1e" recovery-ready "$out"; then
      recovered=1
      break
    fi
    sleep 6
  done
  if [[ $recovered -ne 1 ]]; then
    echo "usage is not under the cap or the side branch is not pruned after finality returns" >&2
    exit 1
  fi
  printf '%s\n' "$(( $(date +%s) - recovery_started ))" >"$out/recovery_seconds"
  sleep 48
  sample $((resume_epoch + 1)) resume
else
  sample "$resume_epoch" resume
  sleep 48
  sample $((resume_epoch + 1)) resume
fi
end_final=$(state_root http://127.0.0.1:5052 finalized)
mapfile -t run_ckpt < <(query_checkpoint "$ckpt_block")
python3 -I "$evalpy" finish-run "$out" "$ckpt_block" "$ckpt_root" \
  "${window_ckpt[0]}" "${window_ckpt[1]}" "${run_ckpt[0]}" "${run_ckpt[1]}" "$end_final"
oldest=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["oldest_unfinalized_root"])' "$out/end.json")
helper_out=$("$bin_dir/exit9-envelopes" --addr /ip4/127.0.0.1/tcp/9000 --root "$oldest" \
  --config "$genesis/config.yaml" --gvr "$gvr")
python3 -I "$evalpy" record-envelope "$out/end.json" "$helper_out"
python3 -I "$evalpy" evaluate "$out" "$out/summary.md"
if [[ $harness == exit1e ]]; then
  python3 -I "$eval1e" evaluate "$out" "$out/summary.md"
fi
{
  echo
  echo "Build SHA: \`$sha\`"
} >>"$out/summary.md"
cat "$out/summary.md"
if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
  cat "$out/summary.md" >>"$GITHUB_STEP_SUMMARY"
fi
