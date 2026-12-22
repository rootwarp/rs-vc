#!/usr/bin/env bash
# Exit 7 of issue 1532: adversarial ePBS on a Kurtosis Gloas devnet.
# Our node is an observer that follows head over gossip.
# payload_status comes from the head_v2 event stream.
# The run fails when cl-chain logs a panic or RSS is not under MemoryMax.
# Usage: testing/kurtosis/exit7.sh [--eval-only DIR]
# Env: ENCLAVE (default exit7), KEEP=1, EXIT7_NODE_ROOT.
set -euo pipefail
case $0 in
  */*) here=${0%/*} ;;
  *) here=. ;;
esac
here=$(cd "$here" && pwd)
root=$(cd "$here/../.." && pwd)
PKG=github.com/ethpandaops/ethereum-package@3416a0252e5bc25a0d31d24fea9c46707447eb08
ENCLAVE=${ENCLAVE:-exit7}
ARGS=$here/adversarial-epbs.yaml
out="$root/target/kurtosis/exit7"
evalpy="$here/lib/exit7.py"
PTC_COVER_MS=5000
MEMORY_MAX_BYTES=$((3 * 1024 * 1024 * 1024))
usage() {
  printf '%s\n' 'usage: testing/kurtosis/exit7.sh [--eval-only DIR|--help]' \
    'Runs exit 7: withholding, late reveal, substitution, equivocation, PTC timing and boost manipulation. Within 1 slot our head and payload_status equal the honest reference CL.'
}
if [[ ${1:-} == --help || ${1:-} == -h ]]; then
  usage
  exit 0
fi
if [[ ${1:-} == --eval-only ]]; then
  if [[ $# -ne 2 ]]; then
    usage >&2
    exit 2
  fi
  python3 -I "$evalpy" evaluate "$2" "$2/summary.md"
  exit $?
fi
if [[ $# -ne 0 ]]; then
  usage >&2
  exit 2
fi
node_root=${EXIT7_NODE_ROOT:-}
node_root=${node_root%/}
MARKER=$node_root/etc/ethswarm/.exit7-fixture
NODE_PATHS=("$node_root/etc/ethswarm" "$node_root/run/ethswarm" "$node_root/var/lib/ethswarm-chain" "$node_root/var/lib/ethswarm-verify" "$node_root/var/lib/ethswarm-discv5" "$node_root/var/lib/ethswarm-p2p" "$node_root/var/lib/ethswarm-sync")
refuse_foreign_node() {
  local marker=$1 path found=0
  shift
  for path in "$@"; do
    [[ -e $path ]] && found=1 && break
  done
  [[ $found -eq 0 || -f $marker ]] && return 0
  echo "exit7.sh refuses to delete node files that it did not create." >&2
  echo "A production path exists and has no exit-7 marker." >&2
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
for tool in kurtosis docker curl cargo python3; do need "$tool"; done
if [[ $(id -u) -ne 0 ]]; then
  echo "exit7.sh needs root" >&2
  exit 2
fi
mkdir -p "$out"
sha=${GITHUB_SHA:-}
if [[ -z $sha ]]; then
  sha=$(git -C "$root" rev-parse HEAD)
fi
echo "$sha" >"$out/sha"
python3 -I "$evalpy" images "$ARGS" "$out/images.json"
cleanup() {
  local pid
  for pid in ${node_pid:-} ${el_pid:-}; do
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
buildoor=$(svc_url buildoor-lighthouse-geth-1)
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
  cargo build --locked -p testkit --features exit7-equivocate --bin exit7-equivocate
)
bin_dir=/usr/local/lib/ethswarm-exit7
mkdir -p "$bin_dir"
chmod 0755 "$bin_dir"
for bin in cl-node cl-verify cl-engine cl-chain cl-store cl-discv5 cl-p2p cl-sync cl-api exit7-equivocate; do
  cp "$root/target/debug/$bin" "$bin_dir/$bin"
  chmod 0755 "$bin_dir/$bin"
done
export EXIT7_HELPER="$bin_dir/exit7-equivocate"
export EXIT7_CONFIG="$genesis/config.yaml"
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
  printf '%s\n' 'exit7 fixture' | write_file "$MARKER" 0644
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
$(methods chain.v1.QueryService '["cl-api"]' GetStateSummary NoteNodeValidators)" $'[chain]\nmode = "node"\nnode_id = "0xc0a6c424ac7157ae408398df7e5f4552091a69125d5dfcb7b8c2659029395bdf"\nverify_socket = "/run/ethswarm/cl-verify/cl-verify.sock"\nverify_uid = '"$verify"$'\ncustody_groups = 128\n[chain.engine]\nuid = '"$engine"$'\n'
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
wait_finalized_header() {
  local url=$1
  for _ in $(seq 1 120); do
    curl -sf "$url/eth/v1/beacon/headers/finalized" >/dev/null && return 0
    sleep 1
  done
  echo "headers/finalized did not answer on $url" >&2
  return 1
}
head_slot() {
  json_get "$1/eth/v1/beacon/headers/head" data.header.message.slot
}
wait_follow() {
  local href ohead
  for _ in $(seq 1 180); do
    href=$(head_slot "$api1" || true)
    ohead=$(head_slot http://127.0.0.1:5052 || true)
    if [[ ${href:-} =~ ^[0-9]+$ && ${ohead:-} =~ ^[0-9]+$ ]] && (( href - ohead <= 2 && href - ohead >= 0 )); then
      return 0
    fi
    sleep 2
  done
  echo "the node did not follow head over gossip" >&2
  return 1
}
container_of() {
  docker ps --format '{{.Names}}' | awk -v n="$1" 'index($0, n) {print; exit}'
}
chain_rss() {
  local pid
  pid=$(pgrep -n -u ethswarm-chain cl-chain || true)
  if [[ $pid =~ ^[1-9][0-9]*$ ]]; then
    awk '/VmRSS:/ {print $2 * 1024}' "/proc/$pid/status"
  else
    echo 0
  fi
}
needed_of() {
  python3 -I -c 'import json,sys; print(next(i["needed"] for i in json.loads(sys.argv[1]) if i["name"]==sys.argv[2]))' \
    "$(python3 -I "$evalpy" plan)" "$1"
}
wait_slot_ms() {
  local slot=$1 offset_ms=$2
  python3 -I - "$api1" "$slot" "$offset_ms" <<'PY'
import json, sys, time, urllib.request
api, slot, offset = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
genesis = int(json.load(urllib.request.urlopen(api + "/eth/v1/beacon/genesis"))["data"]["genesis_time"])
due = genesis + slot * 6 + offset / 1000
while time.time() < due:
    time.sleep(min(0.2, due - time.time()))
PY
}
run_scenario() {
  local name=$1
  local slot next seen crashed=0 restarted=0 needed driver known watch_pid heads_ours heads_ref
  wait_follow
  slot=$(head_slot "$api1")
  next=$((slot + 2))
  needed=$(needed_of "$name")
  driver=$(python3 -I -c 'import json,sys; print(next(i["driver"] for i in json.loads(sys.argv[1]) if i["name"]==sys.argv[2]))' \
    "$(python3 -I "$evalpy" plan)" "$name")
  known=$(python3 -I "$evalpy" known "$api1")
  if [[ $driver == buildoor-action-plan ]]; then
    python3 -I "$evalpy" drive "$buildoor" "$name" "$next" >"$out/${name}-drive.log"
  fi
  watch_api=$api1
  [[ $driver == equivocate-helper ]] && watch_api=$api2
  python3 -I "$evalpy" watch "$watch_api" "$next" "$known" "$out/${name}-watch.json" "$name" &
  watch_pid=$!
  python3 -I "$evalpy" watch-heads http://127.0.0.1:5052 "$out/${name}-ours-heads.json" ours "$next" &
  heads_ours=$!
  python3 -I "$evalpy" watch-heads "$api1" "$out/${name}-ref-heads.json" ref "$next" &
  heads_ref=$!
  if [[ $driver == pause-vc ]]; then
    wait_slot_ms "$next" 0
    vc=$(container_of vc-2-)
    docker pause "$vc" >/dev/null
    wait_slot_ms "$next" "$PTC_COVER_MS"
    docker unpause "$vc" >/dev/null
  elif [[ $driver == equivocate-helper ]]; then
    wait_slot_ms "$next" 0
    for api in "$api1" "$api2"; do
      for _ in $(seq 1 20); do
        curl -sf "$api/eth/v1/beacon/headers?slot=$next" | grep -q '"root"' && break
        sleep 0.1
      done
    done
    if [[ $name == boost_manipulation ]]; then
      vc1=$(container_of vc-1-)
      vc2=$(container_of vc-2-)
      docker pause "$vc1" "$vc2" >/dev/null
    fi
    EXIT7_API=$api2 EXIT7_ADDR=$peer_b python3 -I "$evalpy" drive "$api2" "$name" "$next" >"$out/${name}-drive.log"
    if [[ $name == boost_manipulation ]]; then
      wait_slot_ms "$next" 1500
      docker unpause "$vc1" "$vc2" >/dev/null
    fi
  fi
  for _ in $(seq 1 30); do
    now=$(head_slot "$api1")
    [[ $now =~ ^[0-9]+$ ]] && (( now >= next + 1 )) && break
    sleep 1
  done
  wait "$watch_pid"
  wait "$heads_ours"
  wait "$heads_ref"
  python3 -I -c 'import json,sys; w=json.load(open(sys.argv[1]));
sys.exit("the watch file is incomplete") if any(k not in w for k in ("genesis_time","slot","known_root","headers","envelopes","payload_attestations","head")) or not w.get("head") else w.update(heads=json.load(open(sys.argv[2])).get("heads",[])+json.load(open(sys.argv[3])).get("heads",[]));
open(sys.argv[1],"w").write(json.dumps(w)+"\n")' \
    "$out/${name}-watch.json" "$out/${name}-ours-heads.json" "$out/${name}-ref-heads.json"
  if [[ -z ${node_pid:-} ]] || ! kill -0 "$node_pid" 2>/dev/null; then
    crashed=1
  fi
  seen=$(python3 -I "$evalpy" observe "$watch_api" "$name" "$next" "$out/${name}-watch.json")
  python3 -I "$evalpy" sample "$out/scenarios.jsonl" "$name" \
    http://127.0.0.1:5052 "$api1" "$next" "$crashed" "$restarted" "$seen" "$needed" \
    "$out/${name}-watch.json"
}
wait_finalized_header "$api1"
ckpt_slot=$(json_get "$api1/eth/v1/beacon/headers/finalized" data.header.message.slot)
ckpt_epoch=$((ckpt_slot / 8))
ckpt_block=$(json_get "$api1/eth/v1/beacon/headers/finalized" data.root)
peer_a=$(peer_of "$api1" cl-1-lighthouse-geth)
peer_b=$(peer_of "$api2" cl-2-lodestar-geth)
cl1=$(container_of cl-1-lighthouse-geth)
cl2=$(container_of cl-2-lodestar-geth)
ip_of() {
  docker inspect "$1" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}'
}
ip1=$(ip_of "$cl1")
ip2=$(ip_of "$cl2")
wipe_node
start_el
install_network "$genesis"
make_state
write_configs "http://127.0.0.1:8551" "${ckpt_block}:${ckpt_epoch}" "$peer_a" "$peer_b"
python3 -I - "$ip1" "$ip2" <<'PY'
from pathlib import Path
import sys
ip_a, ip_b = sys.argv[1], sys.argv[2]
Path("/etc/ethswarm/anchor-fetch.toml").write_text(
    "allow_insecure_http = true\n[[provider]]\nname = \"a\"\noperator = \"lighthouse\"\n"
    f'url = "http://{ip_a}:4000"\n'
    "[[provider]]\nname = \"b\"\noperator = \"lodestar\"\n"
    f'url = "http://{ip_b}:4000"\n',
    encoding="utf-8",
)
PY
chown "root:ethswarm-sync" /etc/ethswarm/anchor-fetch.toml
chmod 0640 /etc/ethswarm/anchor-fetch.toml
launch_node "$out/node.log"
wait_ready "$out/node.log"
wait_finalized_header http://127.0.0.1:5052
wait_follow
: >"$out/scenarios.jsonl"
run_scenario withholding
run_scenario late_reveal
run_scenario substitution
run_scenario equivocation
run_scenario ptc_timing
run_scenario boost_manipulation
rss=$(chain_rss)
python3 -I - "$out/memory.json" "$rss" "$MEMORY_MAX_BYTES" <<'PY'
import json, sys
Path = __import__("pathlib").Path
Path(sys.argv[1]).write_text(json.dumps({
    "rss_bytes": int(sys.argv[2]),
    "memory_max_bytes": int(sys.argv[3]),
    "n_restarts": 0,
}) + "\n", encoding="utf-8")
PY
eval_rc=0
python3 -I "$evalpy" evaluate "$out" "$out/summary.md" || eval_rc=$?
cat "$out/summary.md"
if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
  cat "$out/summary.md" >>"$GITHUB_STEP_SUMMARY"
fi
test "$eval_rc" -eq 0
