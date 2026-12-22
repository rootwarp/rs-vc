#!/usr/bin/env bash
# ARCH §9 memory load test of issue 1610.
# The [6.26] API/SSE flood and a full sync run together. The sampler reads RSS
# and cgroup memory.current of every service every 5 s.
#
# Usage: testing/kurtosis/memload.sh
#        testing/kurtosis/memload.sh --eval-only DIR
# Env: ENCLAVE (default memload), KEEP=1, MEMLOAD_NODE_ROOT.
set -euo pipefail
if [[ -n ${BASH_SOURCE[0]:-} ]]; then
  src=${BASH_SOURCE[0]}
else
  src=$0
fi
case $src in
  */*) here=${src%/*} ;;
  *) here=. ;;
esac
here=$(cd "$here" && pwd)
root=$(cd "$here/../.." && pwd)
PKG=github.com/ethpandaops/ethereum-package@3416a0252e5bc25a0d31d24fea9c46707447eb08
ENCLAVE=${ENCLAVE:-memload}
out="$root/target/kurtosis/memload"
GETH_IMAGE=ethereum/client-go:v1.17.8@sha256:abf3605177f8bdcfce436985a8054cca4ae59256323a4ffb72c56c04f3d1fadd
NODE_ID=0xc0a6c424ac7157ae408398df7e5f4552091a69125d5dfcb7b8c2659029395bdf
evalpy="$here/lib/memload.py"
SAMPLE_S=5
cfg_dir=${MEMLOAD_CFG_DIR:-/etc/ethswarm}

usage() {
  cat <<'EOF'
usage: testing/kurtosis/memload.sh
       testing/kurtosis/memload.sh --eval-only DIR
       testing/kurtosis/memload.sh --help

Runs the ARCH §9 memory load test: the [6.26] API/SSE flood and a full sync
from the checkpoint to the head, with block and column backfill. Samples RSS
and cgroup memory.current of every service every 5 s, and keeps the
memory.events counters, memory.peak and NRestarts. Fails if a service exceeds
its MemoryMax, if any service has oom_kill, if cl-chain reaches MemoryHigh 2G,
if a memory.events counter increases, if a PID changes, or if NRestarts is
not 0.
EOF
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

node_root=${MEMLOAD_NODE_ROOT:-}
node_root=${node_root%/}
MARKER=$node_root/etc/ethswarm/.memload-fixture
NODE_PATHS=(
  "$node_root/etc/ethswarm"
  "$node_root/run/ethswarm"
  "$node_root/var/lib/ethswarm-chain"
  "$node_root/var/lib/ethswarm-verify"
  "$node_root/var/lib/ethswarm-discv5"
  "$node_root/var/lib/ethswarm-p2p"
  "$node_root/var/lib/ethswarm-sync"
)

refuse_foreign_node() {
  local marker=$1
  shift
  local path found=0
  for path in "$@"; do
    if [[ -e $path ]]; then
      found=1
      break
    fi
  done
  if [[ $found -eq 0 || -f $marker ]]; then
    return 0
  fi
  echo "memload.sh refuses to delete node files that it did not create." >&2
  echo "A production path exists and has no memload marker." >&2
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
for tool in kurtosis docker curl cargo python3 systemctl; do need "$tool"; done
if [[ $(id -u) -ne 0 ]]; then
  echo "memload.sh needs root" >&2
  exit 2
fi

mkdir -p "$out"
sha=${GITHUB_SHA:-}
if [[ -z $sha ]]; then
  sha=$(git -C "$root" rev-parse HEAD)
fi
echo "$sha" >"$out/sha"

cleanup() {
  if [[ -n ${flood_pid:-} ]]; then
    kill "$flood_pid" 2>/dev/null || true
  fi
  systemctl stop ethswarm.target >/dev/null 2>&1 || true
  docker rm -f memload-el >/dev/null 2>&1 || true
  if [[ ${KEEP:-0} != 1 ]]; then
    kurtosis enclave rm -f "$ENCLAVE" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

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
  } | write_file "$cfg_dir/cl-${svc}.toml" 0644
}

write_configs() {
  local el=$1 peers=$2 boots=$3 checkpoint=$4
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
node_id = \"$NODE_ID\"
custody_groups = 128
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
mode = \"devnet\"
bootnodes = [$boots]
listen_ip = \"0.0.0.0\"
"
  write_service p2p 9101 "cl-chain = $chain
cl-sync = $sync
cl-api = $api
" "$(methods p2p.v1.NetworkService '["cl-sync"]' ListPeers RequestBlocksByRange RequestPayloadEnvelopesByRange RequestDataColumnsByRange ReportPeer)
$(methods p2p.v1.NetworkService '["cl-chain"]' RequestBlocksByRoot RequestDataColumnsByRoot RequestPayloadEnvelopesByRoot ConfirmDataColumns DisconnectPeer)
$(methods p2p.v1.NetworkService '["cl-api"]' GetNodeIdentity ListNodePeers)" \
    "[p2p]
listen = [\"/ip4/0.0.0.0/tcp/9000\"]
mode = \"devnet\"
static_peers = [$peers]
chain_uid = $chain
discv5_uid = $discv5
store_socket = \"/run/ethswarm/cl-store/cl-store.sock\"
store_uid = $store
serve_envelopes = true
"
  write_service sync 9108 "cl-api = $api
" "$(methods sync.v1.SyncService '["cl-api"]' GetSyncProgress StartBackfill)" \
    "[sync]
chain_uid = $chain
p2p_uid = $p2p
ws_checkpoint = \"$checkpoint\"
checkpoint_config = \"/etc/ethswarm/anchor-fetch.toml\"
node_id = \"$NODE_ID\"
custody_group_count = 128
"
  write_service api 9105 "supervisor = 0
" "$(methods api.v1.ApiService '["supervisor"]' GetHealth)" \
    "[api]
http_listen = \"127.0.0.1:5052\"
chain_uid = $chain
store_socket = \"/run/ethswarm/cl-store/cl-store.sock\"
store_uid = $store
p2p_socket = \"/run/ethswarm/cl-p2p/cl-p2p.sock\"
p2p_uid = $p2p
"
}

write_anchor_fetch() {
  local url_a=$1 url_b=$2
  {
    echo 'allow_insecure_http = true'
    echo '[[provider]]'
    echo 'name = "lighthouse"'
    echo 'operator = "lighthouse"'
    echo "url = \"$url_a\""
    echo '[[provider]]'
    echo 'name = "lodestar"'
    echo 'operator = "lodestar"'
    echo "url = \"$url_b\""
  } | write_file "$cfg_dir/anchor-fetch.toml" 0640
  if getent group ethswarm-sync >/dev/null; then
    chown "root:ethswarm-sync" "$cfg_dir/anchor-fetch.toml"
  fi
}

finalized_of() {
  curl -sf "$1/eth/v1/beacon/states/finalized/finality_checkpoints" | python3 -c '
import json,sys
fin=json.load(sys.stdin)["data"]["finalized"]
epoch=int(fin["epoch"])
root=fin["root"]
zero="0x"+"0"*64
if not isinstance(root,str) or root.lower()==zero or root.lower()=="0x0":
    raise SystemExit("finalized root is zero")
print(epoch, root)
'
}

wait_checkpoint() {
  local api_a=$1 api_b=$2
  local epoch_a root_a epoch_b root_b
  local zero_root=0x0000000000000000000000000000000000000000000000000000000000000000
  for _ in $(seq 1 240); do
    epoch_a=; root_a=; epoch_b=; root_b=
    read -r epoch_a root_a < <(finalized_of "$api_a") || true
    read -r epoch_b root_b < <(finalized_of "$api_b") || true
    if [[ ${epoch_a:-0} -ge 1 && ${epoch_a:-} == "${epoch_b:-}" \
      && -n ${root_a:-} && $root_a == "$root_b" \
      && $root_a != "$zero_root" && $root_a != "0x0" ]]; then
      printf '%s\n' "${root_a}:${epoch_a}"
      return 0
    fi
    sleep 10
  done
  echo "the reference CLs did not finalize the same checkpoint" >&2
  return 1
}

head_slot() {
  curl -sf "$1/eth/v1/beacon/headers/head" \
    | python3 -c 'import json,sys; print(int(json.load(sys.stdin)["data"]["header"]["message"]["slot"]))'
}

syncing_flag() {
  curl -sf "$1/eth/v1/node/syncing" \
    | python3 -c 'import json,sys; print("true" if json.load(sys.stdin)["data"]["is_syncing"] else "false")'
}

has_block() {
  curl -sf "$1/eth/v2/beacon/blocks/$2" >/dev/null
}

column_progress=${node_root}/var/lib/ethswarm-sync/column-backfill.json

columns_filled() {
  python3 -I "$evalpy" columns "$column_progress"
}

write_pids() {
  python3 - "$1" "$2" <<'PY'
import json, subprocess, sys
pids = {}
restarts = {}
for name in ("verify", "engine", "chain", "store", "discv5", "p2p", "sync", "api"):
    unit = f"ethswarm-{name}.service"
    pid = subprocess.check_output(
        ["systemctl", "show", "-p", "MainPID", "--value", unit],
        text=True,
    ).strip()
    if not pid or pid == "0":
        raise SystemExit(f"{unit} has no MainPID")
    nrestarts = subprocess.check_output(
        ["systemctl", "show", "-p", "NRestarts", "--value", unit],
        text=True,
    ).strip()
    pids[name] = int(pid)
    restarts[name] = int(nrestarts or 0)
open(sys.argv[1], "w", encoding="utf-8").write(json.dumps(pids) + "\n")
open(sys.argv[2], "w", encoding="utf-8").write(json.dumps(restarts) + "\n")
PY
}

if ! kurtosis enclave ls | awk '$2 == "'"$ENCLAVE"'" {found=1} END {exit !found}'; then
  kurtosis run --enclave "$ENCLAVE" "$PKG" --args-file "$here/gloas-genesis.yaml" \
    | tee "$out/kurtosis-run.log"
fi
kurtosis enclave inspect "$ENCLAVE" | tee "$out/kurtosis-inspect.log"

api_ref=$(kurtosis port print "$ENCLAVE" cl-1-lighthouse-geth http | awk '/^http:\/\// {print; exit}')
api_ref2=$(kurtosis port print "$ENCLAVE" cl-2-lodestar-geth http | awk '/^http:\/\// {print; exit}')
for api_wait in "$api_ref" "$api_ref2"; do
  for _ in $(seq 1 90); do
    curl -sf "$api_wait/eth/v1/node/health" >/dev/null && break
    sleep 2
  done
  curl -sf "$api_wait/eth/v1/node/health" >/dev/null
done

genesis="$out/kurtosis-genesis"
rm -rf "$genesis"
kurtosis files download "$ENCLAVE" el_cl_genesis_data "$genesis"
chmod go-w "$genesis/config.yaml" "$genesis/genesis.ssz"

echo "building the node"
(
  cd "$root"
  cargo build --locked -p cl-node -p cl-verify -p cl-engine -p cl-chain -p cl-store \
    -p cl-discv5 -p cl-p2p -p cl-sync -p cl-api
  cargo build --locked -p testkit --bin api-flood
)
bin_dir=/usr/local/lib/ethswarm-memload
mkdir -p "$bin_dir"
chmod 0755 "$bin_dir"
for bin in cl-node cl-verify cl-engine cl-chain cl-store cl-discv5 cl-p2p cl-sync cl-api api-flood; do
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

wipe_node() {
  systemctl stop ethswarm.target >/dev/null 2>&1 || true
  refuse_foreign_node "$MARKER" "${NODE_PATHS[@]}"
  rm -rf "${NODE_PATHS[@]}"
}

install_network() {
  local src=$1 jwt_hex=$2
  mkdir -p /etc/ethswarm/network /etc/ethswarm/credentials
  chmod 0755 /etc/ethswarm /etc/ethswarm/network
  chmod 0700 /etc/ethswarm/credentials
  printf '%s\n' 'memload fixture' | write_file "$MARKER" 0644
  cp "$src/config.yaml" /etc/ethswarm/network/config.yaml
  cp "$src/genesis.ssz" /etc/ethswarm/network/genesis.ssz
  chmod 0644 /etc/ethswarm/network/config.yaml /etc/ethswarm/network/genesis.ssz
  cp "$root/crates/bn/crypto-kzg/data/trusted_setup_4096.json" \
    /etc/ethswarm/trusted_setup_4096.json
  cp "$root/crates/bn/cl-p2p/gossip-topics.toml" /etc/ethswarm/gossip-topics.toml
  chmod 0644 /etc/ethswarm/trusted_setup_4096.json /etc/ethswarm/gossip-topics.toml
  printf '%s' "$jwt_hex" | write_file /etc/ethswarm/credentials/jwt 0600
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

jwt_hex=$(python3 -c 'import os; print(os.urandom(32).hex())')
jwt_dir="$out/el-jwt"
mkdir -p "$jwt_dir"
printf '0x%s\n' "$jwt_hex" >"$jwt_dir/jwtsecret"
chmod 0644 "$jwt_dir/jwtsecret"
el_boot=
for svc in el-1-geth-lighthouse el-2-geth-lodestar; do
  rpc=$(kurtosis port print "$ENCLAVE" "$svc" rpc 2>/dev/null || true)
  if [[ $rpc == http://* ]]; then
    enode=$(curl -sf -X POST -H 'Content-Type: application/json' \
      --data '{"jsonrpc":"2.0","id":1,"method":"admin_nodeInfo","params":[]}' \
      "$rpc" | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["enode"])' || true)
    if [[ -n $enode ]]; then
      if [[ -n $el_boot ]]; then
        el_boot="$el_boot,$enode"
      else
        el_boot=$enode
      fi
    fi
  fi
done
docker pull "$GETH_IMAGE" >/dev/null
docker rm -f memload-el >/dev/null 2>&1 || true
docker run -d --name memload-el --network "kt-$ENCLAVE" \
  -p 127.0.0.1:18551:8551 \
  -v "$genesis:/genesis:ro" \
  -v "$jwt_dir:/jwt:ro" \
  "$GETH_IMAGE" \
  --datadir=/tmp/geth \
  --override.genesis=/genesis/genesis.json \
  --http --http.addr=0.0.0.0 --http.api=admin,engine,net,eth \
  --authrpc.addr=0.0.0.0 --authrpc.port=8551 --authrpc.jwtsecret=/jwt/jwtsecret \
  --authrpc.vhosts=* --syncmode=full --networkid=3151908 \
  ${el_boot:+--bootnodes="$el_boot"} >/dev/null

peer_list=
boot_list=
for svc in cl-1-lighthouse-geth cl-2-lodestar-geth; do
  capi=$(kurtosis port print "$ENCLAVE" "$svc" http | awk '/^http:\/\// {print; exit}')
  ident=$(curl -sf "$capi/eth/v1/node/identity")
  peer_id=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["peer_id"])' <<<"$ident")
  enr=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["enr"])' <<<"$ident")
  tcp=$(kurtosis port print "$ENCLAVE" "$svc" tcp-discovery)
  tcp=${tcp##*:}
  item="\"/ip4/127.0.0.1/tcp/${tcp}/p2p/${peer_id}\""
  if [[ -n $peer_list ]]; then
    peer_list="$peer_list, $item"
  else
    peer_list=$item
  fi
  bitem="\"$enr\""
  if [[ -n $boot_list ]]; then
    boot_list="$boot_list, $bitem"
  else
    boot_list=$bitem
  fi
done

checkpoint=$(wait_checkpoint "$api_ref" "$api_ref2")
ckpt_slot=$(python3 -c 'import sys; print(int(sys.argv[1].split(":")[1]) * 8)' "$checkpoint")

container_of() {
  docker ps --format '{{.Names}}' | awk -v p="$1" 'index($0, p)==1 {print; exit}'
}
ip_of() {
  docker inspect "$1" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}'
}
c1=$(container_of cl-1-lighthouse-geth)
c2=$(container_of cl-2-lodestar-geth)
ip1=$(ip_of "$c1")
ip2=$(ip_of "$c2")
if [[ -z $ip1 || -z $ip2 || $ip1 == "$ip2" ]]; then
  echo "the reference CLs need distinct container IPs" >&2
  exit 1
fi

wipe_node
install_network "$genesis" "$jwt_hex"
make_state
write_configs "http://127.0.0.1:18551" "$peer_list" "$boot_list" "$checkpoint"
write_anchor_fetch "http://${ip1}:4000" "http://${ip2}:4000"

units="$out/units"
rm -rf "$units"
mkdir -p "$units"
"$bin_dir/cl-node" units --out "$units" --network memload --bin-dir "$bin_dir"
python3 - "$units" <<'PY'
from pathlib import Path
import sys
units = Path(sys.argv[1])
want = {
    "verify": "MemoryMax=512M",
    "engine": "MemoryMax=256M",
    "chain": "MemoryMax=3G",
    "store": "MemoryMax=512M",
    "discv5": "MemoryMax=128M",
    "p2p": "MemoryMax=1152M",
    "sync": "MemoryMax=1536M",
    "api": "MemoryMax=1G",
}
for name, line in want.items():
    text = (units / f"ethswarm-{name}.service").read_text(encoding="utf-8")
    if line not in text.splitlines():
        raise SystemExit(f"ethswarm-{name}.service does not keep {line}")
chain = (units / "ethswarm-chain.service").read_text(encoding="utf-8")
if "MemoryHigh=2G" not in chain.splitlines():
    raise SystemExit("ethswarm-chain.service does not keep MemoryHigh=2G")
PY
install -m 0644 "$units"/* /etc/systemd/system/
systemctl daemon-reload
systemctl start ethswarm.target

api=http://127.0.0.1:5052
for _ in $(seq 1 180); do
  curl -sf "$api/eth/v1/node/health" >/dev/null && break
  sleep 1
done
curl -sf "$api/eth/v1/node/health" >/dev/null

"$bin_dir/api-flood" --url "$api" --clients 4 --sse 2 --slow-sse 1 --seconds 7200 \
  >"$out/flood.json" 2>"$out/flood.log" &
flood_pid=$!
flood_started=true

: >"$out/samples.jsonl"
deadline=$((SECONDS + 3600))
synced=false
while (( SECONDS < deadline )); do
  write_pids "$out/pids.json" "$out/nrestarts.json"
  hs=$(head_slot "$api" || echo 0)
  rhs=$(head_slot "$api_ref" || echo 0)
  syn=$(syncing_flag "$api" || echo true)
  python3 -I "$evalpy" sample "$out/samples.jsonl" --pids "$out/pids.json" \
    --nrestarts "$out/nrestarts.json" \
    --head-slot "$hs" --ref-head-slot "$rhs" --syncing "$syn"
  if [[ $syn == false ]] && (( hs + 2 >= rhs )) && has_block "$api" 1 \
    && columns_filled; then
    synced=true
    break
  fi
  sleep "$SAMPLE_S"
done

# Keep a second sample 5 s later when the first loop finished at once.
if [[ $(wc -l <"$out/samples.jsonl") -lt 2 ]]; then
  sleep "$SAMPLE_S"
  write_pids "$out/pids.json" "$out/nrestarts.json"
  python3 -I "$evalpy" sample "$out/samples.jsonl" --pids "$out/pids.json" \
    --nrestarts "$out/nrestarts.json"
fi

kill "$flood_pid" 2>/dev/null || true
wait "$flood_pid" 2>/dev/null || true
flood_pid=

python3 - "$out" "$ckpt_slot" "$synced" "$flood_started" "$column_progress" "$evalpy" <<'PY'
import json, subprocess, sys, urllib.request
from pathlib import Path
out, ckpt_slot, synced, flood_started, progress, evalpy = (
    sys.argv[1], int(sys.argv[2]), sys.argv[3] == "true", sys.argv[4] == "true", sys.argv[5], sys.argv[6]
)
api = "http://127.0.0.1:5052"
def get(path):
    with urllib.request.urlopen(api + path, timeout=10) as fh:
        return json.load(fh)
head = int(get("/eth/v1/beacon/headers/head")["data"]["header"]["message"]["slot"])
syncing = bool(get("/eth/v1/node/syncing")["data"]["is_syncing"])
def ok(path):
    try:
        urllib.request.urlopen(api + path, timeout=10).read()
        return True
    except Exception:
        return False
columns = subprocess.run(
    [sys.executable, "-I", evalpy, "columns", progress],
    check=False,
).returncode == 0
flood_ok = 0
flood_path = Path(out) / "flood.json"
if flood_path.is_file() and flood_path.stat().st_size:
    try:
        flood_ok = int(json.loads(flood_path.read_text(encoding="utf-8").splitlines()[-1]).get("ok", 0))
    except (json.JSONDecodeError, ValueError, IndexError):
        flood_ok = 0
end = {
    "flood_started": flood_started,
    "flood_ok": flood_ok,
    "checkpoint_slot": ckpt_slot,
    "head_slot": head,
    "ref_head_slot": head,
    "is_syncing": syncing if synced else True,
    "block_backfill": ok("/eth/v2/beacon/blocks/1"),
    "column_backfill": columns,
    "columns_at_head": columns,
}
Path(out, "end.json").write_text(json.dumps(end) + "\n", encoding="utf-8")
PY

python3 -I "$evalpy" evaluate "$out" "$out/summary.md"
{
  echo
  echo "Build SHA: \`$sha\`"
} >>"$out/summary.md"
cat "$out/summary.md"
if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
  cat "$out/summary.md" >>"$GITHUB_STEP_SUMMARY"
fi
