#!/usr/bin/env bash
# Node-mode Kurtosis harness of issue 1916.
# Starts the enclave of gloas-genesis.yaml, waits for a finalized checkpoint,
# writes the config of the eight services for this network (minimal preset,
# 6 s slots, 8 slots per epoch), and starts our node as one more peer of the
# two CLs. The two start paths are cl-node launch --foreground and the systemd
# units from cl-node units.
#
# Usage: testing/kurtosis/run-node.sh --start launch
#        testing/kurtosis/run-node.sh --start units
#        testing/kurtosis/run-node.sh --eval-only DIR
# Env: ENCLAVE (default node-mode), KEEP=1 leaves the enclave running.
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
ENCLAVE=${ENCLAVE:-node-mode}
ARGS=$here/gloas-genesis.yaml
GETH_IMAGE=ethereum/client-go:v1.17.8@sha256:abf3605177f8bdcfce436985a8054cca4ae59256323a4ffb72c56c04f3d1fadd
NODE_ID=0xc0a6c424ac7157ae408398df7e5f4552091a69125d5dfcb7b8c2659029395bdf
evalpy="$here/lib/run_node.py"
SLOT_SECS=6
SLOTS_PER_EPOCH=8
FOLLOW_SLOTS=16
EL_NAME=node-mode-el
EL_PORT=18552
usage() {
  cat <<'EOF'
usage: testing/kurtosis/run-node.sh --start launch
       testing/kurtosis/run-node.sh --start units
       testing/kurtosis/run-node.sh --eval-only DIR
       testing/kurtosis/run-node.sh --help

Runs our node on the Kurtosis Gloas devnet in node mode:
  1. Starts the enclave of gloas-genesis.yaml.
  2. Waits for a finalized checkpoint of the two CLs.
  3. Writes the config of the eight services (minimal preset, 6 s slots,
     8 slots per epoch). The two CLs are the checkpoint providers. Their API
     is plain HTTP, so the run config sets allow_insecure_http.
  4. Starts our node as one more peer, with cl-node launch --foreground or
     with the systemd units from cl-node units.
  5. Collects the run log, stops only what this run started, and writes the
     verdict.
EOF
}
start=''
if [[ ${RUN_NODE_LIB_ONLY:-} != 1 ]]; then
  if [[ ${1:-} == --help || ${1:-} == -h ]]; then
    usage
    exit 0
  fi
  if [[ ${1:-} == --eval-only ]]; then
    if [[ $# -ne 2 ]]; then
      usage >&2
      exit 2
    fi
    eval_rc=0
    python3 -I "$evalpy" eval "$2" || eval_rc=$?
    exit "$eval_rc"
  fi
  while (($# > 0)); do
    case $1 in
      --start)
        (($# >= 2)) || { usage >&2; exit 2; }
        start=$2
        shift 2
        ;;
      *)
        usage >&2
        exit 2
        ;;
    esac
  done
  if [[ $start != launch && $start != units ]]; then
    usage >&2
    exit 2
  fi
fi
out="$root/target/kurtosis/run-node-$start"
cfg_dir=${RUN_NODE_CFG_DIR:-/etc/ethswarm}
# wipe_node deletes these paths. The marker says this script created the tree.
# Tests set RUN_NODE_ROOT to a temp directory. A real run leaves it empty.
node_root=${RUN_NODE_ROOT:-}
node_root=${node_root%/}
MARKER=$node_root/etc/ethswarm/.run-node-fixture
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
  echo "run-node.sh refuses to delete node files that it did not create." >&2
  echo "A production path exists and has no run-node marker." >&2
  echo "Run this script on a throwaway host only." >&2
  return 2
}
uid_of() { id -u "ethswarm-$1"; }
gid_of() { id -g "ethswarm-$1"; }
chain_store_gid() { getent group ethswarm-chain-store | awk -F: '{print $3}'; }
write_file() {
  local path=$1 mode=$2
  cat >"$path"
  if [[ $(id -u) -eq 0 ]]; then
    chown root:root "$path"
  fi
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
$(methods chain.v1.GossipService '["cl-p2p"]' WatchSubscriptions Validate WatchPublish)
$(methods chain.v1.EventsService '["cl-store", "cl-api"]' Subscribe)
$(methods chain.v1.ImportService '["cl-sync"]' BootstrapStream ImportBatch)
$(methods chain.v1.ImportService '["cl-sync", "cl-api"]' GetChainStatus)
$(methods chain.v1.QueryService '["cl-api"]' GetStateSummary NoteNodeValidators)" \
    "[chain]
mode = \"node\"
node_id = \"$NODE_ID\"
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
slot_seconds() {
  python3 - "$1" <<'PY'
import json, sys
path = sys.argv[1]
try:
    doc = json.load(open(path, encoding="utf-8"))
except (OSError, json.JSONDecodeError) as exc:
    raise SystemExit(f"spec JSON is unreadable: {exc}") from exc
spec = doc.get("data", doc) if isinstance(doc, dict) else None
if not isinstance(spec, dict):
    raise SystemExit("spec JSON has no data object")
try:
    slots = int(spec["SLOTS_PER_EPOCH"])
except (KeyError, TypeError, ValueError) as exc:
    raise SystemExit("spec has no SLOTS_PER_EPOCH") from exc
if "SLOT_DURATION_MS" in spec:
    slot_ms = int(spec["SLOT_DURATION_MS"])
elif "SECONDS_PER_SLOT" in spec:
    slot_ms = int(spec["SECONDS_PER_SLOT"]) * 1000
else:
    raise SystemExit("spec has no slot duration")
if slots <= 0 or slot_ms <= 0:
    raise SystemExit("spec slot timing is not positive")
print(slot_ms // 1000, slots)
PY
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
  local epoch_a='' root_a='' epoch_b='' root_b=''
  local zero_root=0x0000000000000000000000000000000000000000000000000000000000000000
  local _
  for _ in $(seq 1 240); do
    epoch_a=''; root_a=''; epoch_b=''; root_b=''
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
if [[ ${RUN_NODE_LIB_ONLY:-} == 1 ]]; then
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
need kurtosis
need docker
need curl
need cargo
need python3
if [[ $start == units ]]; then
  need systemctl
  need journalctl
fi
if [[ $(id -u) -ne 0 ]]; then
  echo "run-node.sh needs root" >&2
  exit 2
fi
mkdir -p "$out"
sha=${GITHUB_SHA:-}
if [[ -z $sha ]]; then
  sha=$(git -C "$root" rev-parse HEAD)
fi
echo "$sha" >"$out/sha"
echo "$start" >"$out/start"
echo "$PKG" >"$out/package"
grep -oE '[A-Za-z0-9./_-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}' "$ARGS" | sort -u >"$out/images"
started_enclave=0
started_el=0
node_pid=
units_started=0
cleanup() {
  if [[ -n ${node_pid:-} ]]; then
    kill -TERM "$node_pid" 2>/dev/null || true
    wait "$node_pid" 2>/dev/null || true
    node_pid=
  fi
  if ((units_started)); then
    systemctl stop ethswarm.target >/dev/null 2>&1 || true
  fi
  if ((started_el)); then
    docker rm -f "$EL_NAME" >/dev/null 2>&1 || true
  fi
  if ((started_enclave)) && [[ ${KEEP:-0} != 1 ]]; then
    kurtosis enclave rm -f "$ENCLAVE" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT
if ! kurtosis enclave ls | awk -v n="$ENCLAVE" '$2 == n {found=1} END {exit !found}'; then
  kurtosis run --enclave "$ENCLAVE" "$PKG" --args-file "$ARGS" | tee "$out/kurtosis-run.log"
  started_enclave=1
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
curl -sf "$api_ref/eth/v1/config/spec" >"$out/spec.json"
read -r got_slot got_slots < <(slot_seconds "$out/spec.json")
python3 -I "$evalpy" require-minimal "$got_slot" "$got_slots"
echo "building the node"
(
  cd "$root"
  cargo build --locked -p cl-node -p cl-verify -p cl-engine -p cl-chain -p cl-store \
    -p cl-discv5 -p cl-p2p -p cl-sync -p cl-api -p devnet-probe
)
bin_dir=/usr/local/lib/ethswarm-run-node
mkdir -p "$bin_dir"
chmod 0755 "$bin_dir"
for bin in cl-node cl-verify cl-engine cl-chain cl-store cl-discv5 cl-p2p cl-sync cl-api \
  devnet-probe; do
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
  if [[ $start == units ]]; then
    systemctl stop ethswarm.target >/dev/null 2>&1 || true
  fi
  if [[ -n ${node_pid:-} ]]; then
    kill -TERM "$node_pid" 2>/dev/null || true
    wait "$node_pid" 2>/dev/null || true
    node_pid=
  fi
  refuse_foreign_node "$MARKER" "${NODE_PATHS[@]}"
  rm -rf "${NODE_PATHS[@]}"
}
install_network() {
  local src=$1 jwt_hex=$2
  mkdir -p /etc/ethswarm/network /etc/ethswarm/credentials
  chmod 0755 /etc/ethswarm /etc/ethswarm/network
  chmod 0700 /etc/ethswarm/credentials
  printf '%s\n' 'run-node fixture' | write_file "$MARKER" 0644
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
docker rm -f "$EL_NAME" >/dev/null 2>&1 || true
docker run -d --name "$EL_NAME" --network "kt-$ENCLAVE" \
  -p "127.0.0.1:${EL_PORT}:8551" \
  -v "$genesis:/genesis:ro" \
  -v "$jwt_dir:/jwt:ro" \
  "$GETH_IMAGE" \
  --datadir=/tmp/geth \
  --override.genesis=/genesis/genesis.json \
  --http --http.addr=0.0.0.0 --http.api=admin,engine,net,eth \
  --authrpc.addr=0.0.0.0 --authrpc.port=8551 --authrpc.jwtsecret=/jwt/jwtsecret \
  --authrpc.vhosts=* --syncmode=full --networkid=3151908 \
  ${el_boot:+--bootnodes="$el_boot"} >/dev/null
started_el=1
peer_list=
boot_list=
for svc in cl-1-lighthouse-geth cl-2-lodestar-geth; do
  capi=$(kurtosis port print "$ENCLAVE" "$svc" http | awk '/^http:\/\// {print; exit}')
  ident=$(curl -sf "$capi/eth/v1/node/identity")
  peer_id=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["peer_id"])' <<<"$ident")
  if [[ $svc == cl-1-lighthouse-geth ]]; then
    peer_lh=$peer_id
  else
    peer_ls=$peer_id
  fi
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
echo "$checkpoint" >"$out/checkpoint"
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
write_configs "http://127.0.0.1:${EL_PORT}" "$peer_list" "$boot_list" "$checkpoint"
python3 -I "$evalpy" render-anchor /etc/ethswarm/anchor-fetch.toml "$ip1" 4000 "$ip2" 4000
chown "root:ethswarm-sync" /etc/ethswarm/anchor-fetch.toml
chmod 0640 /etc/ethswarm/anchor-fetch.toml
date +%s >"$out/launch.ts"
if [[ $start == launch ]]; then
  "$bin_dir/cl-node" launch --foreground --network gloas-minimal \
    --bin-dir "$bin_dir" --ready-timeout 120 --stop-grace 30 \
    >"$out/launch.stdout" 2>"$out/launch.log" &
  node_pid=$!
else
  units="$out/units"
  rm -rf "$units"
  mkdir -p "$units"
  "$bin_dir/cl-node" units --out "$units" --network gloas-minimal --bin-dir "$bin_dir"
  install -m 0644 "$units"/* /etc/systemd/system/
  systemctl daemon-reload
  journal_line=$(journalctl -n 1 --show-cursor --no-pager -o cat 2>/dev/null \
    | awk '/^-- cursor: / {print; exit}' || true)
  journal_cursor=${journal_line#-- cursor: }
  if [[ $journal_cursor == "$journal_line" ]]; then
    journal_cursor=
  fi
  printf '%s\n' "$journal_cursor" >"$out/journal.cursor"
  : >"$out/units.diff"
  for unit in "$units"/*; do
    name=${unit##*/}
    if ! cmp -s "$unit" "/etc/systemd/system/$name"; then
      echo "$name" >>"$out/units.diff"
    fi
  done
  systemctl start ethswarm.target
  units_started=1
fi
api=http://127.0.0.1:5052
for _ in $(seq 1 180); do
  curl -sf "$api/eth/v1/node/health" >/dev/null && break
  sleep 1
done
curl -sf "$api/eth/v1/node/health" >/dev/null
collect_ready() {
  : >"$out/ready.txt"
  if [[ $start == launch ]]; then
    local name
    for name in cl-verify cl-engine cl-chain cl-store cl-discv5 cl-p2p cl-sync cl-api; do
      if grep -Fq "$name is ready" "$out/launch.log"; then
        pid=$(sed -n "s/.*started ${name} (pid \\([0-9][0-9]*\\)).*/\\1/p" "$out/launch.log" | head -n 1)
        echo "$name pid=${pid:-0} ready=1" >>"$out/ready.txt"
      else
        echo "$name pid=0 ready=0" >>"$out/ready.txt"
      fi
    done
  else
    local svc unit pid state
    for svc in verify engine chain store discv5 p2p sync api; do
      unit=ethswarm-$svc.service
      pid=$(systemctl show -p MainPID --value "$unit")
      state=$(systemctl show -p ActiveState --value "$unit")
      if [[ $state == active && $pid =~ ^[1-9][0-9]*$ ]]; then
        echo "cl-$svc pid=$pid ready=1" >>"$out/ready.txt"
      else
        echo "cl-$svc pid=${pid:-0} ready=0" >>"$out/ready.txt"
      fi
    done
    : >"$out/restarts.txt"
    for svc in verify engine chain store discv5 p2p sync api; do
      n=$(systemctl show -p NRestarts --value "ethswarm-$svc.service")
      echo "cl-$svc ${n:-0}" >>"$out/restarts.txt"
    done
    systemctl show ethswarm-chain.service \
      -p RestrictAddressFamilies -p IPAddressAllow -p IPAddressDeny \
      >"$out/chain-unit.txt"
    curl -sf http://127.0.0.1:9102/metrics >"$out/metrics.txt" || true
  fi
}
collect_ready
for _ in $(seq 1 180); do
  if [[ $start == launch ]]; then
    grep -Fq 'the payload of the anchor is verified' "$out/launch.stdout" "$out/launch.log" && break
  else
    cursor=$(cat "$out/journal.cursor" 2>/dev/null || true)
    if [[ -n $cursor ]]; then
      journalctl -u ethswarm-chain.service -o cat --no-pager --after-cursor "$cursor" 2>/dev/null | grep -Fq 'the payload of the anchor is verified' && break
    else
      journalctl -u ethswarm-chain.service -o cat --no-pager 2>/dev/null | grep -Fq 'the payload of the anchor is verified' && break
    fi
  fi
  sleep 1
done
curl -sf http://127.0.0.1:9102/metrics >"$out/metrics-anchor.txt" || true
curl -sf "$api/eth/v1/beacon/states/finalized/validators" >/dev/null || true
head_of() {
  curl -sf "$1/eth/v1/beacon/headers/head" | python3 -c '
import json,sys
d=json.load(sys.stdin)["data"]
print(int(d["header"]["message"]["slot"]), d["root"])
'
}
: >"$out/heads.jsonl"
deadline=$(( $(date +%s) + 96 + FOLLOW_SLOTS * SLOT_SECS + 4 * SLOTS_PER_EPOCH * SLOT_SECS ))
follow_from=
follow_seen=
while (( $(date +%s) < deadline )); do
  if [[ $start == launch ]]; then
    if [[ -z ${node_pid:-} ]] || ! kill -0 "$node_pid" 2>/dev/null; then
      echo "the launch process died" >&2
      break
    fi
  else
    live=1
    for svc in verify engine chain store discv5 p2p sync api; do
      state=$(systemctl show -p ActiveState --value "ethswarm-$svc.service")
      if [[ $state != active ]]; then
        live=0
        break
      fi
    done
    if ((live == 0)); then
      echo "a unit is not active" >&2
      break
    fi
  fi
  read -r cl_slot cl_root < <(head_of "$api_ref") || true
  read -r our_slot our_root < <(head_of "$api") || true
  if [[ ${cl_slot:-} =~ ^[0-9]+$ && ${our_slot:-} =~ ^[0-9]+$ ]]; then
    on_chain=false
    if [[ ${our_root:-} == "${cl_root:-}" ]]; then
      on_chain=true
    else
      theirs=$(curl -sf "$api_ref/eth/v1/beacon/headers/$our_slot" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["root"])' 2>/dev/null || true)
      if [[ -n $theirs && $theirs == "$our_root" ]]; then
        on_chain=true
      fi
    fi
    python3 - "$out/heads.jsonl" "$cl_slot" "$our_slot" "$our_root" "$cl_root" "$on_chain" <<'PY'
import json, sys, time
dest, cl_slot, our_slot, our_root, cl_root, on_chain = sys.argv[1:]
row = {
    "ts": int(time.time()),
    "cl_slot": int(cl_slot),
    "our_slot": int(our_slot),
    "our_root": our_root,
    "cl_root": cl_root,
    "on_chain": on_chain == "true",
}
with open(dest, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(row) + "\n")
PY
    if [[ -z $follow_from ]] && (( cl_slot - our_slot <= 2 )); then
      follow_from=$cl_slot
    fi
    if [[ -n $follow_from ]]; then
      case " $follow_seen " in
        *" $cl_slot "*) ;;
        *) follow_seen="$follow_seen $cl_slot" ;;
      esac
      if (( $(wc -w <<<"$follow_seen") >= FOLLOW_SLOTS )); then
        break
      fi
    fi
  fi
  sleep "$SLOT_SECS"
done
collect_logs() {
  if [[ $start == launch ]]; then
    cat "$out/launch.log" "$out/launch.stdout" >"$out/node.log" || true
  else
    cursor=$(cat "$out/journal.cursor" 2>/dev/null || true)
    if [[ -n $cursor ]]; then
      journalctl -u 'ethswarm-*' -o cat --no-pager --after-cursor "$cursor" >"$out/node.log" || true
    else
      journalctl -u 'ethswarm-*' -o cat --no-pager >"$out/node.log" || true
    fi
  fi
  docker logs "$EL_NAME" >"$out/el.log" 2>&1 || true
  docker logs "$c1" >"$out/cl-1.log" 2>&1 || true
  docker logs "$c2" >"$out/cl-2.log" 2>&1 || true
  grep -F 'the payload of the anchor is verified' "$out/node.log" >"$out/anchor.log" || true
  root=${checkpoint%%:*}
  python3 - "$api" "$root" "$out/el-verdict.txt" "$out/child.json" "$out/metrics-anchor.txt" <<'PY'
import json, sys, urllib.request
api, root, verdict_path, child_path, metrics_path = sys.argv[1:]

def get(url):
    with urllib.request.urlopen(url, timeout=10) as fh:
        return json.load(fh)

block = get(api + "/eth/v2/beacon/blocks/" + root)["data"]["message"]
bid = block["body"].get("signed_execution_payload_bid", {}).get("message", {})
block_hash = bid.get("block_hash") or block["body"].get("execution_payload", {}).get("block_hash", "")
metrics = open(metrics_path, encoding="utf-8").read()
lines = ["block_hash " + block_hash]
for line in metrics.splitlines():
    if line.startswith("chain_new_payload_verdicts_total{"):
        lines.append(line)
open(verdict_path, "w", encoding="utf-8").write("\n".join(lines) + "\n")
headers = get(api + "/eth/v1/beacon/headers?parent_root=" + root).get("data") or []
child = {"root": "", "slot": 0, "parent_root": "", "parent_block_hash": ""}
if headers:
    header = headers[0]["header"]["message"]
    child_block = get(api + "/eth/v2/beacon/blocks/" + headers[0]["root"])["data"]["message"]
    child_bid = child_block["body"].get("signed_execution_payload_bid", {}).get("message", {})
    parent_hash = child_bid.get("parent_block_hash") or child_block["body"].get("execution_payload", {}).get("parent_hash", "")
    child = {
        "root": headers[0]["root"],
        "slot": int(header["slot"]),
        "parent_root": header["parent_root"],
        "parent_block_hash": parent_hash,
    }
open(child_path, "w", encoding="utf-8").write(json.dumps(child) + "\n")
PY
}
collect_logs
our_id=$(curl -sf "$api/eth/v1/node/identity" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["peer_id"])')
python3 - "$api_ref" "$api_ref2" "$our_id" "$out/peers.json" "$peer_lh" "$peer_ls" \
  "$out/node.log" "$out/cl-1.log" "$out/cl-2.log" <<'PY'
import json, sys, urllib.request
api_a, api_b, ours, dest, peer_a, peer_b, node_log, cl1, cl2 = sys.argv[1:]

def connected(api):
    with urllib.request.urlopen(api + "/eth/v1/node/peers", timeout=10) as fh:
        doc = json.load(fh)
    for row in doc.get("data") or []:
        if row.get("peer_id") == ours and row.get("state") == "connected":
            return True
    return False

def text(path):
    try:
        return open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        return ""

fault = False
refs = {peer for peer in (peer_a, peer_b) if peer}
for path in (node_log, cl1, cl2):
    for line in text(path).splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            fields = json.loads(line).get("fields") or {}
        except json.JSONDecodeError:
            continue
        if fields.get("message") == "goodbye_received" and fields.get("peer") in refs and fields.get("reason") == 3:
            fault = True

body = {
    "lighthouse": connected(api_a),
    "lodestar": connected(api_b),
    "lighthouse_peer": peer_a,
    "lodestar_peer": peer_b,
    "fault_disconnect": fault,
}
open(dest, "w", encoding="utf-8").write(json.dumps(body) + "\n")
PY
"$bin_dir/devnet-probe" answers --network-dir /etc/ethswarm/network \
  --node /ip4/127.0.0.1/tcp/9000 \
  --columns-dir /var/lib/ethswarm-chain/columns/env \
  --node-id "$NODE_ID" \
  >"$out/answers.log" 2>"$out/answers.err" || true
if [[ $start == launch ]]; then
  cat "$out/launch.log" "$out/launch.stdout" >"$out/node.log" || true
else
  cursor=$(cat "$out/journal.cursor" 2>/dev/null || true)
  if [[ -n $cursor ]]; then
    journalctl -u 'ethswarm-*' -o cat --no-pager --after-cursor "$cursor" >"$out/node.log" || true
  else
    journalctl -u 'ethswarm-*' -o cat --no-pager >"$out/node.log" || true
  fi
fi
grep -E 'hello accepted|hello refused' "$out/node.log" >"$out/hello.log" || true
grep -E 'caller refused by the method ACL|refusing a server that is not the expected service user' \
  "$out/node.log" >"$out/acl.log" || true
if [[ $start == units ]]; then
  : >"$out/restarts-before-stop.txt"
  for svc in verify engine chain store discv5 p2p sync api; do
    n=$(systemctl show -p NRestarts --value "ethswarm-$svc.service")
    pid=$(systemctl show -p MainPID --value "ethswarm-$svc.service")
    echo "cl-$svc ${n:-0} ${pid:-0}" >>"$out/restarts-before-stop.txt"
  done
fi
: >"$out/stop.txt"
if [[ $start == launch ]]; then
  kill -TERM "$node_pid"
  node_status=0
  wait "$node_pid" || node_status=$?
  node_pid=
  cat "$out/launch.log" "$out/launch.stdout" >"$out/node.log" || true
  echo "cl-node $node_status" >>"$out/stop.txt"
  for name in cl-verify cl-engine cl-chain cl-store cl-discv5 cl-p2p cl-sync cl-api; do
    code=1
    if grep -Fq "cl-node: $name exit 0" "$out/node.log" && ! grep -Fq 'did not stop within' "$out/node.log"; then
      code=0
    fi
    echo "$name $code" >>"$out/stop.txt"
  done
else
  systemctl stop ethswarm.target
  units_started=0
  for svc in verify engine chain store discv5 p2p sync api; do
    status=$(systemctl show -p ExecMainStatus --value "ethswarm-$svc.service")
    echo "cl-$svc ${status:-1}" >>"$out/stop.txt"
  done
fi
eval_rc=0
python3 -I "$evalpy" eval "$out" | tee "$out/eval.txt" || eval_rc=${PIPESTATUS[0]}
{
  echo "# Node mode"
  echo
  echo "Build SHA: \`$sha\`"
  echo
  echo "Start: \`$start\`"
  echo
  echo "Package: \`$PKG\`"
  echo
  cat "$out/eval.txt"
  echo
  echo "Kurtosis args: \`testing/kurtosis/gloas-genesis.yaml\`."
  echo "The live run needs the devnet host. This archive is the evidence of that run."
} >"$out/summary.md"
cat "$out/summary.md"
if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
  cat "$out/summary.md" >>"$GITHUB_STEP_SUMMARY"
fi
cleanup
trap - EXIT
exit "$eval_rc"
