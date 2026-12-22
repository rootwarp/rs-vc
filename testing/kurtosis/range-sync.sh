#!/usr/bin/env bash
# Lighthouse range-sync of issue 1644.
# A Lighthouse node range-syncs from our cl-p2p as its only server.
# The range uses BeaconBlocksByRange v2, crosses finality, and covers Fulu and Gloas.
#
# Usage: testing/kurtosis/range-sync.sh
#        testing/kurtosis/range-sync.sh --eval-only DIR
# Env: ENCLAVE (default range-sync), KEEP=1 leaves the enclave running.
# Run on a throwaway host. Live Kurtosis needs the host OK of the lead.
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
ENCLAVE=${ENCLAVE:-range-sync}
ARGS="$here/fulu-to-gloas.yaml"
out="$root/target/kurtosis/range-sync"
evalpy="$here/lib/range_sync_eval.py"
LH_IMAGE=ethpandaops/lighthouse:unstable-c8ddac7@sha256:5b666c7b7d18454828a205bd94edd76c8d19068d62365c0fa676980cdd548bdd
GETH_IMAGE=ethereum/client-go:v1.17.8@sha256:abf3605177f8bdcfce436985a8054cca4ae59256323a4ffb72c56c04f3d1fadd
NODE_ID=0xc0a6c424ac7157ae408398df7e5f4552091a69125d5dfcb7b8c2659029395bdf
EXPORT_SLOT=39
DEPTH_CAP=2048
cfg_dir=${RANGE_SYNC_CFG_DIR:-/etc/ethswarm}

usage() {
  cat <<'EOF'
usage: testing/kurtosis/range-sync.sh
       testing/kurtosis/range-sync.sh --eval-only DIR
       testing/kurtosis/range-sync.sh --help

Runs the Lighthouse range-sync of issue 1644:
  1. Starts fulu-to-gloas.yaml (GLOAS_FORK_EPOCH = 2).
  2. Waits until both CLs finalize slot 39.
  3. Launches our node with cl-node launch and store_socket so it holds an imported chain.
  4. Starts a Lighthouse node with discovery off. Our node is its only peer.
  5. Checks BeaconBlocksByRange v2 across finality, Fulu and Gloas.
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
  eval_only_rc=0
  python3 -I "$evalpy" "$2" || eval_only_rc=$?
  exit "$eval_only_rc"
fi
if [[ $# -ne 0 ]]; then
  usage >&2
  exit 2
fi

node_root=${RANGE_SYNC_NODE_ROOT:-}
node_root=${node_root%/}
MARKER=$node_root/etc/ethswarm/.range-sync-fixture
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
    if [[ -e "$path" ]]; then
      found=1
      break
    fi
  done
  if [[ $found -eq 0 || -f "$marker" ]]; then
    return 0
  fi
  echo "range-sync.sh refuses to delete node files that it did not create." >&2
  echo "A production path exists and has no range-sync marker." >&2
  echo "Run this script on a throwaway host only." >&2
  return 2
}

if [[ ${RANGE_SYNC_LIB_ONLY:-} == 1 ]]; then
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
need jq

if [[ $(id -u) -ne 0 ]]; then
  echo "range-sync.sh needs root" >&2
  exit 2
fi

if [[ ! -f $ARGS ]]; then
  echo "missing $ARGS" >&2
  exit 2
fi

mkdir -p "$out"
sha=${GITHUB_SHA:-}
if [[ -z $sha ]]; then
  sha=$(git -C "$root" rev-parse HEAD)
fi
echo "$sha" >"$out/sha"
log="$out/run.log"
: >"$log"

trap 'if [[ -n ${node_pid:-} ]]; then kill "$node_pid" 2>/dev/null || true; wait "$node_pid" 2>/dev/null || true; fi; docker rm -f range-sync-el range-sync-lh range-sync-lh-el >/dev/null 2>&1 || true; if [[ ${KEEP:-0} != 1 ]]; then kurtosis enclave rm -f "$ENCLAVE" >/dev/null 2>&1 || true; fi' EXIT

if ! kurtosis enclave ls | awk '$2 == "'"$ENCLAVE"'" {found=1} END {exit !found}'; then
  kurtosis run --enclave "$ENCLAVE" "$PKG" --args-file "$ARGS" | tee -a "$log"
fi
kurtosis enclave inspect "$ENCLAVE" | tee "$out/kurtosis-inspect.log"

api_of() {
  kurtosis port print "$ENCLAVE" "$1" http | awk '/^http:\/\// {print; exit}'
}
lh_ref=$(api_of cl-1-lighthouse-geth)
ls_ref=$(api_of cl-2-lodestar-geth)
for api_wait in "$lh_ref" "$ls_ref"; do
  for _ in $(seq 1 90); do
    curl -sf "$api_wait/eth/v1/node/health" >/dev/null && break
    sleep 2
  done
  curl -sf "$api_wait/eth/v1/node/health" >/dev/null
done

finalized_slot() {
  curl -sf "$1/eth/v1/beacon/headers/finalized" | jq -r '.data.header.message.slot'
}
head_slot() {
  curl -sf "$1/eth/v1/beacon/headers/head" | jq -r '.data.header.message.slot'
}

echo "waiting until both CLs finalize slot $EXPORT_SLOT" | tee -a "$log"
ready=0
for _ in $(seq 1 120); do
  a=$(finalized_slot "$lh_ref" || echo "")
  b=$(finalized_slot "$ls_ref" || echo "")
  if [[ $a =~ ^[0-9]+$ && $b =~ ^[0-9]+$ && $a -ge $EXPORT_SLOT && $b -ge $EXPORT_SLOT ]]; then
    ready=1
    echo "finalized slots: lighthouse $a lodestar $b" | tee -a "$log"
    break
  fi
  sleep 12
done
if [[ $ready -ne 1 ]]; then
  echo "the chain did not finalize slot $EXPORT_SLOT" >&2
  exit 1
fi

for api in "$lh_ref" "$ls_ref"; do
  epoch=$(curl -sf "$api/eth/v1/config/spec" | jq -r '.data.GLOAS_FORK_EPOCH')
  if [[ $epoch != 2 ]]; then
    echo "GLOAS_FORK_EPOCH is $epoch, want 2" >&2
    exit 1
  fi
done

genesis="$out/kurtosis-genesis"
rm -rf "$genesis"
kurtosis files download "$ENCLAVE" el_cl_genesis_data "$genesis"
chmod go-w "$genesis/config.yaml" "$genesis/genesis.ssz"

echo "building the node" | tee -a "$log"
(
  cd "$root"
  cargo build --locked -p cl-node -p cl-verify -p cl-engine -p cl-chain -p cl-store \
    -p cl-discv5 -p cl-p2p -p cl-sync -p cl-api -p devnet-probe
)
bin_dir=/usr/local/lib/ethswarm-range-sync
mkdir -p "$bin_dir"
chmod 0755 "$bin_dir"
for bin in cl-node cl-verify cl-engine cl-chain cl-store cl-discv5 cl-p2p cl-sync cl-api; do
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
verify_socket = \"/run/ethswarm/cl-verify/cl-verify.sock\"
verify_uid = $verify
custody_groups = 128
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
  chown "root:ethswarm-sync" "$cfg_dir/anchor-fetch.toml"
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
  local src=$1 jwt_hex=$2
  mkdir -p /etc/ethswarm/network /etc/ethswarm/credentials
  chmod 0755 /etc/ethswarm /etc/ethswarm/network
  chmod 0700 /etc/ethswarm/credentials
  printf '%s\n' 'range-sync fixture' | write_file "$MARKER" 0644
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
docker pull "$LH_IMAGE" >/dev/null
docker rm -f range-sync-el >/dev/null 2>&1 || true
docker run -d --name range-sync-el --network "kt-$ENCLAVE" \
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
  capi=$(api_of "$svc")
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

checkpoint=$(python3 - "$lh_ref" "$ls_ref" <<'PY'
import json, sys, urllib.request
def fin(url):
    with urllib.request.urlopen(url + "/eth/v1/beacon/states/finalized/finality_checkpoints", timeout=10) as fh:
        data = json.load(fh)["data"]["finalized"]
    return int(data["epoch"]), data["root"]
a = fin(sys.argv[1]); b = fin(sys.argv[2])
if a != b or a[0] < 1:
    raise SystemExit("the reference CLs do not share a finalized checkpoint")
print(f"{a[1]}:{a[0]}")
PY
)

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

wipe_node
install_network "$genesis" "$jwt_hex"
make_state
write_configs "http://127.0.0.1:18551" "$peer_list" "$boot_list" "$checkpoint"
write_anchor_fetch "http://${ip1}:4000" "http://${ip2}:4000"
wait_genesis /etc/ethswarm/network/config.yaml

"$bin_dir/cl-node" launch --foreground --network range-sync \
  --bin-dir "$bin_dir" --ready-timeout 120 --stop-grace 30 \
  >"$out/node.stdout" 2>"$out/node.log" &
node_pid=$!

api=http://127.0.0.1:5052
for _ in $(seq 1 180); do
  curl -sf "$api/eth/v1/node/health" >/dev/null && break
  if ! kill -0 "$node_pid" 2>/dev/null; then
    echo "cl-node exited before ready" >&2
    cat "$out/node.log" >&2
    exit 1
  fi
  sleep 1
done
curl -sf "$api/eth/v1/node/health" >/dev/null

echo "waiting until our node holds an imported chain" | tee -a "$log"
imported=0
for _ in $(seq 1 180); do
  href=$(head_slot "$lh_ref" || true)
  ohead=$(head_slot "$api" || true)
  ofin=$(finalized_slot "$api" || true)
  if [[ ${href:-} =~ ^[0-9]+$ && ${ohead:-} =~ ^[0-9]+$ && ${ofin:-} =~ ^[0-9]+$ ]]; then
    lag=$((href - ohead))
    if [[ $lag -ge 0 && $lag -le 2 && $ofin -ge 16 && $ohead -gt 0 ]]; then
      imported=1
      break
    fi
  fi
  sleep 2
done
if [[ $imported -ne 1 ]]; then
  echo "our node has no imported chain" >&2
  exit 1
fi

our_ident=$(curl -sf "$api/eth/v1/node/identity")
our_peer=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["peer_id"])' <<<"$our_ident")
our_head=$(head_slot "$api")
our_finalized=$(finalized_slot "$api")
start_slot=$(python3 -I "$evalpy" start-slot "$our_finalized")
if (( our_finalized - start_slot > DEPTH_CAP )); then
  echo "start slot $start_slot is more than $DEPTH_CAP slots below finality $our_finalized" >&2
  exit 1
fi
echo "our head $our_head finalized $our_finalized start $start_slot peer $our_peer" | tee -a "$log"

# Probe fetch-epoch checks that each chunk carries the fork digest of its block.
our_tcp="/ip4/127.0.0.1/tcp/9000/p2p/${our_peer}"
probe="$root/target/debug/devnet-probe"
"$probe" fetch-epoch --network-dir /etc/ethswarm/network --api "$api" --peer "$our_tcp" --epoch 1 \
  >"$out/probe-fulu.log" 2>"$out/probe-fulu.err"
"$probe" fetch-epoch --network-dir /etc/ethswarm/network --api "$api" --peer "$our_tcp" --epoch 3 \
  >"$out/probe-gloas.log" 2>"$out/probe-gloas.err"
if ! grep -Fq 'PASS' "$out/probe-fulu.log" || ! grep -Fq 'PASS' "$out/probe-gloas.log"; then
  echo "a range chunk did not carry the fork digest of its block" >&2
  exit 1
fi

# The syncing Lighthouse uses host ports. Discovery is off. Our node is the only boot node.
lh_jwt="$out/lh-jwt"
mkdir -p "$lh_jwt"
printf '0x%s\n' "$jwt_hex" >"$lh_jwt/jwtsecret"
chmod 0644 "$lh_jwt/jwtsecret"
docker rm -f range-sync-lh range-sync-lh-el >/dev/null 2>&1 || true
docker run -d --name range-sync-lh-el --network host \
  -v "$genesis:/genesis:ro" \
  -v "$lh_jwt:/jwt:ro" \
  "$GETH_IMAGE" \
  --datadir=/tmp/geth-lh \
  --override.genesis=/genesis/genesis.json \
  --http --http.addr=127.0.0.1 --http.port=18545 --http.api=admin,engine,net,eth \
  --authrpc.addr=127.0.0.1 --authrpc.port=18552 --authrpc.jwtsecret=/jwt/jwtsecret \
  --authrpc.vhosts=* --syncmode=full --networkid=3151908 --port=30313 \
  ${el_boot:+--bootnodes="$el_boot"} >/dev/null

docker run -d --name range-sync-lh --network host \
  --entrypoint lighthouse \
  -v "$genesis:/genesis:ro" \
  -v "$lh_jwt:/jwt:ro" \
  "$LH_IMAGE" \
  bn \
  --testnet-dir /genesis \
  --datadir /tmp/lighthouse-range-sync \
  --disable-discovery \
  --boot-nodes "/ip4/127.0.0.1/tcp/9000/p2p/${our_peer}" \
  --target-peers 1 \
  --allow-insecure-genesis-sync \
  --execution-endpoint http://127.0.0.1:18552 \
  --execution-jwt /jwt/jwtsecret \
  --http --http-address 127.0.0.1 --http-port 5053 \
  --supernode \
  --disable-deposit-contract-sync \
  >/dev/null

sync_api=http://127.0.0.1:5053
for _ in $(seq 1 90); do
  curl -sf "$sync_api/eth/v1/node/health" >/dev/null && break
  sleep 2
done
curl -sf "$sync_api/eth/v1/node/health" >/dev/null

echo "waiting until Lighthouse imports the range" | tee -a "$log"
synced=0
for _ in $(seq 1 180); do
  shead=$(head_slot "$sync_api" || true)
  syncing=$(curl -sf "$sync_api/eth/v1/node/syncing" | jq -r '.data.is_syncing' || true)
  if [[ ${shead:-} =~ ^[0-9]+$ && $shead -gt $our_finalized && $syncing == false ]]; then
    synced=1
    break
  fi
  sleep 2
done
if [[ $synced -ne 1 ]]; then
  echo "Lighthouse did not import the blocks" >&2
  docker logs range-sync-lh >"$out/lighthouse.log" 2>&1 || true
  exit 1
fi
docker logs range-sync-lh >"$out/lighthouse.log" 2>&1 || true

python3 - "$out/facts.json" "$sync_api" "$lh_ref" "$our_peer" "$our_head" \
  "$our_finalized" "$start_slot" "$out/probe-fulu.log" "$out/probe-gloas.log" <<'PY'
import json, sys, urllib.request

out, sync, ref, our_peer, our_head, our_finalized, start_slot, fulu_log, gloas_log = sys.argv[1:]

def get(url):
    with urllib.request.urlopen(url, timeout=10) as fh:
        return json.load(fh)

peers_doc = get(sync + "/eth/v1/node/peers")
peers = []
for row in peers_doc.get("data") or []:
    if row.get("state") == "connected" and row.get("peer_id"):
        peers.append(row["peer_id"])

syncing = get(sync + "/eth/v1/node/syncing")["data"]
head = int(get(sync + "/eth/v1/beacon/headers/head")["data"]["header"]["message"]["slot"])

def probe_ok(path):
    text = open(path, encoding="utf-8").read()
    return "PASS" in text

digest_ok = probe_ok(fulu_log) and probe_ok(gloas_log)

slots = [8, 16, int(our_finalized), int(our_head)]
seen = []
for slot in slots:
    if slot not in seen:
        seen.append(slot)

def root_at(api, slot):
    try:
        return get(f"{api}/eth/v1/beacon/blocks/{slot}/root")["data"]["root"]
    except Exception:
        return None

def fork_of(slot):
    return "gloas" if slot >= 16 else "fulu"

blocks = []
for slot in seen:
    lh_root = root_at(sync, slot)
    ref_root = root_at(ref, slot)
    if lh_root is None or ref_root is None:
        continue
    digest = "ok" if digest_ok else "mismatch"
    blocks.append({
        "slot": slot,
        "fork": fork_of(slot),
        "lighthouse_root": lh_root,
        "reference_root": ref_root,
        "digest": digest,
        "expected_digest": "ok",
    })

facts = {
    "our_peer": our_peer,
    "our_imported": True,
    "our_head_slot": int(our_head),
    "our_finalized_slot": int(our_finalized),
    "start_slot": int(start_slot),
    "gloas_fork_slot": 16,
    "lighthouse_head_slot": head,
    "lighthouse_is_syncing": bool(syncing.get("is_syncing")),
    "lighthouse_peers": peers,
    "blocks": blocks,
}
open(out, "w", encoding="utf-8").write(json.dumps(facts) + "\n")
PY

eval_rc=0
python3 -I "$evalpy" "$out" | tee "$out/eval.txt" || eval_rc=${PIPESTATUS[0]}

{
  echo "# Lighthouse range-sync"
  echo
  echo "Build SHA: \`$sha\`"
  echo
  cat "$out/eval.txt"
  echo
  echo "Kurtosis args: \`testing/kurtosis/fulu-to-gloas.yaml\`."
  echo "The live run starts only after the lead OKs the host."
} >"$out/summary.md"
cat "$out/summary.md"
if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
  cat "$out/summary.md" >>"$GITHUB_STEP_SUMMARY"
fi
exit "$eval_rc"
