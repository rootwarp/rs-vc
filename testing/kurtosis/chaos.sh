#!/usr/bin/env bash
# AC8 chaos of issues 1569 and 1618: SIGKILL cl-chain for 1 epoch, for 2 epochs,
# and for 2 epochs + 1 slot. cl-p2p stays up. The script samples peers, Goodbye,
# /eth/v1/node/syncing and head lag every slot. The evaluator prints the
# criteria table.
#
# Usage: testing/kurtosis/chaos.sh
#        testing/kurtosis/chaos.sh --eval-only DIR
# Env: ENCLAVE (default chaos), KEEP=1 leaves the enclave running.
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
ENCLAVE=${ENCLAVE:-chaos}
out="$root/target/kurtosis/chaos"
GETH_IMAGE=ethereum/client-go:v1.17.8@sha256:abf3605177f8bdcfce436985a8054cca4ae59256323a4ffb72c56c04f3d1fadd
NODE_ID=0xc0a6c424ac7157ae408398df7e5f4552091a69125d5dfcb7b8c2659029395bdf
cfg_dir=${CHAOS_CFG_DIR:-/etc/ethswarm}

usage() {
  cat <<'EOF'
usage: testing/kurtosis/chaos.sh
       testing/kurtosis/chaos.sh --eval-only DIR
       testing/kurtosis/chaos.sh --help

Runs the AC8 chaos faults on a Kurtosis enclave:
  1. SIGKILL cl-chain for 1 epoch, twice.
  2. SIGKILL cl-chain for 2 epochs, twice.
  3. SIGKILL cl-chain for 2 epochs + 1 slot, once.
cl-p2p stays running. systemd starts cl-chain after each outage.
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
  python3 -I "$here/lib/chaos_eval.py" "$2" || eval_only_rc=$?
  exit "$eval_only_rc"
fi
if [[ $# -ne 0 ]]; then
  usage >&2
  exit 2
fi

# wipe_node deletes these paths. The marker says this script created the tree.
# Tests set CHAOS_NODE_ROOT to a temp directory. A real run leaves it empty.
node_root=${CHAOS_NODE_ROOT:-}
node_root=${node_root%/}
MARKER=$node_root/etc/ethswarm/.chaos-fixture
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
  echo "chaos.sh refuses to delete node files that it did not create." >&2
  echo "A production path exists and has no chaos marker." >&2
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
  if [[ $(id -u) -eq 0 ]] && getent group ethswarm-sync >/dev/null; then
    chown "root:ethswarm-sync" "$cfg_dir/anchor-fetch.toml"
  fi
}

# slot_seconds reads SLOTS_PER_EPOCH and the slot duration from a Beacon API spec document.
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

require_mainnet_timing() {
  local slot=$1 slots=$2
  if [[ $slot -eq 12 && $slots -eq 32 ]]; then
    return 0
  fi
  echo "chaos.sh needs mainnet timing: 12 s slots and 32 slots per epoch" >&2
  echo "the spec reports ${slot} s slots and ${slots} slots per epoch" >&2
  return 1
}

now_s() {
  python3 -c 'import time; print(f"{time.time():.6f}")'
}

sleep_until() {
  python3 -c 'import sys,time
deadline=float(sys.argv[1])
remain=deadline-time.time()
if remain>0:
    time.sleep(remain)
' "$1"
}

journal_mark() {
  local line cursor
  line=$(journalctl -u ethswarm-p2p.service -n 1 --show-cursor --no-pager -o cat 2>/dev/null \
    | awk '/^-- cursor: / {print; exit}')
  cursor=${line#-- cursor: }
  if [[ -n $cursor && $cursor != "$line" ]]; then
    printf 'cursor:%s\n' "$cursor"
    return 0
  fi
  printf 'since:%s\n' "$(date -u '+%Y-%m-%d %H:%M:%S')"
}

journalctl_p2p() {
  local mark=$1
  case $mark in
    cursor:*)
      journalctl -u ethswarm-p2p.service -o cat --no-pager --after-cursor "${mark#cursor:}"
      ;;
    since:*)
      journalctl -u ethswarm-p2p.service -o cat --no-pager --since "${mark#since:}"
      ;;
    *)
      echo "journal mark is missing" >&2
      return 1
      ;;
  esac
}

journal_export() {
  journalctl_p2p "$1"
}

goodbye3_count() {
  journalctl_p2p "$1" | python3 -c '
import json,sys
n=0
for line in sys.stdin:
    line=line.strip()
    if not line.startswith("{"):
        continue
    try:
        row=json.loads(line)
    except ValueError:
        continue
    fields=row.get("fields") or {}
    if fields.get("message")=="goodbye_sent" and fields.get("reason")==3:
        n+=1
print(n)
'
}

# finalized_of reads the finalized state, which is the checkpoint cl-sync validates.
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

# wait_checkpoint polls both reference CLs until they share one non-zero finalized checkpoint.
wait_checkpoint() {
  local api_a=$1 api_b=$2
  local checkpoint='' epoch_a='' root_a='' epoch_b='' root_b=''
  local zero_root=0x0000000000000000000000000000000000000000000000000000000000000000
  local _
  for _ in $(seq 1 240); do
    epoch_a=''
    root_a=''
    epoch_b=''
    root_b=''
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

if [[ ${CHAOS_LIB_ONLY:-} == 1 ]]; then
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
need systemctl
need journalctl

if [[ $(id -u) -ne 0 ]]; then
  echo "chaos.sh needs root" >&2
  exit 2
fi

mkdir -p "$out"
sha=${GITHUB_SHA:-}
if [[ -z $sha ]]; then
  sha=$(git -C "$root" rev-parse HEAD)
fi
echo "$sha" >"$out/sha"

cleanup() {
  systemctl stop ethswarm.target >/dev/null 2>&1 || true
  docker rm -f chaos-el >/dev/null 2>&1 || true
  if [[ ${KEEP:-0} != 1 ]]; then
    kurtosis enclave rm -f "$ENCLAVE" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

if ! kurtosis enclave ls | awk '$2 == "'"$ENCLAVE"'" {found=1} END {exit !found}'; then
  kurtosis run --enclave "$ENCLAVE" "$PKG" --args-file "$here/chaos.yaml" \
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

curl -sf "$api_ref/eth/v1/config/spec" >"$out/spec.json"
read -r SLOT_SECS SLOTS_PER_EPOCH < <(slot_seconds "$out/spec.json")
require_mainnet_timing "$SLOT_SECS" "$SLOTS_PER_EPOCH"

echo "building the node"
(
  cd "$root"
  cargo build --locked -p cl-node -p cl-verify -p cl-engine -p cl-chain -p cl-store \
    -p cl-discv5 -p cl-p2p -p cl-sync -p cl-api
)
bin_dir=/usr/local/lib/ethswarm-chaos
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
  printf '%s\n' 'chaos fixture' | write_file "$MARKER" 0644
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

# Dedicated EL for our node. The reference CLs keep their own ELs.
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
docker rm -f chaos-el >/dev/null 2>&1 || true
docker run -d --name chaos-el --network "kt-$ENCLAVE" \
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

# Reference CL peers on the published TCP ports.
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
"$bin_dir/cl-node" units --out "$units" --network chaos --bin-dir "$bin_dir"
install -m 0644 "$units"/* /etc/systemd/system/
systemctl daemon-reload
systemctl start ethswarm.target

api=http://127.0.0.1:5052
for _ in $(seq 1 180); do
  curl -sf "$api/eth/v1/node/health" >/dev/null && break
  sleep 1
done
curl -sf "$api/eth/v1/node/health" >/dev/null

peer_count() {
  curl -sf "$api/eth/v1/node/peer_count" \
    | python3 -c 'import json,sys; print(int(json.load(sys.stdin)["data"]["connected"]))'
}

head_slot() {
  curl -sf "$1/eth/v1/beacon/headers/head" \
    | python3 -c 'import json,sys; print(int(json.load(sys.stdin)["data"]["header"]["message"]["slot"]))'
}

syncing_json() {
  curl -sf "$api/eth/v1/node/syncing"
}

wait_peers() {
  local got=0
  for _ in $(seq 1 120); do
    got=$(peer_count || true)
    if [[ ${got:-0} -ge 2 ]]; then
      return 0
    fi
    sleep 1
  done
  echo "peer count stayed at ${got:-none}" >&2
  return 1
}

wait_head() {
  local href ohead lag syncing
  for _ in $(seq 1 180); do
    syncing=$(syncing_json || true)
    href=$(head_slot "$api_ref" || true)
    ohead=$(python3 -c 'import json,sys; print(int(json.load(sys.stdin)["data"]["head_slot"]))' <<<"${syncing:-}" 2>/dev/null || true)
    if [[ ${href:-} =~ ^[0-9]+$ && ${ohead:-} =~ ^[0-9]+$ ]]; then
      lag=$((href - ohead))
      if [[ $lag -ge 0 && $lag -le 2 ]]; then
        return 0
      fi
    fi
    sleep 2
  done
  echo "the node did not reach head before the first fault" >&2
  return 1
}

sample() {
  local dest=$1 phase=$2 pre=$3 mark=$4
  local peers syncing href ohead lag g3 slot sampled
  peers=$(peer_count)
  syncing=$(syncing_json)
  href=$(head_slot "$api_ref")
  ohead=$(python3 -c 'import json,sys; print(int(json.load(sys.stdin)["data"]["head_slot"]))' <<<"$syncing")
  lag=$((href - ohead))
  if [[ $lag -lt 0 ]]; then
    lag=0
  fi
  g3=$(goodbye3_count "$mark")
  slot=$href
  sampled=$(now_s)
  python3 - "$dest" "$phase" "$slot" "$peers" "$pre" "$g3" "$lag" "$syncing" "$sampled" <<'PY'
import json, sys
dest, phase, slot, peers, pre, g3, lag, syncing, sampled = sys.argv[1:]
body = json.loads(syncing)
row = {
    "phase": phase,
    "slot": int(slot),
    "sampled_at": float(sampled),
    "peers": int(peers),
    "pre_fault_peers": int(pre),
    "goodbye3": int(g3),
    "is_syncing": bool(body["data"]["is_syncing"]),
    "head_lag": int(lag),
}
with open(dest, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(row) + "\n")
PY
}

sample_until() {
  local dest=$1 phase=$2 pre=$3 mark=$4 deadline=$5
  local next
  next=$(now_s)
  while python3 -c 'import sys,time; raise SystemExit(0 if time.time() < float(sys.argv[1]) else 1)' "$deadline"; do
    sample "$dest" "$phase" "$pre" "$mark"
    next=$(python3 -c 'import sys; print(float(sys.argv[1]) + float(sys.argv[2]))' "$next" "$SLOT_SECS")
    if python3 -c 'import sys; raise SystemExit(0 if float(sys.argv[1]) >= float(sys.argv[2]) else 1)' "$next" "$deadline"; then
      sleep_until "$deadline"
      break
    fi
    sleep_until "$next"
  done
}

# Hold cl-chain down. Restart=on-failure must not start it during the outage.
kill_chain() {
  local pid
  pid=$(systemctl show -p MainPID --value ethswarm-chain.service)
  if [[ $pid =~ ^[1-9][0-9]*$ ]]; then
    kill -9 "$pid"
  fi
  systemctl stop ethswarm-chain.service
  if ! systemctl is-active --quiet ethswarm-p2p.service; then
    echo "cl-p2p stopped after the cl-chain kill" >&2
    return 1
  fi
}

run_outage() {
  local name=$1 epochs=$2 extra_slots=${3:-0}
  local dir="$out/$name"
  mkdir -p "$dir"
  : >"$dir/samples.jsonl"
  wait_peers
  wait_head
  local pre mark kill_at restart_issued_at deadline recover_deadline
  local outage_slots recover_epochs
  pre=$(peer_count)
  echo "$pre" >"$dir/pre_fault_peers"
  mark=$(journal_mark)
  printf '%s\n' "$mark" >"$dir/journal_mark"
  kill_at=$(now_s)
  printf '%s\n' "$kill_at" >"$dir/kill_at"
  kill_chain
  outage_slots=$((epochs * SLOTS_PER_EPOCH + extra_slots))
  deadline=$(python3 -c 'import sys; print(float(sys.argv[1]) + int(sys.argv[2]) * int(sys.argv[3]))' \
    "$kill_at" "$outage_slots" "$SLOT_SECS")
  sample_until "$dir/samples.jsonl" outage "$pre" "$mark" "$deadline"
  restart_issued_at=$(now_s)
  printf '%s\n' "$restart_issued_at" >"$dir/restart_issued_at"
  python3 - "$dir/timing.json" "$epochs" "$extra_slots" "$outage_slots" "$SLOT_SECS" "$SLOTS_PER_EPOCH" "$kill_at" "$restart_issued_at" <<'PY'
import json, sys
path, epochs, extra_slots, outage_slots, slot_secs, slots, kill_at, restart = sys.argv[1:]
doc = {
    "epochs": int(epochs),
    "extra_slots": int(extra_slots),
    "outage_slots": int(outage_slots),
    "slot_secs": int(slot_secs),
    "slots_per_epoch": int(slots),
    "kill_at": float(kill_at),
    "restart_issued_at": float(restart),
}
open(path, "w", encoding="utf-8").write(json.dumps(doc) + "\n")
PY
  systemctl start --no-block ethswarm-chain.service
  # The 1-epoch and 2-epoch runs sample 2 epochs after restart.
  # The 2 epochs + 1 slot run samples 3 epochs for catch-up, then 2 epochs
  # of peer recovery after the node can return to head.
  recover_epochs=2
  if [[ $extra_slots -gt 0 ]]; then
    recover_epochs=5
  fi
  recover_deadline=$(python3 -c 'import sys; print(float(sys.argv[1]) + int(sys.argv[2]) * int(sys.argv[3]) * int(sys.argv[4]))' \
    "$restart_issued_at" "$recover_epochs" "$SLOTS_PER_EPOCH" "$SLOT_SECS")
  sample_until "$dir/samples.jsonl" recover "$pre" "$mark" "$recover_deadline"
  journal_export "$mark" >"$dir/churn.log"
  journal_export "$mark" >"$dir/goodbye.log"
}

wait_peers
wait_head
run_outage 1epoch-1 1
run_outage 1epoch-2 1
run_outage 2epoch-1 2
run_outage 2epoch-2 2
run_outage 2epoch1slot 2 1

eval_rc=0
python3 -I "$here/lib/chaos_eval.py" "$out" | tee "$out/eval.txt" || eval_rc=${PIPESTATUS[0]}

{
  echo "# AC8 chaos"
  echo
  echo "Build SHA: \`$sha\`"
  echo
  cat "$out/eval.txt"
  echo
  echo "Kurtosis args: \`testing/kurtosis/chaos.yaml\`."
  echo "Peer-churn logs are A3 evidence under each run directory."
} >"$out/summary.md"
cat "$out/summary.md"
if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
  cat "$out/summary.md" >>"$GITHUB_STEP_SUMMARY"
fi
cleanup
trap - EXIT
exit "$eval_rc"
