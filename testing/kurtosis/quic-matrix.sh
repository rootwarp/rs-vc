#!/usr/bin/env bash
# Starts (or reuses) a two-Lighthouse Kurtosis enclave and runs transport::tests::matrix.
# The test dials one peer on QUIC and one on TCP, then accepts one inbound connection
# on each transport, and asserts p2p_peers{direction,transport}.
#
# Usage: testing/kurtosis/quic-matrix.sh
# Env: ENCLAVE (default quic-matrix), KEEP=1 leaves the enclave running.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
PKG=github.com/ethpandaops/ethereum-package@3416a0252e5bc25a0d31d24fea9c46707447eb08
ENCLAVE=${ENCLAVE:-quic-matrix}
out="$root/target/kurtosis/quic-matrix"
mkdir -p "$out"

need() {
  command -v "$1" >/dev/null || {
    echo "missing $1" >&2
    exit 2
  }
}
need kurtosis
need docker
need curl
need cargo

if ! kurtosis enclave ls | awk '$2 == "'"$ENCLAVE"'" {found=1} END {exit !found}'; then
  kurtosis run --enclave "$ENCLAVE" "$PKG" --args-file "$here/quic-matrix.yaml"
fi

api_of() {
  kurtosis port print "$ENCLAVE" "$1" http | awk '/^http:\/\// {print; exit}'
}

wait_api() {
  local api=$1
  local i
  for i in $(seq 1 90); do
    if curl -sf "$api/eth/v1/node/health" >/dev/null; then
      return 0
    fi
    sleep 2
  done
  echo "beacon API $api did not become ready" >&2
  exit 1
}

api1=$(api_of cl-1-lighthouse-geth)
api2=$(api_of cl-2-lighthouse-geth)
wait_api "$api1"
wait_api "$api2"

genesis="$out/genesis"
rm -rf "$genesis"
kurtosis files download "$ENCLAVE" el_cl_genesis_data "$genesis"
chmod go-w "$genesis/config.yaml" "$genesis/genesis.ssz"

container_of() {
  docker ps --format '{{.Names}}' | awk -v p="$1" 'index($0, p)==1 {print; exit}'
}
ip_of() {
  docker inspect "$1" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}'
}
gw_of() {
  docker inspect "$1" --format '{{range .NetworkSettings.Networks}}{{.Gateway}}{{end}}'
}

c1=$(container_of cl-1-lighthouse-geth)
c2=$(container_of cl-2-lighthouse-geth)
ip1=$(ip_of "$c1")
ip2=$(ip_of "$c2")
gateway=$(gw_of "$c1")
peer1=$(curl -sf "$api1/eth/v1/node/identity" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["peer_id"])')
peer2=$(curl -sf "$api2/eth/v1/node/identity" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["peer_id"])')

facts="$out/facts"
cat >"$facts" <<EOF
network_dir=$genesis
gateway=$gateway
api1=$api1
api2=$api2
quic1=/ip4/$ip1/udp/9001/quic-v1/p2p/$peer1
tcp2=/ip4/$ip2/tcp/9000/p2p/$peer2
EOF

echo "facts: $facts"
cat "$facts"

cd "$root"
RVC_QUIC_MATRIX="$facts" cargo nextest run -p cl-p2p --lib --all-features --run-ignored only \
  -E 'test(=transport::tests::matrix)' --nocapture

if [[ "${KEEP:-1}" != 1 ]]; then
  kurtosis enclave rm -f "$ENCLAVE"
fi
