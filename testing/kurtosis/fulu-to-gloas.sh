#!/usr/bin/env bash
# Fulu to Gloas Kurtosis fixture (issue 1531).
# Starts fulu-to-gloas.yaml, waits until the chain has finalized through the
# last slot of epoch 4, exports epochs 0-4, writes the tarball sha256, and
# runs the per-side domain check.
#
# Usage: testing/kurtosis/fulu-to-gloas.sh
# Env: ENCLAVE (default fulu-to-gloas), KEEP=1 leaves the enclave running.
# Run on a throwaway host. The script removes only its own enclave.
set -euo pipefail
case $0 in
  */*) here=${0%/*} ;;
  *) here=. ;;
esac
here=$(cd "$here" && pwd)
root=$(cd "$here/../.." && pwd)
PKG=github.com/ethpandaops/ethereum-package@3416a0252e5bc25a0d31d24fea9c46707447eb08
ENCLAVE=${ENCLAVE:-fulu-to-gloas}
ARGS="$here/fulu-to-gloas.yaml"
# Minimal preset: 8 slots per epoch. Epochs 0-4 end at slot 39.
EXPORT_SLOT=39
out="$root/target/kurtosis/fulu-to-gloas"

usage() {
  cat <<'EOF'
usage: testing/kurtosis/fulu-to-gloas.sh
       testing/kurtosis/fulu-to-gloas.sh --help

Runs the Fulu to Gloas Kurtosis fixture:
  1. Starts the enclave from fulu-to-gloas.yaml (GLOAS_FORK_EPOCH = 2).
  2. Waits until both CLs have finalized the last slot of epoch 4.
  3. Exports epochs 0-4 with block roots, fork versions and genesis_validators_root.
  4. Writes the export tarball and prints its sha256.
  5. Runs the per-side domain check on the export.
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

need kurtosis
need docker
need curl
need cargo
need python3
need jq
need tar
need sha256sum

if [[ ! -f $ARGS ]]; then
  echo "missing $ARGS" >&2
  exit 2
fi

mkdir -p "$out"
log="$out/run.log"
: >"$log"

teardown() {
  if [[ ${KEEP:-} == 1 ]]; then
    echo "KEEP=1: leave enclave $ENCLAVE running" | tee -a "$log"
    return 0
  fi
  kurtosis enclave rm -f "$ENCLAVE" >/dev/null 2>&1 || true
}
trap teardown EXIT

echo "starting enclave $ENCLAVE" | tee -a "$log"
kurtosis run --enclave "$ENCLAVE" "$PKG" --args-file "$ARGS" | tee -a "$log"

lh=$(kurtosis port print "$ENCLAVE" cl-1-lighthouse-geth http)
ls=$(kurtosis port print "$ENCLAVE" cl-2-lodestar-geth http)

finalized_slot() {
  curl -sf "$1/eth/v1/beacon/headers/finalized" | jq -r '.data.header.message.slot'
}

echo "waiting until both CLs finalize slot $EXPORT_SLOT (epochs 0-4)" | tee -a "$log"
ready=0
for _ in $(seq 1 120); do
  a=$(finalized_slot "$lh" || echo "")
  b=$(finalized_slot "$ls" || echo "")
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

# Confirm GLOAS_FORK_EPOCH is 2 on both CLs.
for api in "$lh" "$ls"; do
  epoch=$(curl -sf "$api/eth/v1/config/spec" | jq -r '.data.GLOAS_FORK_EPOCH')
  if [[ $epoch != 2 ]]; then
    echo "GLOAS_FORK_EPOCH is $epoch, want 2" >&2
    exit 1
  fi
done

genesis="$out/genesis"
rm -rf "$genesis"
kurtosis files download "$ENCLAVE" el_cl_genesis_data "$genesis"
chmod go-w "$genesis/config.yaml" "$genesis/genesis.ssz"

cargo build --release --locked --manifest-path "$root/Cargo.toml" \
  -p testkit --features domain-check --bin export-blocks
bin="$root/target/release/export-blocks"

image_args=()
while IFS= read -r image; do
  image_args+=(--image "$image")
done < <(grep -oE '[A-Za-z0-9./_-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}' "$ARGS" | sort -u)

export_root="$out/export"
rm -rf "$export_root"
mkdir -p "$export_root"

set -o pipefail
"$bin" export --api "$lh" --config "$genesis/config.yaml" --devnet "$ENCLAVE" \
  --source cl-1-lighthouse-geth --to "$EXPORT_SLOT" --out "$export_root/lighthouse" \
  "${image_args[@]}" | tee -a "$log" | tee "$out/lighthouse.summary"
"$bin" export --api "$ls" --config "$genesis/config.yaml" --devnet "$ENCLAVE" \
  --source cl-2-lodestar-geth --to "$EXPORT_SLOT" --out "$export_root/lodestar" \
  "${image_args[@]}" | tee -a "$log" | tee "$out/lodestar.summary"

lh_sha=$(awk '{print $NF}' "$out/lighthouse.summary")
ls_sha=$(awk '{print $NF}' "$out/lodestar.summary")
"$bin" verify --sha256 "$lh_sha" "$export_root/lighthouse/$ENCLAVE" | tee -a "$log"
"$bin" verify --sha256 "$ls_sha" "$export_root/lodestar/$ENCLAVE" | tee -a "$log"
"$bin" diff --sha256-a "$lh_sha" --sha256-b "$ls_sha" \
  "$export_root/lighthouse/$ENCLAVE" "$export_root/lodestar/$ENCLAVE" | tee -a "$log"

# Per-side domain check: every exported block uses its own fork's domain.
bash "$here/check-domains.sh" --sha256 "$lh_sha" "$export_root/lighthouse/$ENCLAVE" | tee -a "$log"
bash "$here/check-domains.sh" --sha256 "$ls_sha" "$export_root/lodestar/$ENCLAVE" | tee -a "$log"

tarball="$out/fulu-to-gloas-export.tar.gz"
tar -C "$export_root/lighthouse" -czf "$tarball" "$ENCLAVE"
digest=$(sha256sum "$tarball" | awk '{print $1}')
echo "tarball $tarball sha256 $digest" | tee -a "$log"
echo "export_sha256 lighthouse $lh_sha lodestar $ls_sha" | tee -a "$log"
echo "fulu-to-gloas: PASS" | tee -a "$log"
