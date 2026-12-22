#!/usr/bin/env bash
# Per-side proposer-domain check of a Fulu to Gloas export (issue 1531).
# Each post-genesis block must verify with the domain of its own fork.
# A block re-signed with the other fork's domain fails.
#
# Usage: testing/kurtosis/check-domains.sh [--sha256 HEX] EXPORT_DIR
set -euo pipefail
case $0 in
  */*) here=${0%/*} ;;
  *) here=. ;;
esac
here=$(cd "$here" && pwd)
root=$(cd "$here/../.." && pwd)

usage() {
  cat <<'EOF'
usage: testing/kurtosis/check-domains.sh [--sha256 HEX] EXPORT_DIR

Opens EXPORT_DIR and verifies every post-genesis block with the proposer
domain of that block's fork. --sha256 is the export_sha256 from the run log.
EOF
}

if [[ ${1:-} == --help || ${1:-} == -h ]]; then
  usage
  exit 0
fi

pin=()
if [[ ${1:-} == --sha256 ]]; then
  if [[ $# -lt 3 ]]; then
    usage >&2
    exit 64
  fi
  pin=(--sha256 "$2")
  shift 2
fi
if [[ $# -ne 1 ]]; then
  usage >&2
  exit 64
fi
dir=$1

if ! command -v cargo >/dev/null; then
  for bin in /home/runner/.cargo/bin /usr/local/cargo/bin "${HOME}/.cargo/bin"; do
    if [[ -x $bin/cargo ]]; then
      PATH="$bin:$PATH"
      export PATH
      break
    fi
  done
fi
command -v cargo >/dev/null || {
  echo "missing cargo" >&2
  exit 2
}

exec cargo run --quiet --locked --manifest-path "$root/Cargo.toml" \
  -p testkit --features domain-check --bin export-blocks -- \
  check-domains "${pin[@]}" "$dir"
