#!/usr/bin/env bash
# Fail unless the release build's inputs are pinned.
# The rules live in crates/tools/ci-checks/src/release_inputs.rs.
# Usage: scripts/check-release-inputs.sh [--repo DIR] [--rustc-version TEXT | --installed-rustc]
# Exit: 0 clean, 1 a finding, 2 usage, 3 the checker did not run or a file could not be read.
# Works on bash 3.2.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
has_repo=0
for arg in "$@"; do
  if [[ $arg == --repo ]]; then
    has_repo=1
  fi
done
if [[ $has_repo -eq 0 ]]; then
  set -- --repo "$root" "$@"
fi

rc=0
cargo run --quiet --locked --manifest-path "$root/Cargo.toml" \
  -p ci-checks --bin check-release-inputs -- "$@" || rc=$?
case $rc in
  0 | 1 | 2 | 3) exit "$rc" ;;
  *) echo "ERROR: the release-input checker did not run (exit $rc)" >&2; exit 3 ;;
esac
