#!/usr/bin/env bash
# The checks of the source and of the dependency graph that compile nothing.
# The fast set runs them together in some seconds. The full set runs each one with its own test.
# Each check runs, also after a failed one. Works on bash 3.2.
set -uo pipefail

cd "$(dirname "$0")/.." || exit 2

checks=(
  bls-features
  cl-chain-features
  dep-cycles
  fork-choice-testing
  kzg-loaders
  libp2p-revs
  m2a-deps
  setup-pin
  ssz-revs
  stamped-commits
  state-transition-deps
  stf-testing
  store-readonly
  store-schema-deps
  test-backends
  testkit-features
  verify-cache-deps
)
failed=0
for check in "${checks[@]}"; do
  if output=$(bash "scripts/check-$check.sh" 2>&1); then
    echo "ok   $check"
  else
    failed=$((failed + 1))
    echo "FAIL $check"
    printf '%s\n' "$output"
  fi
done
[ "$failed" -eq 0 ] || { echo "$failed of ${#checks[@]} source checks failed" >&2; exit 1; }
