#!/usr/bin/env bash
# Run one part of the full test run on one group of crates (scripts/ci_test_group.py).
# Each part has the same packages and features, so it uses the build of the first one.
#
# Usage: TEST_GROUP=<bn-1|bn-2|vc> scripts/ci-test-group.sh <tests|doctests|fork-transition|contract>
#   tests            the tests of the group
#   doctests         its doctests, which nextest does not run
#   fork-transition  fails when a filter of `make check-fork-transition` matches no test
#   contract         every landed service of the group runs the ipc contract suite
# Works on bash 3.2.
set -euo pipefail

if [ "$#" -ne 1 ] || [ -z "${TEST_GROUP:-}" ]; then
  echo "usage: TEST_GROUP=<bn-1|bn-2|vc> ci-test-group.sh <tests|doctests|fork-transition|contract>" >&2
  exit 2
fi
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

selection=$(python3 scripts/ci_test_group.py "$TEST_GROUP")
packages=()
while IFS= read -r argument; do
  packages+=("$argument")
done <<<"$selection"

case "$1" in
  tests)
    echo "selection: ${packages[*]}"
    cargo nextest run --locked --all-features "${packages[@]}"
    ;;
  doctests)
    cargo test --locked --all-features --doc "${packages[@]}"
    ;;
  fork-transition)
    make check-fork-transition NEXTEST_PACKAGES="${packages[*]}"
    ;;
  contract)
    export NEXTEST_PACKAGES="${packages[*]}"
    bash scripts/tests/check-contract-tests.test.sh
    bash scripts/check-contract-tests.sh
    ;;
  *)
    echo "ERROR: unknown part $1" >&2
    exit 2
    ;;
esac
