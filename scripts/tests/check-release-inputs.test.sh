#!/usr/bin/env bash
# Tests for scripts/check-release-inputs.sh. The rule tests live in
# crates/tools/ci-checks/src/release_inputs.rs. These cases check the wrapper:
# usage, a rustc release that is not the pin, and the real repository.
# Works on bash 3.2.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/../check-release-inputs.sh"
repo=$(cd "$here/../.." && pwd)

passed=0
failed=0

run_check() {
  local expect=$1 desc=$2 rc=0 out
  shift 2
  out=$(bash "$script" "$@" 2>&1) || rc=$?
  if [[ $rc -eq $expect ]]; then
    passed=$((passed + 1))
    echo "ok   - $desc"
  else
    failed=$((failed + 1))
    echo "FAIL - $desc (exit $rc, want $expect)"
    printf '%s\n' "$out" | sed 's/^/       /'
  fi
}

run_check 0 "help exits 0" --help
run_check 1 "rustc 1.99.0 is not the pin" --rustc-version "rustc 1.99.0 (abc 2026-09-28)"
run_check 0 "rustc 1.100.1 matches the pin" --rustc-version "rustc 1.100.1 (abc 2026-11-25)"
run_check 0 "the repository release inputs pass" --repo "$repo"
run_check 2 "an unknown flag fails" --not-a-flag

echo "$passed passed, $failed failed"
[[ $failed -eq 0 ]]
