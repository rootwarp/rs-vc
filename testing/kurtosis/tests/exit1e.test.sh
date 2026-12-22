#!/usr/bin/env bash
# Offline tests for testing/kurtosis/exit1e.sh. No enclave starts.
# Run: bash testing/kurtosis/tests/exit1e.test.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/../exit1e.sh"
root=$(cd "$here/../../.." && pwd)
passed=0 failed=0
ok() { passed=$((passed + 1)); echo "ok   - $1"; }
bad() { failed=$((failed + 1)); echo "FAIL - $1"; [[ -n ${2:-} ]] && printf '%s\n' "$2" | sed 's/^/       /'; }
if [[ ! -f $script ]]; then echo "FAIL - testing/kurtosis/exit1e.sh is missing"; exit 1; fi
text=$(cat "$script")
if grep -Fq 'exit9.sh' <<<"$text" && grep -Fq 'EXIT_HARNESS=exit1e' <<<"$text"; then
  ok "exit1e.sh reuses exit9.sh"
else
  bad "exit1e.sh reuses exit9.sh"
fi
help=$(bash "$script" --help 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 ]] && grep -Fq 'exit 1e' <<<"$help"; then ok "--help exits 0"; else bad "--help exits 0" "exit $rc"$'\n'"$help"; fi
out=$(bash "$script" --check-config 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 ]] && grep -Fq 'ARCH §7a commit' <<<"$out"; then
  ok "the recorded ARCH §7a commit passes"
else
  bad "the recorded ARCH §7a commit passes" "exit $rc"$'\n'"$out"
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
badcfg="$tmp/bad.toml"
sed 's/arch_7a_commit = "99dff6b4272b905dfcfe6c104f6b9bf7938701ed"/arch_7a_commit = "0000000000000000000000000000000000000000"/' "$root/testing/kurtosis/arch-7a.toml" >"$badcfg"
out=$(EXIT9_CONFIG="$badcfg" bash "$script" --check-config 2>&1) && rc=0 || rc=$?
if [[ $rc -ne 0 ]] && grep -Fq 'ARCH §7a commit' <<<"$out"; then
  ok "a run config with another ARCH commit fails"
else
  bad "a run config with another ARCH commit fails" "exit $rc"$'\n'"$out"
fi
nine=$(bash "$root/testing/kurtosis/exit9.sh" --help 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 ]] && grep -Fq 'exit 9' <<<"$nine"; then
  ok "exit9.sh still names exit 9"
else
  bad "exit9.sh still names exit 9" "exit $rc"$'\n'"$nine"
fi
echo "$passed passed, $failed failed"
[[ $failed -eq 0 ]]
