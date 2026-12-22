#!/usr/bin/env bash
# Offline tests for testing/kurtosis/memload.sh. Kurtosis, Docker, systemd and
# the node binaries are stubs. No enclave starts.
# Run: bash testing/kurtosis/tests/memload.test.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/../memload.sh"
eval_py="$here/../lib/memload.py"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
passed=0 failed=0
ok() { passed=$((passed + 1)); echo "ok   - $1"; }
bad() { failed=$((failed + 1)); echo "FAIL - $1"; if [[ -n ${2:-} ]]; then printf '%s\n' "$2" | sed 's/^/       /'; fi; }
if [[ ! -f $script ]]; then echo "FAIL - testing/kurtosis/memload.sh is missing"; exit 1; fi
if [[ ! -f $eval_py ]]; then echo "FAIL - testing/kurtosis/lib/memload.py is missing"; exit 1; fi
text=$(cat "$script")
for needle in \
  'api-flood' \
  'memory.current' \
  'memory.events' \
  'oom_kill' \
  'MemoryHigh' \
  'MemoryMax' \
  'node_id' \
  'ethswarm.target' \
  'custody_group_count' \
  'column-backfill.json' \
  'NRestarts' \
  'memory.peak' \
  '5'; do

  if grep -Fq "$needle" <<<"$text"; then ok "the script names $needle"; else bad "the script names $needle"; fi
done
if grep -Fq 'cl-node launch' <<<"$text"; then
  bad "the script starts the node with systemd units, so each service has its own cgroup"
else
  ok "the script starts the node with systemd units, so each service has its own cgroup"
fi
if grep -Eq 'MemoryMax=4G|MemoryMax=2G' <<<"$text"; then
  bad "the script does not raise a MemoryMax cap"
else
  ok "the script does not raise a MemoryMax cap"
fi
if grep -Fq 'data_column_sidecars' <<<"$text"; then
  bad "the script does not probe the unserved column debug path"
else
  ok "the script does not probe the unserved column debug path"
fi
if grep -Fq 'custody_group_count = 128' <<<"$text"; then
  ok "the [sync] table sets custody_group_count to 128"
else
  bad "the [sync] table sets custody_group_count to 128"
fi
stubs="$tmp/stubs"
mkdir -p "$stubs"
out=$(PATH="$stubs" /bin/bash "$script" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 2 ]] && grep -Fq 'kurtosis' <<<"$out"; then ok "a missing kurtosis exits 2"; else bad "a missing kurtosis exits 2" "exit $rc"$'\n'"$out"; fi
help=$(bash "$script" --help 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 ]] && grep -Fq 'ARCH §9' <<<"$help"; then ok "--help exits 0"; else bad "--help exits 0" "exit $rc"$'\n'"$help"; fi
run_script() { PATH="$stubs" MEMLOAD_NODE_ROOT="$1" /bin/bash "$script"; }
unmarked="$tmp/unmarked"
secret="$unmarked/etc/ethswarm/credentials/jwt"
mkdir -p "$(dirname "$secret")"
printf '%s\n' 'keep-this-secret' >"$secret"
out=$(run_script "$unmarked" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 2 ]] && grep -Fq 'refuses to delete' <<<"$out" && [[ $(cat "$secret") == keep-this-secret ]]; then
  ok "an unmarked production path exits 2 and is not deleted"
else
  bad "an unmarked production path exits 2 and is not deleted" "exit $rc"$'\n'"$out"
fi
marked_root="$tmp/marked-run"
marked_secret="$marked_root/etc/ethswarm/credentials/jwt"
mkdir -p "$(dirname "$marked_secret")"
printf '%s\n' 'keep-this-secret' >"$marked_secret"
printf '%s\n' 'memload fixture' >"$marked_root/etc/ethswarm/.memload-fixture"
out=$(run_script "$marked_root" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 2 ]] && grep -Fq 'missing kurtosis' <<<"$out" && ! grep -Fq 'refuses to delete' <<<"$out" && [[ $(cat "$marked_secret") == keep-this-secret ]]; then
  ok "a marked tree proceeds past the host check"
else
  bad "a marked tree proceeds past the host check" "exit $rc"$'\n'"$out"
fi
if grep -Fq -- '--eval-only' <<<"$text"; then ok "the script can evaluate a finished run"; else bad "the script can evaluate a finished run"; fi
echo "$passed passed, $failed failed"
[[ $failed -eq 0 ]]
