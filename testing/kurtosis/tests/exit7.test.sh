#!/usr/bin/env bash
# Offline tests for testing/kurtosis/exit7.sh. Kurtosis, Docker and the node
# binaries are stubs. No enclave starts. Run: bash testing/kurtosis/tests/exit7.test.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/../exit7.sh"
evalpy="$here/../lib/exit7.py"
args="$here/../adversarial-epbs.yaml"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
passed=0 failed=0
ok() { passed=$((passed + 1)); echo "ok   - $1"; }
bad() {
  failed=$((failed + 1))
  echo "FAIL - $1"
  if [[ -n ${2:-} ]]; then
    printf '%s\n' "$2" | sed 's/^/       /'
  fi
}

if [[ ! -f $script ]]; then echo "FAIL - testing/kurtosis/exit7.sh is missing"; exit 1; fi
if [[ ! -f $evalpy ]]; then echo "FAIL - testing/kurtosis/lib/exit7.py is missing"; exit 1; fi
if [[ ! -f $args ]]; then echo "FAIL - testing/kurtosis/adversarial-epbs.yaml is missing"; exit 1; fi

text=$(cat "$script")
for needle in \
  'adversarial-epbs.yaml' \
  'withholding' \
  'late_reveal' \
  'substitution' \
  'equivocation' \
  'ptc_timing' \
  'boost_manipulation' \
  'payload_status' \
  'MemoryMax' \
  'cl-node'
do
  if grep -Fq "$needle" <<<"$text"; then ok "the script names $needle"; else bad "the script names $needle"; fi
done

stubs="$tmp/stubs"
mkdir -p "$stubs"
out=$(PATH="$stubs" /bin/bash "$script" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 2 ]] && grep -Fq 'kurtosis' <<<"$out"; then ok "a missing kurtosis exits 2"; else bad "a missing kurtosis exits 2" "exit $rc"$'\n'"$out"; fi

help=$(bash "$script" --help 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 ]] && grep -Fq 'exit 7' <<<"$help"; then ok "--help exits 0"; else bad "--help exits 0" "exit $rc"$'\n'"$help"; fi

run_script() { PATH="$stubs" EXIT7_NODE_ROOT="$1" /bin/bash "$script"; }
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
printf '%s\n' 'exit7 fixture' >"$marked_root/etc/ethswarm/.exit7-fixture"
out=$(run_script "$marked_root" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 2 ]] && grep -Fq 'missing kurtosis' <<<"$out" && ! grep -Fq 'refuses to delete' <<<"$out" && [[ $(cat "$marked_secret") == keep-this-secret ]]; then
  ok "a marked tree proceeds past the host check"
else
  bad "a marked tree proceeds past the host check" "exit $rc"$'\n'"$out"
fi

check() { if eval "$1"; then ok "$2"; else bad "$2"; fi; }
check "grep -Fq '/eth/v1/beacon/headers/finalized' \"\$script\" && ! grep -Fq 'states/head/finality_checkpoints' \"\$script\"" "the script reads finality from headers/finalized"
check "grep -Fq 'head_v2' \"\$script\" && grep -Fq 'payload_status' \"\$script\"" "the script reads payload_status from head_v2"
check "grep -F 'drive.log' \"\$script\" | grep -vq '|| true'" "a failed action-plan POST fails the scenario"
check "grep -Fq 'exit7-equivocate' \"\$script\" && grep -Fq 'boost_manipulation' \"\$script\"" "the script drives equivocation and boost manipulation"
check "grep -Fq \"wait_slot_ms \\\"\\\$next\\\" 1500\" \"\$script\" && ! grep -Fq \"wait_slot_ms \\\"\\\$next\\\" 4500\" \"\$script\"" "boost manipulation publishes the second block before the boost cutoff"
check "awk '/headers\\?slot=\\\$next/{h=NR} /docker pause \"\\\$vc1\"/{p=NR} END{exit !(h && p && h<p)}' \"\$script\"" "boost manipulation pauses the VCs after the first block header"
check "grep -Fq 'EXIT7_API=\$api2' \"\$script\"" "the helper waits until Lodestar shows the second root"
check "grep -F \"wait \\\"\\\$watch_pid\\\"\" \"\$script\" | grep -vq '|| true' && grep -Fq 'the watch file is incomplete' \"\$script\" && grep -Fq \"\\\"\\\$name\\\"\" \"\$script\"" "a failed watcher or an incomplete watch file fails the scenario"
check "grep -Fq 'evalpy\" known' \"\$script\" && ! grep -Fq \"headers/\\\$((slot - 1))\" \"\$script\"" "the known-block probe walks back to a revealed block"
check "grep -Fq 'PTC_COVER_MS' \"\$script\" && grep -Fq 'wait_slot_ms' \"\$script\"" "the PTC pause covers the PTC deadline of the target slot"
evaltxt=$(cat "$evalpy")
if grep -Fq '/eth/v1/beacon/execution_payload_envelopes/' <<<"$evaltxt" && ! grep -Fq '/eth/v1/beacon/execution_payload_envelope/' <<<"$evaltxt"; then
  ok "observe uses the plural envelope route"
else
  bad "observe uses the plural envelope route"
fi
plan=$(python3 -I "$evalpy" plan)
if python3 -c 'import json,sys; p=json.loads(sys.argv[1]); assert [x["name"] for x in p]==["withholding","late_reveal","substitution","equivocation","ptc_timing","boost_manipulation"]' "$plan"; then
  ok "the plan lists the six exit-7 scenarios"
else
  bad "the plan lists the six exit-7 scenarios" "$plan"
fi

echo "$passed passed, $failed failed"
[[ $failed -eq 0 ]]
