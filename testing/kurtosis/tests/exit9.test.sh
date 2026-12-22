#!/usr/bin/env bash
# Offline tests for testing/kurtosis/exit9.sh. Kurtosis, Docker and the node
# binaries are stubs. No enclave starts. Run: bash testing/kurtosis/tests/exit9.test.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/../exit9.sh"
root=$(cd "$here/../../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
passed=0 failed=0
ok() { passed=$((passed + 1)); echo "ok   - $1"; }
bad() { failed=$((failed + 1)); echo "FAIL - $1"; [[ -n ${2:-} ]] && printf '%s\n' "$2" | sed 's/^/       /'; }
if [[ ! -f $script ]]; then echo "FAIL - testing/kurtosis/exit9.sh is missing"; exit 1; fi
text=$(cat "$script")
for needle in 'gloas-nonfinality.yaml' 'arch-7a.toml' 'ARCH §7a' 'cl-node launch' 'budget_window' 'EnvelopesByRoot'; do
  if grep -Fq "$needle" <<<"$text"; then ok "the script names $needle"; else bad "the script names $needle"; fi
done
stubs="$tmp/stubs"
mkdir -p "$stubs"
out=$(PATH="$stubs" /bin/bash "$script" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 2 ]] && grep -Fq 'kurtosis' <<<"$out"; then ok "a missing kurtosis exits 2"; else bad "a missing kurtosis exits 2" "exit $rc"$'\n'"$out"; fi
help=$(bash "$script" --help 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 ]] && grep -Fq 'exit 9' <<<"$help"; then ok "--help exits 0"; else bad "--help exits 0" "exit $rc"$'\n'"$help"; fi
badcfg="$tmp/bad.toml"
sed 's/aggregate_mib = 49152/aggregate_mib = 1/' "$root/testing/kurtosis/arch-7a.toml" >"$badcfg"
out=$(EXIT9_CONFIG="$badcfg" /bin/bash "$script" --check-config 2>&1) && rc=0 || rc=$?
if [[ $rc -ne 0 ]] && grep -Fq 'aggregate_mib' <<<"$out"; then ok "a run config with another aggregate fails"; else bad "a run config with another aggregate fails" "exit $rc"$'\n'"$out"; fi
out=$(bash "$script" --check-config 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 ]] && grep -Fq 'ARCH §7a' <<<"$out"; then ok "the recorded ARCH §7a config passes"; else bad "the recorded ARCH §7a config passes" "exit $rc"$'\n'"$out"; fi
run_script() { PATH="$stubs" EXIT9_NODE_ROOT="$1" /bin/bash "$script"; }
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
printf '%s\n' 'exit9 fixture' >"$marked_root/etc/ethswarm/.exit9-fixture"
out=$(run_script "$marked_root" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 2 ]] && grep -Fq 'missing kurtosis' <<<"$out" && ! grep -Fq 'refuses to delete' <<<"$out" && [[ $(cat "$marked_secret") == keep-this-secret ]]; then
  ok "a marked tree proceeds past the host check"
else
  bad "a marked tree proceeds past the host check" "exit $rc"$'\n'"$out"
fi
anchor="$tmp/anchor-fetch.toml"
out=$(python3 -I "$root/testing/kurtosis/lib/exit9.py" render-anchor "$anchor" 172.18.0.2 4000 172.18.0.3 4000 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 ]] && grep -Fq 'http://172.18.0.2:4000' "$anchor" && grep -Fq 'http://172.18.0.3:4000' "$anchor" && ! grep -Fq '127.0.0.1' "$anchor"; then
  ok "rendered anchor-fetch.toml has distinct non-loopback provider IPs"
else
  bad "rendered anchor-fetch.toml has distinct non-loopback provider IPs" "exit $rc"$'\n'"$out"
fi
out=$(python3 -I "$root/testing/kurtosis/lib/exit9.py" epoch-from-slot 24 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 && $out == 3 ]]; then ok "the finalized epoch is the header slot divided by 8"; else bad "the finalized epoch is the header slot divided by 8" "exit $rc"$'\n'"$out"; fi
if grep -Fq '/eth/v1/beacon/headers/finalized' "$script" && ! grep -Fq 'states/head/finality_checkpoints' "$script"; then
  ok "the script reads finality from headers/finalized"
else
  bad "the script reads finality from headers/finalized"
fi
if grep -Fq 'iptables' "$script" && grep -Fq 'nsenter' "$script" && ! grep -Fq 'docker network disconnect' "$script" && ! grep -Eq 'iptables.*\|\| true' "$script"; then
  ok "the script partitions CL p2p with iptables and fails on error"
else
  bad "the script partitions CL p2p with iptables and fails on error"
fi
if grep -Fq 'exit9-envelopes' "$script"; then ok "the script calls the envelopes-by-root helper"; else bad "the script calls the envelopes-by-root helper"; fi
if grep -Fq 'OUTPUT' "$script" && grep -Fq -- '--dport' "$script" && grep -Fq 'drop_host_p2p' "$script" && grep -Fq 'heal_host_p2p' "$script" && grep -Fq 'cut_host_p2p' "$script" && grep -Fq 'ss -K' "$script" && grep -Fq 'exit9-envelopes feed' "$script" && ! grep -Fq 'import_both' "$script" && ! grep -Fq 'wait_ours' "$script" && ! grep -Fq 'block_host' "$script"; then
  ok "the split cuts host p2p to both partitions and feeds both branches one way"
else
  bad "the split cuts host p2p to both partitions and feeds both branches one way"
fi
sample_fn=$(awk '/^sample\(\)/,/^}/' "$script")
if grep -Fq 'python3' <<<"$sample_fn" && ! grep -Eq 'iptables|drop_host|block_host|import_both' <<<"$sample_fn"; then
  ok "a sample reads both heads and does not block a partition"
else
  bad "a sample reads both heads and does not block a partition" "$sample_fn"
fi
if ! grep -Eq 'seq 1 60' "$script"; then ok "the script has no 60 s wait that aborts the run"; else bad "the script has no 60 s wait that aborts the run"; fi
feed="$root/crates/tools/testkit/src/bin/exit9-envelopes.rs"
if [[ -f $feed ]] && grep -Fq 'beacon_block' "$feed" && grep -Fq 'execution_payload_envelopes' "$feed" && grep -Fq 'data_column_sidecars' "$feed" && grep -Fq -- '--api' "$feed" && grep -Fq 'feed' "$feed" && ! grep -Eq 'tcp-discovery|:9000/p2p' "$feed"; then
  ok "the feeder reads each partition over HTTP and dials only our node"
else
  bad "the feeder reads each partition over HTTP and dials only our node"
fi
if grep -Fq 'stall-ready' "$script"; then ok "the script waits until the stall baseline stays still for one epoch"; else bad "the script waits until the stall baseline stays still for one epoch"; fi
if printf '0 3\n6 3\n' | python3 -I "$root/testing/kurtosis/lib/exit9.py" stall-ready >/dev/null 2>&1; then
  bad "two equal finalized epochs 6 s apart are not a stall baseline"
else
  ok "two equal finalized epochs 6 s apart are not a stall baseline"
fi
if printf '0 3\n48 3\n' | python3 -I "$root/testing/kurtosis/lib/exit9.py" stall-ready >/dev/null 2>&1; then
  ok "an unchanged finalized epoch for 48 s is the stall baseline"
else
  bad "an unchanged finalized epoch for 48 s is the stall baseline"
fi
echo "$passed passed, $failed failed"
[[ $failed -eq 0 ]]
