#!/usr/bin/env bash
# Offline tests for the Lighthouse range-sync Kurtosis harness (issue 1644).
# Kurtosis, Docker and the node binaries are stubs. No enclave starts.
# Run: bash testing/kurtosis/tests/range-sync.test.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/../range-sync.sh"
eval_py="$here/../lib/range_sync_eval.py"
args="$here/../fulu-to-gloas.yaml"
root=$(cd "$here/../../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

passed=0 failed=0
ok() { passed=$((passed + 1)); echo "ok   - $1"; }
bad() {
  failed=$((failed + 1)); echo "FAIL - $1"
  if [[ -n ${2:-} ]]; then printf '%s\n' "$2" | sed 's/^/       /'; fi
}

if [[ ! -f $script ]]; then
  echo "FAIL - testing/kurtosis/range-sync.sh is missing"
  exit 1
fi
if [[ ! -f $eval_py ]]; then
  echo "FAIL - testing/kurtosis/lib/range_sync_eval.py is missing"
  exit 1
fi
if [[ ! -f $args ]]; then
  echo "FAIL - testing/kurtosis/fulu-to-gloas.yaml is missing"
  exit 1
fi

text=$(cat "$script")
for needle in \
  'fulu-to-gloas.yaml' \
  'store_socket' \
  'serve_envelopes' \
  'disable-discovery' \
  'BeaconBlocksByRange' \
  '2048' \
  'cl-node launch' \
  'custody_groups = 128'
do
  if grep -Fq "$needle" <<<"$text"; then
    ok "the script names $needle"
  else
    bad "the script names $needle"
  fi
done

if grep -Eq '^[[:space:]]*gloas_fork_epoch:[[:space:]]*2[[:space:]]*$' "$args"; then
  ok "the args file sets GLOAS_FORK_EPOCH to 2"
else
  bad "the args file sets GLOAS_FORK_EPOCH to 2"
fi

if bash "$root/scripts/check-kurtosis-pins.sh" "$here/.." >/dev/null; then
  ok "the pin lint accepts fulu-to-gloas.yaml"
else
  bad "the pin lint accepts fulu-to-gloas.yaml"
fi

stubs="$tmp/stubs"
mkdir -p "$stubs"
out=$(PATH="$stubs" /bin/bash "$script" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 2 ]] && grep -Fq 'kurtosis' <<<"$out"; then
  ok "a missing kurtosis exits 2"
else
  bad "a missing kurtosis exits 2" "exit $rc"$'\n'"$out"
fi

help=$(bash "$script" --help 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 ]] && grep -Fq 'range-sync' <<<"$help"; then
  ok "--help exits 0"
else
  bad "--help exits 0" "exit $rc"$'\n'"$help"
fi

run_script() {
  PATH="$stubs" RANGE_SYNC_NODE_ROOT="$1" /bin/bash "$script"
}
unmarked="$tmp/unmarked"
secret="$unmarked/etc/ethswarm/credentials/jwt"
mkdir -p "$(dirname "$secret")"
printf '%s\n' 'keep-this-secret' >"$secret"
out=$(run_script "$unmarked" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 2 ]] && grep -Fq 'refuses to delete' <<<"$out" \
  && [[ $(cat "$secret") == keep-this-secret ]]; then
  ok "an unmarked production path exits 2 and is not deleted"
else
  bad "an unmarked production path exits 2 and is not deleted" "exit $rc"$'\n'"$out"
fi
marked_root="$tmp/marked-run"
marked_secret="$marked_root/etc/ethswarm/credentials/jwt"
mkdir -p "$(dirname "$marked_secret")"
printf '%s\n' 'keep-this-secret' >"$marked_secret"
printf '%s\n' 'range-sync fixture' >"$marked_root/etc/ethswarm/.range-sync-fixture"
out=$(run_script "$marked_root" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 2 ]] && grep -Fq 'missing kurtosis' <<<"$out" \
  && ! grep -Fq 'refuses to delete' <<<"$out" \
  && [[ $(cat "$marked_secret") == keep-this-secret ]]; then
  ok "a marked tree proceeds past the host check"
else
  bad "a marked tree proceeds past the host check" "exit $rc"$'\n'"$out"
fi

out=$(python3 -I "$eval_py" start-slot 40 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 && $out == 0 ]]; then
  ok "start-slot of finalized 40 is 0, inside the 2048-slot cap"
else
  bad "start-slot of finalized 40 is 0, inside the 2048-slot cap" "exit $rc"$'\n'"$out"
fi
out=$(python3 -I "$eval_py" start-slot 3000 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 && $out == 952 ]]; then
  ok "start-slot of finalized 3000 is 952, the 2048-slot floor"
else
  bad "start-slot of finalized 3000 is 952, the 2048-slot floor" "exit $rc"$'\n'"$out"
fi

write_archive() {
  local dir=$1
  mkdir -p "$dir"
  python3 - "$dir" <<'PY'
import json, sys
from pathlib import Path
d = Path(sys.argv[1])
(d / "sha").write_text("abc123\n", encoding="utf-8")
facts = {
    "our_peer": "16Uiu2ours",
    "our_imported": True,
    "our_head_slot": 40,
    "our_finalized_slot": 32,
    "start_slot": 0,
    "gloas_fork_slot": 16,
    "lighthouse_head_slot": 40,
    "lighthouse_is_syncing": False,
    "lighthouse_peers": ["16Uiu2ours"],
    "blocks": [
        {"slot": 8, "fork": "fulu", "lighthouse_root": "0xaa", "reference_root": "0xaa", "digest": "0x11111111", "expected_digest": "0x11111111"},
        {"slot": 16, "fork": "gloas", "lighthouse_root": "0xbb", "reference_root": "0xbb", "digest": "0x22222222", "expected_digest": "0x22222222"},
        {"slot": 32, "fork": "gloas", "lighthouse_root": "0xcc", "reference_root": "0xcc", "digest": "0x22222222", "expected_digest": "0x22222222"},
        {"slot": 40, "fork": "gloas", "lighthouse_root": "0xdd", "reference_root": "0xdd", "digest": "0x22222222", "expected_digest": "0x22222222"},
    ],
}
(d / "facts.json").write_text(json.dumps(facts) + "\n", encoding="utf-8")
PY
}

pass_dir="$tmp/pass"
write_archive "$pass_dir"
out=$(python3 -I "$eval_py" "$pass_dir" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 ]] && grep -Fq 'verdict: PASS' <<<"$out"; then
  ok "the evaluator passes an archive that meets the criterion"
else
  bad "the evaluator passes an archive that meets the criterion" "exit $rc"$'\n'"$out"
fi

fail_peers="$tmp/fail-peers"
write_archive "$fail_peers"
python3 - "$fail_peers/facts.json" <<'PY'
import json, sys
p = sys.argv[1]
doc = json.load(open(p, encoding="utf-8"))
doc["lighthouse_peers"] = ["16Uiu2ours", "16Uiu2other"]
open(p, "w", encoding="utf-8").write(json.dumps(doc) + "\n")
PY
out=$(python3 -I "$eval_py" "$fail_peers" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 1 ]] && grep -Fq 'peer' <<<"$out"; then
  ok "the evaluator fails when Lighthouse has a peer other than our node"
else
  bad "the evaluator fails when Lighthouse has a peer other than our node" "exit $rc"$'\n'"$out"
fi

fail_digest="$tmp/fail-digest"
write_archive "$fail_digest"
python3 - "$fail_digest/facts.json" <<'PY'
import json, sys
p = sys.argv[1]
doc = json.load(open(p, encoding="utf-8"))
doc["blocks"][0]["digest"] = "0xdeadbeef"
open(p, "w", encoding="utf-8").write(json.dumps(doc) + "\n")
PY
out=$(python3 -I "$eval_py" "$fail_digest" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 1 ]] && grep -Fq 'digest' <<<"$out"; then
  ok "the evaluator fails when a chunk digest is not the block fork digest"
else
  bad "the evaluator fails when a chunk digest is not the block fork digest" "exit $rc"$'\n'"$out"
fi

fail_finality="$tmp/fail-finality"
write_archive "$fail_finality"
python3 - "$fail_finality/facts.json" <<'PY'
import json, sys
p = sys.argv[1]
doc = json.load(open(p, encoding="utf-8"))
doc["lighthouse_head_slot"] = 20
doc["blocks"] = [b for b in doc["blocks"] if b["slot"] <= 20]
open(p, "w", encoding="utf-8").write(json.dumps(doc) + "\n")
PY
out=$(python3 -I "$eval_py" "$fail_finality" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 1 ]] && grep -Fq 'finalized' <<<"$out"; then
  ok "the evaluator fails when the synced range does not cross finality"
else
  bad "the evaluator fails when the synced range does not cross finality" "exit $rc"$'\n'"$out"
fi

fail_cap="$tmp/fail-cap"
write_archive "$fail_cap"
python3 - "$fail_cap/facts.json" <<'PY'
import json, sys
p = sys.argv[1]
doc = json.load(open(p, encoding="utf-8"))
doc["our_finalized_slot"] = 3000
doc["start_slot"] = 0
open(p, "w", encoding="utf-8").write(json.dumps(doc) + "\n")
PY
out=$(python3 -I "$eval_py" "$fail_cap" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 1 ]] && grep -Fq '2048' <<<"$out"; then
  ok "the evaluator fails when the range starts more than 2048 slots below finality"
else
  bad "the evaluator fails when the range starts more than 2048 slots below finality" "exit $rc"$'\n'"$out"
fi

fail_import="$tmp/fail-import"
write_archive "$fail_import"
python3 - "$fail_import/facts.json" <<'PY'
import json, sys
p = sys.argv[1]
doc = json.load(open(p, encoding="utf-8"))
doc["our_imported"] = False
open(p, "w", encoding="utf-8").write(json.dumps(doc) + "\n")
PY
out=$(python3 -I "$eval_py" "$fail_import" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 1 ]] && grep -Fq 'imported' <<<"$out"; then
  ok "the evaluator fails when our node has no imported chain"
else
  bad "the evaluator fails when our node has no imported chain" "exit $rc"$'\n'"$out"
fi

echo "$passed passed, $failed failed"
[[ $failed -eq 0 ]]
