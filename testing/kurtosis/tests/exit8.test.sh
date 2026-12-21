#!/usr/bin/env bash
# Offline tests for testing/kurtosis/exit8.sh. Kurtosis, Docker and the node
# binaries are stubs. No enclave starts. Run: bash testing/kurtosis/tests/exit8.test.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/../exit8.sh"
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
  echo "FAIL - testing/kurtosis/exit8.sh is missing"
  exit 1
fi

# The live run names the three exit-8 cases and the unchanged Kurtosis args file.
text=$(cat "$script")
for needle in \
  'gloas-genesis.yaml' \
  'per-IP' \
  'overall' \
  'MismatchStateRoot' \
  'cl-node launch'
do
  if grep -Fq "$needle" <<<"$text"; then
    ok "the script names $needle"
  else
    bad "the script names $needle"
  fi
done

# A missing tool is a setup error. The script does not start an enclave.
stubs="$tmp/stubs"
mkdir -p "$stubs"
out=$(PATH="$stubs" /bin/bash "$script" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 2 ]] && grep -Fq 'kurtosis' <<<"$out"; then
  ok "a missing kurtosis exits 2"
else
  bad "a missing kurtosis exits 2" "exit $rc"$'\n'"$out"
fi

# --help prints the usage and exits 0.
help=$(bash "$script" --help 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 ]] && grep -Fq 'exit 8' <<<"$help"; then
  ok "--help exits 0"
else
  bad "--help exits 0" "exit $rc"$'\n'"$help"
fi

# The artifact upload runs as the runner. The copied sync state must be readable.
if grep -Fq 'chmod -R a+rX' <<<"$text"; then
  ok "the copied sync state is readable"
else
  bad "the copied sync state is readable"
fi

# Unit users must be able to execute the staged binaries.
if grep -Fq '/usr/local/lib/ethswarm-exit8' <<<"$text"; then
  ok "the script stages binaries where unit users can execute them"
else
  bad "the script stages binaries where unit users can execute them"
fi

# sudo can hide cargo. The script looks in the rustup bin dirs.
if grep -Fq '/home/runner/.cargo/bin' <<<"$text"; then
  ok "the script looks for cargo in the runner rustup dir"
else
  bad "the script looks for cargo in the runner rustup dir"
fi

# cl-chain refuses a start before genesis. The script waits until MIN_GENESIS_TIME.
if grep -Fq 'MIN_GENESIS_TIME' <<<"$text"; then
  ok "the script waits until MIN_GENESIS_TIME"
else
  bad "the script waits until MIN_GENESIS_TIME"
fi

# The script itself must exit 2 before it deletes an unmarked tree.
# A marked tree and an empty host pass this check.
run_script() {
  PATH="$stubs" EXIT8_NODE_ROOT="$1" /bin/bash "$script"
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
state_root="$tmp/state-run"
state_file="$state_root/var/lib/ethswarm-sync/anchor/run.log"
mkdir -p "$(dirname "$state_file")"
printf '%s\n' 'keep-this-state' >"$state_file"
out=$(run_script "$state_root" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 2 ]] && grep -Fq 'refuses to delete' <<<"$out" \
  && [[ $(cat "$state_file") == keep-this-state ]]; then
  ok "an unmarked state directory exits 2 and is not deleted"
else
  bad "an unmarked state directory exits 2 and is not deleted" "exit $rc"$'\n'"$out"
fi
marked_root="$tmp/marked-run"
marked_secret="$marked_root/etc/ethswarm/credentials/jwt"
mkdir -p "$(dirname "$marked_secret")"
printf '%s\n' 'keep-this-secret' >"$marked_secret"
printf '%s\n' 'exit8 fixture' >"$marked_root/etc/ethswarm/.exit8-fixture"
out=$(run_script "$marked_root" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 2 ]] && grep -Fq 'missing kurtosis' <<<"$out" \
  && ! grep -Fq 'refuses to delete' <<<"$out" \
  && [[ $(cat "$marked_secret") == keep-this-secret ]]; then
  ok "a marked tree proceeds past the host check"
else
  bad "a marked tree proceeds past the host check" "exit $rc"$'\n'"$out"
fi
out=$(run_script "$tmp/absent" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 2 ]] && grep -Fq 'missing kurtosis' <<<"$out" \
  && ! grep -Fq 'refuses to delete' <<<"$out"; then
  ok "an empty host proceeds past the host check"
else
  bad "an empty host proceeds past the host check" "exit $rc"$'\n'"$out"
fi

# A production tree without the marker is not this script's tree.
# The check must exit 2. An empty host and a marked tree are allowed.
foreign="$tmp/foreign/etc/ethswarm"
mkdir -p "$foreign/credentials"
empty="$tmp/empty/etc/ethswarm"
marked="$tmp/marked/etc/ethswarm"
mkdir -p "$marked"
printf '%s\n' 'exit8 fixture' >"$marked/.exit8-fixture"
run_check() {
  # source sees no arguments. The script treats extra arguments as a usage error.
  cat >"$tmp/run-check.sh" <<'EOF'
script=$1
marker=$2
shift 2
paths=("$@")
set --
source "$script"
refuse_foreign_node "$marker" "${paths[@]}"
EOF
  EXIT8_LIB_ONLY=1 bash "$tmp/run-check.sh" "$script" "$@"
}
out=$(run_check "$foreign/.exit8-fixture" "$foreign" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 2 ]] && grep -Fq 'refuses to delete' <<<"$out"; then
  ok "a foreign node is refused"
else
  bad "a foreign node is refused" "exit $rc"$'\n'"$out"
fi
out=$(run_check "$empty/.exit8-fixture" "$empty" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 ]]; then
  ok "an empty host is allowed"
else
  bad "an empty host is allowed" "exit $rc"$'\n'"$out"
fi
out=$(run_check "$marked/.exit8-fixture" "$marked" "$tmp/marked/var/lib/ethswarm-sync" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 ]]; then
  ok "a tree with the exit-8 marker is allowed"
else
  bad "a tree with the exit-8 marker is allowed" "exit $rc"$'\n'"$out"
fi
state="$tmp/state-only/var/lib/ethswarm-sync"
mkdir -p "$state"
out=$(run_check "$tmp/state-only/etc/ethswarm/.exit8-fixture" "$state" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 2 ]] && grep -Fq 'refuses to delete' <<<"$out"; then
  ok "a state directory without the marker is refused"
else
  bad "a state directory without the marker is refused" "exit $rc"$'\n'"$out"
fi

# The cases file lists the three tests the job must record.
cases="$root/scripts/exit8_cases.txt"
if [[ -f $cases ]] && grep -Fq 'per_ip_cap' "$cases" && grep -Fq 'overall_cap' "$cases" && grep -Fq 'anchor_mismatch' "$cases"; then
  ok "the cases file lists the three exit-8 tests"
else
  bad "the cases file lists the three exit-8 tests"
fi

echo "$passed passed, $failed failed"
[[ $failed -eq 0 ]]
