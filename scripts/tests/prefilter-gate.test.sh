#!/usr/bin/env bash
# Tests for fuzz/run-prefilter-gate.sh and fuzz/check-prefilter-gate.sh. Run:
# bash scripts/tests/prefilter-gate.test.sh
# Offline: the fake cargo-fuzz and rustc of fuzz-gate-fixture.sh, in a throwaway git repo with the
# keyed paths and a copy of the scripts. The m2a tests cover the rules that every gate shares.
# These cases are the gate's own: its targets, limits, floors, key and file.
# Needs git and python3. Works on bash 3.2.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
# shellcheck source=fuzz-gate-fixture.sh
. "$here/fuzz-gate-fixture.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

passed=0 failed=0
ok() { passed=$((passed + 1)); echo "ok   - $1"; }
bad() { failed=$((failed + 1)); echo "FAIL - $1"; [[ -z ${2:-} ]] || printf '%s\n' "$2" | sed 's/^/       /'; }
g() { git -C "$fx" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false "$@"; }

targets="prefilter_beacon_block prefilter_execution_payload prefilter_payload_attestation_message"
targets="$targets prefilter_beacon_aggregate_and_proof prefilter_beacon_attestation"
targets="$targets prefilter_data_column_sidecar prefilter_voluntary_exit prefilter_proposer_slashing"
targets="$targets prefilter_attester_slashing"
fx="$tmp/repo"
mkdir -p "$fx/fuzz/src" "$fx/fuzz/fuzz_targets" "$fx/fuzz/corpus-slow" "$fx/scripts"
for t in $targets data_column_sidecar columns_by_range_req columns_by_root_req; do
  mkdir -p "$fx/fuzz/corpus/$t"
  printf 'seed-%s' "$t" > "$fx/fuzz/corpus/$t/valid"
done
cp "$repo"/fuzz/*.sh "$repo/fuzz/rust-toolchain.toml" "$fx/fuzz/"
cp "$repo/scripts/check-fuzz-lock.sh" "$fx/scripts/"
for f in fuzz/src/lib.rs fuzz/fuzz_targets/a.rs fuzz/corpus-slow/a; do echo x > "$fx/$f"; done
echo '[workspace]' > "$fx/Cargo.toml"
echo '[package]' > "$fx/fuzz/Cargo.toml"
echo 'version = 4' | tee "$fx/fuzz/Cargo.lock" > "$fx/Cargo.lock"
printf 'target\nartifacts\n' > "$fx/fuzz/.gitignore"
fixture_key_dirs "$fx"
git init -q "$fx"
g add -A
g commit -q -m fixture

bin="$tmp/bin"
mkdir -p "$bin" "$tmp/home" "$tmp/cargo-home"
fake_fuzz_tools "$bin"
CALLS="$tmp/calls"
runner="$fx/fuzz/run-prefilter-gate.sh"
checker="$fx/fuzz/check-prefilter-gate.sh"

# gate_run [VAR=value...] -- <script> [args...]: the script in an empty environment plus the fakes.
gate_run() {
  local vars=()
  while [[ $1 != -- ]]; do vars+=("$1"); shift; done
  shift
  env -i PATH="$bin:$(dirname "$(command -v python3)"):$(dirname "$(command -v git)"):/usr/bin:/bin:/usr/sbin:/sbin" \
    HOME="$tmp/home" CARGO_HOME="$tmp/cargo-home" CALLS="$CALLS" TMPDIR="$tmp" \
    ${vars[@]+"${vars[@]}"} bash "$@"
}
# field <gate.json> <python expression over `gate`>
field() { python3 -I -c 'import json,sys; gate=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$1" "$2"; }
# expect <exit code> <text in the output> <description> <command...>
expect() {
  local want=$1 text=$2 desc=$3 rc=0 out
  shift 3
  out=$("$@" 2>&1) || rc=$?
  if ((rc == want)) && grep -qF -- "$text" <<<"$out"; then ok "$desc"; else bad "$desc (exit $rc)" "$out"; fi
}

file="$fx/fuzz/artifacts/prefilter-gate.json"
expect 0 "prefilter_attester_slashing" "a clean full run" gate_run -- "$runner"
[[ $(field "$file" "(gate['gate'], gate['requested_seconds'], gate['head'])") == "('prefilter-fuzz', 3600, '$(g rev-parse HEAD)')" ]] \
  && ok "the file records the gate, the hour and the commit" || bad "header" "$(field "$file" gate)"
[[ $(field "$file" "' '.join(t['target'] for t in gate['targets'])") == "$targets" ]] \
  && ok "one target for each subscribed topic" || bad "targets" "$(field "$file" "gate['targets']")"
[[ $(field "$file" "sorted(set((t['seconds'], t['execs'], t['crashes']) for t in gate['targets']))") == "[(3601, 4242, 0)]" ]] \
  && ok "the file records the seconds, executions and crashes of each target" || bad "per-target fields"
lens=$(field "$file" "' '.join(str(gate['limits']['max_len'][t['target']]) for t in gate['targets'])")
[[ $lens == "2097152 2097152 4096 65536 4096 65536 4096 4096 2097152" ]] && ok "each target's -max_len" || bad "max_len" "$lens"
[[ $(field "$file" "gate['limits']['malloc_limit_mb']") == 128 ]] && grep -q -- "-malloc_limit_mb=128 .*-max_len=65536" "$CALLS" \
  && ok "the allocation limit holds for the run" || bad "malloc limit"
! grep -q "fuzz run -O -a data_column_sidecar " "$CALLS" && ok "no other gate's target runs" || bad "another target ran"
floors=$(gate_run -- "$checker" --print-expected | python3 -I -c 'import json,sys; print(min(json.load(sys.stdin)["min_seed_ft"].values()))')
((floors > 200)) && ok "each target has a coverage floor of its own" || bad "floor $floors"

expect 0 "prefilter gate OK: 9 targets" "the checker takes the file" gate_run -- "$checker" "$file"
expect 1 "want gate2a-fuzz" "the gate-2a checker refuses it" gate_run -- "$fx/fuzz/check-gate2a.sh" "$file"
gate_run -- "$fx/fuzz/run-gate2a.sh" --out "$tmp/2a.json" > /dev/null
expect 1 "want prefilter-fuzz" "the checker refuses a gate-2a file" gate_run -- "$checker" "$tmp/2a.json"
gate_run -- "$runner" --seconds 3 --out "$tmp/smoke.json" > /dev/null
expect 1 "a smoke run is not a gate" "the checker refuses a smoke run" gate_run -- "$checker" "$tmp/smoke.json"
for t in prefilter_beacon_block prefilter_voluntary_exit; do
  expect 1 "NOT CLEAN" "a crash of $t fails the run" gate_run "FAKE_$t=crash" -- "$runner" --out "$tmp/crash.json"
  expect 1 "$t: crashes 1" "the checker refuses a crash of $t" gate_run -- "$checker" "$tmp/crash.json"
done
expect 1 "NOT CLEAN" "a target that runs no code fails the run" gate_run FAKE_prefilter_beacon_attestation=noop -- "$runner" --out "$tmp/noop.json"
expect 2 "prefilter, m2a" "an unknown gate" gate_run -- "$fx/fuzz/run-m2a-gate.sh" --gate other
expect 2 "[--gate m2a|prefilter|requests|store|contracts|services]" "coverage of another gate" gate_run -- "$fx/fuzz/coverage-m2a.sh" --gate gate2a

# The runner is in the key of this gate only.
echo '# edit' >> "$runner"
expect 2 "fuzz/run-prefilter-gate.sh" "an edit to the runner stops the run" gate_run -- "$runner"
expect 0 "data_column_sidecar" "gate 2a does not key it" gate_run -- "$fx/fuzz/run-gate2a.sh" --out "$tmp/2a.json"
g commit -q -am edit
expect 1 "stale" "the file is stale after a commit to the runner" gate_run -- "$checker" "$file"
g reset -q --hard HEAD~1
echo '// edit' >> "$fx/crates/bn/p2p-wire/placeholder.rs"
g commit -q -am edit
expect 1 "stale" "the file is stale after a commit to p2p-wire" gate_run -- "$checker" "$file"

echo "# $passed passed, $failed failed"
((failed == 0))
