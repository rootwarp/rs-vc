#!/usr/bin/env bash
# Tests for fuzz/run-gate2b.sh and fuzz/check-gate2b.sh. Run:
# bash scripts/tests/gate2b-gate.test.sh
# Offline: the fake cargo-fuzz and rustc of fuzz-gate-fixture.sh, in a throwaway git repo with the
# keyed paths and a copy of the scripts. The m2a tests cover the rules that every gate shares.
# These cases are the gate's own: its targets, limits, key and file.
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

fx="$tmp/repo"
mkdir -p "$fx/fuzz/src" "$fx/fuzz/fuzz_targets" "$fx/fuzz/corpus-slow" "$fx/scripts"
for t in node_columns data_column_sidecar columns_by_range_req columns_by_root_req; do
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
runner="$fx/fuzz/run-gate2b.sh"
checker="$fx/fuzz/check-gate2b.sh"

# gate_run [VAR=value...] -- <script> [args...]: the script in an empty environment plus the fakes.
gate_run() {
  local vars=()
  while [[ $1 != -- ]]; do vars+=("$1"); shift; done
  shift
  env -i PATH="$bin:$(dirname "$(command -v python3)"):$(dirname "$(command -v git)"):/usr/bin:/bin:/usr/sbin:/sbin" \
    HOME="$tmp/home" CARGO_HOME="$tmp/cargo-home" CALLS="$tmp/calls" TMPDIR="$tmp" \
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

file="$fx/fuzz/artifacts/gate2b.json"
expect 0 "node_columns" "a clean full run" gate_run -- "$runner"
[[ $(field "$file" "(gate['gate'], gate['requested_seconds'], gate['head'])") == "('gate2b-fuzz', 3600, '$(g rev-parse HEAD)')" ]] \
  && ok "the file records the gate, the hour and the commit" || bad "header" "$(field "$file" gate)"
[[ $(field "$file" "[(t['target'], gate['limits']['max_len'][t['target']]) for t in gate['targets']]") == "[('node_columns', 65536)]" ]] \
  && ok "the one target, with its -max_len" || bad "targets" "$(field "$file" gate)"
expect 0 "gate 2b OK: 1 targets" "the checker takes the file" gate_run -- "$checker" "$file"
expect 1 "want gate2a-fuzz" "the gate-2a checker refuses it" gate_run -- "$fx/fuzz/check-gate2a.sh" "$file"
gate_run -- "$runner" --seconds 3 --out "$tmp/smoke.json" > /dev/null
expect 1 "a smoke run is not a gate" "the checker refuses a smoke run" gate_run -- "$checker" "$tmp/smoke.json"
for t in node_columns; do
  expect 1 "NOT CLEAN" "a crash of $t fails the run" gate_run "FAKE_$t=crash" -- "$runner" --out "$tmp/crash.json"
  expect 1 "$t: crashes 1" "the checker refuses a crash of $t" gate_run -- "$checker" "$tmp/crash.json"
done
for path in crates/bn/cl-chain/placeholder.rs crates/bn/cl-chain-columns/placeholder.rs \
  fuzz/run-gate2b.sh; do
  echo '# edit' >> "$fx/$path"
  g commit -q -am edit
  expect 1 "stale" "the file is stale after a commit to $path" gate_run -- "$checker" "$file"
  g reset -q --hard HEAD~1
done

echo "# $passed passed, $failed failed"
((failed == 0))
