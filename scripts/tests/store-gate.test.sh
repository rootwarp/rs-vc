#!/usr/bin/env bash
# Tests for fuzz/run-store-gate.sh and fuzz/check-store-gate.sh. Run:
# bash scripts/tests/store-gate.test.sh
# Offline: the fake cargo-fuzz and rustc of fuzz-gate-fixture.sh, in a throwaway git repo with the
# keyed paths and a copy of the scripts. The m2a tests cover the rules that every gate shares.
# These cases are the gate's own: its targets, limits, key and file, and the source lines that
# fuzz/coverage-m2a.sh --gate store looks for.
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
for t in store_values data_column_sidecar columns_by_range_req columns_by_root_req; do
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
runner="$fx/fuzz/run-store-gate.sh"
checker="$fx/fuzz/check-store-gate.sh"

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

file="$fx/fuzz/artifacts/store-gate.json"
expect 0 "store_values" "a clean full run" gate_run -- "$runner"
[[ $(field "$file" "(gate['gate'], gate['requested_seconds'], gate['head'])") == "('store-fuzz', 3600, '$(g rev-parse HEAD)')" ]] \
  && ok "the file records the gate, the hour and the commit" || bad "header" "$(field "$file" gate)"
[[ $(field "$file" "[(t['target'], gate['limits']['max_len'][t['target']]) for t in gate['targets']]") == "[('store_values', 65536)]" ]] \
  && ok "the one target, with its -max_len" || bad "targets" "$(field "$file" gate)"
expect 0 "store gate OK: 1 targets" "the checker takes the file" gate_run -- "$checker" "$file"
expect 1 "want gate2a-fuzz" "the gate-2a checker refuses it" gate_run -- "$fx/fuzz/check-gate2a.sh" "$file"
gate_run -- "$runner" --seconds 3 --out "$tmp/smoke.json" > /dev/null
expect 1 "a smoke run is not a gate" "the checker refuses a smoke run" gate_run -- "$checker" "$tmp/smoke.json"
for t in store_values; do
  expect 1 "NOT CLEAN" "a crash of $t fails the run" gate_run "FAKE_$t=crash" -- "$runner" --out "$tmp/crash.json"
  expect 1 "$t: crashes 1" "the checker refuses a crash of $t" gate_run -- "$checker" "$tmp/crash.json"
done
for path in crates/bn/cl-store/placeholder.rs crates/bn/store-schema/placeholder.rs \
  crates/bn/cl-chain/placeholder.rs crates/bn/cl-chain-columns/placeholder.rs \
  crates/bn/fork-choice/placeholder.rs fuzz/run-store-gate.sh; do
  echo '# edit' >> "$fx/$path"
  g commit -q -am edit
  expect 1 "stale" "the file is stale after a commit to $path" gate_run -- "$checker" "$file"
  g reset -q --hard HEAD~1
done

# Each decoder line of the coverage report is in this tree, once. Its five fields are parsed as
# coverage-m2a.sh does: a '|' in the source text moves the offset and the target.
lines=0
while IFS='|' read -r label path text offset target extra; do
  [[ $offset =~ ^[0-9]+$ && $target == store_values && -z $extra ]] \
    || bad "coverage line of $label: want label|file|text|offset|store_values" "$offset|$target|$extra"
  case $path in
    '$schema'/*) path=crates/bn/store-schema/src/${path#*/} ;;
    '$reads'/*) path=crates/bn/cl-store/src/${path#*/} ;;
    '$cols'/*) path=crates/bn/cl-chain-columns/src/${path#*/} ;;
    '$persist'/*) path=crates/bn/cl-chain/src/persist/${path#*/} ;;
    '$choice'/*) path=crates/bn/fork-choice/src/${path#*/} ;;
  esac
  n=$(grep -cF -- "$text" "$repo/$path" || true)
  lines=$((lines + 1))
  [[ $n == 1 ]] || bad "coverage line of $label: found $n times in $path" "$text"
done < <(grep -E '^    "[^"|]*[|][$](schema|reads|cols|persist|choice)/' "$repo/fuzz/coverage-m2a.sh" | sed 's/^    "//; s/"$//')
((lines == 25)) && ok "the coverage report names 25 source lines" || bad "coverage lines: $lines"

# Each table of the store has a line: a new table needs a reader in the target, and a line here.
tables=$(sed -n 's/^pub const [A-Z_]*: &str = "\([a-z_]*\)";$/\1/p' "$repo/crates/bn/store-schema/src/tables.rs")
for table in $tables; do
  [[ $table == meta ]] || grep -qE "^    \"([^|]*, )?${table}[,:|]" "$repo/fuzz/coverage-m2a.sh" \
    || bad "no coverage line of the table $table"
done
[[ $(wc -w <<<"$tables" | tr -d ' ') == 11 ]] && ok "the report has a line for each of the 11 tables" || bad "tables" "$tables"

echo "# $passed passed, $failed failed"
((failed == 0))
