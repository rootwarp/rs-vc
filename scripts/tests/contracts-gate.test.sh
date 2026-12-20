#!/usr/bin/env bash
# Tests for the contracts gate and the services gate (fuzz/{run,check}-{contracts,services}-gate.sh),
# and for what each gate builds. Run: bash scripts/tests/contracts-gate.test.sh
# Offline: the fake cargo-fuzz and rustc of fuzz-gate-fixture.sh, in a throwaway git repo with the
# keyed paths and a copy of the scripts. The m2a tests cover the rules that every gate shares.
# These cases are the gates' own: the targets, limits, key and file, and the source lines that
# fuzz/coverage-m2a.sh looks for.
# Needs git and python3. Works on bash 3.2.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
# shellcheck source=fuzz-gate-fixture.sh
. "$here/fuzz-gate-fixture.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

contracts=(open_envelope proto_chain_request proto_store_request proto_api_request)
services=(proto_engine_request proto_p2p_request proto_discv5_request proto_sync_request
  proto_verify_request)
passed=0 failed=0
ok() { passed=$((passed + 1)); echo "ok   - $1"; }
bad() { failed=$((failed + 1)); echo "FAIL - $1"; [[ -z ${2:-} ]] || printf '%s\n' "$2" | sed 's/^/       /'; }
g() { git -C "$fx" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false "$@"; }

fx="$tmp/repo"
mkdir -p "$fx/fuzz/src" "$fx/fuzz/fuzz_targets" "$fx/fuzz/corpus-slow" "$fx/scripts"
# targets_of <gate>: its targets, each on a line.
targets_of() { bash -c '. "$1/fuzz/m2a-common.sh" && gate_select "$2" && printf "%s\n" "${GATE_TARGETS[@]}"' _ "$repo" "$1"; }
gates=(m2a gate1 gate2a gate2b prefilter requests store contracts services)
for t in $(for gate in "${gates[@]}"; do targets_of "$gate"; done | sort -u); do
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

# gate_cases <gate> <other gate> <targets...>
gate_cases() {
  local gate=$1 other=$2 runner="$fx/fuzz/run-$1-gate.sh" checker="$fx/fuzz/check-$1-gate.sh"
  local file="$fx/fuzz/artifacts/$1-gate.json" want t path
  shift 2
  expect 0 "$gate gate" "$gate: a clean full run" gate_run -- "$runner"
  [[ $(field "$file" "(gate['gate'], gate['requested_seconds'], gate['head'])") == "('$gate-fuzz', 3600, '$(g rev-parse HEAD)')" ]] \
    && ok "$gate: the file records the gate, the hour and the commit" || bad "$gate: header" "$(field "$file" gate)"
  want=$(printf '%s:65536 ' "$@" | sed 's/verify_request:65536/verify_request:262144/')
  [[ $(field "$file" "' '.join(t['target'] + ':' + str(gate['limits']['max_len'][t['target']]) for t in gate['targets'])") == "${want% }" ]] \
    && ok "$gate: the $# targets, each with its -max_len" || bad "$gate: targets" "$(field "$file" gate)"
  expect 0 "$gate gate OK: $# targets" "$gate: the checker takes the file" gate_run -- "$checker" "$file"
  expect 1 "want $other-fuzz" "$gate: the checker of the $other gate refuses it" \
    gate_run -- "$fx/fuzz/check-$other-gate.sh" "$file"
  gate_run -- "$runner" --seconds 3 --out "$tmp/smoke.json" > /dev/null
  expect 1 "a smoke run is not a gate" "$gate: the checker refuses a smoke run" gate_run -- "$checker" "$tmp/smoke.json"
  for t in "$@"; do
    expect 1 "NOT CLEAN" "a crash of $t fails the run" gate_run "FAKE_$t=crash" -- "$runner" --out "$tmp/crash.json"
    expect 1 "$t: crashes 1" "the checker refuses a crash of $t" gate_run -- "$checker" "$tmp/crash.json"
  done
  for path in crates/bn/ipc/placeholder.rs crates/bn/ethswarm-proto/placeholder.rs \
    crates/bn/cl-chain/placeholder.rs crates/bn/cl-store/placeholder.rs \
    crates/bn/cl-engine/placeholder.rs crates/bn/cl-sync/placeholder.rs \
    crates/bn/cl-verify/placeholder.rs crates/bn/cl-verify-cache/placeholder.rs \
    crates/bn/crypto-kzg/placeholder.rs "fuzz/run-$gate-gate.sh"; do
    echo '# edit' >> "$fx/$path"
    g commit -q -am edit
    expect 1 "stale" "$gate: the file is stale after a commit to $path" gate_run -- "$checker" "$file"
    g reset -q --hard HEAD~1
  done
}
gate_cases contracts services "${contracts[@]}"
gate_cases services contracts "${services[@]}"

# Each gate builds its own targets, all of them and no other, before it runs them.
for gate in "${gates[@]}"; do
  : > "$tmp/calls"
  gate_run -- "$fx/fuzz/run-m2a-gate.sh" --gate "$gate" --seconds 3 --out "$tmp/build.json" > /dev/null
  want=$(targets_of "$gate" | sort)
  built=$(sed -n 's/^\(+[^ ]* \)\{0,1\}fuzz build -O -a *//p' "$tmp/calls" | sort)
  ran=$(sed -n 's/^\(+[^ ]* \)\{0,1\}fuzz run -O -a \([^ ]*\) .*/\2/p' "$tmp/calls" | sort)
  [[ -n $want && $built == "$want" && $ran == "$want" ]] \
    && ok "the $gate gate builds the targets that it runs" || bad "the $gate gate: build" "built: $built; ran: $ran"
done

# Each line of the coverage report is in this tree, once. Its five fields are parsed as
# coverage-m2a.sh does: a '|' in the source text moves the offset and the target.
lines=0
while IFS='|' read -r label path text offset target extra; do
  [[ $offset =~ ^[0-9]+$ && " ${contracts[*]} ${services[*]} " == *" $target "* && -z $extra ]] \
    || bad "coverage line of $label: want label|file|text|offset|target" "$offset|$target|$extra"
  path=${path/\$ipc/crates/bn/ipc/src}
  path=${path/\$bn/crates/bn}
  text=${text//\\\"/\"}
  n=$(grep -cF -- "$text" "$repo/$path" || true)
  lines=$((lines + 1))
  [[ $n == 1 ]] || bad "coverage line of $label: found $n times in $path" "$text"
done < <(grep -E '^    "[^"|]*[|][$](ipc|bn)/' "$repo/fuzz/coverage-m2a.sh" | sed 's/^    "//; s/"$//')
((lines == 33)) && ok "the coverage report names 33 source lines" || bad "coverage lines: $lines"

echo "# $passed passed, $failed failed"
((failed == 0))
