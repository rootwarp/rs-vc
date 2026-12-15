#!/usr/bin/env bash
# Tests for scripts/check-release-strings.sh. Works on bash 3.2.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/../check-release-strings.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

passed=0
failed=0

run_check() {
  local expect=$1 desc=$2 rc=0 out
  shift 2
  out=$(bash "$script" "$@" 2>&1) || rc=$?
  if [[ $rc -eq $expect ]]; then
    passed=$((passed + 1))
    echo "ok   - $desc"
  else
    failed=$((failed + 1))
    echo "FAIL - $desc (exit $rc, want $expect)"
    printf '%s\n' "$out" | sed 's/^/       /'
  fi
}

printf 'prefix /home/runner/work/rvc/rvc/src/lib.rs suffix\n' > "$tmp/runner"
printf 'prefix /build/src/lib.rs /cargo/registry/src/example suffix\n' > "$tmp/clean"
printf 'prefix /opt/build/src/lib.rs suffix\n' > "$tmp/extra"

run_check 1 "a runner path fails" "$tmp/runner"
run_check 0 "a remapped path passes" "$tmp/clean"
run_check 1 "an extra prefix fails" "$tmp/extra" /opt/build
run_check 2 "no file fails" 
run_check 0 "help exits 0" --help

# The probe embeds this crate's path and a dependency panic path.
# Without --remap-path-prefix the strings check fails. With it, the check passes.
probe_root=$(cd "$here/../.." && pwd)
cargo_home=${CARGO_HOME:-$HOME/.cargo}
rustup_home=${RUSTUP_HOME:-$HOME/.rustup}

build_probe() {
  local dest=$1
  local rustflags=$2
  (
    cd "$probe_root"
    export CARGO_INCREMENTAL=0
    export CARGO_TARGET_DIR=$dest
    unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
    unset CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS
    unset CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS
    unset CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS
    unset CARGO_TARGET_X86_64_APPLE_DARWIN_RUSTFLAGS
    unset CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS
    unset CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS
    if [[ -n $rustflags ]]; then
      export RUSTFLAGS=$rustflags
    fi
    cargo build --release --locked -p repo-root --bin repro-stamp
  )
}

build_probe "$tmp/red" ""
run_check 1 "an unremapped probe fails" "$tmp/red/release/repro-stamp" "$probe_root" "$cargo_home" "$rustup_home"

remap="--remap-path-prefix=${probe_root}=/build --remap-path-prefix=${cargo_home}=/cargo --remap-path-prefix=${rustup_home}=/rustup"
if [[ $(uname -s) == Linux ]]; then
  remap="$remap -C link-arg=-Wl,--build-id=none"
fi
build_probe "$tmp/green" "$remap"
run_check 0 "a remapped probe passes" "$tmp/green/release/repro-stamp" "$probe_root" "$cargo_home" "$rustup_home"

echo "$passed passed, $failed failed"
[[ $failed -eq 0 ]]
