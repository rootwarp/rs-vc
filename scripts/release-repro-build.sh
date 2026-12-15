#!/usr/bin/env bash
# Build the release probe with the pinned inputs and reject a host path in it.
# The probe embeds file!() and a dependency panic path, so a build without
# --remap-path-prefix fails the strings check.
# SOURCE_DATE_EPOCH defaults to the commit time of HEAD.
# Linux links with --build-id=none. The macOS linker has no GNU build id.
# Works on bash 3.2.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

if [[ -z ${SOURCE_DATE_EPOCH:-} ]]; then
  SOURCE_DATE_EPOCH=$(bash "$root/scripts/source-date-epoch.sh" | head -n 1)
  export SOURCE_DATE_EPOCH
fi
export CARGO_INCREMENTAL=0

cargo_home=${CARGO_HOME:-$HOME/.cargo}
rustup_home=${RUSTUP_HOME:-$HOME/.rustup}
flags="--remap-path-prefix=${root}=/build --remap-path-prefix=${cargo_home}=/cargo --remap-path-prefix=${rustup_home}=/rustup"
if [[ $(uname -s) == Linux ]]; then
  flags="$flags -C link-arg=-Wl,--build-id=none"
fi
export RUSTFLAGS="$flags"

cargo build --release --locked -p repo-root --bin repro-stamp

bin="$root/target/release/repro-stamp"
bash "$root/scripts/check-release-strings.sh" "$bin" "$root" "$cargo_home" "$rustup_home"
