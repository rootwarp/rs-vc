#!/usr/bin/env bash
# Fail unless cl-verify's own dev-dependency on itself, or the fuzz package, is the only
# thing that turns on `cl-verify/test-backends`.
#
# The feature exposes `VerifyServer::with_backends*` and the `KzgBackend` trait, which build a
# server over any KZG verifier. Without it the only constructor is `VerifyServer::new`, whose KZG
# backend is loaded through `load_pinned` with BETA4_MAINNET_SHA256 (scripts/check-setup-pin.sh).
# So the feature must not be a default, must not be implied by another cl-verify feature, and no
# other crate may enable it through a dependency (normal, dev or build) or one of its features,
# under the dependency's own name or a rename (`v = { package = "cl-verify" }`, `v/` or `v?/`).
# cargo metadata covers every workspace member, including crates under crates/ and binaries under bin/.
# The fuzz workspace never goes into a release, so ethswarm-fuzz may enable the feature.
#
# Usage: scripts/check-test-backends.sh [path/to/workspace/Cargo.toml]   (default: this repo)
# Env: CARGO (default `cargo`). Needs python3. Works with bash 3.2.
# With no argument the script checks the root workspace and fuzz/Cargo.toml.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
manifest=${1:-"$root/Cargo.toml"}
cargo=${CARGO:-cargo}

check_one() {
  local manifest=$1
  local rc=0
  local meta
  meta=$("$cargo" metadata --locked --no-deps --format-version 1 --manifest-path "$manifest") \
    || rc=$?
  if ((rc != 0)); then
    echo "ERROR: cargo metadata failed (exit $rc)" >&2
    exit 1
  fi
  printf '%s' "$meta" | python3 -I -c '
import sys, json

FEATURE = "test-backends"
FUZZ = "ethswarm-fuzz"
meta = json.load(sys.stdin)
pkgs = meta["packages"]
owner = [p for p in pkgs if p["name"] == "cl-verify"]
if len(owner) > 1:
    sys.exit("ERROR: want exactly one cl-verify package, found %d" % len(owner))
if len(owner) == 1:
    owner = owner[0]
    if FEATURE not in owner["features"]:
        sys.exit("ERROR: cl-verify has no test-backends feature; update scripts/check-test-backends.sh")
elif not any(p["name"] == FUZZ for p in pkgs):
    sys.exit("ERROR: want exactly one cl-verify package, found 0")
else:
    owner = None

errors = []
if owner is not None:
    for name, enables in owner["features"].items():
        if name != FEATURE and FEATURE in enables:
            errors.append("cl-verify feature %s implies %s" % (name, FEATURE))
for p in pkgs:
    for d in p["dependencies"]:
        if d["name"] != "cl-verify" or FEATURE not in d["features"]:
            continue
        if p["name"] == "cl-verify" and d["kind"] == "dev":
            continue
        if p["name"] == FUZZ:
            continue
        errors.append("cl-verify/%s enabled by %s (%s dependency)" % (FEATURE, p["name"], d["kind"] or "normal"))
    if p["name"] in ("cl-verify", FUZZ):
        continue
    # A feature forwards through the dependency key, which a rename replaces:
    # v = { package = "cl-verify" } is forwarded as v/... or v?/... .
    aliases = {d.get("rename") or d["name"] for d in p["dependencies"] if d["name"] == "cl-verify"}
    forwards = {a + sep + FEATURE for a in aliases for sep in ("/", "?/")}
    for name, enables in p["features"].items():
        if forwards.intersection(enables):
            errors.append("cl-verify/%s enabled by %s (feature %s)" % (FEATURE, p["name"], name))

for e in errors:
    print("ERROR: " + e, file=sys.stderr)
if errors:
    sys.exit(1)
print("test-backends OK (only cl-verify'"'"'s own tests and the fuzz package enable it)")
'
}

check_one "$manifest"
if [[ $# -eq 0 && -f "$root/fuzz/Cargo.toml" ]]; then
  check_one "$root/fuzz/Cargo.toml"
fi
