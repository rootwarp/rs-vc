#!/usr/bin/env bash
# Tests for scripts/check-contract-tests.sh. Run: bash scripts/tests/check-contract-tests.test.sh
# Fixture trees stand in for the repo; a stub `cargo` prints a canned list per crate. The
# last case runs the real workspace with the real cargo.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/../check-contract-tests.sh"
repo=$(cd "$here/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

passed=0 failed=0

# list_for <crate> <rules...>: a `nextest list` output with each rule in both modes.
list_for() {
  local crate=$1 r
  shift
  for r in "$@"; do
    printf '%s::contract in_process::%s\n%s::contract uds::%s\n' "$crate" "$r" "$crate" "$r"
  done
}

# fixture <name>: services `alpha` and `beta`, rules r1 r2, both suites complete.
fixture() {
  local root="$tmp/$1" svc
  mkdir -p "$root/crates/bn/ipc" "$root/bin" "$root/lists" "$root/proto/ethswarm/common/v1"
  printf '# rules\nr1\nr2\n' > "$root/crates/bn/ipc/contract-rules.txt"
  for svc in alpha beta; do
    mkdir -p "$root/proto/ethswarm/$svc/v1" "$root/crates/bn/cl-$svc/tests"
    printf 'ipc::contract_suite!(target);\n' > "$root/crates/bn/cl-$svc/tests/contract.rs"
    list_for "cl-$svc" r1 r2 > "$root/lists/cl-$svc.txt"
  done
  # CI sets CARGO_TERM_COLOR=always, so the list has colors without `--color never`.
  # The stub cargo prints lists/<crate>.txt and exits with lists/<crate>.rc (default 0).
  cat > "$root/bin/cargo" <<STUB
#!/bin/sh
color=\$(printf '\033[35m')
while [ \$# -gt 0 ]; do
  [ "\$1" = -E ] && filter=\$2
  [ "\$1 \$2" = "--color never" ] && color=
  shift
done
crate=\${filter#package(}
crate=\${crate%%)*}
sed "s/^/\$color/" "$root/lists/\$crate.txt"
[ -f "$root/lists/\$crate.rc" ] && exit "\$(cat "$root/lists/\$crate.rc")"
exit 0
STUB
  chmod +x "$root/bin/cargo"
  echo "$root"
}

# check <expect: pass|fail> <description> <root> [real]
# A fixture has its own crates. The package selection of a caller is for the
# real workspace, so a fixture case drops NEXTEST_PACKAGES.
check() {
  local expect=$1 desc=$2 root=$3 rc=0 out
  if [[ ${4:-} == real ]]; then
    out=$(bash "$script" "$root" 2>&1) || rc=$?
  else
    out=$(env -u NEXTEST_PACKAGES CARGO="$root/bin/cargo" bash "$script" "$root" 2>&1) || rc=$?
  fi
  if { [[ $expect == pass ]] && ((rc == 0)); } || { [[ $expect == fail ]] && ((rc != 0)); }; then
    passed=$((passed + 1)); echo "ok   - $desc"
  else
    failed=$((failed + 1)); echo "FAIL - $desc (exit $rc)"; printf '%s\n' "$out" | sed 's/^/       /'
  fi
}

root=$(fixture complete)
check pass "every service runs every rule in both modes" "$root"

root=$(fixture missing-file)
rm "$root/crates/bn/cl-beta/tests/contract.rs"
check fail "a service without tests/contract.rs" "$root"

root=$(fixture missing-crate)
mkdir -p "$root/proto/ethswarm/gamma/v1"
check pass "a proto package whose crate directory is not in this checkout" "$root"

root=$(fixture bin-service)
mkdir -p "$root/proto/ethswarm/side/v1" "$root/bin/cl-side/tests"
printf 'ipc::contract_suite!(target);\n' > "$root/bin/cl-side/tests/contract.rs"
list_for cl-side r1 r2 > "$root/lists/cl-side.txt"
check pass "a service crate under bin/" "$root"

root=$(fixture no-suite)
printf '#[test]\nfn t() {}\n' > "$root/crates/bn/cl-alpha/tests/contract.rs"
check fail "contract.rs that does not invoke contract_suite!" "$root"

root=$(fixture feature-cfg)
printf '#[cfg(feature = "x")]\nmod more;\n' >> "$root/crates/bn/cl-alpha/tests/contract.rs"
check fail "a contract test behind a feature" "$root"

root=$(fixture required-features)
printf '[[test]]\nname = "contract"\nrequired-features = ["x"]\n\n[features]\nx = []\n' \
  > "$root/crates/bn/cl-alpha/Cargo.toml"
check fail "a contract test target with required-features" "$root"

root=$(fixture other-required-features)
printf '[[test]]\nname = "contract"\n\n[[test]]\nname = "other"\nrequired-features = ["x"]\n' \
  > "$root/crates/bn/cl-alpha/Cargo.toml"
check pass "required-features on another test target" "$root"

root=$(fixture missing-uds)
list_for cl-alpha r1 > "$root/lists/cl-alpha.txt"
printf 'cl-alpha::contract in_process::r2\n' >> "$root/lists/cl-alpha.txt"
check fail "a rule run in process only" "$root"

root=$(fixture missing-rule)
list_for cl-beta r1 > "$root/lists/cl-beta.txt"
check fail "a rule missing from one service" "$root"

root=$(fixture extra-unpaired)
printf 'cl-alpha::contract uds::store_only\n' >> "$root/lists/cl-alpha.txt"
check fail "a service-specific test without its in-process twin" "$root"

root=$(fixture extra-paired)
list_for cl-alpha r1 r2 extra > "$root/lists/cl-alpha.txt"
check pass "a service-specific rule in both modes" "$root"

root=$(fixture list-error)
echo 101 > "$root/lists/cl-alpha.rc"
check fail "a failure of cargo nextest list is not a pass" "$root"

root=$(fixture no-rules)
printf '# none\n' > "$root/crates/bn/ipc/contract-rules.txt"
check fail "an empty rules file" "$root"

root=$(fixture no-services)
rm -r "$root/proto/ethswarm/alpha" "$root/proto/ethswarm/beta"
check fail "no service packages" "$root"

root=$(fixture shard-skip)
out=$(env CARGO="$root/bin/cargo" NEXTEST_PACKAGES="-p cl-alpha" bash "$script" "$root" 2>&1) && rc=0 || rc=$?
if ((rc == 0)) && grep -q 'contract suites OK: alpha' <<<"$out" && ! grep -q 'beta' <<<"$out"; then
  passed=$((passed + 1)); echo "ok   - a package selection checks only its services"
else
  failed=$((failed + 1)); echo "FAIL - a package selection checks only its services (exit $rc)"; printf '%s\n' "$out" | sed 's/^/       /'
fi

root=$(fixture inherited-selection)
saved_packages=${NEXTEST_PACKAGES-}
NEXTEST_PACKAGES="-p cl-api -p cl-chain"
export NEXTEST_PACKAGES
check pass "a caller package selection does not change the fixture cases" "$root"
if [[ -n $saved_packages ]]; then
  NEXTEST_PACKAGES=$saved_packages
else
  unset NEXTEST_PACKAGES
fi

check pass "real workspace passes" "$repo" real

echo "# $passed passed, $failed failed"
((failed == 0))
