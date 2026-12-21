#!/usr/bin/env bash
# Fail unless every landed service runs the ipc contract suite, in process and over UDS.
#
# The services are the proto packages: every proto/ethswarm/<svc>/v1 except `common`.
# ethswarm-proto can land before its service crate. The check starts when a directory
# crates/{bn,common,vc,tools}/cl-<svc> or bin/cl-<svc> exists. A package with no such
# directory is skipped. A directory without tests/contract.rs fails. Two directories
# for one crate fail.
#   1. <crate>/tests/contract.rs exists and invokes `contract_suite!`.
#   2. `cargo nextest list` lists for the test binary `contract` of cl-<svc> every rule of
#      the first crates/{bn,common,vc,tools}/ipc/contract-rules.txt as both
#      `in_process::<rule>` and `uds::<rule>`, and every other in_process test has its
#      uds twin (and the other way round).
#   3. No feature selects a contract test: contract.rs has no `cfg` with a feature, and the
#      test target has no `required-features`.
# The list has all features. CI runs this script after the tests of the same packages, so the
# script builds nothing. A shard of the beacon-node tests sets NEXTEST_PACKAGES to its crates,
# and this script then checks only the services of those crates. The two shards together check
# every landed service.
# Usage: scripts/check-contract-tests.sh [repo-root]
# Env: CARGO (default `cargo`), NEXTEST_PACKAGES (the package arguments, default `--workspace`).
# Works on bash 3.2.
set -euo pipefail
root=${1:-"$(cd "$(dirname "$0")/.." && pwd)"}
cargo=${CARGO:-cargo}
read -r -a packages <<<"${NEXTEST_PACKAGES:---workspace}"
fail=0
check_all=1
selected=" "
if ((${#packages[@]} > 0)) && [[ ${packages[0]} != --workspace ]]; then
  check_all=0
  i=0
  while ((i < ${#packages[@]})); do
    if [[ ${packages[$i]} == -p ]] && ((i + 1 < ${#packages[@]})); then
      selected="$selected${packages[$((i + 1))]} "
      i=$((i + 2))
      continue
    fi
    i=$((i + 1))
  done
fi

rules_file=""
for group in bn common vc tools; do
  candidate="$root/crates/$group/ipc/contract-rules.txt"
  if [[ -f $candidate ]]; then
    rules_file=$candidate
    break
  fi
done
if [[ -z $rules_file ]]; then
  echo "ERROR: no ipc/contract-rules.txt under $root/crates/{bn,common,vc,tools}"
  exit 1
fi
rules=$(grep -v '^#' "$rules_file" | grep -v '^[[:space:]]*$' || true)
if [[ -z $rules ]]; then
  echo "ERROR: $rules_file lists no rules"
  exit 1
fi

services=""
for dir in "$root"/proto/ethswarm/*/v1; do
  [[ -d $dir ]] || continue
  svc=$(basename "$(dirname "$dir")")
  [[ $svc == common ]] && continue
  services="$services $svc"
done
if [[ -z $services ]]; then
  echo "ERROR: no service packages under $root/proto/ethswarm"
  exit 1
fi

checked=""
for svc in $services; do
  crate="cl-$svc"
  found=""
  dup=""
  for place in \
    "$root/crates/bn/$crate" \
    "$root/crates/common/$crate" \
    "$root/crates/vc/$crate" \
    "$root/crates/tools/$crate" \
    "$root/bin/$crate"
  do
    if [[ -d $place ]]; then
      if [[ -n $found ]]; then
        dup=$place
        break
      fi
      found=$place
    fi
  done
  if [[ -n $dup ]]; then
    echo "ERROR: $crate is in more than one place: $found and $dup"
    fail=1
    continue
  fi
  if [[ -z $found ]]; then
    echo "skip: $crate is not in this checkout (service package ethswarm.$svc.v1)"
    continue
  fi
  if ((check_all == 0)) && [[ $selected != *" $crate "* ]]; then
    continue
  fi
  file="$found/tests/contract.rs"
  if [[ ! -f $file ]]; then
    echo "ERROR: $crate has no tests/contract.rs (service package ethswarm.$svc.v1)"
    fail=1
    continue
  fi
  if ! grep -q 'contract_suite!' "$file"; then
    echo "ERROR: $crate/tests/contract.rs does not invoke contract_suite!"
    fail=1
    continue
  fi
  # The list below has all features. A rule that needs a feature would pass here and not run
  # in a build with default features.
  if grep -q 'cfg.*feature' "$file"; then
    echo "ERROR: $crate/tests/contract.rs has a test behind a feature"
    fail=1
    continue
  fi
  if [[ -f $found/Cargo.toml ]] && awk '
    /^\[/ { if (named && needs) bad = 1; named = needs = 0; test = /^\[\[test\]\]/ }
    test && /^name *= *"contract"/ { named = 1 }
    test && /^required-features/ { needs = 1 }
    END { exit !(bad || (named && needs)) }
  ' "$found/Cargo.toml"; then
    echo "ERROR: the contract test of $crate has required-features"
    fail=1
    continue
  fi
  rc=0
  list=$("$cargo" nextest list --locked --manifest-path "$root/Cargo.toml" "${packages[@]}" \
    --color never --all-features -E "package($crate) & binary(contract)" --message-format oneline 2>&1) || rc=$?
  if ((rc != 0)); then
    echo "ERROR: listing $crate contract tests failed (exit $rc):"
    printf '%s\n' "$list" | tail -20
    fail=1
    continue
  fi
  tests=$(printf '%s\n' "$list" | sed -n "s/^$crate::contract //p" | sort -u)
  for rule in $rules; do
    for mode in in_process uds; do
      if ! grep -qxF "$mode::$rule" <<<"$tests"; then
        echo "ERROR: $crate does not run $mode::$rule"
        fail=1
      fi
    done
  done
  while IFS= read -r t; do
    [[ -z $t ]] && continue
    case $t in
      in_process::*) twin="uds::${t#in_process::}" ;;
      uds::*) twin="in_process::${t#uds::}" ;;
      *) continue ;;
    esac
    if ! grep -qxF "$twin" <<<"$tests"; then
      echo "ERROR: $crate runs $t but not $twin"
      fail=1
    fi
  done <<<"$tests"
  checked="$checked $svc"
done

if ((fail == 0 && check_all == 0)) && [[ -z $checked ]]; then
  echo "ERROR: the package selection has no landed service"
  fail=1
fi
if ((fail == 0)); then echo "contract suites OK:$checked"; fi
exit $fail
