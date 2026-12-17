#!/usr/bin/env bash
# Re-run the exit-3 checkpoint cases.
#
# Fails when an expected test is missing, not only when one fails. nextest
# exits 0 when a filter matches some other test, so the checker compares the
# expected names with the libtest-json events. `--check EVENTS` runs that
# comparison and does not build.
#
# The cargo command stays in this file, with `--locked` on the same line.
# The workflow step is `bash scripts/checkpoint_gate.sh`.
# Works on bash 3.2.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

cases=$root/scripts/checkpoint_gate_cases.txt
checker=$root/scripts/gate_check.py
out_dir=${CHECKPOINT_GATE_OUT:-$root/target/checkpoint-gate}

publish() {
  if [[ ! -f $out_dir/summary.md ]]; then
    return
  fi
  if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
    cat "$out_dir/summary.md" >> "$GITHUB_STEP_SUMMARY"
  fi
  cat "$out_dir/summary.md"
}

sha=${CHECKPOINT_GATE_SHA:-}
if [[ -z $sha ]]; then
  sha=$(git rev-parse HEAD) || exit 1
fi

if [[ ${1:-} == "--check" || ${1:-} == "--check-events" ]]; then
  if [[ $# -ne 2 ]]; then
    echo "usage: $0 --check EVENTS" >&2
    exit 2
  fi
  mkdir -p "$out_dir"
  set +e
  python3 "$checker" --gate checkpoint-gate --cases "$cases" --events "$2" --sha "$sha" --summary "$out_dir/summary.md"
  check_rc=$?
  set -e
  publish
  exit "$check_rc"
fi

if [[ $# -ne 0 ]]; then
  echo "usage: $0 [--check EVENTS]" >&2
  exit 2
fi

mkdir -p "$out_dir"
expr=$(python3 "$checker" --gate checkpoint-gate --cases "$cases" --filter) || exit 1
events=$out_dir/events.jsonl
# This nextest release rejects libtest-json unless the variable is set.
export NEXTEST_EXPERIMENTAL_LIBTEST_JSON=1

set +e
cargo nextest run --locked --all-features -p cl-sync -p cl-chain --message-format libtest-json --no-tests fail -E "$expr" > "$events"
nextest_rc=$?
python3 "$checker" \
  --gate checkpoint-gate \
  --cases "$cases" \
  --events "$events" \
  --sha "$sha" \
  --summary "$out_dir/summary.md" \
  --nextest-exit "$nextest_rc"
check_rc=$?
set -e
publish
if [[ "$nextest_rc" -ne 0 || "$check_rc" -ne 0 ]]; then
  exit 1
fi
exit 0
