#!/usr/bin/env bash
# Run test scripts at the same time, and print the output of each one when it ends.
# The exit code is 1 when a script failed. A failed script stops no other script.
# Give it only scripts that share no file and no port.
#
# Usage: scripts/run-parallel.sh <jobs> <script>...
# Works on bash 3.2.
set -euo pipefail

if [ "$#" -lt 2 ] || ! [[ $1 =~ ^[1-9][0-9]*$ ]]; then
  echo "usage: run-parallel.sh <jobs> <script>..." >&2
  exit 2
fi
jobs=$1
shift
for script in "$@"; do
  if [ ! -f "$script" ]; then
    echo "ERROR: no script $script" >&2
    exit 2
  fi
done
logs=$(mktemp -d)
trap 'rm -rf "$logs"' EXIT

# xargs starts the next script when one ends. Its exit code is not 0 when one failed.
rc=0
# shellcheck disable=SC2016 # the inner shell expands these
printf '%s\0' "$@" | LOGS=$logs xargs -0 -n 1 -P "$jobs" bash -c '
  log=$(mktemp "$LOGS/XXXXXX")
  start=$SECONDS
  rc=0
  bash "$1" >"$log" 2>&1 </dev/null || rc=$?
  {
    printf "::group::%s (exit %s, %s s)\n" "$1" "$rc" "$((SECONDS - start))"
    cat "$log"
    printf "::endgroup::\n"
    [ "$rc" -eq 0 ] || printf "::error::%s failed with exit code %s\n" "$1" "$rc"
  } >"$log.out"
  # One write for each script, so the output of two scripts does not mix.
  mkdir "$LOGS/print" 2>/dev/null || while ! mkdir "$LOGS/print" 2>/dev/null; do sleep 0.1; done
  cat "$log.out"
  rmdir "$LOGS/print"
  touch "$log.done"
  [ "$rc" -eq 0 ]
' run-parallel || rc=1

# A script that xargs did not run is a failure too.
ended=$(find "$logs" -name '*.done' | wc -l)
if [ "$ended" -ne "$#" ]; then
  echo "ERROR: $ended of $# scripts ended" >&2
  rc=1
fi
exit "$rc"
