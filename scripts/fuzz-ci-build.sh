#!/usr/bin/env bash
# CI entry for fuzz/build-m2a.sh. ci.yml sets CARGO_PROFILE_DEV_DEBUG on every
# job. fuzz/m2a-common.sh rejects that name. Drop it here, then run the build.
# A local fuzz/build-m2a.sh still rejects the variable.
# FUZZ_SHARD=1 or 2 builds the targets of that shard (scripts/ci_fuzz_shard.py).
# With no FUZZ_SHARD, the script builds every target.
# Works on bash 3.2.
set -euo pipefail
unset CARGO_PROFILE_DEV_DEBUG
here=$(cd "$(dirname "$0")" && pwd)
if [ -n "${FUZZ_SHARD:-}" ]; then
  targets=()
  while IFS= read -r target; do
    [ -n "$target" ] && targets+=("$target")
  done <<EOF
$(python3 "$here/ci_fuzz_shard.py" "$FUZZ_SHARD")
EOF
  if [ "${#targets[@]}" -eq 0 ]; then
    echo "ERROR: the fuzz shard $FUZZ_SHARD has no target" >&2
    exit 1
  fi
  exec bash "$here/../fuzz/build-m2a.sh" "${targets[@]}"
fi
exec bash "$here/../fuzz/build-m2a.sh"
