#!/usr/bin/env bash
# Fail if `strings` on a file shows a runner path or another forbidden prefix.
# Usage: scripts/check-release-strings.sh FILE [PREFIX...]
# Exit: 0 clean, 1 a forbidden path, 2 usage, 3 `strings` did not run.
# Works on bash 3.2.
set -euo pipefail
if [[ $# -lt 1 || ${1:-} == --help ]]; then
  echo "usage: check-release-strings.sh FILE [PREFIX...]" >&2
  [[ ${1:-} == --help ]] && exit 0
  exit 2
fi
file=$1
shift
if [[ ! -f $file ]]; then
  echo "ERROR: not a file: $file" >&2
  exit 2
fi
if ! command -v strings >/dev/null 2>&1; then
  echo "ERROR: strings is not installed" >&2
  exit 3
fi

# Assembled so the release binary under test does not need to contain these.
needles=(
  "/home/runner"
  "/Users/"
  "/private/var/folders"
)
for extra in "$@"; do
  if [[ -n $extra ]]; then
    needles+=("$extra")
  fi
done

listing=$(strings -a -n 8 -- "$file")
found=0
for needle in "${needles[@]}"; do
  if printf '%s\n' "$listing" | grep -F -q -- "$needle"; then
    echo "ERROR: $file contains $needle" >&2
    found=1
  fi
done
if [[ $found -ne 0 ]]; then
  exit 1
fi
echo "release strings OK"
