#!/usr/bin/env bash
# Print the commit time of HEAD as seconds since the unix epoch.
# When GITHUB_OUTPUT is set, also append `value=<epoch>` for a later step.
# Works on bash 3.2.
set -euo pipefail
epoch=$(git log -1 --pretty=%ct)
printf '%s\n' "$epoch"
if [[ -n ${GITHUB_OUTPUT:-} ]]; then
  printf 'value=%s\n' "$epoch" >> "$GITHUB_OUTPUT"
fi
