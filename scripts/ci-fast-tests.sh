#!/usr/bin/env bash
# Run the tests of the changed crates and of each crate that depends on them.
# The full set runs the whole workspace.
#
# The environment gives the two commits: CI_BASE_SHA and CI_HEAD_SHA.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

selection=$(python3 scripts/ci_changed_packages.py --base "$CI_BASE_SHA" --head "$CI_HEAD_SHA")
packages=()
while IFS= read -r argument; do
  packages+=("$argument")
done <<<"$selection"
echo "selection: ${packages[*]}"

cargo nextest run --locked --all-features "${packages[@]}"
