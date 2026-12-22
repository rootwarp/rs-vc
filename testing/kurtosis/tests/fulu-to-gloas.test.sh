#!/usr/bin/env bash
# Offline tests for the Fulu to Gloas Kurtosis fixture (issue 1531).
# Kurtosis and Docker are not started. Run: bash testing/kurtosis/tests/fulu-to-gloas.test.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
args="$here/../fulu-to-gloas.yaml"
script="$here/../fulu-to-gloas.sh"
passed=0 failed=0
ok() { passed=$((passed + 1)); echo "ok   - $1"; }
bad() {
  failed=$((failed + 1)); echo "FAIL - $1"
  if [[ -n ${2:-} ]]; then printf '%s\n' "$2" | sed 's/^/       /'; fi
}

if [[ -f $args ]]; then
  ok "the args file exists"
else
  bad "the args file exists"
fi

if [[ -f $args ]] && grep -Eq '^[[:space:]]*gloas_fork_epoch:[[:space:]]*2[[:space:]]*$' "$args"; then
  ok "GLOAS_FORK_EPOCH is 2"
else
  bad "GLOAS_FORK_EPOCH is 2"
fi

if [[ -f $args ]] && grep -Eq '^[[:space:]]*fulu_fork_epoch:[[:space:]]*0[[:space:]]*$' "$args"; then
  ok "the chain starts in Fulu"
else
  bad "the chain starts in Fulu"
fi

if [[ -f $args ]] && grep -Eq '^[[:space:]]*preset:[[:space:]]*minimal[[:space:]]*$' "$args"; then
  ok "the preset is minimal"
else
  bad "the preset is minimal"
fi

if [[ -f $args ]]; then
  unpinned=$(grep -E '(_image|^[[:space:]]+image):' "$args" | grep -v '@sha256:' || true)
  if [[ -z $unpinned ]]; then
    ok "every image is pinned by tag and digest"
  else
    bad "every image is pinned by tag and digest" "$unpinned"
  fi
else
  bad "every image is pinned by tag and digest"
fi

if [[ -f $script ]]; then
  ok "the run script exists"
else
  bad "the run script exists"
fi

if [[ -f $script ]] && grep -Fq 'check-domains' "$script"; then
  ok "the run script runs the per-side domain check"
else
  bad "the run script runs the per-side domain check"
fi

if [[ -f $script ]] && grep -Fq 'epochs 0' "$script"; then
  ok "the run script exports epochs 0-4"
else
  bad "the run script exports epochs 0-4"
fi

if [[ -f $script ]] && ! grep -Fq 'kurtosis clean' "$script"; then
  ok "the run script does not clean the engine"
else
  bad "the run script does not clean the engine"
fi

check="$here/../check-domains.sh"
if [[ -f $check ]]; then
  ok "the per-side check script exists"
else
  bad "the per-side check script exists"
fi

manifest="$root/testing/vectors.manifest.toml"
pin=3dd722423f259f28c758c86ba9f6857a7b4b71768cb60e3e8187b24d2da7828b
if grep -Fq 'fulu_to_gloas' "$manifest" && grep -Fq "$pin" "$manifest"; then
  ok "the vectors manifest pins the Fulu to Gloas export tarball"
else
  bad "the vectors manifest pins the Fulu to Gloas export tarball"
fi

echo "$passed passed, $failed failed"
[[ $failed -eq 0 ]]
