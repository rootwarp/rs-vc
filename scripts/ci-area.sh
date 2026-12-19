#!/usr/bin/env bash
# Select the CI level of one run.
#
# level=full       a push, a pull request with the label `full-ci`, and each
#                  event that is not a pull request
# level=fast       a pull request without that label
# run_scripts=true the full level, and a fast run that changes a script, an ops
#                  file or a workflow. A diff that git cannot read counts as such
#                  a change.
#
# scripts/ci_result.py checks the result of each level.
#
# Bash 4 or newer is required. macOS /bin/bash is 3.2. When Homebrew bash
# is installed, this script runs again with that binary.
# CI_AREA_BASH4 selects that binary. The default is Homebrew bash.
if [ -z "${BASH_VERSINFO:-}" ] || [ "${BASH_VERSINFO[0]}" -lt 4 ]; then
  reexec="${CI_AREA_BASH4:-/opt/homebrew/bin/bash}"
  if [ -x "$reexec" ]; then
    exec "$reexec" "$0" "$@"
  fi
  echo "ERROR: bash 4 or newer is required" >&2
  exit 1
fi
set -euo pipefail

event=${CI_EVENT_NAME:-}
label=${CI_FULL_LABEL:-false}
base=${CI_BASE_SHA:-}
head=${CI_HEAD_SHA:-HEAD}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --event|--full-label|--base|--head)
      flag=$1
      if [ "$#" -lt 2 ]; then
        echo "ERROR: $flag needs a value" >&2
        exit 2
      fi
      case "$flag" in
        --event) event=$2 ;;
        --full-label) label=$2 ;;
        --base) base=$2 ;;
        --head) head=$2 ;;
      esac
      shift 2
      ;;
    *)
      echo "ERROR: unknown argument $1" >&2
      exit 2
      ;;
  esac
done

emit() {
  printf '%s=%s\n' "$1" "$2"
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    printf '%s=%s\n' "$1" "$2" >>"$GITHUB_OUTPUT"
  fi
}

# Reads the changed paths. A rename gives the old path and the new path.
changes_scripts() {
  local list path found=1
  list=$(mktemp)
  # Git reads an empty name as HEAD, and the diff is then empty.
  if [ -z "$base" ] || [ -z "$head" ] ||
    ! git diff --name-only --no-renames -z "${base}...${head}" >"$list" 2>/dev/null; then
    echo "area: git cannot read the diff, so the script tests run" >&2
    rm -f "$list"
    return 0
  fi
  while IFS= read -r -d '' path; do
    case "$path" in
      scripts/* | ops/* | .github/* | testing/kurtosis/*)
        found=0
        ;;
    esac
  done <"$list"
  rm -f "$list"
  return "$found"
}

level=full
if [ "$event" = pull_request ] && [ "$label" != true ]; then
  level=fast
fi

run_scripts=true
if [ "$level" = fast ] && ! changes_scripts; then
  run_scripts=false
fi

emit level "$level"
emit run_scripts "$run_scripts"
