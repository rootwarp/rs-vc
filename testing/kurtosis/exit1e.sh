#!/usr/bin/env bash
# Exit 1e of issue 1540: re-run the exit 9 non-finality window on MDBX with snapshots.
# This script reuses testing/kurtosis/exit9.sh.
# Usage: testing/kurtosis/exit1e.sh [--check-config|--help]
set -euo pipefail
case $0 in
  */*) here=${0%/*} ;;
  *) here=. ;;
esac
here=$(cd "$here" && pwd)
export EXIT_HARNESS=exit1e
exec bash "$here/exit9.sh" "$@"
