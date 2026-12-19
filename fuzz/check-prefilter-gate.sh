#!/usr/bin/env bash
# Verifies a file of the prefilter fuzz gate (fuzz/run-prefilter-gate.sh) against this tree:
# fuzz/check-m2a-gate.sh with --gate prefilter, which gives the rules. The file must say
# "gate": "prefilter-fuzz" and list exactly the nine targets of PREFILTER_TARGETS.
#
# Usage: fuzz/check-prefilter-gate.sh <prefilter-gate.json> | --print-key | --print-expected
# Exit: 0 valid, 1 invalid or stale, 2 usage error or the key cannot be computed.
# Works on bash 3.2.
set -euo pipefail
exec bash "$(dirname "$0")/check-m2a-gate.sh" --gate prefilter "$@"
