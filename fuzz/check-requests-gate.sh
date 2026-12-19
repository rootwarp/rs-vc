#!/usr/bin/env bash
# Verifies a file of the requests fuzz gate (fuzz/run-requests-gate.sh) against this tree:
# fuzz/check-m2a-gate.sh with --gate requests, which gives the rules. The file must say
# "gate": "requests-fuzz" and list exactly the two targets of REQUESTS_TARGETS.
#
# Usage: fuzz/check-requests-gate.sh <requests-gate.json> | --print-key | --print-expected
# Exit: 0 valid, 1 invalid or stale, 2 usage error or the key cannot be computed.
# Works on bash 3.2.
set -euo pipefail
exec bash "$(dirname "$0")/check-m2a-gate.sh" --gate requests "$@"
