#!/usr/bin/env bash
# Verifies a file of the gate-2b fuzz gate (fuzz/run-gate2b.sh) against this tree:
# fuzz/check-m2a-gate.sh with --gate gate2b, which gives the rules. The file must say
# "gate": "gate2b-fuzz" and list exactly the one target of GATE2B_TARGETS.
#
# Usage: fuzz/check-gate2b.sh <gate2b.json> | --print-key | --print-expected
# Exit: 0 valid, 1 invalid or stale, 2 usage error or the key cannot be computed.
# Works on bash 3.2.
set -euo pipefail
exec bash "$(dirname "$0")/check-m2a-gate.sh" --gate gate2b "$@"
