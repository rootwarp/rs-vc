#!/usr/bin/env bash
# Verifies a file of the contracts fuzz gate (fuzz/run-contracts-gate.sh) against this tree:
# fuzz/check-m2a-gate.sh with --gate contracts, which gives the rules. The file must say
# "gate": "contracts-fuzz" and list exactly the three targets of CONTRACTS_TARGETS.
#
# Usage: fuzz/check-contracts-gate.sh <contracts-gate.json> | --print-key | --print-expected
# Exit: 0 valid, 1 invalid or stale, 2 usage error or the key cannot be computed.
# Works on bash 3.2.
set -euo pipefail
exec bash "$(dirname "$0")/check-m2a-gate.sh" --gate contracts "$@"
