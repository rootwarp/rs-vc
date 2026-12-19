#!/usr/bin/env bash
# Verifies a file of the store fuzz gate (fuzz/run-store-gate.sh) against this tree:
# fuzz/check-m2a-gate.sh with --gate store, which gives the rules. The file must say
# "gate": "store-fuzz" and list exactly the one target of STORE_TARGETS.
#
# Usage: fuzz/check-store-gate.sh <store-gate.json> | --print-key | --print-expected
# Exit: 0 valid, 1 invalid or stale, 2 usage error or the key cannot be computed.
# Works on bash 3.2.
set -euo pipefail
exec bash "$(dirname "$0")/check-m2a-gate.sh" --gate store "$@"
