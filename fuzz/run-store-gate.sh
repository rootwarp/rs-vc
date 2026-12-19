#!/usr/bin/env bash
# The store fuzz gate: what the node reads back from its own disk, fuzzed for an hour.
#
# Target (STORE_TARGETS in fuzz/m2a-common.sh): store_values (one hostile row of any table of the
# store env, or a hostile import.log or anchor file, through the readers of cl-store and cl-chain).
# This is fuzz/run-m2a-gate.sh with --gate store: the same build, environment refusals, limits and
# clean-tree rule. The gate file fuzz/artifacts/store-gate.json (log: store-gate.log beside it) is
# the fuzz report. fuzz/check-store-gate.sh verifies it.
#
# Usage: fuzz/run-store-gate.sh [--seconds N] [--out FILE] [--log FILE] [--sequential] [--allow-dirty]
#   --seconds N  per target (default 3600, the gate; less is a smoke run the checker refuses)
# Exit: as fuzz/run-m2a-gate.sh (0 every target clean, 1 a finding, 2 usage or setup error).
# Works on bash 3.2.
set -euo pipefail
exec bash "$(dirname "$0")/run-m2a-gate.sh" --gate store "$@"
