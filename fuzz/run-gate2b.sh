#!/usr/bin/env bash
# The gate-2b fuzz gate: the column path of node mode, fuzzed for an hour.
#
# Target (GATE2B_TARGETS in fuzz/m2a-common.sh): node_columns (gossip columns, the fetch of
# columns that peers give, a temporary cl-chain-columns env, and the two column requests of
# ColumnServer).
# This is fuzz/run-m2a-gate.sh with --gate gate2b: the same build, environment refusals, limits
# and clean-tree rule. The gate file fuzz/artifacts/gate2b.json (log: gate2b.log beside it) is
# the fuzz report. fuzz/check-gate2b.sh verifies it.
#
# Usage: fuzz/run-gate2b.sh [--seconds N] [--out FILE] [--log FILE] [--sequential] [--allow-dirty]
#   --seconds N  per target (default 3600, the gate; less is a smoke run the checker refuses)
# Exit: as fuzz/run-m2a-gate.sh (0 every target clean, 1 a finding, 2 usage or setup error).
# Works on bash 3.2.
set -euo pipefail
exec bash "$(dirname "$0")/run-m2a-gate.sh" --gate gate2b "$@"
