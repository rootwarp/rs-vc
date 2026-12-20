#!/usr/bin/env bash
# The contracts fuzz gate: the IPC contracts between the processes of the node, fuzzed for an hour.
#
# Targets (CONTRACTS_TARGETS in fuzz/m2a-common.sh): open_envelope (an envelope on the fixture
# schedule), and one proto_<svc>_request for cl-chain, cl-store and cl-api (a gRPC request
# through the contract layer and the handlers of the server). fuzz/run-services-gate.sh has the others.
# This is fuzz/run-m2a-gate.sh with --gate contracts: the same build, environment refusals, limits
# and clean-tree rule. The gate file fuzz/artifacts/contracts-gate.json (log: contracts-gate.log
# beside it) is the fuzz report: the commit, and the executions and the crashes of each target.
# fuzz/check-contracts-gate.sh verifies it.
#
# Usage: fuzz/run-contracts-gate.sh [--seconds N] [--out FILE] [--log FILE] [--sequential] [--allow-dirty]
#   --seconds N  per target (default 3600, the gate; less is a smoke run the checker refuses)
# Exit: as fuzz/run-m2a-gate.sh (0 every target clean, 1 a finding, 2 usage or setup error).
# Works on bash 3.2.
set -euo pipefail
exec bash "$(dirname "$0")/run-m2a-gate.sh" --gate contracts "$@"
