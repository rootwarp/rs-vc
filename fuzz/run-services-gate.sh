#!/usr/bin/env bash
# The services fuzz gate: the IPC contracts of the services that fuzz/run-contracts-gate.sh does not
# have, fuzzed for an hour.
#
# Targets (SERVICES_TARGETS in fuzz/m2a-common.sh): one proto_<svc>_request for cl-engine, cl-p2p,
# cl-discv5, cl-sync and cl-verify (a gRPC request through the contract layer and the handlers of the
# server).
# This is fuzz/run-m2a-gate.sh with --gate services: the same build, environment refusals, limits
# and clean-tree rule. The gate file fuzz/artifacts/services-gate.json (log: services-gate.log
# beside it) is the fuzz report: the commit, and the executions and the crashes of each target.
# fuzz/check-services-gate.sh verifies it.
#
# Usage: fuzz/run-services-gate.sh [--seconds N] [--out FILE] [--log FILE] [--sequential] [--allow-dirty]
#   --seconds N  per target (default 3600, the gate; less is a smoke run the checker refuses)
# Exit: as fuzz/run-m2a-gate.sh (0 every target clean, 1 a finding, 2 usage or setup error).
# Works on bash 3.2.
set -euo pipefail
exec bash "$(dirname "$0")/run-m2a-gate.sh" --gate services "$@"
