#!/usr/bin/env bash
# The requests fuzz gate: whole requests from outside, fuzzed for an hour for each target.
#
# Targets (REQUESTS_TARGETS in fuzz/m2a-common.sh): responder (a peer's req/resp request, answered by
# cl-p2p's responders) and api_params (the parameters of a Beacon API request, through cl-api's
# router). This is fuzz/run-m2a-gate.sh with --gate requests: the same build, environment refusals,
# limits and clean-tree rule. The gate file fuzz/artifacts/requests-gate.json (log:
# requests-gate.log beside it) is the fuzz report. fuzz/check-requests-gate.sh verifies it.
#
# Usage: fuzz/run-requests-gate.sh [--seconds N] [--out FILE] [--log FILE] [--sequential] [--allow-dirty]
#   --seconds N  per target (default 3600, the gate; less is a smoke run the checker refuses)
# Exit: as fuzz/run-m2a-gate.sh (0 every target clean, 1 a finding, 2 usage or setup error).
# Works on bash 3.2.
set -euo pipefail
exec bash "$(dirname "$0")/run-m2a-gate.sh" --gate requests "$@"
