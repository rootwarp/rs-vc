#!/usr/bin/env bash
# Verifies a file of the services fuzz gate (fuzz/run-services-gate.sh) against this tree:
# fuzz/check-m2a-gate.sh with --gate services, which gives the rules. The file must say
# "gate": "services-fuzz" and list exactly the five targets of SERVICES_TARGETS.
#
# Usage: fuzz/check-services-gate.sh <services-gate.json> | --print-key | --print-expected
# Exit: 0 valid, 1 invalid or stale, 2 usage error or the key cannot be computed.
# Works on bash 3.2.
set -euo pipefail
exec bash "$(dirname "$0")/check-m2a-gate.sh" --gate services "$@"
