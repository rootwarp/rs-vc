#!/usr/bin/env bash
# The prefilter fuzz gate: the gossip prefilter on each subscribed topic, fuzzed for an hour for
# each target.
#
# Targets (PREFILTER_TARGETS in fuzz/m2a-common.sh): prefilter_beacon_block, which reads its topic
# from the input, and one target for each other topic. Each holds p2p-wire's Prefilter to the
# snappy transform, to the decode of the object and to the digest and the time of its slot. This is
# fuzz/run-m2a-gate.sh with --gate prefilter: the same build, environment refusals, limits and
# clean-tree rule. The gate file fuzz/artifacts/prefilter-gate.json (log: prefilter-gate.log beside
# it) is the fuzz report: the commit, and the seconds, executions, crashes, OOMs and timeouts of
# each target. fuzz/check-prefilter-gate.sh verifies it.
#
# Usage: fuzz/run-prefilter-gate.sh [--seconds N] [--out FILE] [--log FILE] [--sequential] [--allow-dirty]
#   --seconds N  per target (default 3600, the gate; less is a smoke run the checker refuses)
# Exit: as fuzz/run-m2a-gate.sh (0 every target clean, 1 a finding, 2 usage or setup error).
# Works on bash 3.2.
set -euo pipefail
exec bash "$(dirname "$0")/run-m2a-gate.sh" --gate prefilter "$@"
