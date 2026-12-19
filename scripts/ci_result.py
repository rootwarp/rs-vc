#!/usr/bin/env python3
"""The one result of a CI run: "Full CI" or "Fast CI".

The job that runs this script has the name "Full CI" only when the level is full, so a
fast run has no check with that name. Here a job that the level needs must have succeeded.
A skipped job of the full set is a failure, and so is a job that this script does not know
in a fast run unless GitHub skipped it.

The input is the environment: LEVEL, RUN_SCRIPTS and NEEDS (`toJSON(needs)`).
"""

from __future__ import annotations

import json
import os
import sys

# These jobs run in a fast run only. The jobs of the full set cover them.
FAST_ONLY = frozenset({"fast-lint", "fast-tests"})
# These jobs run in each run.
ALWAYS = frozenset({"changes", "proto", "secret-scan"})
# A fast run has this job only when the change needs it.
SCRIPTS = "scripts"


def failures(level: str, run_scripts: str, results: dict[str, str]) -> list[str]:
    """One line for each job whose result is not the one that the level needs."""
    if level not in ("fast", "full"):
        return [f"the changes job gave no level: {level!r}"]
    if level == "fast" and run_scripts not in ("true", "false"):
        return [f"the changes job gave no run_scripts: {run_scripts!r}"]
    known = FAST_ONLY | ALWAYS | {SCRIPTS}
    found = [f"{job}: missing" for job in sorted(known - results.keys())]
    if level == "fast":
        required = FAST_ONLY | ALWAYS | ({SCRIPTS} if run_scripts == "true" else set())
    else:
        required = results.keys() - FAST_ONLY
    for job, result in sorted(results.items()):
        wanted = "success" if job in required else "skipped"
        if result != wanted:
            found.append(f"{job}: {result}, not {wanted}")
    return found


def main() -> int:
    level = os.environ.get("LEVEL", "")
    results = {job: need["result"] for job, need in json.loads(os.environ["NEEDS"]).items()}
    found = failures(level, os.environ.get("RUN_SCRIPTS", ""), results)
    for line in found:
        print(f"ERROR: {line}", file=sys.stderr)
    if not found:
        print(f"{level}: each needed job succeeded")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
