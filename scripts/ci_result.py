#!/usr/bin/env python3
"""The result of a CI run. The jobs "Full CI" and "Fast CI" run this script.

A job that the level needs must have the result "success". Each other job must have the
result "skipped". Thus a skipped job of the full set is a failure.

The input is the environment: LEVEL, RUN_SCRIPTS, SKIP and NEEDS (`toJSON(needs)`).
When SKIP is `true`, the no-op rebase guard skipped the pipeline, and this script
succeeds if the guard job succeeded.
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
# The guard may fail. The pipeline then runs, and the result ignores that failure.
GUARD = "noop-guard"


def failures(level: str, run_scripts: str, results: dict[str, str]) -> list[str]:
    """One line for each job whose result is not the one that the level needs."""
    if os.environ.get("SKIP") == "true":
        if results.get(GUARD) != "success":
            found = results.get(GUARD, "missing")
            return [f"{GUARD}: {found}, not success"]
        return []
    if level not in ("fast", "full"):
        return [f"the changes job gave no level: {level!r}"]
    if level == "fast" and run_scripts not in ("true", "false"):
        return [f"the changes job gave no run_scripts: {run_scripts!r}"]
    known = FAST_ONLY | ALWAYS | {SCRIPTS}
    found = [f"{job}: missing" for job in sorted(known - results.keys())]
    if level == "fast":
        required = FAST_ONLY | ALWAYS | ({SCRIPTS} if run_scripts == "true" else set())
    else:
        required = results.keys() - FAST_ONLY - {GUARD}
    for job, result in sorted(results.items()):
        if job == GUARD:
            continue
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
        if os.environ.get("SKIP") == "true":
            print("skip: the tree already passed Full CI")
        else:
            print(f"{level}: each needed job succeeded")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
