#!/usr/bin/env python3
"""Cargo package arguments for one group of the full test run, one argument on each line.

The full CI set tests the workspace in two jobs, and the two build at the same time:

- `bn` has each crate of `crates/bn/`, and each crate that depends on one of them.
- `vc` has each other crate. Thus its build has no beacon-node crate.

The crates of `OWN_JOB` are in no group, because a CI job of its own tests each of them.

The groups come from `cargo metadata`, so a new crate is in one group without a change here.

Usage: ci_test_group.py <bn|vc>
"""

from __future__ import annotations

import json
import subprocess
import sys

from ci_changed_packages import workspace

GROUPS = ("bn", "vc")
# The crate, which is also the name of its job in `ci.yml`.
OWN_JOB = frozenset({"vc-bn-e2e"})


def groups(
    directories: dict[str, str], users: dict[str, set[str]]
) -> dict[str, set[str]]:
    """The package names of each group. The arguments are the ones of `workspace`."""
    bn = {
        name
        for directory, name in directories.items()
        if directory.startswith("crates/bn/")
    }
    waiting = list(bn)
    while waiting:
        new = users.get(waiting.pop(), set()) - bn
        bn |= new
        waiting.extend(new)
    return {"bn": bn - OWN_JOB, "vc": set(directories.values()) - bn - OWN_JOB}


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in GROUPS:
        print(f"usage: ci_test_group.py <{'|'.join(GROUPS)}>", file=sys.stderr)
        return 2
    metadata = subprocess.run(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    names = groups(*workspace(json.loads(metadata)))[sys.argv[1]]
    if not names:
        print(f"ERROR: the group {sys.argv[1]} has no crate", file=sys.stderr)
        return 1
    for name in sorted(names):
        print(f"-p\n{name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
