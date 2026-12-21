#!/usr/bin/env python3
"""Cargo package arguments for one group of the full test run, one argument on each line.

The full CI set tests the workspace in three jobs, and the jobs build at the same time:

- `bn-1` and `bn-2` split the beacon-node group. That group has each crate of
  `crates/bn/`, and each crate that depends on one of them.
- `vc` has each other crate. Thus its build has no beacon-node crate.

The crates of `OWN_JOB` are in no group, because a CI job of its own tests each of them.

The groups come from `cargo metadata`, so a new crate is in one group without a change here.
A new beacon-node crate goes to the lighter shard. `BN_WEIGHT` is the serial test time of
each current crate, from a Full CI run of `Test (beacon node)`.

Usage: ci_test_group.py <bn-1|bn-2|vc>
"""

from __future__ import annotations

import json
import subprocess
import sys

from ci_changed_packages import workspace

GROUPS = ("bn-1", "bn-2", "vc")
# The crate, which is also the name of its job in `ci.yml`.
OWN_JOB = frozenset({"vc-bn-e2e"})
# Serial seconds of the tests of the crate. A crate that is not here has weight 1.
BN_WEIGHT = {
    "bn-e2e": 57,
    "cl-api": 37,
    "cl-chain": 500,
    "cl-chain-columns": 9,
    "cl-discv5": 13,
    "cl-engine": 22,
    "cl-node": 20,
    "cl-p2p": 292,
    "cl-store": 9,
    "cl-sync": 201,
    "cl-verify": 167,
    "cl-verify-cache": 3,
    "crypto-kzg": 43,
    "devnet-probe": 14,
    "engine-api": 1,
    "ethswarm-proto": 1,
    "fork-choice": 39,
    "gossip-validation": 6,
    "ipc": 2,
    "node-key": 1,
    "p2p-wire": 1,
    "spec-tests": 66,
    "state-transition": 5,
    "store-schema": 6,
    "svc-runtime": 20,
    "testkit": 13,
}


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


def bn_shards(names: set[str]) -> dict[str, set[str]]:
    """Split the beacon-node group into two shards of similar test time."""
    shards = {"bn-1": set(), "bn-2": set()}
    load = {"bn-1": 0, "bn-2": 0}
    for name in sorted(names, key=lambda crate: (-BN_WEIGHT.get(crate, 1), crate)):
        shard = "bn-1" if load["bn-1"] <= load["bn-2"] else "bn-2"
        shards[shard].add(name)
        load[shard] += BN_WEIGHT.get(name, 1)
    return shards


def selected(group: str, directories: dict[str, str], users: dict[str, set[str]]) -> set[str]:
    """The package names of `group`."""
    found = groups(directories, users)
    if group == "vc":
        return found["vc"]
    return bn_shards(found["bn"])[group]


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
    names = selected(sys.argv[1], *workspace(json.loads(metadata)))
    if not names:
        print(f"ERROR: the group {sys.argv[1]} has no crate", file=sys.stderr)
        return 1
    for name in sorted(names):
        print(f"-p\n{name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
