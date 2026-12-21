#!/usr/bin/env python3
"""Fuzz target names of one shard of the CI build, one name on each line.

The two shards partition the `[[bin]]` targets of `fuzz/Cargo.toml`. A new target
goes to the shard that has fewer names, then to shard 1.

Usage: ci_fuzz_shard.py <1|2>
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "fuzz" / "Cargo.toml"
SHARDS = ("1", "2")


def targets(text: str) -> list[str]:
    """The cargo-fuzz target names, in manifest order."""
    names: list[str] = []
    in_bin = False
    for raw in text.splitlines():
        line = raw.strip()
        if line == "[[bin]]":
            in_bin = True
            continue
        if line.startswith("["):
            in_bin = False
            continue
        if in_bin and line.startswith("name"):
            names.append(line.split("=", 1)[1].strip().strip('"'))
    return names


def shards(names: list[str]) -> dict[int, set[str]]:
    """The target names of each shard."""
    found = {1: set(), 2: set()}
    for name in sorted(names):
        shard = 1 if len(found[1]) <= len(found[2]) else 2
        found[shard].add(name)
    return found


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in SHARDS:
        print(f"usage: ci_fuzz_shard.py <{'|'.join(SHARDS)}>", file=sys.stderr)
        return 2
    names = shards(targets(MANIFEST.read_text(encoding="utf-8")))[int(sys.argv[1])]
    if not names:
        print(f"ERROR: the shard {sys.argv[1]} has no fuzz target", file=sys.stderr)
        return 1
    for name in sorted(names):
        print(name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
