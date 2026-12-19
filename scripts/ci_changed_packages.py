#!/usr/bin/env python3
"""Cargo package arguments for the tests of a fast CI run, one argument on each line.

The selection is the changed workspace crates and each crate that depends on them, also
through a dev-dependency. This is the set of the nextest filter `rdeps(...)`. With `-p`,
Cargo builds only those test binaries. A filter on `--workspace` builds all of them first.

The output is `--workspace` when the change touches a file that can change the build of
each crate, or a path that this script does not know.

Usage: ci_changed_packages.py --base <commit> --head <commit>
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import PurePosixPath

# Their tests read files of the whole repository, so they are in each selection.
ALWAYS = frozenset({"rvc-architecture-tests", "ci-checks"})

# These scripts select or run the tests, so a change to one of them tests the workspace.
# Cargo.toml, Cargo.lock, rust-toolchain.toml and .github/ belong to no crate. `select`
# gives the workspace for each path of that kind.
WHOLE_FILES = frozenset(
    {
        "scripts/ci-area.sh",
        "scripts/ci-fast-tests.sh",
        "scripts/ci_changed_packages.py",
    }
)

# No crate builds from these paths. Only the tests of ALWAYS and the script tests read them.
NO_CRATE_DIRS = ("docs/", "plan/", "ops/", "scripts/", "proto/.baseline/")
NO_CRATE_FILES = frozenset({"proto/README.md"})

# The crates whose tests read `testing/`: the vector pins, the skip list and the replay pins.
TESTING = frozenset({"spec-tests", "rvc-spec-vectors", "testkit"})


def _is_root_text(path: str) -> bool:
    return "/" not in path and path.endswith(".md")


def select(changed: list[str], directories: dict[str, str], users: dict[str, set[str]]):
    """The package names to test, or None for the whole workspace.

    `directories` maps the directory of each member to its name. `users` maps a name to the
    names of the members that depend on it directly.
    """
    if not changed:
        return None
    selected = set()
    for path in changed:
        if path in WHOLE_FILES:
            return None
        if path.startswith("testing/"):
            selected |= TESTING
            continue
        if path.startswith(NO_CRATE_DIRS) or path in NO_CRATE_FILES or _is_root_text(path):
            continue
        member = next(
            (directories[str(p)] for p in PurePosixPath(path).parents if str(p) in directories),
            None,
        )
        if member is None:
            return None
        selected.add(member)
    waiting = list(selected)
    while waiting:
        for user in users.get(waiting.pop(), ()):
            if user not in selected:
                selected.add(user)
                waiting.append(user)
    return selected | ALWAYS


def workspace(metadata: dict) -> tuple[dict[str, str], dict[str, set[str]]]:
    root = PurePosixPath(metadata["workspace_root"])
    members = set(metadata["workspace_members"])
    packages = [package for package in metadata["packages"] if package["id"] in members]
    names = {package["name"] for package in packages}
    directories = {}
    users: dict[str, set[str]] = {}
    for package in packages:
        directory = PurePosixPath(package["manifest_path"]).parent.relative_to(root)
        directories[str(directory)] = package["name"]
        # `dependencies` has the normal, build and dev-dependencies, optional ones too.
        for dependency in package["dependencies"]:
            if dependency["name"] in names and dependency.get("path"):
                users.setdefault(dependency["name"], set()).add(package["name"])
    return directories, users


def _output(*command: str) -> str:
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    args = parser.parse_args()
    names = _output(
        "git", "diff", "--name-only", "--no-renames", "-z", f"{args.base}...{args.head}"
    )
    changed = [name for name in names.split("\0") if name]
    metadata = json.loads(
        _output("cargo", "metadata", "--locked", "--no-deps", "--format-version", "1")
    )
    selected = select(changed, *workspace(metadata))
    if selected is None:
        print("--workspace")
    else:
        for name in sorted(selected):
            print(f"-p\n{name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
