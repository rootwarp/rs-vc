"""`scripts/ci_changed_packages.py`: the crates that a fast CI run tests."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ci_changed_packages.py"
sys.path.insert(1, str(ROOT / "scripts"))

import ci_changed_packages  # noqa: E402

ALWAYS = {"rvc-architecture-tests", "ci-checks"}

# low <- mid <- top, and alone has no user.
DIRECTORIES = {
    "crates/common/low": "low",
    "crates/bn/mid": "mid",
    "bin/top": "top",
    "crates/vc/alone": "alone",
    "crates/tools/testkit": "testkit",
}
USERS = {"low": {"mid"}, "mid": {"top"}, "testkit": {"mid"}}


def _select(*changed: str):
    return ci_changed_packages.select(list(changed), DIRECTORIES, USERS)


@pytest.mark.parametrize(
    ("changed", "packages"),
    [
        (["crates/vc/alone/src/lib.rs"], {"alone"}),
        (["crates/common/low/src/a/b.rs"], {"low", "mid", "top"}),
        (["crates/bn/mid/Cargo.toml"], {"mid", "top"}),
        (["bin/top/tests/a.rs", "crates/vc/alone/README.md"], {"top", "alone"}),
        (["docs/a.md", "plan/b.md", "ops/c.sh", "scripts/d.py", "AGENTS.md"], set()),
        (["proto/.baseline/v1.binpb", "proto/README.md"], set()),
        (["testing/skip.toml"], {"spec-tests", "rvc-spec-vectors", "testkit", "mid", "top"}),
    ],
)
def test_a_change_selects_its_crates_and_their_users(changed: list[str], packages: set[str]):
    assert _select(*changed) == packages | ALWAYS


@pytest.mark.parametrize(
    "path",
    [
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        ".github/workflows/ci.yml",
        ".cargo/config.toml",
        ".config/nextest.toml",
        "scripts/ci-area.sh",
        "scripts/ci-fast-tests.sh",
        "scripts/ci_changed_packages.py",
        "proto/ethswarm/verify/v1/verify.proto",
        "fuzz/Cargo.toml",
        "crates/vc/removed/src/lib.rs",
        "Dockerfile",
    ],
)
def test_a_shared_or_unknown_path_selects_the_workspace(path: str):
    assert _select("crates/vc/alone/src/lib.rs", path) is None


def test_an_empty_change_selects_the_workspace():
    assert _select() is None


def test_the_workspace_map_has_dev_dependencies_and_no_registry_crate():
    metadata = {
        "workspace_root": "/w",
        "workspace_members": ["low-id", "mid-id"],
        "packages": [
            {
                "id": "low-id",
                "name": "low",
                "manifest_path": "/w/crates/low/Cargo.toml",
                "dependencies": [{"name": "mid", "source": "registry+x"}],
            },
            {
                "id": "mid-id",
                "name": "mid",
                "manifest_path": "/w/crates/mid/Cargo.toml",
                "dependencies": [{"name": "low", "path": "/w/crates/low", "kind": "dev"}],
            },
        ],
    }
    assert ci_changed_packages.workspace(metadata) == (
        {"crates/low": "low", "crates/mid": "mid"},
        {"low": {"mid"}},
    )


def _script(tmp_path: Path, *changed: str) -> list[str]:
    """The output of the script with a `git` and a `cargo` that print fixed data."""
    metadata = {
        "workspace_root": "/w",
        "workspace_members": ["low-id"],
        "packages": [
            {
                "id": "low-id",
                "name": "low",
                "manifest_path": "/w/crates/low/Cargo.toml",
                "dependencies": [],
            }
        ],
    }
    (tmp_path / "metadata").write_text(json.dumps(metadata), encoding="utf-8")
    (tmp_path / "changed").write_text("".join(f"{path}\0" for path in changed), encoding="utf-8")
    for tool, data in (("git", "changed"), ("cargo", "metadata")):
        stub = tmp_path / tool
        stub.write_text(f"#!/bin/sh\ncat '{tmp_path / data}'\n", encoding="utf-8")
        stub.chmod(0o755)
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--base", "a", "--head", "b"],
        check=True,
        capture_output=True,
        text=True,
        env={**os.environ, "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"},
    ).stdout.splitlines()


def test_the_output_is_one_cargo_argument_on_each_line(tmp_path: Path):
    assert _script(tmp_path, "crates/low/src/lib.rs") == [
        "-p",
        "ci-checks",
        "-p",
        "low",
        "-p",
        "rvc-architecture-tests",
    ]
    assert _script(tmp_path, "Cargo.lock") == ["--workspace"]


def test_the_fast_tests_run_the_selection_with_all_features():
    text = (ROOT / "scripts" / "ci-fast-tests.sh").read_text(encoding="utf-8")
    assert text.rstrip().splitlines()[-1] == (
        'cargo nextest run --locked --all-features "${packages[@]}"'
    )
