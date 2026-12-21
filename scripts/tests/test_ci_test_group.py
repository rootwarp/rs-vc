"""`scripts/ci_test_group.py` and `scripts/ci-test-group.sh`: the groups of the full test run."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(1, str(ROOT / "scripts"))

import ci_test_group

# low <- mid <- tool <- top, and keys has no beacon-node dependency.
DIRECTORIES = {
    "crates/common/low": "low",
    "crates/bn/mid": "mid",
    "crates/tools/tool": "tool",
    "bin/top": "top",
    "crates/vc/keys": "keys",
}
USERS = {"low": {"mid", "keys"}, "mid": {"tool"}, "tool": {"top"}}

PARTS = {
    "tests": ["nextest run --locked --all-features -p keys -p low"],
    "doctests": ["test --locked --all-features --doc -p keys -p low"],
    "fork-transition": [
        "nextest run --locked -p keys -p low --all-features --no-tests fail -E"
        f" package({package}) & test({test})"
        for package, test in (
            ("rvc", "fork_transition"),
            ("rvc-bin", "test_startup_reaches_ready_against_gloas_mock_bn"),
        )
    ],
}


def test_a_user_of_a_beacon_node_crate_is_in_its_group():
    assert ci_test_group.groups(DIRECTORIES, USERS) == {
        "bn": {"mid", "tool", "top"},
        "vc": {"low", "keys"},
    }


def test_the_beacon_node_shards_partition_the_group():
    grouped = ci_test_group.groups(DIRECTORIES, USERS)
    shards = ci_test_group.bn_shards(grouped["bn"])
    assert shards["bn-1"] | shards["bn-2"] == grouped["bn"]
    assert shards["bn-1"] & shards["bn-2"] == set()
    assert shards["bn-1"] and shards["bn-2"]


def test_a_crate_in_no_group_has_its_own_job():
    """That job runs all of its tests, also after a change of the job."""
    directories = DIRECTORIES | {"crates/tools/vc-bn-e2e": "vc-bn-e2e"}
    users = USERS | {"top": {"vc-bn-e2e"}}
    assert ci_test_group.groups(directories, users) == ci_test_group.groups(
        DIRECTORIES, USERS
    )
    jobs = yaml.safe_load(
        (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    )["jobs"]
    for crate in ci_test_group.OWN_JOB:
        manifest = (ROOT / "crates/tools" / crate / "Cargo.toml").read_text(
            encoding="utf-8"
        )
        # With a feature, the job would need `--all-features`.
        assert "[features]" not in manifest
        assert jobs[crate]["if"] == jobs["test-all-features"]["if"]
        steps = [
            s
            for s in jobs[crate]["steps"]
            if s.get("run") == f"cargo nextest run -p {crate} --locked"
        ]
        assert len(steps) == 1
        assert "if" not in steps[0]
        assert crate in jobs["full-result"]["needs"]


def _repository(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    """A repository with the scripts and a `cargo` that writes down each call."""
    root = tmp_path / "repo"
    (root / "scripts").mkdir(parents=True)
    for name in ("ci-test-group.sh", "ci_test_group.py", "ci_changed_packages.py"):
        shutil.copy(ROOT / "scripts" / name, root / "scripts" / name)
    shutil.copy(ROOT / "Makefile", root / "Makefile")
    packages = [
        {
            "id": name,
            "name": name,
            "manifest_path": str(root / directory / "Cargo.toml"),
            "dependencies": [
                {"name": used, "path": "x"}
                for used, users in USERS.items()
                if name in users
            ],
        }
        for directory, name in DIRECTORIES.items()
    ]
    metadata = {
        "workspace_root": str(root),
        "workspace_members": list(DIRECTORIES.values()),
        "packages": packages,
    }
    (tmp_path / "metadata.json").write_text(json.dumps(metadata), encoding="utf-8")
    tools = tmp_path / "tools"
    tools.mkdir()
    cargo = tools / "cargo"
    cargo.write_text(
        f"""#!/bin/sh
if [ "$1" = metadata ]; then cat "{tmp_path}/metadata.json"; exit 0; fi
echo "$*" >>"{tmp_path}/calls"
exit "${{CARGO_RC:-0}}"
""",
        encoding="utf-8",
    )
    cargo.chmod(0o755)
    return root, os.environ | {"PATH": f"{tools}:{os.environ['PATH']}"}


def _run(root: Path, env: dict[str, str], group: str, *arguments: str) -> int:
    script = str(root / "scripts" / "ci-test-group.sh")
    return subprocess.run(
        ["bash", script, *arguments],
        check=False,
        capture_output=True,
        env=env | {"TEST_GROUP": group},
    ).returncode


@pytest.mark.parametrize("part", sorted(PARTS))
def test_a_part_has_the_packages_of_its_group(tmp_path: Path, part: str):
    """The same packages and features give the build of the first part."""
    root, env = _repository(tmp_path)
    assert _run(root, env, "vc", part) == 0
    assert (tmp_path / "calls").read_text(encoding="utf-8").splitlines() == PARTS[part]


@pytest.mark.parametrize("part", sorted(PARTS))
def test_a_failed_part_fails_the_step(tmp_path: Path, part: str):
    root, env = _repository(tmp_path)
    assert _run(root, env | {"CARGO_RC": "100"}, "vc", part) != 0


@pytest.mark.parametrize(
    "arguments", [("", "tests"), ("vc",), ("vc", "other"), ("other", "tests"), ("bn", "tests")]
)
def test_a_wrong_argument_runs_no_test(tmp_path: Path, arguments: tuple[str, ...]):
    root, env = _repository(tmp_path)
    assert _run(root, env, *arguments) != 0
    assert not (tmp_path / "calls").exists()


def test_a_group_without_a_crate_is_an_error(tmp_path: Path):
    """Without `-p`, cargo takes the default members. That run must not pass for the group."""
    root, env = _repository(tmp_path)
    metadata = json.loads((tmp_path / "metadata.json").read_text(encoding="utf-8"))
    metadata["workspace_members"] = ["keys"]
    (tmp_path / "metadata.json").write_text(json.dumps(metadata), encoding="utf-8")
    assert _run(root, env, "bn-1", "tests") != 0
    assert not (tmp_path / "calls").exists()
