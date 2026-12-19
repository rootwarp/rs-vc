"""`scripts/run-parallel.sh`: test scripts that run at the same time."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "run-parallel.sh"


def _script(directory: Path, name: str, body: str) -> str:
    path = directory / name
    path.write_text(body, encoding="utf-8")
    return str(path)


def _run(*arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(SCRIPT), *arguments], check=False, capture_output=True, text=True
    )


def test_the_output_of_each_script_is_in_one_piece(tmp_path: Path):
    names = ["a", "b", "c"]
    scripts = [
        _script(tmp_path, f"{name}.sh", f"for i in 1 2 3; do echo {name}$i; done; echo {name}4 >&2\n")
        for name in names
    ]
    proc = _run("2", *scripts)
    assert proc.returncode == 0, proc.stderr
    for name in names:
        lines = "\n".join(f"{name}{i}" for i in range(1, 5))
        assert f"{name}.sh (exit 0, " in proc.stdout
        assert f"\n{lines}\n::endgroup::\n" in proc.stdout
    assert "::error::" not in proc.stdout


@pytest.mark.parametrize("failed", [0, 1, 2])
def test_one_failed_script_fails_the_run_and_stops_no_other(tmp_path: Path, failed: int):
    """255 is the exit code that stops xargs."""
    scripts = [
        _script(tmp_path, f"{i}.sh", f"touch {tmp_path}/ran{i}\nexit {255 if i == failed else 0}\n")
        for i in range(3)
    ]
    proc = _run("1", *scripts)
    assert proc.returncode == 1
    assert f"::error::{scripts[failed]} failed with exit code 255" in proc.stdout
    assert all((tmp_path / f"ran{i}").exists() for i in range(3))


def test_the_scripts_run_at_the_same_time(tmp_path: Path):
    """Each script waits for the other one, so a run of one at a time fails."""
    body = (
        "touch {d}/{me}\n"
        "for _ in $(seq 600); do [ -e {d}/{other} ] && exit 0; sleep 0.1; done\nexit 1\n"
    )
    scripts = [
        _script(tmp_path, f"{me}.sh", body.format(d=tmp_path, me=me, other=other))
        for me, other in (("x", "y"), ("y", "x"))
    ]
    assert _run("2", *scripts).returncode == 0


@pytest.mark.parametrize("arguments", [(), ("2",), ("0", "a.sh"), ("a.sh", "b.sh")])
def test_a_wrong_argument_is_an_error(arguments: tuple[str, ...]):
    assert _run(*arguments).returncode == 2


def test_a_missing_script_is_an_error_before_a_run(tmp_path: Path):
    script = _script(tmp_path, "a.sh", f"touch {tmp_path}/ran\n")
    assert _run("2", script, str(tmp_path / "missing.sh")).returncode == 2
    assert not (tmp_path / "ran").exists()
