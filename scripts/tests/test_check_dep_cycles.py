"""scripts/check-dep-cycles.sh fails on a cycle in crates/bn or crates/common.

Validator-client dev-dependency cycles stay out of this check.
architecture_no_cycles.rs checks the production edges of those crates.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "check-dep-cycles.sh"
CI = ROOT / ".github" / "workflows" / "ci.yml"

GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.invalid",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
}


def _bash_major(path: str) -> int | None:
    proc = subprocess.run(
        [path, "-c", 'printf "%s" "${BASH_VERSINFO[0]}"'],
        check=False,
        capture_output=True,
        text=True,
    )
    major = proc.stdout.strip()
    if proc.returncode != 0 or not major.isdigit():
        return None
    return int(major)


def _bash4() -> str:
    which = shutil.which("bash")
    candidates = [
        path
        for path in (
            which,
            "/usr/bin/bash",
            "/bin/bash",
            "/opt/homebrew/bin/bash",
            "/usr/local/bin/bash",
        )
        if path is not None
    ]
    for candidate in candidates:
        major = _bash_major(candidate)
        if major is not None and major >= 4:
            return candidate
    pytest.fail("bash 4 or newer is not installed")


def _crate(root: Path, rel: str, lines: list[str]) -> None:
    folder = root / rel
    (folder / "src").mkdir(parents=True)
    (folder / "src" / "lib.rs").write_text("", encoding="utf-8")
    name = rel.split("/")[-1]
    body = f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2021"\n'
    if lines:
        body += "\n".join(lines) + "\n"
    (folder / "Cargo.toml").write_text(body, encoding="utf-8")


def _workspace(root: Path, members: list[str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    listed = ", ".join(f'"{member}"' for member in members)
    manifest = root / "Cargo.toml"
    manifest.write_text(
        f'[workspace]\nresolver = "2"\nmembers = [{listed}]\n',
        encoding="utf-8",
    )
    return manifest


def _lock(root: Path) -> None:
    subprocess.run(
        ["cargo", "generate-lockfile", "--offline", "--manifest-path", str(root / "Cargo.toml")],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
        env={**os.environ, "CARGO_NET_OFFLINE": "true"},
    )


def _run(
    manifest: Path,
    bash: str | None = None,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "CARGO_NET_OFFLINE": "true"}
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [bash or _bash4(), str(SCRIPT), str(manifest)],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )


def _real_workspace_result(proc: subprocess.CompletedProcess[str]) -> None:
    """A validator-client cycle is out of scope.

    Full metadata needs cached git sources and a complete crates.io index.
    An empty cargo home prints ``offline mode``. A partial index prints
    ``--offline was specified`` when a locked crate is missing from the cache.
    Either line is an offline metadata failure.
    The in-scope crates are consensus-types, crypto-bls, common-metrics,
    network-config, beacon-api-types, crypto-kzg, engine-api, ethswarm-proto,
    p2p-wire, state-transition, store-schema, cl-verify-cache, cl-chain-columns,
    node-key, ipc, fork-choice, cl-engine, gossip-validation, cl-verify,
    svc-runtime, cl-discv5, cl-sync, cl-chain, cl-store, cl-api, cl-p2p, and cl-node.
    None of those crates has a cycle.
    """
    assert "dependency cycle:" not in proc.stderr
    if proc.returncode == 0:
        # Those twenty-seven crates are the crates under crates/common or crates/bn.
        assert "no dependency cycles among 27 workspace crates" in proc.stdout
        return
    assert "cargo metadata failed" in proc.stderr
    assert "offline mode" in proc.stderr or "--offline was specified" in proc.stderr


def _metadata_failure(stderr: str, returncode: int = 101) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=["bash", str(SCRIPT)],
        returncode=returncode,
        stdout="",
        stderr=stderr,
    )


def test_real_workspace_accepts_either_cargo_offline_phrase():
    http = (
        "error: failed to download `adler2 v2.0.1`\n\n"
        "Caused by:\n"
        "  attempting to make an HTTP request, but --offline was specified\n"
        "ERROR: cargo metadata failed (exit 101); a cycle of normal dependencies fails here\n"
    )
    _real_workspace_result(_metadata_failure(http))

    git = (
        "error: failed to load source for dependency `foo`\n\n"
        "Caused by:\n"
        "  can't checkout from 'https://github.com/example/foo': "
        "you are in the offline mode (--offline)\n"
        "ERROR: cargo metadata failed (exit 101); a cycle of normal dependencies fails here\n"
    )
    _real_workspace_result(_metadata_failure(git))


def test_real_workspace_still_fails_on_a_dependency_cycle():
    stderr = (
        "ERROR: dependency cycle: a -> b -> a\n"
        "attempting to make an HTTP request, but --offline was specified\n"
        "ERROR: cargo metadata failed (exit 101); a cycle of normal dependencies fails here\n"
    )
    with pytest.raises(AssertionError):
        _real_workspace_result(_metadata_failure(stderr, returncode=1))


def test_real_workspace_rejects_a_metadata_failure_without_an_offline_phrase():
    stderr = "ERROR: cargo metadata failed (exit 101); a cycle of normal dependencies fails here\n"
    with pytest.raises(AssertionError):
        _real_workspace_result(_metadata_failure(stderr))


def test_acyclic_beacon_node_workspace(tmp_path: Path):
    root = tmp_path / "dag"
    _crate(root, "crates/bn/a", ['[dependencies]', 'b = { path = "../b" }', 'c = { path = "../c" }'])
    _crate(root, "crates/bn/b", ['[dependencies]', 'c = { path = "../c" }'])
    _crate(root, "crates/bn/c", ['[dev-dependencies]', 'd = { path = "../../common/d" }'])
    _crate(root, "crates/common/d", [])
    manifest = _workspace(root, ["crates/bn/a", "crates/bn/b", "crates/bn/c", "crates/common/d"])
    _lock(root)
    proc = _run(manifest)
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "no dependency cycles among 4 workspace crates" in proc.stdout


def test_self_dev_dependency_is_not_a_cycle(tmp_path: Path):
    root = tmp_path / "self-dev"
    _crate(
        root,
        "crates/bn/a",
        ['[features]', "t = []", "[dev-dependencies]", 'a = { path = ".", features = ["t"] }'],
    )
    manifest = _workspace(root, ["crates/bn/a"])
    _lock(root)
    proc = _run(manifest)
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "no dependency cycles among 1 workspace crates" in proc.stdout


def test_dev_dependency_cycle_fails(tmp_path: Path):
    root = tmp_path / "dev-cycle"
    _crate(root, "crates/bn/a", ["[dev-dependencies]", 'b = { path = "../b" }'])
    _crate(root, "crates/bn/b", ["[dependencies]", 'a = { path = "../a" }'])
    manifest = _workspace(root, ["crates/bn/a", "crates/bn/b"])
    _lock(root)
    proc = _run(manifest)
    assert proc.returncode == 1
    assert "a -> b -> a" in proc.stderr


def test_three_crate_cycle_fails(tmp_path: Path):
    root = tmp_path / "long-cycle"
    _crate(root, "crates/bn/a", ["[dependencies]", 'b = { path = "../b" }'])
    _crate(root, "crates/bn/b", ["[dependencies]", 'c = { path = "../c" }'])
    _crate(root, "crates/bn/c", ["[dev-dependencies]", 'a = { path = "../a" }'])
    manifest = _workspace(root, ["crates/bn/a", "crates/bn/b", "crates/bn/c"])
    _lock(root)
    proc = _run(manifest)
    assert proc.returncode == 1
    assert "a -> b -> c -> a" in proc.stderr


def test_optional_dependency_cycle_fails(tmp_path: Path):
    root = tmp_path / "optional-cycle"
    _crate(
        root,
        "crates/bn/a",
        [
            "[dependencies]",
            'b = { path = "../b", optional = true }',
            "[features]",
            'extra = ["dep:b"]',
        ],
    )
    _crate(root, "crates/bn/b", ["[dev-dependencies]", 'a = { path = "../a" }'])
    manifest = _workspace(root, ["crates/bn/a", "crates/bn/b"])
    _lock(root)
    proc = _run(manifest)
    assert proc.returncode == 1
    assert "a -> b -> a" in proc.stderr


def test_normal_dependency_cycle_fails_in_cargo_metadata(tmp_path: Path):
    root = tmp_path / "normal-cycle"
    _crate(root, "crates/bn/a", ["[dependencies]", 'b = { path = "../b" }'])
    _crate(root, "crates/bn/b", ["[dependencies]", 'a = { path = "../a" }'])
    manifest = _workspace(root, ["crates/bn/a", "crates/bn/b"])
    subprocess.run(
        ["cargo", "generate-lockfile", "--offline", "--manifest-path", str(manifest)],
        cwd=root,
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, "CARGO_NET_OFFLINE": "true"},
    )
    proc = _run(manifest)
    assert proc.returncode == 1
    assert "cargo metadata failed" in proc.stderr


def test_common_and_beacon_node_cycle_fails(tmp_path: Path):
    root = tmp_path / "cross"
    _crate(root, "crates/common/a", ["[dependencies]", 'b = { path = "../../bn/b" }'])
    _crate(root, "crates/bn/b", ["[dev-dependencies]", 'a = { path = "../../common/a" }'])
    manifest = _workspace(root, ["crates/common/a", "crates/bn/b"])
    _lock(root)
    proc = _run(manifest)
    assert proc.returncode == 1
    assert "dependency cycle" in proc.stderr
    assert "a ->" in proc.stderr or "b ->" in proc.stderr


def test_validator_client_cycle_is_out_of_scope(tmp_path: Path):
    root = tmp_path / "vc-cycle"
    _crate(root, "crates/vc/a", ["[dev-dependencies]", 'b = { path = "../b" }'])
    _crate(root, "crates/vc/b", ["[dependencies]", 'a = { path = "../a" }'])
    manifest = _workspace(root, ["crates/vc/a", "crates/vc/b"])
    _lock(root)
    proc = _run(manifest)
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "no dependency cycles among 0 workspace crates" in proc.stdout


def test_cycle_through_a_validator_client_crate_is_out_of_scope(tmp_path: Path):
    root = tmp_path / "mixed"
    _crate(root, "crates/bn/a", ["[dependencies]", 'b = { path = "../../vc/b" }'])
    _crate(root, "crates/vc/b", ["[dev-dependencies]", 'a = { path = "../../bn/a" }'])
    manifest = _workspace(root, ["crates/bn/a", "crates/vc/b"])
    _lock(root)
    proc = _run(manifest)
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "no dependency cycles among 1 workspace crates" in proc.stdout


def test_tools_cycle_is_out_of_scope(tmp_path: Path):
    root = tmp_path / "tools"
    _crate(root, "crates/tools/a", ["[dev-dependencies]", 'b = { path = "../b" }'])
    _crate(root, "crates/tools/b", ["[dependencies]", 'a = { path = "../a" }'])
    manifest = _workspace(root, ["crates/tools/a", "crates/tools/b"])
    _lock(root)
    proc = _run(manifest)
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "no dependency cycles among 0 workspace crates" in proc.stdout


def test_real_workspace_ignores_validator_client_cycles(tmp_path: Path):
    home = tmp_path / "empty-cargo-home"
    home.mkdir()
    offline = _run(ROOT / "Cargo.toml", extra_env={"CARGO_HOME": str(home)})
    _real_workspace_result(offline)

    _real_workspace_result(_run(ROOT / "Cargo.toml"))


def test_shallow_clone_still_reports_a_cycle(tmp_path: Path):
    root = tmp_path / "src"
    _crate(root, "crates/bn/a", ["[dev-dependencies]", 'b = { path = "../b" }'])
    _crate(root, "crates/bn/b", ["[dependencies]", 'a = { path = "../a" }'])
    manifest = _workspace(root, ["crates/bn/a", "crates/bn/b"])
    _lock(root)
    subprocess.run(
        ["git", "-C", str(root), "init", "-q", "-b", "develop"],
        check=True,
        capture_output=True,
        env={**os.environ, **GIT_ENV},
    )
    subprocess.run(
        ["git", "-C", str(root), "add", "."],
        check=True,
        capture_output=True,
        env={**os.environ, **GIT_ENV},
    )
    subprocess.run(
        ["git", "-C", str(root), "commit", "-q", "-m", "cycle"],
        check=True,
        capture_output=True,
        env={**os.environ, **GIT_ENV},
    )
    shallow = tmp_path / "shallow"
    cloned = subprocess.run(
        ["git", "clone", "--depth", "1", "--no-local", str(root), str(shallow)],
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, **GIT_ENV},
    )
    assert cloned.returncode == 0, cloned.stderr
    proc = _run(shallow / "Cargo.toml")
    assert proc.returncode == 1
    assert "a -> b -> a" in proc.stderr


def test_bash3_fails_when_the_reexec_binary_is_absent(tmp_path: Path):
    system = Path("/bin/bash")
    if not system.is_file() or _bash_major(str(system)) is None or _bash_major(str(system)) >= 4:
        pytest.skip("this check needs bash 3")
    proc = subprocess.run(
        [str(system), str(SCRIPT), str(tmp_path / "Cargo.toml")],
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, "DEP_CYCLES_BASH4": str(tmp_path / "missing")},
    )
    assert proc.returncode == 1
    assert "bash 4 or newer is required" in proc.stderr


def test_system_bash_3_reexecs_homebrew_bash(tmp_path: Path):
    system = Path("/bin/bash")
    homebrew = Path("/opt/homebrew/bin/bash")
    if not system.is_file() or not homebrew.is_file():
        pytest.skip("this check needs macOS bash 3.2 and Homebrew bash")
    if _bash_major(str(system)) is None or _bash_major(str(system)) >= 4:
        pytest.skip("system bash is already 4 or newer")
    root = tmp_path / "self-dev"
    _crate(root, "crates/bn/a", [])
    manifest = _workspace(root, ["crates/bn/a"])
    _lock(root)
    proc = _run(manifest, bash=str(system))
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "no dependency cycles among 1 workspace crates" in proc.stdout


def test_ci_runs_the_cycle_check_in_the_beacon_node_job():
    text = CI.read_text(encoding="utf-8")
    doc = yaml_jobs(text)
    assert "bash scripts/check-dep-cycles.sh" in doc["bn-check"]
    assert "bash scripts/check-ssz-revs.sh" in doc["check-deps"]


def yaml_jobs(text: str) -> dict[str, str]:
    import re

    lines = text.splitlines()
    start = lines.index("jobs:")
    jobs: dict[str, str] = {}
    current: str | None = None
    buf: list[str] = []
    job_re = re.compile(r"^  ([A-Za-z0-9_-]+):\s*(#.*)?$")
    for line in lines[start + 1 :]:
        match = job_re.match(line)
        if match:
            if current is not None:
                jobs[current] = "\n".join(buf)
            current = match.group(1)
            buf = []
            continue
        if current is not None:
            buf.append(line)
    if current is not None:
        jobs[current] = "\n".join(buf)
    return jobs
