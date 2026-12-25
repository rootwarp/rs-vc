"""Contract tests for the pinned protoc install (scripts/install_protoc.sh, issue #1333).

The CI jobs install protoc through `.github/actions/install-protoc`. No job may
resolve the protoc version through the GitHub API at run time, and a cache hit
must not download the release zip.
"""

from __future__ import annotations

import hashlib
import os
import platform
import re
import stat
import subprocess
import zipfile
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "install_protoc.sh"
ACTION_REF = "./.github/actions/install-protoc"
ACTION = ROOT / ".github" / "actions" / "install-protoc" / "action.yml"
WORKFLOWS = ROOT / ".github" / "workflows"

# The jobs that compile crates/vc/signer-proto (its build.rs runs protoc).
PROTOC_JOBS = {
    ("ci.yml", "check"),
    ("ci.yml", "check-deps"),
    ("ci.yml", "test-all-features"),
    ("ci.yml", "secret-scan"),
    ("coverage.yml", "coverage"),
    ("ci.yml", "trace-e2e"),
    ("ci.yml", "root-tests"),
    ("ci.yml", "kurtosis-units"),
    ("ci.yml", "exit8"),
    ("ci.yml", "vc-bn-e2e"),
    ("ci.yml", "bn-check"),
    ("ci.yml", "fuzz-build"),
    ("devnet-nightly.yml", "build"),
    ("ci.yml", "gates"),
    ("ci.yml", "fast-lint"),
    ("ci.yml", "fast-tests"),
    ("fuzz-nightly.yml", "fuzz-gate1"),
    ("fuzz-nightly.yml", "fuzz-gate2a"),
    ("fuzz-nightly.yml", "fuzz-gate2b"),
    ("fuzz-nightly.yml", "fuzz-prefilter"),
    ("fuzz-nightly.yml", "fuzz-requests"),
    ("fuzz-nightly.yml", "fuzz-store"),
    ("fuzz-nightly.yml", "fuzz-contracts"),
    ("fuzz-nightly.yml", "fuzz-services"),
    ("reference-diff-nightly.yml", "reference-diff"),
}

_VERSION_RE = re.compile(r"^PROTOC_VERSION=(\d+\.\d+(?:\.\d+)?)$", re.MULTILINE)
_SHA_RE = re.compile(r"^PROTOC_SHA256=([0-9a-f]{64})$", re.MULTILINE)
_SHA_ARM64_RE = re.compile(r"^PROTOC_SHA256_ARM64=([0-9a-f]{64})$", re.MULTILINE)


def _load(path: Path) -> dict:
    # PyYAML reads the `on:` key as True; the tests here do not read it.
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _workflow_jobs():
    for path in sorted(WORKFLOWS.glob("*.y*ml")):
        for name, job in (_load(path).get("jobs") or {}).items():
            yield path.name, name, job.get("steps") or []


def _action_steps() -> list[dict]:
    return _load(ACTION)["runs"]["steps"]


def _step(uses_prefix: str) -> dict:
    matches = [s for s in _action_steps() if str(s.get("uses", "")).startswith(uses_prefix)]
    assert len(matches) == 1, f"the action must have one {uses_prefix} step, not {matches}"
    return matches[0]


# --- Workflow structure -------------------------------------------------------


def test_each_protoc_job_uses_the_pinned_action():
    users = {
        (wf, job)
        for wf, job, steps in _workflow_jobs()
        if any(step.get("uses") == ACTION_REF for step in steps)
    }
    assert users == PROTOC_JOBS


_RANGE_RE = re.compile(r"\b\d+\.(?:\d+\.)?[x*](?![\w.])", re.IGNORECASE)


def protoc_range_problems(text: str) -> list[str]:
    """Return each step that names protoc and has a version range (for example 27.x).

    A range needs a release lookup at run time. The check reads a step as one
    unit, thus a range on a later line of the step is found. Case is ignored.
    """
    doc = yaml.safe_load(text) or {}
    jobs = list((doc.get("jobs") or {}).values())
    steps = [step for job in jobs for step in job.get("steps") or []]
    steps += (doc.get("runs") or {}).get("steps") or []
    problems = []
    for step in steps:
        body = yaml.safe_dump(step, sort_keys=True)
        if re.search(r"protoc", body, re.IGNORECASE) and _RANGE_RE.search(body):
            problems.append(body.strip())
    return problems


@pytest.mark.parametrize(
    ("step", "flagged"),
    [
        pytest.param(
            "- uses: arduino/setup-protoc@x # v3\n  with: {version: 27.x}\n",
            True,
            id="one-line",
        ),
        pytest.param(
            "- name: Get protoc\n  uses: other/installer@x # v1\n"
            '  with:\n    tool: compiler\n    version: "27.x"\n',
            True,
            id="range-on-a-later-line",
        ),
        pytest.param("- run: PROTOC_VERSION=27.X ./install.sh\n", True, id="upper-case"),
        pytest.param("- run: Protoc --pin 3.21.*\n", True, id="mixed-case-star"),
        pytest.param(
            "- name: Install protoc\n  uses: ./.github/actions/install-protoc\n",
            False,
            id="pinned-action",
        ),
        pytest.param("- run: PROTOC_VERSION=27.5 ./install.sh\n", False, id="exact-version"),
        pytest.param(
            "- uses: actions/setup-node@x # v4\n  with: {node-version: 20.x}\n",
            False,
            id="range-without-protoc",
        ),
    ],
)
def test_range_check_reads_the_full_step_and_ignores_case(step, flagged):
    lines = step.splitlines()
    workflow = "jobs:\n  build:\n    steps:\n" + "".join(f"      {line}\n" for line in lines)
    assert bool(protoc_range_problems(workflow)) is flagged
    action = "runs:\n  using: composite\n  steps:\n" + "".join(f"    {line}\n" for line in lines)
    assert bool(protoc_range_problems(action)) is flagged


def test_no_workflow_resolves_protoc_through_the_github_api():
    yaml_paths = sorted(WORKFLOWS.glob("*.y*ml")) + [ACTION]
    for path in [*yaml_paths, SCRIPT]:
        text = path.read_text(encoding="utf-8").lower()
        assert "setup-protoc" not in text, path
        assert "api.github.com" not in text, path
    for path in yaml_paths:
        assert protoc_range_problems(path.read_text(encoding="utf-8")) == [], path
    # The script names protoc throughout, thus each range in it is a protoc range.
    assert not _RANGE_RE.search(SCRIPT.read_text(encoding="utf-8"))


def test_script_pins_an_exact_version_and_checksum_and_a_fixed_url():
    text = SCRIPT.read_text(encoding="utf-8")
    assert len(_VERSION_RE.findall(text)) == 1
    assert len(_SHA_RE.findall(text)) == 1
    assert 'asset="protoc-${PROTOC_VERSION}-linux-x86_64.zip"' in text
    assert (
        'url="https://github.com/protocolbuffers/protobuf/releases/download/'
        'v${PROTOC_VERSION}/${asset}"'
    ) in text
    assert "latest" not in text


def test_action_restores_the_zip_before_the_install_and_saves_it_only_on_a_miss():
    steps = _action_steps()
    restore = _step("actions/cache/restore@")
    save = _step("actions/cache/save@")
    install = next(s for s in steps if "scripts/install_protoc.sh" in str(s.get("run", "")))
    assert steps.index(restore) < steps.index(install) < steps.index(save)
    # The key changes with the script, thus a new pin cannot restore an old zip.
    assert "hashFiles('scripts/install_protoc.sh')" in restore["with"]["key"]
    assert "restore-keys" not in restore["with"]
    assert restore["with"]["path"] == save["with"]["path"]
    assert save["with"]["key"] == f"${{{{ steps.{restore['id']}.outputs.cache-primary-key }}}}"
    assert save["if"] == f"steps.{restore['id']}.outputs.cache-hit != 'true'"
    assert install["env"]["PROTOC_CACHE_DIR"] == restore["with"]["path"]


def test_action_restore_and_save_use_one_cache_pin():
    # Dependabot updates each directory in its own pull request, thus this pin
    # can differ from the actions/cache pin of the workflows for a time.
    # restore and save are one dependency (actions/cache) in one file, thus
    # one Dependabot update changes both lines.
    pins = re.findall(
        r"uses: actions/cache/(restore|save)@([0-9a-f]{40}) # (v\S+)",
        ACTION.read_text(encoding="utf-8"),
    )
    assert sorted(sub for sub, _, _ in pins) == ["restore", "save"]
    assert len({(sha, version) for _, sha, version in pins}) == 1


def test_dependabot_updates_the_local_action_pins():
    doc = _load(ROOT / ".github" / "dependabot.yml")
    (entry,) = [u for u in doc["updates"] if u["package-ecosystem"] == "github-actions"]
    assert "/.github/actions/*" in entry.get("directories", [])
    assert "/" in entry.get("directories", [])


# --- Script behaviour ----------------------------------------------------------


@pytest.fixture
def sandbox(tmp_path):
    """A copy of the script, pinned to a fixture zip, with a fake curl on PATH."""
    version = _VERSION_RE.search(SCRIPT.read_text(encoding="utf-8"))[1]
    box = _Sandbox(tmp_path, version)
    box.set_release(f"libprotoc {version}")
    return box


class _Sandbox:
    def __init__(self, root: Path, version: str):
        self.root = root
        self.version = version
        # install_protoc.sh picks the arm64 zip and PROTOC_SHA256_ARM64 on aarch64.
        arm = platform.machine() in ("aarch64", "arm64")
        arch = "aarch_64" if arm else "x86_64"
        self.asset = f"protoc-{version}-linux-{arch}.zip"
        self.cache = root / "cache"
        self.install = root / "install"
        self.github_path = root / "github_path"
        self.curl_log = root / "curl.log"
        self.served = root / "served.zip"
        self.bin = root / "bin"
        self.bin.mkdir()
        fake_curl = self.bin / "curl"
        fake_curl.write_text(
            "#!/usr/bin/env bash\n"
            'echo "$*" >> "$CURL_LOG"\n'
            'out=""\n'
            'while [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done\n'
            'cp "$SERVED_ZIP" "$out"\n'
        )
        fake_curl.chmod(0o755)
        self.script = root / "install_protoc.sh"

    def make_zip(self, path: Path, version_line: str) -> str:
        with zipfile.ZipFile(path, "w") as zf:
            info = zipfile.ZipInfo("bin/protoc")
            info.external_attr = (stat.S_IFREG | 0o755) << 16
            zf.writestr(info, f"#!/bin/sh\necho '{version_line}'\n")
            zf.writestr("include/google/protobuf/empty.proto", 'syntax = "proto3";\n')
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def set_release(self, version_line: str) -> None:
        """Serve a zip and pin the script copy to its checksum."""
        digest = self.make_zip(self.served, version_line)
        self.pin(digest)

    def pin(self, digest: str) -> None:
        text = _SHA_RE.sub(f"PROTOC_SHA256={digest}", SCRIPT.read_text(encoding="utf-8"))
        text = _SHA_ARM64_RE.sub(f"PROTOC_SHA256_ARM64={digest}", text)
        self.script.write_text(text)
        self.script.chmod(0o755)

    def run(self) -> subprocess.CompletedProcess:
        env = {
            **os.environ,
            "PATH": f"{self.bin}:{os.environ['PATH']}",
            "CURL_LOG": str(self.curl_log),
            "SERVED_ZIP": str(self.served),
            "PROTOC_CACHE_DIR": str(self.cache),
            "PROTOC_INSTALL_DIR": str(self.install),
            "GITHUB_PATH": str(self.github_path),
        }
        return subprocess.run(
            ["bash", str(self.script)], env=env, capture_output=True, text=True, check=False
        )

    def curl_calls(self) -> list[str]:
        return self.curl_log.read_text().splitlines() if self.curl_log.exists() else []

    def path_entries(self) -> list[str]:
        return self.github_path.read_text().splitlines() if self.github_path.exists() else []


def test_cache_miss_downloads_the_pinned_release_once_and_fills_the_cache(sandbox):
    result = sandbox.run()
    assert result.returncode == 0, result.stderr
    (call,) = sandbox.curl_calls()
    assert (
        f"https://github.com/protocolbuffers/protobuf/releases/download/"
        f"v{sandbox.version}/{sandbox.asset}"
    ) in call.split()
    assert "--retry" in call.split() and "--retry-all-errors" in call.split()
    assert (sandbox.cache / sandbox.asset).read_bytes() == sandbox.served.read_bytes()
    assert sandbox.path_entries() == [str(sandbox.install / "bin")]
    assert (sandbox.install / "include/google/protobuf/empty.proto").is_file()


def test_cache_hit_installs_without_a_download(sandbox):
    sandbox.cache.mkdir()
    (sandbox.cache / sandbox.asset).write_bytes(sandbox.served.read_bytes())
    sandbox.served.unlink()  # a download would fail now
    result = sandbox.run()
    assert result.returncode == 0, result.stderr
    assert sandbox.curl_calls() == []
    assert sandbox.path_entries() == [str(sandbox.install / "bin")]


def test_corrupt_cached_zip_is_replaced_by_a_verified_download(sandbox):
    sandbox.cache.mkdir()
    (sandbox.cache / sandbox.asset).write_bytes(b"not the pinned zip")
    result = sandbox.run()
    assert result.returncode == 0, result.stderr
    assert len(sandbox.curl_calls()) == 1
    assert (sandbox.cache / sandbox.asset).read_bytes() == sandbox.served.read_bytes()


def test_download_with_a_wrong_checksum_fails_and_installs_nothing(sandbox):
    sandbox.pin("0" * 64)
    result = sandbox.run()
    assert result.returncode != 0
    assert "checksum" in result.stderr
    assert not (sandbox.cache / sandbox.asset).exists()
    assert list(sandbox.cache.iterdir()) == []
    assert sandbox.path_entries() == []


def test_binary_that_reports_another_version_fails(sandbox):
    sandbox.set_release("libprotoc 3.21.12")
    result = sandbox.run()
    assert result.returncode != 0
    assert sandbox.path_entries() == []
