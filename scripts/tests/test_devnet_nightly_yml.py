"""Contract tests for .github/workflows/devnet-nightly.yml (DN-16 / issue 6.5)."""

from __future__ import annotations

import re
from pathlib import Path

NIGHTLY = (
    Path(__file__).resolve().parents[2] / ".github" / "workflows" / "devnet-nightly.yml"
)
CI_YML = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "ci.yml"


def _on_block(text: str) -> str:
    lines = text.splitlines()
    start = None
    for i, line in enumerate(lines):
        if line == "on:":
            start = i
            break
    assert start is not None, "missing top-level on:"
    buf: list[str] = []
    for line in lines[start + 1 :]:
        if line and not line[0].isspace() and not line.startswith("#"):
            break
        buf.append(line)
    return "\n".join(buf)


def _jobs(text: str) -> dict[str, str]:
    lines = text.splitlines()
    i = 0
    while i < len(lines) and lines[i] != "jobs:":
        i += 1
    jobs: dict[str, str] = {}
    current: str | None = None
    buf: list[str] = []
    job_re = re.compile(r"^  ([A-Za-z0-9_-]+):\s*(#.*)?$")
    for line in lines[i + 1 :]:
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


def test_nightly_workflow_exists():
    assert NIGHTLY.is_file()
    text = NIGHTLY.read_text(encoding="utf-8")
    assert text.startswith("name: Devnet (nightly)\n")


def test_triggers_are_exactly_schedule_and_workflow_dispatch():
    text = NIGHTLY.read_text(encoding="utf-8")
    on_block = _on_block(text)
    keys = {
        m.group(1)
        for m in re.finditer(r"^  ([A-Za-z0-9_]+):", on_block, re.MULTILINE)
    }
    assert keys == {"schedule", "workflow_dispatch"}
    assert "pull_request" not in text
    assert "merge_group" not in on_block
    assert re.search(r'cron:\s*"0 2 \* \* \*"', on_block)
    assert "profile:" in on_block
    assert "epochs:" in on_block


def test_concurrency_group_cancels_in_progress():
    text = NIGHTLY.read_text(encoding="utf-8")
    assert re.search(r"(?m)^concurrency:\s*$", text)
    assert "group: devnet-nightly" in text
    assert "cancel-in-progress: true" in text


def test_jobs_are_build_then_soak():
    text = NIGHTLY.read_text(encoding="utf-8")
    jobs = _jobs(text)
    assert list(jobs) == ["build", "soak"]
    assert "timeout-minutes: 60" in jobs["build"]
    assert "timeout-minutes: 110" in jobs["soak"]
    assert "needs: build" in jobs["soak"]
    assert "runs-on: ubuntu-24.04" in jobs["build"]
    assert "runs-on: ubuntu-24.04" in jobs["soak"]
    assert "ubuntu-latest" not in jobs["build"]
    assert "ubuntu-latest" not in jobs["soak"]
    assert "continue-on-error" not in text


def _sha_pin(body: str, action: str) -> str:
    match = re.search(rf"{re.escape(action)}@[0-9a-f]{{40}}\s+#\s+v\S+", body)
    assert match, f"missing sha pin for {action}"
    return match.group(0)


def test_build_matches_ci_check_cache_and_pins():
    nightly = NIGHTLY.read_text(encoding="utf-8")
    ci = CI_YML.read_text(encoding="utf-8")
    build = _jobs(nightly)["build"]
    check = _jobs(ci)["check"]
    # Nightly build shares the Check job's rust-cache key (not a full target/ dump).
    assert _sha_pin(check, "Swatinem/rust-cache") == _sha_pin(build, "Swatinem/rust-cache")
    assert 'shared-key: check' in check
    assert 'shared-key: check' in build
    assert 'cache-all-crates: "false"' in check
    assert 'cache-all-crates: "false"' in build
    assert _sha_pin(check, "dtolnay/rust-toolchain") == _sha_pin(build, "dtolnay/rust-toolchain")
    assert "toolchain: stable" in build
    # One protoc pin: both jobs install it through the same local action.
    assert "uses: ./.github/actions/install-protoc" in check
    assert "uses: ./.github/actions/install-protoc" in build
    assert "cargo build --release --locked -p rvc-bin" in build
    upload = _sha_pin(build, "actions/upload-artifact")
    assert upload.split("#")[-1].strip().startswith("v7."), (
        f"The build job must pin a v7 release of actions/upload-artifact, not {upload!r}."
    )
    assert "path: target/release/rvc" in build
    assert "name: rvc-bin" in build
    assert "rustfmt" not in build
    assert "clippy" not in build


def test_soak_downloads_to_run_sh_path_and_chmod():
    soak = _jobs(NIGHTLY.read_text(encoding="utf-8"))["soak"]
    download = _sha_pin(soak, "actions/download-artifact")
    assert download.split("#")[-1].strip().startswith("v8."), (
        f"The soak job must pin a v8 release of actions/download-artifact, not {download!r}."
    )
    assert "name: rvc-bin" in soak
    assert "path: target/release" in soak
    assert "chmod +x target/release/rvc" in soak
    assert "RUN_ID=\"${GITHUB_RUN_ID}\"" in soak
    assert "--run-id" in soak
    assert "scripts/devnet/run.sh" in soak
    assert "--profile" in soak
    assert "--epochs" in soak
    assert "cargo" not in soak.lower()
    assert "dtolnay" not in soak
    assert "rust-toolchain" not in soak


def test_soak_installs_the_ci_uv_pin_before_run_sh():
    """Soak scripts use `uv run --script`. The runner image does not ship uv."""
    nightly = NIGHTLY.read_text(encoding="utf-8")
    ci = CI_YML.read_text(encoding="utf-8")
    soak = _jobs(nightly)["soak"]
    scripts = _jobs(ci)["scripts"]
    uv_pin = _sha_pin(scripts, "astral-sh/setup-uv")
    assert uv_pin == _sha_pin(soak, "astral-sh/setup-uv")
    assert 'version: "0.12.13"' in soak
    assert 'checksum: "745765a3b6e360ad76743599ae5c42e9278c7edf8bbff9fc76d05bf2623a04dd"' in soak
    uv_idx = soak.index("astral-sh/setup-uv")
    run_idx = soak.index("scripts/devnet/run.sh")
    assert uv_idx < run_idx


def test_soak_always_uploads_and_tears_down():
    soak = _jobs(NIGHTLY.read_text(encoding="utf-8"))["soak"]
    assert "include-hidden-files: true" in soak
    assert "retention-days: 7" in soak
    assert "scripts/devnet/runs/${{ github.run_id }}" in soak
    assert soak.count("if: always()") >= 2
    assert "scripts/devnet/down.sh --data" in soak
    upload_idx = soak.index("include-hidden-files: true")
    down_idx = soak.index("scripts/devnet/down.sh --data")
    assert upload_idx < down_idx
