"""Each CI job that starts Docker or Kurtosis stops those containers after the job.

A cancelled step can skip a script trap. A step with `if: always()` still runs.
A persistent runner keeps a leftover container unless that step removes it.
"""

from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
CI = ROOT / ".github" / "workflows" / "ci.yml"

# A job that starts one of these must stop the containers in a later always() step.
_STARTS = (
    "kurtosis engine start",
    "scripts/trace-e2e.sh",
    "docker compose",
    "docker run",
)


def _jobs() -> dict:
    doc = yaml.safe_load(CI.read_text(encoding="utf-8"))
    return doc["jobs"]


def _run(step: dict) -> str:
    return str(step.get("run", ""))


def _starts_docker_or_kurtosis(job: dict) -> bool:
    return any(marker in _run(step) for step in job.get("steps") or [] for marker in _STARTS)


def _always_runs(job: dict) -> list[str]:
    return [
        _run(step)
        for step in job.get("steps") or []
        if step.get("if") == "always()"
    ]


def test_the_exit8_job_always_cleans_kurtosis_after_the_log_upload() -> None:
    """The upload keeps the logs. The next always() step stops Kurtosis and Docker."""
    steps = _jobs()["exit8"]["steps"]
    upload_at = next(
        i
        for i, step in enumerate(steps)
        if str(step.get("uses", "")).startswith("actions/upload-artifact@")
    )
    later = steps[upload_at + 1 :]
    teardown = [step for step in later if step.get("if") == "always()"]
    assert teardown, (
        "the exit8 job must stop Kurtosis after the log upload, with if: always()"
    )
    text = "\n".join(_run(step) for step in teardown)
    assert "kurtosis clean -a" in text, "exit8 teardown must run kurtosis clean -a"
    assert "kurtosis engine stop" in text, "exit8 teardown must run kurtosis engine stop"
    assert "name=^/kurtosis-" in text, (
        "exit8 teardown must remove leftover kurtosis- containers"
    )
    assert "docker rm -f" in text, "exit8 teardown must force-remove leftover containers"
    assert "|| true" in text, "exit8 teardown must not fail the job when a stop command fails"


def test_the_trace_e2e_job_always_stops_compose_and_fixture_containers() -> None:
    """trace-e2e.sh traps EXIT. A cancelled job can skip that trap."""
    job = _jobs()["trace-e2e"]
    runs = _always_runs(job)
    text = "\n".join(runs)
    assert "docker compose" in text and "down" in text, (
        "the trace-e2e job must run docker compose down with if: always()"
    )
    assert "--profile tracing" in text, (
        "trace-e2e compose down must name the tracing profile"
    )
    assert "rvc-trace-e2e" in text, (
        "trace-e2e teardown must name the compose project and the fixture containers"
    )


def test_each_ci_job_that_starts_docker_or_kurtosis_has_always_teardown() -> None:
    missing: list[str] = []
    for job_id, job in _jobs().items():
        if not isinstance(job, dict) or not _starts_docker_or_kurtosis(job):
            continue
        text = "\n".join(_always_runs(job))
        stops = (
            "kurtosis clean -a" in text
            or ("docker compose" in text and "down" in text)
            or "docker rm -f" in text
        )
        if not stops:
            missing.append(job_id)
    assert missing == [], (
        "These ci.yml jobs start Docker or Kurtosis and have no if: always() teardown: "
        + ", ".join(missing)
    )


def test_the_vc_bn_e2e_job_does_not_start_docker_or_kurtosis() -> None:
    """vc-bn-e2e runs in-process tests. It starts no container."""
    job = _jobs()["vc-bn-e2e"]
    assert not _starts_docker_or_kurtosis(job), (
        "vc-bn-e2e starts Docker or Kurtosis and then needs an always() teardown"
    )
