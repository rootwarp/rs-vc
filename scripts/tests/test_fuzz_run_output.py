"""A job that fuzzes has reviewed steps only, so the input of a failed run stays private."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"

# What fuzzes: a gate script, the coverage script, or cargo-fuzz itself.
_SCRIPTS = "|".join(re.escape(path.name) for path in sorted((ROOT / "fuzz").glob("run-*.sh")))
_FUZZES = re.compile(
    rf"\b({_SCRIPTS}|coverage-m2a\.sh)|\bcargo\b[^\n]*\bfuzz\s+(run|cmin|tmin|fmt|coverage)\b"
)

_JOB_KEYS = {"name", "runs-on", "timeout-minutes", "steps"}
_PROTOC = "./.github/actions/install-protoc"
_CHECKOUT = re.compile(r"actions/checkout@[0-9a-f]{40}")
_UPLOAD = re.compile(r"actions/upload-artifact@[0-9a-f]{40}")
_UPLOAD_KEYS = {"name", "path", "if-no-files-found", "retention-days"}
# The gate file and its log, directly in fuzz/artifacts. A crash file is one folder deeper.
_GATE_OUTPUT = re.compile(r"fuzz/artifacts/[a-z0-9-]+\.(json|log)")
# The folder of a step, and the whole of its `run`.
_RUNS = [
    ("fuzz", r"rustup toolchain install && rustc --version"),
    ("fuzz", r"cargo install cargo-fuzz --version [0-9.]+ --locked"),
    (None, r"bash scripts/check-fuzz-lock\.sh"),
    (None, r"bash fuzz/build-m2a\.sh"),
    (None, r"bash fuzz/run-[a-z0-9-]+\.sh"),
    (None, r"bash fuzz/check-[a-z0-9-]+\.sh fuzz/artifacts/[a-z0-9-]+\.json"),
    (None, r"cat fuzz/artifacts/[a-z0-9-]+\.json fuzz/artifacts/[a-z0-9-]+\.log"),
]


def _is_reviewed(step: object) -> bool:
    if not isinstance(step, dict):
        return False
    rest = {key: value for key, value in step.items() if key != "name"}
    given = rest.pop("with", None)
    if "run" in rest:
        run, folder = rest.pop("run"), rest.pop("working-directory", None)
        known = isinstance(run, str) and any(
            folder == where and re.fullmatch(line, run) for where, line in _RUNS
        )
        return known and given is None and not rest
    uses = rest.pop("uses", None)
    if rest or not isinstance(uses, str):
        return False
    if _CHECKOUT.fullmatch(uses):
        return given == {"persist-credentials": False}
    if _UPLOAD.fullmatch(uses) and isinstance(given, dict):
        paths = str(given.get("path") or "").split("\n")
        paths = [path.strip() for path in paths if path.strip()]
        known = all(_GATE_OUTPUT.fullmatch(path) for path in paths)
        return bool(paths) and known and given.keys() <= _UPLOAD_KEYS
    return uses == _PROTOC and given is None


def _faults(job: object) -> list[str]:
    """What nobody reviewed in `job`."""
    steps = job.get("steps") if isinstance(job, dict) else None
    if not isinstance(steps, list) or not steps:
        return ["no list of steps"]
    faults = [f"the key {key}" for key in job if key not in _JOB_KEYS]
    return faults + [f"the step {step}" for step in steps if not _is_reviewed(step)]


def _text(node: object) -> str:
    """Each key and value of `node` on a line. A backslash at the end of a line joins the next."""
    if isinstance(node, dict):
        return "\n".join(_text(part) for pair in node.items() for part in pair)
    if isinstance(node, list):
        return "\n".join(_text(part) for part in node)
    return str(node).replace("\\\n", " ")


def _fuzzing() -> dict[str, tuple[dict, object]]:
    """Each job of fuzz-nightly.yml, and each job of another workflow that fuzzes, with its workflow."""
    found = {}
    for path in sorted(WORKFLOWS.glob("*.y*ml")):
        workflow = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for name, job in (workflow.get("jobs") or {}).items():
            if path.name == "fuzz-nightly.yml" or _FUZZES.search(_text(job)):
                found[f"{path.name}:{name}"] = (workflow, job)
    return found


def test_the_nightly_fuzz_jobs_are_found() -> None:
    assert any(_FUZZES.search(_text(job)) for _, job in _fuzzing().values())


@pytest.mark.parametrize("name", _fuzzing())
def test_a_fuzz_job_has_reviewed_steps_only(name: str) -> None:
    workflow, job = _fuzzing()[name]
    assert _faults(job) == []
    # What a workflow sets for the shell of each step.
    assert "defaults" not in workflow
    assert (workflow.get("env") or {}).keys() <= {"CARGO_TERM_COLOR"}


_SHA = "0" * 40
_PUBLISH = f"actions/upload-artifact@{_SHA}"
_RUN = {"run": "bash fuzz/run-gate1.sh"}
_CAT = {"run": "cat fuzz/artifacts/gate1.json fuzz/artifacts/gate1.log"}
_KEEP = {
    "uses": _PUBLISH,
    "with": {"path": "fuzz/artifacts/gate1.json\nfuzz/artifacts/gate1.log\n"},
}


def test_the_gate_file_and_its_log_are_allowed() -> None:
    assert _faults({"runs-on": "x", "steps": [_RUN, _CAT, _KEEP]}) == []


@pytest.mark.parametrize(
    "step",
    [
        None,
        {},
        {"run": None},
        {"uses": None},
        {"uses": f"actions/cache@{_SHA}", "with": {"path": "fuzz/target"}},
        {"uses": f"actions/cache/save@{_SHA}"},
        {"uses": f"Swatinem/rust-cache@{_SHA}", "with": {"workspaces": "fuzz"}},
        {"uses": "actions/checkout@v7"},
        {"uses": f"actions/checkout@{_SHA}"},
        {"uses": _PUBLISH},
        {"uses": _PUBLISH, "with": None},
        {"uses": _PUBLISH, "with": {"path": None}},
        {"uses": _PUBLISH, "with": {"path": " \n"}},
        {"uses": _PUBLISH, "with": {"path": "fuzz/artifacts/"}},
        {"uses": _PUBLISH, "with": {"path": "fuzz/artifacts/rpc_chunk"}},
        {"uses": _PUBLISH, "with": {"path": "fuzz/artifacts/**/*.log"}},
        {"uses": _PUBLISH, "with": {"path": "fuzz/artifacts/gate1.json\nfuzz/target/gate1"}},
        {**_KEEP, "if": "always()"},
        {**_CAT, "if": "failure()"},
        {**_CAT, "continue-on-error": True},
        {**_CAT, "working-directory": "fuzz"},
        {**_CAT, "env": {"BASH_ENV": "x"}},
        {**_CAT, "shell": "bash -x {0}"},
        {"run": "cat fuzz/target/gate1/rpc_chunk/run.log"},
        {"run": "cat fuzz/artifacts/*/*"},
        {"run": "bash fuzz/run-gate1.sh || true"},
        {"run": "set +e\nbash fuzz/run-gate1.sh"},
        {"run": "bash fuzz/run-gate1.sh\nfind fuzz -type f"},
        {"run": "bash -x fuzz/run-gate1.sh"},
        {"run": "bash fuzz/run-gate1.sh >> $GITHUB_STEP_SUMMARY"},
        {"run": "trap 'cat x' EXIT; bash fuzz/run-gate1.sh"},
        {"run": "bash run-gate1.sh", "working-directory": "fuzz"},
        {"run": "cargo fuzz run rpc_chunk", "working-directory": "fuzz"},
    ],
    ids=str,
)
@pytest.mark.parametrize("first", [True, False], ids=["before", "after"])
def test_another_step_is_refused(step: object, first: bool) -> None:
    steps = [step, _RUN] if first else [_RUN, step]
    assert len(_faults({"steps": steps})) == 1


@pytest.mark.parametrize(
    "job",
    [
        None,
        {},
        {"steps": None},
        {"steps": []},
        {"uses": "./.github/workflows/x.yml"},
        {"steps": [_RUN], "if": "always()"},
        {"steps": [_RUN], "continue-on-error": True},
        {"steps": [_RUN], "env": {"BASH_ENV": "x"}},
        {"steps": [_RUN], "defaults": {"run": {"shell": "bash -x {0}"}}},
    ],
    ids=str,
)
def test_another_job_is_refused(job: object) -> None:
    assert _faults(job)


@pytest.mark.parametrize(
    ("job", "fuzzes"),
    [
        ({"steps": [_RUN]}, True),
        ({"steps": [{"run": "cd fuzz && bash run-store-gate.sh"}]}, True),
        ({"steps": [{"run": "bash fuzz/coverage-m2a.sh"}]}, True),
        ({"steps": [{"run": "cargo +nightly fuzz run x"}]}, True),
        ({"steps": [{"run": "cargo --locked \\\n  fuzz run x"}]}, True),
        ({"strategy": {"matrix": {"script": ["run-gate1.sh"]}}, "steps": None}, True),
        ({"steps": [{"run": "bash scripts/tests/run-gate1.test.sh"}, None]}, False),
        ({"steps": [{"run": "bash scripts/fuzz-ci-build.sh"}]}, False),
        (None, False),
    ],
)
def test_a_job_that_fuzzes_is_found(job: object, fuzzes: bool) -> None:
    assert bool(_FUZZES.search(_text(job))) == fuzzes
