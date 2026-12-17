"""Contract tests for the eth-swarm workflows migrated in issue #1400."""

from __future__ import annotations

from pathlib import Path

from test_workflow_hardening import action_name, iter_use_steps, load_workflow

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"


def _load(name: str) -> tuple[str, dict]:
    text = (WORKFLOWS / name).read_text(encoding="utf-8")
    return text, load_workflow(text)


def _runs(job: dict) -> list[str]:
    return [str(step.get("run", "")).strip() for step in job.get("steps") or [] if "run" in step]


def test_mock_el_workflow_uses_grouped_paths_stable_toolchain_and_pinned_protoc() -> None:
    text, doc = _load("mock-el.yml")
    assert "rustup toolchain install" not in text
    assert "rust-toolchain.toml" not in text

    triggers = doc["on"]
    assert set(triggers) == {"pull_request"}
    paths = triggers["pull_request"]["paths"]
    assert paths == [
        "crates/bn/cl-engine/**",
        "crates/bn/engine-api/**",
        "crates/bn/cl-chain/src/engine/**",
        "crates/tools/testkit/**",
        "Cargo.toml",
        "Cargo.lock",
        ".github/workflows/mock-el.yml",
    ]
    assert doc["permissions"] == {"contents": "read"}

    job = doc["jobs"]["mock-el"]
    assert "permissions" not in job
    uses = [action_name(step["uses"]) for step in iter_use_steps(job)]
    assert "dtolnay/rust-toolchain" in uses
    assert "./.github/actions/install-protoc" in uses
    assert "cargo test -p testkit --features mock-el --test mock_el --locked" in _runs(job)


def test_replay_nightly_runs_testkit_replay_feature_against_pinned_manifest() -> None:
    text, doc = _load("replay-nightly.yml")
    assert "rustup toolchain install" not in text
    assert "rust-toolchain.toml" not in text

    triggers = doc["on"]
    assert set(triggers) == {"schedule", "workflow_dispatch"}
    assert doc["permissions"] == {"contents": "read"}

    job = doc["jobs"]["replay"]
    assert "permissions" not in job
    uses = [action_name(step["uses"]) for step in iter_use_steps(job)]
    assert "dtolnay/rust-toolchain" in uses
    assert (
        "cargo run --locked --release -p testkit --features replay --bin replay -- "
        "--manifest testing/replay.manifest.toml --out target/replay-out"
    ) in _runs(job)


def test_spec_vectors_nightly_covers_all_seven_sets_and_policy_job() -> None:
    text, doc = _load("spec-vectors-nightly.yml")
    assert "rustup toolchain install" not in text
    assert set(doc["on"]) == {"schedule", "workflow_dispatch"}
    assert doc["permissions"] == {"contents": "read"}

    vectors = doc["jobs"]["spec-vectors"]
    assert "permissions" not in vectors
    assert vectors["env"]["RVC_SPEC_VECTORS_REQUIRED"] == "1"
    assert vectors["env"]["INCLUDE_OPTIONAL"] == "1"
    assert "PRESETS" not in vectors["env"]
    assert vectors["env"]["PRESET"] == "mainnet"

    spec_step = next(
        step
        for step in vectors["steps"]
        if "cargo test -p spec-tests --release --locked --test vectors" in str(step.get("run", ""))
    )
    assert set(spec_step["env"]["SPEC_SETS"].split()) == {
        "ssz-specs",
        "general",
        "minimal",
        "mainnet",
        "comptests",
        "cryptography-specs",
        "bls12-381-tests",
    }
    assert spec_step["env"]["FORK_CHOICE_ROUNDTRIP"] == "1"
    runs = _runs(vectors)
    assert "bash testing/fetch-vectors.sh" in runs
    assert "make spec-vectors-regen" in runs
    assert "make spec-vectors-verify" in runs
    assert "cargo nextest run -p rvc-spec-vectors --locked --final-status-level pass" in runs

    policy = doc["jobs"]["policy"]
    assert "permissions" not in policy
    policy_uses = [action_name(step["uses"]) for step in iter_use_steps(policy)]
    assert "dtolnay/rust-toolchain" in policy_uses
    policy_runs = _runs(policy)
    assert "cargo --locked audit" in policy_runs
    assert "cargo --locked deny check advisories bans sources" in policy_runs
    assert "bash scripts/check-ssz-revs.sh" in policy_runs
    assert "bash scripts/check-libp2p-revs.sh" in policy_runs


def test_no_duplicate_nightly_vector_or_fuzz_jobs() -> None:
    assert not (WORKFLOWS / "nightly.yml").exists()

    nightly_vector_workflows: list[str] = []
    nightly_fuzz_workflows: list[str] = []
    for path in sorted(WORKFLOWS.glob("*.yml")):
        text = path.read_text(encoding="utf-8")
        doc = load_workflow(text)
        if "schedule" not in (doc.get("on") or {}):
            continue
        if "cargo test -p spec-tests" in text:
            nightly_vector_workflows.append(path.name)
        if "fuzz/run-gate" in text:
            nightly_fuzz_workflows.append(path.name)

    assert nightly_vector_workflows == ["spec-vectors-nightly.yml"]
    assert nightly_fuzz_workflows == ["fuzz-nightly.yml"]


def test_bn_check_runs_the_standalone_cl_chain_check() -> None:
    """A workspace build unifies features and hides one that cl-chain does not declare."""
    _, doc = _load("ci.yml")
    job = doc["jobs"]["bn-check"]
    steps = job["steps"]
    command = "cargo check --locked -p cl-chain --all-targets"
    matches = [i for i, step in enumerate(steps) if str(step.get("run", "")).strip() == command]
    assert len(matches) == 1, f"bn-check must run `{command}` in one step of its own"
    check = steps[matches[0]]
    assert "if" not in check
    assert "continue-on-error" not in check

    # The build scripts of ethswarm-proto need protoc, so it comes first.
    before = [action_name(step["uses"]) for step in steps[: matches[0]] if "uses" in step]
    assert "dtolnay/rust-toolchain" in before
    assert "./.github/actions/install-protoc" in before
