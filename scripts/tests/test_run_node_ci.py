"""The node-mode offline tests run in CI. The live runs stay on the devnet host."""

from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
SCRIPT = ROOT / "testing" / "kurtosis" / "run-node.sh"
EVAL = ROOT / "testing" / "kurtosis" / "lib" / "run_node.py"
TEST = ROOT / "testing" / "kurtosis" / "tests" / "run-node.test.sh"
README = ROOT / "testing" / "kurtosis" / "README.md"


def _scripts_job() -> dict:
    doc = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    return doc["jobs"]["scripts"]


def test_the_run_node_files_exist() -> None:
    assert SCRIPT.is_file(), "testing/kurtosis/run-node.sh is missing"
    assert EVAL.is_file(), "testing/kurtosis/lib/run_node.py is missing"
    assert TEST.is_file(), "testing/kurtosis/tests/run-node.test.sh is missing"


def test_ci_shellchecks_the_run_node_scripts() -> None:
    runs = [str(step.get("run", "")) for step in _scripts_job()["steps"]]
    joined = "\n".join(runs)
    assert "testing/kurtosis/run-node.sh" in joined, "CI shellchecks run-node.sh"
    assert "testing/kurtosis/tests/run-node.test.sh" in joined, (
        "CI shellchecks run-node.test.sh"
    )


def test_ci_runs_the_offline_run_node_suite() -> None:
    runs = [str(step.get("run", "")) for step in _scripts_job()["steps"]]
    joined = "\n".join(runs)
    assert "testing/kurtosis/tests/run-node.test.sh" in joined, (
        "CI runs the offline run-node suite"
    )


def test_the_readme_warns_that_the_script_deletes_host_paths() -> None:
    text = README.read_text(encoding="utf-8")
    assert "run-node.sh" in text, "the README names run-node.sh"
    assert "throwaway host" in text, "the README names a throwaway host"
    assert "/etc/ethswarm" in text, "the README names the node config path"
    assert ".run-node-fixture" in text, "the README names the run-node marker"
    assert "allow_insecure_http" in text, "the README names allow_insecure_http"
    assert "cl-node launch --foreground" in text, "the README names the launch path"
    assert "cl-node units" in text, "the README names the units path"


def test_the_live_runs_are_not_a_full_ci_job() -> None:
    jobs = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]
    assert "run-node" not in jobs, "the live node-mode runs stay on the devnet host"
    assert "node-mode" not in jobs, "the live node-mode runs stay on the devnet host"


def test_the_script_writes_the_build_sha() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert "GITHUB_SHA" in text or "rev-parse HEAD" in text, "the script records the build SHA"
    assert "summary.md" in text, "the script writes summary.md"
    assert "started_enclave" in text, "the script records whether it started the enclave"
