"""The chaos offline tests run in CI. The live AC8 run stays on a throwaway host."""

from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
SCRIPT = ROOT / "testing" / "kurtosis" / "chaos.sh"
ARGS = ROOT / "testing" / "kurtosis" / "chaos.yaml"
EVAL = ROOT / "testing" / "kurtosis" / "lib" / "chaos_eval.py"
TEST = ROOT / "testing" / "kurtosis" / "tests" / "chaos.test.sh"
README = ROOT / "testing" / "kurtosis" / "README.md"


def _scripts_job() -> dict:
    doc = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    return doc["jobs"]["scripts"]


def test_the_chaos_files_exist() -> None:
    assert SCRIPT.is_file()
    assert ARGS.is_file()
    assert EVAL.is_file()
    assert TEST.is_file()


def test_ci_shellchecks_the_chaos_scripts() -> None:
    runs = [str(step.get("run", "")) for step in _scripts_job()["steps"]]
    joined = "\n".join(runs)
    assert "testing/kurtosis/chaos.sh" in joined
    assert "testing/kurtosis/tests/chaos.test.sh" in joined


def test_ci_runs_the_offline_chaos_suite() -> None:
    runs = [str(step.get("run", "")) for step in _scripts_job()["steps"]]
    joined = "\n".join(runs)
    assert "testing/kurtosis/tests/chaos.test.sh" in joined


def test_the_readme_warns_that_the_script_deletes_host_paths() -> None:
    text = README.read_text(encoding="utf-8")
    assert "chaos.sh" in text
    assert "throwaway host" in text
    assert "/etc/ethswarm" in text
    assert ".chaos-fixture" in text


def test_the_script_writes_the_build_sha() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert "GITHUB_SHA" in text or "rev-parse HEAD" in text
    assert "summary.md" in text
