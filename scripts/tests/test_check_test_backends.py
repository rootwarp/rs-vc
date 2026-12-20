"""Only cl-verify's own tests and the fuzz package enable cl-verify/test-backends.

cargo metadata covers every workspace member, including binaries under bin/.
The check job runs the bash test and then the script.
Do not set CARGO_NET_OFFLINE. The real workspace needs the locked metadata.
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CI = ROOT / ".github" / "workflows" / "ci.yml"
SCRIPT = ROOT / "scripts" / "check-test-backends.sh"
BASH_TEST = ROOT / "scripts" / "tests" / "check-test-backends.test.sh"
CI_STEP = (
    "bash scripts/tests/check-test-backends.test.sh && "
    "bash scripts/check-test-backends.sh"
)


def test_ci_runs_the_bash_test_the_script_and_shellcheck() -> None:
    text = CI.read_text(encoding="utf-8")
    assert CI_STEP in text
    shell_lines = [line.strip() for line in text.splitlines() if "shellcheck " in line]
    assert any("scripts/check-test-backends.sh" in line for line in shell_lines)
    assert any("scripts/tests/check-test-backends.test.sh" in line for line in shell_lines)
    run_lines = [
        line.strip()
        for line in text.splitlines()
        if "check-test-backends" in line and line.strip().startswith("run:")
    ]
    assert run_lines == [f"run: {CI_STEP}"]
    assert "CARGO_NET_OFFLINE" not in run_lines[0]


def test_script_checks_the_feature_across_the_workspace() -> None:
    script = SCRIPT.read_text(encoding="utf-8")
    bash_test = BASH_TEST.read_text(encoding="utf-8")
    assert 'FEATURE = "test-backends"' in script
    assert 'p["name"] == "cl-verify"' in script
    assert "metadata --locked --no-deps" in script
    assert "bin/" in script
    assert 'features = ["test-backends"]' in bash_test
    assert "CARGO_NET_OFFLINE=true" not in bash_test
    assert "CARGO_NET_OFFLINE" not in SCRIPT.read_text(encoding="utf-8")
