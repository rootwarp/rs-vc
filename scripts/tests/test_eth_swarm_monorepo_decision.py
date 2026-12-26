"""The eth-swarm monorepo decision (#1351) is the source of truth in the repo.

The ADR, the phase plan, the monorepo sections, and the root Cargo.toml
unsafe-policy comment must state the accepted rules. A path that does not
exist yet is not a docs-freshness citation: a trailing slash makes an empty
segment, and a fenced block is ignored. ``STALE_DOC_EXEMPTIONS`` must not
grow to hide a dead path.
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ADR = ROOT / "docs" / "decisions" / "eth-swarm-monorepo.md"
PLAN = ROOT / "plan" / "eth-swarm-migration" / "README.md"
AGENTS = ROOT / "AGENTS.md"
CLAUDE = ROOT / "CLAUDE.md"
CARGO = ROOT / "Cargo.toml"

_PREFIXES = ("crates/", "bin/", "plan/", "docs/")
_PATH_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/_-.+")


def _read(path: Path) -> str:
    assert path.is_file(), f"missing {path.relative_to(ROOT)}"
    return path.read_text(encoding="utf-8")


def _section(text: str, heading: str) -> str:
    assert f"\n{heading}\n" in text, f"missing heading {heading}"
    return text.split(heading, 1)[1].split("\n## ", 1)[0]


def _strip_fences(src: str) -> str:
    """Drop fenced blocks the same way ``docs_freshness`` does."""
    out: list[str] = []
    in_fence = False
    for line in src.splitlines():
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence:
            out.append(line)
    return "\n".join(out)


def _is_path_like(token: str) -> bool:
    """Match ``is_path_like_token`` in ``docs_freshness.rs``."""
    if not any(token.startswith(prefix) for prefix in _PREFIXES):
        return False
    if "://" in token or token.startswith(("http:", "https:")):
        return False
    if any(mark in token for mark in ("X.Y.Z", "*", "…", "?")):
        return False
    if any(char not in _PATH_CHARS for char in token):
        return False
    if any(segment in ("", ".", "..") for segment in token.split("/")):
        return False
    return token[token.find("/") + 1 :] != ""


def _path_tokens(markdown: str) -> list[str]:
    body = _strip_fences(markdown)
    tokens: list[str] = []
    index = 0
    while True:
        start = body.find("`", index)
        if start < 0:
            break
        if start + 1 < len(body) and body[start + 1] == "`":
            index = start + 2
            continue
        end = body.find("`", start + 1)
        if end < 0:
            break
        token = body[start + 1 : end].strip()
        if token and "\n" not in token and _is_path_like(token):
            tokens.append(token)
        index = end + 1
    return tokens


def test_adr_scope_is_one_monorepo_and_supersedes_the_separate_project() -> None:
    text = _read(ADR)
    assert "one monorepo for the validator client and the beacon node" in text
    assert "validator client is a separate project" in text
    assert "superseded" in text
    assert "not in the eth-swarm repository" in text


def test_adr_records_the_crate_layout() -> None:
    text = _read(ADR)
    for path in (
        "`crates/common/`",
        "`crates/bn/`",
        "`crates/vc/`",
        "`crates/tools/`",
        "`bin/`",
    ):
        assert path in text, path


def test_adr_layer_rule_covers_normal_and_dev_dependencies() -> None:
    text = _read(ADR)
    assert "normal dependencies" in text
    assert "dev-dependencies" in text
    assert "depends only on crates in `crates/common/`." in text
    assert "A crate in `crates/bn/` does not depend on a crate in `crates/vc/`." in text
    assert "A crate in `crates/vc/` does not depend on a crate in `crates/bn/`." in text
    assert "may depend on any group" in text


def test_adr_keeps_eth_swarm_crate_names_and_the_rvc_repo_name() -> None:
    text = _read(ADR)
    assert "keep their eth-swarm names" in text
    assert "do not take an `rvc-` prefix" in text
    assert "repository name stays `rvc`" in text


def test_adr_keeps_the_rvc_toolchain_policy() -> None:
    text = _read(ADR)
    assert "toolchain: stable" in text
    assert "1.92" in text
    assert "rust-version" in text
    assert "clippy.toml" in text
    assert "rust-toolchain.toml" in text
    assert "1.100.1" in text
    assert "release.yml" in text
    assert "rustup run <channel>" in text
    assert "RUSTUP_TOOLCHAIN" in text
    assert ".dockerignore" in text
    assert "deliberate" in text
    assert "Rust 1.97.1" not in text
    assert "does not add a root `rust-toolchain.toml`" not in text
    assert "`1.99.0` is not carried over" in text
    assert "`fuzz/` keeps its own nightly pin" in text


def test_adr_allows_reviewed_beacon_node_unsafe_per_file() -> None:
    text = _read(ADR)
    assert 'unsafe_code = "deny"' in text
    assert "`#![allow(unsafe_code)]`" in text
    assert "`// SAFETY:`" in text
    assert "reviewed allow-list" in text
    assert "beacon-node" in text
    assert "GlobalAlloc" in text


def test_adr_moves_readmes_and_skips_vault_stubs() -> None:
    text = _read(ADR)
    for snippet in (
        "`proto/`",
        "`testing/`",
        "`testing/kurtosis/`",
        "`ops/*`",
        "`bench/verify-ipc/RESULTS.md`",
        "Moved to vault",
        "`DECISIONS.md`",
        "`arch/`",
        "`onboarding/`",
        "`cl-*.md`",
    ):
        assert snippet in text, snippet


def test_adr_pins_trybuild_exactly_and_refreshes_stderr_in_its_own_pr() -> None:
    text = _read(ADR)
    assert "`=1.0.122`" in text
    assert "TRYBUILD=overwrite" in text
    assert "its own pull request" in text


def test_adr_requires_the_migrated_from_trailer_and_a_read_only_archive() -> None:
    text = _read(ADR)
    assert "Migrated-From: rootwarp/eth-swarm@a0b8f25" in text
    assert "read-only" in text
    assert "#1406" in text


def test_adr_keeps_both_metrics_libraries_until_esm_7_4() -> None:
    text = _read(ADR)
    assert "`prometheus`" in text
    assert "`prometheus-client`" in text
    assert "ESM-7.4" in text
    assert "#1405" in text
    assert "both libraries stay" in text


def test_adr_moves_eth_swarm_claude_rules_with_each_crate() -> None:
    text = _read(ADR)
    assert "one part with each crate" in text
    assert "`plan/eth-swarm-migration/README.md`" in text


def test_agents_pr_section_states_the_migration_line_cap_exception() -> None:
    text = _read(AGENTS)
    pre_pr = text.split("## Before opening the PR", 1)[1].split("\n## ", 1)[0]
    assert "git diff --shortstat develop...HEAD" in pre_pr
    assert "2,000" in pre_pr
    assert "Migrated-From:" in pre_pr
    assert "scripts/esm/check-provenance.sh" in pre_pr
    assert "ESM-0.3" in pre_pr
    assert "adapted lines" in pre_pr
    assert "1,800 adapted lines" in pre_pr
    assert "new tests only" in pre_pr
    assert "copied test does not need a Red check" in pre_pr


def test_agents_monorepo_section_names_layout_layer_rule_and_recipe() -> None:
    section = _section(_read(AGENTS), "## Monorepo")
    for snippet in (
        "`docs/decisions/eth-swarm-monorepo.md`",
        "`crates/common/`",
        "`crates/bn/`",
        "`crates/vc/`",
        "`crates/tools/`",
        "`bin/`",
        "dev-dependencies",
        "does not depend on a crate in `crates/vc/`",
        "does not depend on a crate in `crates/bn/`",
        "depends only on crates in `crates/common/`",
        "may depend on any group",
        "1,800 adapted lines",
        "new tests only",
        "`plan/eth-swarm-migration/README.md`",
    ):
        assert snippet in section, snippet


def test_claude_monorepo_section_names_layout_layer_rule_and_recipe() -> None:
    section = _section(_read(CLAUDE), "## Monorepo")
    for snippet in (
        "`docs/decisions/eth-swarm-monorepo.md`",
        "`crates/common/`",
        "`crates/bn/`",
        "`crates/vc/`",
        "`crates/tools/`",
        "`bin/`",
        "dev-dependencies",
        "does not depend on a crate in `crates/vc/`",
        "does not depend on a crate in `crates/bn/`",
        "depends only on crates in `crates/common/`",
        "may depend on any group",
        "1,800 adapted lines",
        "new tests only",
        "`plan/eth-swarm-migration/README.md`",
        "one part with each crate",
    ):
        assert snippet in section, snippet
    assert "cargo clippy" not in section


def test_plan_lists_each_phase_and_the_per_crate_recipe() -> None:
    text = _read(PLAN)
    for snippet in (
        "#1343",
        "#1344",
        "#1345",
        "#1346",
        "#1347",
        "#1348",
        "#1349",
        "#1350",
        "Phase 0",
        "Phase 7",
        "scripts/esm/migrate-crate.sh",
        "scripts/esm/check-provenance.sh",
        "workspace = true",
        "CLASSIFICATION",
        "EXPECTED_MEMBER_COUNT",
        "make architecture-doc",
        "EXEMPTIONS",
        "kat_exempt",
        "cargo fmt --all -- --check",
        "make clippy",
        "cargo doc --locked --workspace --no-deps --lib",
        "cargo machete",
        "cargo audit",
        "cargo deny check advisories bans sources",
        "gitleaks",
        "pytest scripts/tests",
        "cargo nextest run --workspace --all-features",
        "gh issue transfer",
        "After the merge, the lead",
        "a0b8f2571410cac670fd2057ac356a7f05b3a688",
    ):
        assert snippet in text, snippet


def test_root_cargo_toml_names_both_unsafe_allow_lists_and_keeps_deny() -> None:
    text = _read(CARGO)
    assert 'unsafe_code = "deny"' in text
    head = text.split('unsafe_code = "deny"', 1)[0]
    assert "not `forbid`" in head
    assert "`#![allow(unsafe_code)]`" in head
    assert "`// SAFETY:`" in head
    assert "GlobalAlloc" in head
    assert "env::set_var" in head
    assert "beacon-node" in head
    assert "reviewed allow-list" in head
    assert "docs/decisions/eth-swarm-monorepo.md" in head


def test_decision_docs_cite_only_paths_that_exist() -> None:
    """Inline path tokens use the docs-freshness rule. A missing directory fails."""
    dead: list[str] = []
    for path in (ADR, PLAN, AGENTS, CLAUDE):
        for token in dict.fromkeys(_path_tokens(_read(path))):
            if not (ROOT / token).exists():
                dead.append(f"{path.relative_to(ROOT)}: {token}")
    assert dead == []


def test_trailing_slash_group_paths_are_not_docs_freshness_tokens() -> None:
    """A trailing slash is an empty segment, so docs-freshness skips the token."""
    for name in ("crates/common/", "crates/bn/", "crates/vc/", "crates/tools/", "bin/"):
        assert not _is_path_like(name)
    assert _is_path_like("crates/common/src/lib.rs")
