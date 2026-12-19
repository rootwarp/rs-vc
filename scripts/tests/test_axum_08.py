"""One axum 0.8 for the validator client and tonic.

eth-swarm crates at refs/esm/eth-swarm (a0b8f25) require axum version
``0.8``. That requirement resolves to 0.8.9 in the eth-swarm lock.
tonic 0.14.6 requires the same 0.8 line. The workspace uses that
requirement. The lock has one axum, and that axum is 0.8.9.

This file reads the worktree only. It does not call git, and it does
not use ``origin/develop`` or ``refs/esm/eth-swarm``.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CARGO = ROOT / "Cargo.toml"
LOCK = ROOT / "Cargo.lock"
SIGNER = ROOT / "crates" / "vc" / "signer-server" / "Cargo.toml"

# eth-swarm crate manifests (cl-api, svc-runtime) at a0b8f25.
AXUM_REQUIREMENT = "0.8"
# eth-swarm Cargo.lock resolves that requirement to this version.
AXUM_RESOLVED = "0.8.9"

# Axum 0.7 wrote a path parameter as `/:name`. Axum 0.8 writes `{name}`.
# A quoted path that still uses the colon form is a route that panics.
COLON_ROUTE = re.compile(r'"/(?:[^"\\]|\\.)*/:[A-Za-z_][A-Za-z0-9_]*')

ROUTE_FILES = {
    "crates/vc/keymanager-api/src/server.rs": "{pubkey}",
    "crates/vc/signer-server/src/http_api/mod.rs": "{identifier}",
    "crates/vc/signer-server/src/http_api/accept_loop/tests.rs": "{identifier}",
}


def _toml(path: Path) -> dict:
    return tomllib.loads(path.read_text(encoding="utf-8"))


def _versions(name: str) -> list[str]:
    lock = _toml(LOCK)
    return [pkg["version"] for pkg in lock["package"] if pkg["name"] == name]


def _rust_sources():
    for top in ("crates", "bin"):
        root = ROOT / top
        if not root.is_dir():
            continue
        yield from root.rglob("*.rs")


def test_each_workspace_pins_the_eth_swarm_axum_requirement():
    """A standalone workspace, as fuzz/, has a table of its own."""
    pins = {}
    for path in ROOT.rglob("Cargo.toml"):
        deps = _toml(path).get("workspace", {}).get("dependencies", {})
        if "axum" in deps:
            pins[str(path.relative_to(ROOT))] = deps["axum"]
    assert pins == dict.fromkeys(["Cargo.toml", "fuzz/Cargo.toml"], AXUM_REQUIREMENT)


def test_signer_server_uses_workspace_axum():
    dep = _toml(SIGNER)["dependencies"]["axum"]
    assert isinstance(dep, dict), dep
    assert dep.get("workspace") is True
    assert "version" not in dep


def test_every_other_axum_dep_uses_the_workspace():
    for path in ROOT.rglob("Cargo.toml"):
        if path == CARGO:
            continue
        data = _toml(path)
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            table = data.get(section) or {}
            if "axum" not in table:
                continue
            dep = table["axum"]
            assert isinstance(dep, dict) and dep.get("workspace") is True, f"{path} [{section}]"
            assert "version" not in dep, f"{path} [{section}]"


def test_lock_has_one_axum_at_the_eth_swarm_resolved_version():
    assert _versions("axum") == [AXUM_RESOLVED]
    cores = _versions("axum-core")
    assert len(cores) == 1, cores
    assert cores[0].startswith("0.5."), cores


def test_route_templates_use_axum_0_8_parameters():
    for rel, token in ROUTE_FILES.items():
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert token in text, rel
        assert f"/:{token[1:-1]}" not in text, rel
    server = (ROOT / "crates/vc/keymanager-api/src/server.rs").read_text(encoding="utf-8")
    assert 'template.replace("{pubkey}", "0x00")' in server
    assert 'template.replace(":pubkey"' not in server


def test_no_quoted_axum_route_uses_a_colon_parameter():
    hits = []
    for path in _rust_sources():
        text = path.read_text(encoding="utf-8")
        for match in COLON_ROUTE.finditer(text):
            hits.append(f"{path.relative_to(ROOT)}: {match.group(0)}")
    assert hits == []
