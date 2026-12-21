"""`scripts/ci_fuzz_shard.py`: the two shards of the fuzz target build."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(1, str(ROOT / "scripts"))

import ci_fuzz_shard


MANIFEST = """
[[bin]]
name = "alpha"
path = "fuzz_targets/alpha.rs"

[[bin]]
name = "beta"
path = "fuzz_targets/beta.rs"

[[bin]]
name = "gamma"
path = "fuzz_targets/gamma.rs"
"""


def test_the_shards_partition_the_targets():
    names = ci_fuzz_shard.targets(MANIFEST)
    shards = ci_fuzz_shard.shards(names)
    assert shards[1] | shards[2] == set(names)
    assert shards[1] & shards[2] == set()
    assert shards[1] and shards[2]


def test_the_live_manifest_lists_each_fuzz_target():
    text = (ROOT / "fuzz" / "Cargo.toml").read_text(encoding="utf-8")
    names = ci_fuzz_shard.targets(text)
    assert "status_v2" in names
    assert "proto_verify_request" in names
    shards = ci_fuzz_shard.shards(names)
    assert shards[1] | shards[2] == set(names)
    assert shards[1] & shards[2] == set()
    assert shards[1] and shards[2]
