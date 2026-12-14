#!/usr/bin/env python3
"""Emit the attestation subnets that pyspec gives for fixed node IDs and epochs.

`compute_subscribed_subnets` (phase0/p2p-interface.md) of the executable spec of consensus-specs,
for the minimal and the mainnet preset: their SHUFFLE_ROUND_COUNT is not the same, thus the same
node ID has other subnets.

Run it with the interpreter of a consensus-specs checkout at the pinned tag:

    git clone --depth 1 --branch v1.7.0-beta.4 https://github.com/ethereum/consensus-specs
    cd consensus-specs && uv sync --frozen --no-dev
    uv run --frozen --no-sync python -m pysetup.generate_specs --fork phase0
    uv run --frozen --no-sync python <this script> --out <file>

The output path comes from --out; this file does not name a destination.
"""

from __future__ import annotations

import argparse
import hashlib
from importlib.metadata import version
from pathlib import Path

from eth_consensus_specs.phase0 import mainnet, minimal

SPEC_VERSION = "1.7.0b4"
PERIOD = 256
TOP = 2**256 - 1
# Offsets in the period: none, the smallest, the largest, and two between.
NODE_IDS = [
    0,
    1,
    PERIOD - 1,
    PERIOD,
    TOP,
    TOP - PERIOD + 1,
    2**255,
    63 << 250,
    (1 << 250) - 1,
    *(int.from_bytes(hashlib.sha256(bytes([n])).digest(), "big") for n in range(4)),
]
# Full periods before the rotation that is sampled: from genesis, and about the age of mainnet.
PERIODS = [1, 2, 1605]


def epochs_of(node_id: int) -> list[int]:
    """Epoch 0, and both sides of rotations of this node: it rotates at (epoch + offset) % 256 == 0."""
    rotations = [PERIOD * n - node_id % PERIOD for n in PERIODS]
    around = [epoch for at in rotations for epoch in (at - 1, at, at + PERIOD - 1)]
    return sorted({0, *around})


def emit() -> str:
    lines = [
        "# compute_subscribed_subnets(node_id, epoch) of consensus-specs v1.7.0-beta.4 (pyspec).",
        "# Made by scripts/gen_subscribed_subnets.py. Do not edit.",
        "# preset node_id epoch subnet subnet",
    ]
    for name, spec in (("minimal", minimal), ("mainnet", mainnet)):
        if int(spec.config.EPOCHS_PER_SUBNET_SUBSCRIPTION) != PERIOD:
            raise SystemExit("error: another EPOCHS_PER_SUBNET_SUBSCRIPTION")
        for node_id in NODE_IDS:
            for epoch in epochs_of(node_id):
                subnets = spec.compute_subscribed_subnets(
                    spec.NodeID(node_id), spec.Epoch(epoch)
                )
                shown = " ".join(str(int(subnet)) for subnet in subnets)
                lines.append(f"{name} 0x{node_id:064x} {epoch} {shown}")
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, required=True)
    out = parser.parse_args().out
    got = version("eth-consensus-specs")
    if got != SPEC_VERSION:
        raise SystemExit(f"error: want eth-consensus-specs {SPEC_VERSION}, got {got}")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(emit(), encoding="ascii")


if __name__ == "__main__":
    main()
