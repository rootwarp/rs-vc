#!/usr/bin/env python3
"""Emit the support and the adversarial weights of the fast confirmation vectors.

The gloas/minimal vectors `fast_confirmation/{basic,empty_slots}` do not have the results of
`get_node_support_between_slots`, `estimate_committee_weight_between_slots` and
`get_adversarial_weight`. This script makes the same cases with the pyspec and prints those
results for the block of the head after each `on_fast_confirmation`, one line for each:

  <handler>/<case> <current slot> <block slot> <parent slot> <support of the block>
  <support of the parent node in the empty slots> <maximum support> <adversarial weight>

Run it in a consensus-specs checkout at the tag of testing/vectors.manifest.toml:

  uv sync --extra test && uv run python -m pysetup.generate_specs --all-forks
  uv run --no-sync python <rvc>/scripts/gen_fcr_support.py \
    > <rvc>/crates/tools/spec-tests/src/fast_confirmation_support.txt
"""

from importlib.metadata import version

from eth_consensus_specs.test import context
from eth_consensus_specs.test.helpers import fast_confirmation as helpers
from eth_consensus_specs.test.phase0.fast_confirmation import test_basic, test_empty_slots

SPEC_VERSION = "1.7.0b4"
HANDLERS = (("basic", test_basic), ("empty_slots", test_empty_slots))


def row(spec, fcr_store):
    store = fcr_store.store
    source = spec.get_current_balance_source(fcr_store)
    current_slot = spec.get_current_slot(store)
    root = spec.get_head(store).root
    block = store.blocks[root]
    if block.slot == spec.GENESIS_SLOT:
        return None
    parent_slot = store.blocks[block.parent_root].slot
    node = spec.get_node_for_root(root)
    parent = spec.get_ancestor(store, node, parent_slot)
    support = spec.get_node_support_between_slots
    return (
        current_slot,
        block.slot,
        parent_slot,
        support(store, source, node, block.slot, current_slot - 1),
        support(store, source, parent, parent_slot + 1, block.slot - 1),
        spec.estimate_committee_weight_between_slots(
            spec.get_total_active_balance(source), parent_slot + 1, current_slot - 1
        ),
        spec.get_adversarial_weight(store, source, root),
    )


def main():
    got = version("eth-consensus-specs")
    if got != SPEC_VERSION:
        raise SystemExit(f"error: want eth-consensus-specs {SPEC_VERSION}, got {got}")
    case = None
    write_checks = helpers.output_fast_confirmation_checks

    def record(spec, fcr_store, test_steps):
        write_checks(spec, fcr_store, test_steps)
        values = row(spec, fcr_store)
        if values is not None:
            print(case, *(int(value) for value in values))

    helpers.output_fast_confirmation_checks = record
    context.is_generator = True
    for handler, module in HANDLERS:
        for name in sorted(name for name in dir(module) if name.startswith("test_")):
            case = f"{handler}/{name.removeprefix('test_')}"
            getattr(module, name)(phase="gloas", preset="minimal", bls_active=False)


if __name__ == "__main__":
    main()
