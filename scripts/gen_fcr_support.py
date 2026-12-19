#!/usr/bin/env python3
"""Emit the values of the fast confirmation helpers for the pinned vectors.

The gloas/minimal `fast_confirmation` vectors do not have the results of the helpers of
`get_latest_confirmed`. This script makes the cases of HANDLERS with the pyspec and prints those
results for the block of the head after each `on_fast_confirmation`, one line for each:

  <handler>/<case> <current slot> <block slot> <parent slot> <support of the block>
  <support of the parent node in the empty slots> <maximum support> <adversarial weight>

The cases of the handlers of LAST start with a long chain that is the same in many of them, so they
have the lines of their last updates only. Such a line also has these values:

  <support discount> <safety threshold> <is one confirmed> <is confirmed chain safe>
  <current target score> <honest FFG support> <no conflicting checkpoint>
  <current target justified>

Run it in a consensus-specs checkout at the tag of testing/vectors.manifest.toml. JOBS (default 4)
cases run at a time:

  uv sync --extra test && uv run python -m pysetup.generate_specs --all-forks
  PYTHONPATH=. uv run --no-sync python <rvc>/scripts/gen_fcr_support.py \
    > <rvc>/crates/tools/spec-tests/src/fast_confirmation_support.txt
"""

import os
from importlib.metadata import version
from multiprocessing import Pool

from eth_consensus_specs.test import context
from eth_consensus_specs.test.gloas.fast_confirmation import (
    test_is_one_confirmed as gloas_is_one_confirmed,
)
from eth_consensus_specs.test.helpers import fast_confirmation as helpers
from eth_consensus_specs.test.phase0.fast_confirmation import (
    test_basic,
    test_current_epoch,
    test_empty_slots,
    test_ffg,
    test_is_one_confirmed,
)

SPEC_VERSION = "1.7.0b4"
# The number of the last updates of a case that have a line. Each update has one without an entry.
LAST = {"is_one_confirmed": 2, "ffg": 2, "current_epoch": 2}
HANDLERS = (
    ("basic", test_basic),
    ("empty_slots", test_empty_slots),
    ("is_one_confirmed", test_is_one_confirmed),
    ("is_one_confirmed", gloas_is_one_confirmed),
    ("ffg", test_ffg),
    ("current_epoch", test_current_epoch),
)


def row(spec, fcr_store, with_safety):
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
    values = [
        current_slot,
        block.slot,
        parent_slot,
        support(store, source, node, block.slot, current_slot - 1),
        support(store, source, parent, parent_slot + 1, block.slot - 1),
        spec.estimate_committee_weight_between_slots(
            spec.get_total_active_balance(source), parent_slot + 1, current_slot - 1
        ),
        spec.get_adversarial_weight(store, source, root),
    ]
    if with_safety:
        values += [
            spec.get_support_discount(store, source, root),
            spec.compute_safety_threshold(store, root, source),
            spec.is_one_confirmed(store, source, root),
            spec.is_confirmed_chain_safe(fcr_store, root),
            spec.get_current_target_score(store),
            spec.compute_honest_ffg_support_for_current_target(store),
            spec.will_no_conflicting_checkpoint_be_justified(store),
            spec.will_current_target_be_justified(store),
        ]
    return [int(value) for value in values]


def run(module, name, on_update):
    write_checks = helpers.output_fast_confirmation_checks

    def record(spec, fcr_store, test_steps):
        write_checks(spec, fcr_store, test_steps)
        on_update(spec, fcr_store)

    helpers.output_fast_confirmation_checks = record
    context.is_generator = True
    getattr(module, name)(phase="gloas", preset="minimal", bls_active=False)
    helpers.output_fast_confirmation_checks = write_checks


def lines(case):
    at, name = case
    handler, module = HANDLERS[at]
    updates = []
    if handler in LAST:
        run(module, name, lambda spec, fcr_store: updates.append(None))
    skip = len(updates) - LAST.get(handler, 0)
    rows = []

    def on_update(spec, fcr_store):
        nonlocal skip
        skip -= 1
        if skip < 0:
            rows.append(row(spec, fcr_store, handler in LAST))

    run(module, name, on_update)
    prefix = f"{handler}/{name.removeprefix('test_')}"
    return [" ".join(map(str, (prefix, *values))) for values in rows if values is not None]


def main():
    got = version("eth-consensus-specs")
    if got != SPEC_VERSION:
        raise SystemExit(f"error: want eth-consensus-specs {SPEC_VERSION}, got {got}")
    cases = [
        (at, name)
        for at, (_, module) in enumerate(HANDLERS)
        for name in sorted(name for name in dir(module) if name.startswith("test_"))
    ]
    with Pool(int(os.environ.get("JOBS", "4"))) as pool:
        for case in pool.imap(lines, cases):
            print(*case, sep="\n", flush=True)


if __name__ == "__main__":
    main()
