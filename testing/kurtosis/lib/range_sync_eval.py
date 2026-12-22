"""Pass or fail of the Lighthouse range-sync Kurtosis run (issue 1644).

Reads DIR/facts.json. Prints the criteria table. Exit 0 on a pass, 1 on a
fail, 2 on a usage or archive error.

    range_sync_eval.py DIR
    range_sync_eval.py start-slot FINALIZED
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

DEPTH_CAP = 2048


def start_slot(finalized: int) -> int:
    if finalized < 0:
        raise ValueError("finalized slot is negative")
    floor = finalized - DEPTH_CAP
    return 0 if floor < 0 else floor


def load_facts(path: Path) -> dict:
    if not path.is_file():
        raise ValueError(f"{path}: missing facts")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: not JSON ({exc})") from exc
    if not isinstance(doc, dict):
        raise ValueError(f"{path}: not an object")
    return doc


def as_int(doc: dict, key: str) -> int:
    value = doc.get(key)
    if type(value) is not int:
        raise ValueError(f"facts.json: {key} is not an integer")
    return value


def as_bool(doc: dict, key: str) -> bool:
    value = doc.get(key)
    if type(value) is not bool:
        raise ValueError(f"facts.json: {key} is not a boolean")
    return value


def as_str(doc: dict, key: str) -> str:
    value = doc.get(key)
    if not isinstance(value, str) or not value:
        raise ValueError(f"facts.json: {key} is not a non-empty string")
    return value


def judge(facts: dict) -> list[tuple[str, bool, str]]:
    rows: list[tuple[str, bool, str]] = []

    imported = as_bool(facts, "our_imported")
    our_head = as_int(facts, "our_head_slot")
    rows.append(
        (
            "imported chain",
            imported and our_head > 0,
            "our node holds an imported chain" if imported and our_head > 0 else "our node has no imported chain",
        )
    )

    our_peer = as_str(facts, "our_peer")
    peers = facts.get("lighthouse_peers")
    if not isinstance(peers, list) or not all(isinstance(p, str) for p in peers):
        raise ValueError("facts.json: lighthouse_peers is not a list of strings")
    only_ours = peers == [our_peer]
    rows.append(
        (
            "peer filter",
            only_ours,
            "Lighthouse peers only with our node" if only_ours else "Lighthouse has a peer other than our node",
        )
    )

    finalized = as_int(facts, "our_finalized_slot")
    start = as_int(facts, "start_slot")
    floor = start_slot(finalized)
    in_cap = start >= floor and start <= finalized
    rows.append(
        (
            "2048-slot cap",
            in_cap,
            f"start slot {start} is inside the 2048-slot cap"
            if in_cap
            else f"start slot {start} is more than 2048 slots below finality {finalized}",
        )
    )

    gloas_slot = as_int(facts, "gloas_fork_slot")
    blocks = facts.get("blocks")
    if not isinstance(blocks, list) or not blocks:
        raise ValueError("facts.json: blocks is not a non-empty list")

    fulu = False
    gloas = False
    store_part = False
    chain_part = False
    roots_ok = True
    digest_ok = True
    root_why = "each imported block root equals the reference root"
    digest_why = "each chunk digest equals the block fork digest"
    for i, block in enumerate(blocks):
        if not isinstance(block, dict):
            raise ValueError(f"facts.json: blocks[{i}] is not an object")
        slot = block.get("slot")
        if type(slot) is not int:
            raise ValueError(f"facts.json: blocks[{i}].slot is not an integer")
        fork = block.get("fork")
        lh_root = block.get("lighthouse_root")
        ref_root = block.get("reference_root")
        digest = block.get("digest")
        expected = block.get("expected_digest")
        if slot < gloas_slot or fork == "fulu":
            fulu = True
        if slot >= gloas_slot or fork == "gloas":
            gloas = True
        if slot <= finalized:
            store_part = True
        if slot > finalized:
            chain_part = True
        if lh_root != ref_root or not isinstance(lh_root, str) or not lh_root:
            roots_ok = False
            root_why = f"slot {slot}: Lighthouse root does not equal the reference root"
        if digest != expected or not isinstance(digest, str) or not digest:
            digest_ok = False
            digest_why = f"slot {slot}: chunk digest is not the block fork digest"

    rows.append(("Fulu context", fulu, "the range covers a Fulu slot" if fulu else "the range has no Fulu slot"))
    rows.append(("Gloas context", gloas, "the range covers a Gloas slot" if gloas else "the range has no Gloas slot"))
    crossed = store_part and chain_part
    rows.append(
        (
            "finalized boundary",
            crossed,
            "the range crosses the finalized boundary"
            if crossed
            else "the synced range does not cross the finalized boundary",
        )
    )
    rows.append(("block roots", roots_ok, root_why))
    rows.append(("fork digest", digest_ok, digest_why))

    lh_head = as_int(facts, "lighthouse_head_slot")
    syncing = as_bool(facts, "lighthouse_is_syncing")
    imported_lh = (not syncing) and lh_head > finalized and roots_ok
    rows.append(
        (
            "Lighthouse import",
            imported_lh,
            "Lighthouse imported the blocks"
            if imported_lh
            else "Lighthouse did not import the blocks",
        )
    )
    return rows


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[1] == "start-slot":
        try:
            finalized = int(argv[2])
        except ValueError:
            print("start-slot needs an integer finalized slot", file=sys.stderr)
            return 2
        try:
            print(start_slot(finalized))
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        return 0
    if len(argv) != 2:
        print("usage: range_sync_eval.py DIR", file=sys.stderr)
        print("       range_sync_eval.py start-slot FINALIZED", file=sys.stderr)
        return 2
    directory = Path(argv[1])
    sha_path = directory / "sha"
    if not sha_path.is_file():
        print(f"{sha_path}: missing commit SHA", file=sys.stderr)
        return 2
    sha = sha_path.read_text(encoding="utf-8").strip()
    print(f"commit SHA: {sha}")
    print()
    print("| Criterion | Result | Evidence |")
    print("|---|---|---|")
    try:
        facts = load_facts(directory / "facts.json")
        rows = judge(facts)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    all_ok = True
    for name, ok, evidence in rows:
        if not ok:
            all_ok = False
        print(f"| {name} | {'PASS' if ok else 'FAIL'} | {evidence} |")
    print()
    print("verdict: PASS" if all_ok else "verdict: FAIL")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
