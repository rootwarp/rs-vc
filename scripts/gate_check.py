#!/usr/bin/env python3
"""Compare a gate run with the cases that gate must run.

The cases file is the list for the run. A named gate also keeps that list and
rejects a file that dropped or added a row. A run passes only when every name
has a passing result. A name that is absent, failed, or ignored fails the
check. That is the missing-case rule: a filter that matches some other test
still exits 0, so the names have to be compared.

``cargo nextest`` in this repo writes libtest-json events. The checker also
reads JUnit and a nextest list document. A list entry is not a pass: the
test was named, and it has no result.

``--gate`` selects the list. The engine gate, the da gate and the checkpoint
gate use it. A later exit gate adds its own catalog entry rather than another
checker.

Works with the Python 3 standard library.
"""

from __future__ import annotations

import argparse
import json
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

_NAME = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")
# A fail beats an ignore, which beats a pass. A later event does not erase a fail.
_RANK = {"pass": 1, "ignored": 2, "fail": 3}
_LIBTEST = {"ok": "pass", "failed": "fail", "ignored": "ignored", "timeout": "fail"}


class CasesError(Exception):
    """The cases file is not the required set."""


@dataclass(frozen=True)
class Case:
    kind: str
    name: str
    label: str

    def row(self) -> tuple[str, str, str]:
        return (self.kind, self.name, self.label)


@dataclass(frozen=True)
class Catalog:
    """One gate: the summary title, the allowed kinds, and the required rows."""

    title: str
    kinds: tuple[str, ...]
    required: tuple[tuple[str, str, str], ...]


# kind, test name, table label. The cases file must list these rows, in order.
_ENGINE_REQUIRED: tuple[tuple[str, str, str], ...] = (
    ("cell", "valid_full_head", "VALID x head FULL"),
    ("cell", "invalid_moves_head_to_empty", "INVALID x head FULL"),
    ("cell", "syncing_stays_optimistic", "SYNCING x head FULL"),
    ("cell", "accepted_stays_optimistic", "ACCEPTED x head FULL"),
    ("cell", "valid_empty_head", "VALID x head EMPTY"),
    ("cell", "invalid_empty_head", "INVALID x head EMPTY"),
    ("cell", "syncing_empty_head", "SYNCING x head EMPTY"),
    ("cell", "accepted_empty_head", "ACCEPTED x head EMPTY"),
    ("fault", "minus_38005_no_downgrade", "5.21a"),
    ("fault", "jwt_skew_59s_ok_61s_rejected", "5.21a"),
    ("fault", "jwt_bad_key_fails", "5.21a"),
    ("fault", "timeout_waits_full", "5.21a"),
    ("fault", "el_offline_sets_flag_and_206", "5.21a"),
    ("fault", "only_ok_counts_as_an_answer", "5.21a"),
    ("fault", "status_and_error_are_exclusive", "5.21a"),
    ("fault", "stale_generation_dropped", "5.21a"),
    ("fault", "capability_gate_refuses_missing_methods", "5.21a"),
    ("fault", "lvh_prunes_descendants", "5.21b"),
    ("fault", "lvh_null_invalidates_only_block", "5.21b"),
    ("fault", "malformed_not_verified", "5.21b"),
    ("fault", "contradictory_invalid_wins", "5.21b"),
    ("fault", "finalized_never_invalidated", "5.21b"),
    ("fault", "fcu_resent_after_invalidation", "5.21b"),
    ("fault", "unknown_lvh_keeps_the_justified_ancestor", "5.21b"),
    ("fault", "unknown_or_zero_lvh_stops_at_finality", "5.21b"),
)

# Exit 6 (ARCH section 6a). The cases file must list these rows, in order.
_DA_REQUIRED: tuple[tuple[str, str, str], ...] = (
    (
        "withhold",
        "withheld_column_envelope_never_accepted",
        "withheld columns, EMPTY-only",
    ),
    ("invalid-kzg", "sender_disconnected", "invalid KZG: disconnect"),
    ("invalid-kzg", "rotated_out", "invalid KZG: rotation"),
    ("invalid-kzg", "retried_elsewhere", "invalid KZG: retry elsewhere"),
    ("invalid-kzg", "da_candidate_cooldown", "invalid KZG: cooldown"),
    ("invalid-kzg", "no_scoring_change", "invalid KZG: score unchanged"),
    ("timeout", "timeout_never_promotes", "timeout never available"),
    ("ptc", "ptc_votes_do_not_mark_available", "PTC votes never available"),
)

# Exit 3 (phase0/weak-subjectivity.md L156-198; gloas/weak-subjectivity.md L28-47).
# The cases file must list these rows, in order.
_CHECKPOINT_REQUIRED: tuple[tuple[str, str, str], ...] = (
    ("stale", "stale_plus_one_epoch", "stale (+1 epoch)"),
    ("bound", "inclusive_bound_passes", "inclusive bound"),
    ("network", "wrong_genesis_root", "wrong network"),
    ("digest", "wrong_fork_digest", "wrong fork digest"),
    ("mismatch", "provider_mismatch", "provider mismatch"),
    ("oversize", "over_512mib", "> 512 MiB"),
    ("boundary", "empty_boundary_starts", "empty boundary"),
    ("boundary", "non_empty_boundary_starts", "non-empty boundary"),
    ("interrupt", "crash_at_download", "interrupted install: download"),
    ("interrupt", "crash_at_verify", "interrupted install: verify"),
    ("interrupt", "crash_at_write", "interrupted install: write"),
    ("interrupt", "crash_at_before_swap", "interrupted install: before swap"),
    ("interrupt", "crash_at_after_swap", "interrupted install: after swap"),
    ("quarantine", "byte_budget", "quarantine byte budget"),
    ("quarantine", "time_budget", "quarantine time budget"),
    ("quarantine", "disk_floor", "quarantine disk budget"),
)

_CATALOGS: dict[str, Catalog] = {
    "engine-gate": Catalog("engine-gate", ("cell", "fault"), _ENGINE_REQUIRED),
    "da-gate": Catalog(
        "da-gate",
        ("withhold", "invalid-kzg", "timeout", "ptc"),
        _DA_REQUIRED,
    ),
    "checkpoint-gate": Catalog(
        "checkpoint-gate",
        (
            "stale",
            "bound",
            "network",
            "digest",
            "mismatch",
            "oversize",
            "boundary",
            "interrupt",
            "quarantine",
        ),
        _CHECKPOINT_REQUIRED,
    ),
}


def catalog(name: str) -> Catalog:
    """The list for `name`.

    Raises `KeyError` when `name` is not a gate this module knows.
    """
    return _CATALOGS[name]


def gates() -> tuple[str, ...]:
    """The gate names, in catalog order."""
    return tuple(_CATALOGS)


def _kind_list(kinds: tuple[str, ...]) -> str:
    if len(kinds) <= 1:
        return "".join(kinds)
    if len(kinds) == 2:
        return f"{kinds[0]} or {kinds[1]}"
    return ", ".join(kinds[:-1]) + " or " + kinds[-1]


def load_cases(path: Path, *, gate: str) -> list[Case]:
    """Read `path` and reject a file that is not the catalog for `gate`."""
    spec = catalog(gate)
    rows: list[Case] = []
    text = path.read_text(encoding="utf-8")
    allowed = set(spec.kinds)
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = raw.strip().split("\t")
        if raw.lstrip().startswith("#"):
            continue
        if len(parts) != 3 or any(part == "" for part in parts):
            raise CasesError(f"{path}:{lineno}: want kind, name and label separated by tabs")
        kind, name, label = parts
        if kind not in allowed:
            raise CasesError(f"{path}:{lineno}: kind {kind!r} is not {_kind_list(spec.kinds)}")
        if not name or any(ch not in _NAME for ch in name):
            raise CasesError(f"{path}:{lineno}: {name!r} is not a test name")
        rows.append(Case(kind, name, label))
    require_complete(rows, spec.required)
    return rows


def require_complete(rows: list[Case], required: tuple[tuple[str, str, str], ...]) -> None:
    """Raise [`CasesError`] when `rows` is not exactly `required`."""
    got = [row.row() for row in rows]
    if got == list(required):
        return
    got_names = [name for _, name, _ in got]
    required_names = [name for _, name, _ in required]
    missing = [name for name in required_names if name not in got_names]
    extra = [name for name in got_names if name not in required_names]
    pieces: list[str] = []
    if missing:
        pieces.append("missing: " + ", ".join(missing))
    if extra:
        pieces.append("unexpected: " + ", ".join(extra))
    if not pieces:
        pieces.append("the cases file does not match the required rows")
    raise CasesError("; ".join(pieces))


def filter_expr(rows: list[Case]) -> str:
    """A nextest `-E` expression that runs each case by its exact name."""
    return " or ".join(f"test(={row.name})" for row in rows)


def name_matches(reported: str, expected: str) -> bool:
    """True when `reported` is `expected` or ends with it after `::`, `$`, or a space.

    nextest libtest-json names a test `binary$test_name`.
    """
    if reported == expected:
        return True
    return any(reported.endswith(sep + expected) for sep in ("::", "$", " "))


def _worse(old: str | None, new: str) -> str:
    if old is None or _RANK.get(new, 0) >= _RANK.get(old, 0):
        return new
    return old


def parse_results(text: str) -> dict[str, str]:
    """Map each reported name to `pass`, `fail`, `ignored`, or `listed`.

    `listed` is a nextest list entry. It is not a pass.
    """
    stripped = text.lstrip()
    if stripped.startswith("<"):
        return _parse_junit(text)
    events = _parse_libtest(text)
    if events:
        return events
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        if "<testcase" in text or "<testsuite" in text:
            return _parse_junit(text)
        return {}
    if isinstance(document, dict) and document.get("type") == "test":
        return _parse_libtest(json.dumps(document))
    found: dict[str, str] = {}
    _walk_list(document, found)
    return found


def _parse_libtest(text: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict) or obj.get("type") != "test":
            continue
        name = obj.get("name")
        event = obj.get("event")
        if not isinstance(name, str) or not isinstance(event, str):
            continue
        status = _LIBTEST.get(event)
        if status is None:
            continue
        found[name] = _worse(found.get(name), status)
    return found


def _parse_junit(text: str) -> dict[str, str]:
    root = ET.fromstring(text)
    found: dict[str, str] = {}
    for case in root.iter():
        tag = case.tag.split("}")[-1]
        if tag != "testcase":
            continue
        name = case.attrib.get("name")
        if not name:
            continue
        status = "pass"
        for child in list(case):
            child_tag = child.tag.split("}")[-1]
            if child_tag in ("failure", "error"):
                status = "fail"
            elif child_tag == "skipped" and status != "fail":
                status = "ignored"
        found[name] = _worse(found.get(name), status)
        classname = case.attrib.get("classname")
        if classname:
            qualified = f"{classname}::{name}"
            found[qualified] = _worse(found.get(qualified), status)
    return found


def _walk_list(node: object, found: dict[str, str]) -> None:
    if isinstance(node, dict):
        name = node.get("name")
        listed = isinstance(name, str) and (
            "filter-match" in node or "ignored" in node
        ) and "event" not in node
        if listed and isinstance(name, str):
            matched = node.get("filter-match")
            ignored = node.get("ignored") is True
            if matched is False:
                pass
            elif ignored:
                found[name] = _worse(found.get(name), "ignored")
            else:
                # A list names the test. It does not say the test passed.
                if name not in found:
                    found[name] = "listed"
        for value in node.values():
            _walk_list(value, found)
    elif isinstance(node, list):
        for value in node:
            _walk_list(value, found)


def status_of(expected: str, results: dict[str, str]) -> str:
    """The worst status among reports of `expected`, or `missing`."""
    status: str | None = None
    for reported, reported_status in results.items():
        if not name_matches(reported, expected):
            continue
        if reported_status == "listed":
            candidate = "no result"
        else:
            candidate = reported_status
        if candidate == "no result":
            if status is None:
                status = candidate
            continue
        status = _worse(status, candidate)
    return status or "missing"


def evaluate(rows: list[Case], results: dict[str, str], *, require: str) -> list[tuple[Case, str]]:
    """Pair each case with `pass`, `fail`, `ignored`, `no result`, or `missing`."""
    if require not in ("pass", "present"):
        raise ValueError(require)
    paired: list[tuple[Case, str]] = []
    for row in rows:
        status = status_of(row.name, results)
        if require == "present" and status == "no result":
            status = "pass"
        paired.append((row, status))
    return paired


def problems(paired: list[tuple[Case, str]], nextest_exit: int) -> list[str]:
    """Stderr lines. Empty when every case passed and nextest exited 0."""
    lines: list[str] = []
    for row, status in paired:
        if status == "pass":
            continue
        if status == "fail":
            lines.append(f"failed: {row.name}")
        elif status == "ignored":
            lines.append(f"ignored: {row.name}")
        elif status == "no result":
            lines.append(f"no result: {row.name}")
        else:
            lines.append(f"missing: {row.name}")
    if nextest_exit != 0:
        lines.append(f"nextest exit: {nextest_exit}")
    return lines


def render(paired: list[tuple[Case, str]], sha: str, nextest_exit: int, *, title: str) -> str:
    """The pass/fail table, including the build `sha`."""
    body = [
        f"# {title}",
        "",
        f"Build: `{sha}`",
        "",
        "| Result | Kind | Case | Test |",
        "| --- | --- | --- | --- |",
    ]
    for row, status in paired:
        body.append(f"| {status} | {row.kind} | {row.label} | `{row.name}` |")
    body.append("")
    body.append(f"Nextest exit: {nextest_exit}")
    body.append("")
    return "\n".join(body)


def main(argv: list[str] | None = None, *, gate: str | None = None) -> int:
    """Run the checker.

    `gate` selects the catalog when the engine-gate command calls this module.
    The `gate_check.py` command reads `--gate` instead.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    if gate is None:
        parser.add_argument("--gate", required=True, choices=sorted(_CATALOGS))
    parser.add_argument("--cases", type=Path, required=True)
    parser.add_argument("--filter", action="store_true")
    parser.add_argument("--events", type=Path)
    parser.add_argument("--sha", default="")
    parser.add_argument("--summary", type=Path)
    parser.add_argument("--nextest-exit", type=int, default=0)
    parser.add_argument("--require", choices=("pass", "present"), default="pass")
    args = parser.parse_args(argv)
    chosen = gate if gate is not None else args.gate
    spec = catalog(chosen)

    try:
        rows = load_cases(args.cases, gate=chosen)
    except (OSError, CasesError) as err:
        print(str(err), file=sys.stderr)
        if not args.filter and args.summary is not None and args.sha:
            args.summary.parent.mkdir(parents=True, exist_ok=True)
            args.summary.write_text(
                f"# {spec.title}\n\nBuild: `{args.sha}`\n\n{err}\n",
                encoding="utf-8",
            )
        return 1

    if args.filter:
        print(filter_expr(rows))
        return 0

    if args.events is None or not args.sha or args.summary is None:
        print("need --events, --sha and --summary", file=sys.stderr)
        return 1

    try:
        text = args.events.read_text(encoding="utf-8")
    except OSError as err:
        print(str(err), file=sys.stderr)
        text = ""

    paired = evaluate(rows, parse_results(text), require=args.require)
    lines = problems(paired, args.nextest_exit)
    args.summary.parent.mkdir(parents=True, exist_ok=True)
    args.summary.write_text(
        render(paired, args.sha, args.nextest_exit, title=spec.title),
        encoding="utf-8",
    )
    for line in lines:
        print(line, file=sys.stderr)
    return 1 if lines else 0


if __name__ == "__main__":
    sys.exit(main())
