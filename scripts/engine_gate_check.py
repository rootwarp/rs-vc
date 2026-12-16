#!/usr/bin/env python3
"""Compare an engine-gate run with the cases the exit-5 job must run.

The cases file is the list. This module also keeps that list, and rejects a
file that dropped or added a row. A run passes only when every name has a
passing result. A name that is absent, failed, or ignored fails the check.
That is the missing-case rule: a filter that matches some other test still
exits 0, so the names have to be compared.

The comparison lives in `gate_check`. This module is the engine-gate catalog
and the command the engine-gate script runs, so that command's flags stay as
they are. The next exit gate calls `gate_check.py --gate` and does not copy
this checker.

Works with the Python 3 standard library.
"""

from __future__ import annotations

import sys
from pathlib import Path

import gate_check

_GATE = "engine-gate"

REQUIRED = gate_check.catalog(_GATE).required
CasesError = gate_check.CasesError
name_matches = gate_check.name_matches
filter_expr = gate_check.filter_expr


def load_cases(path: Path) -> list[gate_check.Case]:
    """Read `path` and reject a file that is not [`REQUIRED`]."""
    return gate_check.load_cases(path, gate=_GATE)


def require_complete(rows: list[gate_check.Case]) -> None:
    """Raise [`CasesError`] when `rows` is not exactly [`REQUIRED`]."""
    gate_check.require_complete(rows, REQUIRED)


def main(argv: list[str] | None = None) -> int:
    return gate_check.main(argv, gate=_GATE)


if __name__ == "__main__":
    sys.exit(main())
