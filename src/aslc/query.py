"""Question screening and row assembly.

A question names one image, one grade, a floor on hits and a cap on rows.  Screening is
strict: exactly those four keys, the image shaped like the grammar, a known grade, a
floor inside the documented span and a cap inside its own.  A refused question is not
a hunt and moves nothing.

Only lines of the named grade count.  The hits column is how many of them a region
carries, the peak column is the largest weight among them, the share column is the
same count in permille of that image's lines of that grade, rows below the floor are
dropped, and the rest come out by hits, then peak, then name.
"""

from __future__ import annotations

import re

from . import Ledger, SLOT, GRADES

_SCOPE = re.compile(r"^img-[a-z]{3,7}[0-9]{1,2}$")

_SPEC_KEYS = frozenset(("image", "state", "floor", "limit"))


def valid(spec):
    """Return ``(ok, reason)`` for a question."""
    if not isinstance(spec, dict):
        return False, "spec_shape"
    if set(spec) != _SPEC_KEYS:
        return False, "spec_keys"
    scope = spec["image"]
    if not isinstance(scope, str) or not _SCOPE.match(scope):
        return False, "spec_image"
    grade = spec["state"]
    if not isinstance(grade, str) or grade not in GRADES:
        return False, "spec_state"
    floor = spec["floor"]
    if isinstance(floor, bool) or not isinstance(floor, int) or not 0 <= floor <= 12:
        return False, "spec_floor"
    limit = spec["limit"]
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 16:
        return False, "spec_limit"
    return True, ""


def run(index, shelf, spec, ledger=None):
    """Assemble the rows for an already screened question."""
    ledger = Ledger() if ledger is None else ledger
    scope = spec["image"]
    grade = spec["state"]
    floor = spec["floor"]
    limit = spec["limit"]
    key = (scope, grade, floor, limit)
    ready = shelf.fetch(key)
    if ready is not None:
        return ready
    position = SLOT[grade]
    peak_offset = len(GRADES)
    seen = {}
    slot = index["cells"].get(scope)
    if slot is not None:
        for signal, cell in slot.items():
            hits = cell[position]
            if hits == 0:
                continue
            ledger.charge(1)
            seen[signal] = (hits, cell[peak_offset + position])
    total = sum(hits for hits, _peak in seen.values())
    rows = []
    for signal, (hits, peak) in seen.items():
        if hits < floor:
            continue
        rows.append(
            {
                "region": signal,
                "hits": hits,
                "peak": peak,
                "share": 0 if total == 0 else hits * 1000 // total,
            }
        )
    rows.sort(key=lambda row: (-row["hits"], -row["peak"], row["region"]))
    rows = rows[:limit]
    shelf.keep(key, rows)
    return rows
