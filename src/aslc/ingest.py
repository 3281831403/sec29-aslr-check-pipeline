"""Intake for the address layout entropy checks export.

One line is four ``|`` separated facts: which image it belongs to, which region raised it,
its weight and its grade.  A line is taken whole or refused under the first rule it
broke, and a refused line never reaches the ledger.
"""

from __future__ import annotations

import re

from . import Ledger, GRADES

_SCOPE = re.compile(r"^img-[a-z]{3,7}[0-9]{1,2}$")
_SIGNAL = re.compile(r"^[a-z]{2,8}-[0-9a-f]{4}$")


def read(lines, ledger=None):
    """Split raw lines into records; returns ``(records, refused)``."""
    ledger = Ledger() if ledger is None else ledger
    records = []
    refused = {}

    def refuse(code):
        refused[code] = refused.get(code, 0) + 1

    for line in lines:
        ledger.charge(1)
        parts = line.strip().split("|")
        if len(parts) != 4:
            refuse("bad_shape")
            continue
        scope, signal, weight_text, grade = parts
        if not _SCOPE.match(scope):
            refuse("bad_image")
            continue
        if not _SIGNAL.match(signal):
            refuse("bad_region")
            continue
        if not weight_text.isdigit():
            refuse("bad_gap")
            continue
        weight = int(weight_text)
        if not 1 <= weight <= 16:
            refuse("bad_gap")
            continue
        if grade not in GRADES:
            refuse("bad_state")
            continue
        ledger.charge(1)
        records.append(
            {
                "id": len(records),
                "image": scope,
                "region": signal,
                "gap": weight,
                "state": grade,
            }
        )
    return records, refused
