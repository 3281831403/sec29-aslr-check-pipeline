"""End to end wiring for one address layout entropy checks export.

``open_batch`` turns raw lines into the state later calls work against; ``ask``
answers one question; ``summary`` and ``text`` expose the batch summary.  A refused
question never reaches the question stage, so it cannot move a counter or warm the
store.
"""

from __future__ import annotations

from . import Ledger
from .cache import Shelf
from . import index as index_mod
from . import ingest as ingest_mod
from . import query as query_mod
from . import report as report_mod

DEFAULT_CAPACITY = 5


def open_batch(lines, capacity=DEFAULT_CAPACITY, ledger=None):
    """Build the state for a batch of raw lines."""
    intake_ledger = Ledger() if ledger is None else ledger
    records, refused = ingest_mod.read(lines, intake_ledger)
    table = index_mod.build(records, intake_ledger)
    return {
        "capacity": int(capacity),
        "records": records,
        "index": table,
        "shelf": Shelf(int(capacity)),
        "ledger": Ledger(),
        "stats": {
            "seen": len(lines),
            "accepted": len(records),
            "rejected": sum(refused.values()),
            "reject_reasons": refused,
            "requests": 0,
            "served": 0,
        },
    }


def ask(state, spec):
    """Answer one question; ``{"ok": bool, "reason": str, "rows": [...]}``."""
    ok, reason = query_mod.valid(spec)
    if not ok:
        return {"ok": False, "reason": reason, "rows": []}
    state["stats"]["requests"] += 1
    rows = query_mod.run(state["index"], state["shelf"], spec, state["ledger"])
    state["stats"]["served"] += 1
    return {"ok": True, "reason": "", "rows": rows}


def summary(state):
    """Return the batch summary for a state."""
    return report_mod.build(state)


def text(state):
    """Return the rendered batch summary for a state."""
    return report_mod.render(report_mod.build(state))
