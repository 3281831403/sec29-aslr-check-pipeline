"""Layout entropy ledger.

Stages exchange plain dicts; these shapes are the frozen contract:

    Record = {"id": int, "image": str, "region": str, "gap": int,
              "state": str}
    Row    = {"region": str, "hits": int, "peak": int, "share": int}
    Spec   = {"image": str, "state": str, "floor": int, "limit": int}

One line is a reading the layout prober wrote: which image it sampled, which
region it measured, how many bits of entropy the base came up short (one to
sixteen), and whether the prober called the region weak, acceptable or fixed by
the platform.

Every stage charges abstract work units for what it touches.  A caller may hand
in a :class:`Ledger`; without one the stage keeps a throw-away counter, so two
passes over one batch read the same.
"""

from __future__ import annotations

__all__ = ["Ledger", "SLOT", "GRADES", "__version__"]

__version__ = "1"

GRADES = (("weak", "ok", "fixed"))

SLOT = {name: position for position, name in enumerate(GRADES)}


class Ledger:
    """Counts abstract work units charged by the stages that touch a line."""

    __slots__ = ("units",)

    def __init__(self):
        self.units = 0

    def charge(self, amount=1):
        amount = int(amount)
        if amount > 0:
            self.units += amount

    def reset(self):
        self.units = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Ledger(units=%d)" % self.units
