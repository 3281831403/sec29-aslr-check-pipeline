"""Bounded store for answered row lists.

Keys are the four facts a caller asks with.  A stored list never leaves the store by
reference: fetch and keep both copy, so a caller that edits its answer cannot poison
the next one.
"""

from __future__ import annotations

from collections import OrderedDict


class Shelf:
    """A bounded store for answered row lists."""

    def __init__(self, capacity=5):
        self.capacity = int(capacity)
        self._items = OrderedDict()
        self.hits = 0
        self.misses = 0

    def fetch(self, key):
        if key in self._items:
            self.hits += 1
            self._items.move_to_end(key)
            return [dict(row) for row in self._items[key]]
        self.misses += 1
        return None

    def keep(self, key, rows):
        if self.capacity <= 0:
            return
        if key in self._items:
            self._items.move_to_end(key)
        elif len(self._items) >= self.capacity:
            self._items.popitem(last=False)
        self._items[key] = [dict(row) for row in rows]

    def stats(self):
        return {"hits": self.hits, "misses": self.misses, "size": len(self._items)}
