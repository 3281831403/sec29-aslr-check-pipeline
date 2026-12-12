"""Batch summary.

Thirteen fixed keys and nothing else: what was taken, what was refused and why, how
many images and regions the batch covers, the two store counters, the grade split, the busiest
images and a version.  The text form is the same document with sorted keys, so two passes
over one batch render the same line.
"""

from __future__ import annotations

import json

from . import GRADES


def _busiest(index):
    counts = {}
    for record in index["records"]:
        if record["state"] != "weak":
            continue
        key = record["image"]
        counts[key] = counts.get(key, 0) + 1
    return sorted(counts, key=lambda key: (-counts[key], key))[:3]


def build(state):
    """Collect the counters for a batch."""
    stats = state["stats"]
    store = state["shelf"].stats()
    index = state["index"]
    split = {grade: 0 for grade in GRADES}
    for record in index["records"]:
        split[record["state"]] += 1
    return {
        "accepted": int(stats.get("accepted", 0)),
        "rejected": int(stats.get("rejected", 0)),
        "reject_reasons": dict(sorted(stats.get("reject_reasons", {}).items())),
        "records": len(index["records"]),
        "images": len(index["keys"]),
        "regions": len({signal for slot in index["cells"].values() for signal in slot}),
        "requests": int(stats.get("requests", 0)),
        "served": int(stats.get("served", 0)),
        "memo_hits": store["hits"],
        "memo_misses": store["misses"],
        "grade_split": split,
        "top_images": _busiest(index),
        "version": "1",
    }


def render(report):
    """Render a summary as text."""
    return json.dumps(report, indent=1, sort_keys=True)
