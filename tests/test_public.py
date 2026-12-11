"""Public checks for the address layout entropy checks ledger.

The export is generated deterministically, so a failure is reproducible.  These
checks pin the contract the counted targets rest on: what a batch reports about
itself, what a row looks like, how the floor and the cap trim a row list, and that a
broken line never reaches the ledger.
"""

from __future__ import annotations

import json
import random
import re

from aslc import GRADES, pipeline

CORPUS = 300
BAD = 16
QUERIES = 22
CAPACITY = 5

LARGE_CORPUS = 3000
LARGE_BAD = 160
LARGE_QUERIES = 220

ACCEPTED = CORPUS - BAD
LARGE_ACCEPTED = LARGE_CORPUS - LARGE_BAD

SCOPES = (
    "img-ntdll11",
    "img-kernel32",
    "img-ucrt1",
    "img-winhttp2",
    "img-combase1",
    "img-dwrite2",
    "img-dxgi1",
    "img-ole32",
    "img-shell1",
    "img-user32",
    "img-gdi32",
    "img-msvcrt1",
    "img-crypt32",
    "img-sechost1",
    "img-advapi7",
    "img-wshelp2",
    "img-iphlp4",
    "img-version1",
    "img-setup9",
    "img-ntdll12",
)
SIGNALS = (
    "heap-7f2a",
    "stack-1c30",
    "libs-0a91",
    "mmap-3be2",
    "tls-9d10",
    "jump-4c07",
    "shim-2e55",
    "guard-6a13",
)
FLOORS = (0, 1, 2, 3, 5)
LIMITS = (1, 2, 3, 5, 8)
CAPACITIES = (0, 1, 2, 5)

EXPECTED_FIELDS = {
    "accepted",
    "rejected",
    "reject_reasons",
    "records",
    "images",
    "regions",
    "requests",
    "served",
    "memo_hits",
    "memo_misses",
    "grade_split",
    "top_images",
    "version",
}

_SCOPE_RE = re.compile("^img-[a-z]{3,7}[0-9]{1,2}$")
_SIGNAL_RE = re.compile("^[a-z]{2,8}-[0-9a-f]{4}$")


def make_lines(seed, n):
    """Deterministic export for the checks: images first, then a seeded spread."""
    rng = random.Random(seed)
    other = [name for name in GRADES if name != "weak"]
    out = []
    for position in range(n):
        if position < len(SCOPES):
            scope = SCOPES[position]
        else:
            scope = rng.choice(SCOPES)
        signal = rng.choice(SIGNALS)
        grade = "weak" if rng.random() < 0.55 else rng.choice(other)
        out.append("|".join([
            scope,
            signal,
            str(rng.randint(1, 16)),
            grade,
        ]))
    return out


def bad_lines():
    """Sixteen broken layout readings, spread over the five refusal codes."""
    return [
        "only|three|parts",
        "img-ntdll11|heap-7f2a|9|weak|extra",
        "img-ntdll11|heap-7f2a|9",
        "IMG-ntdll11|heap-7f2a|9|weak",
        "img-ntdll|heap-7f2a|9|weak",
        "img-ntdll111|heap-7f2a|9|weak",
        "img-ntdll11|Heap-7f2a|9|weak",
        "img-ntdll11|heap-7F2A|9|weak",
        "img-ntdll11|heap-7f2|9|weak",
        "img-ntdll11|heap-7f2a|0|weak",
        "img-ntdll11|heap-7f2a|17|weak",
        "img-ntdll11|heap-7f2a|x|weak",
        "img-ntdll11|heap-7f2a|-4|weak",
        "img-ntdll11|heap-7f2a|9|WEAK",
        "img-ntdll11|heap-7f2a|9|partial",
        "img-ntdll11|heap-7f2a|9|weakk",
    ]


def malformed_24():
    """Twenty four broken lines spread over the five refusal codes."""
    return [
        "only|three|parts",
        "img-ntdll11|heap-7f2a|9",
        "img-ntdll11|heap-7f2a|9|weak|extra",
        "",
        "   ",
        "single-token",
        "IMG-ntdll11|heap-7f2a|9|weak",
        "img-ntdll|heap-7f2a|9|weak",
        "img_ntdll11|heap-7f2a|9|weak",
        "img-ntdll111|heap-7f2a|9|weak",
        "img-ntdll11|Heap-7f2a|9|weak",
        "img-ntdll11|heap-7F2A|9|weak",
        "img-ntdll11|heap-7f2|9|weak",
        "img-ntdll11|heap-7f2a|0|weak",
        "img-ntdll11|heap-7f2a|17|weak",
        "img-ntdll11|heap-7f2a|x|weak",
        "img-ntdll11|heap-7f2a|-4|weak",
        "img-ntdll11|heap-7f2a| 9|weak",
        "img-ntdll11|heap-7f2a|9|WEAK",
        "img-ntdll11|heap-7f2a|9|partial",
        "img-ntdll11|heap-7f2a|9|weakk",
        "img-ntdll11|heap-7f2a|9|",
        "img-ntdll11|heap-7f2a|9|wea",
        "img-ntdll11|heap-7f2a|9|okayx",
    ]


def batch_with_rejects(seed, total, bad):
    good = make_lines(seed, total - bad)
    half = len(good) // 2
    noisy = bad_lines() * (bad // len(bad_lines()))
    return good[:half] + noisy + good[half:]


def parse_reference(lines):
    """Independent reading of a batch, used as ground truth."""
    records = []
    for line in lines:
        parts = line.strip().split("|")
        if len(parts) != 4:
            continue
        scope, signal, weight_text, grade = parts
        if not _SCOPE_RE.match(scope):
            continue
        if not _SIGNAL_RE.match(signal):
            continue
        if not weight_text.isdigit():
            continue
        weight = int(weight_text)
        if not 1 <= weight <= 16:
            continue
        if grade not in GRADES:
            continue
        records.append(
            {
                "id": len(records),
                "image": scope,
                "region": signal,
                "gap": weight,
                "state": grade,
            }
        )
    return records


def reference_rows(records, spec):
    """Independent answer to one question, from records only."""
    hits = {}
    peaks = {}
    for record in records:
        if record["image"] != spec["image"]:
            continue
        if record["state"] != spec["state"]:
            continue
        signal = record["region"]
        hits[signal] = hits.get(signal, 0) + 1
        if record["gap"] > peaks.get(signal, 0):
            peaks[signal] = record["gap"]
    total = sum(hits.values())
    rows = [
        {
            "region": signal,
            "hits": count,
            "peak": peaks[signal],
            "share": 0 if total == 0 else count * 1000 // total,
        }
        for signal, count in hits.items()
        if count >= spec["floor"]
    ]
    rows.sort(key=lambda row: (-row["hits"], -row["peak"], row["region"]))
    return rows[: spec["limit"]]


def spec_at(scope, grade, floor, limit):
    return {"image": scope, "state": grade, "floor": floor, "limit": limit}


def make_specs(seed, n, limit=None):
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        out.append(spec_at(rng.choice(SCOPES), rng.choice(GRADES), rng.choice(FLOORS),
                           limit if limit is not None else rng.choice(LIMITS)))
    return out


def f1(got, want):
    got_items = {row["region"] for row in got}
    want_items = {row["region"] for row in want}
    if not want_items:
        return 1.0 if not got_items else 0.0
    if not got_items:
        return 0.0
    common = len(got_items & want_items)
    if not common:
        return 0.0
    precision = common / len(got_items)
    recall = common / len(want_items)
    return 2 * precision * recall / (precision + recall)


BAD_SPECS = [
    "not a question",
    None,
    9,
    {},
    {"image": SCOPES[0], "floor": 1, "limit": 3},
    {"image": SCOPES[0], "state": "weak", "floor": 1, "limit": 3, "hits": 1},
    {"image": "", "state": "weak", "floor": 1, "limit": 3},
    {"image": "weak", "floor": 1, "limit": 3},
    {"image": SCOPES[0].upper(), "state": "weak", "floor": 1, "limit": 3},
    {"image": SCOPES[0], "state": "weak", "floor": -1, "limit": 3},
    {"image": SCOPES[0], "state": "weak", "floor": 12 + 1, "limit": 3},
    {"image": SCOPES[0], "state": "weak", "floor": 1, "limit": 0},
    {"image": SCOPES[0], "state": "weak", "floor": 1, "limit": 16 + 1},
    {"image": SCOPES[0], "state": True, "floor": 1, "limit": 3},
    {"image": SCOPES[0], "state": "weak", "floor": True, "limit": 3},
    {"image": SCOPES[0], "state": "weak", "floor": 1, "limit": True},
]



def test_batch_reports_taken_and_refused():
    lines = make_lines(11, 48) + bad_lines()
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert report["accepted"] == 48
    assert report["rejected"] == BAD
    assert report["records"] == 48
    assert sum(report["reject_reasons"].values()) == BAD


def test_row_shape_and_ranking():
    lines = make_lines(12, 240)
    reference = parse_reference(lines)
    state = pipeline.open_batch(lines)
    spec = spec_at(SCOPES[0], "weak", 1, 5)
    answer = pipeline.ask(state, spec)
    assert answer["ok"] is True
    rows = answer["rows"]
    assert isinstance(rows, list)
    assert rows
    assert len(rows) <= 5
    for row in rows:
        assert set(row) == {"region", "hits", "peak", "share"}
        assert isinstance(row["hits"], int) and not isinstance(row["hits"], bool)
        assert isinstance(row["peak"], int)
        assert isinstance(row["share"], int)
        assert row["hits"] >= 1
        assert row["peak"] >= 1
        assert 0 <= row["share"] <= 1000
    assert [(row["region"], row["hits"], row["peak"], row["share"]) for row in rows] == [
        (row["region"], row["hits"], row["peak"], row["share"]) for row in reference_rows(reference, spec)
    ]
    order = [(-row["hits"], -row["peak"], row["region"]) for row in rows]
    assert order == sorted(order)


def test_floor_and_limit_trim_the_row_list():
    lines = make_lines(13, 200)
    reference = parse_reference(lines)
    state = pipeline.open_batch(lines)
    for floor in FLOORS:
        spec = spec_at(SCOPES[1], "weak", floor, 16)
        got = pipeline.ask(state, spec)["rows"]
        assert got == reference_rows(reference, spec), floor
        assert all(row["hits"] >= floor for row in got), floor


def test_refused_lines_stay_out_of_the_ledger():
    good = make_lines(14, 32)
    lines = good[:16] + bad_lines() + good[16:]
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert report["accepted"] == 32
    assert report["rejected"] == BAD
    assert report["records"] == 32
    assert len(state["index"]["records"]) == 32


def test_summary_columns():
    lines = make_lines(15, 64)
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert set(report) == EXPECTED_FIELDS
    assert report["version"] == "1"
    assert report["accepted"] == 64
    assert isinstance(report["top_images"], list)
    assert len(report["top_images"]) <= 3
    assert json.loads(pipeline.text(state)) == report
