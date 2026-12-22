"""Detection accuracy: compare a scan's findings with the project's labels.csv.

A project may ship a labels.csv listing the vulnerabilities really present in
it (the lab app does: one row per pattern). This turns a scan into a
confusion matrix against that ground truth.

Unit of comparison, a "cell": pattern + file + handler function -- the same
identity a finding's fingerprint uses. Every function in the project, plus
each file's module level, crossed with the three patterns, is one cell. A
cell is positive when labels.csv lists a vulnerability in it. Counting the
negative cells too is what makes true negatives, and so accuracy, defined.
"""
from __future__ import annotations

import csv
from pathlib import Path, PurePosixPath

from framework import VulnFixError, correlate, db
from framework.normaliser import CWE_TO_PATTERN

LABELS = "labels.csv"
REQUIRED = ("pattern", "cwe", "file", "line")      # route and note are optional
PATTERNS = sorted(set(CWE_TO_PATTERN.values()))


def load_labels(project: str | Path) -> list[dict] | None:
    """Rows of project/labels.csv with `file` relative to the project, or None."""
    project = Path(project)
    path = project / LABELS
    if not path.is_file():
        return None
    with open(path, newline="", encoding="utf-8") as f:
        rows = [dict(r) for r in csv.DictReader(f)]
    for n, r in enumerate(rows, start=2):
        missing = [c for c in REQUIRED if not (r.get(c) or "").strip()]
        if missing or not r["line"].strip().isdigit():
            raise VulnFixError(f"{path}, line {n}: needs {', '.join(REQUIRED)} "
                               f"(missing or not a number: {', '.join(missing) or 'line'})")
        parts = PurePosixPath(r["file"].replace("\\", "/")).parts
        # labels.csv may name files from the repository root (lab_app/app.py);
        # findings name them from the project root (app.py).
        if len(parts) > 1 and parts[0] == project.name and not (project / parts[0]).exists():
            parts = parts[1:]
        r["file"] = PurePosixPath(*parts).as_posix()
        r["line"] = int(r["line"])
    return rows


def metrics(tp: int, fp: int, fn: int, tn: int) -> dict:
    """Accuracy, precision, recall and F1 from confusion-matrix counts."""
    def ratio(a: int, b: int) -> float | None:
        """a / b rounded to 4 places, or None when b is 0."""
        return round(a / b, 4) if b else None
    precision, recall = ratio(tp, tp + fp), ratio(tp, tp + fn)
    if precision is None or recall is None:
        f1 = None
    else:
        f1 = round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "accuracy": ratio(tp + tn, tp + fp + fn + tn),
            "precision": precision, "recall": recall, "f1": f1}


def evaluate(project: str | Path, findings: list[dict]) -> dict | None:
    """Compare `findings` (rows of one scan) with project/labels.csv.

    Returns None when the project has no labels.csv. Otherwise: the cell
    counts, the metrics, each label with whether it was found, and the
    findings that match no label (false positives).
    """
    labels = load_labels(project)
    if labels is None:
        return None
    funcs = correlate.functions(project)

    def cell(pattern: str, file: str, line: int) -> tuple[str, str, str]:
        """The (pattern, file, handler) cell that contains `line`."""
        h = correlate.handler_at(funcs, file, line)
        return pattern, file, h.name if h else correlate.MODULE

    files = {f.file for f in funcs} | {r["file"] for r in labels}
    places = {(f.file, f.name) for f in funcs} | {(file, correlate.MODULE) for file in files}
    cells = {(p, file, h) for p in PATTERNS for file, h in places}

    truth = {cell(r["pattern"], r["file"], r["line"]): r for r in labels}
    predicted: dict[tuple, dict] = {}
    for f in findings:
        if f["file"] and f["line"]:
            key = cell(f["pattern"], f["file"], f["line"])
            cells.add(key)
            predicted.setdefault(key, f)

    tp = len(predicted.keys() & truth.keys())
    fp = len(predicted.keys() - truth.keys())
    fn = len(truth.keys() - predicted.keys())
    return {
        "labels_file": str(Path(project) / LABELS),
        "cells": len(cells),
        "positives": len(truth),
        "metrics": metrics(tp, fp, fn, len(cells) - tp - fp - fn),
        "labels": [{**{k: r.get(k) or None for k in ("pattern", "cwe", "file", "line", "route", "note")},
                    "found": key in predicted,
                    "finding": predicted[key]["id"] if key in predicted else None}
                   for key, r in truth.items()],
        "false_positives": [{"finding": f["id"], "pattern": f["pattern"], "file": f["file"],
                             "line": f["line"]}
                            for key, f in predicted.items() if key not in truth],
    }


def for_scan(scan_id: int) -> dict | None:
    """evaluate() for a stored scan, or None if its project has no labels.csv."""
    with db.transaction() as con:
        scan = db.get_scan(con, scan_id)
        if scan is None:
            raise VulnFixError(f"no scan {scan_id}")
        findings = [dict(r) for r in db.findings_for_scan(con, scan_id)]
    return evaluate(scan["project_path"], findings)
