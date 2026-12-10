"""Detection accuracy of a scan against ground truth (labels.csv).

A project may ship a labels.csv listing the vulnerabilities that are really in
it (the lab app does: one row per pattern). This compares a scan's findings
with that list, per tool (Semgrep = SAST, ZAP = DAST, and both combined), as a
confusion matrix.

Unit of comparison: one cell = pattern + file + handler function, the same
identity the correlator gives a finding (its fingerprint). Every function in
the project, plus module level of each file, crossed with the three patterns,
is one cell. A cell is positive when labels.csv lists a vulnerability in it,
negative otherwise. Counting negatives too is what makes accuracy defined.
"""
from __future__ import annotations

import csv
import json
import pathlib
from urllib.parse import urlparse

from framework import correlate, db
from framework.normaliser import CWE_TO_PATTERN

LABELS = "labels.csv"
REQUIRED = ("pattern", "cwe", "file", "line")      # route and note are optional
PATTERNS = sorted(set(CWE_TO_PATTERN.values()))
TOOLS = ("semgrep", "zap", "combined")


def load_labels(project: pathlib.Path) -> list[dict] | None:
    """Rows of project/labels.csv, with `file` relative to the project; or None."""
    path = project / LABELS
    if not path.is_file():
        return None
    with open(path, newline="", encoding="utf-8") as f:
        rows = [dict(r) for r in csv.DictReader(f)]
    for n, r in enumerate(rows, start=2):
        missing = [c for c in REQUIRED if not (r.get(c) or "").strip()]
        if missing or not r["line"].strip().isdigit():
            raise SystemExit(f"{path}, line {n}: needs {', '.join(REQUIRED)} "
                             f"(missing or not a number: {', '.join(missing) or 'line'})")
        parts = pathlib.PurePosixPath(r["file"].replace("\\", "/")).parts
        # labels.csv may name files from the repository root (lab_app/app.py);
        # findings name them from the project root (app.py).
        if len(parts) > 1 and parts[0] == project.name and not (project / parts[0]).exists():
            parts = parts[1:]
        r["file"] = pathlib.PurePosixPath(*parts).as_posix()
        r["line"] = int(r["line"])
    return rows


def _metrics(tp: int, fp: int, fn: int, tn: int) -> dict:
    def ratio(a, b):
        return round(a / b, 4) if b else None
    precision, recall = ratio(tp, tp + fp), ratio(tp, tp + fn)
    f1 = (round(2 * precision * recall / (precision + recall), 4)
          if precision and recall else (0.0 if precision is not None and recall is not None else None))
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "accuracy": ratio(tp + tn, tp + fp + fn + tn),
            "precision": precision, "recall": recall, "f1": f1}


def evaluate(project: str | pathlib.Path, findings: list[dict], tools: dict) -> dict | None:
    """Compare `findings` (rows of one scan) with project/labels.csv.

    Returns None when the project has no labels.csv. `tools` is the scan's
    tool_versions; ZAP is reported as not run when the scan did not use it.
    """
    project = pathlib.Path(project)
    labels = load_labels(project)
    if labels is None:
        return None
    funcs = correlate.functions(str(project))

    def handler(file: str, line: int | None, url: str | None) -> str | None:
        if file and line:
            h = correlate.handler_at(funcs, file, line)
            return h.name if h else correlate.MODULE
        if url:
            h = correlate.route_for_url(funcs, url)
            return h.name if h else None
        return None

    files = {f.file for f in funcs} | {r["file"] for r in labels}
    places = {(f.file, f.name) for f in funcs} | {(file, correlate.MODULE) for file in files}
    cells = {(p, file, h) for p in PATTERNS for file, h in places}

    truth = {}
    for r in labels:
        key = (r["pattern"], r["file"], handler(r["file"], r["line"], None))
        truth[key] = r

    predicted = {tool: {} for tool in TOOLS}
    for f in findings:
        h = handler(f["file"], f["line"], f["url"])
        # A ZAP finding on a route we could not map stays a cell of its own.
        key = ((f["pattern"], f["file"], h) if h is not None
               else (f["pattern"], None, urlparse(f["url"] or "").path))
        cells.add(key)
        sources = set((f["sources"] or "").split("+"))
        for tool in ("semgrep", "zap"):
            if tool in sources:
                predicted[tool].setdefault(key, f)
        predicted["combined"].setdefault(key, f)

    zap_run = not str(tools.get("zap", "not run")).startswith("not run")
    result = {"labels_file": str(project / LABELS), "cells": len(cells),
              "positives": len(truth), "tools": {}, "labels": [], "false_positives": []}
    for tool in TOOLS:
        if tool == "zap" and not zap_run:
            result["tools"][tool] = None
            continue
        pred = set(predicted[tool])
        tp = len(pred & set(truth))
        fp = len(pred - set(truth))
        fn = len(set(truth) - pred)
        result["tools"][tool] = _metrics(tp, fp, fn, len(cells) - tp - fp - fn)

    for key, r in truth.items():
        hit = predicted["combined"].get(key)
        result["labels"].append({
            **{k: r.get(k) or None for k in ("pattern", "cwe", "file", "line", "route", "note")},
            "semgrep": key in predicted["semgrep"],
            "zap": (key in predicted["zap"]) if zap_run else None,
            "finding": hit["id"] if hit else None,
        })
    for key, f in predicted["combined"].items():
        if key not in truth:
            result["false_positives"].append({
                "finding": f["id"], "pattern": f["pattern"], "file": f["file"],
                "line": f["line"], "url": f["url"], "sources": f["sources"]})
    return result


def for_scan(scan_id: int) -> dict | None:
    """evaluate() for a stored scan, or None if its project has no labels.csv."""
    con = db.connect()
    try:
        scan = con.execute(
            "SELECT s.tool_versions, p.path FROM scans s JOIN projects p ON p.id = s.project_id"
            " WHERE s.id = ?", (scan_id,)).fetchone()
        if scan is None:
            raise SystemExit(f"no scan {scan_id}")
        findings = [dict(r) for r in con.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY id", (scan_id,))]
    finally:
        con.close()
    return evaluate(scan["path"], findings, json.loads(scan["tool_versions"] or "{}"))


def fmt(value) -> str:
    """A metric for display: 0.6667 -> '0.67', None -> '-'."""
    return "-" if value is None else f"{value:.2f}"
