"""Tests for the Excel report (framework/report_xlsx.py)."""
import copy
import re
import zipfile

import openpyxl

from framework import approval, db, report, report_xlsx
from tests.conftest import answers

FORMULA = '=HYPERLINK("http://evil.example","click")'
DDE = "=cmd|' /C calc'!A0"
DIFF = ("--- a/app.py\n+++ b/app.py\n@@ -26,1 +26,1 @@\n"
        "-        f\"SELECT id, name FROM users WHERE name = '{name}'\"\n"
        "+        \"SELECT id, name FROM users WHERE name = ?\", (name,)\n")


def finding(**kw) -> dict:
    f = {"id": 1, "priority": 2, "pattern": "sqli", "cwe": "CWE-89", "severity": "high",
         "file": "app.py", "line": 26, "url": None, "param": None, "sources": "semgrep",
         "ml_score": 0.87, "status": "validated"}
    f.update(kw)
    return f


def validation(**kw) -> dict:
    v = {"id": 1, "targeted_pass": 1, "regression_pass": 1, "rescan_clean": 1,
         "original_untouched": 1, "seconds": 4.21, "log": "targeted test: PASS"}
    v.update(kw)
    return v


def approval_row(validations, **kw) -> dict:
    a = {"id": 1, "decision": "approved", "approver": "Tester", "decided_at": "2026-12-10T09:00:00+00:00",
         "reason": "parameterised query", "patch_hash": "p" * 64, "snapshot_hash": "s" * 64,
         "validations": validations}
    a.update(kw)
    return a


def patch(f, approvals, **kw) -> dict:
    p = {"id": f["id"], "finding": f, "diff": DIFF, "patch_hash": "p" * 64,
         "created_at": "2026-12-10T08:59:00+00:00", "approvals": approvals}
    p.update(kw)
    return p


def metrics(tp, fp, fn, tn) -> dict:
    total = tp + fp + fn + tn
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "accuracy": (tp + tn) / total,
            "precision": 1.0, "recall": 1.0, "f1": 1.0}


def sample() -> dict:
    """A report._collect() result: one validated patch, one awaiting a decision."""
    sqli = finding()
    xss = finding(id=2, priority=1, pattern="xss", cwe="CWE-79", line=37,
                  url="http://127.0.0.1:5000/hello?name=<script>alert(1)</script>",
                  param=FORMULA, sources="semgrep+zap", ml_score=None, status="patch_proposed")
    return {
        "scan": {"id": 1, "project_name": "lab_app", "project_path": "D:/lab_app",
                 "authorised_by": "Tester", "authorised_at": "2026-12-10T08:00:00+00:00",
                 "started_at": "2026-12-10T08:00:01+00:00", "snapshot_hash": "s" * 64},
        "tools": {"semgrep": "1.188.0", "zap": "not run (no --target)"},
        "findings": [xss, sqli],
        "patches": [
            patch(sqli, [approval_row([validation(log="\x1b[31mrescan\x1b[0m: PASS\x00\x07")],
                                      reason=DDE)]),
            patch(xss, []),
        ],
        "generated": "2026-12-10T10:00:00+00:00",
        "evaluation": {
            "labels_file": "D:/lab_app/labels.csv", "cells": 33, "positives": 3,
            "tools": {"semgrep": metrics(3, 0, 0, 30), "zap": None, "combined": metrics(3, 0, 0, 30)},
            "labels": [{"pattern": "sqli", "cwe": "CWE-89", "file": "app.py", "line": 26,
                        "route": "/user", "note": "f-string query", "semgrep": True,
                        "zap": None, "finding": 1}],
            "false_positives": [],
        },
        "ml": {
            "dataset": {"name": "DetectVul/Vudenc", "revision": "64202e5d", "train_statements": 1000,
                        "train_functions": 120, "test_statements": 200,
                        "unseen_test_statements": 42, "train_positive_rate": 0.046},
            "model": {"kind": "TF-IDF + LogisticRegression", "params": {"C": 1.0},
                      "sklearn": "1.10.0", "trained_at": "2026-12-10T09:30:00+00:00", "threshold": 0.5},
            "test": {"accuracy": 0.71, "precision": 0.4, "recall": 0.5, "f1": 0.44, "roc_auc": 0.8,
                     "average_precision": 0.42, "majority_baseline_accuracy": 0.9, "support": 42,
                     "positives": 4, "confusion_matrix": [[28, 10], [2, 2]]},
            "test_all": {"accuracy": 0.93, "precision": 0.8, "recall": 0.7, "f1": 0.75, "roc_auc": 0.95,
                         "majority_baseline_accuracy": 0.95, "support": 200, "positives": 10,
                         "confusion_matrix": [[185, 5], [3, 7]]},
            "by_class": {"2": {"support": 1, "recall": 0.0}, "1": {"support": 3, "recall": 0.67}},
            "notes": ["Split: the dataset's own train/test split by function."],
        },
    }


def rows(ws) -> list[tuple]:
    """Each row's values, without trailing empty cells."""
    out = []
    for r in ws.iter_rows(values_only=True):
        r = list(r)
        while r and r[-1] is None:
            r.pop()
        out.append(tuple(r))
    return out


def build(tmp_path, data=None):
    path = tmp_path / "out" / "report.xlsx"
    report_xlsx.write(sample() if data is None else data, path)
    return path, openpyxl.load_workbook(path)


def test_writes_one_sheet_per_topic(tmp_path):
    path, wb = build(tmp_path)
    assert path.exists()
    assert wb.sheetnames == ["Summary", "Findings", "Patches", "Validation logs",
                             "Detection accuracy", "ML model", "Limitations"]
    summary = rows(wb["Summary"])
    assert ("Authorised by", "Tester") in summary
    assert ("SAST (Semgrep)", "1.188.0") in summary
    assert ("DAST (ZAP)", "not run (no --target)") in summary
    assert ("Found by: semgrep+zap", 1) in summary
    assert ("ML model accuracy (unseen test statements)", 0.71) in summary


def test_findings_keep_numbers_as_numbers(tmp_path):
    _, wb = build(tmp_path)
    table = rows(wb["Findings"])
    header = table.index(tuple(report_xlsx.FINDING_COLUMNS))
    assert table[header + 2] == (1, 2, "sqli", "CWE-89", "high", "app.py:26", None, None,
                                 "semgrep", 0.87, "validated")
    assert wb["Findings"].auto_filter.ref and wb["Findings"].freeze_panes


def test_untrusted_text_is_never_a_formula(tmp_path):
    path, wb = build(tmp_path)
    with zipfile.ZipFile(path) as z:
        sheets = [n for n in z.namelist() if n.startswith("xl/worksheets/sheet")]
        assert sheets
        for name in sheets:
            assert not re.search(rb"<f[ >]", z.read(name)), f"formula in {name}"
    cells = [c for ws in wb for r in ws.iter_rows() for c in r if c.value in (FORMULA, DDE)]
    assert len(cells) == 2 and all(c.data_type == "s" for c in cells)


def test_control_characters_are_removed_and_long_text_is_capped(tmp_path):
    data = sample()
    data["patches"][1]["diff"] = "+" + "x" * 40000
    _, wb = build(tmp_path, data)
    logs = rows(wb["Validation logs"])
    assert (1, 1, "pass", "rescan: PASS") in logs
    diffs = [c.value for r in wb["Patches"].iter_rows() for c in r
             if isinstance(c.value, str) and c.value.startswith("+xxx")]
    assert len(diffs[0]) == report_xlsx.MAX_CELL and diffs[0].endswith(report_xlsx.TRUNCATED)


def test_patches_show_the_decision_and_the_developers_next_step(tmp_path):
    data = sample()
    old = patch(finding(), [approval_row([validation(targeted_pass=0)])], id=0)
    data["patches"].insert(0, old)
    _, wb = build(tmp_path, data)
    table = rows(wb["Patches"])
    header = table.index(tuple(report_xlsx.PATCH_COLUMNS))
    by_patch = {r[0]: dict(zip(report_xlsx.PATCH_COLUMNS, r)) for r in table[header + 1:] if r}
    assert by_patch[0]["Developer next step"] == "none: superseded by patch 1"
    assert by_patch[0]["Targeted test"] == "fail"
    done = by_patch[1]
    assert (done["Decision"], done["Approver"], done["Reason"]) == ("approved", "Tester", DDE)
    assert (done["Targeted test"], done["Original untouched"], done["Seconds"]) == ("pass", "yes", 4.21)
    assert done["Developer next step"].startswith("apply out/patch_1.diff")
    assert done["Diff"] == DIFF
    waiting = by_patch[2]
    assert waiting["Decision"] == "awaiting decision" and waiting["Targeted test"] == "not run"
    assert waiting["Developer next step"].startswith("decide: python -m framework.cli approve --patch 2")


def test_next_step_follows_the_lifecycle():
    latest = {1: 1}
    f = finding(status="approved")
    assert report_xlsx._next_step(patch(f, [approval_row([])]), latest).startswith("validate:")
    rejected = approval_row([], decision="rejected")
    assert report_xlsx._next_step(patch(f, [rejected]), latest) == "rejected: fix by hand"
    failed = approval_row([validation(rescan_clean=0)])
    assert report_xlsx._next_step(patch(f, [failed]), latest).startswith("validation failed")
    gone = finding(status="resolved")
    assert report_xlsx._next_step(patch(gone, []), latest).startswith("none: a later scan")


def test_detection_accuracy_has_a_confusion_matrix_per_tool_that_ran(tmp_path):
    _, wb = build(tmp_path)
    ws = wb["Detection accuracy"]
    table = rows(ws)
    assert ("SAST (Semgrep)", 3, 0, 0, 30, 1.0, 1.0, 1.0, 1.0) in table
    assert ("DAST (ZAP)", "not run in this scan") in table
    assert table.count(("SAST (Semgrep)", "Predicted: not vulnerable", "Predicted: vulnerable")) == 1
    assert not any(r[:1] == ("DAST (ZAP)",) and len(r) == 3 for r in table)   # no ZAP matrix
    assert table.count(("Actual: not vulnerable", 30, 0)) == 2               # Semgrep + combined
    assert table.count(("Actual: vulnerable", 0, 3)) == 2
    tp = next(c for r in ws.iter_rows() for c in r if c.value == 3 and c.column == 3
              and ws.cell(c.row, 1).value == "Actual: vulnerable")
    fn = ws.cell(tp.row, 2)
    assert tp.fill.fgColor.rgb.endswith(report_xlsx.GOOD.fgColor.rgb[-6:])
    assert fn.fill.fgColor.rgb.endswith(report_xlsx.BAD.fgColor.rgb[-6:])
    assert ("sqli", "CWE-89", "app.py", 26, "/user", "f-string query", "yes", "not run", 1) in table


def test_ml_sheet_leads_with_unseen_statements(tmp_path):
    _, wb = build(tmp_path)
    table = rows(wb["ML model"])
    assert ("Metric", "Unseen test statements (headline)", "All test statements (inflated)") in table
    assert ("Accuracy", 0.71, 0.93) in table
    assert ("Majority-class baseline accuracy", 0.9, 0.95) in table
    assert ("Average precision", 0.42, "-") in table           # missing in test_all
    assert ("Training functions", 120) in table
    assert ("Vulnerable share of training statements", "4.6%") in table
    assert ("- Split: the dataset's own train/test split by function.",) in table
    assert any(r and "158 of 200 test statements (79%)" in str(r[0]) for r in table)
    assert ("Actual: not vulnerable", 28, 10) in table and ("Actual: vulnerable", 3, 7) in table
    classes = [r for r in table if r and str(r[0]).startswith("class ")]
    assert classes == [("class 1", 3, 0.67), ("class 2", 1, 0.0)]


def test_missing_ground_truth_model_and_findings(tmp_path):
    data = sample()
    data.update(findings=[], patches=[], evaluation=None, ml=None)
    _, wb = build(tmp_path, data)
    assert ("No findings in scope.",) in rows(wb["Findings"])
    assert ("No patches proposed for this scan.",) in rows(wb["Patches"])
    assert ("No patch has been validated yet.",) in rows(wb["Validation logs"])
    assert any("no labels.csv" in str(r[0]) for r in rows(wb["Detection accuracy"]) if r)
    assert any("No triage model" in str(r[0]) for r in rows(wb["ML model"]) if r)
    # Older data without the evaluation / ml keys at all.
    for key in ("evaluation", "ml"):
        del data[key]
    build(tmp_path, data)


def test_limitations_sheet_lists_every_limitation(tmp_path):
    _, wb = build(tmp_path)
    listed = [r[1] for r in rows(wb["Limitations"]) if r and isinstance(r[0], int)]
    assert listed == report.LIMITATIONS


def test_report_from_the_database(seed, tmp_path):
    finding_id, patch_id = seed("sqli")
    approval.approve(patch_id, "Tester", ask=answers("y", "parameterised"))
    con = db.connect()
    approval_id = con.execute("SELECT id FROM approvals WHERE patch_id = ?", (patch_id,)).fetchone()[0]
    con.execute("INSERT INTO validations (approval_id, targeted_pass, regression_pass, rescan_clean,"
                " seconds, original_untouched, log) VALUES (?, 1, 1, 1, 1.5, 1, 'ok')", (approval_id,))
    con.execute("UPDATE findings SET status = 'validated' WHERE id = ?", (finding_id,))
    con.commit()
    con.close()
    data = copy.deepcopy(report._collect(1))
    _, wb = build(tmp_path, data)
    table = rows(wb["Patches"])
    header = table.index(tuple(report_xlsx.PATCH_COLUMNS))
    row = dict(zip(report_xlsx.PATCH_COLUMNS, table[header + 1]))
    assert (row["Patch"], row["Finding"], row["Decision"], row["Approver"]) == (patch_id, finding_id,
                                                                               "approved", "Tester")
    assert row["Diff"].startswith("--- a/app.py") and "?" in row["Diff"]
    assert row["Developer next step"].startswith(f"apply out/patch_{patch_id}.diff")
