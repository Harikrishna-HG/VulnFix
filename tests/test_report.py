"""Tests for the XLSX report (framework/report.py, framework/xlsx.py)."""
import json
import re
import zipfile

import openpyxl
import pytest

import config
from framework import VulnFixError, approval, db, report, validate, xlsx
from tests.conftest import lab_row, store_scan

FORMULA = '=HYPERLINK("http://evil.example","click")'
DDE = "=cmd|' /C calc'!A0"


def sheet_rows(ws) -> list[tuple]:
    """Each row's values without trailing empty cells."""
    out = []
    for r in ws.iter_rows(values_only=True):
        r = list(r)
        while r and r[-1] is None:
            r.pop()
        out.append(tuple(r))
    return out


def table(ws, headers) -> list[dict]:
    """The rows of the table that starts with `headers`, as dicts."""
    all_rows = sheet_rows(ws)
    start = all_rows.index(tuple(headers))
    out = []
    for r in all_rows[start + 1:]:
        if not r:
            break
        out.append(dict(zip(headers, r)))
    return out


@pytest.fixture
def scanned(lab, store):
    """A stored scan of the lab copy: sqli scored 0.2, xss 0.9, debug unscored."""
    rows = [{**lab_row(lab, "sqli"), "ml_score": 0.2}, {**lab_row(lab, "xss"), "ml_score": 0.9},
            {**lab_row(lab, "debug"), "ml_score": None}]
    scan, ids = store_scan(lab, rows)
    return scan, dict(zip(("sqli", "xss", "debug"), ids))


def test_sheets_and_findings_sorted_by_ml_score(scanned, tmp_path):
    scan, ids = scanned
    path = report.export(scan)
    assert path == config.OUT_DIR / f"report_scan_{scan}.xlsx"
    wb = openpyxl.load_workbook(path)
    assert wb.sheetnames == ["Summary", "Findings", "Patches", "Validation logs", "Accuracy",
                             "Limitations"]
    found = table(wb["Findings"], report.FINDING_COLUMNS)
    assert [f["ID"] for f in found] == [ids["xss"], ids["sqli"], ids["debug"]]
    assert [f["ML score"] for f in found] == [0.9, 0.2, None]       # numbers stay numbers
    assert ("Authorised by", "Tester") in sheet_rows(wb["Summary"])


def test_decisions_validations_and_next_steps(scanned, monkeypatch):
    from framework import pipeline
    scan, ids = scanned
    patch = pipeline.propose(ids["sqli"])["patch_id"]
    approval.approve(patch, "Tester", DDE)                       # attacker-style reason text
    monkeypatch.setattr(validate, "_rescan", lambda *a: 1)        # keep this test Semgrep-free
    validate.validate(patch)
    rejected = pipeline.propose(ids["xss"])["patch_id"]
    approval.reject(rejected, "Tester", "prefer a template")

    wb = openpyxl.load_workbook(report.export(scan))
    by_patch = {r["Patch"]: r for r in table(wb["Patches"], report.PATCH_COLUMNS)}
    done = by_patch[patch]
    assert (done["Decision"], done["Approver"], done["Reason"]) == ("approved", "Tester", DDE)
    assert (done["Targeted test"], done["Regression tests"], done["Rescan clean"],
            done["Original untouched"]) == ("pass", "pass", "pass", "pass")
    assert done["Next step"].startswith(f"apply out/patch_{patch}.diff")
    assert done["Diff"].startswith("--- a/app.py")
    assert by_patch[rejected]["Next step"] == "rejected: fix by hand"
    logs = table(wb["Validation logs"], ["Patch", "Validation", "Log"])
    assert logs[0]["Patch"] == patch and "regression tests: PASS" in logs[0]["Log"]


def test_untrusted_text_is_never_a_formula(tmp_path):
    def build(sh):
        sh.table(["a", "b"], [[FORMULA, DDE], ["=1+1", "@SUM(A1)"]])
    path = xlsx.save([("S", build)], tmp_path / "x.xlsx", "t")
    with zipfile.ZipFile(path) as z:
        for name in (n for n in z.namelist() if n.startswith("xl/worksheets/sheet")):
            assert not re.search(rb"<f[ >]", z.read(name)), f"formula in {name}"
    ws = openpyxl.load_workbook(path)["S"]
    assert [c.value for c in ws[2]] == [FORMULA, DDE]
    assert all(c.data_type == "s" for row in ws.iter_rows(min_row=2) for c in row)


def test_control_characters_removed_and_long_text_capped():
    assert xlsx.safe("\x1b[31mred\x1b[0m\x00\x07 ok") == "red ok"
    long = xlsx.safe("x" * 40000)
    assert len(long) == xlsx.MAX_CELL and long.endswith(xlsx.TRUNCATED)
    assert xlsx.safe(True) == "yes" and xlsx.safe(0.5) == 0.5


def test_accuracy_and_ml_summary(scanned):
    scan, _ = scanned
    metrics = {"chosen": "logistic_regression",
               "models": {"logistic_regression": {"name": "Logistic regression (baseline)",
                                                  "test": {"accuracy": 0.94, "precision": 0.44,
                                                           "recall": 0.3, "f1": 0.36}}}}
    config.METRICS_PATH.parent.mkdir(parents=True, exist_ok=True)
    config.METRICS_PATH.write_text(json.dumps(metrics), encoding="utf-8")
    wb = openpyxl.load_workbook(report.export(scan))
    summary = sheet_rows(wb["Summary"])
    assert ("Model", "Logistic regression (baseline)") in summary and ("Test F1", 0.36) in summary
    acc = sheet_rows(wb["Accuracy"])
    assert ("Recall", 1) in acc or ("Recall", 1.0) in acc
    assert ("Actual: vulnerable", 0, 3) in acc                    # FN 0, TP 3


def test_without_model_labels_or_findings(lab, store):
    (lab / "labels.csv").unlink()
    scan, _ = store_scan(lab, [])
    wb = openpyxl.load_workbook(report.export(scan))
    assert ("No findings in scope.",) in sheet_rows(wb["Findings"])
    assert any("rule-based priority" in str(r) for r in sheet_rows(wb["Summary"]))
    assert any("no labels.csv" in str(r) for r in sheet_rows(wb["Accuracy"]))


def test_report_needs_a_known_scan_and_an_xlsx_name(scanned):
    scan, _ = scanned
    with pytest.raises(VulnFixError, match="no scan 99"):
        report.export(99)
    with pytest.raises(VulnFixError, match=".xlsx"):
        report.export(scan, config.OUT_DIR / "report.html")


def test_db_orders_unscored_findings_by_priority(lab, store):
    rows = [{**lab_row(lab, "debug"), "ml_score": None}, {**lab_row(lab, "sqli"), "ml_score": None}]
    scan, ids = store_scan(lab, rows)
    with db.transaction() as con:
        ordered = [r["id"] for r in db.findings_for_scan(con, scan)]
    assert ordered == [ids[1], ids[0]]                            # sqli (priority 1) first
