"""Tests for detection accuracy against labels.csv (the confusion matrix)."""
import pytest

from framework import VulnFixError, accuracy, correlate
from tests.conftest import LAB_LINES, lab_row, store_scan

CWE = {"sqli": "CWE-89", "xss": "CWE-79", "debug": "CWE-489"}


def row(id, pattern, line):
    return {"id": id, "pattern": pattern, "cwe": CWE[pattern], "file": "app.py", "line": line}


def lab_findings():
    return [row(i + 1, p, LAB_LINES[p]) for i, p in enumerate(("sqli", "xss", "debug"))]


def cells(lab) -> int:
    """pattern x (every function + each file's module level) in the lab copy."""
    funcs = correlate.functions(lab)
    places = {(f.file, f.name) for f in funcs} | {(f.file, correlate.MODULE) for f in funcs}
    return 3 * len(places)


def test_labels_are_read_relative_to_the_project(lab):
    labels = accuracy.load_labels(lab)
    assert [(r["pattern"], r["file"], r["line"]) for r in labels] == [
        ("sqli", "app.py", 26), ("xss", "app.py", 37), ("debug", "app.py", 42)]


def test_a_broken_labels_file_says_where(lab):
    (lab / "labels.csv").write_text("pattern,cwe,file,line\nsqli,CWE-89,app.py,twenty\n",
                                    encoding="utf-8")
    with pytest.raises(VulnFixError, match=r"labels.csv, line 2: needs pattern, cwe, file, line"):
        accuracy.load_labels(lab)


def test_no_labels_file_means_nothing_to_compare(lab):
    (lab / "labels.csv").unlink()
    assert accuracy.evaluate(lab, lab_findings()) is None


def test_every_labelled_vulnerability_found(lab):
    ev = accuracy.evaluate(lab, lab_findings())
    n = cells(lab)
    assert ev["cells"] == n and ev["positives"] == 3
    assert ev["metrics"] == {"tp": 3, "fp": 0, "fn": 0, "tn": n - 3, "accuracy": 1.0,
                             "precision": 1.0, "recall": 1.0, "f1": 1.0}
    assert [(x["pattern"], x["found"], x["finding"]) for x in ev["labels"]] == [
        ("sqli", True, 1), ("xss", True, 2), ("debug", True, 3)]
    assert ev["false_positives"] == []


def test_missed_and_extra_findings(lab):
    ev = accuracy.evaluate(lab, [row(1, "sqli", 26), row(9, "xss", 16)])   # 16: in index()
    m = ev["metrics"]
    assert (m["tp"], m["fp"], m["fn"]) == (1, 1, 2)
    assert (m["precision"], m["recall"]) == (0.5, 0.3333)
    assert m["f1"] == pytest.approx(0.4, abs=1e-4)
    assert [x["found"] for x in ev["labels"]] == [True, False, False]
    assert [f["finding"] for f in ev["false_positives"]] == [9]


def test_metrics_with_no_predictions():
    m = accuracy.metrics(tp=0, fp=0, fn=3, tn=10)
    assert (m["precision"], m["recall"], m["f1"]) == (None, 0.0, None)


def test_for_scan_reads_the_stored_findings(lab, store):
    scan, _ = store_scan(lab, [lab_row(lab, "sqli"), lab_row(lab, "xss")])
    ev = accuracy.for_scan(scan)
    assert (ev["metrics"]["tp"], ev["metrics"]["fn"]) == (2, 1)
    with pytest.raises(VulnFixError, match="no scan 99"):
        accuracy.for_scan(99)
