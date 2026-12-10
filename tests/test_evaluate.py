"""Tests for detection accuracy against labels.csv (SAST / DAST confusion matrix)."""
import json

import pytest

from framework import cli, db, evaluate, report
from tests.conftest import LAB_LINES

SEMGREP_ONLY = {"semgrep": "1.188.0", "zap": "not run (no --target)"}
WITH_ZAP = {"semgrep": "1.188.0", "zap": "2.16.0 (full scan)"}
CWE = {"sqli": "CWE-89", "xss": "CWE-79", "debug": "CWE-489"}


def row(id, pattern, line=None, sources="semgrep", url=None, file="app.py"):
    """A findings row as the database stores it."""
    return {"id": id, "pattern": pattern, "cwe": CWE[pattern], "file": file, "line": line,
            "url": url, "param": "name" if url else None, "sources": sources}


def lab_findings():
    return [row(i + 1, p, LAB_LINES[p]) for i, p in enumerate(("sqli", "xss", "debug"))]


def places(lab):
    """(file, handler) places in the lab copy: every function + each file's module level."""
    from framework import correlate
    funcs = correlate.functions(str(lab))
    return len({(f.file, f.name) for f in funcs} | {(f.file, correlate.MODULE) for f in funcs})


def test_labels_are_read_relative_to_the_project(lab):
    labels = evaluate.load_labels(lab)
    assert [(r["pattern"], r["file"], r["line"]) for r in labels] == [
        ("sqli", "app.py", 26), ("xss", "app.py", 37), ("debug", "app.py", 42)]


def test_a_broken_labels_file_says_where(lab):
    (lab / "labels.csv").write_text("pattern,cwe,file,line\nsqli,CWE-89,app.py,twenty\n",
                                    encoding="utf-8")
    with pytest.raises(SystemExit, match=r"labels.csv, line 2: needs pattern, cwe, file, line"):
        evaluate.load_labels(lab)
    # route and note are optional columns
    (lab / "labels.csv").write_text("pattern,cwe,file,line\nsqli,CWE-89,app.py,26\n", encoding="utf-8")
    ev = evaluate.evaluate(lab, lab_findings(), SEMGREP_ONLY)
    assert ev["labels"][0]["route"] is None and ev["tools"]["semgrep"]["fp"] == 2


def test_no_labels_file_means_nothing_to_compare(lab):
    (lab / "labels.csv").unlink()
    assert evaluate.evaluate(lab, lab_findings(), SEMGREP_ONLY) is None


def test_semgrep_finds_every_labelled_vulnerability(lab):
    ev = evaluate.evaluate(lab, lab_findings(), SEMGREP_ONLY)
    cells = 3 * places(lab)
    assert ev["cells"] == cells and ev["positives"] == 3
    assert ev["tools"]["semgrep"] == {"tp": 3, "fp": 0, "fn": 0, "tn": cells - 3, "accuracy": 1.0,
                                      "precision": 1.0, "recall": 1.0, "f1": 1.0}
    assert ev["tools"]["zap"] is None                     # not run: no numbers at all
    assert ev["tools"]["combined"] == ev["tools"]["semgrep"]
    assert [(x["pattern"], x["semgrep"], x["zap"], x["finding"]) for x in ev["labels"]] == [
        ("sqli", True, None, 1), ("xss", True, None, 2), ("debug", True, None, 3)]
    assert ev["false_positives"] == []


def test_missed_and_extra_findings(lab):
    findings = [row(1, "sqli", 26), row(9, "xss", 16)]    # xss in index(): not a real one
    ev = evaluate.evaluate(lab, findings, SEMGREP_ONLY)
    m = ev["tools"]["semgrep"]
    assert (m["tp"], m["fp"], m["fn"]) == (1, 1, 2)
    assert (m["precision"], m["recall"]) == (0.5, 0.3333)
    assert m["f1"] == pytest.approx(0.4, abs=1e-4)
    assert [(x["pattern"], x["semgrep"]) for x in ev["labels"]] == [
        ("sqli", True), ("xss", False), ("debug", False)]
    assert [f["finding"] for f in ev["false_positives"]] == [9]


def test_zap_is_scored_on_its_own_and_combined(lab):
    url = "http://host.docker.internal:5000"
    findings = [
        row(1, "sqli", 26, "semgrep+zap", f"{url}/user?name=x"),     # merged by correlate
        row(2, "xss", None, "zap", f"{url}/hello?name=x"),           # ZAP only, placed by route
        row(3, "debug", 42),
        row(4, "xss", None, "zap", f"{url}/nowhere?name=x", file=None),   # route not in the code
    ]
    ev = evaluate.evaluate(lab, findings, WITH_ZAP)
    assert ev["cells"] == 3 * places(lab) + 1              # the unmapped URL is a cell of its own
    sg, zap, both = (ev["tools"][t] for t in ("semgrep", "zap", "combined"))
    assert (sg["tp"], sg["fp"], sg["fn"]) == (2, 0, 1)      # missed xss
    assert (zap["tp"], zap["fp"], zap["fn"]) == (2, 1, 1)   # missed debug, one false alarm
    assert (both["tp"], both["fp"], both["fn"]) == (3, 1, 0)
    assert [(x["pattern"], x["semgrep"], x["zap"]) for x in ev["labels"]] == [
        ("sqli", True, True), ("xss", False, True), ("debug", True, False)]
    assert [f["finding"] for f in ev["false_positives"]] == [4]


def scan_with(lab, findings, tools=SEMGREP_ONLY):
    """Store one scan of `lab` with these findings; return its id."""
    con = db.connect()
    project = con.execute("INSERT INTO projects (name, path, authorised_by, authorised_at)"
                          " VALUES ('lab_app', ?, 'Tester', 'now')", (str(lab),)).lastrowid
    scan = con.execute("INSERT INTO scans (project_id, started_at, snapshot_hash, tool_versions)"
                       " VALUES (?, 'now', 'x', ?)", (project, json.dumps(tools))).lastrowid
    for f in findings:
        con.execute("INSERT INTO findings (scan_id, pattern, cwe, file, line, url, sources,"
                    " priority, status, severity) VALUES (?, ?, ?, ?, ?, ?, ?, 2, 'new', 'high')",
                    (scan, f["pattern"], f["cwe"], f["file"], f["line"], f["url"], f["sources"]))
    con.commit()
    con.close()
    return scan


def test_cli_evaluate_prints_the_matrix(lab, store, capsys):
    scan = scan_with(lab, lab_findings()[:2])               # debug not reported
    cli.main(["evaluate", "--scan", str(scan)])
    out = capsys.readouterr().out
    assert "Semgrep (SAST)" in out and "not run" in out
    assert "confusion matrix: semgrep" in out and "Actual vulnerable" in out
    assert "missed" in out


def test_cli_evaluate_without_labels(lab, store):
    (lab / "labels.csv").unlink()
    scan = scan_with(lab, lab_findings())
    with pytest.raises(SystemExit, match="labels.csv"):
        cli.main(["evaluate", "--scan", str(scan)])


def test_reports_show_ground_truth_and_ml_sections(lab, store, tmp_path, monkeypatch):
    metrics = {
        "dataset": {"name": "DetectVul/Vudenc", "revision": "0123456789abcdef", "train_statements": 10,
                    "train_functions": 2, "test_statements": 6, "unseen_test_statements": 4,
                    "train_positive_rate": 0.1},
        "model": {"kind": "TF-IDF + LR", "params": {}, "sklearn": "1.10.0",
                  "trained_at": "2026-12-10T00:00:00+00:00", "threshold": 0.6},
        "test": {"accuracy": 0.75, "precision": 0.5, "recall": 1.0, "f1": 0.6667, "roc_auc": 0.9,
                 "average_precision": 0.8, "majority_baseline_accuracy": 0.75, "support": 4,
                 "positives": 1, "confusion_matrix": [[2, 1], [0, 1]]},
        "by_class": {"4": {"support": 1, "recall": 1.0}},
        "notes": ["<b>noisy</b> labels"],
    }
    path = tmp_path / "metrics.json"
    path.write_text(json.dumps(metrics), encoding="utf-8")
    monkeypatch.setattr(report, "METRICS", path)
    scan = scan_with(lab, lab_findings())

    report.report(scan, "out/r.html")
    page = (tmp_path / "out" / "r.html").read_text(encoding="utf-8")
    assert "Detection accuracy against ground truth" in page and "ML triage model" in page
    assert "Semgrep (SAST)" in page and "Predicted vulnerable" in page
    assert "&lt;b&gt;noisy&lt;/b&gt;" in page and "<b>noisy" not in page

    report.report(scan, "out/r.md")
    md = (tmp_path / "out" / "r.md").read_text(encoding="utf-8")
    assert "| Actual safe | 2 | 1 |" in md and "| class 4 | 1 | 1.00 |" in md

    monkeypatch.setattr(report, "METRICS", tmp_path / "missing.json")
    (lab / "labels.csv").unlink()
    report.report(scan, "out/r2.md")
    md = (tmp_path / "out" / "r2.md").read_text(encoding="utf-8")
    assert "no labels.csv" in md and "No model trained" in md
