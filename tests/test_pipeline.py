"""End to end: one full cycle through the CLI on a copy of the lab app.

scan -> list -> propose -> approve -> validate -> report -> evaluate, then the
developer applies the approved diffs and rescans. Runs Semgrep for real, so it
is marked `integration` and skipped when Semgrep is not installed.
"""
import builtins
import re
import shutil
import subprocess

import openpyxl
import pytest

import config
from framework import VulnFixError, approval, cli, pipeline
from framework.adapters import semgrep_adapter
from framework.patches import read_source
from tests.conftest import needs_semgrep, rows


def run(capsys, *argv) -> str:
    cli.main(list(argv))
    return capsys.readouterr().out


@pytest.mark.integration
@needs_semgrep
def test_full_cycle_then_rescan_resolves(lab, store, capsys, monkeypatch):
    snapshot, original = approval.snapshot_hash(lab), read_source(lab / "app.py")

    out = run(capsys, "scan", "--project", str(lab), "--authorised-by", "Tester")
    assert "scan 1: 3 finding(s)" in out
    found = rows("findings", scan_id=1)
    assert sorted((f["pattern"], f["line"]) for f in found) == [("debug", 42), ("sqli", 26),
                                                                ("xss", 37)]
    assert all(f["ml_score"] is None for f in found)          # no model: rule-based priority
    assert (config.OUT_DIR / "scan_1" / "semgrep.json").exists()
    assert "Tester" in run(capsys, "list")
    listing = run(capsys, "list", "--scan", "1")
    assert listing.index("sqli") < listing.index("debug")      # priority 1 before 2

    ids = {f["pattern"]: f["id"] for f in found}
    for pattern in ("sqli", "xss", "debug"):
        assert "+++ b/app.py" in run(capsys, "propose", "--finding", str(ids[pattern]))
    run(capsys, "approve", "--patch", "1", "--approver", "Tester", "--decision", "approve")
    run(capsys, "approve", "--patch", "2", "--approver", "Tester", "--decision", "approve",
        "--reason", "escapes the output")
    answers = iter(["y", "debug off in production"])            # the interactive prompt
    monkeypatch.setattr(builtins, "input", lambda prompt="": next(answers))
    assert "patch 3 approved by Tester" in run(capsys, "approve", "--patch", "3",
                                               "--approver", "Tester")
    for patch in ("1", "2", "3"):
        assert "is now 'validated'" in run(capsys, "validate", "--patch", patch)

    assert {f["status"] for f in rows("findings", scan_id=1)} == {"validated"}
    assert approval.snapshot_hash(lab) == snapshot              # never written to
    assert read_source(lab / "app.py") == original

    run(capsys, "report", "--scan", "1")
    wb = openpyxl.load_workbook(config.OUT_DIR / "report_scan_1.xlsx")
    assert "Patches" in wb.sheetnames
    evaluation = run(capsys, "evaluate", "--scan", "1")
    assert re.search(r"^3\s+0\s+0\s+\d+\s+1\.0", evaluation, re.M)   # TP 3, FP 0, FN 0

    # The developer applies the approved diffs to the real project, then rescans.
    if not shutil.which("git"):
        pytest.skip("git is needed to apply the diffs")
    for patch in (1, 2, 3):
        subprocess.run(["git", "apply", str(config.OUT_DIR / f"patch_{patch}.diff")],
                       cwd=lab, check=True)
    out = run(capsys, "scan", "--project", str(lab), "--authorised-by", "Tester")
    assert "scan 2: 0 finding(s)" in out and "resolved since the previous scan" in out
    assert {f["status"] for f in rows("findings", scan_id=1)} == {"resolved"}


def test_cli_reports_errors_without_a_traceback(lab, store, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["scan", "--project", str(lab), "--authorised-by", " "])
    assert exc.value.code == 1
    assert "error: refusing to scan: 'authorised by' is required" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        cli.main(["scan", "--project", str(lab / "missing"), "--authorised-by", "Tester"])
    assert "no such project folder" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        cli.main(["validate", "--patch", "7"])
    assert "error: no patch 7" in capsys.readouterr().err


def test_a_failed_scan_stores_nothing(lab, store, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("scanner crashed")
    monkeypatch.setattr(semgrep_adapter, "run", broken)
    with pytest.raises(RuntimeError):
        pipeline.scan(lab, "Tester")
    assert rows("projects") == [] and rows("scans") == [] and rows("findings") == []


def test_scan_stores_ml_scores_when_a_model_exists(lab, store, monkeypatch):
    monkeypatch.setattr(semgrep_adapter, "run", lambda *a, **k: {"version": "test", "results": [
        {"check_id": "x", "path": str(lab / "app.py"), "start": {"line": line},
         "extra": {"severity": "ERROR", "metadata": {"cwe": cwe}}}
        for line, cwe in ((26, "CWE-89"), (37, "CWE-79"))]})
    scores = {26: 0.3, 37: 0.8}
    monkeypatch.setattr(pipeline.predict, "score_finding", lambda project, file, line: scores[line])
    r = pipeline.scan(lab, "Tester")
    assert r["scored"] == 2
    assert [f["ml_score"] for f in pipeline.list_findings(r["scan_id"])] == [0.8, 0.3]


def test_declined_template_explains_why(lab, store):
    (lab / "app.py").write_text(read_source(lab / "app.py").replace(
        "f\"SELECT id, name FROM users WHERE name = '{name}'\"",
        "\"SELECT id, name FROM users WHERE name = '%s'\" % name"), encoding="utf-8")
    from tests.conftest import lab_row, store_scan
    row = lab_row(lab, "sqli")
    _, (finding,) = store_scan(lab, [row])
    with pytest.raises(VulnFixError, match="template declined"):
        pipeline.propose(finding)


@pytest.mark.integration
@needs_semgrep
def test_prototype_runs_the_whole_cycle_in_one_command(lab, store, capsys, monkeypatch):
    """`prototype` chains the same stages; each diff is shown and decided on;
    the project is never written to."""
    snapshot = approval.snapshot_hash(lab)
    # Interactive: approve sqli and debug, reject xss with a reason.
    answers = iter(["y", "", "n", "I will escape it in the template instead", "y", ""])
    monkeypatch.setattr(builtins, "input", lambda prompt="": next(answers))
    out = run(capsys, "prototype", "--project", str(lab), "--approver", "Tester")
    assert "scan 1: 3 finding(s)" in out
    assert out.count("+++ b/app.py") == 3                       # every diff was shown
    assert {f["status"] for f in rows("findings", scan_id=1)} == {"validated", "rejected"}
    assert [a["decision"] for a in rows("approvals")] == ["approved", "rejected", "approved"]
    assert len(rows("validations")) == 2                        # the rejected one never ran
    assert (config.OUT_DIR / "report_scan_1.xlsx").exists()
    assert "TP 3  FP 0  FN 0" in out
    assert "the project was not modified" in out
    assert approval.snapshot_hash(lab) == snapshot

    # --yes pre-approves everything (a demo on a lab app).
    out = run(capsys, "prototype", "--project", str(lab), "--approver", "Tester", "--yes")
    assert "scan 2: 3 finding(s)" in out
    assert {f["status"] for f in rows("findings", scan_id=2)} == {"validated"}
    assert approval.snapshot_hash(lab) == snapshot
