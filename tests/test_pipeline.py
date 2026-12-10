"""End-to-end: one full cycle through the CLI on a copy of the lab app.

Runs Semgrep for real (about 5 s per scan), so it is marked `integration`
and skipped when Semgrep is not installed.
"""
import builtins
import shutil
import subprocess

import openpyxl
import pytest

from framework import approval, cli, db
from framework.adapters import semgrep_adapter
from framework.patches import read_source

try:
    semgrep_adapter._semgrep()
    HAVE_SEMGREP = True
except SystemExit:
    HAVE_SEMGREP = False

pytestmark = [pytest.mark.integration,
              pytest.mark.skipif(not HAVE_SEMGREP, reason="semgrep not installed")]


def findings(scan_id):
    con = db.connect()
    try:
        return [dict(r) for r in con.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY id", (scan_id,))]
    finally:
        con.close()


def test_full_cycle_then_rescan_resolves(lab, store, tmp_path, monkeypatch, capsys):
    snapshot = approval.snapshot_hash(str(lab))
    original = read_source(lab / "app.py")

    with pytest.raises(SystemExit):
        cli.main(["scan", "--project", str(lab), "--authorised-by", " "])

    cli.main(["scan", "--project", str(lab), "--authorised-by", "Tester"])
    found = findings(1)
    assert sorted((f["pattern"], f["line"]) for f in found) == [("debug", 42), ("sqli", 26), ("xss", 37)]
    assert (tmp_path / "out" / "scan_1" / "semgrep.json").exists()

    cli.main(["list", "--scan", "1"])
    assert "sqli" in capsys.readouterr().out

    for f in found:
        cli.main(["propose", "--finding", str(f["id"])])
    monkeypatch.setattr(builtins, "input", lambda prompt="": "y")
    for patch in (1, 2, 3):
        cli.main(["approve", "--patch", str(patch), "--approver", "Tester"])
    for patch in (1, 2, 3):
        cli.main(["validate", "--patch", str(patch)])

    assert {f["status"] for f in findings(1)} == {"validated"}
    # The tool never wrote to the project it was validating.
    assert approval.snapshot_hash(str(lab)) == snapshot
    assert read_source(lab / "app.py") == original

    cli.main(["report", "--scan", "1", "--out", "out/report.html"])
    cli.main(["report", "--scan", "1", "--out", "out/report.md"])
    page = (tmp_path / "out" / "report.html").read_text(encoding="utf-8")
    assert '<html lang="en">' in page and '<th scope="col">' in page
    assert "<script>" not in page                       # payloads are escaped
    assert "Tester" in page and "Limitations" in page
    md = (tmp_path / "out" / "report.md").read_text(encoding="utf-8")
    assert "```diff" in md
    # Raw HTML may appear only inside code blocks, where Markdown shows it literally.
    outside_code = "".join(md.split("```")[::2])
    assert "<script>" not in outside_code and "&lt;script&gt;" in outside_code
    cli.main(["report", "--scan", "1", "--out", "out/report.xlsx"])
    book = openpyxl.load_workbook(tmp_path / "out" / "report.xlsx")
    decisions = [r[7] for r in book["Patches"].iter_rows(min_row=4, values_only=True)]
    assert decisions == ["approved"] * 3                 # one row per patch, after the header

    # The developer applies the approved diffs, then rescans.
    for patch in (1, 2, 3):
        diff = tmp_path / "out" / f"patch_{patch}.diff"
        if shutil.which("git"):
            subprocess.run(["git", "apply", str(diff)], cwd=lab, check=True)
        else:
            pytest.skip("git not available to apply the diffs")
    cli.main(["scan", "--project", str(lab), "--authorised-by", "Tester"])
    assert findings(2) == []
    assert {f["status"] for f in findings(1)} == {"resolved"}
