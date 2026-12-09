"""Tests for validation on a disposable copy (build-guide Step 10).

The targeted checks are only worth something if they FAIL on the vulnerable
app, so each one is run against both versions.
"""
import json
import shutil
import subprocess
import sys

import pytest

from framework import approval, validate
from framework.patches import TEMPLATES, read_source
from tests.conftest import LAB_LINES, answers, status

ATTACKS = {"sqli": ("/user", "name"), "xss": ("/hello", "name"), "debug": ("", "")}


def probe(tmp_path, lab, pattern):
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    shutil.copy(validate.PROBE, tmp_path / "vulnfix_probe.py")
    route, param = ATTACKS[pattern]
    out = subprocess.run(
        [sys.executable, str(tmp_path / "vulnfix_probe.py"), pattern, str(lab / "app.py"), route, param],
        cwd=work, capture_output=True, text=True, timeout=60)
    return json.loads(out.stdout.strip().splitlines()[-1])


@pytest.mark.parametrize("pattern", ["sqli", "xss", "debug"])
def test_attack_works_on_the_vulnerable_app(tmp_path, lab, pattern):
    assert probe(tmp_path, lab, pattern)["pass"] is False


@pytest.mark.parametrize("pattern", ["sqli", "xss", "debug"])
def test_attack_fails_on_the_patched_app(tmp_path, lab, pattern):
    app = lab / "app.py"
    app.write_text(TEMPLATES[pattern](read_source(app), LAB_LINES[pattern]), encoding="utf-8")
    assert probe(tmp_path, lab, pattern)["pass"] is True


def test_attack_surface_comes_from_the_handler(seed, lab):
    from framework import db
    finding, _ = seed("sqli")
    con = db.connect()
    ctx = db.finding_context(con, finding)
    con.close()
    assert validate._attack_surface(ctx, lab) == ("/user", "name")


def test_failed_check_marks_validation_failed_and_allows_a_new_proposal(seed, lab, monkeypatch):
    finding, patch = seed("debug")
    approval.approve(patch, "Tester", ask=answers("y", ""))
    monkeypatch.setattr(validate, "_targeted", lambda *a: 0)
    monkeypatch.setattr(validate, "_rescan", lambda *a: 1)     # keep this test Semgrep-free
    before = read_source(lab / "app.py")
    result = validate.validate(patch)
    assert result["status"] == "validation_failed" and status(finding) == "validation_failed"
    assert result["regression_pass"] == 1 and result["original_untouched"] == 1
    assert read_source(lab / "app.py") == before
    assert "disposable copy deleted" in result["log"]
    with pytest.raises(SystemExit, match="only an approved"):
        validate.validate(patch)
