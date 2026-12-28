"""Tests for validation on a disposable copy.

The targeted checks are only worth something if they FAIL on the vulnerable
app, so each one is run against both versions. Then: a correct patch is
validated, a broken patch is not, and the copy is always deleted.
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from framework import approval, pipeline, validate
from framework.patches import TEMPLATES, read_source
from tests.conftest import LAB_LINES, needs_semgrep, rows, status

ATTACKS = {"sqli": ("/user", "name"), "xss": ("/hello", "name"), "debug": ("", "")}
VULNERABLE_QUERY = "f\"SELECT id, name FROM users WHERE name = '{name}'\""


def probe(tmp_path, lab, pattern, route=None):
    """Run probe.py against the lab copy the way validate.py does."""
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    shutil.copy(validate.PROBE, tmp_path / "vulnfix_probe.py")
    default_route, param = ATTACKS[pattern]
    route = default_route if route is None else route
    out = subprocess.run(
        [sys.executable, str(tmp_path / "vulnfix_probe.py"), pattern, str(lab / "app.py"),
         route, param], cwd=work, capture_output=True, text=True, timeout=60)
    return json.loads(out.stdout.strip().splitlines()[-1])


@pytest.mark.parametrize("pattern", ["sqli", "xss", "debug"])
def test_attack_works_on_the_vulnerable_app(tmp_path, lab, pattern):
    assert probe(tmp_path, lab, pattern)["pass"] is False


@pytest.mark.parametrize("pattern", ["sqli", "xss", "debug"])
def test_attack_fails_on_the_patched_app(tmp_path, lab, pattern):
    app = lab / "app.py"
    app.write_text(TEMPLATES[pattern](read_source(app), LAB_LINES[pattern]), encoding="utf-8")
    assert probe(tmp_path, lab, pattern)["pass"] is True


@pytest.mark.parametrize("pattern", ["sqli", "xss"])
@pytest.mark.parametrize("route", ["/nope", "/api/user"])
def test_unreachable_route_is_not_run_rather_than_passed(tmp_path, lab, pattern, route):
    """The app is still vulnerable, but the probe cannot reach the handler (wrong
    route, blueprint url_prefix, converter): that must never count as a pass."""
    out = probe(tmp_path, lab, pattern, route)
    assert out["pass"] is None
    assert "404" in out["detail"] and "not run" in out["detail"]


def test_app_that_fails_on_a_harmless_value_is_not_run(tmp_path, lab):
    """Without init_db.py the lab app has no users table and answers 500 to
    everything: no verdict, instead of blaming the quote payload."""
    (lab / "init_db.py").unlink()
    out = probe(tmp_path, lab, "sqli")
    assert out["pass"] is None and "500" in out["detail"] and "not run" in out["detail"]


def test_unreachable_route_fails_validation(lab, store, seed, monkeypatch):
    """End to end: a finding whose stored route cannot be requested ends as
    validation_failed with the targeted test "not run", never validated."""
    from framework import db
    finding, patch = seed("sqli")
    with db.transaction() as con:
        con.execute("UPDATE findings SET url = ? WHERE id = ?", ("/api/user", finding))
    approval.approve(patch, "Tester")
    monkeypatch.setattr(validate, "_rescan", lambda *a: 1)
    r = validate.validate(patch)
    assert r["targeted_pass"] is None and r["regression_pass"] == 1
    assert r["status"] == "validation_failed" == status(finding)
    assert any("NOT RUN" in line and "not reachable" in line for line in r["log"])


def copy_folder(result) -> Path:
    """The temp folder validation used, from its log."""
    line = next(x for x in result["log"] if x.startswith("copied project to "))
    return Path(line.removeprefix("copied project to ")).parent


@needs_semgrep
def test_correct_patch_is_validated(seed, lab):
    finding, patch = seed("sqli")
    approval.approve(patch, "Tester", "parameterised query")
    before = read_source(lab / "app.py")
    r = validate.validate(patch)
    assert r["status"] == "validated" == status(finding)
    assert (r["targeted_pass"], r["regression_pass"], r["rescan_clean"],
            r["original_untouched"]) == (1, 1, 1, 1)
    assert read_source(lab / "app.py") == before             # the original never changes
    assert not copy_folder(r).exists()                       # the copy is gone
    (v,) = rows("validations")
    assert v["targeted_pass"] == 1 and v["seconds"] > 0 and "rescan: PASS" in v["log"]


def test_patch_that_does_not_fix_fails_validation(lab, store, seed, monkeypatch):
    # A "fix" that changes the file but leaves the injection in place.
    monkeypatch.setitem(TEMPLATES, "sqli", lambda src, line: src + "# reviewed\n")
    finding, patch = seed("sqli")
    approval.approve(patch, "Tester")
    r = validate.validate(patch)
    assert r["status"] == "validation_failed" == status(finding)
    assert r["targeted_pass"] == 0                           # the attack still works
    assert r["regression_pass"] == 1 and r["original_untouched"] == 1
    if r["rescan_clean"] is not None:                        # Semgrep installed
        assert r["rescan_clean"] == 0
    assert not copy_folder(r).exists()
    assert pipeline.propose(finding)["patch_id"] != patch    # may be proposed again


def test_patch_that_breaks_the_app_fails_the_regression_tests(lab, store, seed, monkeypatch):
    # Stops the injection by never returning any user: the regression tests catch it.
    def breaks_app(src, line):
        return src.replace(VULNERABLE_QUERY, '"SELECT id, name FROM users WHERE 0"')
    monkeypatch.setitem(TEMPLATES, "sqli", breaks_app)
    finding, patch = seed("sqli")
    approval.approve(patch, "Tester")
    r = validate.validate(patch)
    assert r["targeted_pass"] == 1 and r["regression_pass"] == 0
    assert r["status"] == "validation_failed" == status(finding)


def test_template_must_reproduce_the_approved_patch(lab, store, seed, monkeypatch):
    finding, patch = seed("debug")
    approval.approve(patch, "Tester")
    monkeypatch.setitem(TEMPLATES, "debug", lambda src, line: src.replace("debug=True", "debug=0"))
    r = validate.validate(patch)
    assert (r["targeted_pass"], r["regression_pass"], r["rescan_clean"]) == (0, 0, 0)
    assert "did not reproduce the approved patch" in "\n".join(r["log"])
    assert r["status"] == "validation_failed"


def test_copy_is_deleted_even_when_a_step_crashes(seed, monkeypatch):
    finding, patch = seed("xss")
    approval.approve(patch, "Tester")
    made = []
    real_mkdtemp = validate.tempfile.mkdtemp
    monkeypatch.setattr(validate.tempfile, "mkdtemp",
                        lambda **kw: made.append(real_mkdtemp(**kw)) or made[-1])

    def crash(*args):
        raise RuntimeError("probe exploded")
    monkeypatch.setattr(validate, "_targeted", crash)
    with pytest.raises(RuntimeError):
        validate.validate(patch)
    assert made and not Path(made[0]).exists()
    assert status(finding) == "approved" and rows("validations") == []


def test_attack_surface_is_read_from_the_code_when_not_stored(seed, lab):
    from framework import db
    finding, _ = seed("sqli")
    with db.transaction() as con:
        con.execute("UPDATE findings SET url = NULL, param = NULL WHERE id = ?", (finding,))
        ctx = db.finding_context(con, finding)
    assert validate._attack_surface(ctx, lab) == ("/user", "name")
