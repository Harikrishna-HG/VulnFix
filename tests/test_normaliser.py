"""Tests for the common Finding shape (Semgrep JSON -> Finding)."""
from framework.normaliser import PATTERN_TO_CWE, from_semgrep


def semgrep_result(path, line, cwe, severity="ERROR", rule="rules.x"):
    return {"check_id": rule, "path": path, "start": {"line": line},
            "extra": {"message": "msg", "severity": severity, "metadata": {"cwe": cwe}}}


def test_keeps_in_scope_cwes_and_relativises_paths(lab):
    data = {"results": [
        semgrep_result(str(lab / "app.py"), 26, "CWE-89", rule="rules.flask-sqli"),
        semgrep_result(str(lab / "app.py"), 42, "CWE-489", "WARNING"),
        semgrep_result(str(lab / "app.py"), 37, ["CWE-79: Improper Neutralization ..."]),
        semgrep_result(str(lab / "app.py"), 5, "CWE-798"),            # out of scope
    ]}
    found = from_semgrep(data, project=str(lab))
    assert [(f.pattern, f.cwe, f.line, f.severity) for f in found] == [
        ("sqli", "CWE-89", 26, "high"),
        ("debug", "CWE-489", 42, "medium"),
        ("xss", "CWE-79", 37, "high"),
    ]
    assert {f.file for f in found} == {"app.py"} and {f.source for f in found} == {"semgrep"}
    assert found[0].rule == "rules.flask-sqli" and found[0].handler is None   # set by correlate


def test_without_project_uses_forward_slashes():
    data = {"results": [semgrep_result("lab_app\\app.py", 26, "CWE-89")]}
    assert from_semgrep(data)[0].file == "lab_app/app.py"


def test_results_outside_the_project_are_dropped(lab, tmp_path):
    (tmp_path / "other.py").write_text("x = 1\n")
    data = {"results": [semgrep_result(str(tmp_path / "other.py"), 1, "CWE-89")]}
    assert from_semgrep(data, project=str(lab)) == []


def test_malformed_results_are_skipped():
    data = {"results": [{"check_id": "x", "extra": {"metadata": {"cwe": "CWE-89"}}},
                        semgrep_result("app.py", "not a number", "CWE-89")]}
    assert from_semgrep(data) == []


def test_empty_report_and_cwe_map():
    assert from_semgrep({}) == []
    assert PATTERN_TO_CWE == {"sqli": "CWE-89", "xss": "CWE-79", "debug": "CWE-489"}
