"""Tests for the common Finding shape (build-guide Step 5)."""
from framework.normaliser import from_semgrep, from_zap


def semgrep_result(path, line, cwe, severity="ERROR"):
    return {"check_id": "rules.x", "path": path, "start": {"line": line},
            "extra": {"message": "msg", "severity": severity, "metadata": {"cwe": cwe}}}


def test_semgrep_keeps_in_scope_cwes_and_relativises_paths(lab):
    data = {"results": [
        semgrep_result(str(lab / "app.py"), 26, "CWE-89"),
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
    assert {f.file for f in found} == {"app.py"}
    assert {f.source for f in found} == {"semgrep"}


def test_semgrep_without_project_uses_forward_slashes():
    data = {"results": [semgrep_result("lab_app\\app.py", 26, "CWE-89")]}
    assert from_semgrep(data)[0].file == "lab_app/app.py"


ZAP = {"@version": "2.16.0", "site": [{"@name": "http://host.docker.internal:5000", "alerts": [
    {"name": "SQL Injection - SQLite", "riskcode": "3", "cweid": "89", "instances": [
        {"uri": "http://host.docker.internal:5000/user?name=%27", "param": "name"},
        {"uri": "http://host.docker.internal:5000/user?name=%27+OR", "param": "name"},
    ]},
    {"name": "Cross Site Scripting (Reflected)", "riskcode": "3", "cweid": "79", "instances": [
        {"uri": "http://host.docker.internal:5000/hello?name=%3Cscript%3E", "param": "name"},
    ]},
    {"name": "X-Content-Type-Options Header Missing", "riskcode": "1", "cweid": "693",
     "instances": [{"uri": "http://host.docker.internal:5000/", "param": ""}]},
]}]}


def test_zap_alerts_become_findings_once_per_path_and_param():
    found = from_zap(ZAP)
    assert [(f.pattern, f.cwe, f.severity, f.param) for f in found] == [
        ("sqli", "CWE-89", "high", "name"),
        ("xss", "CWE-79", "high", "name"),
    ]
    assert found[0].url.startswith("http://host.docker.internal:5000/user")
    assert all(f.file is None and f.line is None and f.source == "zap" for f in found)


def test_empty_reports():
    assert from_semgrep({}) == [] and from_zap({}) == []
