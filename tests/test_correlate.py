"""Tests for merging, fingerprints and priority (build-guide Step 6)."""
from framework import correlate
from framework.normaliser import Finding


def sg(pattern, cwe, line, severity="high", file="app.py"):
    return Finding("semgrep", pattern, cwe, severity, file, line, None, None, "")


def zap(pattern, cwe, path, severity="high"):
    return Finding("zap", pattern, cwe, severity, None, None,
                   f"http://host.docker.internal:5000{path}?name=x", "name", "")


def test_route_map_of_lab_app(lab):
    routes = {f.name: f.routes for f in correlate.functions(str(lab)) if f.routes}
    assert routes == {"index": ["/"], "user": ["/user"], "hello": ["/hello"]}


def test_semgrep_and_zap_merge_when_line_is_inside_the_routes_handler(lab):
    merged = correlate.correlate(
        [sg("sqli", "CWE-89", 26), sg("xss", "CWE-79", 37), sg("debug", "CWE-489", 42, "medium"),
         zap("sqli", "CWE-89", "/user")],
        str(lab))
    by = {m["pattern"]: m for m in merged}
    assert len(merged) == 3
    assert by["sqli"]["sources"] == "semgrep+zap"
    assert (by["sqli"]["file"], by["sqli"]["line"], by["sqli"]["param"]) == ("app.py", 26, "name")
    assert by["sqli"]["handler"] == "user"
    assert by["xss"]["sources"] == "semgrep"
    assert by["debug"]["handler"] == correlate.MODULE
    # severity first, then confirmed-by-both above single-source
    assert [m["pattern"] for m in merged] == ["sqli", "xss", "debug"]
    assert [m["priority"] for m in merged] == [1, 2, 4]


def test_no_merge_when_cwe_differs_or_route_is_another_handler(lab):
    merged = correlate.correlate(
        [sg("sqli", "CWE-89", 26), zap("xss", "CWE-79", "/user"), zap("sqli", "CWE-89", "/hello")],
        str(lab))
    assert len(merged) == 3
    assert {m["sources"] for m in merged} == {"semgrep", "zap"}


def test_zap_finding_on_unknown_route_keeps_its_url_identity(lab):
    (m,) = correlate.correlate([zap("sqli", "CWE-89", "/not-a-route")], str(lab))
    assert m["file"] is None and m["sources"] == "zap"


def test_fingerprint_ignores_line_numbers_but_not_the_handler(lab):
    a, b, c = sg("sqli", "CWE-89", 24), sg("sqli", "CWE-89", 28), sg("sqli", "CWE-89", 36)
    correlate.place([a, b, c], str(lab))
    assert (a.handler, b.handler, c.handler) == ("user", "user", "hello")
    assert correlate.fingerprint(a) == correlate.fingerprint(b) != correlate.fingerprint(c)


def test_dynamic_routes_and_trailing_slash(tmp_path):
    (tmp_path / "app.py").write_text(
        "from flask import Flask\napp = Flask(__name__)\n\n"
        "@app.get('/item/<int:item_id>/')\ndef item(item_id):\n    return 'x'\n")
    funcs = correlate.functions(str(tmp_path))
    assert correlate.route_for_url(funcs, "http://h/item/7").name == "item"
    assert correlate.route_for_url(funcs, "http://h/item/7/").name == "item"
    assert correlate.route_for_url(funcs, "http://h/item/7/extra") is None
