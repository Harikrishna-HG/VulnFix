"""Tests for handler placement, fingerprints, duplicates and priority."""
from framework import correlate
from framework.normaliser import Finding


def sg(pattern, line, severity="high", file="app.py", cwe="CWE-89"):
    return Finding("semgrep", pattern, cwe, severity, file, line)


def test_route_map_of_lab_app(lab):
    funcs = {f.name: (f.routes, f.param) for f in correlate.functions(lab) if f.routes}
    assert funcs == {"index": (["/"], None), "user": (["/user"], "name"),
                     "hello": (["/hello"], "name")}


def test_place_fills_handler_route_and_param(lab):
    sqli, xss, debug = sg("sqli", 26), sg("xss", 37, cwe="CWE-79"), sg("debug", 42, "medium")
    correlate.place([sqli, xss, debug], lab)
    assert (sqli.handler, sqli.url, sqli.param) == ("user", "/user", "name")
    assert (xss.handler, xss.url, xss.param) == ("hello", "/hello", "name")
    assert (debug.handler, debug.url, debug.param) == (correlate.MODULE, None, None)


def test_fingerprint_ignores_line_numbers_but_not_the_handler(lab):
    a, b, c = sg("sqli", 24), sg("sqli", 28), sg("sqli", 36)
    correlate.place([a, b, c], lab)
    assert (a.handler, b.handler, c.handler) == ("user", "user", "hello")
    assert correlate.fingerprint(a) == correlate.fingerprint(b) != correlate.fingerprint(c)


def test_dedupe_keeps_the_first_finding_per_handler(lab):
    first, second, other = sg("sqli", 27), sg("sqli", 26), sg("sqli", 36)
    correlate.place([first, second, other], lab)
    kept = correlate.dedupe([first, second, other])
    assert [f.line for f in kept] == [26, 36]


def test_priority_follows_severity():
    assert [correlate.priority(s) for s in ("high", "medium", "low", "?")] == [1, 2, 3, 3]


def test_correlate_returns_rows_most_urgent_first(lab):
    rows = correlate.correlate([sg("debug", 42, "medium", cwe="CWE-489"),
                                sg("xss", 37, cwe="CWE-79"), sg("sqli", 26)], lab)
    assert [(r["pattern"], r["priority"]) for r in rows] == [("sqli", 1), ("xss", 1), ("debug", 2)]
    assert all(len(r["fingerprint"]) == 64 and r["sources"] == "semgrep" for r in rows)


def test_routes_with_converters_and_blueprints(tmp_path):
    (tmp_path / "app.py").write_text(
        "from flask import Blueprint, request\nbp = Blueprint('b', __name__)\n\n"
        "@bp.get('/item/<int:item_id>')\n@bp.get('/item')\ndef item(item_id=0):\n"
        "    q = request.args['q']\n    return q\n")
    f = sg("xss", 8, cwe="CWE-79")
    correlate.place([f], tmp_path)
    assert (f.handler, f.url, f.param) == ("item", "/item", "q")   # the route without <...>
