"""Tests for the template fixes.

Each template must fix its exact shape, produce a file that still parses,
and decline (return None) everything else.
"""
import pytest

from framework import VulnFixError
from framework.patches import TEMPLATES, make_diff, project_file, read_source
from tests.conftest import LAB, LAB_LINES

APP = read_source(LAB / "app.py")


@pytest.mark.parametrize("pattern", ["sqli", "xss", "debug"])
def test_fixes_lab_app_and_still_compiles(pattern):
    new = TEMPLATES[pattern](APP, LAB_LINES[pattern])
    assert new is not None and new != APP
    compile(new, "app.py", "exec")


def test_sqli_becomes_a_parameterised_query():
    new = TEMPLATES["sqli"](APP, LAB_LINES["sqli"])
    assert '"SELECT id, name FROM users WHERE name = ?", (name,)' in new
    assert "f\"SELECT" not in new


def test_xss_escapes_and_imports_markupsafe():
    new = TEMPLATES["xss"](APP, LAB_LINES["xss"])
    assert 'return f"<h1>Hello {escape(name)}</h1>"' in new
    assert "from flask import Flask, request\nfrom markupsafe import escape\n" in new


def test_debug_is_switched_off():
    new = TEMPLATES["debug"](APP, LAB_LINES["debug"])
    assert 'app.run(host="127.0.0.1", port=5000, debug=False)' in new


@pytest.mark.parametrize("pattern,line", [
    ("sqli", 27), ("sqli", LAB_LINES["xss"]), ("xss", LAB_LINES["sqli"]),
    ("debug", LAB_LINES["xss"]), ("xss", 1),
])
def test_declines_a_line_without_its_shape(pattern, line):
    assert TEMPLATES[pattern](APP, line) is None


def test_declines_source_that_does_not_parse():
    assert TEMPLATES["sqli"]("def broken(:\n", 1) is None


@pytest.mark.parametrize("code", [
    'con.execute(f"SELECT * FROM {table}")',                         # identifier, not a value
    'con.execute(f"SELECT * FROM t WHERE n LIKE \'%{x}%\'")',        # value inside a pattern
    'con.execute(f"SELECT * FROM t WHERE n = \'{x}\'", (y,))',       # already has params
    'con.execute(f"SELECT * FROM t WHERE n = \'{x!r}\'")',           # conversion
    'con.execute(f"SELECT * FROM t WHERE n = \'{x.strip()}\'")',     # call, not a name
    'con.execute("SELECT * FROM t WHERE n = ?", (x,))',               # already safe
])
def test_sqli_declines_shapes_it_cannot_fix_safely(code):
    assert TEMPLATES["sqli"](code + "\n", 1) is None


def test_sqli_unquoted_comparisons_and_several_values():
    src = 'cur.execute(f"SELECT * FROM t WHERE id = {uid} AND owner = \'{user.name}\'")\n'
    assert TEMPLATES["sqli"](src, 1) == (
        'cur.execute("SELECT * FROM t WHERE id = ? AND owner = ?", (uid, user.name))\n')


def test_xss_declines_unknown_escape_and_format_specs():
    taken = "from html import escape\ndef f(n):\n    return f'<b>{n}</b>'\n"
    assert TEMPLATES["xss"](taken, 3) is None
    spec = "def f(n):\n    return f'<b>{n:>10}</b>'\n"
    assert TEMPLATES["xss"](spec, 2) is None
    done = "from markupsafe import escape\ndef f(n):\n    return f'<b>{escape(n)}</b>'\n"
    assert TEMPLATES["xss"](done, 3) is None


def test_xss_reuses_existing_import_and_escapes_only_raw_values():
    src = "from markupsafe import escape\ndef f(a, b):\n    return f'{escape(a)} {b}'\n"
    assert TEMPLATES["xss"](src, 3) == (
        "from markupsafe import escape\ndef f(a, b):\n    return f'{escape(a)} {escape(b)}'\n")


def test_xss_keeps_windows_line_endings():
    src = APP.replace("\n", "\r\n")
    new = TEMPLATES["xss"](src, LAB_LINES["xss"])
    assert "from markupsafe import escape\r\n" in new
    assert "\n" not in new.replace("\r\n", "")


def test_debug_declines_non_literal_flag():
    assert TEMPLATES["debug"]("app.run(debug=flag)\n", 1) is None
    assert TEMPLATES["debug"]("app.run(debug=False)\n", 1) is None


def test_debug_handles_a_multiline_call():
    src = "app.run(\n    host='127.0.0.1',\n    debug=True,\n)\n"
    assert TEMPLATES["debug"](src, 1) == "app.run(\n    host='127.0.0.1',\n    debug=False,\n)\n"


def test_diff_is_a_unified_diff_relative_to_the_project():
    new = TEMPLATES["debug"](APP, LAB_LINES["debug"])
    diff = make_diff(APP, new, "app.py")
    assert diff.startswith("--- a/app.py\n+++ b/app.py\n@@")
    assert "-    app.run(host=\"127.0.0.1\", port=5000, debug=True)\n" in diff
    assert "+    app.run(host=\"127.0.0.1\", port=5000, debug=False)\n" in diff


def test_project_file_stays_inside_the_project(lab, tmp_path):
    (tmp_path / "outside.py").write_text("x = 1\n")
    assert project_file(lab, "app.py") == (lab / "app.py").resolve()
    for bad in ("../outside.py", str(tmp_path / "outside.py"), "missing.py", "."):
        with pytest.raises(VulnFixError, match="not a file inside"):
            project_file(lab, bad)
