"""Template fix for the debug pattern (build-guide Step 8).

A template takes a file's text and a line number and returns the fixed text,
or None when the code does not have the exact shape it knows. Declining is a
feature: a template must never guess.

Shape fixed:
    app.run(..., debug=True, ...)  ->  app.run(..., debug=False, ...)

Only a literal debug=True keyword in a .run(...) call that starts on `line`.
"""
from __future__ import annotations

import ast

from framework.patches import _source


def fix(source: str, line: int) -> str | None:
    """Return patched source, or None if the line is not a shape we fix."""
    tree = _source.parse(source)
    if tree is None:
        return None
    calls = [n for n in ast.walk(tree)
             if isinstance(n, ast.Call) and n.lineno == line
             and isinstance(n.func, ast.Attribute) and n.func.attr == "run"]
    if len(calls) != 1:
        return None
    debug = [k for k in calls[0].keywords if k.arg == "debug"]
    if len(debug) != 1 or not (isinstance(debug[0].value, ast.Constant)
                               and debug[0].value.value is True):
        return None
    start, end = _source.span(source, debug[0].value)
    new = _source.replace(source, [(start, end, "False")])
    return new if _source.compiles(new) else None
