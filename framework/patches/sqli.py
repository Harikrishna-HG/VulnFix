"""Template fix for the sqli pattern (build-guide Step 8).

A template takes a file's text and a line number and returns the fixed text,
or None when the code does not have the exact shape it knows. Declining is a
feature: a template must never guess.

Shape fixed:
    con.execute(f"SELECT ... WHERE name = '{name}'")
 -> con.execute("SELECT ... WHERE name = ?", (name,))

Each {value} must be a plain name/attribute that sits where a SQL value goes:
inside quotes ('{name}') or straight after a comparison (id = {id}). Anything
else -- a table name, LIKE '%{x}%', a format spec, an existing parameter tuple
-- is declined.
"""
from __future__ import annotations

import ast
import re

from framework.patches import _source

COMPARISON = re.compile(r"(=|!=|<>|<=|>=|<|>|\bLIKE)\s*$", re.IGNORECASE)


def _parameterise(fstring: ast.JoinedStr) -> tuple[str, list[str]] | None:
    """SQL text with ? placeholders, and the parameter expressions; or None."""
    parts: list = [v.value if isinstance(v, ast.Constant) else v for v in fstring.values]
    sql, params = "", []
    for i, part in enumerate(parts):
        if isinstance(part, str):
            sql += part
            continue
        if part.conversion != -1 or part.format_spec is not None or not _source.is_simple(part.value):
            return None
        after = parts[i + 1] if i + 1 < len(parts) else ""
        if not isinstance(after, str):
            return None          # two placeholders back to back: not a value
        if sql[-1:] in ("'", '"') and after[:1] == sql[-1]:
            sql = sql[:-1] + "?"        # '{name}' -> ?
            parts[i + 1] = after[1:]
        elif COMPARISON.search(sql) and after[:1] not in ("'", '"'):
            sql += "?"                  # id = {id} -> id = ?
        else:
            return None
        params.append(ast.unparse(part.value))
    return (sql, params) if params else None


def _literal(text: str) -> str:
    if '"' not in text and "\\" not in text and "\n" not in text and "\r" not in text:
        return f'"{text}"'
    return repr(text)


def fix(source: str, line: int) -> str | None:
    """Return patched source, or None if the line is not a shape we fix."""
    tree = _source.parse(source)
    if tree is None:
        return None
    calls = [n for n in ast.walk(tree)
             if isinstance(n, ast.Call) and n.lineno == line
             and isinstance(n.func, ast.Attribute) and n.func.attr == "execute"]
    if len(calls) != 1:
        return None
    call = calls[0]
    if len(call.args) != 1 or call.keywords or not isinstance(call.args[0], ast.JoinedStr):
        return None
    result = _parameterise(call.args[0])
    if result is None:
        return None
    sql, params = result
    args = f"({params[0]},)" if len(params) == 1 else f"({', '.join(params)})"
    start, end = _source.span(source, call.args[0])
    new = _source.replace(source, [(start, end, f"{_literal(sql)}, {args}")])
    return new if _source.compiles(new) else None
