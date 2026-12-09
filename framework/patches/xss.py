"""Template fix for the xss pattern (build-guide Step 8).

A template takes a file's text and a line number and returns the fixed text,
or None when the code does not have the exact shape it knows. Declining is a
feature: a template must never guess.

Shape fixed:
    return f"<h1>Hello {name}</h1>"
 -> return f"<h1>Hello {escape(name)}</h1>"     (+ from markupsafe import escape)

Every unescaped {value} in the returned f-string must be a plain
name/attribute with no format spec or !conversion. If the module already uses
the name `escape` for something other than markupsafe's, the template declines.
"""
from __future__ import annotations

import ast

from framework.patches import _source

IMPORT = "from markupsafe import escape"


def _is_escape_call(expr: ast.AST) -> bool:
    if not isinstance(expr, ast.Call):
        return False
    f = expr.func
    return (isinstance(f, ast.Name) and f.id == "escape") or (
        isinstance(f, ast.Attribute) and f.attr == "escape"
        and isinstance(f.value, ast.Name) and f.value.id == "markupsafe")


def _escape_status(tree: ast.Module) -> str:
    """"imported" if markupsafe's escape is in scope, "free" if the name is
    unused, "taken" if `escape` means something else here."""
    imported, used = False, False
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if (alias.asname or alias.name) == "escape":
                    if node.module == "markupsafe" and alias.name == "escape" and node.col_offset == 0:
                        imported = True
                    else:
                        return "taken"
        elif isinstance(node, ast.Import):
            if any(a.asname == "escape" for a in node.names):
                return "taken"
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name == "escape":
                return "taken"
        elif isinstance(node, ast.arg) and node.arg == "escape":
            return "taken"
        elif isinstance(node, ast.Name) and node.id == "escape":
            if isinstance(node.ctx, ast.Store):
                return "taken"
            used = True
    if imported:
        return "imported"
    return "taken" if used else "free"


def _import_offset(source: str, tree: ast.Module) -> int:
    """Where to insert the import: after the module's leading imports."""
    body = tree.body
    i = 0
    if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) \
            and isinstance(body[0].value.value, str):
        i = 1                                      # skip the module docstring
    last = body[i - 1] if i else None
    while i < len(body) and isinstance(body[i], (ast.Import, ast.ImportFrom)):
        last = body[i]
        i += 1
    if last is None:
        return 0
    starts = _source._line_starts(source)
    return starts[last.end_lineno] if last.end_lineno < len(starts) else len(source)


def fix(source: str, line: int) -> str | None:
    """Return patched source, or None if the line is not a shape we fix."""
    tree = _source.parse(source)
    if tree is None:
        return None
    returns = [n for n in ast.walk(tree)
               if isinstance(n, ast.Return) and n.lineno == line
               and isinstance(n.value, ast.JoinedStr)]
    if len(returns) != 1:
        return None
    edits = []
    for v in returns[0].value.values:
        if not isinstance(v, ast.FormattedValue) or _is_escape_call(v.value):
            continue
        if v.conversion != -1 or v.format_spec is not None or not _source.is_simple(v.value):
            return None
        text = _source.segment(source, v.value)
        if text != ast.unparse(v.value):
            return None            # positions inside the f-string are unreliable
        start, end = _source.span(source, v.value)
        edits.append((start, end, f"escape({text})"))
    if not edits:
        return None
    status = _escape_status(tree)
    if status == "taken":
        return None
    if status == "free":
        at = _import_offset(source, tree)
        nl = _source.newline_of(source)
        if at == len(source) and source and not source.endswith(("\n", "\r")):
            edits.append((at, at, nl + IMPORT + nl))
        else:
            edits.append((at, at, IMPORT + nl))
    new = _source.replace(source, edits)
    return new if _source.compiles(new) else None
