"""Merge duplicate findings and set priority (build-guide Step 6).

This matching rule is the design's weakest point; your risk register (R3) says
so. State its limits in the report: it relies on Flask's decorator route style.
"""
from __future__ import annotations

import ast
import hashlib
import pathlib
import re
from dataclasses import dataclass
from urllib.parse import urlparse

from framework.normaliser import Finding

# Folders never treated as application source.
SKIP = {".git", ".venv", "venv", "__pycache__", "out", "data", "models", ".pytest_cache"}
ROUTE_METHODS = {"route", "get", "post", "put", "patch", "delete"}
SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
MODULE = "<module>"   # handler name for code outside any function


@dataclass
class Function:
    file: str            # relative to the project root, forward slashes
    name: str
    start: int           # the `def` line
    end: int
    routes: list[str]    # paths from @app.route("/path") decorators


def functions(project: str) -> list[Function]:
    """Every function in the project's Python files, with its Flask routes."""
    root = pathlib.Path(project)
    out = []
    for py in sorted(root.rglob("*.py")):
        rel = py.relative_to(root)
        if SKIP & set(rel.parts):
            continue
        try:
            tree = ast.parse(py.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                out.append(Function(rel.as_posix(), node.name, node.lineno,
                                    node.end_lineno, _routes(node)))
    return out


def _routes(node) -> list[str]:
    paths = []
    for dec in node.decorator_list:
        if (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)
                and dec.func.attr in ROUTE_METHODS and dec.args
                and isinstance(dec.args[0], ast.Constant)
                and isinstance(dec.args[0].value, str)):
            paths.append(dec.args[0].value)
    return paths


def handler_at(funcs: list[Function], file: str, line: int) -> Function | None:
    """The innermost function in `file` whose body contains `line`."""
    inside = [f for f in funcs if f.file == file and f.start <= line <= f.end]
    return min(inside, key=lambda f: f.end - f.start, default=None)


def _route_regex(path: str) -> re.Pattern:
    # /user/<int:id> -> ^/user/[^/]+$ ; a trailing slash is optional.
    parts = re.split(r"<[^>]+>", path.rstrip("/") or "/")
    return re.compile("^" + "[^/]+".join(re.escape(p) for p in parts) + "/?$")


def route_for_url(funcs: list[Function], url: str) -> Function | None:
    """The function whose @route matches the path of `url`."""
    path = urlparse(url).path or "/"
    for f in funcs:
        if any(_route_regex(r).match(path) for r in f.routes):
            return f
    return None


def fingerprint(finding: Finding) -> str:
    """Stable id for one finding, so a later scan recognises it.

    pattern + file + handler function name: no line numbers, so editing code
    above the finding does not change its identity. A finding that could not
    be placed in the source (ZAP alert on an unknown route) falls back to
    pattern + URL path + parameter.
    """
    if finding.file:
        key = f"{finding.pattern}|{finding.file}|{finding.handler or MODULE}"
    else:
        key = f"{finding.pattern}|url:{urlparse(finding.url or '').path}|{finding.param or ''}"
    return hashlib.sha256(key.encode()).hexdigest()


def place(findings: list[Finding], project: str, funcs: list[Function] | None = None) -> None:
    """Fill in handler (and, for ZAP, file) from the source code, in place."""
    funcs = functions(project) if funcs is None else funcs
    for f in findings:
        if f.file and f.line:
            h = handler_at(funcs, f.file, f.line)
            f.handler = h.name if h else MODULE
        elif f.url:
            h = route_for_url(funcs, f.url)
            if h:
                f.file, f.handler = h.file, h.name


def priority(severity: str, confirmed_by_both: bool) -> int:
    """1 = fix first. Severity first, then confirmed-by-both above single-source."""
    return SEVERITY_RANK.get(severity, 2) * 2 + (1 if confirmed_by_both else 2)


def correlate(findings: list[Finding], project: str) -> list[dict]:
    """Merge Semgrep+ZAP findings for the same vulnerability; set priority.

    A Semgrep and a ZAP finding match when the CWE is equal AND the Semgrep line
    is inside the function that handles the ZAP URL's path. Both then have the
    same pattern + file + handler, so they share a fingerprint.
    """
    place(findings, project)
    merged: dict[str, dict] = {}
    # Semgrep first so a merged finding keeps Semgrep's exact file + line.
    for f in sorted(findings, key=lambda f: f.source != "semgrep"):
        fp = fingerprint(f)
        m = merged.get(fp)
        if m is None:
            merged[fp] = {
                "fingerprint": fp, "pattern": f.pattern, "cwe": f.cwe,
                "severity": f.severity, "file": f.file, "line": f.line,
                "handler": f.handler, "url": f.url, "param": f.param,
                "sources": [f.source], "message": f.message,
            }
            continue
        if f.source not in m["sources"]:
            m["sources"].append(f.source)
        if SEVERITY_RANK.get(f.severity, 2) < SEVERITY_RANK.get(m["severity"], 2):
            m["severity"] = f.severity
        for key in ("line", "url", "param"):
            if m[key] is None:
                m[key] = getattr(f, key)
    result = list(merged.values())
    for m in result:
        both = {"semgrep", "zap"} <= set(m["sources"])
        m["sources"] = "+".join(sorted(m["sources"]))
        m["priority"] = priority(m["severity"], both)
    result.sort(key=lambda m: (m["priority"], m["file"] or "", m["line"] or 0))
    return result
