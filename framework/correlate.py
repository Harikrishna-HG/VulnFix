"""Correlate: give each finding a stable identity, merge duplicates, set priority.

    place()        find the function around each finding (its "handler"),
                   and that handler's Flask route and query parameter
    fingerprint()  sha256(pattern | file | handler): no line number, so code
                   edited above a finding does not change its identity, and
                   a later scan recognises the same vulnerability
    dedupe()       one finding per fingerprint
    priority()     rule-based order, 1 = fix first; used whenever no ML score
                   exists (the model is optional and advisory)

Limitations: routes are read only from decorators with a literal path
(@app.route("/x"), @bp.get("/x")); add_url_rule and class-based views are not
mapped. Two findings of one pattern in one handler share a fingerprint, so
they are merged; after the first is fixed, the rescan still reports the
second and validation fails rather than hiding it.
"""
from __future__ import annotations

import ast
import hashlib
import logging
import pathlib
from dataclasses import asdict, dataclass

import config
from framework.normaliser import Finding

log = logging.getLogger(__name__)

MODULE = "<module>"          # handler name for code outside any function
ROUTE_METHODS = {"route", "get", "post", "put", "patch", "delete"}
SEVERITY_RANK = {"high": 1, "medium": 2, "low": 3}


@dataclass
class Function:
    """A function in the project's source, with what Flask routes it serves."""
    file: str                # relative to the project root, forward slashes
    name: str
    start: int               # the `def` line
    end: int
    routes: list[str]        # paths from @app.route("/path") decorators
    param: str | None        # first request.args key it reads, if any


# --- reading the source ---------------------------------------------------------

def _routes(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    paths = []
    for dec in node.decorator_list:
        if (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)
                and dec.func.attr in ROUTE_METHODS and dec.args
                and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str)):
            paths.append(dec.args[0].value)
    return paths


def _is_request_args(node: ast.AST) -> bool:
    return (isinstance(node, ast.Attribute) and node.attr == "args"
            and isinstance(node.value, ast.Name) and node.value.id == "request")


def query_param(node: ast.AST) -> str | None:
    """The first request.args.get("x") / request.args["x"] key read in `node`."""
    for n in ast.walk(node):
        if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and n.func.attr == "get" and _is_request_args(n.func.value)
                and n.args and isinstance(n.args[0], ast.Constant)
                and isinstance(n.args[0].value, str)):
            return n.args[0].value
        if (isinstance(n, ast.Subscript) and _is_request_args(n.value)
                and isinstance(n.slice, ast.Constant) and isinstance(n.slice.value, str)):
            return n.slice.value
    return None


def functions(project: str | pathlib.Path) -> list[Function]:
    """Every function in the project's Python files, with its routes."""
    root = pathlib.Path(project)
    out = []
    for py in sorted(root.rglob("*.py")):
        rel = py.relative_to(root)
        if config.SNAPSHOT_SKIP_DIRS & set(rel.parts):
            continue
        try:
            tree = ast.parse(py.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError, OSError):
            log.warning("cannot parse %s; its findings get no handler", rel.as_posix())
            continue
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                out.append(Function(rel.as_posix(), node.name, node.lineno, node.end_lineno,
                                    _routes(node), query_param(node)))
    return out


def handler_at(funcs: list[Function], file: str, line: int) -> Function | None:
    """The innermost function in `file` whose body contains `line`."""
    inside = [f for f in funcs if f.file == file and f.start <= line <= f.end]
    return min(inside, key=lambda f: f.end - f.start, default=None)


def place(findings: list[Finding], project: str | pathlib.Path,
          funcs: list[Function] | None = None) -> None:
    """Fill in handler, url (route) and param of each finding, in place."""
    funcs = functions(project) if funcs is None else funcs
    for f in findings:
        h = handler_at(funcs, f.file, f.line)
        if h is None:
            f.handler, f.url, f.param = MODULE, None, None
            continue
        f.handler = h.name
        # A route without <converters> can be requested as-is by the targeted test.
        f.url = next((r for r in h.routes if "<" not in r), h.routes[0] if h.routes else None)
        f.param = h.param


# --- identity, duplicates and priority --------------------------------------------

def fingerprint(finding: Finding) -> str:
    """Stable id of one vulnerability: sha256 of pattern | file | handler."""
    key = f"{finding.pattern}|{finding.file}|{finding.handler or MODULE}"
    return hashlib.sha256(key.encode()).hexdigest()


def dedupe(findings: list[Finding]) -> list[Finding]:
    """One finding per fingerprint: the first by line is kept, and the
    scanners that reported any of the duplicates are combined."""
    kept: dict[str, Finding] = {}
    for f in sorted(findings, key=lambda f: (f.file, f.line)):
        fp = fingerprint(f)
        if fp not in kept:
            kept[fp] = f
        elif f.source not in kept[fp].source.split("+"):
            kept[fp].source = "+".join(sorted({*kept[fp].source.split("+"), f.source}))
    return list(kept.values())


def priority(severity: str) -> int:
    """Rule-based priority from the rule's severity: 1 = fix first."""
    return SEVERITY_RANK.get(severity, 3)


def correlate(findings: list[Finding], project: str | pathlib.Path) -> list[dict]:
    """place() + dedupe() + priority(): the rows to store, most urgent first."""
    place(findings, project)
    rows = []
    for f in dedupe(findings):
        row = asdict(f)
        row.update(fingerprint=fingerprint(f), sources=f.source, priority=priority(f.severity))
        rows.append(row)
    rows.sort(key=lambda r: (r["priority"], r["file"], r["line"]))
    return rows
