"""Helpers shared by the templates: locate AST nodes and edit exact spans."""
from __future__ import annotations

import ast
import re


def parse(source: str) -> ast.Module | None:
    """The module's AST, or None if it does not parse."""
    try:
        return ast.parse(source)
    except SyntaxError:
        return None


def compiles(source: str) -> bool:
    """Always confirm a patched file still parses before offering it."""
    try:
        compile(source, "<patched>", "exec")
        return True
    except SyntaxError:
        return False


def _line_starts(source: str) -> list[int]:
    # Split on the same newlines Python does (not str.splitlines, which also
    # splits on form feeds and other characters Python treats as plain text).
    return [0] + [m.end() for m in re.finditer(r"\r\n|\r|\n", source)]


def span(source: str, node: ast.AST) -> tuple[int, int]:
    """(start, end) string offsets of `node`. AST columns count UTF-8 bytes."""
    starts = _line_starts(source)

    def offset(lineno: int, col: int) -> int:
        """String offset of a (line, UTF-8 byte column) position."""
        start = starts[lineno - 1]
        line = source[start:starts[lineno] if lineno < len(starts) else len(source)]
        return start + len(line.encode("utf-8")[:col].decode("utf-8"))

    return offset(node.lineno, node.col_offset), offset(node.end_lineno, node.end_col_offset)


def segment(source: str, node: ast.AST) -> str:
    """The exact source text of `node`."""
    s, e = span(source, node)
    return source[s:e]


def replace(source: str, edits: list[tuple[int, int, str]]) -> str:
    """Apply (start, end, text) edits; they must not overlap."""
    for s, e, text in sorted(edits, reverse=True):
        source = source[:s] + text + source[e:]
    return source


def is_simple(expr: ast.AST) -> bool:
    """A plain name or dotted attribute: `name`, `form.name`."""
    while isinstance(expr, ast.Attribute):
        expr = expr.value
    return isinstance(expr, ast.Name)


def newline_of(source: str) -> str:
    """The file's line ending: \r\n, \r or \n."""
    m = re.search(r"\r\n|\r|\n", source)
    return m.group(0) if m else "\n"
