"""Stage 5, Patch: one template fix per pattern.

Every template has the same signature:

    fix(source: str, line: int) -> str | None

It returns the whole file with the fix applied, or None to DECLINE when the
code at `line` is not the exact shape it knows. Declining is a feature: a
template never guesses, and the developer fixes a declined finding by hand.
Each template also confirms that the patched file still parses.
"""
from __future__ import annotations

import difflib
import os
from collections.abc import Callable
from pathlib import Path

from framework import VulnFixError
from framework.patches import debug, sqli, xss

TEMPLATES: dict[str, Callable[[str, int], str | None]] = {
    "sqli": sqli.fix,
    "xss": xss.fix,
    "debug": debug.fix,
}


def project_file(root: str | os.PathLike, file: str) -> Path:
    """root/file as an absolute path, refusing anything outside root.

    A finding's file comes from scanner output; "../x.py" or an absolute path
    must never let a patch reach a file outside the project (or its copy).
    """
    root = Path(root).resolve()
    target = (root / file).resolve()
    if not target.is_relative_to(root) or not target.is_file():
        raise VulnFixError(f"refusing {file!r}: not a file inside {root}")
    return target


def read_source(path: str | os.PathLike) -> str:
    """A file's text exactly as stored (\\r\\n kept), for patching and diffing."""
    with open(path, encoding="utf-8", newline="") as f:
        return f.read()


def make_diff(old: str, new: str, file: str) -> str:
    """Unified diff of one file, with paths relative to the project root.

    Apply it from the project folder with:  git apply <diff file>
    """
    lines = []
    for line in difflib.unified_diff(old.splitlines(keepends=True),
                                     new.splitlines(keepends=True),
                                     fromfile=f"a/{file}", tofile=f"b/{file}"):
        if not line.endswith(("\n", "\r")):
            line += "\n\\ No newline at end of file\n"
        lines.append(line)
    return "".join(lines)
