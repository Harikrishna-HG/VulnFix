"""Template fixes, one per pattern (build-guide Step 8)."""
import difflib

from framework.patches import debug, sqli, xss

TEMPLATES = {"sqli": sqli.fix, "xss": xss.fix, "debug": debug.fix}


def read_source(path) -> str:
    """A file's text exactly as stored (\\r\\n kept), for patching and diffing."""
    with open(path, encoding="utf-8", newline="") as f:
        return f.read()


def make_diff(old: str, new: str, file: str) -> str:
    """Unified diff of one file, paths relative to the project root.

    Apply it from the project folder with:  git apply <file>  (or patch -p1).
    """
    lines = []
    for line in difflib.unified_diff(old.splitlines(keepends=True),
                                     new.splitlines(keepends=True),
                                     fromfile=f"a/{file}", tofile=f"b/{file}"):
        if not line.endswith(("\n", "\r")):
            line += "\n\\ No newline at end of file\n"
        lines.append(line)
    return "".join(lines)
