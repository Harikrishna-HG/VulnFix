"""Checks of the design rules, so they cannot quietly erode:

- every SQL statement runs in framework/db.py, and its text is built only
  from string literals and module constants -- never from values (an
  f-string, % or .format()): parameterised SQL only;
- the CLI and the GUI are thin: no SQL, no sqlite3, no subprocesses, no
  templates or hashing of their own;
- the GUI never runs in debug mode and binds to loopback only.
"""
import ast
from pathlib import Path

import config

FRAMEWORK = config.ROOT / "framework"
SQL_CALLS = {"execute", "executemany", "executescript"}


def sql_calls(path: Path) -> list[ast.Call]:
    """Real .execute*() calls in a file (docstrings and comments do not count)."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return [n for n in ast.walk(tree) if isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute) and n.func.attr in SQL_CALLS]


def constant_sql(node: ast.AST) -> bool:
    """A string literal, a MODULE_CONSTANT, or such pieces joined with +."""
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str)
    if isinstance(node, ast.Name):
        return node.id.lstrip("_").isupper()
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return constant_sql(node.left) and constant_sql(node.right)
    return False


def test_sql_runs_only_in_db_py():
    callers = [p.relative_to(config.ROOT).as_posix() for p in sorted(FRAMEWORK.rglob("*.py"))
               if sql_calls(p)]
    assert callers == ["framework/db.py"]


def test_sql_text_is_never_built_from_values():
    calls = sql_calls(FRAMEWORK / "db.py")
    assert len(calls) > 20
    for call in calls:
        assert constant_sql(call.args[0]), f"line {call.lineno}: SQL built from a value"


def test_cli_and_gui_are_thin():
    for path in [FRAMEWORK / "cli.py", *sorted((FRAMEWORK / "web").rglob("*.py"))]:
        text = path.read_text(encoding="utf-8")
        for forbidden in ("sqlite3", "subprocess", "hashlib", "TEMPLATES", ".execute(",
                          "INSERT ", "SELECT "):
            assert forbidden not in text, f"{path.name} contains {forbidden!r}"


def test_gui_debug_off_and_loopback_only():
    text = (FRAMEWORK / "web" / "app.py").read_text(encoding="utf-8")
    assert "debug=False" in text and "debug=True" not in text
    assert config.WEB_HOST == "127.0.0.1"
