"""Stage 4, Triage: score a finding's line of code with the trained model.

The score (0..1, the model's probability that the statement is vulnerable) is
ADVISORY: it only orders findings in lists and reports. It never applies a
fix, never approves anything and never hides a finding.

If models/triage.joblib is missing or cannot be loaded, score() returns None
and findings keep their rule-based priority: the pipeline never fails
because of the model.
"""
from __future__ import annotations

import ast
import functools
import logging
from pathlib import Path

import config

log = logging.getLogger(__name__)


@functools.lru_cache(maxsize=4)
def _load(path: str, mtime: float):
    """Load a model once per file version (a retrained file is reloaded)."""
    import joblib
    # joblib files are pickles: only ever load a model you trained yourself.
    return joblib.load(path)


_said: set[str] = set()


def _say_once(level: int, message: str) -> None:
    if message not in _said:
        _said.add(message)
        log.log(level, message)


def load_model():
    """The trained model, or None (missing or unreadable: rule-based priority)."""
    path = Path(config.MODEL_PATH)
    if not path.is_file():
        _say_once(logging.INFO, f"no triage model at {path}: findings keep their "
                                "rule-based priority")
        return None
    try:
        return _load(str(path), path.stat().st_mtime)
    except Exception as exc:          # corrupt file, other scikit-learn version, ...
        _say_once(logging.WARNING, f"cannot load the triage model {path} ({exc}): "
                                   "using rule-based priority")
        return None


def score(code: str) -> float | None:
    """P(vulnerable) for one statement of code, or None when there is no model."""
    model = load_model()
    if model is None or not code:
        return None
    try:
        return round(float(model.predict_proba([code])[0][1]), 4)
    except Exception as exc:
        log.warning("the triage model could not score a finding (%s)", exc)
        return None


def statement(source: str, line: int) -> str | None:
    """The statement containing `line`, on one line, as the model was trained.

    Scanners report the first line of a match; for a call split over several
    lines that is often just `rows = con.execute(`, so the whole statement is
    used. A compound statement (if, def, with, ...) gives only its header
    line. Falls back to the physical line when the file does not parse.
    """
    lines = source.splitlines()
    if not 1 <= line <= len(lines):
        return None
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return " ".join(lines[line - 1].split()) or None
    best = None
    for node in ast.walk(tree):
        if (isinstance(node, ast.stmt) and node.lineno <= line <= (node.end_lineno or node.lineno)
                and (best is None or node.lineno >= best.lineno)):
            best = node
    if best is None or hasattr(best, "body"):
        text = lines[line - 1]
    else:
        text = "\n".join(lines[best.lineno - 1:best.end_lineno])
    return " ".join(text.split()) or None


def score_finding(project: str | Path, file: str, line: int | None) -> float | None:
    """Score the statement a finding points at, or None (no line, no model)."""
    if not (file and line) or load_model() is None:
        return None
    try:
        source = (Path(project) / file).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    code = statement(source, line)
    return score(code) if code else None
