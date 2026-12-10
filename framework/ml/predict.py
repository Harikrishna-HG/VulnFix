"""Score one statement of code for triage (build-guide Step 14.4)."""
from __future__ import annotations

import ast
import functools
import pathlib

MODEL = pathlib.Path(__file__).resolve().parents[2] / "models" / "triage.joblib"


@functools.lru_cache(maxsize=1)
def _model():
    if not MODEL.exists():
        return None
    try:
        import joblib
    except ImportError:
        return None
    return joblib.load(MODEL)  # only ever a model you trained yourself (Step 14.3)


def score(code: str) -> float | None:
    """P(vulnerable) for a code string, or None until a model is trained.

    The score is advisory: it is shown next to a finding, never acted on.
    """
    model = _model()
    if model is None:
        return None
    return float(model.predict_proba([code])[0][1])


def statement(source: str, line: int) -> str | None:
    """The statement containing `line`, on one line, as the model was trained.

    Scanners report the first line of a match: for a call split over several
    lines that is often just `rows = con.execute(`. The model learnt whole
    statements, so give it the whole statement. A compound statement (if, def,
    with, ...) contributes only its header line, not its body. Falls back to the
    physical line when the file does not parse.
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
