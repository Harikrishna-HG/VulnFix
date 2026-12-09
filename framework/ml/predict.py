"""Score one line of code for triage (build-guide Step 14.4)."""
from __future__ import annotations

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
