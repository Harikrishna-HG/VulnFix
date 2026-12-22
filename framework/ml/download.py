"""Download the labelled dataset for the triage model -> data/train.csv.

Dataset: DetectVul/Vudenc on Hugging Face, at a pinned revision so every run
trains on the same data. It holds Python functions from vulnerability-fixing
commits on GitHub (the VUDENC corpus: SQL injection, XSS, command injection,
XSRF, remote code execution, path disclosure, open redirect), with a label per
statement: 0 = not changed by the fix, 1-7 = the vulnerability class of the
fix that changed it. The dataset does not name the classes, so the model only
learns "vulnerable" (class 1-7) versus "safe" (0).

The model scores one finding's line of code at a time, so each function is
split into its statements, each flattened onto one line. The real code
(`raw_lines`) is used, not the dataset's normalised copy (VAR_0, FUNC_1, ...).

Columns of data/train.csv:
    code        one statement, whitespace collapsed
    label       1 = vulnerable, 0 = safe (what the model learns)
    vuln_class  the dataset's class id 0-7
    func        id of the function the statement came from (train.py keeps
                each function on one side of the split)
    kind        statement type (Assign, Expr, Return, ...)

    python -m framework.ml.download
"""
from __future__ import annotations

import logging
from pathlib import Path

import config
from framework import VulnFixError, setup_logging

log = logging.getLogger(__name__)

DATASET = "DetectVul/Vudenc"
REVISION = "64202e5d4d4c6f156c3aaee32643ddae290a8b98"


def flatten(code: str) -> str:
    """One statement on one line: a call split over lines reads as one line."""
    return " ".join(code.split())


def statements(rows, first_func: int = 0) -> list[dict]:
    """One record per non-empty statement of every function in `rows`."""
    out = []
    for func, row in enumerate(rows, start=first_func):
        for code, cls, kind in zip(row["raw_lines"], row["label"], row["type"]):
            code = flatten(code)
            if code:
                out.append({"code": code, "label": int(int(cls) > 0), "vuln_class": int(cls),
                            "func": func, "kind": kind.rstrip("'")})
    return out


def main(out: str | Path | None = None) -> Path:
    """Download the dataset and write it as one CSV; returns its path."""
    try:
        import pandas as pd
        from datasets import load_dataset
    except ImportError:
        raise VulnFixError("missing packages: pip install -r requirements.txt") from None

    out = Path(out or config.TRAIN_CSV)
    log.info("downloading %s @ %s (cached after the first time) ...", DATASET, REVISION[:12])
    ds = load_dataset(DATASET, revision=REVISION)
    records: list[dict] = []
    offset = 0                                   # function ids stay unique across halves
    for split in ("train", "test"):              # both halves; train.py re-splits
        records += statements(ds[split], first_func=offset)
        offset += len(ds[split])
    frame = pd.DataFrame(records)
    out.parent.mkdir(parents=True, exist_ok=True)
    frame.to_csv(out, index=False)
    log.info("%s: %d statements from %d functions, %.1f%% labelled vulnerable",
             out, len(frame), frame["func"].nunique(), 100 * frame["label"].mean())
    log.info("next:  python -m framework.ml.train")
    return out


if __name__ == "__main__":
    setup_logging()
    try:
        main()
    except VulnFixError as exc:
        raise SystemExit(f"error: {exc}") from None
