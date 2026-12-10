"""Download a labelled dataset for the triage model (build-guide Step 14.2).

Dataset: DetectVul/Vudenc on Hugging Face -- Python functions from
vulnerability-fixing commits on GitHub (the VUDENC corpus: SQL injection, XSS,
command injection, XSRF, remote code execution, path disclosure, open
redirect), with one label per statement: 0 = not changed by the fix, 1-7 = the
vulnerability class of the fix that changed it. The dataset does not say which
id is which class, so the model only learns label > 0 ("vulnerable").

The model scores one statement at a time, so each function is split into its
statements. Real code (`raw_lines`) is kept, not the dataset's normalised
`lines` (VAR_0, 'string'): the model must read code as the scanner sees it.

    python -m framework.ml.download        # writes data/train.csv, data/test.csv
"""
from __future__ import annotations

import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
DATA = ROOT / "data"
DATASET = "DetectVul/Vudenc"
# Pinned so a rerun trains on exactly the same data.
REVISION = "64202e5d4d4c6f156c3aaee32643ddae290a8b98"


def flatten(code: str) -> str:
    """One statement on one line: a multi-line call reads like a single line."""
    return " ".join(code.split())


def statements(rows, split: str) -> list[dict]:
    """One record per non-empty statement of every function in `rows`."""
    out = []
    for func, row in enumerate(rows):
        for code, label, kind in zip(row["raw_lines"], row["label"], row["type"]):
            code = flatten(code)
            if code:
                out.append({"split": split, "func": func, "code": code,
                            "label": int(label), "kind": kind.rstrip("'")})
    return out


def main(out_dir: pathlib.Path = DATA) -> None:
    try:
        import pandas as pd
        from datasets import load_dataset
    except ImportError:
        raise SystemExit("missing packages: pip install -r requirements.txt") from None

    print(f"downloading {DATASET} @ {REVISION[:12]} ...")
    ds = load_dataset(DATASET, revision=REVISION)
    out_dir.mkdir(parents=True, exist_ok=True)
    for split in ("train", "test"):
        frame = pd.DataFrame(statements(ds[split], split))
        path = out_dir / f"{split}.csv"
        frame.to_csv(path, index=False)
        print(f"{path}: {len(frame)} statements from {frame['func'].nunique()} functions, "
              f"{(frame['label'] > 0).mean():.1%} labelled vulnerable")
    print("next:  python -m framework.ml.train")


if __name__ == "__main__":
    main()
