"""Train the baseline triage model (build-guide Step 14.3).

TF-IDF over code tokens (1-3 grams) + logistic regression, on single
statements from data/train.csv (see download.py). Saves the model to
models/triage.joblib and its test results to models/metrics.json.

    python -m framework.ml.train

How the evaluation is kept honest:

- The dataset records no project or repository, so the split cannot be by
  project. The dataset's own train/test split (by function) is used instead.
- Most test statements (`return result`, `import os`, ...) also occur word for
  word in training. The headline metrics use only test statements the model
  never saw; the full test set is reported second, for comparison.
- Only about 5% of statements are vulnerable, so "always safe" already scores
  about 95% accuracy. Accuracy is shown next to that baseline, and precision,
  recall, F1 and the confusion matrix say more.
- The decision threshold is chosen on a validation part of the training
  functions (best F1), never on the test set.
"""
from __future__ import annotations

import argparse
import datetime
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
DATA = ROOT / "data"
MODELS = ROOT / "models"
# Identifiers, numbers, and every punctuation mark on its own: quotes, braces
# and % are what separate an f-string query from a parameterised one.
TOKEN = r"[A-Za-z_]\w*|\d+|[^\s\w]"
PARAMS = {"ngram_range": (1, 3), "min_df": 2, "max_features": 300_000,
          "alpha": 0.3, "class_weight": "balanced"}


def load(path: pathlib.Path):
    import pandas as pd
    if not path.exists():
        raise SystemExit(f"{path} not found: run  python -m framework.ml.download")
    frame = pd.read_csv(path, keep_default_na=False, dtype={"code": str})
    frame["cls"] = frame["label"].astype(int)
    frame["label"] = (frame["cls"] > 0).astype(int)
    return frame


def build(params: dict = PARAMS):
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
    return Pipeline([
        ("tfidf", TfidfVectorizer(token_pattern=TOKEN, lowercase=False, sublinear_tf=True,
                                  ngram_range=params["ngram_range"], min_df=params["min_df"],
                                  max_features=params["max_features"])),
        ("clf", LogisticRegression(alpha=params["alpha"], class_weight=params["class_weight"],
                                   max_iter=3000)),
    ])


def unseen(frame, seen_codes):
    """Rows whose statement never occurs in `seen_codes`, each (code, label) once."""
    return frame[~frame["code"].isin(set(seen_codes))].drop_duplicates(["code", "label"])


def best_threshold(y, p) -> float:
    """The probability cut-off with the highest F1 on (y, p); 0.5 if y has one class."""
    import numpy as np
    from sklearn.metrics import precision_recall_curve
    if len(set(y)) < 2:
        return 0.5
    precision, recall, cuts = precision_recall_curve(y, p)
    f1 = 2 * precision * recall / np.maximum(precision + recall, 1e-12)
    return float(cuts[int(np.argmax(f1[:-1]))])


def metrics(y, p, threshold: float) -> dict:
    from sklearn.metrics import (accuracy_score, average_precision_score, confusion_matrix,
                                 f1_score, precision_score, recall_score, roc_auc_score)
    y = list(y)
    pred = [int(x >= threshold) for x in p]
    both = len(set(y)) == 2
    positives = sum(y)
    return {
        "accuracy": round(accuracy_score(y, pred), 4),
        "precision": round(precision_score(y, pred, zero_division=0), 4),
        "recall": round(recall_score(y, pred, zero_division=0), 4),
        "f1": round(f1_score(y, pred, zero_division=0), 4),
        "roc_auc": round(roc_auc_score(y, p), 4) if both else None,
        "average_precision": round(average_precision_score(y, p), 4) if both else None,
        "majority_baseline_accuracy": round(max(positives, len(y) - positives) / len(y), 4),
        "support": len(y),
        "positives": positives,
        # rows = actual (safe, vulnerable), columns = predicted (safe, vulnerable)
        "confusion_matrix": confusion_matrix(y, pred, labels=[0, 1]).tolist(),
    }


def by_class(frame, p, threshold: float) -> dict:
    """Recall within each vulnerability class id (names are not in the dataset)."""
    out = {}
    hit = p >= threshold
    for cls in sorted(c for c in frame["cls"].unique() if c > 0):
        mask = (frame["cls"] == cls).to_numpy()
        out[str(cls)] = {"support": int(mask.sum()), "recall": round(float(hit[mask].mean()), 4)}
    return out


def train(data: pathlib.Path = DATA, models: pathlib.Path = MODELS,
          params: dict = PARAMS, quiet: bool = False) -> dict:
    import joblib
    import sklearn
    from sklearn.model_selection import GroupShuffleSplit

    say = (lambda *a: None) if quiet else print
    train_all, test_all = load(data / "train.csv"), load(data / "test.csv")
    train_rows = train_all.drop_duplicates(["code", "label"])

    # 1. Threshold: fit on 80% of the training functions, pick the best-F1
    #    cut-off on unseen statements of the other 20%.
    fit_idx, val_idx = next(GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=0)
                            .split(train_rows, groups=train_rows["func"]))
    fit, val = train_rows.iloc[fit_idx], train_rows.iloc[val_idx]
    val = unseen(val, fit["code"])
    say(f"choosing a threshold: fit on {len(fit)} statements, validate on {len(val)} ...")
    threshold = best_threshold(val["label"], build(params).fit(fit["code"], fit["label"])
                               .predict_proba(val["code"])[:, 1])

    # 2. Final model on all training statements.
    say(f"training on {len(train_rows)} statements ...")
    model = build(params).fit(train_rows["code"], train_rows["label"])

    # 3. Test: unseen statements first (headline), then the whole test set.
    test = unseen(test_all, train_rows["code"])
    p_test = model.predict_proba(test["code"])[:, 1]
    p_all = model.predict_proba(test_all["code"])[:, 1]

    from framework.ml.download import DATASET, REVISION
    result = {
        "dataset": {
            "name": DATASET, "revision": REVISION,
            "train_statements": len(train_rows),
            "train_functions": int(train_rows["func"].nunique()),
            "test_statements": len(test_all),
            "unseen_test_statements": len(test),
            "train_positive_rate": round(float(train_rows["label"].mean()), 4),
        },
        "model": {
            "kind": "TF-IDF (code tokens) + logistic regression",
            "params": {k: list(v) if isinstance(v, tuple) else v for k, v in params.items()},
            "sklearn": sklearn.__version__,
            "trained_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "threshold": round(threshold, 4),
        },
        "test": metrics(test["label"], p_test, threshold),
        "test_all": metrics(test_all["label"], p_all, threshold),
        "by_class": by_class(test, p_test, threshold),
        "notes": [
            "Split: the dataset's own train/test split by function. The dataset records "
            "no project, so a split by project was not possible.",
            "'test' counts only test statements that never occur in training (exact "
            "duplicates removed); 'test_all' is the whole test set and is inflated by "
            "statements the model saw in training.",
            "Label = statement changed by a vulnerability-fixing commit (VUDENC). Such "
            "labels are noisy: a fix also changes harmless lines.",
            "Threshold chosen for best F1 on a validation split of the training functions.",
        ],
    }
    models.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, models / "triage.joblib")
    (models / "metrics.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    say(summary(result))
    say(f"saved {models / 'triage.joblib'} and {models / 'metrics.json'}")
    return result


def confusion_text(cm) -> str:
    (tn, fp), (fn, tp) = cm
    w = max(len(str(x)) for x in (tn, fp, fn, tp, "vulnerable"))
    return "\n".join([
        f"{'':<19}{'predicted safe':>{w + 6}}  {'predicted vulnerable':>{w + 6}}",
        f"{'actual safe':<19}{tn:>{w + 6}}  {fp:>{w + 6}}",
        f"{'actual vulnerable':<19}{fn:>{w + 6}}  {tp:>{w + 6}}",
    ])


def summary(r: dict) -> str:
    d, m = r["dataset"], r["model"]
    lines = [f"dataset    {d['name']} @ {d['revision'][:12]}: {d['train_statements']} training "
             f"statements ({d['train_positive_rate']:.1%} vulnerable)",
             f"threshold  {m['threshold']:.3f} (best F1 on validation)"]
    for key, title in (("test", f"test, unseen statements only (n={r['test']['support']})"),
                       ("test_all", f"test, all statements (n={r['test_all']['support']}; "
                                    "includes statements seen in training)")):
        t = r[key]
        lines += ["", title,
                  f"  accuracy   {t['accuracy']:.3f}   (always 'safe' would score "
                  f"{t['majority_baseline_accuracy']:.3f})",
                  f"  precision  {t['precision']:.3f}",
                  f"  recall     {t['recall']:.3f}",
                  f"  F1         {t['f1']:.3f}",
                  f"  ROC-AUC    {t['roc_auc']:.3f}" if t["roc_auc"] is not None else "  ROC-AUC    -",
                  "", "  confusion matrix",
                  *("  " + x for x in confusion_text(t["confusion_matrix"]).splitlines())]
    lines += ["", "recall by vulnerability class (unseen test statements)"]
    lines += [f"  class {c}: {v['recall']:.3f} of {v['support']}" for c, v in r["by_class"].items()]
    return "\n".join(lines)


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="python -m framework.ml.train", description=__doc__.split("\n")[0])
    p.add_argument("--data", type=pathlib.Path, default=DATA, help="folder with train.csv and test.csv")
    p.add_argument("--models", type=pathlib.Path, default=MODELS, help="where to save the model")
    args = p.parse_args(argv)
    train(args.data, args.models)


if __name__ == "__main__":
    main()
