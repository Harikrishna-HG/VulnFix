"""Train the triage model: TF-IDF character n-grams + a binary classifier.

    python -m framework.ml.download     (once: writes data/train.csv)
    python -m framework.ml.train        prints the results, writes
                                        models/triage.joblib, models/metrics.json
                                        and out/ml_report.xlsx

1. Load data/train.csv (1 = vulnerable, 0 = safe); drop exact duplicate rows.
2. Split 80/20 into train and test. If the data has a project or repository
   column, the split is by project, so whole projects are held out. The
   Vudenc dataset has no such column, so whole FUNCTIONS are held out
   instead: no function has statements on both sides. Test statements whose
   exact text also occurs in train (`return x`, `import os`) are removed, so
   the test measures code the model has never seen.
3. Split train 80/20 again, the same way, into fit and validation.
4. Fit both candidates on fit -- logistic regression (the baseline) and a
   random forest -- and, for each, choose the probability threshold with the
   best F1 on validation.
5. Evaluate both on the test set (ml/evaluate.py): accuracy, confusion
   matrix, precision, recall, F1.
6. Save the candidate with the better VALIDATION F1. The test set never
   chooses anything, so its results are an honest estimate.
"""
from __future__ import annotations

import datetime
import json
import logging
import time
from pathlib import Path

import config
from framework import VulnFixError, setup_logging
from framework.ml import evaluate, features

log = logging.getLogger(__name__)

SEED = 42
TEST_SIZE = 0.2
PROJECT_COLUMNS = ("project", "repo", "repository")
FALLBACK_GROUP = "func"
RF_MAX_FEATURES = 20_000     # the forest gets the 20k most frequent n-grams (speed)


def candidates() -> dict[str, tuple[str, object, dict]]:
    """(display name, unfitted pipeline, parameters) for each model to compare."""
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline

    lr = {"alpha": 1.0, "class_weight": "balanced", "max_iter": 3000}
    rf = {"n_estimators": 100, "class_weight": "balanced_subsample", "n_jobs": -1,
          "random_state": SEED, "tfidf_max_features": RF_MAX_FEATURES}
    return {
        "logistic_regression": (
            "Logistic regression (baseline)",
            Pipeline([("tfidf", features.make_vectoriser()),
                      ("clf", LogisticRegression(**lr))]),
            lr),
        "random_forest": (
            "Random forest",
            Pipeline([("tfidf", features.make_vectoriser(RF_MAX_FEATURES)),
                      ("clf", RandomForestClassifier(**{k: v for k, v in rf.items()
                                                        if not k.startswith("tfidf")}))]),
            rf),
    }


# --- data and splits -------------------------------------------------------------

def load(path: str | Path):
    """(DataFrame with `code` and a 0/1 `label`, duplicates dropped; rows read)."""
    import pandas as pd
    path = Path(path)
    if not path.exists():
        raise VulnFixError(f"{path} not found: run  python -m framework.ml.download")
    frame = pd.read_csv(path, keep_default_na=False, dtype={"code": str})
    if not {"code", "label"} <= set(frame.columns):
        raise VulnFixError(f"{path} needs the columns code and label")
    frame["label"] = (frame["label"].astype(int) > 0).astype(int)
    return frame.drop_duplicates(["code", "label"]).reset_index(drop=True), len(frame)


def group_column(frame) -> str | None:
    """The column whose groups must not be split: a project column if there is
    one, else the function id, else None (a plain stratified split)."""
    for column in (*PROJECT_COLUMNS, FALLBACK_GROUP):
        if column in frame.columns:
            return column
    return None


def split(frame, group: str | None):
    """(80%, 20%) of `frame`, keeping each group on one side."""
    from sklearn.model_selection import GroupShuffleSplit, train_test_split
    if group:
        a, b = next(GroupShuffleSplit(n_splits=1, test_size=TEST_SIZE, random_state=SEED)
                    .split(frame, groups=frame[group]))
        return frame.iloc[a], frame.iloc[b]
    return train_test_split(frame, test_size=TEST_SIZE, random_state=SEED,
                            stratify=frame["label"])


def unseen(part, seen):
    """Rows of `part` whose code never occurs in `seen`; and how many were dropped."""
    keep = ~part["code"].isin(set(seen["code"]))
    return part[keep], int((~keep).sum())


def describe_split(group: str | None) -> str:
    """One line saying how the split was made."""
    if group in PROJECT_COLUMNS:
        return f"80/20 by {group}: whole projects are held out"
    if group:
        return (f"80/20 by {group} (no project column in the data): "
                "whole functions are held out")
    return "80/20 stratified random split (no group column in the data)"


# --- training ----------------------------------------------------------------------

def train(csv: str | Path | None = None, models_dir: str | Path | None = None,
          report: str | Path | None = None, quiet: bool = False) -> dict:
    """Train, compare and save; returns the results (also in metrics.json)."""
    import joblib
    import sklearn

    from framework.ml.download import DATASET, REVISION

    say = (lambda *a: None) if quiet else log.info
    frame, rows_read = load(csv or config.TRAIN_CSV)
    if frame["label"].nunique() < 2:
        raise VulnFixError("the dataset needs both vulnerable and safe statements")
    group = group_column(frame)
    train_rows, test_rows = split(frame, group)
    test_rows, removed = unseen(test_rows, train_rows)
    fit_rows, val_rows = split(train_rows, group)
    val_rows, _ = unseen(val_rows, fit_rows)
    say("split: %s; fit %d, validation %d, test %d", describe_split(group),
        len(fit_rows), len(val_rows), len(test_rows))

    models, fitted = {}, {}
    for key, (name, pipeline, params) in candidates().items():
        say("training %s on %d statements ...", name, len(fit_rows))
        started = time.monotonic()
        pipeline.fit(fit_rows["code"], fit_rows["label"])
        seconds = round(time.monotonic() - started, 1)
        p_val = pipeline.predict_proba(val_rows["code"])[:, 1]
        threshold = evaluate.best_threshold(val_rows["label"], p_val)
        p_test = pipeline.predict_proba(test_rows["code"])[:, 1]
        models[key] = {"name": name, "params": params, "threshold": round(threshold, 4),
                       "seconds": seconds,
                       "validation": evaluate.metrics(val_rows["label"], p_val, threshold),
                       "test": evaluate.metrics(test_rows["label"], p_test, threshold)}
        fitted[key] = pipeline
    # Higher validation F1 wins; on a tie, the simpler baseline.
    chosen = max(models, key=lambda k: (models[k]["validation"]["f1"], k == "logistic_regression"))

    result = {
        "dataset": {"name": DATASET, "revision": REVISION,
                    "statements": rows_read,
                    "unique_statements": len(frame),
                    "vulnerable_share": round(float(frame["label"].mean()), 4)},
        "split": {"method": describe_split(group), "group_column": group, "seed": SEED,
                  "train": len(train_rows), "fit": len(fit_rows), "validation": len(val_rows),
                  "test": len(test_rows), "test_removed_seen": removed},
        "features": {"analyzer": "char", "ngram_range": list(features.NGRAM_RANGE),
                     "min_df": features.MIN_DF, "max_features": features.MAX_FEATURES,
                     "random_forest_max_features": RF_MAX_FEATURES},
        "models": models,
        "chosen": chosen,
        "sklearn": sklearn.__version__,
        "trained_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "notes": [
            describe_split(group) + ". Exact duplicate (code, label) rows were dropped "
            "first, and test statements that also occur in training were removed.",
            "Threshold and model choice use the validation split only; the test set "
            "is used once, for the results reported here.",
            "Labels come from vulnerability-fixing commits (VUDENC): a statement changed "
            "by the fix is 'vulnerable'. Such labels are noisy -- a fix also changes "
            "harmless lines -- and include no Flask debug-mode class.",
            "Only about 5% of statements are vulnerable: compare accuracy with the "
            "majority-class baseline, and read precision, recall and F1.",
            "The saved model is exactly the one evaluated here (fitted on the fit split).",
        ],
    }

    models_dir = Path(models_dir or config.MODELS_DIR)
    models_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(fitted[chosen], models_dir / Path(config.MODEL_PATH).name)
    (models_dir / Path(config.METRICS_PATH).name).write_text(json.dumps(result, indent=2),
                                                             encoding="utf-8")
    report_path = evaluate.write_report(result, report)
    say("saved %s and %s; report %s", models_dir / Path(config.MODEL_PATH).name,
        models_dir / Path(config.METRICS_PATH).name, report_path)
    return result


def main() -> None:
    """Train, print the results and write the files."""
    setup_logging()
    try:
        result = train()
    except VulnFixError as exc:
        raise SystemExit(f"error: {exc}") from None
    print()
    print(evaluate.summary(result))


if __name__ == "__main__":
    main()
