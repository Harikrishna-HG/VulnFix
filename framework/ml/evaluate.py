"""Evaluate the triage models: test-set metrics, a printed summary, and
out/ml_report.xlsx.

Positive class = vulnerable. Only about 5% of statements are vulnerable, so a
model that always answers "safe" already scores about 95% accuracy. Accuracy
is therefore shown next to that majority-class baseline; precision, recall,
F1 and the confusion matrix say more about how useful the model is.

    python -m framework.ml.evaluate    re-write out/ml_report.xlsx from
                                       models/metrics.json (train.py does both)
"""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np

import config
from framework import VulnFixError, xlsx
from framework.xlsx import BOLD, Sheet

METRIC_ROWS = [("Accuracy", "accuracy"), ("Majority-class baseline accuracy", "baseline_accuracy"),
               ("Precision", "precision"), ("Recall", "recall"), ("F1", "f1"),
               ("ROC AUC", "roc_auc"), ("Statements", "support"),
               ("Vulnerable statements", "positives")]


def best_threshold(y, p) -> float:
    """The probability cut-off with the best F1 on (y, p); 0.5 if y has one class."""
    from sklearn.metrics import precision_recall_curve
    if len(set(y)) < 2:
        return 0.5
    precision, recall, cuts = precision_recall_curve(y, p)
    f1 = 2 * precision * recall / np.maximum(precision + recall, 1e-12)
    return float(cuts[int(np.argmax(f1[:-1]))])


def metrics(y, p, threshold: float) -> dict:
    """Accuracy, precision, recall, F1, ROC AUC and the confusion matrix of
    probabilities `p` against labels `y`, at the given threshold."""
    from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                                 precision_score, recall_score, roc_auc_score)
    y = [int(v) for v in y]
    pred = [int(v >= threshold) for v in p]
    positives = sum(y)
    return {
        "accuracy": round(float(accuracy_score(y, pred)), 4),
        "baseline_accuracy": round(max(positives, len(y) - positives) / len(y), 4) if y else None,
        "precision": round(float(precision_score(y, pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y, pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y, pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y, p)), 4) if len(set(y)) == 2 else None,
        "support": len(y),
        "positives": positives,
        # rows = actual (safe, vulnerable); columns = predicted (safe, vulnerable)
        "confusion_matrix": confusion_matrix(y, pred, labels=[0, 1]).tolist(),
    }


def confusion_text(cm: list[list[int]]) -> str:
    """A confusion matrix as aligned text, for the console."""
    (tn, fp), (fn, tp) = cm
    return "\n".join([
        f"{'':<19}{'predicted safe':>16}{'predicted vulnerable':>22}",
        f"{'actual safe':<19}{tn:>16}{fp:>22}",
        f"{'actual vulnerable':<19}{fn:>16}{tp:>22}",
    ])


def _fmt(value) -> str:
    return "-" if value is None else f"{value:.3f}"


def summary(result: dict) -> str:
    """The training results as text: each model's test metrics and matrix."""
    d, s = result["dataset"], result["split"]
    lines = [
        f"dataset   {d['name']} @ {d['revision'][:12]}: {d['unique_statements']} unique "
        f"statements, {d['vulnerable_share']:.1%} vulnerable",
        f"split     {s['method']}",
        f"          train {s['train']} (fit {s['fit']} + validation {s['validation']}), "
        f"test {s['test']} (unseen statements only; {s['test_removed_seen']} seen in "
        "training removed)",
    ]
    for key, m in result["models"].items():
        t = m["test"]
        chosen = "  <- saved as models/triage.joblib" if key == result["chosen"] else ""
        lines += ["", f"{m['name']}{chosen}",
                  f"  threshold  {m['threshold']:.3f} (best F1 on validation)",
                  f"  accuracy   {_fmt(t['accuracy'])}   (always 'safe' would score "
                  f"{_fmt(t['baseline_accuracy'])})",
                  f"  precision  {_fmt(t['precision'])}",
                  f"  recall     {_fmt(t['recall'])}",
                  f"  F1         {_fmt(t['f1'])}",
                  f"  ROC AUC    {_fmt(t['roc_auc'])}",
                  "  confusion matrix (test set)",
                  *("    " + row for row in confusion_text(t["confusion_matrix"]).splitlines())]
    best = result["models"][result["chosen"]]
    lines += ["", f"chosen: {best['name']} -- the higher F1 on the VALIDATION split "
                  f"({best['validation']['f1']:.3f}); the test set chose nothing."]
    return "\n".join(lines)


# --- out/ml_report.xlsx ----------------------------------------------------------

def _summary_sheet(sh: Sheet, r: dict) -> None:
    d, s = r["dataset"], r["split"]
    sh.title("ML triage model: evaluation")
    sh.line("The score is advisory: it orders findings by risk and never applies, "
            "approves or hides anything.")
    sh.row += 1
    sh.line("Dataset", font=BOLD)
    sh.pairs([("Name", d["name"]), ("Revision", d["revision"]),
              ("Statements", d["statements"]), ("Unique statements", d["unique_statements"]),
              ("Vulnerable share", f"{d['vulnerable_share']:.1%}")])
    sh.line("Split", font=BOLD)
    sh.pairs([("Method", s["method"]), ("Train (fit + validation)", s["train"]),
              ("  fit", s["fit"]), ("  validation (threshold, model choice)", s["validation"]),
              ("Test (unseen statements)", s["test"]),
              ("Test statements removed (seen in training)", s["test_removed_seen"]),
              ("Random seed", s["seed"])])
    sh.line("Features", font=BOLD)
    sh.pairs([(k, json.dumps(v) if isinstance(v, (list, dict)) else v)
              for k, v in r["features"].items()])
    best = r["models"][r["chosen"]]
    sh.line("Saved model", font=BOLD)
    sh.pairs([("Model", best["name"]), ("File", "models/triage.joblib"),
              ("Chosen by", "higher F1 on the validation split"),
              ("Threshold", best["threshold"]), ("scikit-learn", r["sklearn"]),
              ("Trained at", r["trained_at"])])


def _comparison_sheet(sh: Sheet, r: dict) -> None:
    sh.title("Test-set results: logistic regression (baseline) vs random forest")
    keys = list(r["models"])
    sh.table(["Metric"] + [r["models"][k]["name"] for k in keys],
             [[label] + [r["models"][k]["test"].get(field) for k in keys]
              for label, field in METRIC_ROWS]
             + [["Threshold"] + [r["models"][k]["threshold"] for k in keys],
                ["Validation F1"] + [r["models"][k]["validation"]["f1"] for k in keys],
                ["Training seconds"] + [r["models"][k]["seconds"] for k in keys]])
    sh.line("Confusion matrices on the test set (rows: actual, columns: predicted)", font=BOLD)
    sh.row += 1
    for k in keys:
        sh.matrix(r["models"][k]["test"]["confusion_matrix"], caption=r["models"][k]["name"])
    sh.line("Model parameters", font=BOLD)
    sh.table(["Model", "Parameters"],
             [[r["models"][k]["name"], json.dumps(r["models"][k]["params"], sort_keys=True)]
              for k in keys])


def _notes_sheet(sh: Sheet, r: dict) -> None:
    sh.title("Notes")
    sh.table(["#", "Note"], [[i, n] for i, n in enumerate(r["notes"], 1)], wrap={2: 120})


def write_report(result: dict, path: str | Path | None = None) -> Path:
    """Write out/ml_report.xlsx (or `path`) from a training result."""
    return xlsx.save([("Summary", lambda sh: _summary_sheet(sh, result)),
                      ("Comparison", lambda sh: _comparison_sheet(sh, result)),
                      ("Notes", lambda sh: _notes_sheet(sh, result))],
                     path or config.ML_REPORT_PATH, "VulnFix ML triage model evaluation")


def main() -> None:
    """Re-write the ML report from models/metrics.json."""
    try:
        result = json.loads(Path(config.METRICS_PATH).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise VulnFixError(f"no {config.METRICS_PATH}: run  python -m framework.ml.train") from None
    print(summary(result))
    print(f"\nwrote {write_report(result)}")


if __name__ == "__main__":
    try:
        main()
    except VulnFixError as exc:
        raise SystemExit(f"error: {exc}") from None
