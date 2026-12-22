"""Tests for the ML triage package (no download needed: a tiny dataset)."""
import json

import openpyxl
import pandas as pd
import pytest

import config
from framework import VulnFixError
from framework.ml import download, evaluate, features, predict, train
from framework.patches import read_source

# VAR becomes var0, var1, ... so the statements of every function differ.
VULN = ['cur.execute(f"SELECT * FROM t WHERE id = {VAR}")',
        'cur.execute("SELECT * FROM t WHERE name = \'%s\'" % VAR)',
        'db.execute("DELETE FROM t WHERE id = " + str(VAR))',
        'return "<p>" + request.args[VAR] + "</p>"',
        'cur.execute(f"UPDATE t SET a = {a} WHERE id = {VAR}")',
        'return f"<b>{request.args.get(VAR)}</b>"']
SAFE = ["cur.execute('SELECT * FROM t WHERE id = ?', (VAR,))",
        "cur.execute('SELECT * FROM t WHERE name = ?', (VAR,))",
        "db.execute('DELETE FROM t WHERE id = ?', (VAR,))",
        "return render_template('p.html', q=VAR)",
        "cur.execute('UPDATE t SET a = ? WHERE id = ?', (a, VAR))",
        "return escape(request.args.get(VAR))",
        "import VAR", "VAR = 1", "return VAR", "logger.info(VAR)"]


@pytest.fixture
def tiny(tmp_path):
    """A small, clearly separable dataset in download.py's CSV format."""
    records = []
    for func in range(30):                      # 30 "functions", each a group
        for code, label in [(c, 1) for c in VULN] + [(c, 0) for c in SAFE]:
            records.append({"code": code.replace("VAR", f"var{func}"), "label": label,
                            "vuln_class": 4 * label, "func": func, "kind": "Expr"})
    path = tmp_path / "train.csv"
    pd.DataFrame(records).to_csv(path, index=False)
    return path


@pytest.fixture
def no_model(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "MODEL_PATH", tmp_path / "missing.joblib")


# --- download and features ------------------------------------------------------

def test_download_flattens_statements_and_binarises_labels():
    rows = [{"raw_lines": ["x = f(\n    1)\n", "", "return x\n"], "label": [3, 0, 0],
             "type": ["Assign'", "Expr'", "Return'"]}]
    assert download.statements(rows, first_func=7) == [
        {"code": "x = f( 1)", "label": 1, "vuln_class": 3, "func": 7, "kind": "Assign"},
        {"code": "return x", "label": 0, "vuln_class": 0, "func": 7, "kind": "Return"},
    ]


def test_features_are_character_ngrams():
    vec = features.make_vectoriser()
    assert (vec.analyzer, vec.ngram_range, vec.lowercase) == ("char", features.NGRAM_RANGE, False)
    X = vec.set_params(min_df=1).fit_transform(["con.execute(f'{x}')", "con.execute('?', (x,))"])
    assert X.shape[0] == 2 and "f'{" in vec.vocabulary_


# --- splitting ---------------------------------------------------------------------

def test_group_column_prefers_a_project_column():
    assert train.group_column(pd.DataFrame(columns=["code", "label", "func", "repo"])) == "repo"
    assert train.group_column(pd.DataFrame(columns=["code", "label", "func"])) == "func"
    assert train.group_column(pd.DataFrame(columns=["code", "label"])) is None


def test_split_keeps_each_group_on_one_side(tiny):
    frame, _ = train.load(tiny)
    a, b = train.split(frame, "func")
    assert set(a["func"]).isdisjoint(b["func"])
    assert len(b) / len(frame) == pytest.approx(0.2, abs=0.05)


def test_unseen_drops_statements_seen_in_training():
    test = pd.DataFrame({"code": ["a", "b", "c"], "label": [0, 1, 0]})
    kept, removed = train.unseen(test, pd.DataFrame({"code": ["a"]}))
    assert list(kept["code"]) == ["b", "c"] and removed == 1


# --- metrics -------------------------------------------------------------------------

def test_metrics_confusion_matrix_and_baseline():
    m = evaluate.metrics([0, 0, 0, 1], [0.1, 0.7, 0.2, 0.9], threshold=0.5)
    assert m["confusion_matrix"] == [[2, 1], [0, 1]]
    assert (m["accuracy"], m["precision"], m["recall"]) == (0.75, 0.5, 1.0)
    assert m["baseline_accuracy"] == 0.75 and m["roc_auc"] == 1.0
    assert evaluate.best_threshold([0, 0], [0.2, 0.4]) == 0.5        # one class only


def test_confusion_text_is_labelled():
    text = evaluate.confusion_text([[5, 1], [2, 3]])
    assert "actual safe" in text and "predicted vulnerable" in text


# --- training --------------------------------------------------------------------------

def test_train_compares_both_models_and_saves_the_chosen_one(tiny, tmp_path):
    models, report = tmp_path / "models", tmp_path / "out" / "ml_report.xlsx"
    r = train.train(tiny, models, report, quiet=True)

    assert set(r["models"]) == {"logistic_regression", "random_forest"}
    assert r["chosen"] == max(r["models"], key=lambda k: (r["models"][k]["validation"]["f1"],
                                                          k == "logistic_regression"))
    assert r["split"]["group_column"] == "func"
    for m in r["models"].values():
        t = m["test"]
        (tn, fp), (fn, tp) = t["confusion_matrix"]
        assert tn + fp + fn + tp == t["support"] == r["split"]["test"]
        assert t["roc_auc"] > 0.8                                  # the toy data is easy
        assert 0 < m["threshold"] < 1
    assert (models / "triage.joblib").exists()
    assert json.loads((models / "metrics.json").read_text(encoding="utf-8")) == r
    assert openpyxl.load_workbook(report).sheetnames == ["Summary", "Comparison", "Notes"]
    text = evaluate.summary(r)
    assert "accuracy" in text and "confusion matrix" in text and "saved as" in text


def test_trained_model_ranks_injection_above_parameterised(tiny, tmp_path, monkeypatch):
    models = tmp_path / "models"
    train.train(tiny, models, tmp_path / "r.xlsx", quiet=True)
    monkeypatch.setattr(config, "MODEL_PATH", models / "triage.joblib")
    bad = predict.score('cur.execute(f"SELECT * FROM users WHERE id = {uid}")')
    good = predict.score("cur.execute('SELECT * FROM users WHERE id = ?', (uid,))")
    assert 0 <= good < bad <= 1


def test_train_without_data_says_what_to_run(tmp_path):
    with pytest.raises(VulnFixError, match="framework.ml.download"):
        train.train(tmp_path / "missing.csv", tmp_path, tmp_path / "r.xlsx", quiet=True)


# --- prediction and the fallback ------------------------------------------------------------

def test_no_model_means_no_score(no_model):
    assert predict.score("x = 1") is None
    assert predict.score_finding(config.LAB_APP_DIR, "app.py", 26) is None


def test_a_broken_model_file_never_crashes(tmp_path, monkeypatch):
    bad = tmp_path / "triage.joblib"
    bad.write_bytes(b"this is not a model")
    monkeypatch.setattr(config, "MODEL_PATH", bad)
    assert predict.load_model() is None and predict.score("x = 1") is None


def test_statement_joins_a_call_split_over_lines(lab):
    src = read_source(lab / "app.py")
    full = 'rows = con.execute( f"SELECT id, name FROM users WHERE name = \'{name}\'" ).fetchall()'
    assert predict.statement(src, 26) == full == predict.statement(src, 27)


def test_statement_of_simple_and_compound_lines(lab):
    src = read_source(lab / "app.py")
    assert predict.statement(src, 37) == 'return f"<h1>Hello {name}</h1>"'
    assert predict.statement(src, 40) == 'if __name__ == "__main__":'     # header only
    assert predict.statement("x = 1\n", 0) is None
    assert predict.statement("def broken(:\n    y = 2\n", 2) == "y = 2"
