"""Tests for the ML triage model (build-guide Step 14): no download needed."""
import json

import pytest

from framework import cli
from framework.ml import predict, train
from framework.patches import read_source

pytest.importorskip("sklearn")


# --- statement(): what the model is asked to score ------------------------------

def test_statement_joins_a_call_split_over_lines(lab):
    src = read_source(lab / "app.py")
    full = 'rows = con.execute( f"SELECT id, name FROM users WHERE name = \'{name}\'" ).fetchall()'
    # Semgrep reports line 26, which alone is just `rows = con.execute(`.
    assert predict.statement(src, 26) == full
    assert predict.statement(src, 27) == full


def test_statement_of_simple_and_compound_lines(lab):
    src = read_source(lab / "app.py")
    assert predict.statement(src, 37) == 'return f"<h1>Hello {name}</h1>"'
    assert predict.statement(src, 42) == 'app.run(host="127.0.0.1", port=5000, debug=True)'
    # A compound statement gives its header only, never its whole body.
    assert predict.statement(src, 40) == 'if __name__ == "__main__":'


def test_statement_edge_cases():
    assert predict.statement("x = 1\n", 0) is None
    assert predict.statement("x = 1\n", 2) is None
    assert predict.statement("def broken(:\n    y = 2\n", 2) == "y = 2"   # unparsable: physical line
    assert predict.statement("x = 1\n\n", 2) is None                       # blank line


def test_score_is_none_without_a_model(tmp_path, monkeypatch):
    monkeypatch.setattr(predict, "MODEL", tmp_path / "missing.joblib")
    predict._model.cache_clear()
    try:
        assert predict.score("x = 1") is None
    finally:
        predict._model.cache_clear()


def test_scan_scores_the_whole_statement(lab, monkeypatch):
    monkeypatch.setattr(predict, "score", lambda code: code)
    got = cli._ml_score(lab, {"file": "app.py", "line": 26})
    assert got.startswith("rows = con.execute( f\"SELECT") and got.endswith(".fetchall()")
    assert cli._ml_score(lab, {"file": "app.py", "line": None}) is None
    assert cli._ml_score(lab, {"file": "missing.py", "line": 3}) is None


# --- training and its metrics ------------------------------------------------------

# VAR becomes var0..var11 in training and var_test in the test set, so every
# test statement is new to the model unless the fixture says otherwise.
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


def write_split(path, rows):
    import pandas as pd
    pd.DataFrame(rows).to_csv(path, index=False)


def rows_for(codes, label, name, start):
    return [{"split": "x", "func": start + i, "code": c.replace("VAR", name), "label": label,
             "kind": "Expr"} for i, c in enumerate(codes)]


@pytest.fixture
def tiny(tmp_path):
    """A small, clearly separable dataset in download.py's CSV format."""
    data = tmp_path / "data"
    data.mkdir()
    rows = []
    for rep in range(12):
        rows += rows_for(VULN, 4, f"var{rep}", len(rows))
        rows += rows_for(SAFE, 0, f"var{rep}", len(rows))
    write_split(data / "train.csv", rows)
    test = (rows_for(VULN, 4, "var_test", 0) + rows_for(SAFE, 0, "var_test", 100)
            # Seen in training word for word: counted in test_all, not in test.
            + [{"split": "x", "func": 200, "code": "import var0", "label": 0, "kind": "Import"}])
    write_split(data / "test.csv", test)
    return data


def test_train_writes_model_and_metrics(tiny, tmp_path):
    models = tmp_path / "models"
    params = {**train.PARAMS, "min_df": 1}
    r = train.train(tiny, models, params, quiet=True)

    assert (models / "triage.joblib").exists()
    assert json.loads((models / "metrics.json").read_text(encoding="utf-8")) == r
    d = r["dataset"]
    assert d["unseen_test_statements"] == len(VULN) + len(SAFE)
    assert d["test_statements"] == len(VULN) + len(SAFE) + 1
    assert d["train_statements"] == 12 * (len(VULN) + len(SAFE))
    for key in ("test", "test_all"):
        t = r[key]
        (tn, fp), (fn, tp) = t["confusion_matrix"]
        assert tn + fp + fn + tp == t["support"]
        assert fn + tp == t["positives"]
        assert set(t) >= {"accuracy", "precision", "recall", "f1", "roc_auc",
                          "majority_baseline_accuracy"}
    assert r["test"]["roc_auc"] > 0.8          # the toy data is easy
    assert list(r["by_class"]) == ["4"]
    assert 0 < r["model"]["threshold"] < 1


def test_trained_model_ranks_injection_above_parameterised(tiny, tmp_path, monkeypatch):
    models = tmp_path / "models"
    train.train(tiny, models, {**train.PARAMS, "min_df": 1}, quiet=True)
    monkeypatch.setattr(predict, "MODEL", models / "triage.joblib")
    predict._model.cache_clear()
    try:
        bad = predict.score('cur.execute(f"SELECT * FROM users WHERE id = {uid}")')
        good = predict.score("cur.execute('SELECT * FROM users WHERE id = ?', (uid,))")
        assert bad > good
    finally:
        predict._model.cache_clear()


def test_unseen_drops_statements_seen_in_training():
    import pandas as pd
    test = pd.DataFrame({"code": ["a", "b", "b", "c"], "label": [0, 1, 1, 0]})
    assert list(train.unseen(test, ["a"])["code"]) == ["b", "c"]


def test_metrics_and_baseline():
    m = train.metrics([0, 0, 0, 1], [0.1, 0.7, 0.2, 0.9], threshold=0.5)
    assert m["confusion_matrix"] == [[2, 1], [0, 1]]
    assert (m["accuracy"], m["precision"], m["recall"]) == (0.75, 0.5, 1.0)
    assert m["majority_baseline_accuracy"] == 0.75
    assert train.best_threshold([0, 0], [0.2, 0.4]) == 0.5


def test_train_without_data_says_what_to_run(tmp_path):
    with pytest.raises(SystemExit, match="framework.ml.download"):
        train.train(tmp_path, tmp_path / "models", quiet=True)


def test_download_flattens_statements():
    from framework.ml import download
    rows = [{"raw_lines": ["x = f(\n    1)\n", "", "return x\n"], "label": [3, 0, 0],
             "type": ["Assign'", "Expr'", "Return'"]}]
    assert download.statements(rows, "train") == [
        {"split": "train", "func": 0, "code": "x = f( 1)", "label": 3, "kind": "Assign"},
        {"split": "train", "func": 0, "code": "return x", "label": 0, "kind": "Return"},
    ]
