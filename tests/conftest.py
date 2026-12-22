"""Shared fixtures: a private copy of the lab app and a throwaway database.

No test touches the real lab_app/, vulnfix.db, out/ or models/: `store`
points the whole tool at files inside pytest's tmp_path.
"""
import pathlib
import shutil

import pytest

import config
from framework import approval, correlate, db, pipeline
from framework.adapters import semgrep_adapter
from framework.normaliser import PATTERN_TO_CWE, Finding

LAB = config.LAB_APP_DIR
LAB_LINES = {"sqli": 26, "xss": 37, "debug": 42}   # what Semgrep reports; see lab_app/labels.csv
HAVE_SEMGREP = semgrep_adapter.available()
needs_semgrep = pytest.mark.skipif(not HAVE_SEMGREP, reason="semgrep not installed")


@pytest.fixture
def lab(tmp_path) -> pathlib.Path:
    """A private copy of lab_app: tests may change it; the real one never."""
    dst = tmp_path / "lab_app"
    shutil.copytree(LAB, dst, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", "*.db"))
    return dst


@pytest.fixture
def store(tmp_path, monkeypatch) -> pathlib.Path:
    """A fresh database and output folder, and no trained model (so results
    do not depend on whether models/triage.joblib exists)."""
    path = tmp_path / "vulnfix.db"
    monkeypatch.setattr(config, "DB_PATH", path)
    monkeypatch.setattr(config, "OUT_DIR", tmp_path / "out")
    monkeypatch.setattr(config, "MODEL_PATH", tmp_path / "models" / "triage.joblib")
    monkeypatch.setattr(config, "METRICS_PATH", tmp_path / "models" / "metrics.json")
    db.init()
    return path


def store_scan(project: pathlib.Path, rows: list[dict]) -> tuple[int, list[int]]:
    """Insert a scan of `project` with these finding rows; (scan id, finding ids)."""
    with db.transaction() as con:
        project_id = db.add_project(con, project.name, str(project), "Tester", approval.now())
        scan_id = db.add_scan(con, project_id, approval.now(), approval.snapshot_hash(project))
        ids = [db.add_finding(con, scan_id, {"ml_score": None, **row}) for row in rows]
    return scan_id, ids


def lab_row(lab: pathlib.Path, pattern: str) -> dict:
    """The finding row a scan of the lab copy stores for `pattern`."""
    finding = Finding("semgrep", pattern, PATTERN_TO_CWE[pattern],
                      "medium" if pattern == "debug" else "high", "app.py", LAB_LINES[pattern])
    return correlate.correlate([finding], lab)[0]


@pytest.fixture
def seed(lab, store):
    """seed(pattern) -> (finding_id, patch_id): a stored scan of the lab copy
    with one finding and a proposed patch for it (no Semgrep needed)."""
    def _seed(pattern: str = "sqli") -> tuple[int, int]:
        _, (finding_id,) = store_scan(lab, [lab_row(lab, pattern)])
        return finding_id, pipeline.propose(finding_id)["patch_id"]
    return _seed


def status(finding_id: int) -> str:
    """A finding's current status."""
    with db.transaction() as con:
        return con.execute("SELECT status FROM findings WHERE id = ?", (finding_id,)).fetchone()[0]


_ALL_ROWS = {
    "projects": "SELECT * FROM projects ORDER BY id",
    "scans": "SELECT * FROM scans ORDER BY id",
    "findings": "SELECT * FROM findings ORDER BY id",
    "patches": "SELECT * FROM patches ORDER BY id",
    "approvals": "SELECT * FROM approvals ORDER BY id",
    "validations": "SELECT * FROM validations ORDER BY id",
}


def rows(table: str, **where) -> list[dict]:
    """All rows of one table, optionally only those matching column=value."""
    with db.transaction() as con:
        return [dict(r) for r in con.execute(_ALL_ROWS[table])
                if all(r[k] == v for k, v in where.items())]
