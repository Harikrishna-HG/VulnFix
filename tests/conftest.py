"""Shared fixtures: a throwaway copy of the lab app and a throwaway database."""
import pathlib
import shutil

import pytest

from framework import approval, correlate, db
from framework.normaliser import CWE_TO_PATTERN, Finding
from framework.patches import TEMPLATES, make_diff, read_source

LAB = pathlib.Path(__file__).resolve().parents[1] / "lab_app"
# Lines Semgrep reports in lab_app/app.py (see lab_app/labels.csv).
LAB_LINES = {"sqli": 26, "xss": 37, "debug": 42}
CWE = {pattern: cwe for cwe, pattern in CWE_TO_PATTERN.items()}


@pytest.fixture
def lab(tmp_path) -> pathlib.Path:
    """A private copy of lab_app: tests may change it; the real one never."""
    dst = tmp_path / "lab_app"
    shutil.copytree(LAB, dst, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache"))
    return dst


@pytest.fixture
def store(tmp_path, monkeypatch) -> pathlib.Path:
    """Point the framework at a fresh vulnfix.db and run from tmp_path."""
    path = tmp_path / "vulnfix.db"
    monkeypatch.setattr(db, "DB_PATH", str(path))
    monkeypatch.chdir(tmp_path)
    db.init()
    return path


@pytest.fixture
def seed(lab, store):
    """seed(pattern) -> (finding_id, patch_id): a scanned lab finding with a
    proposed patch, inserted directly (no Semgrep needed)."""
    def _seed(pattern: str = "sqli"):
        line = LAB_LINES[pattern]
        finding = Finding("semgrep", pattern, CWE[pattern], "high", "app.py", line, None, None, "")
        correlate.place([finding], str(lab))
        old = read_source(lab / "app.py")
        diff = make_diff(old, TEMPLATES[pattern](old, line), "app.py")
        con = db.connect()
        project_id = con.execute(
            "INSERT INTO projects (name, path, authorised_by, authorised_at) VALUES (?, ?, ?, ?)",
            ("lab_app", str(lab), "Tester", approval.now())).lastrowid
        scan_id = con.execute(
            "INSERT INTO scans (project_id, started_at, snapshot_hash) VALUES (?, ?, ?)",
            (project_id, approval.now(), approval.snapshot_hash(str(lab)))).lastrowid
        finding_id = con.execute(
            "INSERT INTO findings (scan_id, fingerprint, pattern, cwe, file, line, sources,"
            " priority, status, severity) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (scan_id, correlate.fingerprint(finding), pattern, CWE[pattern], "app.py", line,
             "semgrep", 2, "patch_proposed", "high")).lastrowid
        patch_id = con.execute(
            "INSERT INTO patches (finding_id, diff, patch_hash, created_at) VALUES (?, ?, ?, ?)",
            (finding_id, diff, approval.patch_hash(diff), approval.now())).lastrowid
        con.commit()
        con.close()
        return finding_id, patch_id
    return _seed


def answers(*replies):
    """A stand-in for input() that gives `replies` in order."""
    it = iter(replies)
    return lambda prompt="": next(it)


def status(finding_id: int) -> str:
    con = db.connect()
    try:
        return con.execute("SELECT status FROM findings WHERE id = ?", (finding_id,)).fetchone()[0]
    finally:
        con.close()
