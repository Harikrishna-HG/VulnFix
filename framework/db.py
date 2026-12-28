"""SQLite store: the schema (6 tables) and every SQL statement VulnFix runs.

All SQL lives in this file, and every value is passed as a ? parameter, never
pasted into the SQL text: the tool must not contain the SQL injection bug it
detects. Other modules call the small helpers below.

    projects     a project folder and who authorised scanning it
    scans        one Semgrep run, with the project's snapshot hash at that time
    findings     one vulnerability found by a scan: location, scores, status
    patches      a proposed fix as a unified diff, and its SHA-256
    approvals    the developer's decision, bound to the patch and project hashes
    validations  the results of testing an approved patch on a disposable copy
"""
from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager

import config
from framework import VulnFixError, lifecycle

SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
    id            INTEGER PRIMARY KEY,
    name          TEXT NOT NULL,
    path          TEXT NOT NULL,
    authorised_by TEXT NOT NULL,
    authorised_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
    id            INTEGER PRIMARY KEY,
    project_id    INTEGER NOT NULL REFERENCES projects(id),
    started_at    TEXT NOT NULL,
    snapshot_hash TEXT NOT NULL,
    tool_versions TEXT              -- JSON, e.g. {"semgrep": "1.188.0"}
);
CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY,
    scan_id     INTEGER NOT NULL REFERENCES scans(id),
    fingerprint TEXT NOT NULL,      -- sha256(pattern|file|handler), see correlate.py
    pattern     TEXT NOT NULL,      -- sqli | xss | debug
    cwe         TEXT NOT NULL,
    file        TEXT,               -- relative to the project root
    line        INTEGER,
    url         TEXT,               -- route of the enclosing Flask handler
    param       TEXT,               -- query parameter the handler reads
    sources     TEXT,               -- scanner(s) that reported it
    priority    INTEGER,            -- rule-based: 1 = fix first
    ml_score    REAL,               -- advisory model score 0..1, NULL if no model
    status      TEXT NOT NULL,      -- see lifecycle.py
    severity    TEXT                -- high | medium | low (from the rule)
);
CREATE TABLE IF NOT EXISTS patches (
    id         INTEGER PRIMARY KEY,
    finding_id INTEGER NOT NULL REFERENCES findings(id),
    diff       TEXT NOT NULL,
    patch_hash TEXT NOT NULL,       -- sha256 of diff
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS approvals (
    id            INTEGER PRIMARY KEY,
    patch_id      INTEGER NOT NULL REFERENCES patches(id),
    decision      TEXT NOT NULL,    -- approved | rejected | voided
    patch_hash    TEXT NOT NULL,    -- hash of the diff that was decided on
    snapshot_hash TEXT NOT NULL,    -- hash of the project when decided
    approver      TEXT NOT NULL,
    decided_at    TEXT NOT NULL,
    reason        TEXT
);
CREATE TABLE IF NOT EXISTS validations (
    id                 INTEGER PRIMARY KEY,
    approval_id        INTEGER NOT NULL REFERENCES approvals(id),
    targeted_pass      INTEGER,     -- 1 pass, 0 fail, NULL not run
    regression_pass    INTEGER,
    rescan_clean       INTEGER,
    seconds            REAL,
    original_untouched INTEGER,
    log                TEXT
);
"""

_ready: set[str] = set()      # databases whose schema exists (per process)


def connect(path: str | None = None) -> sqlite3.Connection:
    """Open the database (config.DB_PATH by default), creating the schema once.

    Rows come back as sqlite3.Row, readable by column name: row["status"].
    """
    path = str(path or config.DB_PATH)
    con = sqlite3.connect(path)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    if path not in _ready:
        con.executescript(SCHEMA)
        _ready.add(path)
    return con


def init(path: str | None = None) -> None:
    """Create the database file and its tables if they do not exist yet."""
    connect(path).close()


@contextmanager
def transaction() -> Iterator[sqlite3.Connection]:
    """A connection that commits if the block succeeds and rolls back if it
    raises, so a failure never leaves half-written rows behind."""
    con = connect()
    try:
        yield con
        con.commit()
    except BaseException:
        con.rollback()
        raise
    finally:
        con.close()


# --- projects and scans ----------------------------------------------------------

def add_project(con, name: str, path: str, authorised_by: str, authorised_at: str) -> int:
    """Insert a project row; returns its id."""
    return con.execute(
        "INSERT INTO projects (name, path, authorised_by, authorised_at) VALUES (?, ?, ?, ?)",
        (name, path, authorised_by, authorised_at)).lastrowid


def add_scan(con, project_id: int, started_at: str, snapshot_hash: str) -> int:
    """Insert a scan row; returns its id."""
    return con.execute(
        "INSERT INTO scans (project_id, started_at, snapshot_hash) VALUES (?, ?, ?)",
        (project_id, started_at, snapshot_hash)).lastrowid


def set_tool_versions(con, scan_id: int, tool_versions: str) -> None:
    """Record the scanner versions (JSON text) used by a scan."""
    con.execute("UPDATE scans SET tool_versions = ? WHERE id = ?", (tool_versions, scan_id))


_SCANS = """
SELECT s.*, p.name AS project_name, p.path AS project_path,
       p.authorised_by, p.authorised_at,
       (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id) AS finding_count
FROM scans s JOIN projects p ON p.id = s.project_id
"""


def get_scan(con, scan_id: int) -> sqlite3.Row | None:
    """One scan with its project's name, path and authorisation, or None."""
    return con.execute(_SCANS + " WHERE s.id = ?", (scan_id,)).fetchone()


def list_scans(con) -> list[sqlite3.Row]:
    """Every scan, newest first."""
    return con.execute(_SCANS + " ORDER BY s.id DESC").fetchall()


def previous_scan_id(con, project_path: str, before_scan_id: int) -> int | None:
    """The latest earlier scan of the same project folder, or None."""
    row = con.execute(
        "SELECT s.id FROM scans s JOIN projects p ON p.id = s.project_id"
        " WHERE p.path = ? AND s.id < ? ORDER BY s.id DESC LIMIT 1",
        (project_path, before_scan_id)).fetchone()
    return row["id"] if row else None


# --- findings ----------------------------------------------------------------------

def add_finding(con, scan_id: int, f: dict) -> int:
    """Insert one finding (a dict from correlate.correlate plus ml_score)."""
    return con.execute(
        "INSERT INTO findings (scan_id, fingerprint, pattern, cwe, file, line, url, param,"
        " sources, priority, ml_score, status, severity)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (scan_id, f["fingerprint"], f["pattern"], f["cwe"], f["file"], f["line"],
         f["url"], f["param"], f["sources"], f["priority"], f["ml_score"],
         f.get("status", "new"), f["severity"])).lastrowid


def findings_for_scan(con, scan_id: int) -> list[sqlite3.Row]:
    """A scan's findings, highest ML score first.

    Findings without a score (no model trained) come after scored ones and
    are ordered by the rule-based priority instead.
    """
    return con.execute(
        "SELECT * FROM findings WHERE scan_id = ?"
        " ORDER BY ml_score IS NULL, ml_score DESC, priority, id",
        (scan_id,)).fetchall()


def unresolved_findings(con, scan_id: int) -> list[sqlite3.Row]:
    """A scan's findings that are not yet marked resolved."""
    return con.execute(
        "SELECT id, fingerprint FROM findings WHERE scan_id = ? AND status != 'resolved'",
        (scan_id,)).fetchall()


_FINDING_CONTEXT = """
SELECT f.*, s.snapshot_hash AS scan_snapshot, s.started_at AS scan_started,
       p.id AS project_id, p.name AS project_name, p.path AS project_path
FROM findings f
JOIN scans s ON s.id = f.scan_id
JOIN projects p ON p.id = s.project_id
"""


def finding_context(con, finding_id: int) -> sqlite3.Row | None:
    """One finding joined with its scan and project, or None."""
    return con.execute(_FINDING_CONTEXT + " WHERE f.id = ?", (finding_id,)).fetchone()


def set_status(con, finding_id: int, new: str) -> str:
    """Change a finding's status, but only along an edge lifecycle.py allows."""
    row = con.execute("SELECT status FROM findings WHERE id = ?", (finding_id,)).fetchone()
    if row is None:
        raise VulnFixError(f"no finding {finding_id}")
    try:
        status = lifecycle.move(row["status"], new)
    except ValueError as exc:
        raise VulnFixError(f"finding {finding_id}: {exc}") from None
    con.execute("UPDATE findings SET status = ? WHERE id = ?", (status, finding_id))
    return status


# --- patches -------------------------------------------------------------------------

def add_patch(con, finding_id: int, diff: str, patch_hash: str, created_at: str) -> int:
    """Insert a proposed patch; returns its id."""
    return con.execute(
        "INSERT INTO patches (finding_id, diff, patch_hash, created_at) VALUES (?, ?, ?, ?)",
        (finding_id, diff, patch_hash, created_at)).lastrowid


def patch_context(con, patch_id: int) -> sqlite3.Row | None:
    """One patch joined with its finding, scan and project, or None.

    The finding's own id is in column "id"; the patch's is in "patch_id".
    """
    return con.execute(
        "SELECT pa.id AS patch_id, pa.diff, pa.patch_hash, pa.created_at, ctx.*"
        " FROM patches pa JOIN (" + _FINDING_CONTEXT + ") ctx ON ctx.id = pa.finding_id"
        " WHERE pa.id = ?",
        (patch_id,)).fetchone()


def latest_patch_id(con, finding_id: int) -> int | None:
    """The id of the newest patch proposed for a finding, or None."""
    row = con.execute("SELECT MAX(id) AS id FROM patches WHERE finding_id = ?",
                      (finding_id,)).fetchone()
    return row["id"] if row else None


def patches_for_finding(con, finding_id: int) -> list[sqlite3.Row]:
    """Every patch proposed for a finding, oldest first."""
    return con.execute("SELECT * FROM patches WHERE finding_id = ? ORDER BY id",
                       (finding_id,)).fetchall()


# --- approvals -----------------------------------------------------------------------

def add_approval(con, patch_id: int, decision: str, patch_hash: str, snapshot_hash: str,
                 approver: str, decided_at: str, reason: str) -> int:
    """Record a decision on a patch; returns its id."""
    return con.execute(
        "INSERT INTO approvals (patch_id, decision, patch_hash, snapshot_hash,"
        " approver, decided_at, reason) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (patch_id, decision, patch_hash, snapshot_hash, approver, decided_at, reason)).lastrowid


def latest_approval(con, patch_id: int) -> sqlite3.Row | None:
    """The most recent decision on a patch, or None if it is undecided."""
    return con.execute(
        "SELECT * FROM approvals WHERE patch_id = ? ORDER BY id DESC LIMIT 1",
        (patch_id,)).fetchone()


def approvals_for_patch(con, patch_id: int) -> list[sqlite3.Row]:
    """Every decision on a patch, oldest first."""
    return con.execute("SELECT * FROM approvals WHERE patch_id = ? ORDER BY id",
                       (patch_id,)).fetchall()


# --- validations ---------------------------------------------------------------------

def add_validation(con, approval_id: int, targeted_pass: int | None,
                   regression_pass: int | None, rescan_clean: int | None,
                   seconds: float, original_untouched: int, log: str) -> int:
    """Record the results of one validation run; returns its id."""
    return con.execute(
        "INSERT INTO validations (approval_id, targeted_pass, regression_pass,"
        " rescan_clean, seconds, original_untouched, log) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (approval_id, targeted_pass, regression_pass, rescan_clean, seconds,
         original_untouched, log)).lastrowid


def validations_for_approval(con, approval_id: int) -> list[sqlite3.Row]:
    """Every validation run of an approval, oldest first."""
    return con.execute("SELECT * FROM validations WHERE approval_id = ? ORDER BY id",
                       (approval_id,)).fetchall()
