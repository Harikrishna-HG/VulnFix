"""SQLite store (build-guide Step 4).

The schema is complete. Add query helpers as each pipeline stage needs them.
Always use ? placeholders -- never an f-string -- or your own tool has the very
bug it is meant to find.
"""
import sqlite3

from framework import lifecycle

DB_PATH = "vulnfix.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY, name TEXT, path TEXT,
    authorised_by TEXT, authorised_at TEXT
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY, project_id INTEGER,
    started_at TEXT, snapshot_hash TEXT, tool_versions TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY, scan_id INTEGER, fingerprint TEXT,
    pattern TEXT, cwe TEXT, file TEXT, line INTEGER, url TEXT, param TEXT,
    sources TEXT, priority INTEGER, ml_score REAL, status TEXT, severity TEXT
);
CREATE TABLE IF NOT EXISTS patches (
    id INTEGER PRIMARY KEY, finding_id INTEGER, diff TEXT,
    patch_hash TEXT, created_at TEXT
);
CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY, patch_id INTEGER, decision TEXT,
    patch_hash TEXT, snapshot_hash TEXT, approver TEXT,
    decided_at TEXT, reason TEXT
);
CREATE TABLE IF NOT EXISTS validations (
    id INTEGER PRIMARY KEY, approval_id INTEGER,
    targeted_pass INTEGER, regression_pass INTEGER, rescan_clean INTEGER,
    seconds REAL, original_untouched INTEGER, log TEXT
);
"""

# Columns added after the first version of the schema. init() adds any that an
# older vulnfix.db is missing, so an existing database keeps working.
ADDED_COLUMNS = [
    ("scans", "tool_versions", "TEXT"),
    ("findings", "severity", "TEXT"),
]


def connect(path: str | None = None) -> sqlite3.Connection:
    # Read DB_PATH at call time (not as a default argument) so tests can point
    # the whole tool at a throwaway database.
    con = sqlite3.connect(path or DB_PATH)
    con.row_factory = sqlite3.Row
    return con


def init(path: str | None = None) -> None:
    con = connect(path)
    con.executescript(SCHEMA)
    for table, column, kind in ADDED_COLUMNS:
        have = {r["name"] for r in con.execute(
            "SELECT name FROM pragma_table_info(?)", (table,))}
        if column not in have:
            # Identifiers cannot be ? parameters; these come from the constant
            # list above, never from input.
            con.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")
    con.commit()
    con.close()


# --- query helpers ----------------------------------------------------------

FINDING_CONTEXT = """
SELECT f.*, s.snapshot_hash AS scan_snapshot, s.started_at AS scan_started,
       p.id AS project_id, p.name AS project_name, p.path AS project_path
FROM findings f
JOIN scans s ON s.id = f.scan_id
JOIN projects p ON p.id = s.project_id
"""


def finding_context(con, finding_id: int):
    """One finding joined with its scan and project, or None."""
    return con.execute(FINDING_CONTEXT + " WHERE f.id = ?", (finding_id,)).fetchone()


def patch_context(con, patch_id: int):
    """One patch joined with its finding, scan and project, or None."""
    return con.execute(
        "SELECT pa.id AS patch_id, pa.diff, pa.patch_hash, pa.created_at,"
        " ctx.* FROM patches pa JOIN (" + FINDING_CONTEXT + ") ctx"
        " ON ctx.id = pa.finding_id WHERE pa.id = ?",
        (patch_id,),
    ).fetchone()


def latest_approval(con, patch_id: int):
    return con.execute(
        "SELECT * FROM approvals WHERE patch_id = ? ORDER BY id DESC LIMIT 1",
        (patch_id,),
    ).fetchone()


def set_status(con, finding_id: int, new: str) -> str:
    """Change a finding's status, but only along a lifecycle-allowed edge."""
    row = con.execute("SELECT status FROM findings WHERE id = ?", (finding_id,)).fetchone()
    if row is None:
        raise ValueError(f"no finding {finding_id}")
    status = lifecycle.move(row["status"], new)
    con.execute("UPDATE findings SET status = ? WHERE id = ?", (status, finding_id))
    return status


if __name__ == "__main__":
    init()
    print(f"initialised {DB_PATH}")
