"""Central settings for VulnFix: every path, name and network setting in one place.

Modules read these as ``config.NAME`` when they run (never ``from config import
NAME`` at import time), so a test can point the whole tool at a throwaway
database or output folder by changing one attribute.

Run VulnFix from the repository root (the folder that holds this file), e.g.
``python -m framework.cli ...``, so that ``import config`` finds this module.
"""
from __future__ import annotations

import os
from pathlib import Path

# --- folders -------------------------------------------------------------------
ROOT = Path(__file__).resolve().parent
RULES_DIR = ROOT / "rules"            # one Semgrep rule per pattern
# Scan output, patch diffs, reports. VULNFIX_OUT moves them (e.g. for a demo).
OUT_DIR = Path(os.environ.get("VULNFIX_OUT", ROOT / "out"))
DATA_DIR = ROOT / "data"              # ML dataset (data/train.csv)
MODELS_DIR = ROOT / "models"          # trained triage model
LAB_APP_DIR = ROOT / "lab_app"        # the deliberately vulnerable test app

# --- database ------------------------------------------------------------------
DB_NAME = "vulnfix.db"
# VULNFIX_DB lets you keep a separate database, e.g. for a demo.
DB_PATH = Path(os.environ.get("VULNFIX_DB", ROOT / DB_NAME))

# --- machine learning ----------------------------------------------------------
TRAIN_CSV = DATA_DIR / "train.csv"
MODEL_PATH = MODELS_DIR / "triage.joblib"
METRICS_PATH = MODELS_DIR / "metrics.json"
ML_REPORT_PATH = OUT_DIR / "ml_report.xlsx"

# --- web GUI -------------------------------------------------------------------
# Loopback only: the GUI can approve patches, so it must never listen on a
# network interface. 5000 is left free for the lab app.
WEB_HOST = "127.0.0.1"
WEB_PORT = 5001

# --- scanning and validation ---------------------------------------------------
SCAN_TIMEOUT = 600                    # seconds allowed for one Semgrep run
VALIDATION_TIMEOUT = 300              # seconds allowed for each test step

# --- project snapshot ----------------------------------------------------------
# Folders and file types that are runtime output, not source. They are left out
# of the snapshot hash (so running the app or the tests does not void an
# approval) and out of the disposable copy used for validation.
SNAPSHOT_SKIP_DIRS = frozenset({
    ".git", ".venv", "venv", "__pycache__", ".pytest_cache", "node_modules",
    "out", "data", "models",
})
SNAPSHOT_SKIP_SUFFIXES = frozenset({".db", ".sqlite", ".sqlite3", ".pyc"})

# --- logging -------------------------------------------------------------------
LOG_LEVEL = "INFO"
