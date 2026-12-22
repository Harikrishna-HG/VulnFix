"""Stage 1, Scan: run Semgrep (SAST) with VulnFix's local rules.

Semgrep runs as a separate process. Its JSON output is saved to disk (as
evidence of what the scanner said) and returned parsed. Only the local
rules in rules/ are used; metrics and the online version check are off, so
a scan sends nothing over the network.
"""
from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import sys
from pathlib import Path

import config
from framework import VulnFixError

log = logging.getLogger(__name__)


def find_semgrep() -> str | None:
    """Path of the semgrep executable, or None if it is not installed.

    Prefers the copy installed next to this Python (the version pinned in
    requirements.txt), then whatever is on PATH.
    """
    name = "semgrep.exe" if os.name == "nt" else "semgrep"
    local = Path(sys.executable).parent / name
    if local.exists():
        return str(local)
    return shutil.which("semgrep")


def available() -> bool:
    """True if Semgrep is installed."""
    return find_semgrep() is not None


def run(project: str | os.PathLike, out: str | os.PathLike | None = None,
        rules: str | os.PathLike | None = None) -> dict:
    """Scan `project` with the rules in `rules` (default config.RULES_DIR).

    Writes Semgrep's JSON to `out` (default out/semgrep.json) and its
    progress messages to semgrep.log beside it; returns the parsed JSON.
    Raises VulnFixError if Semgrep is missing or produces no result.
    """
    exe = find_semgrep()
    if exe is None:
        raise VulnFixError("semgrep not found: run  pip install -r requirements.txt")
    rules = Path(rules or config.RULES_DIR)
    out_path = Path(out) if out else Path(config.OUT_DIR) / "semgrep.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.unlink(missing_ok=True)          # never read a stale result

    cmd = [exe, "scan", "--config", str(rules), "--json", f"--json-output={out_path}",
           "--metrics=off", "--disable-version-check", str(project)]
    env = {**os.environ, "PYTHONUTF8": "1"}  # Semgrep on Windows needs UTF-8 mode
    log.info("running Semgrep on %s", project)
    try:
        proc = subprocess.run(cmd, check=False, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", env=env,
                              timeout=config.SCAN_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise VulnFixError(f"semgrep did not finish within {config.SCAN_TIMEOUT}s") from None
    out_path.with_name("semgrep.log").write_text(proc.stderr, encoding="utf-8")

    if not out_path.exists() or out_path.stat().st_size == 0:
        raise VulnFixError(f"semgrep failed (exit {proc.returncode}):\n{proc.stderr[-2000:]}")
    data = json.loads(out_path.read_text(encoding="utf-8"))
    for err in data.get("errors", []):
        log.warning("semgrep: %s", err.get("message", err))
    log.info("Semgrep %s reported %d result(s)", data.get("version", "?"),
             len(data.get("results", [])))
    return data
