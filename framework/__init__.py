"""VulnFix framework: all of the tool's logic lives in this package.

The command line (framework.cli) and the web GUI (framework.web) are thin
layers that call functions from here; neither contains logic of its own.

Pipeline (framework.pipeline is the controller):

    1 Scan       adapters.semgrep_adapter   run Semgrep, return JSON
    2 Normalise  normaliser                 Semgrep JSON -> Finding
    3 Store      db                         SQLite, 6 tables
    4 Triage     ml.predict                 advisory ML score 0..1
    5 Patch      patches                    template fix, or decline
    6 Approve    approval                   developer decision, bound by hashes
    7 Validate   validate                   test the patch on a disposable copy
    8 Report     report                     XLSX export
"""
from __future__ import annotations

import logging


class VulnFixError(Exception):
    """An expected failure with a message meant for the user.

    Raised for bad input, a refused safety gate or a missing tool. The CLI
    prints the message and exits with status 1; the GUI shows it on the page.
    Anything else that goes wrong is a bug and keeps its traceback.
    """


def setup_logging(level: str | int | None = None) -> None:
    """Log to the console (stderr) at INFO level, or `level` if given."""
    import config

    logging.basicConfig(
        level=level or config.LOG_LEVEL,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )
