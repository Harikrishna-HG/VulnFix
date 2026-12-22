"""FUTURE WORK -- OWASP ZAP (DAST) adapter. Not implemented.

VulnFix's scope is fixed to one scanner, Semgrep (SAST). This stub marks
where a dynamic scanner would plug in, and the interface it should keep:

    run(target_url, out_dir) -> dict
        Scan a RUNNING app (e.g. the lab app on http://127.0.0.1:5000) and
        return ZAP's JSON report. A ZAP alert has a URL and a parameter but
        no file or line, so a `from_zap()` in normaliser.py would also be
        needed, and correlate.py would map each alert to its Flask handler by
        route so it can merge with the Semgrep finding for the same handler.

Only ever point a DAST scanner at an application you own or are authorised to
test: an active scan sends real attack payloads.
"""
from __future__ import annotations

import os


def run(target_url: str, out_dir: str | os.PathLike = "out") -> dict:
    """Placeholder for a future DAST scan; always raises NotImplementedError."""
    raise NotImplementedError(
        "DAST (OWASP ZAP) is out of scope for this version of VulnFix: "
        "only Semgrep (SAST) is implemented. See the module docstring.")
