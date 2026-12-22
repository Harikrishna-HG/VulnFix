"""Stage 2, Normalise: turn scanner JSON into one common Finding shape.

Everything after this stage works with Finding objects and never looks at a
scanner's own format, so a second scanner would need only its own from_xxx()
function here.
"""
from __future__ import annotations

import logging
import pathlib
import re
from dataclasses import dataclass

log = logging.getLogger(__name__)

# The three patterns in scope, keyed by CWE id.
CWE_TO_PATTERN = {
    "CWE-89": "sqli",
    "CWE-79": "xss",
    "CWE-489": "debug",
}
PATTERN_TO_CWE = {pattern: cwe for cwe, pattern in CWE_TO_PATTERN.items()}

SEMGREP_SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}


@dataclass
class Finding:
    """One reported vulnerability, independent of the scanner that found it."""
    source: str                  # scanner that reported it, e.g. "semgrep"
    pattern: str                 # "sqli" | "xss" | "debug"
    cwe: str                     # "CWE-89" | "CWE-79" | "CWE-489"
    severity: str                # "high" | "medium" | "low"
    file: str                    # relative to the project root, forward slashes
    line: int                    # first line of the match
    message: str = ""
    rule: str = ""               # the scanner's rule id
    # Filled in later by correlate.place(), from the source code:
    handler: str | None = None   # enclosing function, or "<module>"
    url: str | None = None       # the handler's Flask route, e.g. "/user"
    param: str | None = None     # the query parameter the handler reads


def _cwes(value) -> list[str]:
    """All CWE ids in a metadata value: "CWE-89", "CWE-89: ...", 89, or a list."""
    values = value if isinstance(value, list) else [value]
    out = []
    for v in values:
        m = re.search(r"(\d+)", str(v)) if v is not None else None
        if m:
            out.append(f"CWE-{int(m.group(1))}")
    return out


def _relative(path: str, project: str | None) -> str | None:
    """`path` relative to the project root, with forward slashes; None when it
    lies outside the project (such a result is never stored or patched)."""
    p = pathlib.Path(path)
    if project is None:
        return p.as_posix()
    if not p.is_absolute():
        p = pathlib.Path.cwd() / p
    try:
        return p.resolve().relative_to(pathlib.Path(project).resolve()).as_posix()
    except ValueError:
        return None


def from_semgrep(data: dict, project: str | None = None) -> list[Finding]:
    """Convert Semgrep JSON (its "results" list) into Findings.

    Keeps only results whose rule metadata names a CWE in scope. With
    `project`, file paths are made relative to the project root.
    """
    findings = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        cwe = next((c for c in _cwes(extra.get("metadata", {}).get("cwe"))
                    if c in CWE_TO_PATTERN), None)
        if cwe is None:
            continue
        try:
            path, line = r["path"], int(r["start"]["line"])
        except (KeyError, TypeError, ValueError):
            log.warning("skipping a Semgrep result without a path and line: %r", r)
            continue
        file = _relative(path, project)
        if file is None:
            log.warning("skipping a Semgrep result outside the project: %s", path)
            continue
        findings.append(Finding(
            source="semgrep",
            pattern=CWE_TO_PATTERN[cwe],
            cwe=cwe,
            severity=SEMGREP_SEVERITY.get(str(extra.get("severity", "")).upper(), "medium"),
            file=file,
            line=line,
            message=extra.get("message", ""),
            rule=r.get("check_id", ""),
        ))
    return findings
