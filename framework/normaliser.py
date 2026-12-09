"""One common Finding shape for both scanners (build-guide Step 5)."""
from __future__ import annotations

import pathlib
import re
from dataclasses import dataclass


@dataclass
class Finding:
    source: str          # "semgrep" or "zap"
    pattern: str         # "sqli", "xss", "debug"
    cwe: str             # "CWE-89", "CWE-79", "CWE-489"
    severity: str        # "high", "medium", "low"
    file: str | None     # Semgrep knows file + line
    line: int | None
    url: str | None      # ZAP knows URL + parameter
    param: str | None
    message: str
    handler: str | None = None   # enclosing function; filled in by correlate


# Map each CWE to your pattern key and OWASP category.
CWE_TO_PATTERN = {
    "CWE-89": "sqli",
    "CWE-79": "xss",
    "CWE-489": "debug",
}

SEMGREP_SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
# ZAP riskcode: 3 High, 2 Medium, 1 Low, 0 Informational.
ZAP_SEVERITY = {"3": "high", "2": "medium", "1": "low", "0": "low"}


def _cwes(value) -> list[str]:
    """All CWE ids in a metadata value: "CWE-89", "CWE-89: ...", 89, or a list."""
    values = value if isinstance(value, list) else [value]
    out = []
    for v in values:
        if v is None:
            continue
        m = re.search(r"(\d+)", str(v))
        if m:
            out.append(f"CWE-{int(m.group(1))}")
    return out


def _relative(path: str, project: str) -> str:
    """`path` relative to the project root, with forward slashes."""
    p = pathlib.Path(path)
    if not p.is_absolute():
        p = pathlib.Path.cwd() / p
    try:
        return p.resolve().relative_to(pathlib.Path(project).resolve()).as_posix()
    except ValueError:
        return pathlib.Path(path).as_posix()


def from_semgrep(data: dict, project: str | None = None) -> list[Finding]:
    """Convert Semgrep JSON (data['results']) into Findings.

    Keeps only findings whose CWE is in CWE_TO_PATTERN. With `project`, file
    paths are stored relative to the project root.
    """
    findings = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        cwe = next((c for c in _cwes(extra.get("metadata", {}).get("cwe"))
                    if c in CWE_TO_PATTERN), None)
        if cwe is None:
            continue
        path = r["path"]
        findings.append(Finding(
            source="semgrep",
            pattern=CWE_TO_PATTERN[cwe],
            cwe=cwe,
            severity=SEMGREP_SEVERITY.get(str(extra.get("severity", "")).upper(), "medium"),
            file=_relative(path, project) if project else pathlib.Path(path).as_posix(),
            line=r["start"]["line"],
            url=None,
            param=None,
            message=extra.get("message") or r.get("check_id", ""),
        ))
    return findings


def from_zap(data: dict) -> list[Finding]:
    """Convert ZAP JSON (site -> alerts) into Findings.

    One Finding per alert instance; instances of the same alert on the same
    URL path and parameter are reported once.
    """
    findings, seen = [], set()
    for site in data.get("site", []):
        for alert in site.get("alerts", []):
            cwe = next((c for c in _cwes(alert.get("cweid")) if c in CWE_TO_PATTERN), None)
            if cwe is None:
                continue
            name = alert.get("name") or alert.get("alert") or cwe
            severity = ZAP_SEVERITY.get(str(alert.get("riskcode")), "low")
            for inst in alert.get("instances") or [{}]:
                url = inst.get("uri") or inst.get("url")
                param = inst.get("param") or None
                key = (cwe, (url or "").split("?")[0], param)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(Finding(
                    source="zap", pattern=CWE_TO_PATTERN[cwe], cwe=cwe,
                    severity=severity, file=None, line=None,
                    url=url, param=param, message=name,
                ))
    return findings
