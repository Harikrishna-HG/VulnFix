"""Stage 8, Report: export one scan's evidence to an Excel workbook (.xlsx).

    Summary          project, who authorised the scan and when, the snapshot
                     hash, counts, and the triage model's headline results
    Findings         every finding, highest ML score first (rule-based
                     priority order for findings without a score)
    Patches          each diff with its decision, both hashes, the validation
                     results and the developer's next step
    Validation logs  the full log of every validation run
    Accuracy         the scan against the project's labels.csv, if it has one
    Limitations      what these results do not show

Cells are written by framework/xlsx.py, which stores every value as plain
text or a number, never as a formula (diffs and logs can hold attacker text).
"""
from __future__ import annotations

import collections
import json
import logging
from pathlib import Path

import config
from framework import VulnFixError, accuracy, approval, db, xlsx
from framework.lifecycle import STATUSES
from framework.xlsx import BOLD, Sheet

log = logging.getLogger(__name__)

FINDING_COLUMNS = ["ID", "ML score", "Priority", "Pattern", "CWE", "Severity",
                   "File", "Line", "Route", "Param", "Status"]
PATCH_COLUMNS = ["Patch", "Finding", "Pattern", "Location", "Proposed at", "Patch hash",
                 "Decision", "Approver", "Decided at", "Reason", "Snapshot hash",
                 "Targeted test", "Regression tests", "Rescan clean", "Original untouched",
                 "Seconds", "Next step", "Diff"]

LIMITATIONS = [
    "Scope is fixed: SQL injection (CWE-89), reflected XSS (CWE-79) and Flask debug "
    "mode (CWE-489) in Python/Flask, found by Semgrep (SAST) only. Anything else is "
    "out of scope, not absent.",
    "A finding is identified by pattern + file + handler function. Two findings of "
    "one pattern in one handler are merged; after the first is fixed the rescan still "
    "reports the second, so validation fails rather than hiding it.",
    "Patch templates fix only the code shapes they know; any other shape is declined "
    "and must be fixed by hand.",
    "Validation runs on a disposable copy; VulnFix never writes to the original "
    "project. The developer applies the approved diff, and a finding becomes "
    "'resolved' only when a later scan no longer reports it.",
    "Targeted tests show that specific payloads stop working (SQLi: a lone quote and "
    "' OR '1'='1; XSS: a reflected <script> tag; debug: app.run()'s debug flag). "
    "Passing them does not prove the code is free of other flaws.",
    "The ML score is advisory: it orders findings and never decides anything. Its "
    "training labels (statements changed by vulnerability-fixing commits) are noisy "
    "and contain no Flask debug-mode class, so its score on debug findings means "
    "little. See out/ml_report.xlsx for its measured accuracy.",
    "Detection accuracy is measured against the project's hand-written labels.csv and "
    "is only as good as that list; it describes the unpatched code.",
]


# --- collecting the evidence ------------------------------------------------------

def collect(scan_id: int) -> dict:
    """Everything the report shows for one scan, read from the database."""
    with db.transaction() as con:
        scan = db.get_scan(con, scan_id)
        if scan is None:
            raise VulnFixError(f"no scan {scan_id}")
        findings = [dict(r) for r in db.findings_for_scan(con, scan_id)]
        patches = []
        for f in findings:
            for p in db.patches_for_finding(con, f["id"]):
                p = {**dict(p), "finding": f, "approvals": []}
                for a in db.approvals_for_patch(con, p["id"]):
                    p["approvals"].append({**dict(a), "validations": [
                        dict(v) for v in db.validations_for_approval(con, a["id"])]})
                patches.append(p)
    return {
        "scan": dict(scan),
        "tools": json.loads(scan["tool_versions"] or "{}"),
        "findings": findings,
        "patches": sorted(patches, key=lambda p: p["id"]),
        "accuracy": accuracy.evaluate(scan["project_path"], findings),
        "ml": _ml_metrics(),
        "generated": approval.now(),
    }


def _ml_metrics() -> dict | None:
    try:
        return json.loads(Path(config.METRICS_PATH).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


# --- the sheets -----------------------------------------------------------------------

def _check(value) -> str:
    return {1: "pass", 0: "fail"}.get(value, "not run")


def _summary(sh: Sheet, d: dict) -> None:
    s, findings = d["scan"], d["findings"]
    sh.title(f"VulnFix report: scan {s['id']} of {s['project_name']}")
    sh.pairs([("Project", s["project_name"]), ("Project path", s["project_path"]),
              ("Authorised by", s["authorised_by"]), ("Authorised at", s["authorised_at"]),
              ("Scan started", s["started_at"]), ("Snapshot hash", s["snapshot_hash"]),
              *[(f"Scanner: {k}", v) for k, v in d["tools"].items()],
              ("Report generated", d["generated"])])
    status = collections.Counter(f["status"] for f in findings)
    patterns = collections.Counter(f["pattern"] for f in findings)
    sh.line("Findings", font=BOLD)
    sh.pairs([("Total", len(findings))]
             + [(f"Status: {k}", status[k]) for k in STATUSES if status[k]]
             + [(f"Pattern: {k}", n) for k, n in sorted(patterns.items())])
    ml = d.get("ml")
    sh.line("Triage model (advisory)", font=BOLD)
    if ml:
        chosen = ml.get("chosen")
        test = ml.get("models", {}).get(chosen, {}).get("test", {})
        sh.pairs([("Model", ml.get("models", {}).get(chosen, {}).get("name", chosen)),
                  ("Test accuracy", test.get("accuracy")), ("Test precision", test.get("precision")),
                  ("Test recall", test.get("recall")), ("Test F1", test.get("f1")),
                  ("Full evaluation", "out/ml_report.xlsx")])
    else:
        sh.pairs([("Model", "none trained: findings are ordered by rule-based priority")])


def _findings(sh: Sheet, d: dict) -> None:
    sh.title("Findings, highest ML score first (priority 1 = fix first when unscored)")
    if not d["findings"]:
        sh.line("No findings in scope.")
        return
    sh.table(FINDING_COLUMNS,
             [[f["id"], f["ml_score"], f["priority"], f["pattern"], f["cwe"], f["severity"],
               f["file"], f["line"], f["url"], f["param"], f["status"]] for f in d["findings"]],
             filters=True)


def _next_step(p: dict, latest: dict[int, int]) -> str:
    """What the developer does next with this patch."""
    f = p["finding"]
    if f["status"] == "resolved":
        return "none: a later scan no longer reports this finding"
    if latest[f["id"]] != p["id"]:
        return f"none: superseded by patch {latest[f['id']]}"
    a = p["approvals"][-1] if p["approvals"] else None
    if a is None:
        return "review: approve or reject this patch"
    if a["decision"] == "rejected":
        return "rejected: fix by hand"
    if a["decision"] == "voided":
        return "approval voided: propose a new patch and review it again"
    if not a["validations"]:
        return "validate the approved patch"
    if f["status"] == "validated":
        return f"apply out/patch_{p['id']}.diff (git apply), then scan again"
    return "validation failed: fix by hand, or propose again"


def _patches(sh: Sheet, d: dict) -> None:
    sh.title("Patches, decisions and validation results")
    if not d["patches"]:
        sh.line("No patches proposed for this scan.")
        return
    latest: dict[int, int] = {}
    for p in d["patches"]:
        latest[p["finding"]["id"]] = max(latest.get(p["finding"]["id"], 0), p["id"])
    rows = []
    for p in d["patches"]:
        f = p["finding"]
        base = [p["id"], f["id"], f["pattern"], f"{f['file']}:{f['line']}", p["created_at"],
                p["patch_hash"]]
        for a in p["approvals"] or [None]:
            v = a["validations"][-1] if a and a["validations"] else None
            decision = ([a["decision"], a["approver"], a["decided_at"], a["reason"],
                         a["snapshot_hash"]] if a else ["awaiting decision", None, None, None, None])
            checks = ([_check(v["targeted_pass"]), _check(v["regression_pass"]),
                       _check(v["rescan_clean"]), _check(v["original_untouched"]), v["seconds"]]
                      if v else ["not run"] * 4 + [None])
            rows.append(base + decision + checks + [_next_step(p, latest), p["diff"]])
    sh.table(PATCH_COLUMNS, rows, wrap={len(PATCH_COLUMNS): 90}, filters=True)


def _logs(sh: Sheet, d: dict) -> None:
    sh.title("Validation logs")
    rows = [[p["id"], v["id"], v["log"]] for p in d["patches"]
            for a in p["approvals"] for v in a["validations"]]
    if rows:
        sh.table(["Patch", "Validation", "Log"], rows, wrap={3: 120})
    else:
        sh.line("No patch has been validated yet.")


def _accuracy(sh: Sheet, d: dict) -> None:
    sh.title("Detection accuracy against the project's labels.csv")
    ev = d.get("accuracy")
    if not ev:
        sh.line("The project has no labels.csv, so detection accuracy is not measured.")
        return
    m = ev["metrics"]
    sh.pairs([("Ground truth", ev["labels_file"]),
              ("Unit", "one cell = pattern + file + handler function"),
              ("Cells", ev["cells"]), ("Labelled vulnerable", ev["positives"]),
              ("Accuracy", m["accuracy"]), ("Precision", m["precision"]),
              ("Recall", m["recall"]), ("F1", m["f1"])])
    sh.matrix([[m["tn"], m["fp"]], [m["fn"], m["tp"]]])
    sh.line("Was each labelled vulnerability found?", font=BOLD)
    sh.table(["Pattern", "CWE", "File", "Line", "Route", "Note", "Found", "Finding"],
             [[r["pattern"], r["cwe"], r["file"], r["line"], r["route"], r["note"],
               r["found"], r["finding"]] for r in ev["labels"]])
    sh.line("False positives (findings not in labels.csv)", font=BOLD)
    if ev["false_positives"]:
        sh.table(["Finding", "Pattern", "File", "Line"],
                 [[r["finding"], r["pattern"], r["file"], r["line"]] for r in ev["false_positives"]])
    else:
        sh.line("None.")


def _limitations(sh: Sheet, d: dict) -> None:
    sh.title("Limitations")
    sh.table(["#", "Limitation"], [[i, text] for i, text in enumerate(LIMITATIONS, 1)],
             wrap={2: 120})


SHEETS = [("Summary", _summary), ("Findings", _findings), ("Patches", _patches),
          ("Validation logs", _logs), ("Accuracy", _accuracy), ("Limitations", _limitations)]


def write(data: dict, path: str | Path) -> Path:
    """Write collect()'s data as an .xlsx workbook at `path`."""
    return xlsx.save([(name, lambda sh, build=build: build(sh, data)) for name, build in SHEETS],
                     path, f"VulnFix report: scan {data['scan']['id']}")


def export(scan_id: int, out: str | Path | None = None) -> Path:
    """Stage 8: write the report for one scan; returns the file's path.

    Default location: out/report_scan_<id>.xlsx.
    """
    path = Path(out) if out else Path(config.OUT_DIR) / f"report_scan_{scan_id}.xlsx"
    if path.suffix.lower() != ".xlsx":
        raise VulnFixError(f"the report is an Excel workbook: use a .xlsx file name, not {path.name}")
    write(collect(scan_id), path)
    log.info("report for scan %d written to %s", scan_id, path)
    return path
