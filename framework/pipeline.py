"""The controller: runs the pipeline stages for the CLI and the web GUI alike.

Both front ends call only these functions -- plus approval.approve/reject,
validate.validate and report.export -- so every step has one implementation.

    scan()             stages 1-4  Scan, Normalise, Store, Triage
    propose()          stage 5     Patch
    approval.approve() stage 6     Approve (or approval.reject)
    validate.validate  stage 7     Validate on a disposable copy
    report.export()    stage 8     Report (XLSX)

Read-only views: list_scans(), get_scan(), list_findings(), finding_detail(),
patch_detail().
"""
from __future__ import annotations

import json
import logging
from pathlib import Path

import config
from framework import VulnFixError, approval, correlate, db, lifecycle
from framework.adapters import semgrep_adapter
from framework.ml import predict
from framework.normaliser import from_semgrep
from framework.patches import TEMPLATES, make_diff, project_file, read_source

log = logging.getLogger(__name__)


# --- stages 1-4: scan --------------------------------------------------------------

def scan(project: str | Path, authorised_by: str) -> dict:
    """Scan a project folder, store its findings and give each an ML score.

    `authorised_by` (who authorised scanning this project) is required and
    stored with the scan. Findings of the previous scan of the same folder
    that are no longer reported are marked "resolved".
    """
    authorised_by = (authorised_by or "").strip()
    if not authorised_by:
        raise VulnFixError("refusing to scan: 'authorised by' is required")
    if not str(project or "").strip():
        raise VulnFixError("a project folder is required")
    path = Path(project).expanduser().resolve()
    if not path.is_dir():
        raise VulnFixError(f"no such project folder: {project}")

    with db.transaction() as con:          # nothing is stored if any stage fails
        started = approval.now()
        project_id = db.add_project(con, path.name, str(path), authorised_by, started)
        scan_id = db.add_scan(con, project_id, started, approval.snapshot_hash(path))
        log.info("scan %d of %s, authorised by %s", scan_id, path, authorised_by)

        out = Path(config.OUT_DIR) / f"scan_{scan_id}" / "semgrep.json"
        data = semgrep_adapter.run(path, out=out)                        # 1 Scan
        findings = from_semgrep(data, project=str(path))                 # 2 Normalise
        rows = correlate.correlate(findings, path)
        for row in rows:
            row["ml_score"] = predict.score_finding(path, row["file"], row["line"])  # 4 Triage
            db.add_finding(con, scan_id, row)                             # 3 Store
        db.set_tool_versions(con, scan_id, json.dumps({"semgrep": data.get("version", "unknown")}))
        resolved = _resolve_previous(con, str(path), scan_id, {r["fingerprint"] for r in rows})

    scored = sum(r["ml_score"] is not None for r in rows)
    log.info("scan %d: %d finding(s), %d scored by the ML model%s", scan_id, len(rows), scored,
             f"; resolved since the previous scan: {resolved}" if resolved else "")
    return {"scan_id": scan_id, "project": str(path), "findings": len(rows),
            "scored": scored, "resolved": resolved}


def _resolve_previous(con, project_path: str, scan_id: int, current: set[str]) -> list[int]:
    """Mark findings of the previous scan that are no longer reported as resolved."""
    previous = db.previous_scan_id(con, project_path, scan_id)
    if previous is None:
        return []
    resolved = []
    for row in db.unresolved_findings(con, previous):
        if row["fingerprint"] not in current:
            db.set_status(con, row["id"], "resolved")
            resolved.append(row["id"])
    return resolved


# --- stage 5: propose a patch --------------------------------------------------------

def propose(finding_id: int) -> dict:
    """Run the finding's template on the (unchanged) project, store the diff.

    The original file is only read. Refused if the finding is not awaiting a
    patch, the project changed since the scan, or the template declines.
    """
    with db.transaction() as con:
        ctx = db.finding_context(con, finding_id)
        if ctx is None:
            raise VulnFixError(f"no finding {finding_id}")
        if ctx["status"] not in lifecycle.PROPOSABLE:
            raise VulnFixError(f"finding {finding_id} is '{ctx['status']}'; a patch can only be "
                               f"proposed when it is {', '.join(sorted(lifecycle.PROPOSABLE))}")
        if not (ctx["file"] and ctx["line"]):
            raise VulnFixError(f"finding {finding_id} has no source line; fix it by hand")
        if not Path(ctx["project_path"]).is_dir():
            raise VulnFixError(f"project folder not found: {ctx['project_path']}")
        if approval.snapshot_hash(ctx["project_path"]) != ctx["scan_snapshot"]:
            raise VulnFixError(f"the project changed since scan {ctx['scan_id']}; rescan first")
        template = TEMPLATES.get(ctx["pattern"])
        if template is None:
            raise VulnFixError(f"no template for pattern {ctx['pattern']!r}")

        old = read_source(project_file(ctx["project_path"], ctx["file"]))   # read only
        new = template(old, ctx["line"])
        if new is None or new == old:          # declined, or nothing to change
            raise VulnFixError(f"the {ctx['pattern']} template declined: {ctx['file']}:"
                               f"{ctx['line']} is not a code shape it can fix safely. "
                               "Fix it by hand.")
        diff = make_diff(old, new, ctx["file"])
        phash = approval.patch_hash(diff)
        patch_id = db.add_patch(con, finding_id, diff, phash, approval.now())
        db.set_status(con, finding_id, "patch_proposed")

    diff_file = Path(config.OUT_DIR) / f"patch_{patch_id}.diff"
    diff_file.parent.mkdir(parents=True, exist_ok=True)
    with open(diff_file, "w", encoding="utf-8", newline="") as f:
        f.write(diff)
    log.info("patch %d proposed for finding %d (hash %s), saved to %s",
             patch_id, finding_id, phash[:12], diff_file)
    return {"patch_id": patch_id, "finding_id": finding_id, "diff": diff,
            "patch_hash": phash, "diff_file": str(diff_file)}


# --- read-only views ---------------------------------------------------------------

def list_scans() -> list[dict]:
    """Every scan, newest first, with project, authorisation and finding count."""
    with db.transaction() as con:
        return [dict(r) for r in db.list_scans(con)]


def get_scan(scan_id: int) -> dict:
    """One scan with its project details."""
    with db.transaction() as con:
        row = db.get_scan(con, scan_id)
    if row is None:
        raise VulnFixError(f"no scan {scan_id}")
    return dict(row)


def list_findings(scan_id: int) -> list[dict]:
    """A scan's findings, highest ML score first (rule-based priority if unscored)."""
    with db.transaction() as con:
        if db.get_scan(con, scan_id) is None:
            raise VulnFixError(f"no scan {scan_id}")
        return [dict(r) for r in db.findings_for_scan(con, scan_id)]


def patch_detail(patch_id: int) -> dict:
    """One patch with its finding and project (for showing it before a decision)."""
    with db.transaction() as con:
        row = db.patch_context(con, patch_id)
    if row is None:
        raise VulnFixError(f"no patch {patch_id}")
    return dict(row)


def finding_detail(finding_id: int) -> dict:
    """A finding with every patch, decision and validation, plus what can be
    done next (used by the GUI to choose which buttons to show)."""
    with db.transaction() as con:
        ctx = db.finding_context(con, finding_id)
        if ctx is None:
            raise VulnFixError(f"no finding {finding_id}")
        patches = []
        for p in db.patches_for_finding(con, finding_id):
            approvals = [{**dict(a), "validations": [dict(v) for v in
                                                     db.validations_for_approval(con, a["id"])]}
                         for a in db.approvals_for_patch(con, p["id"])]
            patches.append({**dict(p), "approvals": approvals})
    finding = dict(ctx)
    latest = patches[-1] if patches else None
    decision = latest["approvals"][-1] if latest and latest["approvals"] else None
    validation = next((v for a in reversed(latest["approvals"]) for v in reversed(a["validations"])),
                      None) if latest else None
    status = finding["status"]
    return {
        "finding": finding,
        "patches": patches,
        "latest_patch": latest,
        "latest_decision": decision,
        "latest_validation": validation,
        "can_propose": status in lifecycle.PROPOSABLE,
        "can_decide": status == "patch_proposed" and latest is not None and decision is None,
        "can_validate": status == "approved" and decision is not None
                        and decision["decision"] == "approved",
    }
