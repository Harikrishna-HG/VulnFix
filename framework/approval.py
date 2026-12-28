"""Stage 6, Approve: the developer's decision, bound to one exact patch.

An approval covers one exact diff on one exact version of the project. Two
SHA-256 hashes are stored with every decision:

    patch_hash     hash of the unified diff the developer read
    snapshot_hash  hash of every source file of the project at that moment

check_gate() runs before validation, the only step that applies a patch. It
recomputes both hashes, and if either differs from the approved one it VOIDS
the approval: a "voided" decision is recorded, the finding's status becomes
"voided", and a new patch must be proposed and reviewed. A rejected patch can
never pass the gate, and neither can a patch that a newer proposal for the
same finding has superseded: only the finding's latest patch is ever tested.
"""
from __future__ import annotations

import datetime
import hashlib
import logging
import os
from pathlib import Path

import config
from framework import VulnFixError, db

log = logging.getLogger(__name__)

SYSTEM = "vulnfix"            # recorded as the "approver" of an automatic void
DECISIONS = {"approve": "approved", "approved": "approved",
             "reject": "rejected", "rejected": "rejected"}


# --- hashes ------------------------------------------------------------------------

def patch_hash(diff_text: str) -> str:
    """SHA-256 of a unified diff."""
    return hashlib.sha256(diff_text.encode("utf-8")).hexdigest()


def is_runtime(name: str, is_dir: bool) -> bool:
    """True for runtime output (caches, databases, ...) rather than source."""
    if is_dir:
        return name in config.SNAPSHOT_SKIP_DIRS
    return Path(name).suffix.lower() in config.SNAPSHOT_SKIP_SUFFIXES


def source_files(project: str | os.PathLike) -> list[tuple[str, Path]]:
    """(relative posix path, path) of every source file, sorted by path."""
    root = Path(project)
    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if not is_runtime(d, is_dir=True)]
        for name in filenames:
            if not is_runtime(name, is_dir=False):
                path = Path(dirpath) / name
                files.append((path.relative_to(root).as_posix(), path))
    return sorted(files)


def snapshot_hash(project: str | os.PathLike) -> str:
    """SHA-256 of the whole project's source.

    Each file adds its relative path (forward slashes, so the hash is the same
    on Windows and Linux), a separator and the hash of its bytes: adding,
    removing, renaming or editing any file changes the result. Runtime output
    (.git, .venv, __pycache__, out, data, models, *.db, ...) is left out, see
    config.SNAPSHOT_SKIP_DIRS and SNAPSHOT_SKIP_SUFFIXES.
    """
    h = hashlib.sha256()
    for rel, path in source_files(project):
        h.update(rel.encode("utf-8") + b"\0")
        h.update(hashlib.sha256(path.read_bytes()).digest())
    return h.hexdigest()


def copy_ignore(dirpath: str, names: list[str]) -> list[str]:
    """shutil.copytree `ignore` callback: leave out exactly what the snapshot
    hash leaves out, so the copy holds what the approval covers."""
    return [n for n in names if is_runtime(n, os.path.isdir(os.path.join(dirpath, n)))]


def now() -> str:
    """The current UTC time, ISO 8601, to the second."""
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def _project_dir(ctx) -> str:
    if not Path(ctx["project_path"]).is_dir():
        raise VulnFixError(f"project folder not found: {ctx['project_path']}")
    return ctx["project_path"]


# --- decisions -----------------------------------------------------------------------

def decide(patch_id: int, approver: str, decision: str, reason: str = "") -> dict:
    """Record the developer's decision on one exact patch, with both hashes.

    `decision` is "approve" or "reject"; rejecting requires a reason. Refused
    (VulnFixError) if the patch already has a decision, its finding is not
    awaiting one, the stored diff no longer matches its hash, or the project
    changed since the scan the patch was made from.
    """
    approver, reason = (approver or "").strip(), (reason or "").strip()
    outcome = DECISIONS.get((decision or "").strip().lower())
    if outcome is None:
        raise VulnFixError("the decision must be 'approve' or 'reject'")
    if not approver:
        raise VulnFixError("an approver name is required")
    if outcome == "rejected" and not reason:
        raise VulnFixError("a reason is required to reject a patch")

    with db.transaction() as con:
        ctx = db.patch_context(con, patch_id)
        if ctx is None:
            raise VulnFixError(f"no patch {patch_id}")
        if db.latest_approval(con, patch_id) is not None:
            raise VulnFixError(f"patch {patch_id} already has a decision; "
                               "propose a new patch to decide again")
        if ctx["status"] != "patch_proposed":
            raise VulnFixError(f"finding {ctx['id']} is '{ctx['status']}', not 'patch_proposed'")
        if patch_hash(ctx["diff"]) != ctx["patch_hash"]:
            raise VulnFixError(f"patch {patch_id}: the stored diff no longer matches its hash; "
                               "refusing to record a decision on it")
        snapshot = snapshot_hash(_project_dir(ctx))
        if snapshot != ctx["scan_snapshot"]:
            raise VulnFixError(f"the project changed since scan {ctx['scan_id']}; "
                               "rescan and propose the patch again")
        approval_id = db.add_approval(con, patch_id, outcome, ctx["patch_hash"], snapshot,
                                      approver, now(), reason)
        db.set_status(con, ctx["id"], outcome)

    log.info("patch %d %s by %s (patch %s, project %s)", patch_id, outcome, approver,
             ctx["patch_hash"][:12], snapshot[:12])
    return {"approval_id": approval_id, "patch_id": patch_id, "finding_id": ctx["id"],
            "decision": outcome, "approver": approver, "reason": reason,
            "patch_hash": ctx["patch_hash"], "snapshot_hash": snapshot}


def approve(patch_id: int, approver: str, reason: str = "") -> dict:
    """Approve one exact patch. See decide()."""
    return decide(patch_id, approver, "approve", reason)


def reject(patch_id: int, approver: str, reason: str) -> dict:
    """Reject one exact patch; a reason is required. It can never be validated."""
    return decide(patch_id, approver, "reject", reason)


# --- the gate in front of validation ---------------------------------------------

def check_gate(patch_id: int):
    """Allow validation only for an approved patch whose hashes still match.

    Returns (patch context row, approval row). Raises VulnFixError when the
    patch is not approved (e.g. rejected), its finding is past "approved", or
    a newer patch has since been proposed for the same finding (the finding's
    status then describes that newer patch, not this one). If the stored diff or the project differs from what was approved, the
    approval is voided first (recorded in the database), then refused.
    """
    problems: list[str] = []
    with db.transaction() as con:
        ctx = db.patch_context(con, patch_id)
        if ctx is None:
            raise VulnFixError(f"no patch {patch_id}")
        appr = db.latest_approval(con, patch_id)
        if appr is None or appr["decision"] != "approved":
            state = appr["decision"] if appr else "awaiting a decision"
            raise VulnFixError(f"patch {patch_id} is not approved ({state}); refusing to validate")
        if ctx["status"] != "approved":
            raise VulnFixError(f"finding {ctx['id']} is '{ctx['status']}'; only an approved patch "
                               "that has not been validated yet can be validated")
        newest = db.latest_patch_id(con, ctx["id"])
        if newest != patch_id:
            raise VulnFixError(f"patch {patch_id} was superseded by patch {newest} for finding "
                               f"{ctx['id']}; validate patch {newest} instead")

        current_patch = patch_hash(ctx["diff"])
        current_snapshot = snapshot_hash(_project_dir(ctx))
        if current_patch != appr["patch_hash"]:
            problems.append("the patch changed after it was approved")
        if current_snapshot != appr["snapshot_hash"]:
            problems.append("the project changed after the patch was approved")
        if problems:
            db.add_approval(con, patch_id, "voided", current_patch, current_snapshot,
                            SYSTEM, now(), "; ".join(problems))
            db.set_status(con, ctx["id"], "voided")

    if problems:   # raised after the void is committed, so the record stays
        log.warning("approval of patch %d voided: %s", patch_id, "; ".join(problems))
        raise VulnFixError(f"approval of patch {patch_id} voided: {'; '.join(problems)}. "
                           "Propose a new patch (rescan first if the project changed) "
                           "and review it again.")
    return ctx, appr
