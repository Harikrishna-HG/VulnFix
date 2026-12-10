"""Hashes and the approval gate (build-guide Step 9).

An approval is valid only for one exact patch on one exact version of the
project. Two SHA-256 hashes enforce that.
"""
import datetime
import hashlib
import pathlib

from framework import db

SKIP = {".git", ".venv", "__pycache__", "out", "data", "models", ".pytest_cache"}


def patch_hash(diff_text: str) -> str:
    return hashlib.sha256(diff_text.encode()).hexdigest()


def snapshot_hash(project: str) -> str:
    """Hash of every file under `project`, excluding runtime/noise folders.

    Each file contributes its relative path (forward slashes, so the hash is
    the same on Windows and Linux), a separator, and the hash of its bytes --
    so no two different trees can produce the same input.
    """
    h = hashlib.sha256()
    root = pathlib.Path(project)
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if p.is_file() and not SKIP & set(rel.parts):
            h.update(rel.as_posix().encode() + b"\0")
            h.update(hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()


def now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def check_current(ctx, expected_snapshot: str, what: str) -> None:
    """Refuse unless the stored diff and the project are exactly as expected."""
    if patch_hash(ctx["diff"]) != ctx["patch_hash"]:
        raise SystemExit(f"patch {ctx['patch_id']}: stored diff no longer matches its hash; refusing")
    if snapshot_hash(ctx["project_path"]) != expected_snapshot:
        raise SystemExit(f"project {ctx['project_path']} has changed since the {what}; "
                         "rescan and propose again")


def _ask_yes_no(ask) -> bool:
    while True:
        answer = ask("Approve this exact patch? [y/n]: ").strip().lower()
        if answer in ("y", "yes"):
            return True
        if answer in ("n", "no"):
            return False
        print("please answer y or n")


def approve(patch_id: int, approver: str, ask=None) -> str:
    """Print the diff, ask yes/no + reason, store the decision with BOTH hashes.

    Returns "approved" or "rejected". A rejected patch never reaches
    validation: validate() requires an "approved" decision whose hashes still
    match. `ask` is input() by default; tests pass a stub.
    """
    ask = ask or input
    if not approver.strip():
        raise SystemExit("--approver is required")
    con = db.connect()
    try:
        ctx = db.patch_context(con, patch_id)
        if ctx is None:
            raise SystemExit(f"no patch {patch_id}")
        if db.latest_approval(con, patch_id) is not None:
            raise SystemExit(f"patch {patch_id} already has a decision; propose a new patch to change it")
        if ctx["status"] != "patch_proposed":
            raise SystemExit(f"finding {ctx['id']} is '{ctx['status']}', not 'patch_proposed'")
        check_current(ctx, ctx["scan_snapshot"], f"scan it was proposed from (scan {ctx['scan_id']})")

        snap = snapshot_hash(ctx["project_path"])
        print(f"Patch {patch_id} for finding {ctx['id']} "
              f"({ctx['pattern']}, {ctx['cwe']}) in {ctx['project_name']}/{ctx['file']}")
        print(f"patch hash    {ctx['patch_hash']}")
        print(f"snapshot hash {snap}")
        print()
        print(ctx["diff"])
        try:
            approved = _ask_yes_no(ask)
            reason = ask("Reason: ").strip()
        except (EOFError, KeyboardInterrupt):
            raise SystemExit("\nno decision recorded") from None
        decision = "approved" if approved else "rejected"

        con.execute(
            "INSERT INTO approvals (patch_id, decision, patch_hash, snapshot_hash,"
            " approver, decided_at, reason) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (patch_id, decision, ctx["patch_hash"], snap, approver, now(), reason),
        )
        db.set_status(con, ctx["id"], decision)
        con.commit()
    finally:
        con.close()
    print(f"patch {patch_id} {decision} by {approver}")
    return decision
