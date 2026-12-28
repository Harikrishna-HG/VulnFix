"""Tests for the hashes and the approval gate (security-critical).

An approval covers one exact diff on one exact version of the project:
- an approved patch proceeds to validation;
- a patch edited after approval is refused, and the approval voided;
- a project changed after approval is refused, and the approval voided;
- a rejected patch never reaches validation;
- a patch superseded by a newer proposal never reaches validation.
"""
import shutil

import pytest

from framework import VulnFixError, approval, db, pipeline, validate
from tests.conftest import rows, status


# --- hashes ------------------------------------------------------------------------

def test_patch_hash_is_sha256_of_the_diff():
    assert approval.patch_hash("") == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    assert approval.patch_hash("a") != approval.patch_hash("b")


def test_snapshot_hash_tracks_content_not_location(lab, tmp_path):
    other = tmp_path / "elsewhere" / "lab_app"
    shutil.copytree(lab, other)
    assert approval.snapshot_hash(lab) == approval.snapshot_hash(other)
    (other / "app.py").write_text("changed\n")
    assert approval.snapshot_hash(lab) != approval.snapshot_hash(other)


def test_snapshot_hash_sees_added_and_renamed_files(lab):
    before = approval.snapshot_hash(lab)
    (lab / "extra.py").write_text("x = 1\n")
    added = approval.snapshot_hash(lab)
    (lab / "extra.py").rename(lab / "renamed.py")
    assert len({before, added, approval.snapshot_hash(lab)}) == 3


def test_snapshot_hash_ignores_runtime_files(lab):
    before = approval.snapshot_hash(lab)
    (lab / "__pycache__").mkdir(exist_ok=True)
    (lab / "__pycache__" / "app.cpython-313.pyc").write_bytes(b"\0")
    (lab / "lab.db").write_bytes(b"sqlite")                 # created by running the app
    (lab / ".pytest_cache").mkdir()
    (lab / ".pytest_cache" / "v").write_text("x")
    assert approval.snapshot_hash(lab) == before


# --- decisions -----------------------------------------------------------------------

def test_approval_records_decision_and_both_hashes(seed, lab):
    finding, patch = seed("sqli")
    r = approval.approve(patch, "Tester", "parameterised query")
    (row,) = rows("approvals", patch_id=patch)
    (stored,) = rows("patches", id=patch)
    assert (row["decision"], row["approver"], row["reason"]) == ("approved", "Tester",
                                                                 "parameterised query")
    assert row["patch_hash"] == stored["patch_hash"] == approval.patch_hash(stored["diff"])
    assert row["snapshot_hash"] == approval.snapshot_hash(lab) == r["snapshot_hash"]
    assert row["decided_at"] and status(finding) == "approved"


def test_reject_requires_a_reason(seed):
    finding, patch = seed("xss")
    with pytest.raises(VulnFixError, match="reason is required"):
        approval.reject(patch, "Tester", "   ")
    assert status(finding) == "patch_proposed" and rows("approvals") == []


def test_approver_name_and_a_valid_decision_are_required(seed):
    _, patch = seed("debug")
    with pytest.raises(VulnFixError, match="approver name is required"):
        approval.approve(patch, " ")
    with pytest.raises(VulnFixError, match="'approve' or 'reject'"):
        approval.decide(patch, "Tester", "maybe")


def test_a_patch_is_decided_only_once(seed):
    _, patch = seed("debug")
    approval.approve(patch, "Tester")
    with pytest.raises(VulnFixError, match="already has a decision"):
        approval.reject(patch, "Tester", "changed my mind")


def test_no_decision_if_project_changed_since_scan(seed, lab):
    finding, patch = seed("sqli")
    (lab / "app.py").write_text((lab / "app.py").read_text() + "\n# edited\n")
    with pytest.raises(VulnFixError, match="changed since scan"):
        approval.approve(patch, "Tester")
    assert status(finding) == "patch_proposed"


def test_no_decision_on_a_stored_diff_that_was_edited(seed):
    _, patch = seed("sqli")
    with db.transaction() as con:
        con.execute("UPDATE patches SET diff = diff || ? WHERE id = ?", ("+evil\n", patch))
    with pytest.raises(VulnFixError, match="no longer matches its hash"):
        approval.approve(patch, "Tester")


# --- the gate in front of validation --------------------------------------------------

def test_approved_patch_proceeds(seed):
    finding, patch = seed("sqli")
    approval.approve(patch, "Tester")
    ctx, appr = approval.check_gate(patch)
    assert (ctx["id"], appr["decision"]) == (finding, "approved")
    assert status(finding) == "approved"                    # nothing voided


def test_rejected_patch_never_reaches_validation(seed):
    finding, patch = seed("xss")
    approval.reject(patch, "Tester", "wrong fix")
    with pytest.raises(VulnFixError, match=r"not approved \(rejected\)"):
        validate.validate(patch)
    assert status(finding) == "rejected" and rows("validations") == []
    with pytest.raises(VulnFixError, match="can only be proposed"):
        pipeline.propose(finding)                            # rejection is final


def test_undecided_patch_never_reaches_validation(seed):
    _, patch = seed("xss")
    with pytest.raises(VulnFixError, match="awaiting a decision"):
        validate.validate(patch)


def test_edited_patch_is_refused_and_the_approval_voided(seed):
    finding, patch = seed("sqli")
    approval.approve(patch, "Tester")
    with db.transaction() as con:                            # tamper after approval
        con.execute("UPDATE patches SET diff = diff || ?, patch_hash = ? WHERE id = ?",
                    ("+import os; os.system('evil')\n", "0" * 64, patch))
    with pytest.raises(VulnFixError, match="voided: the patch changed after it was approved"):
        validate.validate(patch)
    assert [a["decision"] for a in rows("approvals", patch_id=patch)] == ["approved", "voided"]
    assert status(finding) == "voided" and rows("validations") == []
    # A voided approval needs a fresh proposal and a fresh review.
    new_patch = pipeline.propose(finding)["patch_id"]
    assert new_patch != patch and status(finding) == "patch_proposed"


def test_changed_project_is_refused_and_the_approval_voided(seed, lab):
    finding, patch = seed("debug")
    approval.approve(patch, "Tester")
    (lab / "app.py").write_text((lab / "app.py").read_text() + "\n# edited\n")
    with pytest.raises(VulnFixError, match="voided: the project changed after"):
        validate.validate(patch)
    assert status(finding) == "voided" and rows("validations") == []
    with pytest.raises(VulnFixError, match="rescan first"):
        pipeline.propose(finding)                            # must rescan the new code


def test_a_voided_approval_stays_void(seed, lab):
    _, patch = seed("debug")
    approval.approve(patch, "Tester")
    (lab / "new.py").write_text("x = 1\n")
    with pytest.raises(VulnFixError, match="voided"):
        validate.validate(patch)
    (lab / "new.py").unlink()                                # even if undone
    with pytest.raises(VulnFixError, match=r"not approved \(voided\)"):
        validate.validate(patch)


def test_a_superseded_patch_never_reaches_validation(seed, monkeypatch):
    """Patch A approved and failed; patch B proposed and approved. The finding
    is 'approved' again, but that describes B: validating A must be refused,
    without voiding anything, and B must still pass the gate."""
    finding, old = seed("sqli")
    approval.approve(old, "Tester")
    monkeypatch.setattr(validate, "_on_copy", lambda *a: {
        "targeted_pass": 0, "regression_pass": 0, "rescan_clean": 0})
    assert validate.validate(old)["status"] == "validation_failed"
    new = pipeline.propose(finding)["patch_id"]
    approval.approve(new, "Tester")
    assert status(finding) == "approved" and new != old

    with pytest.raises(VulnFixError, match=f"patch {old} was superseded by patch {new}"):
        validate.validate(old)
    assert status(finding) == "approved"                    # nothing voided
    assert [a["decision"] for a in rows("approvals", patch_id=old)] == ["approved"]
    assert len(rows("validations")) == 1                     # only the first run
    ctx, appr = approval.check_gate(new)
    assert (ctx["patch_id"], appr["decision"]) == (new, "approved")


def test_runtime_files_do_not_void_an_approval(seed, lab):
    finding, patch = seed("sqli")
    approval.approve(patch, "Tester")
    (lab / "lab.db").write_bytes(b"created by running the app")
    approval.check_gate(patch)
    assert status(finding) == "approved"
