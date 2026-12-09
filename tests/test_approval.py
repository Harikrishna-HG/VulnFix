"""Tests for the hashes and the approval gate (build-guide Step 9)."""
import shutil

import pytest

from framework import approval, db, validate
from tests.conftest import answers, status


def test_snapshot_hash_tracks_content_not_location(lab, tmp_path):
    other = tmp_path / "elsewhere" / "lab_app"
    shutil.copytree(lab, other)
    assert approval.snapshot_hash(str(lab)) == approval.snapshot_hash(str(other))
    (other / "app.py").write_text("changed\n")
    assert approval.snapshot_hash(str(lab)) != approval.snapshot_hash(str(other))


def test_snapshot_hash_ignores_runtime_folders(lab):
    before = approval.snapshot_hash(str(lab))
    (lab / "__pycache__").mkdir(exist_ok=True)
    (lab / "__pycache__" / "app.cpython-313.pyc").write_bytes(b"\0")
    assert approval.snapshot_hash(str(lab)) == before


def test_snapshot_hash_works_under_a_folder_named_like_a_skipped_one(tmp_path):
    proj = tmp_path / "data" / "proj"        # "data" is skipped, but only inside the project
    proj.mkdir(parents=True)
    (proj / "app.py").write_text("x = 1\n")
    empty = approval.snapshot_hash(str(tmp_path / "data" / "nothing"))
    assert approval.snapshot_hash(str(proj)) != empty


def test_approval_records_decision_and_both_hashes(seed, lab):
    finding, patch = seed("sqli")
    assert approval.approve(patch, "Tester", ask=answers("y", "parameterised")) == "approved"
    con = db.connect()
    row = con.execute("SELECT * FROM approvals WHERE patch_id = ?", (patch,)).fetchone()
    stored = con.execute("SELECT patch_hash FROM patches WHERE id = ?", (patch,)).fetchone()[0]
    con.close()
    assert (row["decision"], row["approver"], row["reason"]) == ("approved", "Tester", "parameterised")
    assert row["patch_hash"] == stored
    assert row["snapshot_hash"] == approval.snapshot_hash(str(lab))
    assert row["decided_at"]
    assert status(finding) == "approved"


def test_rejected_patch_never_reaches_validation(seed):
    finding, patch = seed("xss")
    assert approval.approve(patch, "Tester", ask=answers("n", "wrong fix")) == "rejected"
    assert status(finding) == "rejected"
    with pytest.raises(SystemExit, match="not approved"):
        validate.validate(patch)


def test_a_patch_is_decided_only_once(seed):
    _, patch = seed("debug")
    approval.approve(patch, "Tester", ask=answers("y", ""))
    with pytest.raises(SystemExit, match="already has a decision"):
        approval.approve(patch, "Tester", ask=answers("n", ""))


def test_refuses_approval_if_project_changed_since_scan(seed, lab):
    finding, patch = seed("sqli")
    (lab / "app.py").write_text((lab / "app.py").read_text() + "\n# edited\n")
    with pytest.raises(SystemExit, match="changed since"):
        approval.approve(patch, "Tester", ask=answers("y", ""))
    assert status(finding) == "patch_proposed"


def test_refuses_approval_if_stored_diff_was_tampered_with(seed):
    _, patch = seed("sqli")
    con = db.connect()
    con.execute("UPDATE patches SET diff = diff || ? WHERE id = ?", ("+evil\n", patch))
    con.commit()
    con.close()
    with pytest.raises(SystemExit, match="no longer matches its hash"):
        approval.approve(patch, "Tester", ask=answers("y", ""))


def test_refuses_validation_if_project_changed_after_approval(seed, lab):
    _, patch = seed("debug")
    approval.approve(patch, "Tester", ask=answers("y", ""))
    (lab / "app.py").write_text((lab / "app.py").read_text() + "\n# edited\n")
    with pytest.raises(SystemExit, match="changed since the approval"):
        validate.validate(patch)
