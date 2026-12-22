"""Tests for the finding lifecycle: only the allowed status changes happen."""
import pytest

from framework import VulnFixError, db
from framework.lifecycle import ALLOWED, PROPOSABLE, STATUSES, can_move, move
from tests.conftest import lab_row, status, store_scan


@pytest.mark.parametrize("current,new", [
    ("new", "patch_proposed"),
    ("patch_proposed", "approved"),
    ("patch_proposed", "rejected"),
    ("approved", "validated"),
    ("approved", "validation_failed"),
    ("approved", "voided"),
    ("validation_failed", "patch_proposed"),
    ("voided", "patch_proposed"),
])
def test_allowed_moves(current, new):
    assert move(current, new) == new


@pytest.mark.parametrize("current,new", [
    ("new", "approved"),                 # no approval without a proposed patch
    ("new", "validated"),
    ("patch_proposed", "validated"),     # no validation without an approval
    ("rejected", "approved"),            # a rejection is final
    ("rejected", "patch_proposed"),
    ("validated", "patch_proposed"),
    ("voided", "approved"),              # a voided approval needs a new review
])
def test_illegal_moves_raise(current, new):
    with pytest.raises(ValueError, match=f"cannot go from {current} to {new}"):
        move(current, new)


def test_resolved_is_reachable_from_every_status():
    assert all(can_move(s, "resolved") for s in STATUSES)


def test_unknown_status_raises():
    with pytest.raises(ValueError, match="unknown status"):
        move("new", "done")


def test_every_status_has_an_entry_and_proposable_set():
    assert set(ALLOWED) == set(STATUSES)
    assert PROPOSABLE == {"new", "validation_failed", "voided"}


def test_database_refuses_an_illegal_move(lab, store):
    _, (finding,) = store_scan(lab, [lab_row(lab, "sqli")])
    with db.transaction() as con:
        with pytest.raises(VulnFixError, match="cannot go from new to validated"):
            db.set_status(con, finding, "validated")
    assert status(finding) == "new"
