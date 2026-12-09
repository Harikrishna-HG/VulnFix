"""Tests for the finding lifecycle (build-guide Step 7)."""
import pytest

from framework.lifecycle import move


def test_legal_move():
    assert move("new", "patch_proposed") == "patch_proposed"


def test_illegal_move_raises():
    with pytest.raises(ValueError):
        move("new", "validated")


def test_resolved_always_allowed():
    assert move("approved", "resolved") == "resolved"
