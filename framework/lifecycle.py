"""Finding lifecycle: the only status changes a finding may make.

    new -> patch_proposed -> approved -> validated
                |               |
                |               +-> validation_failed -> patch_proposed (again)
                |               +-> voided            -> patch_proposed (again)
                +-> rejected

    any status -> resolved

- rejected is final: the template would only propose the same patch again,
  so the developer fixes that finding by hand.
- voided: the patch or the project changed after it was approved, so the
  approval no longer covers what would be tested. A new patch must be
  proposed and reviewed.
- resolved is reachable from every status: a later scan of the same project
  no longer reports the finding.
"""
from __future__ import annotations

STATUSES = ("new", "patch_proposed", "approved", "rejected", "validated",
            "validation_failed", "voided", "resolved")

ALLOWED: dict[str, set[str]] = {
    "new": {"patch_proposed"},
    "patch_proposed": {"approved", "rejected"},
    "approved": {"validated", "validation_failed", "voided"},
    "validation_failed": {"patch_proposed"},
    "voided": {"patch_proposed"},
    "rejected": set(),
    "validated": set(),
    "resolved": set(),
}

# Statuses from which a (new) patch may be proposed.
PROPOSABLE = frozenset(s for s, targets in ALLOWED.items() if "patch_proposed" in targets)


def can_move(current: str, new: str) -> bool:
    """True if a finding in status `current` may move to `new`."""
    return new == "resolved" or new in ALLOWED.get(current, set())


def move(current: str, new: str) -> str:
    """Return `new` if the change is allowed, else raise ValueError."""
    if new not in STATUSES:
        raise ValueError(f"unknown status {new!r}")
    if not can_move(current, new):
        raise ValueError(f"cannot go from {current} to {new}")
    return new
