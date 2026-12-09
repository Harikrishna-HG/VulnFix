"""Finding lifecycle: the only allowed status changes (build-guide Step 7)."""

ALLOWED = {
    "new": {"patch_proposed"},
    "patch_proposed": {"approved", "rejected"},
    "approved": {"validated", "validation_failed"},
    "validation_failed": {"patch_proposed"},
}


def move(current: str, new: str) -> str:
    """Return `new` if the transition is allowed, else raise ValueError.

    `resolved` is always allowed: a finding absent from a later scan is resolved.
    """
    if new != "resolved" and new not in ALLOWED.get(current, set()):
        raise ValueError(f"cannot go from {current} to {new}")
    return new
