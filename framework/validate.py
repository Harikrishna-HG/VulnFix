"""Stage 7, Validate: test an approved patch on a disposable copy.

The original project is never opened for writing. Every change happens in a
temporary copy that is deleted in a finally: block, whatever happens.

    1. approval.check_gate(): the patch is approved and both hashes still match
       (otherwise the approval is voided and nothing runs)
    2. copy the project to a temp folder (shutil.copytree)
    3. re-run the template on the copy; its diff must hash to the approved
       patch_hash, i.e. exactly the approved patch is what gets tested
    4. targeted test   the attack no longer works (Flask test client, probe.py)
    5. regression      the project's own tests still pass (pytest)
    6. rescan          Semgrep no longer reports the finding
    7. delete the copy; confirm the original's snapshot hash is unchanged
    8. record the results; the finding becomes "validated" only if all four
       checks passed, otherwise "validation_failed"
"""
from __future__ import annotations

import json
import logging
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import config
from framework import VulnFixError, approval, correlate, db
from framework.adapters import semgrep_adapter
from framework.normaliser import Finding, from_semgrep
from framework.patches import TEMPLATES, make_diff, project_file, read_source

log = logging.getLogger(__name__)

PROBE = Path(__file__).with_name("probe.py")
CHECKS = ("targeted_pass", "regression_pass", "rescan_clean", "original_untouched")


class _Log(list):
    """Validation log: each line is kept (to store with the results) and logged."""

    def __call__(self, message: str) -> None:
        self.append(message)
        log.info(message)


def validate(patch_id: int) -> dict:
    """Validate an approved patch on a disposable copy and record the results.

    Returns a dict with the four checks (1 pass, 0 fail, None not run), the
    seconds taken, the new finding status and the log lines. Raises
    VulnFixError if the approval gate refuses.
    """
    ctx, appr = approval.check_gate(patch_id)
    started = time.monotonic()
    lines = _Log()
    lines(f"validating patch {patch_id} for finding {ctx['id']} "
          f"({ctx['pattern']}, {ctx['file']}:{ctx['line']})")

    result = _on_copy(ctx, appr, lines)
    result["original_untouched"] = int(
        approval.snapshot_hash(ctx["project_path"]) == appr["snapshot_hash"])
    lines("original project unchanged" if result["original_untouched"]
          else "WARNING: the original project changed during validation")
    seconds = round(time.monotonic() - started, 2)
    status = "validated" if all(result[k] == 1 for k in CHECKS) else "validation_failed"
    lines(f"result: {status} in {seconds}s")

    with db.transaction() as con:
        validation_id = db.add_validation(
            con, appr["id"], result["targeted_pass"], result["regression_pass"],
            result["rescan_clean"], seconds, result["original_untouched"], "\n".join(lines))
        db.set_status(con, ctx["id"], status)
    return {"patch_id": patch_id, "finding_id": ctx["id"], "validation_id": validation_id,
            "status": status, **result, "seconds": seconds, "log": list(lines)}


def _on_copy(ctx, appr, lines: _Log) -> dict:
    """Steps 2-6 in a temp folder that is always deleted afterwards."""
    result = {"targeted_pass": None, "regression_pass": None, "rescan_clean": None}
    project = Path(ctx["project_path"])
    tmp = Path(tempfile.mkdtemp(prefix="vulnfix-validate-"))
    try:
        # 2. Same folder name as the original, so package imports still work.
        copy = tmp / project.name
        shutil.copytree(project, copy, ignore=approval.copy_ignore)
        lines(f"copied project to {copy}")

        # 3. Reproduce exactly the approved patch on the copy. The target must
        #    lie inside the copy: a path such as "../x.py" or an absolute one
        #    would otherwise point back at the original project.
        try:
            target = project_file(copy, ctx["file"])
        except VulnFixError as exc:
            lines(f"{exc}; nothing tested")
            return {k: 0 for k in result}
        old = read_source(target)
        new = TEMPLATES[ctx["pattern"]](old, ctx["line"])
        if new is None or approval.patch_hash(make_diff(old, new, ctx["file"])) != appr["patch_hash"]:
            lines("the template did not reproduce the approved patch on the copy; nothing tested")
            return {k: 0 for k in result}
        with open(target, "w", encoding="utf-8", newline="") as f:
            f.write(new)
        lines(f"applied approved patch {appr['patch_hash'][:12]} to {ctx['file']} (copy only)")

        result["targeted_pass"] = _targeted(ctx, copy, target, tmp, lines)
        result["regression_pass"] = _regression(copy, tmp, lines)
        result["rescan_clean"] = _rescan(ctx, copy, tmp, lines)
        return result
    finally:
        _remove(tmp, lines)


# --- 4. targeted test -------------------------------------------------------------

def _attack_surface(ctx, copy: Path) -> tuple[str | None, str | None]:
    """Route and query parameter to attack: stored at scan time, or read from
    the handler around the finding (scans made by older versions)."""
    if ctx["url"] or ctx["param"]:
        return ctx["url"], ctx["param"]
    probe = Finding("semgrep", ctx["pattern"], ctx["cwe"], "", ctx["file"], ctx["line"])
    correlate.place([probe], copy)
    return probe.url, probe.param


def _targeted(ctx, copy: Path, target: Path, tmp: Path, lines: _Log) -> int | None:
    route, param = _attack_surface(ctx, copy)
    if ctx["pattern"] in ("sqli", "xss"):
        lines(f"targeted test: {ctx['pattern']} payloads against {route}?{param}=")
    else:
        lines("targeted test: run the app's __main__ block and read app.run()'s debug flag")
    work = tmp / "work"            # files the app creates (lab.db) land here
    work.mkdir()
    probe = tmp / "vulnfix_probe.py"
    shutil.copy(PROBE, probe)
    proc = _run([sys.executable, str(probe), ctx["pattern"], str(target),
                 route or "", param or ""], work, lines)
    if proc is None:
        return None
    try:
        out = json.loads(proc.stdout.strip().splitlines()[-1])
    except (IndexError, json.JSONDecodeError):
        lines(f"targeted test: the probe gave no result\n{_tail(proc.stdout + proc.stderr)}")
        return None
    verdict = {True: "PASS", False: "FAIL"}.get(out["pass"], "NOT RUN")
    lines(f"targeted test: {verdict} -- {out['detail']}")
    return None if out["pass"] is None else int(out["pass"])


# --- 5. regression tests ----------------------------------------------------------

def _regression(copy: Path, tmp: Path, lines: _Log) -> int | None:
    # A pytest.ini in the temp folder makes it pytest's rootdir: no settings
    # from outside apply, and `import <project>` finds the copy, not the original.
    (tmp / "pytest.ini").write_text(
        "[pytest]\naddopts = -p no:cacheprovider --import-mode=importlib\npythonpath = .\n",
        encoding="utf-8")
    proc = _run([sys.executable, "-m", "pytest", "-q", str(copy)], tmp, lines)
    if proc is None:
        return 0
    if proc.returncode == 5:
        lines("regression tests: none found, so the patch cannot be shown to be safe")
        return None
    summary = (proc.stdout.strip().splitlines() or ["(no output)"])[-1]
    lines(f"regression tests: {'PASS' if proc.returncode == 0 else 'FAIL'} -- {summary}")
    if proc.returncode != 0:
        lines(_tail(proc.stdout + proc.stderr))
    return int(proc.returncode == 0)


# --- 6. rescan ----------------------------------------------------------------------

def _rescan(ctx, copy: Path, tmp: Path, lines: _Log) -> int | None:
    try:
        data = semgrep_adapter.run(copy, out=tmp / "rescan" / "semgrep.json")
    except Exception as exc:                       # missing Semgrep, timeout, ...
        lines(f"rescan: could not run Semgrep -- {exc}")
        return None
    found = from_semgrep(data, project=str(copy))
    correlate.place(found, copy)
    still = [f for f in found if correlate.fingerprint(f) == ctx["fingerprint"]]
    if still:
        lines(f"rescan: FAIL -- Semgrep still reports {ctx['pattern']} at "
              + ", ".join(f"{f.file}:{f.line}" for f in still))
        return 0
    lines(f"rescan: PASS -- Semgrep no longer reports {ctx['pattern']} in "
          f"{ctx['file']} ({ctx['url'] or 'module level'})")
    return 1


# --- helpers ----------------------------------------------------------------------

def _run(cmd: list[str], cwd: Path, lines: _Log) -> subprocess.CompletedProcess | None:
    """Run a test step in a fresh Python process, with a time limit."""
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "FLASK_DEBUG")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True,
                              encoding="utf-8", errors="replace",
                              timeout=config.VALIDATION_TIMEOUT)
    except subprocess.TimeoutExpired:
        lines(f"timed out after {config.VALIDATION_TIMEOUT}s: {' '.join(cmd)}")
        return None


def _tail(text: str, count: int = 15) -> str:
    return "\n".join(text.strip().splitlines()[-count:])


def _remove(tmp: Path, lines: _Log) -> None:
    """Delete the temp folder; on Windows, clear read-only flags and retry."""
    def retry(func, path, _exc):
        """rmtree error handler: make the path writable, try again."""
        os.chmod(path, stat.S_IWRITE)
        func(path)
    try:
        if sys.version_info >= (3, 12):
            shutil.rmtree(tmp, onexc=retry)
        else:
            shutil.rmtree(tmp, onerror=retry)
        lines("disposable copy deleted")
    except OSError as exc:
        lines(f"WARNING: could not delete {tmp}: {exc}")
