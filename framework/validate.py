"""Validate an approved patch on a disposable copy (build-guide Step 10).

The original project is never opened for writing. Every change happens in a
temporary copy that is deleted in a finally: block.
"""
from __future__ import annotations

import ast
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlparse

from framework import approval, correlate, db
from framework.adapters import semgrep_adapter
from framework.normaliser import from_semgrep
from framework.patches import TEMPLATES, make_diff, read_source

PROBE = pathlib.Path(__file__).with_name("probe.py")
TIMEOUT = 300  # seconds per test step
CHECKS = ("targeted_pass", "regression_pass", "rescan_clean", "original_untouched")


def validate(patch_id: int) -> dict:
    """Apply an approved patch to a throwaway copy and test it.

      1. Check the approval (both hashes still match).
      2. shutil.copytree the project to a temp folder.
      3. Re-run the template on the copy; confirm the diff's patch_hash matches.
      4. Targeted test: the attack no longer works.
      5. Regression tests: the project's own tests still pass.
      6. Rescan: Semgrep no longer reports the finding.
      7. Record results + time; delete the copy in finally:.
      8. Recompute the original's snapshot_hash and store original_untouched.

    The finding becomes "validated" only if every check passes; a check that
    could not run (None) counts as not passed.
    """
    con = db.connect()
    try:
        ctx = db.patch_context(con, patch_id)
        if ctx is None:
            raise SystemExit(f"no patch {patch_id}")
        appr = db.latest_approval(con, patch_id)
        if appr is None or appr["decision"] != "approved":
            raise SystemExit(f"patch {patch_id} is not approved; refusing to validate")
        if ctx["status"] != "approved":
            raise SystemExit(f"finding {ctx['id']} is '{ctx['status']}'; only an approved, "
                             "not yet validated patch can be validated")
        if appr["patch_hash"] != ctx["patch_hash"]:
            raise SystemExit(f"approval of patch {patch_id} is for a different diff; refusing")
        approval.check_current(ctx, appr["snapshot_hash"], "approval")

        started = time.monotonic()
        result, log = _on_copy(ctx, appr)
        result["original_untouched"] = int(
            approval.snapshot_hash(ctx["project_path"]) == appr["snapshot_hash"])
        log.append("original project unchanged" if result["original_untouched"]
                   else "WARNING: the original project changed during validation")
        seconds = round(time.monotonic() - started, 2)
        status = "validated" if all(result[k] for k in CHECKS) else "validation_failed"

        con.execute(
            "INSERT INTO validations (approval_id, targeted_pass, regression_pass,"
            " rescan_clean, seconds, original_untouched, log) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (appr["id"], result["targeted_pass"], result["regression_pass"],
             result["rescan_clean"], seconds, result["original_untouched"], "\n".join(log)),
        )
        db.set_status(con, ctx["id"], status)
        con.commit()
    finally:
        con.close()
    return {"patch": patch_id, "finding": ctx["id"], "status": status,
            **result, "seconds": seconds, "log": log}


def _on_copy(ctx, appr) -> tuple[dict, list[str]]:
    result = {"targeted_pass": None, "regression_pass": None, "rescan_clean": None}
    log: list[str] = []
    project = pathlib.Path(ctx["project_path"])
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="vulnfix-validate-"))
    try:
        # 2. disposable copy, same folder name so package imports still work
        copy = tmp / project.name
        shutil.copytree(project, copy, ignore=shutil.ignore_patterns(*approval.SKIP))
        log.append(f"copied project to {copy}")

        # 3. reproduce exactly the approved patch on the copy
        target = copy / ctx["file"]
        old = read_source(target)
        new = TEMPLATES[ctx["pattern"]](old, ctx["line"])
        if new is None or approval.patch_hash(make_diff(old, new, ctx["file"])) != appr["patch_hash"]:
            log.append("the template did not reproduce the approved patch on the copy; nothing tested")
            return {k: 0 for k in result}, log
        _write(target, new)
        log.append(f"applied approved patch {appr['patch_hash'][:12]} to {ctx['file']}")

        result["targeted_pass"] = _targeted(ctx, copy, target, tmp, log)
        result["regression_pass"] = _regression(copy, tmp, log)
        result["rescan_clean"] = _rescan(ctx, copy, tmp, log)
        return result, log
    finally:
        _remove(tmp, log)


# --- 4. targeted test ---------------------------------------------------------

def _is_request_args(node) -> bool:
    return (isinstance(node, ast.Attribute) and node.attr == "args"
            and isinstance(node.value, ast.Name) and node.value.id == "request")


def _query_param(func_node) -> str | None:
    """First request.args.get("x") / request.args["x"] in a handler."""
    for n in ast.walk(func_node):
        if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and n.func.attr == "get" and _is_request_args(n.func.value)
                and n.args and isinstance(n.args[0], ast.Constant)
                and isinstance(n.args[0].value, str)):
            return n.args[0].value
        if (isinstance(n, ast.Subscript) and _is_request_args(n.value)
                and isinstance(n.slice, ast.Constant) and isinstance(n.slice.value, str)):
            return n.slice.value
    return None


def _attack_surface(ctx, copy: pathlib.Path) -> tuple[str | None, str | None]:
    """Route and query parameter to attack: from ZAP if it saw them, else from
    the handler's @route decorator and its request.args lookups."""
    route = urlparse(ctx["url"]).path if ctx["url"] else None
    param = ctx["param"]
    funcs = correlate.functions(str(copy))
    h = correlate.handler_at(funcs, ctx["file"], ctx["line"]) if ctx["line"] else None
    if h is None:
        return route, param
    if route is None:
        route = next((r for r in h.routes if "<" not in r), None)
    if param is None:
        tree = ast.parse(read_source(copy / h.file))
        node = next((n for n in ast.walk(tree)
                     if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                     and n.name == h.name and n.lineno == h.start), None)
        param = _query_param(node) if node else None
    return route, param


def _targeted(ctx, copy, target, tmp, log) -> int | None:
    # The finding's line refers to the original file; the route/param lookup
    # uses the unpatched source, which has the same handlers.
    route, param = _attack_surface(ctx, copy)
    if ctx["pattern"] in ("sqli", "xss"):
        log.append(f"targeted test: {ctx['pattern']} payloads against {route}?{param}=")
    work = tmp / "work"
    work.mkdir()
    probe = tmp / "vulnfix_probe.py"
    shutil.copy(PROBE, probe)
    proc = _run([sys.executable, str(probe), ctx["pattern"], str(target),
                 route or "", param or ""], work, log)
    if proc is None:
        return None
    try:
        out = json.loads(proc.stdout.strip().splitlines()[-1])
    except (IndexError, json.JSONDecodeError):
        log.append(f"targeted test: probe gave no result\n{_tail(proc.stdout + proc.stderr)}")
        return None
    log.append(f"targeted test: {'PASS' if out['pass'] else 'FAIL' if out['pass'] is False else 'NOT RUN'}"
               f" -- {out['detail']}")
    return None if out["pass"] is None else int(out["pass"])


# --- 5. regression tests ------------------------------------------------------

def _regression(copy, tmp, log) -> int | None:
    # A pytest.ini in the temp folder makes it pytest's rootdir, so no config
    # from outside the copy applies, and the copy (not the original) is what
    # `from <project> import ...` finds.
    (tmp / "pytest.ini").write_text(
        "[pytest]\naddopts = -p no:cacheprovider --import-mode=importlib\npythonpath = .\n",
        encoding="utf-8")
    proc = _run([sys.executable, "-m", "pytest", "-q", str(copy)], tmp, log)
    if proc is None:
        return 0
    if proc.returncode == 5:
        log.append("regression tests: none found")
        return None
    summary = (proc.stdout.strip().splitlines() or ["(no output)"])[-1]
    log.append(f"regression tests: {'PASS' if proc.returncode == 0 else 'FAIL'} -- {summary}")
    if proc.returncode != 0:
        log.append(_tail(proc.stdout + proc.stderr))
    return int(proc.returncode == 0)


# --- 6. rescan ----------------------------------------------------------------

def _rescan(ctx, copy, tmp, log) -> int | None:
    try:
        data = semgrep_adapter.run(str(copy), out=str(tmp / "rescan" / "semgrep.json"))
    except SystemExit as exc:
        log.append(f"rescan: could not run Semgrep -- {exc}")
        return None
    found = from_semgrep(data, project=str(copy))
    correlate.place(found, str(copy))
    still = [f for f in found if correlate.fingerprint(f) == ctx["fingerprint"]]
    if still:
        log.append(f"rescan: FAIL -- Semgrep still reports {ctx['pattern']} at "
                   + ", ".join(f"{f.file}:{f.line}" for f in still))
        return 0
    log.append(f"rescan: PASS -- Semgrep no longer reports {ctx['pattern']} in "
               f"{ctx['file']} (same handler)")
    return 1


# --- helpers ------------------------------------------------------------------

def _write(path: pathlib.Path, text: str) -> None:
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(text)


def _run(cmd, cwd, log) -> subprocess.CompletedProcess | None:
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "FLASK_DEBUG")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        log.append(f"timed out after {TIMEOUT}s: {' '.join(cmd)}")
        return None


def _tail(text: str, lines: int = 15) -> str:
    return "\n".join(text.strip().splitlines()[-lines:])


def _remove(tmp: pathlib.Path, log: list[str]) -> None:
    def onexc(func, path, _exc):           # Windows: clear read-only, retry
        os.chmod(path, stat.S_IWRITE)
        func(path)
    try:
        if sys.version_info >= (3, 12):
            shutil.rmtree(tmp, onexc=onexc)
        else:
            shutil.rmtree(tmp, onerror=onexc)
        log.append("disposable copy deleted")
    except OSError as exc:
        log.append(f"WARNING: could not delete {tmp}: {exc}")
