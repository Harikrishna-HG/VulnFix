"""Targeted attack checks, run by validate.py against the PATCHED COPY.

validate.py copies this file into the temporary folder and runs it in a fresh
Python process, so the patched copy -- not the original -- is what gets
imported. Each check uses the Flask test client (no server, no network).
It prints one JSON line: {"pass": true|false|null, "detail": "..."}.
pass = true means the attack no longer works; null means it could not be run.
A check runs only if the route answers a harmless value normally: a 404/405
(wrong route, url_prefix, POST-only) or a 500 (no database) gives null, never
a vacuous pass.

    sqli   a lone quote must not break the query, and ' OR '1'='1 must not
           change the result compared with a value that matches nothing
    xss    a <script> payload must not come back unescaped
    debug  the app's __main__ block is run with Flask.run stubbed out; the
           debug flag it passes must be false

This file is standalone on purpose: it must not import the framework.

    python probe.py <pattern> <app_file> [route] [param]
"""
import importlib.util
import json
import os
import pathlib
import runpy
import sys

NO_MATCH = "vulnfix-no-such-value"
XSS_PAYLOAD = "<script>alert('vulnfix')</script>"


def load_flask_app(app_file: pathlib.Path):
    """Import `app_file` and return the one Flask app it defines."""
    from flask import Flask
    sys.path.insert(0, str(app_file.parent))
    spec = importlib.util.spec_from_file_location("vulnfix_target", app_file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    apps = [v for v in vars(module).values() if isinstance(v, Flask)]
    if len(apps) != 1:
        raise LookupError(f"expected one Flask app in {app_file.name}, found {len(apps)}")
    return apps[0]


def seed_database(project: pathlib.Path) -> None:
    """Run the project's init_db.py (if any) in the current folder."""
    init = project / "init_db.py"
    if init.exists():
        runpy.run_path(str(init), run_name="__main__")


def get(client, route: str, param: str, value: str) -> tuple[int, str]:
    """(status, body) for GET route?param=value; an exception counts as 500."""
    try:
        resp = client.get(route, query_string={param: value})
        return resp.status_code, resp.get_data(as_text=True).replace(value, "")
    except Exception as exc:  # the app crashed on our input
        return 500, f"{type(exc).__name__}: {exc}"


def unreachable(status: int) -> str | None:
    """Why a check cannot run, judging by the response to a harmless value;
    None when the route answered normally."""
    if status in (404, 405):
        return f"HTTP {status} for a harmless value: {{route}} is not reachable with a GET"
    if status >= 500:
        return f"HTTP {status} for a harmless value: the app fails before the payload matters"
    return None


def check_sqli(app_file: pathlib.Path, route: str, param: str) -> tuple[bool | None, str]:
    """SQL injection payloads must behave exactly like a harmless value."""
    seed_database(app_file.parent)
    client = load_flask_app(app_file).test_client()
    base = get(client, route, param, NO_MATCH)
    problem = unreachable(base[0])
    if problem:
        return None, problem.format(route=route) + "; targeted test not run"
    quote = get(client, route, param, "'")
    tautology = get(client, route, param, "' OR '1'='1")
    if quote[0] >= 500:
        return False, f"a lone quote in {param} breaks the query (HTTP {quote[0]})"
    if tautology != base:
        return False, f"' OR '1'='1 in {param} changed the result (HTTP {tautology[0]})"
    return True, f"quote and tautology payloads in {param} behave like a normal value"


def check_xss(app_file: pathlib.Path, route: str, param: str) -> tuple[bool | None, str]:
    """A <script> payload must not be reflected unescaped."""
    client = load_flask_app(app_file).test_client()
    problem = unreachable(get(client, route, param, NO_MATCH)[0])
    if problem:
        return None, problem.format(route=route) + "; targeted test not run"
    resp = client.get(route, query_string={param: XSS_PAYLOAD})
    body = resp.get_data(as_text=True)
    if XSS_PAYLOAD in body:
        return False, f"{XSS_PAYLOAD} is reflected unescaped by {route}"
    return True, f"{XSS_PAYLOAD} is not reflected unescaped (HTTP {resp.status_code})"


def check_debug(app_file: pathlib.Path, route: str, param: str) -> tuple[bool | None, str]:
    """Run the module as __main__ with Flask.run stubbed; read the debug flag."""
    from flask import Flask
    calls = []

    def fake_run(self, *args, **kwargs):
        """Stands in for Flask.run: records its arguments, starts nothing."""
        calls.append(kwargs)

    os.environ.pop("FLASK_DEBUG", None)
    Flask.run = fake_run
    sys.path.insert(0, str(app_file.parent))
    runpy.run_path(str(app_file), run_name="__main__")
    if not calls:
        return None, "app.run() was not called when run as __main__"
    if any(c.get("debug") for c in calls):
        return False, f"app.run() is called with debug={calls[0].get('debug')!r}"
    return True, f"app.run() is called with debug={calls[0].get('debug')!r}"


CHECKS = {"sqli": check_sqli, "xss": check_xss, "debug": check_debug}


def main(argv: list[str]) -> tuple[bool | None, str]:
    """Run the check for argv = <pattern> <app_file> [route] [param]."""
    pattern, app_file = argv[0], pathlib.Path(argv[1]).resolve()
    route = argv[2] if len(argv) > 2 else ""
    param = argv[3] if len(argv) > 3 else ""
    if pattern in ("sqli", "xss") and not (route and param):
        return None, "no route/parameter known for this finding; targeted test not run"
    # validate.py starts us in an empty work folder inside its disposable copy,
    # so files the app creates (e.g. lab.db) are deleted with it.
    return CHECKS[pattern](app_file, route, param)


if __name__ == "__main__":
    try:
        ok, detail = main(sys.argv[1:])
    except Exception as exc:
        ok, detail = None, f"probe error: {type(exc).__name__}: {exc}"
    print(json.dumps({"pass": ok, "detail": detail}))
