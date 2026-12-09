"""Targeted attack checks for validation (build-guide Step 10, item 4).

validate.py copies this file into the temporary folder and runs it in a fresh
Python process, so the patched copy -- not the original -- is what gets
imported. It prints one JSON line: {"pass": true|false|null, "detail": "..."}.
pass = true means the attack no longer works; null means it could not be run.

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


def get(client, route: str, param: str, value: str):
    """(status, body) for GET route?param=value; an exception counts as 500."""
    try:
        resp = client.get(route, query_string={param: value})
        return resp.status_code, resp.get_data(as_text=True).replace(value, "")
    except Exception as exc:  # the app crashed on our input
        return 500, f"{type(exc).__name__}: {exc}"


def check_sqli(app_file, route, param):
    seed_database(app_file.parent)
    client = load_flask_app(app_file).test_client()
    base = get(client, route, param, NO_MATCH)
    quote = get(client, route, param, "'")
    tautology = get(client, route, param, "' OR '1'='1")
    if quote[0] >= 500:
        return False, f"a lone quote in {param} breaks the query (HTTP {quote[0]})"
    if tautology != base:
        return False, f"' OR '1'='1 in {param} changed the result (HTTP {tautology[0]})"
    return True, f"quote and tautology payloads in {param} behave like a normal value"


def check_xss(app_file, route, param):
    client = load_flask_app(app_file).test_client()
    resp = client.get(route, query_string={param: XSS_PAYLOAD})
    body = resp.get_data(as_text=True)
    if XSS_PAYLOAD in body:
        return False, f"{XSS_PAYLOAD} is reflected unescaped by {route}"
    return True, f"{XSS_PAYLOAD} is not reflected unescaped (HTTP {resp.status_code})"


def check_debug(app_file, route, param):
    """Run the module as __main__ with Flask.run stubbed; read the debug flag."""
    from flask import Flask
    calls = []

    def fake_run(self, *args, **kwargs):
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


def main(argv):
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
