"""Run Semgrep and return its parsed JSON (build-guide Step 2)."""
import json
import os
import pathlib
import shutil
import subprocess
import sys

# The rules ship with the framework; resolve them from here so the tool works
# from any working directory.
RULES = pathlib.Path(__file__).resolve().parents[2] / "rules"


def _semgrep() -> str:
    # Prefer the copy installed next to this Python (the pinned version in
    # requirements.txt), then whatever is on PATH.
    name = "semgrep.exe" if os.name == "nt" else "semgrep"
    local = pathlib.Path(sys.executable).parent / name
    if local.exists():
        return str(local)
    found = shutil.which("semgrep")
    if found:
        return found
    raise SystemExit("semgrep not found: run  pip install -r requirements.txt")


def run(project: str, rules: str | os.PathLike = RULES,
        out: str = "out/semgrep.json") -> dict:
    """Run Semgrep over `project` with your rules and return parsed JSON.

    stderr (progress and warnings) is saved next to the JSON as semgrep.log.
    """
    out_path = pathlib.Path(out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.unlink(missing_ok=True)  # never read a stale result
    cmd = [_semgrep(), "scan", "--config", str(rules), "--json",
           f"--json-output={out_path}", "--metrics=off", str(project)]
    # Semgrep on Windows needs UTF-8 mode to print its own output.
    env = {**os.environ, "PYTHONUTF8": "1"}
    proc = subprocess.run(cmd, check=False, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", env=env)
    out_path.with_name("semgrep.log").write_text(proc.stderr, encoding="utf-8")
    if not out_path.exists() or out_path.stat().st_size == 0:
        raise SystemExit(f"semgrep failed (exit {proc.returncode}):\n{proc.stderr[-2000:]}")
    data = json.loads(out_path.read_text(encoding="utf-8"))
    for err in data.get("errors", []):
        print(f"semgrep warning: {err.get('message', err)}", file=sys.stderr)
    return data
