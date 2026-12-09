"""Run OWASP ZAP in Docker and return its parsed JSON (build-guide Step 3)."""
import json
import pathlib
import shutil
import subprocess

IMAGE = "ghcr.io/zaproxy/zaproxy:stable"

# baseline = passive only (fast, will not find SQLi/XSS);
# full     = spider + active attacks (finds SQLi/XSS; use on your lab app only).
SCRIPTS = {"baseline": "zap-baseline.py", "full": "zap-full-scan.py"}


def run(target: str, out_dir: str = "out", report: str = "zap.json",
        mode: str = "baseline") -> dict:
    """Scan `target` with ZAP in Docker; return parsed JSON.

    Target on Docker Desktop is http://host.docker.internal:5000.
    """
    if mode not in SCRIPTS:
        raise ValueError(f"mode must be one of {sorted(SCRIPTS)}")
    if shutil.which("docker") is None:
        raise SystemExit("docker not found: install/start Docker Desktop to run ZAP")
    out = pathlib.Path(out_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    report_path = out / report
    report_path.unlink(missing_ok=True)  # never read a stale result
    cmd = ["docker", "run", "--rm", "-v", f"{out}:/zap/wrk/:rw", IMAGE,
           SCRIPTS[mode], "-t", target, "-J", report, "-I"]
    # zap-*.py exit codes: 0 pass, 1 fail, 2 warn, 3 error. -I ignores
    # warnings; the report itself is what we read, so check=False.
    proc = subprocess.run(cmd, check=False, capture_output=True, text=True,
                          encoding="utf-8", errors="replace")
    (out / "zap.log").write_text(proc.stdout + proc.stderr, encoding="utf-8")
    if not report_path.exists():
        raise SystemExit(f"ZAP wrote no report (exit {proc.returncode}):\n"
                         f"{(proc.stdout + proc.stderr)[-2000:]}")
    return json.loads(report_path.read_text(encoding="utf-8"))
