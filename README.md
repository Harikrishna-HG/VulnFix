# VulnFix

Web Vulnerability Detection and Developer-Approved Remediation Framework.

A command-line tool that scans a Flask project with Semgrep (SAST) and OWASP ZAP
(DAST), merges the findings, proposes a template fix for one of three patterns,
asks the developer to approve the exact patch, then validates it on a disposable
copy and keeps the evidence.

## Scope (fixed)

Three patterns in one stack (Python / Flask):
1. SQL injection (CWE-89)
2. Reflected XSS (CWE-79)
3. Flask debug mode enabled (CWE-489)

## Pipeline

Scan -> Normalise -> Store -> (ML triage score) -> Patch -> Approve -> Validate -> Report

## Setup (Windows PowerShell)

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Run one cycle

```powershell
python lab_app\init_db.py
python -m framework.cli scan     --project lab_app --authorised-by "Shantanu Taylor"
python -m framework.cli list     --scan 1
python -m framework.cli propose  --finding 1
python -m framework.cli approve  --patch 1 --approver "Shantanu Taylor"
python -m framework.cli validate --patch 1
python -m framework.cli report   --scan 1 --out out\report.html
```

Without `--target` the scan is Semgrep only. To add ZAP (DAST), start Docker
Desktop and the lab app (`python lab_app\app.py`, from the repo root so it finds
`lab.db`), then:

```powershell
python -m framework.cli scan --project lab_app --authorised-by "Shantanu Taylor" `
    --target http://host.docker.internal:5000            # --zap-mode full (default) or baseline
```

The full scan runs active attacks and takes several minutes; the baseline scan
is passive and will not find SQLi or XSS.

What each stage does:

| Command    | Result |
|------------|--------|
| `scan`     | Semgrep (+ ZAP), merged per vulnerability, stored with a snapshot hash. Raw output in `out\scan_<id>\`. Findings missing since the previous scan of the same folder become `resolved`. |
| `list`     | Findings, most urgent first (priority 1 = high severity confirmed by both tools). |
| `propose`  | Runs the pattern's template; stores the diff and its hash; writes `out\patch_<id>.diff`. Declines code it does not recognise. |
| `approve`  | Shows the exact diff, asks y/n + reason, records both hashes. |
| `validate` | On a temporary copy: re-applies the approved patch, runs the attack, the project's tests and a Semgrep rescan, then deletes the copy and checks the original is unchanged. |
| `report`   | HTML (or Markdown with `--out ....md`) with everything above and the limitations. |

The tool never edits your project. To apply a validated patch yourself:

```powershell
git apply --directory=lab_app out\patch_1.diff
```

then scan again: the finding is marked `resolved`.

## Tests

```powershell
python -m pytest                    # everything (about 25 s; runs Semgrep)
python -m pytest -m "not integration"   # fast unit tests only
```

## Status

Steps 2-12 are implemented and tested end to end on the lab app (Semgrep
path). The ZAP adapter is implemented but needs Docker running to exercise.
Step 14 (ML triage) is still to do: `framework/ml/download.py` and
`train.py` are stubs; `predict.py` returns no score until
`models/triage.joblib` exists, and the pipeline runs without it.

## Safety

Scan only applications you wrote or have written permission to test. The lab app
is deliberately vulnerable: run it on 127.0.0.1 only, never on public Wi-Fi.
