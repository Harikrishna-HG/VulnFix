# VulnFix

**Web vulnerability detection and developer-approved remediation for Python/Flask.**

VulnFix scans a Flask project with a static analyser (Semgrep) and ranks the
findings with a machine-learning model. It then proposes a template fix for each
finding. A fix is tested **only after the developer approves that exact patch**,
and only on a **disposable copy** of the project. The results go into an Excel
report. VulnFix has a command-line interface and a small web GUI.

```
1 Scan -> 2 Normalise -> 3 Store -> 4 Triage -> 5 Patch -> 6 Approve -> 7 Validate -> 8 Report
Semgrep    Finding        SQLite     ML score    template   developer    disposable    XLSX
                                     (advisory)  or decline + 2 hashes   copy
```

**Scope (fixed):** Python 3 + Flask, one scanner (Semgrep), three patterns:

| Pattern | CWE | Template fix |
|---|---|---|
| SQL injection | CWE-89 | f-string query -> `?` parameters |
| Reflected XSS | CWE-79 | wrap values in `markupsafe.escape()` |
| Flask debug mode | CWE-489 | `debug=True` -> `debug=False` |

`lab_app/` is a deliberately vulnerable Flask app with exactly one instance of
each pattern, so the correct answer is always known. Run VulnFix against it first.

### Design principles

- **Single source of truth.** All logic lives in the `framework` package. The
  CLI (`framework/cli.py`) and the GUI (`framework/web/`) only call framework
  functions; `tests/test_architecture.py` checks this.
- **Safety first.** The project being scanned is **never modified**. Patches are
  tested on a temporary copy that is deleted afterwards. You apply an approved
  diff yourself, with `git apply`.
- **The ML model is advisory.** It orders findings by risk. It never applies a
  fix and never hides a finding. Only the developer's approval, followed by
  validation, ever leads to changed code.
- **The tool must not contain the bugs it detects.** Every SQL statement is in
  `framework/db.py` and uses `?` parameters. Inputs are validated, and the GUI
  never runs in debug mode.

---

## 1. Requirements

| Needed for | Software |
|---|---|
| Everything | **Python 3.12 or newer** (tested on 3.13). The code itself needs only 3.11, but the pinned scikit-learn 1.10 and numpy 2.5 need 3.12. |
| Applying an approved diff to your project | Git (`git apply`) |
| Training the ML model (once) | Internet access to download the dataset (a few MB) |

Everything else (Flask, pytest, Semgrep, scikit-learn, pandas, datasets, joblib,
openpyxl) is installed from `requirements.txt`. **Run every command from the
repository root** (the folder with this README).

## 2. Install

Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

macOS / Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

> If PowerShell says *running scripts is disabled on this system*, run
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once, then activate again.

Check that everything works:

```powershell
python -m pytest -q
```

## 3. One full cycle with the CLI

```powershell
python lab_app/init_db.py                                   # sample data for the lab app

python -m framework.cli scan --project lab_app --authorised-by "Your Name"
python -m framework.cli list                                # all scans
python -m framework.cli list --scan 1                       # findings, highest ML score first
python -m framework.cli propose --finding 1                 # shows the diff, saves out/patch_1.diff
python -m framework.cli approve --patch 1 --approver "Your Name"
python -m framework.cli validate --patch 1
python -m framework.cli report --scan 1                     # out/report_scan_1.xlsx
python -m framework.cli evaluate --scan 1                   # accuracy against lab_app/labels.csv
```

The ids are those printed by the previous command. `approve` shows the exact
diff and asks `Approve this exact patch? [y/n]` and a reason. A rejection must
have a reason. To decide without the prompt:

```powershell
python -m framework.cli approve --patch 1 --approver "Your Name" --decision approve --reason "parameterised"
python -m framework.cli approve --patch 2 --approver "Your Name" --decision reject  --reason "breaks the API"
```

To fix the real project, apply a **validated** diff and scan again. The finding
is then marked `resolved`.

```powershell
git apply --directory=lab_app out/patch_1.diff     # diff paths are relative to the project
python -m framework.cli scan --project lab_app --authorised-by "Your Name"
```

To reset the lab app afterwards, run `git checkout lab_app/app.py`.

### The whole cycle in one command

`prototype` runs the same stages back to back on one project: scan, then for
each finding propose, show the diff, ask you to approve or reject it, validate
what you approved, and finally write the report and the accuracy table. It is
the quickest demonstration of the prototype, and it never modifies the project.

```powershell
python -m framework.cli prototype --project lab_app --approver "Your Name"          # asks per patch
python -m framework.cli prototype --project lab_app --approver "Your Name" --yes    # approves every patch
```

`--yes` is for demos on a lab app, where every template fix is known to be
right. On a real project, read each diff. To keep a demo apart from your real
results, point the tool at its own database and output folder first:

```powershell
$env:VULNFIX_DB = "out/prototype/vulnfix.db"; $env:VULNFIX_OUT = "out/prototype"
```

## 4. The web GUI

```powershell
python -m framework.web.app
```

Open <http://127.0.0.1:5001>.

| Page | What you can do |
|---|---|
| **Scans** | Start a scan (an "Authorised by" name is required); list previous scans |
| **Findings** | A scan's findings ordered by ML score: pattern, CWE, file:line, ML score, status; download the XLSX report; open **Fix all findings** |
| **Fix** | The whole cycle for one scan on one page, in three steps: **Propose patches** for every finding; read every diff and **Approve**, **Reject** (reason required) or leave it for later; **Validate** all approved patches. Ends with the `git apply` lines and the report |
| **Finding** | The same for one finding: propose a patch; read it as a unified diff; **Approve** or **Reject**; then **Validate** and see the four results |

The GUI can approve patches, so it protects itself:
- **Loopback only:** it listens on 127.0.0.1 and refuses to start on any other
  address.
- **Host check:** it answers only requests addressed to 127.0.0.1 or localhost,
  which defeats DNS rebinding.
- **CSRF token:** every form carries a per-session token.
- **No framing:** another page cannot frame it to trick you into clicking
  Approve (clickjacking).
- **Escaping:** every value is escaped, and debug mode is off.

## 5. The ML triage model

```powershell
python -m framework.ml.download     # once: data/train.csv (DetectVul/Vudenc, pinned revision)
python -m framework.ml.train        # about 1 minute: prints results, saves the model
```

`train` prints accuracy, precision, recall, F1 and the confusion matrix of both
models. It saves `models/triage.joblib` and `models/metrics.json`, and writes
`out/ml_report.xlsx`. `python -m framework.ml.evaluate` rewrites that report
from `metrics.json`.

| | |
|---|---|
| Task | binary: is this line of code vulnerable (1) or safe (0)? |
| Data | the VUDENC corpus: Python statements from vulnerability-fixing commits |
| Features | TF-IDF over character 2- to 5-grams of the statement (`framework/ml/features.py`) |
| Models | logistic regression (the baseline) vs random forest |
| Split | 80/20. If the data has a project column, whole projects are held out. Vudenc has none, so whole functions are held out. Test statements also present in training are removed. |
| Choice | Each model's threshold, and the saved model, are chosen by F1 on a validation split. The test set chooses nothing. |

Only about 5% of statements are vulnerable, so a model that always says "safe"
scores about 95% accuracy. Read accuracy next to that baseline, and use
precision, recall and F1. The model's real use is **ranking** (ROC AUC about
0.8), which is all VulnFix uses it for. Without `models/triage.joblib`,
findings have no score and are ordered by the rule-based priority; nothing fails.

## 6. Tests

```powershell
python -m pytest -q                       # everything (about 1 minute)
python -m pytest -q -m "not integration"  # skip the end-to-end Semgrep run
```

| File | What it proves |
|---|---|
| `test_lifecycle.py` | only allowed status changes happen |
| `test_patches.py` | each template fixes its shape, still parses, and declines everything else |
| `test_approval.py` | approved patch proceeds; edited patch or changed project voids the approval; rejected patch never validates |
| `test_validate.py` | attacks work before and fail after; correct patch is validated; broken patches fail; the copy is always deleted |
| `test_web.py` | approve and validate through the GUI; CSRF, host check, escaping |
| `test_pipeline.py` | a full CLI cycle on a lab copy with real Semgrep, then `git apply` and a rescan resolves everything; `prototype` does the same in one command |
| `test_ml.py`, `test_report.py`, `test_accuracy.py`, ... | ML training and fallback, XLSX safety, detection accuracy |
| `test_architecture.py` | SQL only in `db.py`, never built from values; CLI and GUI are thin |
| `lab_app/tests/` | the lab app's normal behaviour: the regression tests validation re-runs |

## 7. How it works

| Stage | Module | What it does |
|---|---|---|
| controller | `framework/pipeline.py` | runs stages 1-5 for both front ends; read-only views |
| 1 Scan | `framework/adapters/semgrep_adapter.py` | Semgrep with the local `rules/`, metrics off, JSON saved to `out/scan_<id>/` |
| 2 Normalise | `framework/normaliser.py` | Semgrep JSON -> `Finding` dataclass (only CWEs in scope; files inside the project only) |
| | `framework/correlate.py` | handler, route and parameter of each finding; `fingerprint()` = sha256(pattern, file, handler); `dedupe()`; rule-based `priority()` |
| 3 Store | `framework/db.py` | SQLite, 6 tables, every SQL statement |
| 4 Triage | `framework/ml/predict.py` | advisory score 0..1, or none |
| 5 Patch | `framework/patches/` | `fix(source, line) -> str or None` per pattern |
| 6 Approve | `framework/approval.py` | `approve()`, `reject()`, `patch_hash()`, `snapshot_hash()`, `check_gate()` |
| 7 Validate | `framework/validate.py`, `framework/probe.py` | disposable copy, targeted attack, regression tests, rescan |
| 8 Report | `framework/report.py` (+ `framework/xlsx.py`) | XLSX: findings by ML score, patches, decisions, validations, accuracy |
| | `framework/accuracy.py` | scan vs `labels.csv` as a confusion matrix |
| | `framework/lifecycle.py` | allowed finding status changes |

### Finding lifecycle

```
new -> patch_proposed -> approved -> validated
            |               +-> validation_failed -> patch_proposed (again)
            |               +-> voided            -> patch_proposed (again)
            +-> rejected (final: fix by hand)
any status -> resolved (a later scan no longer reports it)
```

### The approval gate (security-critical)

When a developer approves a patch, two SHA-256 hashes are stored with the
decision:

- **`patch_hash`**: the hash of the exact diff they read.
- **`snapshot_hash`**: the hash of every source file in the project (relative
  path plus content). It leaves out `.git`, `.venv`, `__pycache__`, `out`,
  `data`, `models` and runtime files such as `*.db`.

Before a patch is applied, `check_gate()` recomputes both. If either differs,
it records a `voided` decision, sets the finding to `voided`, and refuses to
validate. A new patch must then be proposed and reviewed. A rejected patch can
never pass the gate, and neither can a patch that a newer proposal for the same
finding has superseded: only the finding's latest patch is ever validated.

### Validation (security-critical)

1. Copy the project to a temporary folder with `shutil.copytree`.
2. Re-run the template **on the copy**. Its diff must hash to the approved
   `patch_hash`, so exactly the approved patch is what gets tested.
3. **Targeted test** (Flask test client): the attack no longer works.
   - SQLi: a lone quote and `' OR '1'='1` behave like a harmless value.
   - XSS: a `<script>` payload is not reflected.
   - Debug: `app.run()` is no longer called with `debug=True`.
   - The check runs only if the route answers a harmless value normally. A
     404/405 (wrong route, blueprint prefix, POST-only handler) or a 500 (no
     database) counts as "not run", never as a pass, so validation fails.
4. **Regression tests:** the project's own tests still pass, e.g. `lab_app/tests`.
5. **Rescan:** Semgrep no longer reports the finding.
6. The copy is deleted in a `finally:` block. The original's snapshot hash is
   checked again and stored as `original_untouched`.

The finding becomes `validated` only if all four checks pass. Otherwise it
becomes `validation_failed`.

### Data model (SQLite, `vulnfix.db`)

| Table | Columns |
|---|---|
| projects | id, name, path, authorised_by, authorised_at |
| scans | id, project_id, started_at, snapshot_hash, tool_versions |
| findings | id, scan_id, fingerprint, pattern, cwe, file, line, url, param, sources, priority, ml_score, status, severity |
| patches | id, finding_id, diff, patch_hash, created_at |
| approvals | id, patch_id, decision, patch_hash, snapshot_hash, approver, decided_at, reason |
| validations | id, approval_id, targeted_pass, regression_pass, rescan_clean, seconds, original_untouched, log |

Each scan has its own `projects` row, recording who authorised that scan.

## 8. Project structure

```
config.py                  every path and setting (VULNFIX_DB / VULNFIX_OUT override two)
lab_app/                   deliberately vulnerable Flask app (one route per pattern)
  app.py  init_db.py  labels.csv  tests/test_normal.py
rules/                     one Semgrep rule per pattern: sqli.yaml xss.yaml debug.yaml
framework/
  pipeline.py  cli.py  db.py  normaliser.py  correlate.py  lifecycle.py
  approval.py  validate.py  probe.py  report.py  xlsx.py  accuracy.py
  adapters/    semgrep_adapter.py, zap_adapter.py (DAST stub: future work)
  patches/     sqli.py xss.py debug.py (+ _source.py helpers)
  ml/          download.py features.py train.py evaluate.py predict.py
  web/         app.py templates/ static/style.css
tests/                     pytest suite
docker/Dockerfile.validate image for running tests isolated (optional, future use)
data/ models/ out/ eval_apps/   generated or local files (git-ignored; .gitkeep only)
```

`eval_apps/` is for other Flask apps you want to scan, for example to see how
the tool does beyond the lab app. Its contents are not committed.

## 9. Limitations

- Three patterns, one framework, one scanner (SAST). Anything else is out of
  scope, not absent. DAST (OWASP ZAP) is a stub for future work.
- Detection is wider than repair. The SQLi rule also finds `%`, `+` and
  `.format()` queries, but the template fixes only the f-string shape and
  declines the rest, so those must be fixed by hand.
- Two findings of one pattern in one function share a fingerprint. After the
  first is fixed, the rescan still reports the second, so validation fails
  rather than hiding it.
- Routes are read from `@app.route("/x")`-style decorators with a literal path.
- Targeted tests show that specific payloads stop working, not that the code
  is free of other flaws. A project without its own tests cannot be validated,
  because there is no regression evidence.
- The ML labels (statements changed by vulnerability-fixing commits) are noisy
  and contain no debug-mode class, so the score is a hint, never a verdict.
