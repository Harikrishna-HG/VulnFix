# VulnFix

Web Vulnerability Detection and Developer-Approved Remediation Framework.

VulnFix is a command-line tool that scans a Flask project with Semgrep (SAST)
and, optionally, OWASP ZAP (DAST). It merges the two tools' findings and
proposes a template fix for each one. A developer approves or rejects the exact
patch. VulnFix then tests the approved patch on a throwaway copy of the
project and records the evidence in a report (HTML, Markdown or Excel).

It can also measure how accurately the scanners found the vulnerabilities
known to be in a project, and give each finding an advisory score from a
machine-learning model trained on real vulnerability fixes.

```
Scan -> Normalise -> Store -> (ML triage score) -> Patch -> Approve -> Validate -> Report
```

**Scope (fixed):** three patterns in one stack (Python / Flask):

1. SQL injection (CWE-89)
2. Reflected XSS (CWE-79)
3. Flask debug mode enabled (CWE-489)

The repository includes a deliberately vulnerable lab app (`lab_app/`) with
exactly one instance of each pattern. That makes it the target to run against
first.

---

## 1. Requirements

| Needed for | Software |
|------------|----------|
| Everything | **Python 3.12 or newer** (tested on 3.13), Windows PowerShell |
| Applying patches | **Git** |
| The optional ZAP scan only | **Docker Desktop**, running |
| Training the ML model only | Internet access, once, to download the dataset (about 7 MB) |

Semgrep, Flask, pytest, scikit-learn, pandas, Hugging Face `datasets` and
openpyxl are installed from `requirements.txt` in step 2.
All commands below are run from the **repository root** (the folder with this
README).

## 2. Set up (once)

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Your prompt now starts with `(.venv)`. Activate it again in every new terminal.

> If PowerShell says *running scripts is disabled on this system*, run
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once, then activate again.

Check it works:

```powershell
python -m framework.cli --help
```

## 3. Run one full cycle on the lab app

This uses Semgrep only and takes about a minute. The IDs below (`--scan 1`,
`--finding 1`, `--patch 1`) are correct on a fresh database. If you have run
VulnFix before, use the IDs the commands print, or see
[Starting over](#8-starting-over). Paths, hashes and times in the sample
output will differ on your machine.

### 3.1 Create the lab database

```powershell
python lab_app\init_db.py
```

```
lab.db created with users: alice, bob
```

### 3.2 Scan

The tool refuses to scan without the name of the person who authorised it.

```powershell
python -m framework.cli scan --project lab_app --authorised-by "Your Name"
```

```
scan 1: Semgrep on D:\VulnFix\lab_app ...
scan 1: 3 findings (3 raw: 3 Semgrep, 0 ZAP)
next:  python -m framework.cli list --scan 1
```

### 3.3 List the findings

```powershell
python -m framework.cli list --scan 1
```

```
id  pri  pattern  cwe      severity  location   url  sources  score  status
--  ---  -------  -------  --------  ---------  ---  -------  -----  ------
1   2    sqli     CWE-89   high      app.py:26  -    semgrep  -      new
2   2    xss      CWE-79   high      app.py:37  -    semgrep  -      new
3   4    debug    CWE-489  medium    app.py:42  -    semgrep  -      new
```

`pri` 1 means fix first. Severity ranks first; a finding confirmed by both
Semgrep and ZAP ranks above one found by a single tool.

The `score` column stays `-` until you train the ML triage model
([section 6](#6-train-the-ml-triage-model-optional)).

### 3.4 Propose a patch

```powershell
python -m framework.cli propose --finding 1
```

This prints the proposed diff and saves it as `out\patch_1.diff`:

```diff
-        f"SELECT id, name FROM users WHERE name = '{name}'"
+        "SELECT id, name FROM users WHERE name = ?", (name,)
```

If the code at that line is not a shape the template knows, it declines and
asks you to fix it by hand. It never guesses.

### 3.5 Approve (or reject) the exact patch

```powershell
python -m framework.cli approve --patch 1 --approver "Your Name"
```

The command shows the diff with its two hashes, then asks two questions:

```
Approve this exact patch? [y/n]: y
Reason: parameterised query
patch 1 approved by Your Name
```

Press `Ctrl+C` at either question to stop without recording a decision.

An approval covers this exact diff (its patch hash) on this exact version of
the project (its snapshot hash). If either changes, validation refuses to run.
A rejected patch never reaches validation.

### 3.6 Validate on a disposable copy

```powershell
python -m framework.cli validate --patch 1
```

```
copied project to C:\Users\...\Temp\vulnfix-validate-...\lab_app
applied approved patch dcafb1cfa5c1 to app.py
targeted test: sqli payloads against /user?name=
targeted test: PASS -- quote and tautology payloads in name behave like a normal value
regression tests: PASS -- 3 passed in 0.22s
rescan: PASS -- Semgrep no longer reports sqli in app.py (same handler)
disposable copy deleted
original project unchanged

targeted_pass        yes
regression_pass      yes
rescan_clean         yes
original_untouched   yes
seconds              4.21
finding 1 is now 'validated'
```

Validation runs four checks:

- **Targeted test:** the attack (here a quote and `' OR '1'='1`) no longer works.
- **Regression tests:** `lab_app/tests` still pass.
- **Rescan:** Semgrep no longer reports the finding.
- **Original untouched:** your real project folder did not change.

The finding becomes `validated` only if all four pass; otherwise it becomes
`validation_failed`.

### 3.7 Repeat for the other findings

```powershell
python -m framework.cli propose  --finding 2
python -m framework.cli approve  --patch 2 --approver "Your Name"
python -m framework.cli validate --patch 2

python -m framework.cli propose  --finding 3
python -m framework.cli approve  --patch 3 --approver "Your Name"
python -m framework.cli validate --patch 3
```

### 3.8 Measure detection accuracy

`lab_app\labels.csv` lists the vulnerabilities that are really in the lab app:
the ground truth. `evaluate` compares a scan with it, for each tool on its own
(Semgrep = SAST, ZAP = DAST) and for both combined.

```powershell
python -m framework.cli evaluate --scan 1
```

```
scan 1 compared with D:\VulnFix\lab_app\labels.csv

Detection per tool over 27 cells (pattern x handler), 3 of them truly vulnerable
Tool            TP       FP  FN  TN  Accuracy  Precision  Recall  F1
--------------  -------  --  --  --  --------  ---------  ------  ----
Semgrep (SAST)  3        0   0   24  1.00      1.00       1.00    1.00
ZAP (DAST)      not run  -   -   -   -         -          -       -
Combined        3        0   0   24  1.00      1.00       1.00    1.00

Each known vulnerability (labels.csv)
Vulnerability    Location   Route   Semgrep  ZAP      Finding
---------------  ---------  ------  -------  -------  -------
sqli (CWE-89)    app.py:26  /user   found    not run  1
xss (CWE-79)     app.py:37  /hello  found    not run  2
debug (CWE-489)  app.py:42  /       found    not run  3

confusion matrix: semgrep
                   Predicted safe  Predicted vulnerable
-----------------  --------------  --------------------
Actual safe        24              0
Actual vulnerable  0               3

confusion matrix: combined
                   Predicted safe  Predicted vulnerable
-----------------  --------------  --------------------
Actual safe        24              0
Actual vulnerable  0               3
```

How it counts:

- A **cell** is one pattern in one place: a handler function, or a file's
  module level. The lab app has 9 such places, so 9 × 3 patterns = 27 cells,
  3 of them truly vulnerable. Counting the safe cells too (TN) is what makes
  accuracy meaningful.
- A tool scores a **true positive** when it reports the right pattern in the
  right handler, and a **false positive** for anything it reports elsewhere.
- `labels.csv` describes the **unpatched** app. Evaluate a scan of the
  vulnerable code (scan 1 here), not the scan taken after you apply the fixes.
- The ZAP row reads `not run` unless the scan used `--target` (section 5).
  With ZAP, a ZAP confusion matrix is printed too.
- A project without a `labels.csv` has nothing to compare with; `evaluate`
  says so and stops.

### 3.9 Write the report

```powershell
python -m framework.cli report --scan 1 --out out\report.html
start out\report.html
```

The file extension picks the format: `.html`, `.md` (Markdown) or `.xlsx`
(Excel). The report contains:

- who authorised the scan, and when
- the tool versions used
- every finding, with its ML score
- each diff with its decision, approver, time and both hashes
- each validation result and its log
- detection accuracy against `labels.csv`, with the confusion matrices (3.8)
- the ML model's test results and confusion matrices (section 6)
- the stated limitations

**Excel report.** Use the `.xlsx` extension:

```powershell
python -m framework.cli report --scan 1 --out out\report.xlsx
start out\report.xlsx
```

The workbook has one sheet per topic, so you can sort and filter:

| Sheet | Contents |
|-------|----------|
| Summary | Project, who authorised the scan and when, snapshot hash, Semgrep and ZAP versions, finding counts, headline results |
| Findings | Every finding, most urgent first, with its ML score. Filters and a frozen header row |
| Patches | One row per patch: the diff, decision, approver, time, reason, both hashes, the four validation checks, and the developer's next step (for example *apply out/patch_1.diff to the project (git apply), then scan again*) |
| Validation logs | The full log of each validation run |
| Detection accuracy | TP / FP / FN / TN, accuracy, precision, recall and F1 for SAST, DAST and both; a confusion matrix for each tool that ran; each known vulnerability found or missed; false positives |
| ML model | Dataset and model facts, test results, both confusion matrices, recall per vulnerability class |
| Limitations | What the results do not show |

Text taken from the scan (diffs, ZAP URLs) is written as plain text, never as
an Excel formula.

## 4. Apply the fixes and confirm they are resolved

VulnFix **never edits your project**. Once a patch is validated, apply it
yourself:

```powershell
git apply --directory=lab_app out\patch_1.diff
git apply --directory=lab_app out\patch_2.diff
git apply --directory=lab_app out\patch_3.diff
```

Then scan again:

```powershell
python -m framework.cli scan --project lab_app --authorised-by "Your Name"
```

```
scan 2: Semgrep on D:\VulnFix\lab_app ...
scan 2: 0 findings (0 raw: 0 Semgrep, 0 ZAP)
resolved since the previous scan: findings 1, 2, 3
next:  python -m framework.cli list --scan 2
```

To get the vulnerable lab app back for another run, undo the changes:

```powershell
git checkout -- lab_app\app.py
```

## 5. Optional: add ZAP (dynamic scan)

ZAP attacks the *running* app, so the lab app must be running while it scans.

1. Start **Docker Desktop** and wait until it reports that it is running.
2. In a **second terminal** (with `.venv` activated), start the lab app from
   the repository root, so the app finds `lab.db`:

   ```powershell
   python lab_app\app.py
   ```

   It listens on `http://127.0.0.1:5000`. Leave it running.
3. In the first terminal, scan with a target:

   ```powershell
   python -m framework.cli scan --project lab_app --authorised-by "Your Name" `
       --target http://host.docker.internal:5000
   ```

`host.docker.internal` is how a Docker container reaches your own machine.
The first run downloads the ZAP image (`ghcr.io/zaproxy/zaproxy:stable`), which
takes a while. The default `--zap-mode full` runs active attacks and takes
several minutes. `--zap-mode baseline` is quicker but only passive, so it will
not find SQL injection or XSS.

A finding seen by both tools shows `semgrep+zap` under `sources` and moves up
the priority list. ZAP's raw output is saved in `out\scan_<id>\zap.json`.

Stop the lab app with `Ctrl+C` when you are done.

## 6. Train the ML triage model (optional)

The `score` column is a second opinion from a machine-learning model: the
probability, from 0 to 1, that the flagged statement is vulnerable. It is
**advisory only**. It never changes a finding's priority, status or patch.

- **Dataset:** [DetectVul/Vudenc](https://huggingface.co/datasets/DetectVul/Vudenc),
  the VUDENC corpus. It holds Python functions taken from vulnerability-fixing
  commits on GitHub, covering SQL injection, XSS, command injection, XSRF,
  remote code execution, path disclosure and open redirect. Every statement is
  labelled: 0 if the fix did not change it, 1 to 7 if it did.
- **Model:** TF-IDF over code tokens (runs of 1 to 3 tokens), then logistic
  regression (scikit-learn).

### 6.1 Download the dataset (once)

This takes about 30 seconds and needs internet access.

```powershell
python -m framework.ml.download
```

```
downloading DetectVul/Vudenc @ 64202e5d4d4c ...
D:\VulnFix\data\train.csv: 123606 statements from 12671 functions, 4.6% labelled vulnerable
D:\VulnFix\data\test.csv: 29759 statements from 3168 functions, 4.8% labelled vulnerable
next:  python -m framework.ml.train
```

**Train 80% / test 20%.** The dataset comes already split **by function**:
12,671 functions (80%) for training and 3,168 (20%) for testing. VulnFix keeps
that split, so no function has statements on both sides. The download is
pinned to one revision of the dataset, so every run trains on the same data.

### 6.2 Train and test the model

This takes about 15 seconds.

```powershell
python -m framework.ml.train
```

```
choosing a threshold: fit on 41522 statements, validate on 9959 ...
training on 51585 statements ...
dataset    DetectVul/Vudenc @ 64202e5d4d4c: 51585 training statements (6.1% vulnerable)
threshold  0.611 (best F1 on validation)

test, unseen statements only (n=6117)
  accuracy   0.914   (always 'safe' would score 0.927)
  precision  0.412
  recall     0.410
  F1         0.411
  ROC-AUC    0.789

  confusion matrix
                       predicted safe  predicted vulnerable
  actual safe                    5405               263
  actual vulnerable               265               184

test, all statements (n=29759; includes statements seen in training)
  accuracy   0.917   (always 'safe' would score 0.952)
  precision  0.337
  recall     0.766
  F1         0.468
  ROC-AUC    0.908

  confusion matrix
                       predicted safe  predicted vulnerable
  actual safe                   26200              2138
  actual vulnerable               333              1088

recall by vulnerability class (unseen test statements)
  class 1: 0.132 of 38
  class 2: 0.295 of 61
  class 3: 0.000 of 5
  class 4: 0.558 of 274
  class 5: 0.086 of 35
  class 6: 0.087 of 23
  class 7: 0.231 of 13
saved D:\VulnFix\models\triage.joblib and D:\VulnFix\models\metrics.json
```

The results are saved in `models\metrics.json` and appear in every report
(section 3.9). How to read them:

- **Headline = unseen statements.** 79% of test statements (`return result`,
  `import os`, ...) also appear word for word in the training data. Scoring
  those measures memory, not skill, so the first block counts only the 6,117
  test statements the model never saw. The second block, the whole test set,
  is shown for comparison and flatters the model.
- **Accuracy alone is misleading.** Only about 5% of statements are vulnerable,
  so a model that always answers "safe" scores 0.927 on unseen statements,
  higher than this model's 0.914. Read the confusion matrix instead: of 449
  vulnerable unseen statements the model finds 184 (recall 0.41), and 184 of
  its 447 alarms are right (precision 0.41).
- **Threshold.** A score of 0.611 or more counts as "vulnerable". It is the
  cut-off with the best F1 on a validation set: 20% of the *training* functions,
  held out while choosing it. Nothing is tuned on the test set.
- **Training data.** Exact duplicate statements are dropped before training,
  leaving 51,585 of the 123,606, which is why 6.1% of them are vulnerable.
- **Limits of the dataset.** It records no project or repository, so the split
  is by function, not by project; one project's functions can be on both sides.
  Its labels are noisy: a fix commit also changes harmless lines, and all of
  them are labelled vulnerable. The labels 1 to 7 are VUDENC's vulnerability
  classes, but the dataset does not say which number is which, so the model
  learns only "vulnerable or not" (label above 0).

### 6.3 See the scores

Scores are computed when you scan, so scan the lab app again after training,
then list that scan. Use the scan ID that `scan` prints. If you applied the
fixes in section 4, first restore the vulnerable app with
`git checkout -- lab_app\app.py`.

```powershell
python -m framework.cli scan --project lab_app --authorised-by "Your Name"
python -m framework.cli list --scan 2
```

```
id  pri  pattern  cwe      severity  location   url  sources  score  status
--  ---  -------  -------  --------  ---------  ---  -------  -----  ------
4   2    sqli     CWE-89   high      app.py:26  -    semgrep  0.95   new
5   2    xss      CWE-79   high      app.py:37  -    semgrep  0.25   new
6   4    debug    CWE-489  medium    app.py:42  -    semgrep  0.60   new
```

The model is confident about the SQL injection (0.95), but it misses the XSS
(0.25 is below the 0.611 threshold). Debug mode is not one of the VUDENC
classes, so its 0.60 means nothing. This is why the score is only advisory.

The model scores the whole statement that contains the flagged line, because
that is what it learned from. For the SQL injection, line 26 on its own is
`rows = con.execute(` and scores 0.43; the full statement, with the f-string
query, scores 0.95.

To turn the score off, delete `models\triage.joblib`.

## 7. Run the tests

```powershell
python -m pytest                        # all tests, about 30 s (runs Semgrep)
python -m pytest -m "not integration"   # without the Semgrep runs, about 15 s
```

The tests use their own temporary copies of the lab app and database. They
never touch `vulnfix.db`, `out\`, `lab_app\`, `data\` or `models\`. The ML tests
train on a tiny built-in dataset, so they need no download.

## 8. Starting over

All results are stored in `vulnfix.db`. Delete it to start again from scan 1:

```powershell
Remove-Item vulnfix.db
```

Files in `out\` are overwritten as IDs are reused.

The ML dataset is in `data\` and the trained model in `models\` (section 6).
They are not affected by deleting `vulnfix.db`. Delete `models\` to go back to
scans without a score:

```powershell
Remove-Item -Recurse models
```

## 9. Command reference

| Command | What it does |
|---------|--------------|
| `scan --project DIR --authorised-by NAME [--target URL] [--zap-mode full\|baseline]` | Runs Semgrep (and ZAP if `--target` is given) and merges findings for the same vulnerability. Stores them with a snapshot hash of the project. Findings that were in the previous scan of the same folder but are missing now become `resolved`. |
| `list --scan N` | Shows a scan's findings, most urgent first. |
| `propose --finding N` | Runs the pattern's fix template, stores the diff and its hash, and writes `out\patch_<id>.diff`. |
| `approve --patch N --approver NAME` | Shows the exact diff, asks y/n and a reason, and records the decision with both hashes. |
| `validate --patch N` | Tests an approved patch on a disposable copy (see 3.6). |
| `evaluate --scan N` | Compares a scan with the project's `labels.csv` and prints accuracy, precision, recall, F1 and a confusion matrix for each tool (see 3.8). |
| `report --scan N --out FILE` | Writes the report as HTML, Markdown (`.md`) or Excel (`.xlsx`), chosen by the extension of `FILE` (see 3.9). |

The commands above are run as `python -m framework.cli <command>`. The ML
model has two commands of its own (section 6):

| Command | What it does |
|---------|--------------|
| `python -m framework.ml.download` | Downloads the dataset to `data\train.csv` and `data\test.csv`. |
| `python -m framework.ml.train [--data DIR] [--models DIR]` | Trains the model, prints its test results and confusion matrices, and saves `models\triage.joblib` and `models\metrics.json`. |

A finding's status only moves along these steps:

```
new -> patch_proposed -> approved -> validated
             |                 '---> validation_failed -> patch_proposed (propose again)
             '---> rejected
any status -> resolved   (when a later scan no longer reports it)
```

## 10. Troubleshooting

| Message | What to do |
|---------|------------|
| `semgrep not found` | Activate `.venv` and run `pip install -r requirements.txt`. |
| `project ... changed since scan N` / `... since the approval` | You edited the project after scanning or approving. Run `scan` again and use the new IDs. |
| `the sqli template declined: ...` | The code is not the exact shape the template fixes. Fix it by hand. |
| `patch N already has a decision` | Each patch is decided once. A rejected finding stays rejected until a new scan. |
| `finding N is 'validated'; a patch can only be proposed for ...` | Nothing more to do for that finding; apply its patch (section 4). |
| `no findings for scan N` / `no patch N` | Wrong ID. Run `list` to see the current IDs, or start over (section 8). |
| `docker not found` or `failed to connect to the docker API` | Start Docker Desktop (needed only with `--target`). |
| ZAP finds nothing | Check that the lab app is running (section 5, step 2) and that you used `--zap-mode full`. |
| `... its project has no labels.csv ...` | `evaluate` needs a `labels.csv` in the scanned project listing its real vulnerabilities. Only the lab app has one. |
| `...\data\train.csv not found: run python -m framework.ml.download` | Download the dataset before training (section 6.1). |
| A warning about `HF_TOKEN` during the download | Harmless. The dataset is public; no Hugging Face account is needed. |
| `missing packages: pip install -r requirements.txt` | Activate `.venv` and run that command. |
| The `score` column shows `-` | No trained model yet (section 6). Scores are computed when you scan, so scan again after training. |
| `semgrep.exe`, `pip.exe` or `pytest.exe` exits with no message, after the project folder was moved or renamed | A virtual environment cannot be moved: its launchers keep the old path. Delete `.venv` and repeat step 2. |
| `Activate.ps1 cannot be loaded` | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`. |

**macOS / Linux:** activate with `source .venv/bin/activate` and use `/` in
paths. The ZAP target `host.docker.internal` works with Docker Desktop. On
Linux with plain Docker Engine it does not resolve without extra setup.

## 11. Project layout

```
framework/            the tool
  cli.py              command line (python -m framework.cli)
  adapters/           run Semgrep and ZAP
  normaliser.py       one Finding shape for both tools
  correlate.py        merge duplicates, fingerprint, priority
  patches/            fix templates: sqli.py, xss.py, debug.py
  approval.py         hashes and the approval gate
  validate.py         validation on a disposable copy (+ probe.py, the attack checks)
  evaluate.py         detection accuracy against labels.csv (confusion matrix per tool)
  report.py           HTML / Markdown report
  report_xlsx.py      Excel (.xlsx) report
  db.py, lifecycle.py SQLite store and allowed status changes
  ml/                 triage model: download.py, train.py, predict.py
rules/                Semgrep rules, one per pattern
lab_app/              deliberately vulnerable Flask app, its tests, labels.csv (ground truth)
tests/                tests for the framework
docker/               image for validating in a container (not used yet)
data/, models/        ML dataset and trained model, created in section 6 (not committed)
vulnfix.db, out/      created when you run the tool (not committed)
```

## 12. Status

Steps 2-12 and Step 14 are implemented and tested end to end on the lab app
with Semgrep (90 tests).

- **Detection accuracy:** `evaluate` compares a scan with `labels.csv`. On the
  lab app, Semgrep finds all 3 known vulnerabilities with no false positives
  (section 3.8).
- **ML triage (Step 14):** done (section 6). On test statements it never saw,
  the model reaches F1 0.41 and accuracy 0.914, below the 0.927 of always
  answering "safe". Its score is advisory only.
- **Reports:** HTML, Markdown and Excel (section 3.9).
- **ZAP:** the adapter is implemented, but only its report parsing has been
  tested; a live ZAP scan has not been run yet. Until it is, the DAST rows of
  `evaluate` and the report read `not run`.

## Safety

Scan only applications you wrote or have written permission to test. The lab app
is deliberately vulnerable: run it on 127.0.0.1 only, never on public Wi-Fi.
