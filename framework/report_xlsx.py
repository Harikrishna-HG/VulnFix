"""Excel workbook report (.xlsx) for one scan.

The same evidence as the HTML report, one sheet per topic so a reviewer can
sort and filter it:

    Summary             who authorised the scan, when, tool versions, counts
    Findings            every finding, most urgent first, with its ML score
    Patches             each diff, the developer's decision, the validation
                        result and the developer's next step
    Validation logs     the full log of each validation run
    Detection accuracy  SAST, DAST and both combined against labels.csv
    ML model            the triage model's test results and confusion matrix
    Limitations

report.report() calls write() when --out ends in .xlsx.

Every value is written as a literal, never as a formula: diffs and ZAP URLs
carry attacker input, and openpyxl would store a string starting with "=" as
a formula (formula injection).
"""
from __future__ import annotations

import collections
import json
import pathlib
import re

from openpyxl import Workbook
from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

from framework.report import LIMITATIONS

MAX_CELL = 32767                      # Excel's limit on characters in one cell
TRUNCATED = "\n... [truncated: the HTML report has the full text]"
MAX_WIDTH = 70                        # widest column sized from its content
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

# Dark text on light fills, the same colours as the HTML report.
BOLD = Font(bold=True)
TITLE = Font(bold=True, size=14)
MONO = Font(name="Consolas")
HEAD = PatternFill("solid", fgColor="EEF0F3")
GOOD = PatternFill("solid", fgColor="DCF3E2")
BAD = PatternFill("solid", fgColor="FBE4E4")
_EDGE = Side(style="thin", color="8A8A8A")
BOX = Border(left=_EDGE, right=_EDGE, top=_EDGE, bottom=_EDGE)
TOP = Alignment(vertical="top")
WRAP = Alignment(vertical="top", wrap_text=True)

STATUS_ORDER = ["new", "patch_proposed", "approved", "validated",
                "validation_failed", "rejected", "resolved"]
TOOL_NAMES = {"semgrep": "SAST (Semgrep)", "zap": "DAST (ZAP)", "combined": "Combined"}

FINDING_COLUMNS = ["ID", "Priority", "Pattern", "CWE", "Severity", "Location",
                   "URL", "Param", "Sources", "ML score", "Status"]
PATCH_COLUMNS = ["Patch", "Finding", "Pattern", "CWE", "Location", "Proposed at",
                 "Patch hash", "Decision", "Approver", "Decided at", "Reason",
                 "Approved patch hash", "Approved snapshot hash", "Validation ID",
                 "Targeted test", "Regression tests", "Rescan clean",
                 "Original untouched", "Seconds", "Finding status",
                 "Developer next step", "Diff"]


# --- values ---------------------------------------------------------------------

def _value(value):
    """A cell value: numbers stay numbers, text is cleaned and capped."""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if value is None or isinstance(value, (int, float)):
        return value
    text = ANSI.sub("", str(value)).replace("\r\n", "\n")
    text = ILLEGAL_CHARACTERS_RE.sub("", text)   # control characters break the file
    if len(text) > MAX_CELL:
        text = text[:MAX_CELL - len(TRUNCATED)] + TRUNCATED
    return text


def _metric(value):
    return "-" if value is None else value


def _check(value) -> str:
    return {1: "pass", 0: "fail"}.get(value, "not run")


def _yes_no(value) -> str:
    return {1: "yes", 0: "no"}.get(value, "unknown")


def _location(f: dict) -> str | None:
    if f.get("file"):
        return f"{f['file']}:{f['line']}" if f.get("line") else f["file"]
    return None


def _passed(v: dict) -> bool:
    return all(v.get(k) == 1 for k in
               ("targeted_pass", "regression_pass", "rescan_clean", "original_untouched"))


# --- one worksheet, written top to bottom ----------------------------------------

class _Sheet:
    def __init__(self, ws):
        self.ws = ws
        self.row = 1
        self.widths: dict[int, int] = {}      # column -> widest content seen
        self.fixed: dict[int, int] = {}       # column -> width set by a table

    def put(self, row: int, col: int, value, *, font=None, fill=None, wrap=False,
            box=False, sized=True):
        cell = self.ws.cell(row=row, column=col)
        cell.value = _value(value)
        if isinstance(cell.value, str):
            cell.data_type = "s"              # literal text, never a formula
        elif isinstance(cell.value, float):
            cell.number_format = "0.00"
        cell.alignment = WRAP if wrap else TOP
        if font:
            cell.font = font
        if fill:
            cell.fill = fill
        if box:
            cell.border = BOX
        if sized and not wrap and cell.value is not None:
            longest = max(len(line) for line in str(cell.value).split("\n"))
            self.widths[col] = max(self.widths.get(col, 0), min(longest, MAX_WIDTH))
        return cell

    def title(self, text: str) -> None:
        self.put(self.row, 1, text, font=TITLE, sized=False)
        self.row += 2

    def heading(self, text: str) -> None:
        self.put(self.row, 1, text, font=BOLD, sized=False)
        self.row += 1

    def note(self, text: str) -> None:
        self.put(self.row, 1, text, sized=False)
        self.row += 1

    def blank(self) -> None:
        self.row += 1

    def pairs(self, pairs) -> None:
        for key, value in pairs:
            self.put(self.row, 1, key, font=BOLD)
            self.put(self.row, 2, value)
            self.row += 1
        self.row += 1

    def table(self, headers, rows, *, wrap: dict[int, int] | None = None,
              mono=(), filters=False, freeze=False) -> None:
        """A boxed table. `wrap` maps 0-based column -> fixed width."""
        wrap = wrap or {}
        top = self.row
        for c, header in enumerate(headers, 1):
            self.put(top, c, header, font=BOLD, fill=HEAD, box=True)
        for r, values in enumerate(rows, top + 1):
            for c, value in enumerate(values, 1):
                self.put(r, c, value, wrap=(c - 1) in wrap, box=True,
                         font=MONO if (c - 1) in mono else None)
        for c, width in wrap.items():
            self.fixed[c + 1] = width
        last = top + len(rows)
        if filters and rows:
            self.ws.auto_filter.ref = f"A{top}:{get_column_letter(len(headers))}{last}"
        if freeze:
            self.ws.freeze_panes = f"A{top + 1}"
        self.row = last + 2

    def matrix(self, title: str, cm, negative="not vulnerable", positive="vulnerable") -> None:
        """A 2x2 confusion matrix [[tn, fp], [fn, tp]]: rows actual, columns predicted."""
        (tn, fp), (fn, tp) = cm
        r = self.row
        self.put(r, 1, title, font=BOLD, fill=HEAD, box=True)
        self.put(r, 2, f"Predicted: {negative}", font=BOLD, fill=HEAD, box=True)
        self.put(r, 3, f"Predicted: {positive}", font=BOLD, fill=HEAD, box=True)
        for i, (label, cells) in enumerate([(negative, (tn, fp)), (positive, (fn, tp))], 1):
            self.put(r + i, 1, f"Actual: {label}", font=BOLD, box=True)
            for j, count in enumerate(cells):
                correct = (i - 1) == j                # the diagonal: TN and TP
                self.put(r + i, 2 + j, count, box=True, fill=GOOD if correct else BAD)
        self.row = r + 4

    def finish(self) -> None:
        for col, width in self.widths.items():
            self.ws.column_dimensions[get_column_letter(col)].width = width + 2
        for col, width in self.fixed.items():
            self.ws.column_dimensions[get_column_letter(col)].width = width


# --- sheets -------------------------------------------------------------------------

def _summary(sh: _Sheet, d: dict) -> None:
    s = d["scan"]
    sh.title(f"VulnFix report: scan {s['id']} of {s['project_name']}")
    tools = [(TOOL_NAMES.get(k, k), v) for k, v in d["tools"].items()] or [("Tools", "not recorded")]
    sh.pairs([
        ("Project", s["project_name"]),
        ("Project path", s["project_path"]),
        ("Authorised by", s["authorised_by"]),
        ("Authorised at", s["authorised_at"]),
        ("Scan started", s["started_at"]),
        ("Snapshot hash", s["snapshot_hash"]),
        *tools,
        ("Report generated", d["generated"]),
    ])

    findings = d["findings"]
    sh.heading("Findings")
    status = collections.Counter(f["status"] for f in findings)
    order = STATUS_ORDER + sorted(set(status) - set(STATUS_ORDER))
    sources = collections.Counter(f["sources"] for f in findings)
    patterns = collections.Counter(f["pattern"] for f in findings)
    sh.pairs([("Total", len(findings))]
             + [(f"Status: {k}", status[k]) for k in order if status[k]]
             + [(f"Found by: {k}", n) for k, n in sorted(sources.items())]
             + [(f"Pattern: {k}", n) for k, n in sorted(patterns.items())])

    headline = []
    ev = d.get("evaluation")
    if ev:
        for key in ("semgrep", "zap", "combined"):
            m = ev["tools"].get(key)
            if m:
                headline.append((f"{TOOL_NAMES[key]} accuracy vs labels.csv", _metric(m["accuracy"])))
                headline.append((f"{TOOL_NAMES[key]} recall vs labels.csv", _metric(m["recall"])))
    ml = d.get("ml")
    if ml:
        test = ml.get("test", {})
        headline.append(("ML model accuracy (unseen test statements)", _metric(test.get("accuracy"))))
        headline.append(("ML model F1 (unseen test statements)", _metric(test.get("f1"))))
    if headline:
        sh.heading("Results")
        sh.pairs(headline)
    sh.note("Other sheets: Findings, Patches, Validation logs, Detection accuracy, "
            "ML model, Limitations.")


def _findings(sh: _Sheet, d: dict) -> None:
    sh.title(f"Findings of scan {d['scan']['id']}, most urgent first (priority 1 = fix first)")
    if not d["findings"]:
        sh.note("No findings in scope.")
        return
    sh.table(FINDING_COLUMNS, [
        [f["id"], f["priority"], f["pattern"], f["cwe"], f["severity"], _location(f),
         f["url"], f["param"], f["sources"], f["ml_score"], f["status"]]
        for f in d["findings"]], filters=True, freeze=True)


def _next_step(p: dict, latest: dict[int, int]) -> str:
    """What the developer does next with this patch."""
    f = p["finding"]
    if f["status"] == "resolved":
        return "none: a later scan no longer reports this finding"
    if latest[f["id"]] != p["id"]:
        return f"none: superseded by patch {latest[f['id']]}"
    a = p["approvals"][-1] if p["approvals"] else None
    if a is None:
        return f'decide: python -m framework.cli approve --patch {p["id"]} --approver "<name>"'
    if a["decision"] != "approved":
        return "rejected: fix by hand"
    v = a["validations"][-1] if a["validations"] else None
    if v is None:
        return f"validate: python -m framework.cli validate --patch {p['id']}"
    if _passed(v):
        return f"apply out/patch_{p['id']}.diff to the project (git apply), then scan again"
    return "validation failed: propose a new patch or fix by hand"


def _patches(sh: _Sheet, d: dict) -> None:
    sh.title("Patches, the developer's decisions and validations")
    if not d["patches"]:
        sh.note("No patches proposed for this scan.")
        return
    latest = {}
    for p in d["patches"]:
        latest[p["finding"]["id"]] = max(latest.get(p["finding"]["id"], 0), p["id"])
    rows = []
    for p in d["patches"]:
        f = p["finding"]
        base = [p["id"], f["id"], f["pattern"], f["cwe"], _location(f), p["created_at"],
                p["patch_hash"]]
        step = _next_step(p, latest)
        decisions = p["approvals"] or [None]
        for a in decisions:
            decision = ([a["decision"], a["approver"], a["decided_at"], a["reason"],
                         a["patch_hash"], a["snapshot_hash"]] if a
                        else ["awaiting decision", None, None, None, None, None])
            for v in (a["validations"] if a else []) or [None]:
                check = ([v["id"], _check(v["targeted_pass"]), _check(v["regression_pass"]),
                          _check(v["rescan_clean"]), _yes_no(v["original_untouched"]),
                          v["seconds"]] if v else [None, "not run", "not run", "not run", None, None])
                rows.append(base + decision + check + [f["status"], step, p["diff"]])
    sh.table(PATCH_COLUMNS, rows, wrap={len(PATCH_COLUMNS) - 1: 90},
             mono={len(PATCH_COLUMNS) - 1}, filters=True, freeze=True)


def _logs(sh: _Sheet, d: dict) -> None:
    sh.title("Validation logs")
    rows = [[p["id"], v["id"], "pass" if _passed(v) else "fail", v["log"]]
            for p in d["patches"] for a in p["approvals"] for v in a["validations"]]
    if not rows:
        sh.note("No patch has been validated yet.")
        return
    sh.table(["Patch", "Validation ID", "Result", "Log"], rows, wrap={3: 120}, mono={3})


def _evaluation(sh: _Sheet, d: dict) -> None:
    sh.title("Detection accuracy: SAST and DAST against the ground truth")
    ev = d.get("evaluation")
    if not ev:
        sh.note("The project has no labels.csv, so detection accuracy is not measured.")
        return
    sh.pairs([
        ("Ground truth", ev["labels_file"]),
        ("Unit", "one cell = pattern + file + handler function"),
        ("Cells", ev["cells"]),
        ("Labelled vulnerable", ev["positives"]),
    ])
    rows = []
    for key in ("semgrep", "zap", "combined"):
        m = ev["tools"].get(key)
        if m is None:
            rows.append([TOOL_NAMES[key], "not run in this scan"] + [None] * 7)
        else:
            rows.append([TOOL_NAMES[key], m["tp"], m["fp"], m["fn"], m["tn"],
                         _metric(m["accuracy"]), _metric(m["precision"]),
                         _metric(m["recall"]), _metric(m["f1"])])
    sh.table(["Tool", "TP", "FP", "FN", "TN", "Accuracy", "Precision", "Recall", "F1"], rows)

    sh.heading("Confusion matrices (rows: actual, columns: predicted)")
    sh.blank()
    for key in ("semgrep", "zap", "combined"):
        m = ev["tools"].get(key)
        if m is not None:
            sh.matrix(TOOL_NAMES[key], [[m["tn"], m["fp"]], [m["fn"], m["tp"]]])

    sh.heading("Ground truth: was each labelled vulnerability found?")
    sh.table(["Pattern", "CWE", "File", "Line", "Route", "Note", "Found by Semgrep",
              "Found by ZAP", "Finding"],
             [[r["pattern"], r["cwe"], r["file"], r["line"], r["route"], r["note"],
               r["semgrep"], "not run" if r["zap"] is None else r["zap"], r["finding"]]
              for r in ev["labels"]])
    sh.heading("False positives: findings not in labels.csv")
    if ev["false_positives"]:
        sh.table(["Finding", "Pattern", "File", "Line", "URL", "Sources"],
                 [[r["finding"], r["pattern"], r["file"], r["line"], r["url"], r["sources"]]
                  for r in ev["false_positives"]])
    else:
        sh.note("None.")


def _ml(sh: _Sheet, d: dict) -> None:
    sh.title("ML triage model")
    ml = d.get("ml")
    if not ml:
        sh.note("No triage model is trained, so findings have no ML score.")
        sh.note("Train one with:  python -m framework.ml.download  then  python -m framework.ml.train")
        return
    sh.note("The score is advisory: it is shown next to a finding and never decides anything.")
    sh.blank()
    ds, model = ml.get("dataset", {}), ml.get("model", {})
    test, test_all = ml.get("test", {}), ml.get("test_all", {})

    rate = ds.get("train_positive_rate")
    sh.heading("Dataset")
    sh.pairs([
        ("Name", ds.get("name")),
        ("Revision", ds.get("revision")),
        ("Training statements", ds.get("train_statements")),
        *([("Training functions", ds["train_functions"])] if "train_functions" in ds else []),
        ("Test statements", ds.get("test_statements")),
        ("Test statements not seen in training", ds.get("unseen_test_statements")),
        ("Vulnerable share of training statements",
         None if rate is None else f"{rate:.1%}"),
    ])
    sh.heading("Model")
    sh.pairs([
        ("Kind", model.get("kind")),
        ("Parameters", json.dumps(model.get("params", {}), sort_keys=True)),
        ("scikit-learn", model.get("sklearn")),
        ("Trained at", model.get("trained_at")),
        ("Decision threshold", model.get("threshold")),
    ])

    sh.heading("Results on the test set")
    metrics = [("Accuracy", "accuracy"), ("Precision", "precision"), ("Recall", "recall"),
               ("F1", "f1"), ("ROC AUC", "roc_auc"), ("Average precision", "average_precision"),
               ("Majority-class baseline accuracy", "majority_baseline_accuracy"),
               ("Statements", "support"), ("Vulnerable statements", "positives")]
    sh.table(["Metric", "Unseen test statements (headline)", "All test statements (inflated)"],
             [[label, _metric(test.get(key)), _metric(test_all.get(key))]
              for label, key in metrics])
    total, unseen = ds.get("test_statements"), ds.get("unseen_test_statements")
    if total and unseen is not None:
        seen = total - unseen
        sh.note(f"{seen} of {total} test statements ({seen / total:.0%}) also occur in the "
                "training data, so the scores on all test statements are inflated. "
                "The headline is the unseen column.")
    else:
        sh.note("Scores on all test statements include statements also seen in training, "
                "so they are inflated. The headline is the unseen column.")
    sh.note("Positive = vulnerable. With few vulnerable statements, compare accuracy with "
            "the majority-class baseline.")
    sh.blank()

    sh.heading("Confusion matrices (rows: actual, columns: predicted)")
    sh.blank()
    if test.get("confusion_matrix"):
        sh.matrix("Unseen test statements", test["confusion_matrix"])
    if test_all.get("confusion_matrix"):
        sh.matrix("All test statements", test_all["confusion_matrix"])

    by_class = ml.get("by_class") or {}
    if by_class:
        sh.heading("Recall by vulnerability class (unseen test statements)")
        sh.table(["Class", "Vulnerable statements", "Recall"],
                 [[f"class {k}", v.get("support"), _metric(v.get("recall"))]
                  for k, v in sorted(by_class.items(), key=lambda kv: int(kv[0]))])
        sh.note("Class ids are as given by the dataset, which does not document their names.")
        sh.blank()

    if ml.get("notes"):
        sh.heading("Notes from training")
        for n in ml["notes"]:
            sh.note(f"- {n}")


def _limitations(sh: _Sheet, d: dict) -> None:
    sh.title("Limitations")
    sh.table(["#", "Limitation"], [[i, text] for i, text in enumerate(LIMITATIONS, 1)],
             wrap={1: 120})


SHEETS = [("Summary", _summary), ("Findings", _findings), ("Patches", _patches),
          ("Validation logs", _logs), ("Detection accuracy", _evaluation),
          ("ML model", _ml), ("Limitations", _limitations)]


def write(data: dict, path: pathlib.Path) -> None:
    """Write the report for one scan (report._collect's `data`) as an .xlsx file."""
    wb = Workbook()
    wb.remove(wb.active)
    for name, build in SHEETS:
        sh = _Sheet(wb.create_sheet(name))
        build(sh, data)
        sh.finish()
    s = data["scan"]
    wb.properties.title = _value(f"VulnFix report: scan {s['id']} of {s['project_name']}")
    wb.properties.creator = "VulnFix"
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    wb.save(path)
