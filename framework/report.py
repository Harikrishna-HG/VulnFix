"""Traceable report (build-guide Step 11).

Reads everything from SQLite and writes one Markdown or HTML file per scan.
Make the HTML meet WCAG 2.2 AA: real headings, table header cells, a lang
attribute, dark text on a light background.

Every value from the database is escaped: diffs and URLs contain attack
payloads, and the report must not become an XSS vector itself.
"""
from __future__ import annotations

import datetime
import html
import json
import pathlib
import re

from framework import db, evaluate

LIMITATIONS = [
    "Scope is fixed: three patterns (SQL injection CWE-89, reflected XSS CWE-79, "
    "Flask debug mode CWE-489) in Python/Flask only. Anything else is out of scope, "
    "not absent.",
    "Correlation (risk R3) relies on Flask's decorator route style: @app.route / "
    "@app.get / ... with a literal path. Blueprint url_prefix, add_url_rule and "
    "class-based views are not mapped, so a ZAP finding on such a route stays "
    "separate from its Semgrep finding.",
    "A finding is identified by pattern + file + handler function. Two findings of "
    "the same pattern in one handler are merged; after the first is fixed the rescan "
    "still reports the second, and validation fails rather than hiding it.",
    "Patch templates fix only the exact code shapes they know; any other shape is "
    "declined and must be fixed by hand.",
    "Validation runs on a disposable copy; the tool never writes to the original "
    "project. The developer applies the approved diff, and a finding becomes "
    "'resolved' only when a later scan no longer reports it.",
    "Targeted tests show that specific payloads stop working (SQLi: lone quote and "
    "' OR '1'='1; XSS: a reflected <script> tag; debug: the __main__ block run with "
    "Flask.run stubbed). Passing them does not prove the code is free of other flaws.",
    "ZAP's baseline scan is passive and does not find SQLi or XSS; the full scan "
    "does. When ZAP was not run, findings are from Semgrep only.",
    "The ML triage score, when present, is advisory only and never decides "
    "anything in the pipeline. Its training labels (statements changed by "
    "vulnerability-fixing commits) are noisy and include no Flask debug-mode "
    "class, so its score on debug findings means little; see the ML section "
    "for its measured accuracy.",
    "Detection accuracy is measured against the project's labels.csv, a "
    "hand-written list of the vulnerabilities known to be present. It is only as "
    "good as that list, and it describes the unpatched code: once fixes are "
    "applied, the labels no longer hold.",
]

METRICS = pathlib.Path(__file__).resolve().parents[1] / "models" / "metrics.json"


def _collect(scan_id: int) -> dict:
    con = db.connect()
    try:
        scan = con.execute(
            "SELECT s.*, p.name AS project_name, p.path AS project_path,"
            " p.authorised_by, p.authorised_at"
            " FROM scans s JOIN projects p ON p.id = s.project_id WHERE s.id = ?",
            (scan_id,)).fetchone()
        if scan is None:
            raise SystemExit(f"no scan {scan_id}")
        findings = [dict(r) for r in con.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY priority, id", (scan_id,))]
        patches = []
        for f in findings:
            for p in con.execute("SELECT * FROM patches WHERE finding_id = ? ORDER BY id", (f["id"],)):
                p = dict(p)
                p["finding"] = f
                p["approvals"] = []
                for a in con.execute("SELECT * FROM approvals WHERE patch_id = ? ORDER BY id", (p["id"],)):
                    a = dict(a)
                    a["validations"] = [dict(v) for v in con.execute(
                        "SELECT * FROM validations WHERE approval_id = ? ORDER BY id", (a["id"],))]
                    p["approvals"].append(a)
                patches.append(p)
    finally:
        con.close()
    tools = json.loads(scan["tool_versions"] or "{}")
    return {
        "scan": dict(scan),
        "tools": tools,
        "findings": findings,
        "patches": patches,
        "generated": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        # None when the project has no labels.csv / no model has been trained.
        "evaluation": evaluate.evaluate(scan["project_path"], findings, tools),
        "ml": _ml_metrics(),
    }


def _ml_metrics() -> dict | None:
    try:
        return json.loads(METRICS.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _check(value) -> str:
    return {1: "pass", 0: "fail"}.get(value, "not run")


def _yes_no(value) -> str:
    return {1: "yes", 0: "no"}.get(value, "unknown")


def _location(f: dict) -> str:
    if f["file"]:
        return f"{f['file']}:{f['line']}" if f["line"] else f["file"]
    return "-"


def _score(f: dict) -> str:
    return "-" if f["ml_score"] is None else f"{f['ml_score']:.2f}"


FINDING_COLUMNS = ["ID", "Priority", "Pattern", "CWE", "Severity", "Location",
                   "URL", "Param", "Sources", "ML score", "Status"]


def _finding_cells(f: dict) -> list[str]:
    return [str(f["id"]), str(f["priority"]), f["pattern"], f["cwe"], f["severity"] or "-",
            _location(f), f["url"] or "-", f["param"] or "-", f["sources"], _score(f), f["status"]]


# Each table below is (caption, column headers, rows of strings); the first
# cell of a row names it. The HTML and Markdown reports and `cli evaluate`
# draw from these. (report_xlsx.py writes the same tables as real numbers.)

TOOL_NAMES = {"semgrep": "Semgrep (SAST)", "zap": "ZAP (DAST)", "combined": "Combined"}


def eval_tables(ev: dict) -> list[tuple[str, list[str], list[list[str]]]]:
    fmt = evaluate.fmt
    tools = []
    for tool, m in ev["tools"].items():
        if m is None:
            tools.append([TOOL_NAMES[tool], "not run"] + ["-"] * 7)
        else:
            tools.append([TOOL_NAMES[tool], str(m["tp"]), str(m["fp"]), str(m["fn"]), str(m["tn"]),
                          fmt(m["accuracy"]), fmt(m["precision"]), fmt(m["recall"]), fmt(m["f1"])])
    yes = {True: "found", False: "missed", None: "not run"}
    labels = [[f"{x['pattern']} ({x['cwe']})", f"{x['file']}:{x['line']}", x["route"] or "-",
               yes[x["semgrep"]], yes[x["zap"]], "-" if x["finding"] is None else str(x["finding"])]
              for x in ev["labels"]]
    tables = [
        (f"Detection per tool over {ev['cells']} cells (pattern x handler), "
         f"{ev['positives']} of them truly vulnerable",
         ["Tool", "TP", "FP", "FN", "TN", "Accuracy", "Precision", "Recall", "F1"], tools),
        ("Each known vulnerability (labels.csv)",
         ["Vulnerability", "Location", "Route", "Semgrep", "ZAP", "Finding"], labels),
    ]
    if ev["false_positives"]:
        tables.append(("Findings not in labels.csv (false positives)",
                       ["Finding", "Pattern", "Location", "URL", "Sources"],
                       [[str(f["finding"]), f["pattern"], _location(f), f["url"] or "-", f["sources"]]
                        for f in ev["false_positives"]]))
    return tables


def confusion_table(title: str, cm) -> tuple[str, list[str], list[list[str]]]:
    """A 2x2 confusion matrix, cm = [[tn, fp], [fn, tp]]: rows actual, columns predicted."""
    (tn, fp), (fn, tp) = cm
    return (title, ["", "Predicted safe", "Predicted vulnerable"],
            [["Actual safe", str(tn), str(fp)], ["Actual vulnerable", str(fn), str(tp)]])


ML_SETS = {"test": "Unseen test statements (headline)",
           "test_all": "All test statements (inflated: includes statements seen in training)"}


def ml_tables(ml: dict) -> list[tuple[str, list[str], list[list[str]]]]:
    fmt = evaluate.fmt
    rows = [[ML_SETS[k], str(t["support"]), str(t["positives"]), fmt(t["accuracy"]),
             fmt(t["majority_baseline_accuracy"]), fmt(t["precision"]), fmt(t["recall"]),
             fmt(t["f1"]), fmt(t["roc_auc"])]
            for k, t in ((k, ml[k]) for k in ML_SETS if k in ml)]
    tables = [("Test results",
               ["Test set", "Statements", "Vulnerable", "Accuracy", "Always-safe accuracy",
                "Precision", "Recall", "F1", "ROC-AUC"], rows)]
    tables += [confusion_table(f"Confusion matrix: {ML_SETS[k].split(' (')[0].lower()}",
                               ml[k]["confusion_matrix"]) for k in ML_SETS if k in ml]
    if ml.get("by_class"):
        tables.append(("Recall by vulnerability class, unseen test statements (the dataset "
                       "numbers its classes but does not name them)",
                       ["Class", "Statements", "Recall"],
                       [[f"class {c}", str(v["support"]), fmt(v["recall"])]
                        for c, v in ml["by_class"].items()]))
    return tables


def ml_facts(ml: dict) -> list[tuple[str, str]]:
    d, m = ml["dataset"], ml["model"]
    return [
        ("Dataset", f"{d['name']} (revision {d['revision'][:12]})"),
        ("Training statements", f"{d['train_statements']} ({d['train_positive_rate']:.1%} vulnerable)"),
        ("Model", f"{m['kind']}, scikit-learn {m['sklearn']}"),
        ("Decision threshold", f"{m['threshold']:.3f}"),
        ("Trained", m["trained_at"]),
    ]


# --- HTML ----------------------------------------------------------------------

CSS = """
:root { color-scheme: light; }
body { font-family: system-ui, -apple-system, "Segoe UI", sans-serif; color: #1b1b1b;
       background: #ffffff; line-height: 1.5; margin: 0; }
main { max-width: 72rem; margin: 0 auto; padding: 1.5rem; }
h1, h2, h3 { line-height: 1.25; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: 0.25rem 1rem; }
dt { font-weight: 600; }
dd { margin: 0; overflow-wrap: anywhere; }
.scroll { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; }
caption { text-align: left; font-weight: 600; padding-bottom: 0.5rem; }
th, td { border: 1px solid #8a8a8a; padding: 0.35rem 0.5rem; text-align: left; vertical-align: top; }
thead th { background: #eef0f3; }
code, pre { font-family: ui-monospace, Consolas, monospace; font-size: 0.9rem; }
.hash { overflow-wrap: anywhere; }
pre { background: #f6f8fa; border: 1px solid #8a8a8a; padding: 0.75rem; overflow-x: auto; }
pre .add { background: #dcf3e2; display: block; }
pre .del { background: #fbe4e4; display: block; }
pre .hunk { color: #3b4a5a; font-weight: 600; display: block; }
:focus-visible { outline: 3px solid #0b57d0; outline-offset: 2px; }
"""


def _e(value) -> str:
    return html.escape("" if value is None else str(value))


def _dl(pairs) -> str:
    rows = "".join(f"<dt>{_e(k)}</dt><dd>{v}</dd>" for k, v in pairs)
    return f"<dl>{rows}</dl>"


def _diff_html(diff: str, label: str) -> str:
    lines = []
    for line in diff.splitlines():
        cls = ("hunk" if line.startswith("@@") else
               "add" if line.startswith("+") and not line.startswith("+++") else
               "del" if line.startswith("-") and not line.startswith("---") else None)
        lines.append(f'<span class="{cls}">{_e(line)}</span>' if cls else _e(line))
    # Focusable + labelled so keyboard users can scroll a wide diff.
    return (f'<pre tabindex="0" role="region" aria-label="{_e(label)}"><code>'
            + "\n".join(lines) + "</code></pre>")


def _table_html(caption: str, headers: list[str], rows: list[list[str]]) -> str:
    head = "".join(f'<th scope="col">{_e(h)}</th>' for h in headers)
    body = "".join(f'<tr><th scope="row">{_e(r[0])}</th>'
                   + "".join(f"<td>{_e(c)}</td>" for c in r[1:]) + "</tr>" for r in rows)
    return (f'<div class="scroll"><table><caption>{_e(caption)}</caption>'
            f"<thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>")


def _html(d: dict) -> str:
    s = d["scan"]
    tools = ", ".join(f"{k} {v}" for k, v in d["tools"].items()) or "not recorded"
    parts = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>VulnFix report: scan {_e(s['id'])} of {_e(s['project_name'])}</title>",
        f"<style>{CSS}</style>",
        "</head>",
        "<body>",
        "<main>",
        f"<h1>VulnFix report: scan {_e(s['id'])} of {_e(s['project_name'])}</h1>",
        "<h2>Scan</h2>",
        _dl([
            ("Project", f"{_e(s['project_name'])} (<code>{_e(s['project_path'])}</code>)"),
            ("Authorised by", f"{_e(s['authorised_by'])} at {_e(s['authorised_at'])}"),
            ("Scan started", _e(s["started_at"])),
            ("Snapshot hash", f'<code class="hash">{_e(s["snapshot_hash"])}</code>'),
            ("Tool versions", _e(tools)),
            ("Report generated", _e(d["generated"])),
        ]),
        "<h2>Findings</h2>",
    ]
    if d["findings"]:
        head = "".join(f'<th scope="col">{_e(c)}</th>' for c in FINDING_COLUMNS)
        rows = []
        for f in d["findings"]:
            cells = _finding_cells(f)
            rows.append(f'<tr><th scope="row">{_e(cells[0])}</th>'
                        + "".join(f"<td>{_e(c)}</td>" for c in cells[1:]) + "</tr>")
        parts.append(
            '<div class="scroll"><table>'
            f"<caption>{len(d['findings'])} findings, most urgent first "
            "(priority 1 = fix first)</caption>"
            f"<thead><tr>{head}</tr></thead><tbody>{''.join(rows)}</tbody></table></div>")
    else:
        parts.append("<p>No findings in scope.</p>")

    parts.append("<h2>Patches, approvals and validations</h2>")
    if not d["patches"]:
        parts.append("<p>No patches proposed for this scan.</p>")
    for p in d["patches"]:
        f = p["finding"]
        parts.append(f"<h3>Patch {_e(p['id'])}: finding {_e(f['id'])} "
                     f"({_e(f['pattern'])}, {_e(f['cwe'])}) in {_e(_location(f))}</h3>")
        parts.append(_dl([
            ("Proposed", _e(p["created_at"])),
            ("Patch hash", f'<code class="hash">{_e(p["patch_hash"])}</code>'),
        ]))
        parts.append(_diff_html(p["diff"], f"Diff of patch {p['id']}"))
        if not p["approvals"]:
            parts.append("<p>Awaiting a decision.</p>")
        for a in p["approvals"]:
            parts.append(_dl([
                ("Decision", _e(a["decision"])),
                ("Approver", _e(a["approver"])),
                ("Decided at", _e(a["decided_at"])),
                ("Reason", _e(a["reason"] or "-")),
                ("Approved patch hash", f'<code class="hash">{_e(a["patch_hash"])}</code>'),
                ("Approved snapshot hash", f'<code class="hash">{_e(a["snapshot_hash"])}</code>'),
            ]))
            for v in a["validations"]:
                parts.append(_dl([
                    ("Targeted test", _e(_check(v["targeted_pass"]))),
                    ("Regression tests", _e(_check(v["regression_pass"]))),
                    ("Rescan clean", _e(_check(v["rescan_clean"]))),
                    ("Original untouched", _e(_yes_no(v["original_untouched"]))),
                    ("Time", f"{_e(v['seconds'])} s"),
                ]))
                parts.append(f'<pre tabindex="0" role="region" aria-label="Validation log of '
                             f'patch {_e(p["id"])}">{_e(v["log"])}</pre>')
    parts.append("<h2>Detection accuracy against ground truth</h2>")
    ev = d.get("evaluation")
    if ev is None:
        parts.append("<p>The project has no labels.csv, so detection accuracy was not measured.</p>")
    else:
        parts.append(f"<p>Findings compared with <code>{_e(ev['labels_file'])}</code>.</p>")
        parts += [_table_html(*t) for t in eval_tables(ev)]
    parts.append("<h2>ML triage model</h2>")
    ml = d.get("ml")
    if ml is None:
        parts.append("<p>No model trained (<code>models/metrics.json</code> not found); "
                     "the ML score column shows -.</p>")
    else:
        parts.append(_dl([(k, _e(v)) for k, v in ml_facts(ml)]))
        parts += [_table_html(*t) for t in ml_tables(ml)]
        parts.append("<ul>" + "".join(f"<li>{_e(x)}</li>" for x in ml.get("notes", [])) + "</ul>")
    parts.append("<h2>Limitations</h2>")
    parts.append("<ul>" + "".join(f"<li>{_e(x)}</li>" for x in LIMITATIONS) + "</ul>")
    parts += ["</main>", "</body>", "</html>", ""]
    return "\n".join(parts)


# --- Markdown -------------------------------------------------------------------

def _m(value) -> str:
    """Text outside code blocks: Markdown passes raw HTML through, so escape it."""
    return html.escape("" if value is None else str(value), quote=False)


def _md_cell(value) -> str:
    return _m(value).replace("|", "\\|").replace("\n", " ")


def _fence(text: str, lang: str) -> list[str]:
    """A code block whose fence is longer than any backtick run inside it."""
    longest = max((len(r) for r in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return [fence + lang, text.rstrip("\n"), fence]


def _markdown(d: dict) -> str:
    s = d["scan"]
    tools = ", ".join(f"{k} {v}" for k, v in d["tools"].items()) or "not recorded"
    out = [
        f"# VulnFix report: scan {s['id']} of {_m(s['project_name'])}", "",
        "## Scan", "",
        f"- **Project:** {_m(s['project_name'])} (path: {_m(s['project_path'])})",
        f"- **Authorised by:** {_m(s['authorised_by'])} at {_m(s['authorised_at'])}",
        f"- **Scan started:** {_m(s['started_at'])}",
        f"- **Snapshot hash:** `{s['snapshot_hash']}`",
        f"- **Tool versions:** {_m(tools)}",
        f"- **Report generated:** {d['generated']}", "",
        "## Findings", "",
    ]
    if d["findings"]:
        out.append("| " + " | ".join(FINDING_COLUMNS) + " |")
        out.append("|" + "---|" * len(FINDING_COLUMNS))
        for f in d["findings"]:
            out.append("| " + " | ".join(_md_cell(c) for c in _finding_cells(f)) + " |")
    else:
        out.append("No findings in scope.")
    out += ["", "## Patches, approvals and validations", ""]
    if not d["patches"]:
        out += ["No patches proposed for this scan.", ""]
    for p in d["patches"]:
        f = p["finding"]
        out += [f"### Patch {p['id']}: finding {f['id']} ({f['pattern']}, {f['cwe']}) "
                f"in {_m(_location(f))}", "",
                f"- **Proposed:** {_m(p['created_at'])}",
                f"- **Patch hash:** `{p['patch_hash']}`", ""]
        out += _fence(p["diff"], "diff") + [""]
        if not p["approvals"]:
            out += ["Awaiting a decision.", ""]
        for a in p["approvals"]:
            out += [f"- **Decision:** {_m(a['decision'])} by {_m(a['approver'])} "
                    f"at {_m(a['decided_at'])}",
                    f"- **Reason:** {_m(a['reason'] or '-')}",
                    f"- **Approved patch hash:** `{a['patch_hash']}`",
                    f"- **Approved snapshot hash:** `{a['snapshot_hash']}`", ""]
            for v in a["validations"]:
                out += [f"- **Validation:** targeted {_check(v['targeted_pass'])}, "
                        f"regression {_check(v['regression_pass'])}, "
                        f"rescan {_check(v['rescan_clean'])}, original untouched "
                        f"{_yes_no(v['original_untouched'])}, {v['seconds']} s", ""]
                out += _fence(v["log"] or "", "text") + [""]
    out += ["## Detection accuracy against ground truth", ""]
    ev = d.get("evaluation")
    if ev is None:
        out += ["The project has no labels.csv, so detection accuracy was not measured.", ""]
    else:
        out += [f"Findings compared with {_m(ev['labels_file'])}.", ""]
        for t in eval_tables(ev):
            out += _md_table(*t)
    out += ["## ML triage model", ""]
    ml = d.get("ml")
    if ml is None:
        out += ["No model trained (models/metrics.json not found); the ML score column shows -.", ""]
    else:
        out += [f"- **{k}:** {_m(v)}" for k, v in ml_facts(ml)] + [""]
        for t in ml_tables(ml):
            out += _md_table(*t)
        out += [f"- {_m(x)}" for x in ml.get("notes", [])] + [""]
    out += ["## Limitations", ""] + [f"- {_m(x)}" for x in LIMITATIONS] + [""]
    return "\n".join(out)


def _md_table(caption: str, headers: list[str], rows: list[list[str]]) -> list[str]:
    return ([f"**{_m(caption)}**", "",
             "| " + " | ".join(_md_cell(h) for h in headers) + " |",
             "|" + "---|" * len(headers)]
            + ["| " + " | ".join(_md_cell(c) for c in r) + " |" for r in rows] + [""])


def report(scan_id: int, out: str) -> None:
    """Write a report for one scan: HTML, Markdown if `out` ends in .md, or an
    Excel workbook if it ends in .xlsx.

    Includes project + who authorised it, scan date and tool versions, the
    findings table, each patch (diff, decision, approver, time, both hashes),
    each validation result, detection accuracy against labels.csv, the ML
    model's test results, and stated limitations.
    """
    data = _collect(scan_id)
    path = pathlib.Path(out)
    path.parent.mkdir(parents=True, exist_ok=True)
    if out.lower().endswith(".xlsx"):
        from framework.report_xlsx import write
        write(data, path)
    else:
        text = _markdown(data) if out.lower().endswith(".md") else _html(data)
        path.write_text(text, encoding="utf-8")
    print(f"wrote {path}")
