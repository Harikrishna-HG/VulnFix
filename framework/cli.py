"""Command-line interface: a thin layer over the framework.

    python -m framework.cli scan     --project lab_app --authorised-by "Your Name"
    python -m framework.cli list                      all scans
    python -m framework.cli list     --scan 1         findings, highest ML score first
    python -m framework.cli propose  --finding 1
    python -m framework.cli approve  --patch 1 --approver "Your Name"     (shows the
                                     diff, asks approve/reject and a reason)
    python -m framework.cli approve  --patch 1 --approver "Your Name" --decision reject
                                     --reason "breaks the API"
    python -m framework.cli validate --patch 1
    python -m framework.cli report   --scan 1 [--out out/report.xlsx]
    python -m framework.cli evaluate --scan 1         accuracy against labels.csv
    python -m framework.cli prototype --project lab_app --approver "Your Name" [--yes]
                                     the whole cycle in one run (a prototype demo)

Each command calls one framework function and prints what it returns. All
logic lives in the framework; this file only reads arguments and formats
output. Expected failures print "error: ..." and exit with status 1.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import config
from framework import VulnFixError, accuracy, approval, db, pipeline, report, setup_logging
from framework import validate as validation


def _table(headers: list[str], rows: list[list]) -> str:
    """Rows as an aligned plain-text table."""
    cells = [[("-" if v is None else str(v)) for v in row] for row in rows]
    widths = [max(len(x) for x in col) for col in zip(headers, *cells)]
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    return "\n".join([fmt.format(*headers), fmt.format(*("-" * w for w in widths))]
                     + [fmt.format(*row) for row in cells])


def _score(value: float | None) -> str:
    return "-" if value is None else f"{value:.2f}"


# --- commands ------------------------------------------------------------------------

def cmd_scan(args) -> None:
    """scan: stages 1-4 for one project folder."""
    r = pipeline.scan(args.project, args.authorised_by)
    print(f"scan {r['scan_id']}: {r['findings']} finding(s) in {r['project']} "
          f"({r['scored']} scored by the ML model)")
    if r["resolved"]:
        print(f"resolved since the previous scan: findings {', '.join(map(str, r['resolved']))}")
    print(f"next:  python -m framework.cli list --scan {r['scan_id']}")


def cmd_list(args) -> None:
    """list: all scans, or one scan's findings by ML score."""
    if args.scan is None:
        scans = pipeline.list_scans()
        if not scans:
            print("no scans yet:  python -m framework.cli scan --project lab_app "
                  '--authorised-by "Your Name"')
            return
        print(_table(["scan", "project", "started", "authorised by", "findings"],
                     [[s["id"], s["project_name"], s["started_at"], s["authorised_by"],
                       s["finding_count"]] for s in scans]))
        return
    findings = pipeline.list_findings(args.scan)
    if not findings:
        print(f"no findings in scan {args.scan}")
        return
    print(_table(["id", "ml_score", "priority", "pattern", "cwe", "location", "route", "status"],
                 [[f["id"], _score(f["ml_score"]), f["priority"], f["pattern"], f["cwe"],
                   f"{f['file']}:{f['line']}", f["url"], f["status"]] for f in findings]))
    print("\nsorted by ml_score (advisory); unscored findings follow, by rule-based priority")


def cmd_propose(args) -> None:
    """propose: a template patch for one finding, shown as a diff."""
    r = pipeline.propose(args.finding)
    print(r["diff"])
    print(f"patch {r['patch_id']} proposed for finding {r['finding_id']} "
          f"(hash {r['patch_hash'][:12]}), saved to {r['diff_file']}")
    print(f'next:  python -m framework.cli approve --patch {r["patch_id"]} --approver "<your name>"')


def _ask(prompt: str) -> str:
    try:
        return input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        raise VulnFixError("no decision recorded") from None


def cmd_approve(args) -> None:
    """approve: record the developer's decision on one exact patch."""
    decision, reason = args.decision, args.reason
    if decision is None:                     # interactive: show the exact patch first
        p = pipeline.patch_detail(args.patch)
        print(f"patch {args.patch} for finding {p['id']} ({p['pattern']}, {p['cwe']}) "
              f"in {p['project_name']}/{p['file']}:{p['line']}")
        print(f"patch hash {p['patch_hash']}\n")
        print(p["diff"])
        while decision is None:
            answer = _ask("Approve this exact patch? [y/n]: ").lower()
            decision = {"y": "approve", "yes": "approve", "n": "reject", "no": "reject"}.get(answer)
        if reason is None:
            reason = _ask("Reason" + (" (required): " if decision == "reject" else " (optional): "))
    r = approval.decide(args.patch, args.approver, decision, reason or "")
    print(f"patch {r['patch_id']} {r['decision']} by {r['approver']}")
    print(f"  patch hash    {r['patch_hash']}")
    print(f"  project hash  {r['snapshot_hash']}")
    if r["decision"] == "approved":
        print(f"next:  python -m framework.cli validate --patch {r['patch_id']}")


def cmd_validate(args) -> None:
    """validate: test an approved patch on a disposable copy."""
    r = validation.validate(args.patch)     # its log is printed as it runs (INFO)
    print()
    for key in ("targeted_pass", "regression_pass", "rescan_clean", "original_untouched"):
        print(f"{key:<20} {({1: 'yes', 0: 'NO'}).get(r[key], 'not run')}")
    print(f"{'seconds':<20} {r['seconds']}")
    print(f"finding {r['finding_id']} is now '{r['status']}'")


def cmd_report(args) -> None:
    """report: export one scan to XLSX."""
    path = report.export(args.scan, args.out)
    print(f"report written to {path}")


def cmd_evaluate(args) -> None:
    """evaluate: compare a scan with the project's labels.csv."""
    ev = accuracy.for_scan(args.scan)
    if ev is None:
        raise VulnFixError(f"scan {args.scan}: the project has no {accuracy.LABELS}, "
                           "so there is nothing to compare with")
    m = ev["metrics"]
    print(f"scan {args.scan} against {ev['labels_file']}: {ev['positives']} labelled, "
          f"{ev['cells']} cells (pattern x file x handler)")
    print(_table(["TP", "FP", "FN", "TN", "accuracy", "precision", "recall", "F1"],
                 [[m["tp"], m["fp"], m["fn"], m["tn"], m["accuracy"], m["precision"],
                   m["recall"], m["f1"]]]))
    print()
    print(_table(["pattern", "file", "line", "found", "finding"],
                 [[r["pattern"], r["file"], r["line"], "yes" if r["found"] else "MISSED",
                   r["finding"]] for r in ev["labels"]]))


def cmd_prototype(args) -> None:
    """prototype: scan -> propose -> approve -> validate -> report -> evaluate in one run.

    Nothing new happens here: every step is the same framework call the single
    commands make. Each diff is shown and the developer is asked to approve it,
    unless --yes pre-approves every proposed patch (a demo on a lab app). The
    project is never modified; patches are only tested on a disposable copy.
    """
    name = args.approver.strip()
    if not name:
        raise VulnFixError("an approver name is required")
    print(f"== 1-4 scan: {args.project}")
    scan = pipeline.scan(args.project, name)
    scan_id = scan["scan_id"]
    findings = pipeline.list_findings(scan_id)
    print(f"scan {scan_id}: {len(findings)} finding(s), {scan['scored']} scored by the ML model")
    if findings:
        print(_table(["id", "ml_score", "priority", "pattern", "cwe", "location", "route"],
                     [[f["id"], _score(f["ml_score"]), f["priority"], f["pattern"], f["cwe"],
                       f"{f['file']}:{f['line']}", f["url"]] for f in findings]))

    outcome = []                                   # one row per finding, for the summary
    for f in findings:
        row = {"finding": f["id"], "pattern": f["pattern"], "location": f"{f['file']}:{f['line']}",
               "patch": None, "decision": "-", "status": f["status"]}
        outcome.append(row)
        print(f"\n== 5 propose: finding {f['id']} ({f['pattern']}, {f['cwe']})")
        try:
            proposed = pipeline.propose(f["id"])
        except VulnFixError as exc:
            print(f"declined: {exc}")
            row["decision"] = "no patch"
            continue
        row["patch"] = proposed["patch_id"]
        print(proposed["diff"])
        print(f"patch {proposed['patch_id']} (hash {proposed['patch_hash'][:12]}), "
              f"saved to {proposed['diff_file']}")

        print(f"== 6 approve: patch {proposed['patch_id']}")
        decision, reason = ("approve", "approved in a prototype run") if args.yes else (None, None)
        while decision is None:
            answer = _ask("Approve this exact patch? [y/n]: ").lower()
            decision = {"y": "approve", "yes": "approve", "n": "reject", "no": "reject"}.get(answer)
        if reason is None:
            reason = _ask("Reason" + (" (required): " if decision == "reject" else " (optional): "))
        decided = approval.decide(proposed["patch_id"], name, decision, reason or "")
        row["decision"] = decided["decision"]
        print(f"patch {decided['patch_id']} {decided['decision']} by {decided['approver']} "
              f"(patch {decided['patch_hash'][:12]}, project {decided['snapshot_hash'][:12]})")
        if decided["decision"] != "approved":
            row["status"] = "rejected"
            continue

        print(f"== 7 validate: patch {proposed['patch_id']} on a disposable copy")
        v = validation.validate(proposed["patch_id"])
        for key in ("targeted_pass", "regression_pass", "rescan_clean", "original_untouched"):
            print(f"  {key:<20} {({1: 'yes', 0: 'NO'}).get(v[key], 'not run')}")
        print(f"  {'seconds':<20} {v['seconds']}")
        row["status"] = v["status"]

    print(f"\n== 8 report: scan {scan_id}")
    path = report.export(scan_id, args.out)
    print(f"report written to {path}")
    ev = accuracy.for_scan(scan_id)
    if ev is not None:
        m = ev["metrics"]
        print(f"accuracy against {ev['labels_file']}: TP {m['tp']}  FP {m['fp']}  FN {m['fn']}  "
              f"TN {m['tn']}  precision {m['precision']}  recall {m['recall']}  F1 {m['f1']}")

    print("\n== summary")
    print(_table(["finding", "pattern", "location", "patch", "decision", "status"],
                 [[r["finding"], r["pattern"], r["location"], r["patch"], r["decision"],
                   r["status"]] for r in outcome]))
    validated = [str(r["patch"]) for r in outcome if r["status"] == "validated"]
    if validated:
        print(f"\nthe project was not modified. To fix it, apply the validated diff(s) and rescan:")
        for patch in validated:
            print(f"  git apply --directory={args.project} {Path(config.OUT_DIR) / f'patch_{patch}.diff'}")
        print(f'  python -m framework.cli scan --project {args.project} --authorised-by "{name}"')


# --- argument parsing ------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    """The argparse parser for every sub-command."""
    p = argparse.ArgumentParser(prog="python -m framework.cli",
                                description="VulnFix: scan, propose, approve, validate, report")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan a project folder with Semgrep")
    s.add_argument("--project", required=True, help="the project folder, e.g. lab_app")
    s.add_argument("--authorised-by", required=True, help="who authorised this scan")
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser("list", help="list scans, or the findings of one scan")
    s.add_argument("--scan", type=int, help="show this scan's findings")
    s.set_defaults(func=cmd_list)

    s = sub.add_parser("propose", help="propose a template patch for a finding")
    s.add_argument("--finding", type=int, required=True)
    s.set_defaults(func=cmd_propose)

    s = sub.add_parser("approve", help="approve or reject a proposed patch")
    s.add_argument("--patch", type=int, required=True)
    s.add_argument("--approver", required=True, help="your name")
    s.add_argument("--decision", choices=["approve", "reject"],
                   help="omit to see the diff and be asked")
    s.add_argument("--reason", help="why (required when rejecting)")
    s.set_defaults(func=cmd_approve)

    s = sub.add_parser("validate", help="test an approved patch on a disposable copy")
    s.add_argument("--patch", type=int, required=True)
    s.set_defaults(func=cmd_validate)

    s = sub.add_parser("report", help="export a scan's report as XLSX")
    s.add_argument("--scan", type=int, required=True)
    s.add_argument("--out", help="the .xlsx file (default out/report_scan_<id>.xlsx)")
    s.set_defaults(func=cmd_report)

    s = sub.add_parser("evaluate", help="compare a scan with the project's labels.csv")
    s.add_argument("--scan", type=int, required=True)
    s.set_defaults(func=cmd_evaluate)

    s = sub.add_parser("prototype", help="the whole cycle in one run: scan, propose, approve, "
                                         "validate, report, evaluate")
    s.add_argument("--project", required=True, help="the project folder, e.g. lab_app")
    s.add_argument("--approver", required=True,
                   help="your name: it authorises the scan and signs each decision")
    s.add_argument("--yes", action="store_true",
                   help="approve every proposed patch without asking (demo on a lab app)")
    s.add_argument("--out", help="the .xlsx report (default out/report_scan_<id>.xlsx)")
    s.set_defaults(func=cmd_prototype)
    return p


def main(argv: list[str] | None = None) -> None:
    """Parse arguments, run one command; errors exit with status 1."""
    args = build_parser().parse_args(argv)
    setup_logging()
    db.init()
    try:
        args.func(args)
    except VulnFixError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
