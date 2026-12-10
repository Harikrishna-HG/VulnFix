"""Command line for the framework (build-guide Step 12).

One sub-command per pipeline stage. Run:  python -m framework.cli --help
"""
import argparse
import json
import pathlib

from framework import approval, db

OUT = pathlib.Path("out")


def cmd_scan(args):
    if not args.authorised_by.strip():
        raise SystemExit("refusing to scan: --authorised-by is required")
    from framework.adapters import semgrep_adapter, zap_adapter
    from framework.correlate import correlate
    from framework.normaliser import from_semgrep, from_zap

    project = pathlib.Path(args.project).resolve()
    if not project.is_dir():
        raise SystemExit(f"no such project folder: {args.project}")
    con = db.connect()
    try:
        # One project row per scan records who authorised *this* scan, when.
        project_id = con.execute(
            "INSERT INTO projects (name, path, authorised_by, authorised_at) VALUES (?, ?, ?, ?)",
            (project.name, str(project), args.authorised_by, approval.now())).lastrowid
        scan_id = con.execute(
            "INSERT INTO scans (project_id, started_at, snapshot_hash) VALUES (?, ?, ?)",
            (project_id, approval.now(), approval.snapshot_hash(str(project)))).lastrowid
        out_dir = OUT / f"scan_{scan_id}"

        print(f"scan {scan_id}: Semgrep on {project} ...")
        data = semgrep_adapter.run(str(project), out=str(out_dir / "semgrep.json"))
        findings = from_semgrep(data, project=str(project))
        tools = {"semgrep": data.get("version", "unknown")}
        if args.target:
            print(f"scan {scan_id}: ZAP {args.zap_mode} scan of {args.target} "
                  "(this can take several minutes) ...")
            zap = zap_adapter.run(args.target, out_dir=str(out_dir), mode=args.zap_mode)
            findings += from_zap(zap)
            tools["zap"] = f"{zap.get('@version', 'unknown')} ({args.zap_mode} scan)"
        else:
            tools["zap"] = "not run (no --target)"

        merged = correlate(findings, str(project))
        for m in merged:
            con.execute(
                "INSERT INTO findings (scan_id, fingerprint, pattern, cwe, file, line, url,"
                " param, sources, priority, ml_score, status, severity)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (scan_id, m["fingerprint"], m["pattern"], m["cwe"], m["file"], m["line"],
                 m["url"], m["param"], m["sources"], m["priority"],
                 _ml_score(project, m), "new", m["severity"]))
        con.execute("UPDATE scans SET tool_versions = ? WHERE id = ?", (json.dumps(tools), scan_id))
        resolved = _resolve_previous(con, project, scan_id, {m["fingerprint"] for m in merged})
        con.commit()
    finally:
        con.close()   # an exception before commit() leaves no half-written scan
    print(f"scan {scan_id}: {len(merged)} findings "
          f"({len(findings)} raw: {sum(f.source == 'semgrep' for f in findings)} Semgrep, "
          f"{sum(f.source == 'zap' for f in findings)} ZAP)")
    if resolved:
        print(f"resolved since the previous scan: findings {', '.join(map(str, resolved))}")
    print(f"next:  python -m framework.cli list --scan {scan_id}")


def _ml_score(project: pathlib.Path, m: dict):
    """Advisory triage score for the flagged statement; None until a model exists."""
    if not (m["file"] and m["line"]):
        return None
    from framework.ml.predict import score, statement
    try:
        code = statement((project / m["file"]).read_text(encoding="utf-8"), m["line"])
    except (OSError, UnicodeDecodeError):
        return None
    return score(code) if code else None


def _resolve_previous(con, project: pathlib.Path, scan_id: int, current: set) -> list[int]:
    """Findings of the previous scan of this project that are now absent."""
    prev = con.execute(
        "SELECT s.id FROM scans s JOIN projects p ON p.id = s.project_id"
        " WHERE p.path = ? AND s.id < ? ORDER BY s.id DESC LIMIT 1",
        (str(project), scan_id)).fetchone()
    if prev is None:
        return []
    resolved = []
    for r in con.execute("SELECT id, fingerprint FROM findings"
                         " WHERE scan_id = ? AND status != 'resolved'", (prev["id"],)).fetchall():
        if r["fingerprint"] not in current:
            db.set_status(con, r["id"], "resolved")
            resolved.append(r["id"])
    return resolved


def _table(headers, rows) -> str:
    widths = [max(len(str(x)) for x in col) for col in zip(headers, *rows)]
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    return "\n".join([fmt.format(*headers), fmt.format(*("-" * w for w in widths))]
                     + [fmt.format(*map(str, r)) for r in rows])


def cmd_list(args):
    con = db.connect()
    try:
        rows = con.execute("SELECT * FROM findings WHERE scan_id = ? ORDER BY priority, id",
                           (args.scan,)).fetchall()
    finally:
        con.close()
    if not rows:
        print(f"no findings for scan {args.scan}")
        return
    print(_table(
        ["id", "pri", "pattern", "cwe", "severity", "location", "url", "sources", "score", "status"],
        [[r["id"], r["priority"], r["pattern"], r["cwe"], r["severity"] or "-",
          f"{r['file']}:{r['line']}" if r["file"] and r["line"] else (r["file"] or "-"),
          r["url"] or "-", r["sources"],
          "-" if r["ml_score"] is None else f"{r['ml_score']:.2f}", r["status"]] for r in rows]))


def cmd_propose(args):
    from framework.patches import TEMPLATES, make_diff, read_source

    con = db.connect()
    try:
        ctx = db.finding_context(con, args.finding)
        if ctx is None:
            raise SystemExit(f"no finding {args.finding}")
        if ctx["status"] not in ("new", "validation_failed"):
            raise SystemExit(f"finding {ctx['id']} is '{ctx['status']}'; a patch can only be "
                             "proposed for a 'new' or 'validation_failed' finding")
        if not (ctx["file"] and ctx["line"]):
            raise SystemExit(f"finding {ctx['id']} has no source line (seen by ZAP only); fix it by hand")
        if approval.snapshot_hash(ctx["project_path"]) != ctx["scan_snapshot"]:
            raise SystemExit(f"project changed since scan {ctx['scan_id']}; rescan first")

        old = read_source(pathlib.Path(ctx["project_path"]) / ctx["file"])  # read-only
        new = TEMPLATES[ctx["pattern"]](old, ctx["line"])
        if new is None:
            raise SystemExit(f"the {ctx['pattern']} template declined: {ctx['file']}:{ctx['line']} "
                             "is not a shape it knows how to fix safely. Fix it by hand.")
        diff = make_diff(old, new, ctx["file"])
        phash = approval.patch_hash(diff)
        patch_id = con.execute(
            "INSERT INTO patches (finding_id, diff, patch_hash, created_at) VALUES (?, ?, ?, ?)",
            (ctx["id"], diff, phash, approval.now())).lastrowid
        db.set_status(con, ctx["id"], "patch_proposed")
        con.commit()
    finally:
        con.close()

    diff_file = OUT / f"patch_{patch_id}.diff"
    diff_file.parent.mkdir(parents=True, exist_ok=True)
    with open(diff_file, "w", encoding="utf-8", newline="") as f:
        f.write(diff)
    print(diff)
    print(f"patch {patch_id} proposed for finding {ctx['id']} (hash {phash[:12]}), saved to {diff_file}")
    print(f'next:  python -m framework.cli approve --patch {patch_id} --approver "<your name>"')


def cmd_approve(args):
    from framework.approval import approve
    approve(args.patch, args.approver)


def cmd_validate(args):
    from framework.validate import validate
    r = validate(args.patch)
    print("\n".join(r["log"]))
    print()
    for key in ("targeted_pass", "regression_pass", "rescan_clean", "original_untouched"):
        print(f"{key:<20} {({1: 'yes', 0: 'NO'}).get(r[key], 'not run')}")
    print(f"{'seconds':<20} {r['seconds']}")
    print(f"finding {r['finding']} is now '{r['status']}'")


def cmd_evaluate(args):
    from framework import evaluate
    from framework.report import confusion_table, eval_tables
    ev = evaluate.for_scan(args.scan)
    if ev is None:
        raise SystemExit(f"scan {args.scan}: its project has no {evaluate.LABELS} "
                         "(the list of vulnerabilities known to be present), so there is "
                         "nothing to compare with")
    print(f"scan {args.scan} compared with {ev['labels_file']}")
    for caption, headers, rows in eval_tables(ev):
        print(f"\n{caption}\n" + _table(headers, rows))
    for tool, m in ev["tools"].items():
        if m is not None:
            caption, headers, rows = confusion_table(f"confusion matrix: {tool}",
                                                     [[m["tn"], m["fp"]], [m["fn"], m["tp"]]])
            print(f"\n{caption}\n" + _table(headers, rows))


def cmd_report(args):
    from framework.report import report
    report(args.scan, args.out)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="vulnfix")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan a project")
    s.add_argument("--project", required=True)
    s.add_argument("--authorised-by", required=True)
    s.add_argument("--target", help="URL of the running app for ZAP, e.g. "
                   "http://host.docker.internal:5000 (omit for Semgrep only)")
    s.add_argument("--zap-mode", choices=["baseline", "full"], default="full",
                   help="full = active scan, needed to find SQLi/XSS (default)")
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser("list", help="list findings for a scan")
    s.add_argument("--scan", type=int, required=True)
    s.set_defaults(func=cmd_list)

    s = sub.add_parser("propose", help="propose a patch for a finding")
    s.add_argument("--finding", type=int, required=True)
    s.set_defaults(func=cmd_propose)

    s = sub.add_parser("approve", help="approve or reject a patch")
    s.add_argument("--patch", type=int, required=True)
    s.add_argument("--approver", required=True)
    s.set_defaults(func=cmd_approve)

    s = sub.add_parser("validate", help="validate an approved patch")
    s.add_argument("--patch", type=int, required=True)
    s.set_defaults(func=cmd_validate)

    s = sub.add_parser("evaluate", help="compare a scan with the project's labels.csv")
    s.add_argument("--scan", type=int, required=True)
    s.set_defaults(func=cmd_evaluate)

    s = sub.add_parser("report", help="write a report for a scan")
    s.add_argument("--scan", type=int, required=True)
    s.add_argument("--out", required=True, help="report file: .html (default), .md or .xlsx")
    s.set_defaults(func=cmd_report)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    db.init()
    args.func(args)


if __name__ == "__main__":
    main()
