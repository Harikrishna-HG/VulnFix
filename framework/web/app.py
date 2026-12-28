"""Web GUI: a small Flask app over the framework, on 127.0.0.1 only.

    python -m framework.web.app          then open http://127.0.0.1:5001

Like the CLI, every route calls framework functions (pipeline, approval,
validate, report) and only turns their results into pages; there is no
pipeline logic here.

    /scans                         start a scan, list scans
    /scans/<id>                    a scan's findings, highest ML score first
    /scans/<id>/report.xlsx        download the XLSX report
    /scans/<id>/fix                the guided fix: every finding of the scan
                                   on one page, in three steps
    POST /scans/<id>/fix/propose   step 1: propose a patch for every finding
    POST /scans/<id>/fix/decide    step 2: approve or reject each shown diff
    POST /scans/<id>/fix/validate  step 3: validate every approved patch
    /findings/<id>                 one finding: its patch as a diff, the
                                   decision and the validation results
    POST /findings/<id>/propose    propose a template patch
    POST /patches/<id>/decide      approve or reject (a reason is required)
    POST /patches/<id>/validate    validate on a disposable copy

The GUI can approve patches, so it protects itself:
- it listens on 127.0.0.1 only, and answers only requests addressed to
  127.0.0.1 or localhost (TRUSTED_HOSTS), which defeats DNS rebinding;
- every POST form carries a per-session CSRF token, so another website
  cannot submit these forms in your name;
- pages may not be framed (no clickjacking of the Approve button), and
  Jinja escapes every value, so diffs and payloads show as text;
- debug mode is off: CWE-489 is one of the patterns VulnFix detects.
"""
from __future__ import annotations

import hmac
import logging
import re
import secrets
from pathlib import Path

from flask import (Flask, abort, flash, redirect, render_template, request, send_file,
                   session, url_for)

import config
from framework import VulnFixError, approval, db, pipeline, report, setup_logging
from framework import validate as validation

log = logging.getLogger(__name__)

LOOPBACK = ("127.0.0.1", "localhost", "::1")
CHECK_TEXT = {1: "pass", 0: "fail", None: "not run"}


def create_app() -> Flask:
    """Build the Flask app (used by main() and by the tests)."""
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=secrets.token_hex(32),      # new on every start
        TRUSTED_HOSTS=["127.0.0.1", "localhost"],
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        MAX_CONTENT_LENGTH=64 * 1024,
    )
    db.init()

    # --- protection ---------------------------------------------------------------
    @app.before_request
    def check_csrf():
        """Refuse any POST whose form token does not match the session's."""
        if request.method == "POST":
            sent = request.form.get("csrf_token", "")
            expected = session.get("csrf_token", "")
            if not expected or not hmac.compare_digest(sent, expected):
                abort(400, "Missing or wrong form token. Reload the page and try again.")

    @app.after_request
    def security_headers(response):
        """No framing, no MIME sniffing, no referrer, same-origin only."""
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; form-action 'self'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.context_processor
    def template_globals():
        """Give every template the CSRF token and the last approver name."""
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)
        return {"csrf_token": session["csrf_token"], "approver": session.get("approver", "")}

    # --- display helpers (presentation only) ---------------------------------------
    @app.template_filter("diffclass")
    def diffclass(line: str) -> str:
        """CSS class of one unified-diff line: add, del, hunk or meta."""
        if line.startswith(("+++", "---")):
            return "meta"
        return {"+": "add", "-": "del", "@": "hunk"}.get(line[:1], "")

    HUNK = re.compile(r"@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")

    @app.template_filter("difflines")
    def difflines(diff: str) -> list[dict]:
        """A unified diff as rows {cls, old, new, text}, with the old and new
        file line numbers of each line, read from the hunk headers."""
        rows, old, new = [], None, None
        for line in diff.splitlines():
            cls, o, n = diffclass(line), "", ""
            if cls == "hunk":
                m = HUNK.match(line)
                old, new = (int(m.group(1)), int(m.group(2))) if m else (None, None)
            elif line.startswith("\\"):           # "\ No newline at end of file"
                cls = "meta"
            elif cls != "meta" and old is not None:
                if cls == "del":
                    o, old = old, old + 1
                elif cls == "add":
                    n, new = new, new + 1
                else:
                    o, n, old, new = old, new, old + 1, new + 1
            rows.append({"cls": cls, "old": o, "new": n, "text": line})
        return rows

    @app.template_filter("check")
    def check(value) -> str:
        """1 / 0 / None -> pass / fail / not run."""
        return CHECK_TEXT.get(value, "not run")

    @app.template_filter("score")
    def score(value) -> str:
        """An ML score with two decimals, or - when there is none."""
        return "-" if value is None else f"{value:.2f}"

    # --- pages ------------------------------------------------------------------------
    @app.get("/")
    def index():
        """Send the home page to the scans page."""
        return redirect(url_for("scans"))

    @app.get("/scans")
    def scans():
        """Scans page: the start-a-scan form and previous scans."""
        return render_template("scans.html", scans=pipeline.list_scans(),
                               default_project=str(config.LAB_APP_DIR))

    @app.post("/scans")
    def start_scan():
        """Run a scan (stages 1-4) and show its findings."""
        try:
            r = pipeline.scan(request.form.get("project", ""), request.form.get("authorised_by", ""))
        except VulnFixError as exc:
            flash(str(exc), "error")
            return redirect(url_for("scans"))
        flash(f"Scan {r['scan_id']} finished: {r['findings']} finding(s)."
              + (" Use 'Fix all findings' to propose, review and validate them." if r["findings"]
                 else ""), "ok")
        return redirect(url_for("findings", scan_id=r["scan_id"]))

    @app.get("/scans/<int:scan_id>")
    def findings(scan_id: int):
        """One scan's findings, highest ML score first."""
        try:
            scan, rows = pipeline.get_scan(scan_id), pipeline.list_findings(scan_id)
        except VulnFixError:
            abort(404)
        return render_template("findings.html", scan=scan, findings=rows)

    @app.get("/scans/<int:scan_id>/report.xlsx")
    def download_report(scan_id: int):
        """Export the scan's XLSX report and send it as a download."""
        try:
            path = report.export(scan_id)
        except VulnFixError:
            abort(404)
        return send_file(path, as_attachment=True, download_name=f"vulnfix_scan_{scan_id}.xlsx")

    @app.get("/findings/<int:finding_id>")
    def finding(finding_id: int):
        """One finding: its patch, decision and validation results."""
        try:
            detail = pipeline.finding_detail(finding_id)
        except VulnFixError:
            abort(404)
        return render_template("finding.html", **detail)

    # --- the guided fix: one page for a whole scan ----------------------------------------
    def fix_items(scan_id: int) -> list[dict]:
        """finding_detail() of every finding of the scan (404 if no such scan)."""
        try:
            return [pipeline.finding_detail(f["id"]) for f in pipeline.list_findings(scan_id)]
        except VulnFixError:
            abort(404)

    @app.get("/scans/<int:scan_id>/fix")
    def fix(scan_id: int):
        """Guided fix: propose for all, decide on each diff, validate all approved."""
        items = fix_items(scan_id)
        counts = {
            "total": len(items),
            "propose": sum(1 for i in items if i["can_propose"]),
            "decide": sum(1 for i in items if i["can_decide"]),
            "validate": sum(1 for i in items if i["can_validate"]),
            "validated": sum(1 for i in items if i["finding"]["status"] == "validated"),
            "rejected": sum(1 for i in items if i["finding"]["status"] == "rejected"),
        }
        diffs = {i["latest_patch"]["id"]: str(Path(config.OUT_DIR) / f"patch_{i['latest_patch']['id']}.diff")
                 for i in items if i["latest_patch"]}
        return render_template("fix.html", scan=pipeline.get_scan(scan_id), items=items,
                               counts=counts, out_dir=str(config.OUT_DIR), diffs=diffs)

    @app.post("/scans/<int:scan_id>/fix/propose")
    def fix_propose(scan_id: int):
        """Step 1: propose a template patch for every finding that can take one."""
        proposed, declined = [], []
        for item in fix_items(scan_id):
            if not item["can_propose"]:
                continue
            fid = item["finding"]["id"]
            try:
                pipeline.propose(fid)
                proposed.append(f"#{fid}")
            except VulnFixError as exc:
                declined.append(f"#{fid}: {exc}")
        if proposed:
            flash(f"Patches proposed for {', '.join(proposed)}. Read each diff, then decide.", "ok")
        for text in declined:
            flash(f"No patch for {text}", "error")
        if not proposed and not declined:
            flash("Nothing to propose: every finding already has a patch.", "ok")
        return redirect(url_for("fix", scan_id=scan_id))

    @app.post("/scans/<int:scan_id>/fix/decide")
    def fix_decide(scan_id: int):
        """Step 2: record the developer's decision on each shown diff.

        The form carries action_<patch id> (approve, reject or later) and
        reason_<patch id> for every patch awaiting a decision."""
        name = request.form.get("approver", "")
        session["approver"] = name.strip()[:100]
        approved, rejected, later = [], [], []
        for item in fix_items(scan_id):
            if not item["can_decide"]:
                continue
            pid = item["latest_patch"]["id"]
            action = request.form.get(f"action_{pid}", "later")
            reason = request.form.get(f"reason_{pid}", "")
            try:
                if action == "approve":
                    approval.approve(pid, name, reason)
                    approved.append(f"patch {pid}")
                elif action == "reject":
                    approval.reject(pid, name, reason)
                    rejected.append(f"patch {pid}")
                else:
                    later.append(f"patch {pid}")
            except VulnFixError as exc:
                flash(f"Patch {pid}: {exc}", "error")
        if approved:
            flash(f"Approved: {', '.join(approved)}. Validate them in step 3.", "ok")
        if rejected:
            flash(f"Rejected: {', '.join(rejected)} (fix by hand).", "ok")
        if later and not approved and not rejected:
            flash("No decision recorded: choose Approve or Reject for at least one patch.", "error")
        return redirect(url_for("fix", scan_id=scan_id))

    @app.post("/scans/<int:scan_id>/fix/validate")
    def fix_validate(scan_id: int):
        """Step 3: validate every approved patch, each on its own disposable copy."""
        passed, failed = [], []
        for item in fix_items(scan_id):
            if not item["can_validate"]:
                continue
            pid = item["latest_patch"]["id"]
            try:
                r = validation.validate(pid)
                (passed if r["status"] == "validated" else failed).append(f"patch {pid}")
            except VulnFixError as exc:
                flash(f"Patch {pid}: {exc}", "error")
        if passed:
            flash(f"Validated: {', '.join(passed)}.", "ok")
        if failed:
            flash(f"Validation failed: {', '.join(failed)}. See the log on each finding.", "error")
        if not passed and not failed:
            flash("Nothing to validate: approve a patch first.", "error")
        return redirect(url_for("fix", scan_id=scan_id))

    # --- actions (POST, CSRF-checked) ----------------------------------------------------
    def finding_of(patch_id: int) -> int:
        """The finding id of a patch (404 if there is no such patch)."""
        try:
            return pipeline.patch_detail(patch_id)["id"]
        except VulnFixError:
            abort(404)

    @app.post("/findings/<int:finding_id>/propose")
    def propose(finding_id: int):
        """Propose a template patch for the finding."""
        try:
            r = pipeline.propose(finding_id)
            flash(f"Patch {r['patch_id']} proposed. Review the diff, then approve or reject it.",
                  "ok")
        except VulnFixError as exc:
            flash(str(exc), "error")
        return redirect(url_for("finding", finding_id=finding_id))

    @app.post("/patches/<int:patch_id>/decide")
    def decide(patch_id: int):
        """Approve or reject one exact patch (a reason is required to reject)."""
        finding_id = finding_of(patch_id)
        name = request.form.get("approver", "")
        session["approver"] = name.strip()[:100]
        action, reason = request.form.get("action"), request.form.get("reason", "")
        try:
            if action == "approve":
                r = approval.approve(patch_id, name, reason)
            elif action == "reject":
                r = approval.reject(patch_id, name, reason)
            else:
                raise VulnFixError("choose Approve or Reject")
            flash(f"Patch {patch_id} {r['decision']} by {r['approver']}.", "ok")
        except VulnFixError as exc:
            flash(str(exc), "error")
        return redirect(url_for("finding", finding_id=finding_id))

    @app.post("/patches/<int:patch_id>/validate")
    def validate(patch_id: int):
        """Validate the approved patch on a disposable copy."""
        finding_id = finding_of(patch_id)
        try:
            r = validation.validate(patch_id)
            flash(f"Validation finished in {r['seconds']}s: the finding is now {r['status']}.",
                  "ok" if r["status"] == "validated" else "error")
        except VulnFixError as exc:
            flash(str(exc), "error")
        return redirect(url_for("finding", finding_id=finding_id))

    return app


def main() -> None:
    """Serve the GUI on config.WEB_HOST:WEB_PORT (loopback only)."""
    setup_logging()
    if config.WEB_HOST not in LOOPBACK:
        raise SystemExit(f"refusing to serve on {config.WEB_HOST}: the GUI can approve "
                         "patches, so it only listens on 127.0.0.1")
    app = create_app()
    log.info("VulnFix GUI on http://%s:%d  (Ctrl+C to stop)", config.WEB_HOST, config.WEB_PORT)
    # One request at a time: a validation runs to the end before the next action.
    app.run(host=config.WEB_HOST, port=config.WEB_PORT, debug=False, threaded=False)


if __name__ == "__main__":
    main()
