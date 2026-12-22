"""Web GUI: a small Flask app over the framework, on 127.0.0.1 only.

    python -m framework.web.app          then open http://127.0.0.1:5001

Like the CLI, every route calls framework functions (pipeline, approval,
validate, report) and only turns their results into pages; there is no
pipeline logic here.

    /scans                         start a scan, list scans
    /scans/<id>                    a scan's findings, highest ML score first
    /scans/<id>/report.xlsx        download the XLSX report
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
import secrets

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
        flash(f"Scan {r['scan_id']} finished: {r['findings']} finding(s).", "ok")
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
