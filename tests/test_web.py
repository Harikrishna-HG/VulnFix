"""Tests for the web GUI: pages, the approve -> validate flow, and its own safety."""
import html
import re

import pytest

import config
from framework import validate
from framework.web.app import create_app
from tests.conftest import rows, status


@pytest.fixture
def client(store):
    app = create_app()
    app.testing = True
    return app.test_client()


def token(client) -> str:
    """The session's CSRF token, as embedded in every form."""
    html = client.get("/scans").get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def flashes(page: str) -> list[tuple[str, str]]:
    """(category, message) of each flash message on a page, unescaped."""
    return [(c, html.unescape(m))
            for c, m in re.findall(r'class="flash (\w+)" role="status">([^<]+)<', page)]


def test_pages_render(client, seed):
    finding, patch = seed("xss")
    assert client.get("/").status_code == 302
    assert "Start scan" in client.get("/scans").get_data(as_text=True)
    page = client.get("/scans/1").get_data(as_text=True)
    assert f"#{finding}" in page and "Download XLSX report" in page
    assert client.get("/scans/99").status_code == 404
    assert client.get("/findings/99").status_code == 404


def test_approve_and_validate_through_the_gui(client, seed, monkeypatch):
    finding, patch = seed("sqli")
    page = client.get(f"/findings/{finding}").get_data(as_text=True)
    assert 'class="add"' in page and "Approve</button>" in page        # the diff and buttons

    t = token(client)
    page = client.post(f"/patches/{patch}/decide", follow_redirects=True,
                       data={"csrf_token": t, "approver": "Web Tester", "action": "approve",
                             "reason": "parameterised"}).get_data(as_text=True)
    assert flashes(page) == [("ok", f"Patch {patch} approved by Web Tester.")]
    assert "Validate</button>" in page and status(finding) == "approved"

    monkeypatch.setattr(validate, "_rescan", lambda *a: 1)      # keep this test Semgrep-free
    page = client.post(f"/patches/{patch}/validate", data={"csrf_token": t},
                       follow_redirects=True).get_data(as_text=True)
    assert "the finding is now validated" in page
    assert re.findall(r'<td class="r-(\w+)', page) == ["pass"] * 4   # the four results
    assert status(finding) == "validated"


def test_reject_needs_a_reason(client, seed):
    finding, patch = seed("debug")
    t = token(client)
    page = client.post(f"/patches/{patch}/decide", follow_redirects=True,
                       data={"csrf_token": t, "approver": "Web Tester", "action": "reject",
                             "reason": ""}).get_data(as_text=True)
    assert flashes(page) == [("error", "a reason is required to reject a patch")]
    client.post(f"/patches/{patch}/decide", data={"csrf_token": t, "approver": "Web Tester",
                                                  "action": "reject", "reason": "not wanted"})
    assert status(finding) == "rejected"
    page = client.post(f"/patches/{patch}/validate", data={"csrf_token": t},
                       follow_redirects=True).get_data(as_text=True)
    assert "not approved (rejected)" in page and rows("validations") == []


def test_propose_from_the_gui(client, lab, store):
    from tests.conftest import lab_row, store_scan
    _, (finding,) = store_scan(lab, [lab_row(lab, "xss")])
    page = client.post(f"/findings/{finding}/propose", data={"csrf_token": token(client)},
                       follow_redirects=True).get_data(as_text=True)
    assert "proposed" in flashes(page)[0][1] and status(finding) == "patch_proposed"
    # The payload-like text in the diff is escaped, never live HTML.
    assert "&lt;h1&gt;Hello {escape(name)}&lt;/h1&gt;" in page
    assert "<h1>Hello {escape(name)}</h1>" not in page


def test_scan_requires_authorised_by(client, lab):
    page = client.post("/scans", follow_redirects=True,
                       data={"csrf_token": token(client), "project": str(lab),
                             "authorised_by": "  "}).get_data(as_text=True)
    assert flashes(page) == [("error", "refusing to scan: 'authorised by' is required")]
    assert rows("scans") == []


def test_post_without_the_csrf_token_is_refused(client, seed):
    finding, patch = seed("sqli")
    assert client.post(f"/patches/{patch}/decide",
                       data={"approver": "x", "action": "approve"}).status_code == 400
    assert client.post(f"/patches/{patch}/decide",
                       data={"csrf_token": "forged", "approver": "x",
                             "action": "approve"}).status_code == 400
    assert status(finding) == "patch_proposed"


def test_only_loopback_host_names_are_answered(client):
    assert client.get("/scans", headers={"Host": "127.0.0.1:5001"}).status_code == 200
    assert client.get("/scans", headers={"Host": "attacker.example"}).status_code == 400


def test_security_headers(client):
    r = client.get("/scans")
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Content-Type-Options"] == "nosniff"


def test_report_download(client, seed):
    seed("sqli")
    r = client.get("/scans/1/report.xlsx")
    assert r.status_code == 200 and r.data[:2] == b"PK"           # an xlsx is a zip
    assert "vulnfix_scan_1.xlsx" in r.headers["Content-Disposition"]
    assert (config.OUT_DIR / "report_scan_1.xlsx").exists()


def test_gui_refuses_to_listen_beyond_loopback(monkeypatch):
    from framework.web import app as web
    monkeypatch.setattr(config, "WEB_HOST", "0.0.0.0")
    with pytest.raises(SystemExit, match="only listens on 127.0.0.1"):
        web.main()


def test_guided_fix_page_runs_the_whole_cycle(client, lab, store, monkeypatch):
    """/scans/<id>/fix: propose for all, decide on each diff, validate the approved."""
    from tests.conftest import lab_row, store_scan
    scan_id, ids = store_scan(lab, [lab_row(lab, p) for p in ("sqli", "xss", "debug")])
    t = token(client)
    assert client.get("/scans/99/fix").status_code == 404
    page = client.get(f"/scans/{scan_id}").get_data(as_text=True)
    assert "Fix all findings" in page

    # Step 1: every finding gets a patch.
    page = client.post(f"/scans/{scan_id}/fix/propose", data={"csrf_token": t},
                       follow_redirects=True).get_data(as_text=True)
    assert flashes(page)[0][0] == "ok" and all(status(i) == "patch_proposed" for i in ids)
    assert page.count('class="diff"') == 3 and "Record decisions" in page
    patches = {r["finding_id"]: r["id"] for r in rows("patches")}

    # Step 2: approve sqli, reject xss with a reason, leave debug for later.
    sqli, xss, debug = ids
    page = client.post(f"/scans/{scan_id}/fix/decide", follow_redirects=True, data={
        "csrf_token": t, "approver": "Web Tester",
        f"action_{patches[sqli]}": "approve", f"reason_{patches[sqli]}": "parameterised",
        f"action_{patches[xss]}": "reject", f"reason_{patches[xss]}": "escape in the template",
        f"action_{patches[debug]}": "later"}).get_data(as_text=True)
    assert [c for c, _ in flashes(page)] == ["ok", "ok"]
    assert (status(sqli), status(xss), status(debug)) == ("approved", "rejected", "patch_proposed")
    assert "Validate 1 approved patch(es)" in page

    # Rejecting without a reason is refused and nothing else changes.
    page = client.post(f"/scans/{scan_id}/fix/decide", follow_redirects=True, data={
        "csrf_token": t, "approver": "Web Tester",
        f"action_{patches[debug]}": "reject"}).get_data(as_text=True)
    assert flashes(page)[0] == ("error", f"Patch {patches[debug]}: a reason is required to reject a patch")
    assert status(debug) == "patch_proposed"

    # Step 3: only the approved patch is validated; the rejected one never is.
    monkeypatch.setattr(validate, "_rescan", lambda *a: 1)      # keep this test Semgrep-free
    page = client.post(f"/scans/{scan_id}/fix/validate", data={"csrf_token": t},
                       follow_redirects=True).get_data(as_text=True)
    assert flashes(page) == [("ok", f"Validated: patch {patches[sqli]}.")]
    assert status(sqli) == "validated" and len(rows("validations")) == 1
    assert "1 of 3 validated, 1 rejected" in page
    assert f"patch_{patches[sqli]}.diff" in page and "Download XLSX report" in page

    # Without the CSRF token every step is refused.
    assert client.post(f"/scans/{scan_id}/fix/propose").status_code == 400
