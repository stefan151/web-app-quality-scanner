import json
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest

from scanner.checks_quality import check_quality
from scanner.checks_reliability import NetworkLog, correlate_links, exact_link
from scanner.checks_security import check_security
from scanner.checks_ui_ux import check_ui
from scanner.crawler import Crawler, RobotsPolicy, ScanConfig, canonical, validate_target
from scanner.models import AuditReport, PageResult, safe_message
from scanner.reporter import summary, write_reports
from scanner.zap_adapter import ingest_zap


@pytest.fixture
def local_site():
    requests = Counter()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            requests[("POST", self.path)] += 1
            self.send_error(405)

        def do_HEAD(self):
            requests[("HEAD", self.path)] += 1
            if self.headers.get("Cookie") or self.headers.get("Authorization"):
                requests[("AUTH_HEADER", self.path)] += 1
            self.send_response(200 if self.path in {"/", "/other"} else 404)
            self.send_header("Content-Type", "text/html")
            if self.path == "/":
                if self.headers.get("Origin"):
                    self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
                    self.send_header("Access-Control-Allow-Credentials", "true")
                else:
                    self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Set-Cookie", "demo=private-value; Path=/")
            self.end_headers()

        def do_GET(self):
            requests[("GET", self.path)] += 1
            path = self.path.split("?", 1)[0]
            status, mime, body = 200, "text/html", b""
            extra = {}
            if path == "/robots.txt":
                mime, body = "text/plain", b"User-agent: *\nDisallow: /private\n"
            elif path == "/sitemap.xml":
                mime, body = (
                    "application/xml",
                    b"<urlset><loc>"
                    + base.encode()
                    + b"/other</loc><loc>"
                    + base.encode()
                    + b"/private</loc></urlset>",
                )
            elif path == "/":
                body = f"""<!doctype html><html><head><title>Audit fixture</title><title>Duplicate</title><style>body{{margin:0}} .wide{{width:1700px}}</style><script src="/heavy.js"></script></head><body><h1>Fixture</h1><h3>Skipped heading</h3><div class="wide">Overflow</div><img id="broken" src="/missing.png" width="100" height="100"><img id="distorted" src="/image.svg" width="250" height="20"><form method="post" action="/submit"><input id="unlabeled"><button style="width:25px;height:20px">OK</button></form><a href="/other?one=1#anchor">Other</a><a href="/missing-page">Missing</a><a href="/private">Private</a><a href="/logout">Logout</a><a href="/loop">Loop</a><a href="/file.pdf">PDF</a><a href="/external-redirect">External redirect</a><a href="/upgrade">HTTPS redirect</a><a href="/challenge">Challenge</a><a href="/other?two=1">Duplicate query</a><script>console.error('fixture console error'); setTimeout(()=>{{throw Error('fixture exception')}},30);fetch('/submit',{{method:'POST', body:'never sent'}}).catch(()=>{{}});fetch('/failed').catch(()=>{{}});fetch('{base.replace("127.0.0.1", "localhost")}/forbidden').catch(()=>{{}});</script></body></html>""".encode()
                extra = {
                    "Content-Security-Policy": "default-src * 'unsafe-inline' 'unsafe-eval'",
                    "Set-Cookie": "demo=private-value; Path=/",
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Credentials": "true",
                }
            elif path == "/heavy.js":
                mime, body = "application/javascript", b"/*" + b"x" * 510000 + b"*/"
            elif path == "/image.svg":
                mime, body = (
                    "image/svg+xml",
                    b'<svg xmlns="http://www.w3.org/2000/svg" width="100" height="100"><rect width="100" height="100" fill="blue"/></svg>',
                )
            elif path == "/other":
                body = b'<!doctype html><html lang="en"><title>Audit fixture</title><h1>Other page</h1></html>'
            elif path == "/loop":
                status, extra = 302, {"Location": "/loop"}
            elif path == "/external-redirect":
                status, extra = 302, {"Location": base.replace("127.0.0.1", "localhost") + "/forbidden"}
            elif path == "/upgrade":
                status, extra = 301, {"Location": base.replace("http:", "https:") + "/forbidden"}
            elif path == "/file.pdf":
                mime, body = "application/pdf", b"%PDF-1.4"
            elif path == "/challenge":
                status, body = 429, b"<html><body>Too many requests - challenge</body></html>"
            elif path == "/failed":
                self.close_connection = True
                return
            else:
                status, body = 404, b"<html><body>not found</body></html>"
            self.send_response(status)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(body)))
            for name, value in extra.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    base = f"http://127.0.0.1:{server.server_port}"
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield base, requests
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_local_fixture(scanner_browser, local_site, tmp_path: Path):
    base, requests = local_site
    report = Crawler(scanner_browser, ScanConfig(base, max_pages=10, report_dir=tmp_path, allow_local=True)).run()
    titles = {f.title for f in report.findings}
    expected = {
        "Failed subresource",
        "Network request failed",
        "Uncaught JavaScript exception",
        "Browser console error",
        "Heavy static asset",
        "Missing static cache policy",
        "Missing text asset compression",
        "Horizontal overflow",
        "Broken image",
        "Image aspect ratio distortion",
        "Small mobile tap targets",
        "Missing document language",
        "Missing image alt attributes",
        "Potentially unlabeled form controls",
        "Skipped heading levels",
        "Missing or duplicate title element",
        "Missing meta description",
        "Missing canonical link",
        "Missing Open Graph metadata",
        "Repeated page title",
        "Missing x-content-type-options",
        "Permissive script CSP",
        "Cookie flags require review",
        "SameSite attribute not explicit",
        "Missing framing policy",
        "Conflicting CORS headers",
        "POST form: verify anti-CSRF protection",
        "Page returned HTTP error",
        "Page not audited",
        "Route blocked or rate-limited",
        "Page served over HTTP",
        "Links to pages returning HTTP errors",
    }
    assert expected <= titles, f"Missing expected findings: {expected - titles}"
    assert not any(
        method == "POST" or path in {"/private", "/logout", "/submit", "/forbidden"} for method, path in requests
    )
    assert "HTTPS upgrade observed" in titles
    assert requests[("GET", "/other")] == 1
    assert requests[("GET", "/challenge")] == 1
    assert report.scan_mode == "passive" and report.verification_requests == 0
    assert not any(method == "HEAD" for method, _ in requests)
    assert len(report.pages) <= 10
    assert 1 <= sum(len(p.screenshots) for p in report.pages) <= 5
    assert report.pages[0].metrics["ttfb_ms"] is not None
    assert report.pages[0].metrics["observed_resource_count"] > 0
    assert "Accessibility" in report.pages[0].limited_categories
    linked = next(f for f in report.pages[0].findings if f.title == "Links to pages returning HTTP errors")
    assert {"destination": base + "/missing-page", "status": 404} in linked.evidence["links"]
    zap = tmp_path / "zap.json"
    zap.write_text(
        json.dumps(
            {
                "site": [
                    {
                        "@name": base,
                        "alerts": [
                            {
                                "alert": "Imported review",
                                "riskcode": "2",
                                "instances": [
                                    {"uri": base + "/"},
                                    {"uri": base + "/"},
                                    {"uri": "https://outside.invalid/"},
                                ],
                            }
                        ],
                    }
                ]
            }
        )
    )
    report.imported_findings.extend(ingest_zap(zap, report))
    assert len(report.imported_findings) == 1
    json_path, html_path = write_reports(report, tmp_path)
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    html = html_path.read_text(encoding="utf-8")
    assert payload["summary"]["findings_total"] == len(report.findings)
    assert "data:image/png;base64," in html and "manual penetration test" in html
    assert "private-value" not in html and "private-value" not in json_path.read_text(encoding="utf-8")
    dashboard = scanner_browser.new_page()
    try:
        errors = []
        dashboard.on("pageerror", lambda error: errors.append(str(error)))
        dashboard.goto(html_path.as_uri())
        dashboard.locator('button[data-filter="HIGH"]').click()
        assert dashboard.locator("article[data-severity]:visible").count() == payload["summary"]["severity"]["HIGH"]
        assert dashboard.locator('article[data-severity="MEDIUM"]:visible').count() == 0
        dashboard.locator('button[data-filter="ALL"]').click()
        assert dashboard.locator("article[data-severity]:visible").count() == len(report.findings)
        assert not errors
    finally:
        dashboard.close()
    print(
        f"Offline audit: {len(report.pages)} pages, {len(report.findings)} findings, {sum(len(p.screenshots) for p in report.pages)} screenshots. Reports: {tmp_path}"
    )


def test_scope_and_invalid_config():
    base = "http://127.0.0.1:12345/"
    assert canonical("/x?a=1#foo", base) == base + "x"
    assert canonical("https://127.0.0.1:12345/x", base) is None
    assert canonical("mailto:user@example.com", base) is None
    assert canonical("/logout", base) is None
    assert canonical("/%6cogout", base) is None
    policy = RobotsPolicy("User-agent: *\nDisallow: /private*\nAllow: /private/public$\n")
    assert not policy.can_fetch(base + "private123")
    assert policy.can_fetch(base + "private/public")
    assert not policy.can_fetch(base + "private/public/x")
    assert (
        safe_message("password=fixture-only https://example.invalid/?k=fixture-only")
        == "password=[redacted] https://example.invalid/?[redacted]"
    )
    assert safe_message("Authorization: Bearer fixture-only") == "Authorization=[redacted] [redacted]"
    with pytest.raises(ValueError):
        validate_target(base)
    with pytest.raises(ValueError):
        ScanConfig(base, max_pages=51)
    with pytest.raises(ValueError):
        ScanConfig(base, delay_ms=0)
    with pytest.raises(ValueError, match="confirm-authorized"):
        ScanConfig(base, scan_mode="active")


def test_public_address_validation(monkeypatch):
    import ipaddress
    import socket

    from scanner.crawler import public_address

    for address in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "224.0.0.1", "::1", "::ffff:192.168.0.1", "ff02::1"):
        assert not public_address(ipaddress.ip_address(address))
    monkeypatch.setattr(
        socket, "getaddrinfo", lambda *args, **kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("10.0.0.1", 443))]
    )
    with pytest.raises(ValueError, match="Non-public"):
        validate_target("https://example.invalid/")


def test_active_verification(scanner_browser, local_site, tmp_path):
    base, requests = local_site
    report = Crawler(
        scanner_browser,
        ScanConfig(
            base, max_pages=2, report_dir=tmp_path, allow_local=True, scan_mode="active", confirm_authorized=True
        ),
    ).run()
    titles = {f.title for f in report.findings}
    assert report.scan_mode == "active" and report.verification_requests == 4
    assert requests[("HEAD", "/")] == requests[("HEAD", "/other")] == 2
    assert not any(method in {"POST", "AUTH_HEADER"} for method, _ in requests)
    assert not any(path in {"/private", "/logout", "/submit", "/forbidden"} for _, path in requests)
    assert {
        "CORS origin reflected in read-only verification",
        "Response header variation on HEAD",
        "HEAD availability verification",
    } <= titles
    json_path, html_path = write_reports(report, tmp_path)
    assert json.loads(json_path.read_text(encoding="utf-8"))["summary"]["verification_requests"] == 4
    assert "Mode: active" in html_path.read_text(encoding="utf-8")
    print(
        f"Active audit: {report.verification_requests} HEAD requests across {len(report.pages)} previously audited pages."
    )


def test_active_stops_on_rate_limit(monkeypatch):
    from scanner import checks_active
    from scanner.crawler import Scope
    from scanner.models import AuditReport, PageResult

    base = "https://example.invalid/"
    report = AuditReport(base, pages=[PageResult(base, status=200, final_url=base)], scan_mode="active")
    calls = []

    def rate_limited(*args):
        calls.append(args)
        return checks_active.Observation(429, {}, 1)

    monkeypatch.setattr(checks_active, "head_probe", rate_limited)
    checks_active.run_active_verification(None, Scope(base), report, 300, "test")
    assert len(calls) == report.verification_requests == 1
    assert report.verification_stopped


def test_active_request_cap(monkeypatch):
    from scanner import checks_active
    from scanner.crawler import Scope
    from scanner.models import AuditReport, PageResult

    base = "https://example.invalid/"
    pages = [PageResult(base + str(i), status=200, final_url=base + str(i)) for i in range(15)]
    report = AuditReport(base, pages=pages, scan_mode="active")
    calls = []

    def ok(*args):
        calls.append(args)
        return checks_active.Observation(200, {}, 1)

    monkeypatch.setattr(checks_active, "head_probe", ok)
    monkeypatch.setattr(checks_active.time, "sleep", lambda _: None)
    checks_active.run_active_verification(None, Scope(base), report, 300, "test")
    assert len(calls) == report.verification_requests == checks_active.ACTIVE_REQUEST_CAP
    assert any("budget reached" in w for w in report.warnings)


def test_https_only_security_indicators():
    """Exercise HTTPS-only branches without contacting a TLS endpoint."""

    class FakeContext:
        def cookies(self, urls):
            return [{"name": "session", "secure": False, "httpOnly": True, "sameSite": "Lax"}]

    class FakePage:
        context = FakeContext()

        def evaluate(self, script):
            return ["http://example.invalid/image.png"] if "script[src]" in script else []

    findings = check_security(FakePage(), "https://example.invalid/", {}, NetworkLog())
    titles = {f.title for f in findings}
    assert {
        "Missing strict-transport-security",
        "Insecure subresource references",
        "Cookie flags require review",
    } <= titles
    assert "Secure" in next(f.evidence["review"] for f in findings if f.title == "Cookie flags require review")


def test_dom_quality_defects_and_valid_markup(scanner_browser):
    page = scanner_browser.new_page(viewport={"width": 390, "height": 844})
    try:
        page.set_content("""<!doctype html><html lang="en"><head><title>Defects</title>
        <link rel="canonical" href="/a"><link rel="canonical" href="/b">
        <meta name="robots" content="noindex, follow"><script type="application/ld+json">{bad}</script></head>
        <body><button id="empty" style="width:48px;height:48px"></button>
        <a id="missing" href="#missing-section" tabindex="3">Missing section</a>
        <button id="clip" style="width:45px;overflow:hidden;white-space:nowrap">Long checkout label</button>
        <p id="contrast" style="color:#aaa;background:#fff">Low contrast text</p></body></html>""")
        issues = check_quality(page, "https://example.invalid/", {})
        expected = {
            "Interactive elements without a recognized name",
            "Positive tabindex values",
            "Missing in-page link destinations",
            "Invalid JSON-LD syntax",
            "Potential low text contrast",
            "Missing viewport metadata",
            "Multiple canonical declarations",
            "Indexing restricted by page directive",
        }
        assert expected <= {f.title for f in issues}
        contrast = next(f for f in issues if f.title == "Potential low text contrast")
        assert contrast.evidence["elements"][0]["ratio"] < 4.5
        assert next(f for f in issues if f.title == "Indexing restricted by page directive").severity == "INFO"
        assert any(
            f.title == "Potentially clipped interactive labels"
            for f in check_ui(page, "https://example.invalid/", "mobile")
        )
        page.set_content("""<!doctype html><html lang="en"><head><title>Valid</title><meta name="viewport" content="width=device-width">
        <link rel="canonical" href="https://example.invalid/"><script type="application/ld+json">{"@type":"WebPage"}</script></head>
        <body><button aria-label="Open menu" style="width:48px;height:48px"></button>
        <button disabled style="width:48px;height:48px"></button><a href="#section">Section</a><a href="#top">Top</a>
        <div id="section"></div><a href="#legacy">Legacy</a><a name="legacy"></a>
        <button aria-labelledby="label"></button><span id="label">Save</span>
        <p style="color:#000;background:#fff">Readable text</p>
        <p style="color:#aaa;background:linear-gradient(white,black)">Complex background</p></body></html>""")
        assert not check_quality(page, "https://example.invalid/", {})
        assert not any(
            f.title == "Potentially clipped interactive labels"
            for f in check_ui(page, "https://example.invalid/", "mobile")
        )
        assert any(
            f.title == "Indexing restricted by page directive"
            for f in check_quality(page, "https://example.invalid/", {"x-robots-tag": "noindex"})
        )
    finally:
        page.close()


def test_link_evidence_and_partial_coverage():
    base = "https://example.invalid/"
    source = PageResult(base, status=200, final_url=base, skipped_reason="Partial audit")
    broken = PageResult(base + "missing", status=404, final_url=base + "missing", skipped_reason="HTTP error")
    redirected = PageResult(base + "redirect", status=404, final_url=base + "missing", skipped_reason="HTTP error")
    report = AuditReport(base, pages=[source, broken, redirected])
    assert exact_link(base + "missing?x=1") is None
    assert exact_link(base + "missing#section") == base + "missing"
    correlate_links(report, {base: {base + "missing", base + "missing/", base + "redirect"}})
    assert source.findings[0].evidence["links"] == [{"destination": base + "missing", "status": 404}]
    assert summary(report)["categories"]["Accessibility"]["not_checked"] == 3
    restricted = PageResult(
        base + "restricted", status=200, checked_categories=["Accessibility"], limited_categories=["Accessibility"]
    )
    report.pages.append(restricted)
    stats = summary(report)["categories"]["Accessibility"]
    assert stats["pass"] == 0 and stats["limited"] == 1


def test_axe_engine_local(scanner_browser):
    from scanner.checks_axe import run_axe

    pytest.importorskip("axe_playwright_python")
    page = scanner_browser.new_page()
    try:
        page.set_content(
            '<html lang="en"><head><title>Fixture</title></head><body><main><button></button><img src="data:image/gif;base64,R0lGODlhAQABAIAAAAUEBAAAACwAAAAAAQABAAACAkQBADs="></main></body></html>'
        )
        issues, coverage = run_axe(page, "https://example.invalid/")
        assert coverage["status"] == "completed"
        assert coverage["version"]
        assert {"button-name", "image-alt"} <= {f.evidence["rule"] for f in issues}
        assert all("html" not in f.evidence for f in issues)
    finally:
        page.close()


def test_report_import_and_regression(tmp_path):
    from scanner.comparison import compare_report
    from scanner.lighthouse_adapter import import_lighthouse
    from scanner.models import Severity, finding

    base = "https://example.invalid/"
    p = PageResult(base, checked_categories=["Reliability"])
    p.findings.append(finding("Reliability", Severity.HIGH, "Old issue", base, "Description", "Recommendation", {}))
    old = AuditReport(base, pages=[p])
    baseline, _ = write_reports(old, tmp_path)
    new_page = PageResult(base, checked_categories=["Reliability"])
    new_page.findings.append(
        finding("Reliability", Severity.LOW, "New issue", base, "Description", "Recommendation", {})
    )
    new = AuditReport(base, pages=[new_page])
    change = compare_report(new, baseline)
    assert change["new_count"] == change["no_longer_observed_count"] == 1
    new_page.limited_categories.append("Reliability")
    assert compare_report(new, baseline)["no_longer_observed_count"] == 0
    artifact = tmp_path / "lighthouse.json"
    artifact.write_text(
        json.dumps(
            {
                "finalUrl": base,
                "lighthouseVersion": "fixture",
                "categories": {"seo": {"score": 0.9}},
                "audits": {"total-blocking-time": {"numericValue": 25}},
            }
        )
    )
    assert import_lighthouse(artifact, new)["scores"] == {"seo": 90}
    artifact.write_text(json.dumps({"finalUrl": "https://outside.invalid/"}))
    assert import_lighthouse(artifact, new) == {}
