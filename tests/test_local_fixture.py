import json
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest

from scanner.checks_reliability import NetworkLog
from scanner.checks_security import check_security
from scanner.crawler import Crawler, RobotsPolicy, ScanConfig, canonical, validate_target
from scanner.models import safe_message
from scanner.reporter import write_reports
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
