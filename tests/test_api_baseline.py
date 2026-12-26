import time
from urllib.parse import urljoin

import pytest
from playwright.sync_api import Error

from scanner.crawler import USER_AGENT
from scanner.models import Severity, finding, safe_url


def test_api_baseline(pytestconfig, request):
    endpoints = pytestconfig.getoption("--api-endpoint")
    if not endpoints:
        pytest.skip("No explicit API endpoints supplied")
    crawler = request.getfixturevalue("audit_session")
    if (
        crawler.report.crawl_stopped
        or crawler.report.verification_stopped
        or any(p.status == 429 for p in crawler.report.pages)
    ):
        crawler.report.warnings.append("API checks skipped after scan access restriction or rate limit.")
        return
    context = crawler.browser.new_context(service_workers="block", user_agent=USER_AGENT)
    try:
        for endpoint in dict.fromkeys(endpoints):
            url = urljoin(crawler.target, endpoint)
            if not crawler.scope.permits(url):
                crawler.report.warnings.append(f"API endpoint excluded by scope: {safe_url(url)}")
                continue
            response = None
            try:
                start = time.monotonic()
                response = context.request.get(url, timeout=5000, max_redirects=0)
                ms = round((time.monotonic() - start) * 1000)
                status = response.status
                severity = Severity.INFO if status < 400 or status in {403, 429, 503} else Severity.MEDIUM
                crawler.report.api_findings.append(
                    finding(
                        "Reliability",
                        severity,
                        "API baseline response",
                        url,
                        "A single read-only GET response was observed; response body was not audited.",
                        "Review status, content type and timing against the agreed API contract.",
                        {
                            "status": status,
                            "content_type": response.headers.get("content-type", "absent"),
                            "elapsed_ms": ms,
                            "redirect_followed": False,
                        },
                    )
                )
                if status == 429:
                    crawler.report.warnings.append("API rate limit detected; remaining endpoints skipped.")
                    break
            except Error:
                crawler.report.api_findings.append(
                    finding(
                        "Reliability",
                        Severity.MEDIUM,
                        "API baseline request failed",
                        url,
                        "The read-only request did not complete.",
                        "Verify connectivity and endpoint availability.",
                        {"timeout_ms": 5000},
                    )
                )
            finally:
                if response:
                    response.dispose()
                time.sleep(crawler.config.delay_ms / 1000)
    finally:
        context.close()
