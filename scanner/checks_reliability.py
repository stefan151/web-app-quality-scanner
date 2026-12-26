from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

from playwright.sync_api import Error, Page, Request, Response

from .models import AuditReport, Finding, Severity, finding, safe_message, safe_url


def exact_link(url: str) -> str | None:
    """Only compare observed, query-free HTTP links; never infer status from a normalized variant."""
    try:
        p = urlsplit(url)
        if p.scheme not in {"http", "https"} or not p.netloc or p.query or p.username or p.password:
            return None
        return urlunsplit((p.scheme, p.netloc, p.path or "/", "", ""))
    except ValueError:
        return None


def correlate_links(report: AuditReport, references: dict[str, set[str]]) -> None:
    """Use responses already collected during the crawl, without probing additional links."""
    failures = {
        p.url: p.status
        for p in report.pages
        if p.status in {404, 410} or (p.status is not None and p.status >= 500 and p.skipped_reason == "HTTP error")
        if p.final_url == p.url
    }
    for page in report.pages:
        broken = [
            {"destination": dest, "status": failures[dest]}
            for dest in sorted(references.get(page.url, set()))
            if dest in failures
        ]
        if broken:
            page.findings.append(
                finding(
                    "Reliability",
                    Severity.HIGH,
                    "Links to pages returning HTTP errors",
                    page.url,
                    "Links on this page point to destinations that returned HTTP errors during the same crawl.",
                    "Repair the destination or update the links, then rerun the audit.",
                    {"links": broken[:30], "total": len(broken)},
                )
            )


@dataclass
class NetworkLog:
    responses: list[dict] = field(default_factory=list)
    failures: list[tuple[str, str]] = field(default_factory=list)
    exceptions: list[str] = field(default_factory=list)
    console: list[str] = field(default_factory=list)
    blocked: set[str] = field(default_factory=set)

    def attach(self, page: Page) -> None:
        page.on("response", self.response)
        page.on("requestfailed", self.failed)
        page.on("pageerror", lambda e: self.exceptions.append(safe_message(str(e).split("\n", 1)[0])))
        page.on("console", lambda m: self.console.append(safe_message(m.text)) if m.type == "error" else None)

    def response(self, response: Response) -> None:
        try:
            headers = response.headers
            self.responses.append(
                {
                    "url": safe_url(response.url),
                    "status": response.status,
                    "type": response.request.resource_type,
                    "headers": {
                        k: v
                        for k, v in headers.items()
                        if k.lower()
                        in {
                            "content-type",
                            "content-length",
                            "content-encoding",
                            "cache-control",
                            "access-control-allow-origin",
                            "access-control-allow-credentials",
                        }
                    },
                }
            )
        except Error:
            # Responses may disappear when a page closes during interception.
            return

    def failed(self, request: Request) -> None:
        self.failures.append((safe_url(request.url), (request.failure or "unknown")[:100]))

    def findings(self, url: str) -> list[Finding]:
        result: list[Finding] = []
        seen: set[tuple] = set()

        def add(title: str, severity: Severity, description: str, recommendation: str, evidence: dict) -> None:
            key = (title, str(evidence))
            if key not in seen:
                seen.add(key)
                result.append(finding("Reliability", severity, title, url, description, recommendation, evidence))

        for item in self.responses:
            if item["type"] != "document" and item["status"] >= 400:
                add(
                    "Failed subresource",
                    Severity.MEDIUM,
                    "A loaded resource returned an HTTP error.",
                    "Restore the resource or correct its URL.",
                    {"resource": item["url"], "status": item["status"], "type": item["type"]},
                )
        for resource, error in self.failures:
            if resource not in self.blocked:
                add(
                    "Network request failed",
                    Severity.MEDIUM,
                    "The browser could not complete a request.",
                    "Investigate network availability and the request destination.",
                    {"resource": resource, "error": error},
                )
        for error in self.exceptions:
            add(
                "Uncaught JavaScript exception",
                Severity.HIGH,
                "A script threw an uncaught exception.",
                "Reproduce and fix the client-side exception.",
                {"message": error},
            )
        for error in self.console:
            if "ERR_BLOCKED_BY_CLIENT" not in error and "ERR_ABORTED" not in error:
                add(
                    "Browser console error",
                    Severity.LOW,
                    "The browser logged an error; impact requires review.",
                    "Inspect the console message and related functionality.",
                    {"message": error},
                )
        return result
