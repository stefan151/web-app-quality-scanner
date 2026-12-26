"""Opt-in, bounded HTTP verification of already observed public documents.

No payloads, request bodies, guessed paths, credentials, or redirect following.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import urlsplit

from playwright.sync_api import Browser, Error

from .models import AuditReport, PageResult, Severity, finding

ACTIVE_REQUEST_CAP = 20
PROBE_ORIGIN = "https://qa-verification.invalid"
STOP_STATUSES = {401, 403, 429, 503}
REVIEW_HEADERS = (
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "referrer-policy",
    "x-frame-options",
    "cache-control",
)


class ScopedTarget(Protocol):
    robots: object | None

    def permits(self, url: str) -> bool: ...


@dataclass(frozen=True, slots=True)
class Observation:
    status: int | None
    headers: dict[str, str]
    elapsed_ms: int


def head_probe(browser: Browser, url: str, user_agent: str, probe_origin: str | None = None) -> Observation:
    """One unauthenticated HEAD; only selected non-secret response headers are retained."""
    context = browser.new_context(user_agent=user_agent, service_workers="block")
    response = None
    started = time.monotonic()
    try:
        headers = {"Origin": probe_origin} if probe_origin else {}
        response = context.request.head(url, headers=headers, timeout=5000, max_redirects=0, max_retries=0)
        selected = {
            k.lower(): v
            for k, v in response.headers.items()
            if k.lower() in (*REVIEW_HEADERS, "access-control-allow-origin", "access-control-allow-credentials", "vary")
        }
        return Observation(response.status, selected, round((time.monotonic() - started) * 1000))
    except Error:
        return Observation(None, {}, round((time.monotonic() - started) * 1000))
    finally:
        if response is not None:
            response.dispose()
        context.close()


def eligible(page: PageResult, scope: ScopedTarget) -> bool:
    # Verify only a successful, unredirected URL that was actually audited.
    return (
        not page.skipped_reason
        and page.status is not None
        and 200 <= page.status < 300
        and page.final_url == page.url
        and not urlsplit(page.url).query
        and scope.permits(page.url)
    )


def record_comparison(page: PageResult, baseline: Observation, probe: Observation) -> None:
    if (
        probe.headers.get("access-control-allow-origin") == PROBE_ORIGIN
        and baseline.headers.get("access-control-allow-origin") != PROBE_ORIGIN
    ):
        credentials = probe.headers.get("access-control-allow-credentials", "").lower() == "true"
        page.findings.append(
            finding(
                "Security",
                Severity.MEDIUM if credentials else Severity.LOW,
                "CORS origin reflected in read-only verification",
                page.url,
                "An unauthenticated HEAD response echoed a synthetic Origin value. This does not demonstrate authenticated data exposure or a confirmed exploit.",
                "Review the origin allowlist, credential policy and endpoint sensitivity.",
                {
                    "method": "HEAD",
                    "origin": PROBE_ORIGIN,
                    "baseline_allow_origin": baseline.headers.get("access-control-allow-origin"),
                    "observed_allow_origin": PROBE_ORIGIN,
                    "credentials_allowed": credentials,
                    "status": probe.status,
                },
                "A05:2021 Security Misconfiguration",
            )
        )
    present_before = {h for h in REVIEW_HEADERS if baseline.headers.get(h)}
    present_after = {h for h in REVIEW_HEADERS if probe.headers.get(h)}
    if present_before != present_after:
        page.findings.append(
            finding(
                "Security",
                Severity.INFO,
                "Response header variation on HEAD",
                page.url,
                "Security or cache header presence differed between the two unauthenticated HEAD requests.",
                "Confirm whether the variation is intended; verify equivalent GET behavior manually.",
                {
                    "method": "HEAD",
                    "baseline_status": baseline.status,
                    "origin_status": probe.status,
                    "headers_only_in_baseline": sorted(present_before - present_after),
                    "headers_only_in_origin_response": sorted(present_after - present_before),
                },
            )
        )


def run_active_verification(
    browser: Browser, scope: ScopedTarget, report: AuditReport, delay_ms: int, user_agent: str
) -> None:
    if report.scan_mode != "active":
        return
    if any(p.status in STOP_STATUSES for p in report.pages):
        report.warnings.append(
            "Active verification skipped after a blocked, authenticated, unavailable, or rate-limited crawl response."
        )
        report.verification_stopped = True
        return
    delay = max(delay_ms / 1000, float(getattr(scope.robots, "delay", 0)))
    if delay > 60:
        report.warnings.append("Active verification skipped due to robots crawl delay.")
        report.verification_stopped = True
        return
    for page in report.pages:
        if report.verification_requests + 2 > ACTIVE_REQUEST_CAP:
            report.warnings.append("Active verification request budget reached; remaining pages not verified.")
            break
        if not eligible(page, scope):
            continue
        baseline = head_probe(browser, page.url, user_agent)
        report.verification_requests += 1
        page.findings.append(
            finding(
                "Reliability",
                Severity.INFO,
                "HEAD availability verification",
                page.url,
                "A single unauthenticated HEAD request checked the previously observed public document. HEAD support is optional.",
                "Review unexpected status differences in context.",
                {
                    "method": "HEAD",
                    "get_status": page.status,
                    "head_status": baseline.status,
                    "elapsed_ms": baseline.elapsed_ms,
                },
            )
        )
        if baseline.status in STOP_STATUSES:
            report.verification_stopped = True
            report.warnings.append(
                "Active verification stopped after a blocked, unavailable, or rate-limited response."
            )
            break
        time.sleep(delay)
        if baseline.status is None or not 200 <= baseline.status < 300:
            continue  # Do not retry or follow redirects; unsupported HEAD is not a vulnerability.
        probe = head_probe(browser, page.url, user_agent, PROBE_ORIGIN)
        report.verification_requests += 1
        if probe.status in STOP_STATUSES:
            report.verification_stopped = True
            report.warnings.append(
                "Active verification stopped after a blocked, unavailable, or rate-limited response."
            )
            break
        if probe.status is not None and 200 <= probe.status < 300:
            record_comparison(page, baseline, probe)
        time.sleep(delay)
