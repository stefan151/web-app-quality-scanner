from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any
from urllib.parse import urlsplit, urlunsplit


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


CATEGORIES = ("Reliability", "Performance", "UI/UX", "Accessibility", "SEO", "Security", "Privacy", "Storefront & sales")


def safe_url(url: str) -> str:
    """Avoid persisting credentials, fragments or query values in reports."""
    try:
        p = urlsplit(url)
        if p.scheme and p.scheme not in {"http", "https"}:
            return f"{p.scheme}:[redacted]"
        return urlunsplit((p.scheme, p.netloc.rsplit("@", 1)[-1], p.path, "[redacted]" if p.query else "", ""))
    except ValueError:
        return "[invalid URL]"


def safe_message(message: str, limit: int = 200) -> str:
    """Redact URL queries and recognizable credential fields in browser messages."""
    message = re.sub(r'https?://[^\s<>"\']+', lambda match: safe_url(match.group()), message)
    message = re.sub(r"(?i)\b(bearer)\s+[^\s,;]+", r"\1 [redacted]", message)
    message = re.sub(
        r'(?i)\b(password|passwd|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|authorization)\s*[:=]\s*["\']?[^\s,;"\']+',
        r"\1=[redacted]",
        message,
    )
    return message[:limit]


@dataclass(frozen=True, slots=True)
class Finding:
    category: str
    severity: Severity
    title: str
    url: str
    description: str
    recommendation: str
    evidence: dict[str, Any]
    owasp: str | None = None


def finding(
    category: str,
    severity: Severity,
    title: str,
    url: str,
    description: str,
    recommendation: str,
    evidence: dict[str, Any],
    owasp: str | None = None,
) -> Finding:
    return Finding(category, severity, title, safe_url(url), description, recommendation, evidence, owasp)


@dataclass(slots=True)
class PageResult:
    url: str
    status: int | None = None
    final_url: str | None = None
    title: str = ""
    metrics: dict[str, float | None] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    screenshots: list[str] = field(default_factory=list)
    checked_categories: list[str] = field(default_factory=list)
    limited_categories: list[str] = field(default_factory=list)
    checks: dict[str, Any] = field(default_factory=dict)
    skipped_reason: str | None = None


@dataclass(slots=True)
class AuditReport:
    target: str
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    pages: list[PageResult] = field(default_factory=list)
    imported_findings: list[Finding] = field(default_factory=list)
    api_findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    limits: dict[str, int] = field(default_factory=dict)
    scan_mode: str = "passive"
    verification_requests: int = 0
    verification_stopped: bool = False
    crawl_stopped: bool = False
    browser: str = "chromium"
    comparison: dict[str, Any] = field(default_factory=dict)
    external_measurements: dict[str, Any] = field(default_factory=dict)

    @property
    def findings(self) -> list[Finding]:
        return [f for p in self.pages for f in p.findings] + self.imported_findings + self.api_findings
