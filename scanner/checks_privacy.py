"""Describe blocked external dependencies without contacting their hosts."""

from collections import Counter
from urllib.parse import urlsplit

from .models import Finding, Severity, finding


def check_external_dependencies(url: str, blocked: set[str]) -> list[Finding]:
    origin = urlsplit(url)
    hosts = Counter()
    for item in blocked:
        try:
            p = urlsplit(item)
            if p.scheme in {"https", "http"} and p.hostname and (p.scheme, p.netloc) != (origin.scheme, origin.netloc):
                hosts[p.hostname] += 1
        except ValueError:
            continue
    if not hosts:
        return []
    return [
        finding(
            "Privacy",
            Severity.INFO,
            "External dependencies excluded from audit",
            url,
            "The page attempted to load resources from other origins. These requests were blocked; no tracking or consent conclusion can be drawn.",
            "Review vendor purposes, data transfers and consent behavior in an authorized normal-browser test.",
            {"host_count": len(hosts), "hosts": dict(hosts.most_common(25)), "requests_sent": False},
        )
    ]
