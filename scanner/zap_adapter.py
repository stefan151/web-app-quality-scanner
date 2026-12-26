from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlsplit

from .models import AuditReport, Finding, Severity, finding

RISKS = {
    "0": Severity.INFO,
    "1": Severity.LOW,
    "2": Severity.MEDIUM,
    "3": Severity.HIGH,
    "informational": Severity.INFO,
    "info": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}


def ingest_zap(path: Path, report: AuditReport) -> list[Finding]:
    """Import existing reports only; never launch ZAP or replay alert requests."""
    out: list[Finding] = []
    seen = {(f.title, f.url) for f in report.findings}
    target = urlsplit(report.target)
    try:
        if path.stat().st_size > 20_000_000:
            raise ValueError("file size limit")
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        sites = data.get("site", [])
        if not isinstance(sites, list):
            raise ValueError("unexpected schema")
        for site in sites:
            for alert in site.get("alerts", []):
                title = str(alert.get("alert") or alert.get("name") or "ZAP alert")[:250]
                risk = str(alert.get("riskcode", alert.get("riskdesc", "0"))).lower().split()[0]
                severity = RISKS.get(risk, Severity.INFO)
                for instance in alert.get("instances") or [{"uri": site.get("@name", "")}]:
                    uri = str(instance.get("uri", ""))
                    p = urlsplit(uri)
                    if (p.scheme, p.netloc.lower()) != (target.scheme, target.netloc.lower()):
                        continue
                    f = finding(
                        "Security",
                        severity,
                        title,
                        uri,
                        "Imported ZAP alert; scan mode and exploitability have not been independently verified.",
                        "Review the originating authorized report and validate applicability.",
                        {
                            "source": "OWASP ZAP JSON",
                            "risk": risk,
                            "plugin_id": str(alert.get("pluginid", "")),
                            "cwe_id": str(alert.get("cweid", "")),
                            "parameter": str(instance.get("param", ""))[:100],
                            "confidence": str(alert.get("confidence", "")),
                        },
                    )
                    key = (f.title, f.url)
                    if key not in seen:
                        out.append(f)
                        seen.add(key)
    except (OSError, ValueError, TypeError, AttributeError, KeyError, IndexError):
        report.warnings.append("ZAP JSON missing, malformed, oversized, or unsupported; import skipped.")
        return []
    return out
