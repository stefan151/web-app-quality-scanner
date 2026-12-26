"""Import independent Lighthouse results; never start an uncontrolled browser scan."""

import json
import math
from pathlib import Path
from urllib.parse import urlsplit

from .models import AuditReport, safe_url


def import_lighthouse(path: Path, report: AuditReport) -> dict:
    try:
        if path.stat().st_size > 20_000_000:
            raise ValueError("file too large")
        data = json.loads(path.read_text(encoding="utf-8"))
        url = data.get("finalDisplayedUrl") or data.get("finalUrl")
        target, final = urlsplit(report.target), urlsplit(url)
        if (target.scheme, target.netloc) != (final.scheme, final.netloc) or final.username or final.password:
            raise ValueError("different origin")
        if data.get("runtimeError"):
            raise ValueError("Lighthouse run incomplete")
        scores = {}
        for key in ("performance", "accessibility", "best-practices", "seo"):
            value = data.get("categories", {}).get(key, {}).get("score")
            if isinstance(value, (int, float)) and not isinstance(value, bool) and 0 <= value <= 1:
                scores[key] = round(value * 100)
        metrics = {}
        for key in (
            "first-contentful-paint",
            "largest-contentful-paint",
            "total-blocking-time",
            "cumulative-layout-shift",
            "speed-index",
        ):
            value = data.get("audits", {}).get(key, {}).get("numericValue")
            if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value >= 0:
                metrics[key] = round(value, 3)
        return {
            "url": safe_url(url),
            "version": str(data.get("lighthouseVersion", "unknown"))[:40],
            "scores": scores,
            "metrics": metrics,
            "source": "Imported Lighthouse report",
        }
    except (OSError, ValueError, TypeError, AttributeError):
        report.warnings.append("Lighthouse import unavailable. Supply a completed JSON report from the audited origin.")
        return {}
