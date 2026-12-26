"""Compare observations only where both audits completed unrestricted checks."""

import json
from pathlib import Path

from .models import AuditReport


def compare_report(report: AuditReport, path: Path) -> dict:
    try:
        if path.stat().st_size > 10_000_000:
            raise ValueError("baseline too large")
        previous = json.loads(path.read_text(encoding="utf-8"))
        if previous["target"] != report.target or previous.get("browser", "chromium") != report.browser:
            raise ValueError("baseline target or browser differs")
        if previous.get("scan_mode", "passive") != report.scan_mode:
            raise ValueError("baseline scan mode differs")
        old_pages = {p["url"]: p for p in previous["pages"] if not p.get("skipped_reason")}
        current = {p.url: p for p in report.pages if not p.skipped_reason}
        comparable = set()
        for url in old_pages.keys() & current.keys():
            old, new = old_pages[url], current[url]
            categories = set(old.get("checked_categories", [])) & set(new.checked_categories)
            categories -= set(old.get("limited_categories", [])) | set(new.limited_categories)
            if old.get("checks", {}).get("axe") != new.checks.get("axe"):
                # Different engine versions, status or options can change the rule inventory.
                a, b = old.get("checks", {}).get("axe") or {}, new.checks.get("axe") or {}
                if (a.get("version"), a.get("status")) != (b.get("version"), b.get("status")):
                    categories.discard("Accessibility")
            comparable.update((url, category) for category in categories)
        before = {
            (p["url"], f["category"], f["title"])
            for p in old_pages.values()
            for f in p.get("findings", [])
            if (p["url"], f["category"]) in comparable and f.get("severity") != "INFO"
        }
        after = {
            (p.url, f.category, f.title)
            for p in current.values()
            for f in p.findings
            if (p.url, f.category) in comparable and f.severity.value != "INFO"
        }
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        report.warnings.append(
            f"Baseline comparison unavailable ({type(exc).__name__}). Use a matching audit JSON file."
        )
        return {}

    def rows(items: set[tuple[str, str, str]]) -> list[dict]:
        return [{"url": url, "category": cat, "title": title} for url, cat, title in sorted(items)[:500]]

    return {
        "baseline_date": previous.get("generated_at"),
        "comparable_page_categories": len(comparable),
        "new": rows(after - before),
        "no_longer_observed": rows(before - after),
        "persisting": rows(before & after),
        "new_count": len(after - before),
        "no_longer_observed_count": len(before - after),
        "persisting_count": len(before & after),
    }
