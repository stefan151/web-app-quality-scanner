from __future__ import annotations

import json
from base64 import b64encode
from collections import Counter
from dataclasses import asdict
from html import escape
from pathlib import Path

from .models import CATEGORIES, AuditReport, Severity


def summary(report: AuditReport) -> dict:
    counts = Counter(f.severity.value for f in report.findings)
    categories: dict[str, dict] = {}
    for category in CATEGORIES:
        stats = {"pass": 0, "warn": 0, "fail": 0, "limited": 0, "not_checked": 0, "findings": 0}
        for p in report.pages:
            issues = [f for f in p.findings if f.category == category]
            stats["findings"] += len(issues)
            if any(f.severity in {Severity.HIGH, Severity.CRITICAL} for f in issues):
                stats["fail"] += 1
            elif any(f.severity in {Severity.MEDIUM, Severity.LOW} for f in issues):
                stats["warn"] += 1
            elif category in p.checked_categories and not p.skipped_reason and category in p.limited_categories:
                stats["limited"] += 1
            elif category in p.checked_categories and not p.skipped_reason:
                stats["pass"] += 1
            else:
                stats["not_checked"] += 1
        stats["imported_findings"] = sum(f.category == category for f in report.imported_findings)
        stats["unrestricted_checks"] = sum(
            category in p.checked_categories and category not in p.limited_categories and not p.skipped_reason
            for p in report.pages
        )
        categories[category] = stats
    covered = [
        (p, cat)
        for p in report.pages
        if not p.skipped_reason
        for cat in p.checked_categories
        if cat not in p.limited_categories
    ]
    # One category/page outcome, not a deduction for each repeated element.
    scores = []
    for p, cat in covered:
        levels = {f.severity for f in p.findings if f.category == cat}
        scores.append(
            0
            if levels & {Severity.HIGH, Severity.CRITICAL}
            else 50
            if levels & {Severity.MEDIUM, Severity.LOW}
            else 100
        )
    groups = {}
    for f in report.findings:
        key = (f.category, f.title)
        group = groups.setdefault(
            key,
            {"category": f.category, "title": f.title, "severity": f.severity.value, "pages": set(), "observations": 0},
        )
        group["pages"].add(f.url)
        group["observations"] += 1
        if list(Severity).index(f.severity) < list(Severity).index(Severity(group["severity"])):
            group["severity"] = f.severity.value
    priorities = sorted(
        ({**g, "pages": len(g["pages"])} for g in groups.values() if g["severity"] != "INFO"),
        key=lambda g: (list(Severity).index(Severity(g["severity"])), -g["pages"], g["title"]),
    )[:10]
    return {
        "scan_mode": report.scan_mode,
        "verification_requests": report.verification_requests,
        "pages_attempted": len(report.pages),
        "pages_completed": sum(not p.skipped_reason for p in report.pages),
        "pages_with_coverage_limits": sum(bool(p.limited_categories) for p in report.pages),
        "findings_total": len(report.findings),
        "api_observations": len(report.api_findings),
        "severity": {s.value: counts[s.value] for s in Severity},
        "categories": categories,
        "quality_score": round(sum(scores) / len(scores)) if scores else None,
        "score_coverage": {"unrestricted_checks": len(scores), "possible_checks": len(report.pages) * len(CATEGORIES)},
        "priority_issues": priorities,
    }


def render_html(report: AuditReport, directory: Path) -> str:
    s = summary(report)

    def esc(value: object) -> str:
        return escape(str(value), quote=True)

    badges = "".join(
        f'<button class="badge {level}" data-filter="{level}">{level} · {count}</button>'
        for level, count in s["severity"].items()
    )
    rows = "".join(
        f"<tr><th>{esc(cat)}</th>"
        + "".join(
            f"<td>{values[k]}</td>"
            for k in ("pass", "warn", "fail", "limited", "not_checked", "findings", "imported_findings")
        )
        + "</tr>"
        for cat, values in s["categories"].items()
    )
    findings = []
    for f in sorted(report.findings, key=lambda f: list(Severity).index(f.severity)):
        findings.append(
            f'<article data-severity="{f.severity.value}"><div class="kicker"><span class="badge {f.severity.value}">{f.severity.value}</span> {esc(f.category)} {" · " + esc(f.owasp) if f.owasp else ""}</div><h3>{esc(f.title)}</h3><p class="url">{esc(f.url)}</p><p>{esc(f.description)}</p><div><b>Recommendation</b><p>{esc(f.recommendation)}</p></div><details><summary>Evidence</summary><pre>{esc(json.dumps(f.evidence, ensure_ascii=False, indent=2))}</pre></details></article>'
        )
    timing_thresholds = {
        "ttfb_ms": (800, 1800), "dcl_ms": (1500, 3000), "load_ms": (3000, 5000),
        "fcp_ms": (1800, 3000), "lcp_ms": (2500, 4000), "cls": (0.1, 0.25),
    }

    def measurement(key, value):
        if value is None or (key.endswith("_ms") and value <= 0):
            return "-"
        if key not in timing_thresholds:
            return value
        good, poor = timing_thresholds[key]
        label = "Good" if value <= good else "Needs improvement" if value <= poor else "Poor"
        unit = "" if key == "cls" else " ms"
        return f"{value:g}{unit} · {label}"

    page_rows = []
    images = []
    for p in report.pages:
        page_rows.append(
            "<tr>"
            + "".join(
                f"<td>{esc(v)}</td>"
                for v in [
                    p.url,
                    p.status or "—",
                    p.skipped_reason or ("Completed with restrictions" if p.limited_categories else "Completed"),
                    *[
                        p.metrics.get(k) if p.metrics.get(k) is not None else "—"
                        for k in (
                            "ttfb_ms",
                            "dcl_ms",
                            "load_ms",
                            "fcp_ms",
                            "lcp_ms",
                            "cls",
                            "observed_resource_count",
                            "observed_encoded_resource_bytes",
                        )
                    ],
                ]
            )
            + "</tr>"
        )
        for rel in p.screenshots:
            path = directory / rel
            if path.is_file() and path.resolve().is_relative_to((directory / "assets").resolve()):
                encoded = b64encode(path.read_bytes()).decode("ascii")
                images.append(
                    f'<figure><img alt="Viewport evidence for {esc(p.url)}" src="data:image/png;base64,{encoded}"><figcaption>{esc(p.url)} · {esc(path.name)}</figcaption></figure>'
                )
    warnings = "".join(f"<li>{esc(w)}</li>" for w in report.warnings)
    priorities = "".join(
        f"<tr><td>{esc(p['severity'])}</td><td>{esc(p['title'])}</td><td>{p['pages']}</td><td>{p['observations']}</td></tr>"
        for p in s["priority_issues"]
    )
    score = s["quality_score"] if s["quality_score"] is not None else "N/A"
    coverage = s["score_coverage"]
    comparison = ""
    if report.comparison:
        comparison = (
            "<h2>Changes since previous audit</h2><p>Only unrestricted checks on matching pages and browser configurations are compared. No longer observed does not prove a fix.</p>"
            + "".join(
                f"<h3>{esc(label.replace('_', ' ').title())} ({report.comparison.get(label + '_count', 0)})</h3><ul>"
                + "".join(
                    f"<li>{esc(row['title'])} — {esc(row['url'])}</li>"
                    for row in report.comparison.get(label, [])[:100]
                )
                + "</ul>"
                for label in ("new", "no_longer_observed", "persisting")
            )
        )
    lighthouse = (
        "<h2>External performance measurements</h2><p>Imported separately; not used in this scanner’s quality score.</p><pre>"
        + esc(json.dumps(report.external_measurements, indent=2))
        + "</pre>"
        if report.external_measurements
        else ""
    )
    axe_rows = "".join(
        f"<tr><td>{esc(p.url)}</td><td>{esc(p.checks['axe'].get('status'))}</td><td>{esc(p.checks['axe'].get('version', '-'))}</td><td>{esc(p.checks['axe'].get('violated_rules', '-'))}</td><td>{esc(', '.join(p.checks['axe'].get('manual_review_rules', [])))}</td></tr>"
        for p in report.pages
        if "axe" in p.checks
    )
    axe_section = (
        '<h2>Accessibility engine coverage</h2><p>Automated rules do not establish WCAG conformance. Incomplete rules require manual review.</p><div class="scroll"><table><thead><tr><th>Page</th><th>Status</th><th>Engine version</th><th>Violations</th><th>Manual review rules</th></tr></thead><tbody>'
        + axe_rows
        + "</tbody></table></div>"
        if axe_rows
        else ""
    )
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>Web quality audit | LexBench</title>
<style>body{{margin:0;background:#f4f7fa;color:#172b3a;font:15px/1.55 system-ui,sans-serif}}main{{max-width:1100px;margin:auto;padding:36px 20px}}header{{background:#102d3c;color:white;padding:30px;border-radius:15px}}h1{{font-size:34px;margin:5px 0;line-height:1.2}}h2{{margin-top:34px}}h3{{margin:8px 0;font-size:19px}}p{{margin:8px 0}}.muted{{color:#b8d3df}}.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-top:18px}}.card,article,figure,.scroll{{background:white;border:1px solid #dce4eb;border-radius:10px;padding:17px}}.card strong{{display:block;font-size:28px}}.badge{{display:inline-block;border:0;border-radius:20px;padding:6px 10px;font-weight:700;font-size:12px;color:#264055;background:#eef3f6}}button{{cursor:pointer}}button[aria-pressed=true]{{outline:2px solid #172b3a;outline-offset:2px}}.CRITICAL,.HIGH{{background:#fbe0e0;color:#a31f25}}.MEDIUM{{background:#fff0d5;color:#865000}}.LOW{{background:#e5effc;color:#265e99}}.INFO{{background:#e5e9ee;color:#4f5b66}}.filters{{display:flex;gap:8px;flex-wrap:wrap}}.scroll{{overflow-x:auto;margin:12px 0}}table{{border-collapse:collapse;width:100%;text-align:left}}th,td{{padding:10px;border-bottom:1px solid #e5e9ee;vertical-align:top;overflow-wrap:anywhere}}article{{margin:12px 0;overflow-wrap:anywhere}}.kicker,.url,figcaption{{font-size:13px;color:#526875;overflow-wrap:anywhere}}details{{margin-top:12px}}summary{{cursor:pointer;font-weight:600}}pre{{background:#f5f7fa;padding:12px;white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px}}.evidence{{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:14px}}figure{{margin:0}}figure img{{width:100%;height:auto}}footer{{margin-top:30px;font-size:13px;color:#526875}}[hidden]{{display:none!important}}</style></head>
<body><main><header><div class="muted">LEXBENCH / WEB QUALITY AUDIT</div><h1>Website audit scorecard</h1><p>{esc(report.target)}</p><p class="muted">Generated {esc(report.generated_at)} · Mode: {esc(report.scan_mode)} · Verification requests: {report.verification_requests}</p></header>
<div class="cards"><div class="card"><strong>{s["pages_attempted"]}</strong>Pages attempted</div><div class="card"><strong>{s["pages_completed"]}</strong>Pages completed</div><div class="card"><strong>{s["findings_total"]}</strong>Observations</div><div class="card"><strong>{score}</strong>Quality score (out of 100)</div></div>
<p>Browser: {esc(report.browser)}. Score covers {coverage["unrestricted_checks"]} of {coverage["possible_checks"]} page/category checks. Each unrestricted check contributes 100 for pass, 50 for warning or 0 for failure. This is a review index, not a benchmark or certification.</p>
<h2>Priorities</h2><div class="scroll"><table><thead><tr><th>Severity</th><th>Issue</th><th>Affected URLs</th><th>Observations</th></tr></thead><tbody>{priorities or '<tr><td colspan="4">No non-informational observations recorded.</td></tr>'}</tbody></table></div>
<h2>Quality coverage</h2><p>Counts are page-level outcomes; imported observations are separate. Pass means no warning or failure was recorded by the checks performed, not certification. Limited means no warning or failure was recorded, but render-affecting requests were blocked. Warnings and failures may also be affected by these restrictions; review the page coverage before interpreting them.</p><div class="scroll"><table><thead><tr><th>Category</th><th>Pass</th><th>Warn</th><th>Fail</th><th>Limited</th><th>Not checked</th><th>Findings</th><th>Imported</th></tr></thead><tbody>{rows}</tbody></table></div>
<h2>Page measurements</h2><p>Single synthetic run; interception overhead, blocked resources and bounded hydration can affect timings. Missing observations shown as -. CLS is unitless; timing values are milliseconds. Good / Needs improvement / Poor describe observed samples only. Good thresholds: TTFB 800 ms, DOM ready 1500 ms, load 3000 ms, FCP 1800 ms, LCP 2500 ms and CLS 0.1. DOM ready and load use LexBench targets; others use web.dev guidance. Resource counts and encoded bytes include only available browser timing entries, not total network transfer.</p><div class="scroll"><table><thead><tr><th>Page</th><th>Status</th><th>Coverage</th><th>TTFB</th><th>DCL</th><th>Load</th><th>FCP</th><th>LCP</th><th>CLS</th><th>Resources</th><th>Encoded bytes</th></tr></thead><tbody>{"".join(page_rows)}</tbody></table></div>
{axe_section}{lighthouse}{comparison}<h2>Findings</h2><div class="filters"><button class="badge" data-filter="ALL" aria-pressed="true">All</button>{badges}</div><p id="count" aria-live="polite">{s["findings_total"]} observations</p>{"".join(findings) or "<p>No observations recorded; review coverage above.</p>"}
<h2>Viewport evidence</h2><div class="evidence">{"".join(images) or "<p>No screenshots captured.</p>"}</div><h2>Scope notes</h2><ul>{warnings or "<li>No metadata or import warnings.</li>"}<li>Exact origin only; no form submissions, injected payloads or active exploitation.</li><li>Active mode adds bounded, unauthenticated HEAD verification on previously audited public pages, not exploit attempts.</li><li>External assets and disallowed routes are blocked. Automated read-only requests can have server-defined effects; scope must be authorized.</li></ul><footer>Passive checks and read-only verification are indicators, not confirmed vulnerabilities, compliance certification, or a replacement for a full manual penetration test. Review in context before remediation. OWASP labels reference the 2021 taxonomy for consistency.</footer></main>
<script>document.querySelectorAll('[data-filter]').forEach(b=>b.addEventListener('click',()=>{{let count=0;document.querySelectorAll('[data-filter]').forEach(x=>x.setAttribute('aria-pressed',String(x===b)));document.querySelectorAll('article[data-severity]').forEach(a=>{{a.hidden=b.dataset.filter!=='ALL'&&a.dataset.severity!==b.dataset.filter;if(!a.hidden)count++;}});document.getElementById('count').textContent=count+' observations';}}));</script></body></html>"""


def write_reports(report: AuditReport, directory: Path) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    json_path, html_path = directory / "audit_report.json", directory / "audit_report.html"
    data = {**asdict(report), "summary": summary(report), "findings": [asdict(f) for f in report.findings]}
    for path, content in (
        (json_path, json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False)),
        (html_path, render_html(report, directory)),
    ):
        temporary = path.with_suffix(path.suffix + ".tmp")
        temporary.write_text(content, encoding="utf-8")
        temporary.replace(path)
    return json_path, html_path
