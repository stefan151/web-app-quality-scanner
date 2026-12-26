from __future__ import annotations

from playwright.sync_api import Page

from .checks_reliability import NetworkLog
from .models import Finding, Severity, finding

OBSERVER_SCRIPT = """() => {
 window.__qaVitals = {lcp_ms: null, cls: null};
 try { new PerformanceObserver(l => {for (const e of l.getEntries()) window.__qaVitals.lcp_ms = e.startTime;}).observe({type:'largest-contentful-paint', buffered:true}); } catch {}
 try { let windows = [], current = null; const observer=new PerformanceObserver(l => {for(const e of l.getEntries()){if(e.hadRecentInput) continue; if(!current || e.startTime-current.last>1000 || e.startTime-current.first>5000){current={first:e.startTime,last:e.startTime,value:0}; windows.push(current);} current.last=e.startTime; current.value+=e.value;} window.__qaVitals.cls=Math.max(0,...windows.map(w=>w.value));}); if(PerformanceObserver.supportedEntryTypes.includes('layout-shift')){window.__qaVitals.cls=0;observer.observe({type:'layout-shift',buffered:true});} } catch {}
}"""


def check_performance(page: Page, url: str, log: NetworkLog) -> tuple[dict[str, float | None], list[Finding]]:
    data = page.evaluate("""() => {const n=performance.getEntriesByType('navigation')[0];
      const resources=performance.getEntriesByType('resource');
      return {metrics:{ttfb_ms:n ? n.responseStart-n.requestStart:null,dcl_ms:n?.domContentLoadedEventEnd || null,
        load_ms:n?.loadEventEnd || null, fcp_ms:performance.getEntriesByName('first-contentful-paint')[0]?.startTime ?? null,
        observed_resource_count:resources.length, observed_encoded_resource_bytes:resources.reduce((sum,r)=>sum+r.encodedBodySize,0),
        ...(window.__qaVitals || {lcp_ms:null,cls:null})},
        resources:performance.getEntriesByType('resource').map(r=>({url:r.name,size:r.encodedBodySize}))};}""")
    metrics = {k: round(v, 3) if isinstance(v, (int, float)) else None for k, v in data["metrics"].items()}
    result: list[Finding] = []

    def add(title: str, severity: Severity, desc: str, recommendation: str, evidence: dict) -> None:
        result.append(finding("Performance", severity, title, url, desc, recommendation, evidence))

    for metric, limit in (
        ("ttfb_ms", 800),
        ("dcl_ms", 2500),
        ("load_ms", 4000),
        ("fcp_ms", 1800),
        ("lcp_ms", 2500),
        ("cls", 0.1),
    ):
        value = metrics.get(metric)
        if value is not None and value > limit:
            add(
                f"Elevated {metric}",
                Severity.MEDIUM,
                "A single synthetic browser measurement exceeded the review threshold.",
                "Profile the page and validate with real-user data.",
                {"metric": metric, "value": value, "threshold": limit},
            )
    from .models import safe_url

    sizes = {safe_url(x["url"]): x["size"] for x in data["resources"]}
    seen: set[str] = set()
    for item in log.responses:
        resource, headers = item["url"], item["headers"]
        if (
            resource in seen
            or not 200 <= item["status"] < 300
            or item["type"] not in {"script", "stylesheet", "image", "font", "media"}
        ):
            continue
        seen.add(resource)
        length = headers.get("content-length", "")
        size = max(sizes.get(resource, 0), int(length) if length.isdecimal() else 0)
        if size > 500_000:
            add(
                "Heavy static asset",
                Severity.MEDIUM,
                "An individual asset exceeds 500 KB.",
                "Optimize or split the asset.",
                {"resource": resource, "bytes": size},
            )
        if not headers.get("cache-control"):
            add(
                "Missing static cache policy",
                Severity.LOW,
                "Static resource has no Cache-Control header.",
                "Set an appropriate cache policy for versioned static assets.",
                {"resource": resource, "cache-control": "absent"},
            )
        if item["type"] in {"script", "stylesheet"} and size >= 1024 and not headers.get("content-encoding"):
            add(
                "Missing text asset compression",
                Severity.LOW,
                "A CSS or JavaScript response lacks a compression header.",
                "Consider Brotli or gzip for compressible resources.",
                {"resource": resource, "content-encoding": "absent"},
            )
    return metrics, result
