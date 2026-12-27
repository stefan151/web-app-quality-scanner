from __future__ import annotations

import ipaddress
import re
import socket
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit
from xml.etree import ElementTree

from playwright.sync_api import APIRequestContext, Browser, Error, Page, Route

from .checks_a11y_seo import check_a11y_seo
from .checks_active import ACTIVE_REQUEST_CAP, run_active_verification
from .checks_axe import merge_axe, run_axe
from .checks_performance import OBSERVER_SCRIPT, check_performance
from .checks_privacy import check_external_dependencies
from .checks_quality import check_quality
from .checks_reliability import NetworkLog, correlate_links, exact_link
from .checks_security import check_security
from .checks_storefront import check_storefront
from .checks_ui_ux import VIEWPORTS, check_ui
from .models import CATEGORIES, AuditReport, PageResult, Severity, finding, safe_url

USER_AGENT = "LexBench-QA-Audit/1.2"
MAX_REQUESTS_PER_PAGE = 100
MAX_REDIRECTS = 5
MAX_METADATA_BYTES = 1_000_000
ACTION_PATH = re.compile(
    r"(?:^|/)(?:logout|log-out|signout|sign-out|delete|remove|unsubscribe|checkout|purchase|destroy)(?:/|$)", re.I
)


def public_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return address.is_global and not (address.is_multicast or address.is_reserved or address.is_unspecified)


def action_path(path: str) -> bool:
    return bool(ACTION_PATH.search(unquote(path)))


def origin(url: str) -> tuple[str, str]:
    p = urlsplit(url)
    return p.scheme.lower(), p.netloc.lower()


def validate_target(url: str, allow_local: bool = False) -> str:
    p = urlsplit(url)
    if (
        p.scheme not in {"http", "https"}
        or not p.hostname
        or p.username is not None
        or p.password is not None
        or "\\" in url
        or any(ord(c) <= 32 for c in url)
    ):
        raise ValueError("Target must be an absolute HTTP(S) URL without credentials or whitespace.")
    try:
        addresses = {
            ipaddress.ip_address(r[4][0])
            for r in socket.getaddrinfo(
                p.hostname, p.port or (443 if p.scheme == "https" else 80), type=socket.SOCK_STREAM
            )
        }
    except (OSError, ValueError) as exc:
        raise ValueError("Target host could not be resolved or has an invalid port.") from exc
    if not addresses or any(not public_address(ip) and not (allow_local and ip.is_loopback) for ip in addresses):
        raise ValueError("Non-public addresses are rejected (explicit local mode permits loopback only).")
    return urlunsplit((p.scheme, p.netloc, p.path or "/", "", ""))


def canonical(url: str, base: str) -> str | None:
    try:
        p = urlsplit(urljoin(base, url))
        if (
            p.scheme not in {"http", "https"}
            or p.username
            or p.password
            or origin(p.geturl()) != origin(base)
            or action_path(p.path)
        ):
            return None
        return urlunsplit((p.scheme, p.netloc, p.path or "/", "", ""))
    except ValueError:
        return None


def dedup_key(url: str) -> str:
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc.lower(), p.path.rstrip("/") or "/", "", ""))


@dataclass(frozen=True)
class ScanConfig:
    target: str
    max_pages: int = 15
    delay_ms: int = 300
    report_dir: Path = Path("reports")
    allow_local: bool = False
    scan_mode: str = "passive"
    confirm_authorized: bool = False
    axe: bool = False

    def __post_init__(self) -> None:
        if not 1 <= self.max_pages <= 50 or not 300 <= self.delay_ms <= 60_000:
            raise ValueError("max-pages must be 1–50; delay-ms must be 300–60000.")
        if self.scan_mode not in {"passive", "active"}:
            raise ValueError("scan-mode must be passive or active.")
        if self.scan_mode == "active" and not self.confirm_authorized:
            raise ValueError("Active verification requires --confirm-authorized for the exact target origin.")


class RobotsPolicy:
    """Conservative matching of user-agent groups, wildcard rules and end anchors."""

    def __init__(self, text: str) -> None:
        groups: list[tuple[list[str], list[tuple[bool, str]], float]] = []
        agents: list[str] = []
        rules: list[tuple[bool, str]] = []
        delay = 0.0
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].strip()
            key, sep, value = line.partition(":")
            key, value = key.strip().lower(), value.strip()
            if not sep:
                continue
            if key == "user-agent":
                if rules or delay:
                    groups.append((agents, rules, delay))
                    agents, rules, delay = [], [], 0.0
                agents.append(value.lower())
            elif agents and key in {"allow", "disallow"} and value:
                rules.append((key == "allow", value))
            elif agents and key == "crawl-delay":
                try:
                    delay = max(0.0, min(float(value), 3600.0))
                except ValueError:
                    pass
        if agents:
            groups.append((agents, rules, delay))
        product = USER_AGENT.split("/")[0].lower()
        specific = [g for g in groups if any(a and a != "*" and a in product for a in g[0])]
        chosen = specific or [g for g in groups if "*" in g[0]]
        self.rules = [rule for _, rs, _ in chosen for rule in rs]
        self.delay = max((d for _, _, d in chosen), default=0.0)

    def can_fetch(self, url: str) -> bool:
        p = urlsplit(url)
        path = unquote(p.path or "/") + ("?" + unquote(p.query) if p.query else "")
        matches = []
        for allow, value in self.rules:
            value = unquote(value)
            end = value.endswith("$")
            literal = value[:-1] if end else value
            if robots_matches(path, literal, end):
                matches.append((len(literal.replace("*", "")), allow))
        return not matches or max(matches)[1]


def robots_matches(path: str, rule: str, end: bool) -> bool:
    """Match robots wildcards without a backtracking regular expression."""
    parts = rule.split("*")
    if len(parts) == 1:
        return path == rule if end else path.startswith(rule)
    if not path.startswith(parts[0]):
        return False
    cursor = len(parts[0])
    suffix = parts[-1] if end else ""
    if suffix and not path.endswith(suffix):
        return False
    boundary = len(path) - len(suffix)
    if cursor > boundary:
        return False
    for part in parts[1:-1] if end else parts[1:]:
        if not part:
            continue
        position = path.find(part, cursor, boundary)
        if position < 0:
            return False
        cursor = position + len(part)
    return cursor <= boundary


class Scope:
    def __init__(self, target: str) -> None:
        self.target = target
        self.robots: RobotsPolicy | None = None

    def permits(self, url: str) -> bool:
        try:
            p = urlsplit(url)
            return (
                origin(url) == origin(self.target)
                and not p.username
                and not p.password
                and "\\" not in url
                and not any(ord(c) <= 32 for c in url)
                and not action_path(p.path)
                and (self.robots is None or self.robots.can_fetch(url))
            )
        except ValueError:
            return False


class MetadataDenied(RuntimeError):
    pass


def metadata(api: APIRequestContext, url: str, report: AuditReport) -> str | None:
    response = None
    try:
        response = api.get(url, timeout=5000, max_redirects=0)
        if response.status in {429, 503} or (urlsplit(url).path == "/robots.txt" and response.status in {401, 403}):
            raise MetadataDenied(f"Metadata returned HTTP {response.status}; crawl stopped: {safe_url(url)}")
        if response.status != 200:
            report.warnings.append(f"Metadata unavailable ({response.status}): {safe_url(url)}")
            return None
        raw = response.body()
        if len(raw) > MAX_METADATA_BYTES:
            report.warnings.append(f"Metadata size limit exceeded: {safe_url(url)}")
            return None
        return raw.decode("utf-8-sig", errors="replace")
    except Error:
        report.warnings.append(f"Metadata request failed: {safe_url(url)}")
        return None
    finally:
        if response:
            response.dispose()


def discover_metadata(api: APIRequestContext, scope: Scope, report: AuditReport) -> list[str]:
    root = urljoin(scope.target, "/")
    robot_url = urljoin(root, "robots.txt")
    text = metadata(api, robot_url, report)
    sitemaps = [urljoin(root, "sitemap.xml")]
    if text is not None:
        if not re.search(r"^\s*(?:user-agent|sitemap)\s*:", text, re.M | re.I):
            report.warnings.append("robots.txt is empty or unrecognized; continuing with strict origin scope.")
        else:
            scope.robots = RobotsPolicy(text)
            sitemaps += [
                line.partition(":")[2].strip()
                for line in text.splitlines()
                if line.lower().strip().startswith("sitemap:")
            ]
    links: list[str] = []
    queue = deque(sitemaps)
    seen: set[str] = set()
    while queue and len(seen) < 5 and len(links) < 500:
        candidate = canonical(queue.popleft(), root)
        if not candidate or candidate in seen or not scope.permits(candidate):
            continue
        seen.add(candidate)
        raw = metadata(api, candidate, report)
        if raw is None:
            continue
        try:
            if "<!DOCTYPE" in raw.upper() or "<!ENTITY" in raw.upper():
                raise ValueError("XML declarations not allowed")
            tree = ElementTree.fromstring(raw)
            values = [e.text.strip() for e in tree.iter() if e.tag.split("}")[-1] == "loc" and e.text][:500]
            if tree.tag.split("}")[-1] == "sitemapindex":
                queue.extend(values)
            elif tree.tag.split("}")[-1] == "urlset":
                links.extend(u for v in values if (u := canonical(v, root)) and scope.permits(u))
            else:
                raise ValueError("unexpected root")
        except (ElementTree.ParseError, ValueError):
            report.warnings.append(f"Malformed sitemap ignored: {safe_url(candidate)}")
    return links[:500]


class ReadOnlyRouter:
    """All browser HTTP requests pass through a no-redirect, read-only gate."""

    def __init__(self, scope: Scope, log: NetworkLog) -> None:
        self.scope, self.log = scope, log
        self.requests = 0
        self.deadline = time.monotonic() + 25
        self.document: dict = {}
        self.expected_document: str | None = None
        self.block_reasons: dict[str, int] = {}
        self.blocked_resource_types: set[str] = set()

    def abort(self, route: Route, reason: str) -> None:
        self.log.blocked.add(safe_url(route.request.url))
        self.block_reasons[reason] = self.block_reasons.get(reason, 0) + 1
        self.blocked_resource_types.add(route.request.resource_type)
        route.abort("blockedbyclient")

    def __call__(self, route: Route) -> None:
        req = route.request
        if req.method not in {"GET", "HEAD"} or req.post_data:
            self.abort(route, "non-read-only method")
            return
        if not self.scope.permits(req.url):
            self.abort(route, "outside origin, robots or action-path scope")
            return
        if req.is_navigation_request():
            try:
                scheduled = req.frame.parent_frame is None and req.url.split("#", 1)[0] == self.expected_document
            except Error:
                scheduled = False
            if not scheduled:
                self.abort(route, "unscheduled document navigation")
                return
        if self.requests >= MAX_REQUESTS_PER_PAGE or time.monotonic() > self.deadline:
            self.abort(route, "request/time budget")
            return
        # Never send cookies/auth headers from the user; isolated browser context only.
        response = None
        try:
            current = req.url
            for hop in range(MAX_REDIRECTS + 1):
                if (
                    not self.scope.permits(current)
                    or self.requests >= MAX_REQUESTS_PER_PAGE
                    or time.monotonic() > self.deadline
                ):
                    self.abort(route, "redirect or request budget")
                    return
                self.requests += 1
                response = route.fetch(url=current, max_redirects=0, timeout=5000)
                location = response.headers.get("location")
                is_redirect = response.status in {301, 302, 303, 307, 308} and bool(location)
                if req.is_navigation_request() and req.frame.parent_frame is None:
                    self.document = {
                        "status": response.status,
                        "headers": response.headers,
                        "url": current,
                        "location": location if is_redirect else None,
                    }
                    if is_redirect:
                        # Never expose redirect to browser, since redirected requests can bypass first-route interception.
                        route.fulfill(
                            status=200,
                            content_type="text/html",
                            body="<!doctype html><title>Redirect intercepted</title>",
                        )
                        return
                    content_type = response.headers.get("content-type", "").lower()
                    if "text/html" not in content_type and "application/xhtml+xml" not in content_type and content_type:
                        route.fulfill(
                            status=200, content_type="text/html", body="<!doctype html><title>Non-HTML resource</title>"
                        )
                        return
                if not is_redirect:
                    route.fulfill(response=response)
                    return
                current = urljoin(current, location)
                response.dispose()
                response = None
            self.abort(route, "redirect hop budget")
        except Error:
            try:
                route.abort("failed")
            except Error:
                pass
        finally:
            if response:
                response.dispose()


class Crawler:
    def __init__(self, browser: Browser, config: ScanConfig) -> None:
        self.config = config
        self.target = validate_target(config.target, config.allow_local)
        self.scope = Scope(self.target)
        self.browser = browser
        self.report = AuditReport(
            safe_url(self.target),
            browser=browser.browser_type.name,
            limits={
                "max_pages": config.max_pages,
                "delay_ms": config.delay_ms,
                "max_screenshots": 5,
                "max_requests_per_page": MAX_REQUESTS_PER_PAGE,
            },
        )
        self.screenshot_count = 0

    def screenshot(self, page: Page, result: PageResult, name: str) -> None:
        if self.screenshot_count >= 5:
            return
        path = self.config.report_dir / "assets" / f"page-{len(self.report.pages) + 1:02}-{name}.png"
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            page.screenshot(path=str(path), timeout=2000, animations="disabled")
            self.screenshot_count += 1
            result.screenshots.append(f"assets/{path.name}")
        except (Error, OSError):
            self.report.warnings.append(f"Screenshot unavailable: {result.url}")

    def navigate(self, page: Page, router: ReadOnlyRouter, result: PageResult, url: str) -> bool:
        visited: set[str] = set()
        current = url
        for _ in range(MAX_REDIRECTS + 1):
            if current in visited or not self.scope.permits(current):
                result.skipped_reason = "Redirect loop or redirect outside scan scope"
                return False
            visited.add(current)
            router.document = {}
            router.expected_document = current.split("#", 1)[0]
            try:
                page.goto(current, wait_until="domcontentloaded", timeout=12000)
            except Error:
                result.skipped_reason = "Navigation failed or timed out"
                return False
            doc = router.document
            result.status, result.final_url = doc.get("status"), safe_url(current)
            if doc.get("location"):
                destination = urljoin(current, doc["location"])
                if (
                    urlsplit(current).scheme == "http"
                    and urlsplit(destination).scheme == "https"
                    and urlsplit(current).hostname == urlsplit(destination).hostname
                ):
                    result.findings.append(
                        finding(
                            "Security",
                            Severity.INFO,
                            "HTTPS upgrade observed",
                            url,
                            "The HTTP endpoint redirects toward HTTPS; destination was not followed outside exact origin.",
                            "Audit the HTTPS origin separately.",
                            {"status": result.status, "location": safe_url(destination)},
                        )
                    )
                current = destination
                continue
            if not doc:
                result.skipped_reason = "No document response"
                return False
            content_type = doc["headers"].get("content-type", "").lower()
            if content_type and not any(x in content_type for x in ("text/html", "application/xhtml+xml")):
                result.skipped_reason = "Non-HTML response"
                return False
            return True
        result.skipped_reason = "Redirect hop limit reached"
        return False

    def scan_page(self, url: str) -> tuple[PageResult, list[str]]:
        result = PageResult(safe_url(url))
        log = NetworkLog()
        router = ReadOnlyRouter(self.scope, log)
        context = self.browser.new_context(
            viewport={"width": 1440, "height": 900},
            user_agent=USER_AGENT,
            service_workers="block",
            accept_downloads=False,
        )
        context.route("**/*", router)
        context.route_web_socket("**/*", lambda ws: ws.close())
        context.add_init_script(f"({OBSERVER_SCRIPT})()")
        page = context.new_page()
        log.attach(page)
        links: list[str] = []
        try:
            if not self.navigate(page, router, result, url):
                result.findings.append(
                    finding(
                        "Reliability",
                        Severity.INFO
                        if result.skipped_reason
                        in {"Non-HTML response", "Redirect loop or redirect outside scan scope"}
                        else Severity.MEDIUM,
                        "Page not audited",
                        url,
                        result.skipped_reason or "Unknown reason",
                        "Review the URL and scope; retry manually if authorized.",
                        {"status": result.status, "reason": result.skipped_reason},
                    )
                )
                if result.skipped_reason == "Navigation failed or timed out":
                    self.screenshot(page, result, "load-error")
                return result, links
            status = result.status or 0
            if status >= 400:
                challenge = status in {403, 429, 503} and (
                    status == 429
                    or bool(
                        re.search(
                            r"captcha|challenge|just a moment|access denied|bot protection",
                            page.locator("body").inner_text(timeout=2000)[:4000],
                            re.I,
                        )
                    )
                )
                result.skipped_reason = "Possible bot protection/rate limit" if challenge else "HTTP error"
                result.findings.append(
                    finding(
                        "Reliability",
                        Severity.INFO if challenge else Severity.HIGH,
                        "Route blocked or rate-limited" if challenge else "Page returned HTTP error",
                        url,
                        result.skipped_reason,
                        "Review access policy or repair the URL; no automated retry.",
                        {"status": status},
                    )
                )
                self.screenshot(page, result, "http-error")
                return result, links
            try:
                page.wait_for_load_state("load", timeout=2500)
            except Error:
                pass
            page.wait_for_timeout(350)
            result.title = page.title()[:200]
            result.metrics, perf = check_performance(page, url, log)
            result.findings.extend(perf)
            result.findings.extend(check_a11y_seo(page, url))
            result.findings.extend(check_security(page, url, router.document.get("headers", {}), log))
            result.findings.extend(check_quality(page, url, router.document.get("headers", {})))
            result.checks["storefront"], storefront_findings = check_storefront(page, url)
            result.findings.extend(storefront_findings)
            if result.checks["storefront"]["type"] != "Not detected":
                # Real transactions are deliberately not executed, even on local scans.
                result.checked_categories.append("Storefront & sales")
                result.limited_categories.append("Storefront & sales")
            if self.config.axe:
                axe_findings, result.checks["axe"] = run_axe(page, url)
                result.findings = merge_axe(result.findings, axe_findings)
                if result.checks["axe"]["status"] != "completed":
                    result.limited_categories.append("Accessibility")
            if urlsplit(url).scheme == "http":
                result.findings.append(
                    finding(
                        "Security",
                        Severity.MEDIUM,
                        "Page served over HTTP",
                        url,
                        "The target returned content without an HTTPS upgrade.",
                        "Serve public content over HTTPS and redirect HTTP requests.",
                        {"status": status, "scheme": "http"},
                        "A02:2021 Cryptographic Failures",
                    )
                )
            for viewport, (width, height) in VIEWPORTS.items():
                page.set_viewport_size({"width": width, "height": height})
                page.wait_for_timeout(150)
                issues = check_ui(page, url, viewport, log.blocked)
                result.findings.extend(issues)
                if issues:
                    prior = len(result.screenshots)
                    self.screenshot(page, result, viewport)
                    if len(result.screenshots) > prior:
                        for issue in issues:
                            issue.evidence["screenshot"] = result.screenshots[-1]
            result.findings.extend(log.findings(url))
            result.findings.extend(check_external_dependencies(url, log.blocked))
            # A blocked network view is not sufficient to certify privacy or consent behavior.
            result.limited_categories.append("Privacy")
            links = page.locator("a[href]").evaluate_all("els => els.slice(0,500).map(a => a.href)")
            result.checked_categories.extend(cat for cat in CATEGORIES if cat != "Storefront & sales")
        except Error as exc:
            result.skipped_reason = "Partial audit: browser evaluation failed"
            result.findings.append(
                finding(
                    "Reliability",
                    Severity.INFO,
                    "Partial page audit",
                    url,
                    result.skipped_reason,
                    "Inspect the route in an authorized browser.",
                    {"error_type": type(exc).__name__},
                )
            )
        finally:
            if router.blocked_resource_types & {"script", "xhr", "fetch", "document"}:
                result.limited_categories[:] = sorted(set(result.limited_categories).union(CATEGORIES))
            elif router.blocked_resource_types & {"stylesheet", "image", "font", "media"}:
                result.limited_categories[:] = sorted(
                    set(result.limited_categories).union(
                        {"Reliability", "Performance", "UI/UX", "Accessibility", "Privacy"}
                    )
                )
            if router.block_reasons:
                result.findings.append(
                    finding(
                        "Reliability",
                        Severity.INFO,
                        "Requests excluded by scan policy",
                        url,
                        "Some requests were blocked by passive scope or resource limits. Results may differ from a normal browser.",
                        "Review excluded integrations in an authorized environment.",
                        router.block_reasons,
                    )
                )
            context.close()
        return result, links

    def run(self) -> AuditReport:
        self.report.scan_mode = self.config.scan_mode
        context = self.browser.new_context(user_agent=USER_AGENT, service_workers="block")
        try:
            sitemap_links = discover_metadata(context.request, self.scope, self.report)
        except MetadataDenied as exc:
            self.report.warnings.append(str(exc))
            self.report.crawl_stopped = True
            return self.report
        finally:
            context.close()
        queue = deque([self.target, *sitemap_links])
        seen: set[str] = set()
        titles: dict[str, str] = {}
        references: dict[str, set[str]] = {}
        while queue and len(self.report.pages) < self.config.max_pages:
            url = canonical(queue.popleft(), self.target)
            if not url or dedup_key(url) in seen:
                continue
            seen.add(dedup_key(url))
            if not self.scope.permits(url):
                self.report.warnings.append(f"Skipped by robots/action policy: {safe_url(url)}")
                continue
            try:
                result, links = self.scan_page(url)
            except Error:
                self.report.pages.append(PageResult(safe_url(url), skipped_reason="Browser became unavailable"))
                self.report.warnings.append("Browser became unavailable; remaining routes were not attempted.")
                self.report.crawl_stopped = True
                break
            self.report.pages.append(result)
            references[result.url] = {dest for link in links if (dest := exact_link(link)) and self.scope.permits(dest)}
            if result.title and not result.skipped_reason:
                key = result.title.casefold()
                if key in titles:
                    result.findings.append(
                        finding(
                            "SEO",
                            Severity.LOW,
                            "Repeated page title",
                            url,
                            "The same title was observed on another audited page.",
                            "Use distinct titles where pages have distinct purposes.",
                            {"title": result.title, "other_page": titles[key]},
                        )
                    )
                titles.setdefault(key, result.url)
            queue.extend(u for link in links if (u := canonical(link, self.target)) and dedup_key(u) not in seen)
            if result.status == 429 or (
                result.status == 503 and result.skipped_reason == "Possible bot protection/rate limit"
            ):
                self.report.warnings.append(
                    f"HTTP {result.status} rate limit or challenge detected; stopping remaining crawl routes."
                )
                self.report.crawl_stopped = True
                break
            delay = max(self.config.delay_ms / 1000, self.scope.robots.delay if self.scope.robots else 0)
            if delay > 60:
                self.report.warnings.append("robots.txt requests a crawl delay above 60s; remaining routes skipped.")
                self.report.crawl_stopped = True
                break
            time.sleep(delay)
        correlate_links(self.report, references)
        self.report.scan_mode = self.config.scan_mode
        if self.config.scan_mode == "active":
            self.report.limits["active_request_cap"] = ACTIVE_REQUEST_CAP
            run_active_verification(self.browser, self.scope, self.report, self.config.delay_ms, USER_AGENT)
        return self.report
