from __future__ import annotations

from pathlib import Path

import pytest
from playwright.sync_api import sync_playwright

from scanner.comparison import compare_report
from scanner.crawler import Crawler, ScanConfig, validate_target
from scanner.lighthouse_adapter import import_lighthouse
from scanner.reporter import write_reports
from scanner.zap_adapter import ingest_zap


def pytest_addoption(parser: pytest.Parser) -> None:
    g = parser.getgroup("qa-site-scanner")
    g.addoption("--target", help="Authorized absolute HTTP(S) origin or page to audit")
    g.addoption("--max-pages", type=int, default=15, help="Page limit (1–50)")
    g.addoption("--delay-ms", type=int, default=300, help="Polite delay between pages (minimum 300)")
    g.addoption("--report-dir", default="reports", help="Output folder (one per concurrent run)")
    g.addoption("--zap-json", help="Existing authorized ZAP baseline/passive JSON file")
    g.addoption("--lighthouse-json", help="Independent Lighthouse JSON report for the same origin")
    g.addoption("--previous-json", help="Prior matching audit JSON for regression comparison")
    g.addoption("--browser-engine", choices=("chromium", "firefox", "webkit"), default="chromium")
    g.addoption("--no-axe", action="store_true", help="Disable optional local axe accessibility engine")
    g.addoption(
        "--api-endpoint",
        action="append",
        default=[],
        help="Explicit read-only same-origin API URL; repeat up to 10 times",
    )
    g.addoption(
        "--allow-local",
        action="store_true",
        help="Allow loopback only for local development; never expose to public callers",
    )
    g.addoption(
        "--scan-mode",
        choices=("passive", "active"),
        default="passive",
        help="Passive audit or authorized read-only active verification",
    )
    g.addoption(
        "--confirm-authorized",
        action="store_true",
        help="Confirm permission for active verification of the exact target origin",
    )


def scan_config(config: pytest.Config) -> ScanConfig:
    return ScanConfig(
        target=config.getoption("--target"),
        max_pages=config.getoption("--max-pages"),
        delay_ms=config.getoption("--delay-ms"),
        report_dir=Path(config.getoption("--report-dir")),
        allow_local=config.getoption("--allow-local"),
        scan_mode=config.getoption("--scan-mode"),
        confirm_authorized=config.getoption("--confirm-authorized"),
        axe=not config.getoption("--no-axe"),
    )


def pytest_configure(config: pytest.Config) -> None:
    target = config.getoption("--target")
    try:
        if target:
            scan = scan_config(config)
            validate_target(scan.target, scan.allow_local)
            if len(config.getoption("--api-endpoint")) > 10:
                raise ValueError("At most 10 explicit API endpoints are permitted.")
    except ValueError as exc:
        raise pytest.UsageError(str(exc)) from exc


@pytest.fixture(scope="session")
def scanner_browser(pytestconfig):
    with sync_playwright() as playwright:
        browser = getattr(playwright, pytestconfig.getoption("--browser-engine")).launch(headless=True)
        try:
            yield browser
        finally:
            browser.close()


@pytest.fixture(scope="session")
def audit_session(pytestconfig: pytest.Config, scanner_browser):
    target = pytestconfig.getoption("--target")
    if not target:
        pytest.skip("Provide --target to run an authorized external audit")
    config = scan_config(pytestconfig)
    crawler = Crawler(scanner_browser, config)
    report = crawler.run()
    zap = pytestconfig.getoption("--zap-json")
    if zap:
        report.imported_findings.extend(ingest_zap(Path(zap), report))
    if lighthouse := pytestconfig.getoption("--lighthouse-json"):
        report.external_measurements = import_lighthouse(Path(lighthouse), report)
    if previous := pytestconfig.getoption("--previous-json"):
        report.comparison = compare_report(report, Path(previous))
    pytestconfig._qa_report = (report, config.report_dir)
    return crawler


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    output = getattr(session.config, "_qa_report", None)
    if output:
        write_reports(*output)
