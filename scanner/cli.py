"""Standalone audit command used by the background worker."""

import argparse
from pathlib import Path

from playwright.sync_api import sync_playwright

from .comparison import compare_report
from .crawler import Crawler, ScanConfig
from .reporter import write_reports


def main() -> None:
    parser = argparse.ArgumentParser(description="Read-only website quality audit")
    parser.add_argument("--target", required=True)
    parser.add_argument("--report-dir", type=Path, required=True)
    parser.add_argument("--max-pages", type=int, default=5)
    parser.add_argument("--delay-ms", type=int, default=500)
    parser.add_argument("--previous-json", type=Path)
    parser.add_argument("--browser", choices=("chromium", "firefox", "webkit"), default="chromium")
    parser.add_argument("--no-axe", action="store_true")
    args = parser.parse_args()
    config = ScanConfig(args.target, args.max_pages, args.delay_ms, args.report_dir, axe=not args.no_axe)
    with sync_playwright() as playwright:
        browser = getattr(playwright, args.browser).launch(headless=True, chromium_sandbox=args.browser == "chromium")
        try:
            report = Crawler(browser, config).run()
            if args.previous_json:
                report.comparison = compare_report(report, args.previous_json)
            write_reports(report, args.report_dir)
        finally:
            browser.close()


if __name__ == "__main__":
    main()
