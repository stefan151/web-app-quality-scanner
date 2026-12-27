"""Local Chromium fixtures: no external websites, browser quota, or real transactions."""
import asyncio
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from playwright.async_api import async_playwright
from playwright.sync_api import sync_playwright

from scanner.checks_storefront import check_storefront

ROOT = Path(__file__).resolve().parents[2]


def node(source):
    return subprocess.check_output(["node", "--input-type=module", "-e", source], cwd=ROOT, encoding="utf-8")


def test_shopify_and_security_read_only():
    # Independent thread avoids conflicting with the local session-scoped Playwright loop.
    with ThreadPoolExecutor(max_workers=1) as executor:
        executor.submit(_shopify_and_security_read_only).result()


def _shopify_and_security_read_only():
    assert (ROOT / "cloudflare/src/expanded.js").read_bytes() == (ROOT / "scanner/expanded_checks.js").read_bytes()
    source = node("import {inspectExpanded} from './cloudflare/src/expanded.js'; console.log(inspectExpanded.toString())")
    html = """<!doctype html><html><head><title>Fixture</title><script>window.Shopify={};</script>
      <script type="application/ld+json">{"@type":"Product","offers":{"price":"-1","priceCurrency":"x","lowPrice":20,"highPrice":10}}</script>
      </head><body><h1>Store fixture</h1><img id="mixed" src="http://fixture.invalid/image.png">
      <form id="unsafe" method="get" action="http://fixture.invalid/"><input id="password" type="password">
      <input id="email" name="email" value="customer@example.invalid"><button>Subscribe now</button></form>
      <form method="post" action="/cart/add"><input id="quantity" name="quantity" type="number" value="2" step="any">
      <select id="variant" name="id"><option value="">Choose</option></select><button>Add to cart</button></form>
      <a id="buy" href="#missing">Buy now</a><a href="/products/item">Product</a></body></html>"""
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 390, "height": 844})
        requests = []

        def fixture(route):
            requests.append((route.request.method, route.request.url))
            if route.request.url == "https://fixture.invalid/":
                route.fulfill(content_type="text/html", body=html)
            else:
                route.abort()

        page.route("**/*", fixture)
        page.goto("https://fixture.invalid/")
        initial = list(requests)
        observation = page.evaluate("(" + source + ")()")
        c, sec = observation["commerce"], observation["security"]
        assert c["type"] == "Shopify" and c["productLinks"] == 1 and c["cartForms"] == 1
        for key in ("quantityIssues", "badVariants", "badEmail", "brokenCta"):
            assert c[key]["count"] == 1, (key, c)
        for key in ("badPrice", "missingCurrency", "reversedRange"):
            assert c[key] == 1, (key, c)
        for key in ("mixed", "badAction", "getPassword", "csrfHintMissing"):
            assert sec[key]["count"] == 1, (key, sec)
        assert page.locator("#quantity").input_value() == "2"
        assert requests == initial
        local, findings = check_storefront(page, "https://fixture.invalid/")
        assert local["type"] == "Shopify"
        assert any(f.title == "Quantity boundary validation requires review" for f in findings)
        assert any(f.title == "Password field associated with GET form" for f in findings)
        assert requests == initial
        browser.close()


def test_smooth_loader_report_and_mobile():
    fixture = json.loads(node("""
import {home,show} from './cloudflare/src/ui.js';
import {clientScript} from './cloudflare/src/client.js';
import {buildReport} from './cloudflare/src/report.js';
const d={width:1366,titlePresent:true,descriptionPresent:true,languagePresent:true,headings:1,viewportPresent:true,overflow:0,ttfbMs:216,domReadyMs:628,fcpMs:676,missingAlt:{count:1,examples:['img#hero']}};
const n={requests:5,blocked:1,failed:0,httpErrors:0,jsErrors:0,consoleErrors:0,loadComplete:true,httpEvidence:[],failedEvidence:[],jsEvidence:[],consoleEvidence:[]};
const report=buildReport({host:'lexbench.net',status:200,desktop:d,mobile:{...d,width:390},headers:{},network:n});
console.log(JSON.stringify({home:await home().text(),client:clientScript,report:await show({host:'lexbench.net',status:'complete',report:JSON.stringify(report)},{APPROVED_HOSTS:'lexbench.net'}).text()}));
"""))

    async def run():
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            page = await browser.new_page(viewport={"width": 390, "height": 844})
            requests = []
            async def handle(route):
                if route.request.url.endswith("/audit-client.js"):
                    await route.fulfill(content_type="text/javascript", body=fixture["client"])
                elif route.request.url.endswith("/request"):
                    requests.append(route.request.method)
                    await asyncio.sleep(1.5)
                    await route.fulfill(content_type="text/html", body=fixture["report"])
                else:
                    await route.fulfill(content_type="text/html", body=fixture["home"])

            await page.route("https://fixture.invalid/**", handle)
            await page.goto("https://fixture.invalid/")
            await page.locator("#host").fill("lexbench.net")
            await page.locator('input[name="authorized"]').check()
            await page.get_by_role("button", name="Start audit").click()
            await page.get_by_role("progressbar").wait_for(state="visible")
            assert await page.locator(".scan-progress").evaluate("el=>getComputedStyle(el,'::after').animationName") == "scan-sweep"
            assert await page.locator("button[type=submit]").is_disabled()
            await page.get_by_role("heading", name="Performance at a glance").wait_for()
            assert page.url == "https://fixture.invalid/" and requests == ["POST"]
            assert await page.get_by_text("Zero findings does not mean every check passed", exact=False).is_visible()
            assert await page.locator(".timing-card .rating.pass").count() == 3
            assert await page.locator(".finding").filter(has_text="img#hero").count() == 1
            assert await page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            await browser.close()

    with ThreadPoolExecutor(max_workers=1) as executor:
        executor.submit(lambda: asyncio.run(run())).result()
