"""Real Chromium tests for the extended public website checks, entirely local."""
import json
import subprocess
from pathlib import Path

from playwright.sync_api import sync_playwright


ROOT = Path(__file__).resolve().parents[1]


def node(source, data=None):
    return subprocess.run(
        ["node", "--input-type=module", "-e", source], cwd=ROOT,
        input=json.dumps(data) if data is not None else None,
        encoding="utf-8", capture_output=True, check=True,
    ).stdout


def test_extended_website_checks_no_additional_requests_or_value_leaks():
    source = node("import {inspectWebsite} from './src/website.js'; console.log(inspectWebsite.toString())")
    html = """<!doctype html><html lang="en"><head><title>Example public website title</title>
    <meta name="description" content="A short description">
    <meta name="viewport" content="width=device-width,user-scalable=no">
    <meta property="og:title" content="Example">
    <link rel="canonical" href="/other"><link rel="canonical" href="/">
    <link rel="alternate" hreflang="en" href="/en"><link rel="alternate" hreflang="en" href="/english">
    <script src="https://outside.invalid/script.js"></script>
    <style>html,body {background:#fff;color:#111} .low{color:#aaa} h2{min-height:20px}
    .clip{display:inline-block;width:35px;white-space:nowrap;overflow:hidden}</style></head><body><main>
    <h1>Website</h1><h2></h2><p class="low">Low contrast</p>
    <iframe srcdoc="&lt;p&gt;Embedded&lt;/p&gt;"></iframe>
    <div aria-hidden="true"><button>Hidden from assistive technology</button></div>
    <a href="#" class="clip">A very long placeholder navigation link</a>
    <a href="/external" target="_blank" rel="opener">New window</a>
    <form><input name="email" value="private@example.invalid"></form>
    <div id="cookie-dialog" role="dialog"><p>We use cookies</p><button>Accept all</button></div>
    <img width="100" height="50" src="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='1200' height='600'%3E%3C/svg%3E">
    </main></body></html>"""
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
        page.evaluate("document.cookie='fixture=private-cookie'; localStorage.setItem('private-key','private-value')")
        initial = list(requests)
        result = page.evaluate("(" + source + ")()")
        assert requests == initial
        assert page.locator('input[name="email"]').input_value() == "private@example.invalid"
        assert result["seo"]["canonicals"] == 2
        assert result["seo"]["alternateConflicts"]["count"] == 1
        assert result["a11y"]["emptyHeadings"]["count"] == 1
        assert result["a11y"]["untitledFrames"]["count"] == 1
        assert result["a11y"]["hiddenFocus"]["count"] >= 1
        assert result["a11y"]["zoomRestricted"]
        assert result["a11y"]["contrast"]["issues"]["count"] >= 1
        assert result["ux"]["placeholders"]["count"] == 1
        assert result["ux"]["emailIssues"]["count"] == 1
        assert result["ux"]["clipped"]["count"] == 1
        assert result["perf"]["oversized"]["count"] == 1
        assert result["privacy"]["missingIntegrity"]["count"] == 1
        assert result["privacy"]["explicitOpener"]["count"] == 1
        assert result["privacy"]["consent"] == {"banner": True, "accept": True, "reject": False, "preferences": False}
        assert result["privacy"]["cookies"] == result["privacy"]["storage"] == 1
        assert all(x not in json.dumps(result) for x in ["private-cookie", "private-key", "private-value", "private@example.invalid", "outside.invalid"])
        browser.close()

    report = json.loads(node("""
import {buildReport} from './src/report.js';
import fs from 'node:fs';
const website=JSON.parse(fs.readFileSync(0,'utf8'));
const d={width:390,titlePresent:true,headings:1,overflow:0};
const network={requests:3,blocked:0,loadComplete:true,failed:0,httpErrors:0,jsErrors:0,consoleErrors:0};
const headers={'x-robots-tag':'noindex'};
const report=buildReport({host:'fixture.invalid',desktop:d,mobile:d,status:200,network,headers,website});
const limited=buildReport({host:'fixture.invalid',desktop:d,mobile:d,status:200,network:{...network,blocked:1,rateLimited:true},headers,website});
console.log(JSON.stringify({report,limited}));
""", result))
    states = {c['title']: c['state'] for c in report['report']['checks']}
    assert states['Multiple canonical declarations'] == 'issue'
    assert states['Conflicting language alternates'] == 'issue'
    assert states['Sampled text contrast'] == 'review'
    assert states['Cookie choice controls'] == 'review'
    assert states['Main landmark'] == 'pass'
    assert states['Initial browser storage'] == 'limited'
    assert states['HTTP indexing directive'] == 'review'
    assert sum(report['report']['summary'].values()) == len(report['report']['checks'])
    restricted = {c['title']: c['state'] for c in report['limited']['checks']}
    assert restricted['Website rate limit encountered'] == 'review'
    assert restricted['Potentially clipped mobile controls'] == 'review'
    assert report['limited']['renderRestricted']
