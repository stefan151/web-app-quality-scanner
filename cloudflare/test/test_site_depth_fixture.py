"""Offline Chromium fixture verifies public read-only scope and visual evidence."""
import base64
import json
import subprocess
from pathlib import Path

from playwright.sync_api import sync_playwright


ROOT = Path(__file__).resolve().parents[1]


def node(code, payload=None):
    return subprocess.run(["node", "--input-type=module", "-e", code], cwd=ROOT,
                          input=json.dumps(payload) if payload is not None else None,
                          encoding="utf-8", capture_output=True, check=True).stdout


def test_depth_visual_metadata_and_link_budget():
    sources = json.loads(node("import {inspectSiteDepth} from './src/site-depth.js'; import {inspectPublicMetadata} from './src/site-probe.js'; console.log(JSON.stringify([inspectSiteDepth.toString(),inspectPublicMetadata.toString()]));"))
    html = '''<!doctype html><html lang="en"><head><title>Website fixture</title><meta name="generator" content="WordPress"><style>
    @font-face{font-family:test;src:url('/font.woff2')} .clip{display:block;width:35px;white-space:nowrap;overflow:hidden}
    </style></head><body><nav><a href="/good">Home</a><a href="/broken">Broken</a><a href="/redirect">Redirect</a><a href="/fourth">Fourth</a><a href="/fifth">Fifth</a><a href="/delete-account">Delete</a><a href="/hidden">Hidden</a><a href="/profile?secret=private">Query</a><a href="https://other.invalid/">Other</a></nav>
    <main><h1>Welcome</h1><a class="clip" href="#">Very long clipped button text</a><button aria-expanded="invalid">Expand</button>
    <img width="40" height="40" src="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='40' height='40'%3E%3C/svg%3E">
    <form novalidate><label>Email <input name="email" value="private@example.invalid"></label></form><button>Get started</button></main></body></html>'''
    requests = []
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 390, "height": 844})
        def route(r):
            request = r.request
            requests.append((request.method, request.url))
            path = request.url.removeprefix('https://fixture.invalid')
            if path == '/':
                r.fulfill(content_type='text/html', body=html)
            elif path == '/robots.txt':
                r.fulfill(content_type='text/plain', body='User-agent: *\nDisallow: /hidden\nSitemap: https://fixture.invalid/sitemap.xml')
            elif path == '/sitemap.xml':
                r.fulfill(content_type='application/xml', body='<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://fixture.invalid/good</loc></url></urlset>')
            elif path == '/broken':
                r.fulfill(status=404)
            elif path == '/redirect':
                r.fulfill(status=302, headers={'location': 'https://other.invalid/'})
            elif path in ['/good', '/fourth']:
                r.fulfill(status=200)
            else:
                r.abort()
        page.route('**/*', route)
        page.goto('https://fixture.invalid/')
        initial = list(requests)
        depth = page.evaluate(f'({sources[0]})()')
        assert requests == initial and 'private@example.invalid' not in json.dumps(depth)
        rules = {r['title']:r['state'] for r in depth['rules']}
        assert rules['ARIA state values'] == 'issue'
        assert rules['Contact email field semantics'] == 'review'
        assert rules['Form validation opt-out'] == 'review'
        assert depth['markers'] and any(m['label']=='Potentially clipped control' for m in depth['markers'])
        jpeg = page.screenshot(type='jpeg', quality=42, mask=[page.locator('input,select,textarea,[contenteditable="true"]')])
        assert jpeg[:2] == b'\xff\xd8' and len(jpeg) < 81920
        probe = page.evaluate(f'({sources[1]})({{origin:"https://fixture.invalid",budgetMs:5500}})')
        assert probe['robots']['state']=='pass' and probe['sitemap']['state']=='pass'
        assert probe['links']['attempted']==4 and probe['links']['errors']==1 and probe['links']['ok']==2 and probe['links']['uncertain']==1
        actual = requests[len(initial):]
        assert len(actual)==6 and all(x[0] in ('HEAD','GET') and x[1].startswith('https://fixture.invalid/') for x in actual)
        assert all(not any(bad in url for bad in ('delete-account','/hidden','secret=','/fifth','other.invalid')) for _,url in actual)
        assert page.locator('input').input_value()=='private@example.invalid'
        browser.close()
    assembled = json.loads(node('''import fs from 'node:fs';import {buildReport} from './src/report.js';import {show} from './src/ui.js';
    const x=JSON.parse(fs.readFileSync(0,'utf8'));const d={width:390,overflow:0,headings:1};const network={requests:8,blocked:0,loadComplete:true,failed:0,httpErrors:0,jsErrors:0,consoleErrors:0};
    const r=buildReport({host:'fixture.invalid',status:200,desktop:d,mobile:d,network,headers:{},...x});const html=await show({host:r.host,status:'complete',report:JSON.stringify(r)},{APPROVED_HOSTS:r.host}).text(); console.log(JSON.stringify({check:r.checks.find(c=>c.title==='Sampled internal link destinations'),visual:html.includes('Mobile screenshot evidence')&&html.includes('data:image/jpeg;base64,')&&html.includes('Potentially clipped control'),html}));''', {'depth':depth,'probe':probe,'visual':{'width':390,'height':844,'markers':depth['markers'],'jpeg':base64.b64encode(jpeg).decode()}}))
    assert assembled['check']['state']=='review' and assembled['visual']
    with sync_playwright() as p:
        browser=p.chromium.launch(headless=True)
        page=browser.new_page(viewport={'width':390,'height':844})
        page.route('**/*',lambda r:r.abort())
        page.set_content(assembled['html'],wait_until='load')
        capture=page.get_by_alt_text('Audited mobile viewport with numbered defect markers')
        assert capture.is_visible() and capture.evaluate('e=>e.complete&&e.naturalWidth>0')
        assert page.get_by_role('heading',name='Scan diagnostics').is_visible()
        assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
        browser.close()


def test_robots_denied_and_rate_limit_stop():
    source = node("import {inspectPublicMetadata} from './src/site-probe.js'; console.log(inspectPublicMetadata.toString())")
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        for status, body in [(200,'User-agent: *\nDisallow: /'),(429,'Too many requests')]:
            page=browser.new_page()
            requests=[]
            def fixture(r):
                requests.append(r.request.url)
                if r.request.url.endswith('/robots.txt'):
                    r.fulfill(status=status,content_type='text/plain',body=body)
                else:
                    r.fulfill(content_type='text/html',body='<a href="/good">Good</a>')
            page.route('**/*',fixture)
            page.goto('https://fixture.invalid/')
            result=page.evaluate(f'({source})({{origin:"https://fixture.invalid",budgetMs:3000}})')
            assert requests==['https://fixture.invalid/','https://fixture.invalid/robots.txt']
            assert result['links']['attempted']==0 and result['sitemap']['state']=='limited'
            if status==429: assert result['stopped']
            page.close()
        browser.close()


def test_healthy_site_reports_positive_results_without_false_failures():
    sources=json.loads(node("import {inspectSiteDepth} from './src/site-depth.js';import {inspectPublicMetadata} from './src/site-probe.js';console.log(JSON.stringify([inspectSiteDepth.toString(),inspectPublicMetadata.toString()]));"))
    requests=[]
    with sync_playwright() as p:
        browser=p.chromium.launch(headless=True)
        page=browser.new_page(viewport={'width':390,'height':844})
        def fixture(r):
            requests.append((r.request.method,r.request.url))
            path=r.request.url.removeprefix('https://fixture.invalid')
            if path=='/':
                r.fulfill(content_type='text/html',body='<html lang="en"><head><title>Healthy public site</title><style>body{color:black;background:white}a,button{display:inline-block;padding:10px}</style></head><body><nav aria-label="Main"><a href="/contact">Contact us</a><a href="/privacy">Privacy policy</a></nav><main><h1>Welcome</h1><button aria-expanded="false">Get started</button><form><label>Email (required)<input type="email" name="email" required></label><button>Subscribe</button></form></main></body></html>')
            elif path=='/robots.txt':
                r.fulfill(content_type='text/plain',body='User-agent: *\nAllow: /')
            elif path=='/sitemap.xml':
                r.fulfill(content_type='application/xml',body='<urlset><url><loc>https://fixture.invalid/contact</loc></url></urlset>')
            else:
                r.fulfill(status=200)
        page.route('**/*',fixture)
        page.goto('https://fixture.invalid/')
        depth=page.evaluate(f'({sources[0]})()')
        rules={r['title']:r['state'] for r in depth['rules']}
        assert 'issue' not in rules.values()
        assert rules['ARIA state values']=='pass' and rules['Navigation structure']=='pass'
        assert rules['Contact email field semantics']=='pass' and rules['Required field empty-input validation']=='pass'
        assert rules['Contact and privacy navigation signals']=='pass'
        metadata=page.evaluate(f'({sources[1]})({{origin:"https://fixture.invalid",budgetMs:5500}})')
        assert metadata['robots']['state']==metadata['sitemap']['state']=='pass'
        assert metadata['links']['errors']==0 and metadata['links']['ok']==2
        assert len(requests)==5 and not any(method=='POST' for method,_ in requests)
        browser.close()
