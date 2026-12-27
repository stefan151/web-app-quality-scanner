# Web App Quality Scanner

A Python and Playwright tool for finding issues on public websites. Built for LexBench QA audits, it checks pages from a user's perspective and records screenshots, network errors and security configuration observations.

It produces a self-contained HTML report and structured JSON. Findings are observations, not failing pytest assertions.

## Setup

Python 3.11 or newer is required.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
python -m playwright install chromium
```

On Linux or macOS, use `source .venv/bin/activate`. On Linux, install Chromium dependencies with `python -m playwright install --with-deps chromium` if needed.

## Run an audit

Use a website you own or are authorized to audit.

```bash
python -m pytest tests/test_audit_runner.py --target=https://example.com --max-pages=15
```

Active mode is an optional follow-up check, not an exploitation mode. It adds two unauthenticated HEAD requests per eligible page, up to 20 per run, to compare availability, CORS response headers and security/cache header presence.

```bash
python -m pytest tests/test_audit_runner.py --target=https://example.com --scan-mode=active --confirm-authorized
```

| Option | Default | Notes |
|---|---|---|
| `--target` | Required | Exact HTTP(S) origin; no credentials |
| `--scan-mode` | `passive` | `active` adds read-only HEAD verification |
| `--confirm-authorized` | Off | Required in active mode; only use with actual permission |
| `--max-pages` | 15 | Range: 1–50 |
| `--delay-ms` | 300 | Minimum: 300 ms; robots crawl delay also applies |
| `--report-dir` | `reports` | Use a unique directory for each run |
| `--allow-local` | Off | Loopback development only; never enable for public callers |
| `--api-endpoint` | None | Up to 10 explicitly supplied same-origin GET endpoints |
| `--zap-json` | None | Import a previously generated, authorized ZAP report |
| `--lighthouse-json` | None | Import independent Lighthouse measurements for the same origin |
| `--previous-json` | None | Compare with a prior audit for the same target, browser and mode |
| `--browser-engine` | chromium | Chromium, Firefox or WebKit; install the selected browser first |
| `--no-axe` | Off | Skip the optional local axe accessibility engine |

For a client-supplied status API:

```bash
python -m pytest tests/test_audit_runner.py tests/test_api_baseline.py --target=https://example.com --api-endpoint=/api/status
```

## Checks

| Area | Coverage |
|---|---|
| Reliability | HTTP errors, failed requests, JavaScript exceptions, console errors, missing in-page anchors and source links to observed HTTP errors |
| Performance | Navigation timing, synthetic FCP, LCP and CLS, observed resource count and encoded bytes, asset sizes, cache and compression headers |
| Responsive UI | Desktop, tablet and mobile overflow, broken images, distortion, tap targets, missing viewport metadata and potential label clipping |
| Accessibility | Document language, alternative text, unnamed interactive controls, heading levels, positive tabindex, contrast indicators and optional axe rule results |
| SEO | Titles, duplicates, meta descriptions, canonical and Open Graph tags, JSON-LD syntax and indexing directives |
| Security | Cookie flags, security headers, mixed content, CORS and CSRF field indicators |
| Privacy | Blocked external dependency hosts; does not test tracking, cookies before consent or legal compliance |
| Storefront & sales | Shopify/storefront detection, product offer price/currency metadata, sales CTA anchors, variant options and detached native quantity/email boundary validation; no cart or payment actions |

## Reports

- `reports/audit_report.html` – open directly in a browser; severity filters and up to five embedded viewport screenshots.
- `reports/audit_report.json` – page results, timings, findings, evidence, scan mode and coverage.
- `reports/assets/` – individual screenshots.

Timing measurements show Good, Needs improvement or Poor against web.dev guidance and LexBench DOM/load thresholds; restricted synthetic runs may understate real loading times. The scorecard includes issue priorities grouped by affected URLs, category coverage, browser measurements and a quality index. Each unrestricted page/category contributes 100 for a pass, 50 for a warning or 0 for a failure. Restricted or incomplete checks do not contribute to the score. Coverage is always displayed; no score is produced if there are no unrestricted checks. Imported ZAP and Lighthouse results do not alter that score. Regression comparisons count matching observation types, not individual changed DOM elements, and never mark findings resolved solely because a page was skipped.

Generated reports are ignored by Git. Review them before sharing: URLs, console messages, page text and screenshots may still contain sensitive information even with basic redaction. The scanner does not require an API key or store login credentials.

A finding is a review priority, not proof of a vulnerability. A pass means no issue was found by the completed checks. If render-affecting requests are excluded, otherwise clean categories are marked limited rather than passed. Warnings and failures on restricted pages also need review in a normal browser. The performance data comes from one synthetic browser run; interception overhead and blocked third-party resources affect it. It is not real-user Core Web Vitals data.

Link evidence is based on already-audited exact destinations, without extra network requests. Query-bearing links or unvisited destinations are not treated as broken. Fragment checks do not execute click handlers. The contrast heuristic only evaluates directly painted, opaque solid backgrounds; it is not an accessibility conformance test. Indexing restrictions may be intentional, and JSON-LD checks verify syntax rather than schema or search eligibility.

## Scope

- GET and HEAD only. No form submissions, credential guessing, injection payloads, path enumeration, active ZAP execution, or secret-file checks.
- Exact-origin crawling from discovered links and sitemap entries. External resources, off-origin redirects, unscheduled navigation, service workers and WebSockets are blocked. Missing external resources can affect the rendered page.
- Robots rules are checked by default. Missing or malformed metadata is reported; explicit denial or rate limiting stops the crawl. Document query strings are removed for deduplication. The crawler caps pages, per-page requests, redirects and screenshots.
- HTTPS upgrade is observed when an HTTP target redirects; a HTTPS run does not independently probe HTTP. HEAD verification only compares public, successfully audited, unredirected URLs. A permissive CORS header or missing CSRF field requires review, not a finding of exploitability.
- Some GET endpoints change server state. Known action paths are excluded, but this cannot guarantee that every application is read-only.

## ZAP import

An authorized security team can run ZAP's baseline scan separately in staging, export JSON and pass that report to the scanner:

```bash
python -m pytest tests/test_audit_runner.py --target=https://example.com --zap-json=baseline.json
```

The importer reads traditional `site[].alerts[].instances[]` JSON, filters by origin and deduplicates alerts. It does not launch ZAP, replay requests, expose captured payloads or verify how the imported alerts were collected. Only use trusted baseline or passive reports.

## Accessibility, browser selection and Lighthouse

```bash
python -m pip install -e '.[accessibility]'
python -m playwright install chromium firefox webkit
python -m pytest tests/test_audit_runner.py --target=https://example.com --browser-engine=webkit --report-dir=reports/webkit
```

The axe script is bundled with the optional Python dependency and evaluated in the existing browser context. No CDN is contacted. The report includes violation rule IDs and selectors, engine version, passed rule counts and incomplete checks needing manual review. Browser selection allows separate repeatable audits; compare results from the same engine using `--previous-json`. Chromium is the hosted worker default.

Run Lighthouse separately in an authorized environment and export its JSON. Import it with `--lighthouse-json=report.json`. Lighthouse is deliberately not launched by the scanner: its own browser and network requests would bypass the strict crawl policy. The imported measurements are displayed independently and are not proof of compliance.

## Development

```bash
python -m pip install -e '.[dev]'
python -m ruff check scanner tests conftest.py
python -m pytest tests/test_local_fixture.py -q
```

The tests use local HTTP and DOM fixtures with known defects and valid markup; they do not scan external sites. CI runs the smoke tests on Python 3.11 and 3.12 and checks dependency advisories.

## Client portal

```bash
python -m pip install -e '.[portal,dev]'
python manage.py migrate
python manage.py runserver 127.0.0.1:8000
python manage.py test portal
```

Development uses SQLite and prints email confirmation links to the console. Register, confirm the email, choose a password, add a hostname, and publish the provided TXT record at `_lexbench-audit.<hostname>`. DNS verification uses a fixed public DNS-over-HTTPS resolver; the web application does not visit the submitted website. The account supports password reset and private audit downloads. Each verified account and hostname can request one audit per day. Queue size and request rates are limited; the default is operator approval, not immediate scanning.

The background worker rechecks domain ownership, runs a five-page passive audit in a bounded child process, stores the report privately, and compares against the account's previous audit. The report is sent as a download rather than served as executable HTML on the portal's origin. The worker is intentionally disabled until network isolation is independently enforced and tested. For deployment see [deploy/README.md](deploy/README.md).

## Hosting

The repository includes the audit engine and a client portal. The Docker examples use a persistent PostgreSQL queue and private database-backed reports; Cloudflare Tunnel can publish the web service on a dedicated subdomain. A Cloudflare Containers deployment is an alternative, but requires persistent storage and a tested outbound traffic policy. Keep CLI flags and output paths under server control. Public clients cannot request active mode or local addresses.

The public worker requires verified domain ownership, hard worker time and memory limits, and independently enforced network egress controls. The CLI's initial DNS validation is not a defense against DNS rebinding; block private, loopback, link-local, reserved and metadata destinations on every outbound connection. Use a sandboxed browser with no client credentials or privileged access.

Do not expose the CLI directly to the Internet. See [SECURITY.md](SECURITY.md) for the reporting policy.
