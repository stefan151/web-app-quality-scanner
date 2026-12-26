# QA Site Scanner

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

For a client-supplied status API:

```bash
python -m pytest tests/test_audit_runner.py tests/test_api_baseline.py --target=https://example.com --api-endpoint=/api/status
```

## Checks

| Area | Coverage |
|---|---|
| Reliability | HTTP errors, failed requests, uncaught JavaScript exceptions and console errors |
| Performance | Navigation timing, synthetic LCP and CLS, asset sizes, cache and compression headers |
| Responsive UI | Desktop, tablet and mobile overflow, broken images, distortion and tap targets |
| Accessibility | Document language, alternative text, unlabeled controls, heading levels |
| SEO | Titles, duplicates, meta descriptions, canonical and Open Graph tags |
| Security | Cookie flags, security headers, mixed content, CORS and CSRF field indicators |

## Reports

- `reports/audit_report.html` – open directly in a browser; severity filters and up to five embedded viewport screenshots.
- `reports/audit_report.json` – page results, timings, findings, evidence, scan mode and coverage.
- `reports/assets/` – individual screenshots.

Generated reports are ignored by Git. Review them before sharing: URLs, console messages, page text and screenshots may still contain sensitive information even with basic redaction. The scanner does not require an API key or store login credentials.

A finding is a review priority, not proof of a vulnerability. A pass means no issue was found by the completed checks. Incomplete coverage is reported separately. The performance data comes from one synthetic browser run; interception overhead and blocked third-party resources affect it. It is not real-user Core Web Vitals data.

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

## Development

```bash
python -m pip install -e '.[dev]'
python -m ruff check scanner tests conftest.py
python -m pytest tests/test_local_fixture.py -q
```

The tests use a local HTTP fixture; they do not scan external sites. CI runs the smoke tests on Python 3.11 and 3.12 and checks dependency advisories.

## Hosting

This repository contains the audit engine, not a public web application. A hosted service needs a job API, authorization, a queue, report storage, and workers. Keep the CLI flags and output paths under server control. Do not allow public clients to set active mode or `--allow-local` directly.

For a Cloudflare deployment, a Worker can accept and validate requests, a Queue can hold jobs, and a container can run the Python and Chromium process. Keep reports private in R2 and give the authorized requester a short-lived download link. Use per-domain and per-user limits, hard worker time and memory limits, verified domain ownership, and an enforced network egress policy. The CLI's initial DNS validation is not a defense against DNS rebinding; block private, loopback, link-local, reserved and metadata destinations on every outbound connection. Use a sandboxed browser with no client credentials or privileged access.

Do not expose the CLI directly to the Internet. See [SECURITY.md](SECURITY.md) for the reporting policy.
