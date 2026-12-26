# LexBench Cloudflare Free edition

This is a separate lightweight hosted edition. The Python/Django/Playwright v1.3.0 scanner and portal remain unchanged. The free edition uses Workers, a SQLite-backed Durable Object and Chromium through Browser Run. It does not use Containers, a paid database or a paid email service.

## Deploy on Workers Free

1. In the Cloudflare dashboard, confirm the Workers Free plan. Create a Worker from the GitHub repo `stefan151/web-app-quality-scanner`, name it `lexbench-audit-free`, set root directory `cloudflare`, production branch `main`, deploy command `npx wrangler deploy` (install dependencies first). Do not enable paid features.
2. Alternatively, from this directory run `npm install`, `npm test`, `npx wrangler login`, then `npm run deploy`. Wrangler provisions the Durable Object and browser binding using the checked-in configuration. No credentials are committed.
3. Check `/health` and the home page on the workers.dev URL. Add the `audit.lexbench.net` custom domain only after the preview is verified and only if it does not replace an existing route. Test TLS, registration, challenging TXT record, deletion, and report access from another browser session.
4. Set a unique TXT challenge from the portal for an owned test domain. Verify DNS, then run a scan. Inspect results and Browser Run usage. Test off-origin redirects, blocked resources and WebSockets against controlled fixtures before approving more domains.

## Scope

- Browser sessions are limited to five attempts per UTC day, at least 90 seconds apart, and one per approved hostname per day. The provider additionally enforces its free quota. Client-chosen arbitrary hostnames cannot trigger browser sessions; exact hostname approval is a separate operator-maintained list. Only LexBench's own hostnames are initially approved, and DNS ownership is required even for them. Do not add third-party domains until authorization and egress behavior have been verified. The hostname guardrail covers HTTP(S); it is not a general-purpose network isolation proof.
- The service checks one public HTTPS homepage using a guarded Chromium session, blocking third-party HTTP requests, non-read-only methods, WebSockets, known action paths and service workers. GET can nonetheless have side effects; approve only appropriate sites. No active security probes. The free report contains JSON and heuristic findings, not full axe, Firefox/WebKit, screenshots, a multi-page crawl or a conformance assessment.
- Private browser session tokens are random and stored only as hashes in the Durable Object. There is no email account/password recovery in this edition; keep the same browser and download the report. Audit requests expire after seven days (cleanup on next access); users may delete a completed request. This is not the full account portal. No personal email addresses collected.
- Deploy the full Python service separately if permanent accounts, verified email delivery, detailed artifacts, multi-page and cross-browser testing, or larger scan capacity are required.

Run `npm test` for local scope and lifecycle tests. They do not exercise Cloudflare remotely.
