# Deploying the audit service

The portal is a Django WSGI service; the scanner requires Python, Chromium and a separate worker process. Cloudflare Pages alone cannot run it. The supplied Docker targets separate the web process from the browser dependencies. PostgreSQL is required in production; SQLite is for development only.

## Launch the request portal

1. Provision a Linux container host with PostgreSQL over TLS, SMTP delivery and a persistent database with backups. Do not expose PostgreSQL publicly.
2. Create a Cloudflare Turnstile widget restricted to your audit hostname. Fill `deploy/.env` from `deploy/.env.example` using your own secrets. Generate the Django secret locally; do not commit it. Keep the audit worker flags at zero.
3. From `deploy/`, build and migrate the application:

```sh
docker compose build web
docker compose run --rm web python manage.py check --deploy
docker compose run --rm web python manage.py migrate
docker compose up -d web
```

4. Install Cloudflare Tunnel on the host and map a new hostname such as `audit.lexbench.net` to `http://127.0.0.1:8000`. The origin must only be reachable through the trusted tunnel before `PORTAL_TRUST_TUNNEL=1` is set; never trust forwarded headers on an exposed origin. Existing `lexbench.net` routes remain unchanged. Add a link from the company site when the portal works. [Cloudflare Tunnel documentation](https://developers.cloudflare.com/tunnel/get-started/).
5. Run a real signup, email confirmation, password reset and Turnstile verification with an authorized test account. Confirm HTTPS, no caching of account pages, and that reports cannot be accessed by a second account.

This provides a request-only portal. It does not run scans until an isolated worker is configured. Review requests with `python manage.py approve_audit <job-uuid>`; that command alone does not start the worker.

## Enable automatic worker execution only after isolation tests

The browser is not a trusted process. Initial DNS validation and Playwright request interception are not sufficient SSRF protection. A public user must never be able to reach a private network, metadata service, database or management endpoint through the scanner. The compose worker profile is a packaging example, not a network sandbox.

- Run each browser job with a non-root identity, Chromium sandbox, constrained memory, CPU, process count and wall-clock lifetime. A child-process environment allowlist is not an OS security boundary; isolate it from the portal's filesystem, credentials and database network.
- Deny direct outbound network access. Use an enforced egress broker that checks the exact verified HTTPS origin and GET/HEAD methods, resolves DNS to public IP addresses, pins the chosen address for each connection, refuses private, reserved, link-local and metadata addresses including mapped IPv6, and refuses redirects outside scope. Deny all other ports/protocols. Do not rely on an environment flag or hostname check alone.
- Test isolation against controlled private/loopback, DNS rebinding, redirect, request flood, oversized response, worker crash and time-budget fixtures before public execution. Verify the browser cannot bypass the broker using service workers, WebSockets, WebRTC, DNS or secondary network APIs.
- Apply a durable single-worker lease, rate limits, request/response size caps, hard execution time and retention policies. The worker's queue uses a database uniqueness constraint for one active job; the scanner subprocess is terminated as a process group on timeout on Linux. A host supervisor must also terminate orphan processes and enforce memory limits.
- Restrict infrastructure credentials to the services that need them. Keep reports private; review screenshots and logs for sensitive data. Establish account and report deletion, retention, backups and abuse-support procedures before launch. Marketing subscriptions must be separate and opt-in.

Only after these checks pass, set `AUDIT_EGRESS_CONFIRMED=1` and `AUDIT_WORKER_ENABLED=1` in the isolated worker environment. `AUDIT_AUTO_APPROVE=1` additionally enables automatic approval in the portal. The supplied configuration deliberately fails closed otherwise. These flags acknowledge infrastructure controls; they do not implement them.

Cloudflare Containers is another possible compute target, but it requires a paid Workers plan, durable external storage, and a separately tested outbound handler. Do not deploy the worker with unrestricted `enableInternet: true`. See [container outbound traffic](https://developers.cloudflare.com/containers/configuration/outbound-traffic/) and [container pricing](https://developers.cloudflare.com/containers/platform/pricing/).
