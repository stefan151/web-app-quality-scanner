import re
from urllib.parse import urlsplit

from playwright.sync_api import Page

from .checks_reliability import NetworkLog
from .models import Finding, Severity, finding, safe_url


def check_security(page: Page, url: str, headers: dict[str, str], log: NetworkLog) -> list[Finding]:
    headers = {k.lower(): v for k, v in headers.items()}
    https = urlsplit(url).scheme == "https"
    out: list[Finding] = []

    def add(
        title: str,
        severity: Severity,
        desc: str,
        rec: str,
        proof: dict,
        mapping: str = "A05:2021 Security Misconfiguration",
    ) -> None:
        out.append(finding("Security", severity, title, url, desc, rec, proof, mapping))

    required = {
        "x-content-type-options": "Set nosniff where appropriate.",
        "content-security-policy": "Deploy a tested, restrictive CSP.",
        "referrer-policy": "Choose an explicit privacy-preserving referrer policy.",
    }
    if https:
        required["strict-transport-security"] = "Consider HSTS after validating HTTPS coverage."
    for name, rec in required.items():
        if not headers.get(name):
            add(
                f"Missing {name}",
                Severity.LOW,
                "The document response does not declare this defense-in-depth header.",
                rec,
                {"header": name, "value": "absent"},
            )
    csp = headers.get("content-security-policy", "")
    directives = {parts[0].lower(): parts[1:] for d in csp.split(";") if (parts := d.strip().split())}
    effective = directives.get("script-src", directives.get("default-src", []))
    risky = [v for v in effective if v in {"*", "'unsafe-inline'", "'unsafe-eval'", "http:", "https:", "data:"}]
    if csp and (risky or not effective):
        add(
            "Permissive script CSP",
            Severity.MEDIUM,
            "Effective script sources appear broad; this is not proof of XSS.",
            "Review script sources and use explicit trusted origins or nonces.",
            {
                "directive": "script-src/default-src",
                "broad_sources": risky,
                "missing_effective_directive": not effective,
            },
            "A03:2021 Injection (defense-in-depth)",
        )
    if not headers.get("x-frame-options") and "frame-ancestors" not in directives:
        add(
            "Missing framing policy",
            Severity.LOW,
            "No recognized framing policy was observed.",
            "Use frame-ancestors or X-Frame-Options if embedding is not required.",
            {"x-frame-options": "absent", "frame-ancestors": "absent"},
        )
    if headers.get("x-content-type-options") and headers["x-content-type-options"].lower().strip() != "nosniff":
        add(
            "Unexpected content-type options value",
            Severity.LOW,
            "The response does not declare the recognized nosniff value.",
            "Set X-Content-Type-Options: nosniff where appropriate.",
            {"value": headers["x-content-type-options"][:100]},
        )
    if (
        https
        and headers.get("strict-transport-security")
        and not re.search(r"(?:^|;)\s*max-age\s*=\s*[1-9]\d*", headers["strict-transport-security"], re.I)
    ):
        add(
            "HSTS policy not enabled",
            Severity.LOW,
            "HSTS has no recognized positive max-age.",
            "Review and deploy a suitable HSTS policy.",
            {"header": "strict-transport-security", "value": headers["strict-transport-security"][:100]},
        )
    for cookie in page.context.cookies([url]):
        flags = {"secure": cookie.get("secure"), "httpOnly": cookie.get("httpOnly"), "sameSite": cookie.get("sameSite")}
        missing = [
            k
            for k, required in (
                ("Secure", https and not flags["secure"]),
                ("HttpOnly", not flags["httpOnly"]),
                ("SameSite", not flags["sameSite"] or flags["sameSite"] == "None"),
            )
            if required
        ]
        if missing:
            add(
                "Cookie flags require review",
                Severity.LOW,
                "Observed cookie attributes may be weaker than appropriate for sensitive cookies; functional cookies may intentionally differ.",
                "Review cookie purpose and set suitable attributes.",
                {"cookie_name": cookie["name"], "flags": flags, "review": missing},
                "A07:2021 Identification and Authentication Failures",
            )
    # Browser cookie normalization can hide omission of SameSite; inspect only attribute names from Set-Cookie.
    raw_cookies = headers.get("set-cookie", "").splitlines()
    for raw in raw_cookies:
        attrs = [x.strip().split("=", 1)[0].lower() for x in raw.split(";")[1:]]
        if raw and "samesite" not in attrs:
            add(
                "SameSite attribute not explicit",
                Severity.LOW,
                "Set-Cookie omits an explicit SameSite policy.",
                "Choose a suitable SameSite attribute; verify cross-site flows.",
                {"cookie_name": raw.split("=", 1)[0].strip(), "SameSite": "absent"},
            )
    if https:
        mixed = page.evaluate(
            """() => [...document.querySelectorAll('script[src],img[src],iframe[src],link[rel=stylesheet][href],video[src],audio[src],source[src]')].map(e=>e.getAttribute('src')||e.getAttribute('href')).filter(s=>s?.startsWith('http://')).slice(0,30)"""
        )
        if mixed:
            add(
                "Insecure subresource references",
                Severity.MEDIUM,
                "HTTPS markup refers to HTTP resources; browser may block or upgrade them.",
                "Use HTTPS for all subresources.",
                {"resources": [safe_url(x) for x in mixed]},
                "A02:2021 Cryptographic Failures",
            )
    for resource, h in [(url, headers)] + [(r["url"], r["headers"]) for r in log.responses if r["type"] != "document"]:
        origin, creds = h.get("access-control-allow-origin", ""), h.get("access-control-allow-credentials", "")
        if origin == "*" and creds.lower() == "true":
            add(
                "Conflicting CORS headers",
                Severity.MEDIUM,
                "Wildcard origin and credential allowance coexist; browsers reject credentialed wildcard access.",
                "Review server CORS policy and restrict trusted origins.",
                {"resource": resource, "allow_origin": origin, "allow_credentials": creds},
            )
        elif (
            origin
            and origin not in {"*", f"{urlsplit(url).scheme}://{urlsplit(url).netloc}"}
            and creds.lower() == "true"
        ):
            add(
                "Credentialed cross-origin policy review",
                Severity.INFO,
                "A different origin is explicitly allowed with credentials. Reflection is not established by passive observation.",
                "Verify the allowlist and intended trust relationship.",
                {"resource": resource, "allow_origin": origin, "allow_credentials": creds},
            )
    forms = page.evaluate(
        """() => [...document.forms].filter(f=>f.method.toLowerCase()==='post').map((f,i)=>({index:i,action:f.action,hasHint:[...f.elements].some(e=>e.type==='hidden'&&/csrf|xsrf|authenticity.token|requestverificationtoken|nonce/i.test(e.name))})).filter(f=>!f.hasHint)"""
    )
    for form in forms[:30]:
        add(
            "POST form: verify anti-CSRF protection",
            Severity.INFO,
            "No recognizable hidden anti-CSRF field was found. Other protections may exist; this is not a confirmed vulnerability.",
            "Verify server-side CSRF defenses with the application owner.",
            {"form_index": form["index"], "action": safe_url(form["action"]), "recognizable_hidden_token": False},
            "A01:2021 Broken Access Control",
        )
    return out
