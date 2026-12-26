import hashlib
import ipaddress
import json
import re
import time
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from django.conf import settings
from django.db import transaction
from django.db.models import F

from .models import RateBucket


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fixed_json(endpoint: str, data: dict, *, post: bool = False) -> dict:
    encoded = urlencode(data).encode()
    req = Request(
        endpoint if post else endpoint + "?" + encoded.decode(),
        data=encoded if post else None,
        headers={"Accept": "application/dns-json" if not post else "application/json"},
    )
    with build_opener(NoRedirect()).open(req, timeout=5) as response:
        raw = response.read(65_537)
        if len(raw) > 65_536:
            raise ValueError("Reply too large")
    result = json.loads(raw)
    if not isinstance(result, dict):
        raise ValueError("Invalid response")
    return result


def normalize_host(value: str) -> str:
    value = value.strip().lower()
    if len(value) > 300 or re.search(r"[\s\\]", value):
        raise ValueError("Enter a public HTTPS hostname without a path or port.")
    p = urlsplit(value if "://" in value else "https://" + value)
    if (
        p.scheme != "https"
        or not p.hostname
        or p.username
        or p.password
        or p.port is not None
        or p.path not in ("", "/")
        or p.query
        or p.fragment
    ):
        raise ValueError("Enter a public HTTPS hostname without a path or port.")
    host = p.hostname.encode("idna").decode("ascii").rstrip(".")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("IP addresses are not accepted.")
    if (
        len(host) > 253
        or not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}", host)
        or host.endswith((".local", ".localhost", ".internal", ".test", ".invalid"))
    ):
        raise ValueError("Enter a public domain hostname.")
    return host


def verify_domain(host: str, token: str) -> bool:
    try:
        name = "_lexbench-audit." + normalize_host(host)
        result = fixed_json("https://cloudflare-dns.com/dns-query", {"name": name, "type": "TXT"})
        return result.get("Status") == 0 and any(
            r.get("type") == 16
            and r.get("name", "").rstrip(".").lower() == name
            and r.get("data", "").strip('"') == token
            for r in result.get("Answer", [])
        )
    except (OSError, ValueError, TypeError, AttributeError):
        return False


def turnstile_ok(request, action: str) -> bool:
    if not settings.TURNSTILE_SECRET_KEY:
        return not settings.PRODUCTION
    token = request.POST.get("cf-turnstile-response", "")
    if not token or len(token) > 2048:
        return False
    try:
        result = fixed_json(
            "https://challenges.cloudflare.com/turnstile/v0/siteverify",
            {"secret": settings.TURNSTILE_SECRET_KEY, "response": token},
            post=True,
        )
        return (
            result.get("success") is True
            and result.get("hostname") == urlsplit(settings.PORTAL_PUBLIC_URL).hostname
            and result.get("action") == action
        )
    except (OSError, ValueError):
        return False


def rate_ok(key: str, limit: int, seconds: int = 900) -> bool:
    digest = hashlib.sha256(key.encode()).hexdigest()
    window = int(time.time()) // seconds
    with transaction.atomic():
        bucket, _ = RateBucket.objects.get_or_create(key=digest, defaults={"window": window, "count": 0})
        RateBucket.objects.filter(key=digest, window__lt=window).update(window=window, count=0)
        return bool(
            RateBucket.objects.filter(key=bucket.key, window=window, count__lt=limit).update(count=F("count") + 1)
        )


class ResponseHeaders:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        response["Cache-Control"] = "no-store"
        if "Content-Security-Policy" not in response:
            response["Content-Security-Policy"] = (
                "default-src 'none'; style-src 'unsafe-inline'; script-src https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; img-src 'self' data:"
            )
        return response
