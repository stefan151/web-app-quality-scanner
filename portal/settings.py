import os
from pathlib import Path

import django
from django.core.exceptions import ImproperlyConfigured
from django.core.management.utils import get_random_secret_key

BASE_DIR = Path(__file__).resolve().parent.parent
PRODUCTION = os.environ.get("PORTAL_ENV") == "production"
SECRET_KEY = os.environ.get("PORTAL_SECRET_KEY") or (get_random_secret_key() if not PRODUCTION else "")
ALLOWED_HOSTS = os.environ.get("PORTAL_HOSTS", "localhost,127.0.0.1,testserver").split(",")
DEBUG = False
if PRODUCTION and (len(SECRET_KEY) < 50 or "*" in ALLOWED_HOSTS or django.VERSION[:2] != (5, 2)):
    raise ImproperlyConfigured("Production requires a strong PORTAL_SECRET_KEY, explicit hosts and Django 5.2 LTS.")

INSTALLED_APPS = ["django.contrib.auth", "django.contrib.contenttypes", "django.contrib.sessions", "portal"]
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "portal.security.ResponseHeaders",
]
ROOT_URLCONF = "portal.urls"
TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "portal" / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
            ]
        },
    }
]
WSGI_APPLICATION = "portal.wsgi.application"
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": os.environ.get("PORTAL_DB_PATH", str(BASE_DIR / "portal.sqlite3")),
    }
}
if os.environ.get("PORTAL_DB_HOST"):
    DATABASES["default"] = {
        "ENGINE": "django.db.backends.postgresql",
        "HOST": os.environ["PORTAL_DB_HOST"],
        "PORT": os.environ.get("PORTAL_DB_PORT", "5432"),
        "NAME": os.environ.get("PORTAL_DB_NAME", "lexbench"),
        "USER": os.environ["PORTAL_DB_USER"],
        "PASSWORD": os.environ["PORTAL_DB_PASSWORD"],
        "OPTIONS": {"sslmode": os.environ.get("PORTAL_DB_SSLMODE", "verify-full")},
    }
if PRODUCTION and DATABASES["default"]["ENGINE"] != "django.db.backends.postgresql":
    raise ImproperlyConfigured("Production requires persistent PostgreSQL storage.")
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 12}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
USE_TZ = True
LOGIN_URL = "/login/"
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = PRODUCTION
CSRF_COOKIE_SECURE = PRODUCTION
SESSION_COOKIE_AGE = 86400
SECURE_SSL_REDIRECT = PRODUCTION
SECURE_HSTS_SECONDS = 31536000 if PRODUCTION else 0
SECURE_HSTS_INCLUDE_SUBDOMAINS = False
SECURE_HSTS_PRELOAD = False
TRUST_TUNNEL = os.environ.get("PORTAL_TRUST_TUNNEL") == "1"
if TRUST_TUNNEL:
    # Only enable when the origin is unreachable except through the trusted tunnel.
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
SECURE_REFERRER_POLICY = "no-referrer"
SECURE_CONTENT_TYPE_NOSNIFF = True
X_FRAME_OPTIONS = "DENY"
DATA_UPLOAD_MAX_MEMORY_SIZE = 32_768
DATA_UPLOAD_MAX_NUMBER_FIELDS = 30
TURNSTILE_SITE_KEY = os.environ.get("TURNSTILE_SITE_KEY", "")
TURNSTILE_SECRET_KEY = os.environ.get("TURNSTILE_SECRET_KEY", "")
PORTAL_PUBLIC_URL = os.environ.get("PORTAL_PUBLIC_URL", "http://127.0.0.1:8000").rstrip("/")
EMAIL_BACKEND = (
    "django.core.mail.backends.smtp.EmailBackend" if PRODUCTION else "django.core.mail.backends.console.EmailBackend"
)
EMAIL_HOST = os.environ.get("PORTAL_SMTP_HOST", "localhost")
EMAIL_PORT = int(os.environ.get("PORTAL_SMTP_PORT", "587"))
EMAIL_HOST_USER = os.environ.get("PORTAL_SMTP_USER", "")
EMAIL_HOST_PASSWORD = os.environ.get("PORTAL_SMTP_PASSWORD", "")
EMAIL_USE_TLS = True
EMAIL_TIMEOUT = 10
DEFAULT_FROM_EMAIL = os.environ.get("PORTAL_FROM_EMAIL", "audit@localhost")
PASSWORD_RESET_TIMEOUT = 3600
AUDIT_AUTO_APPROVE = os.environ.get("AUDIT_AUTO_APPROVE") == "1"
AUDIT_WORKER_ENABLED = os.environ.get("AUDIT_WORKER_ENABLED") == "1"
AUDIT_EGRESS_CONFIRMED = os.environ.get("AUDIT_EGRESS_CONFIRMED") == "1"
if PRODUCTION and (
    not PORTAL_PUBLIC_URL.startswith("https://")
    or not TURNSTILE_SITE_KEY
    or not TURNSTILE_SECRET_KEY
    or not os.environ.get("PORTAL_SMTP_HOST")
):
    raise ImproperlyConfigured("Production requires HTTPS public URL, Turnstile and email delivery configuration.")
if AUDIT_AUTO_APPROVE and not AUDIT_EGRESS_CONFIRMED:
    raise ImproperlyConfigured("Automatic approval requires an independently enforced and tested worker egress policy.")
