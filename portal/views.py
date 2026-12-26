from datetime import timedelta

from django import forms
from django.conf import settings
from django.contrib.auth import get_user_model, login, logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import AuthenticationForm, SetPasswordForm
from django.contrib.auth.tokens import default_token_generator
from django.core.mail import send_mail
from django.db import IntegrityError, transaction
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from .models import AuditJob, Domain
from .security import normalize_host, rate_ok, turnstile_ok, verify_domain

User = get_user_model()


class EmailForm(forms.Form):
    email = forms.EmailField(max_length=150, label="Work email")


class DomainForm(forms.Form):
    host = forms.CharField(max_length=300, label="Website hostname")

    def clean_host(self):
        try:
            return normalize_host(self.cleaned_data["host"])
        except ValueError as exc:
            raise forms.ValidationError(str(exc)) from exc


def ip_limit(request, action: str, limit: int) -> bool:
    address = request.META.get("REMOTE_ADDR", "unknown")
    if settings.TRUST_TUNNEL:
        address = request.META.get("HTTP_CF_CONNECTING_IP", address)
    return rate_ok(f"{action}:{address}", limit)


def form_page(request, title, form, *, action="", notice="", status=200):
    return render(
        request,
        "form.html",
        {"title": title, "form": form, "action": action, "notice": notice, "site_key": settings.TURNSTILE_SITE_KEY},
        status=status,
    )


@require_http_methods(["GET", "POST"])
def register(request):
    if request.user.is_authenticated:
        return redirect("dashboard")
    form = EmailForm(request.POST or None)
    if request.method == "POST":
        if not ip_limit(request, "register", 10) or not turnstile_ok(request, "register"):
            return form_page(
                request, "Create an account", form, action="register", notice="Please try again later.", status=429
            )
        if form.is_valid():
            email = form.cleaned_data["email"].lower()
            if rate_ok(f"signup-email:{email}", 3, 3600):
                user, created = User.objects.get_or_create(
                    username=email, defaults={"email": email, "is_active": False}
                )
                if created:
                    user.set_unusable_password()
                    user.save(update_fields=["password"])
                if not user.is_active:
                    token = default_token_generator.make_token(user)
                    link = settings.PORTAL_PUBLIC_URL + reverse("activate", args=[user.pk, token])
                    try:
                        send_mail(
                            "Confirm your LexBench account",
                            f"Confirm your email and choose a password:\n{link}\n\nThis link expires in one hour.",
                            settings.DEFAULT_FROM_EMAIL,
                            [email],
                            fail_silently=False,
                        )
                    except OSError:
                        pass  # Generic response avoids disclosing whether an address is registered.
            return form_page(
                request,
                "Check your email",
                None,
                notice="If the address is eligible, we’ll send an account confirmation link. Already registered? Sign in.",
            )
    return form_page(request, "Create an account", form, action="register")


@require_http_methods(["GET", "POST"])
def activate(request, user_id, token):
    user = User.objects.filter(pk=user_id, is_active=False).first()
    if not user or not default_token_generator.check_token(user, token):
        return form_page(request, "Link unavailable", None, notice="Request a new confirmation link.", status=400)
    form = SetPasswordForm(user, request.POST or None)
    if request.method == "POST" and form.is_valid():
        with transaction.atomic():
            locked = User.objects.select_for_update().get(pk=user.pk)
            if locked.is_active or not default_token_generator.check_token(locked, token):
                return form_page(request, "Link unavailable", None, status=400)
            locked.set_password(form.cleaned_data["new_password1"])
            locked.is_active = True
            locked.save(update_fields=["password", "is_active"])
        return redirect("login")
    return form_page(request, "Choose your password", form)


@require_http_methods(["GET", "POST"])
def sign_in(request):
    if request.user.is_authenticated:
        return redirect("dashboard")
    data = request.POST.copy() if request.method == "POST" else None
    if data is not None:
        data["username"] = data.get("username", "").lower().strip()
    form = AuthenticationForm(request, data=data)
    form.fields["username"].label = "Email"
    if request.method == "POST":
        if not ip_limit(request, "login", 20) or not turnstile_ok(request, "login"):
            return form_page(request, "Sign in", form, action="login", notice="Please try again later.", status=429)
        if form.is_valid():
            login(request, form.get_user())
            return redirect("dashboard")
    return form_page(request, "Sign in", form, action="login")


@require_http_methods(["GET", "POST"])
def reset_request(request):
    form = EmailForm(request.POST or None)
    if request.method == "POST":
        if not ip_limit(request, "reset", 10) or not turnstile_ok(request, "reset"):
            return form_page(
                request, "Reset password", form, action="reset", notice="Please try again later.", status=429
            )
        if form.is_valid():
            email = form.cleaned_data["email"].lower()
            if rate_ok(f"reset-email:{email}", 3, 3600):
                user = User.objects.filter(username=email, is_active=True).first()
                if user:
                    link = settings.PORTAL_PUBLIC_URL + reverse(
                        "reset_confirm", args=[user.pk, default_token_generator.make_token(user)]
                    )
                    try:
                        send_mail(
                            "Reset your LexBench password",
                            f"Choose a new password:\n{link}\n\nThis link expires in one hour.",
                            settings.DEFAULT_FROM_EMAIL,
                            [email],
                            fail_silently=False,
                        )
                    except OSError:
                        pass
            return form_page(
                request, "Check your email", None, notice="If the account exists, we’ll send a password reset link."
            )
    return form_page(request, "Reset password", form, action="reset")


@require_http_methods(["GET", "POST"])
def reset_confirm(request, user_id, token):
    user = User.objects.filter(pk=user_id, is_active=True).first()
    if not user or not default_token_generator.check_token(user, token):
        return form_page(request, "Link unavailable", None, notice="Request a new reset link.", status=400)
    form = SetPasswordForm(user, request.POST or None)
    if request.method == "POST" and form.is_valid():
        with transaction.atomic():
            locked = User.objects.select_for_update().get(pk=user.pk)
            if not default_token_generator.check_token(locked, token):
                return form_page(request, "Link unavailable", None, status=400)
            locked.set_password(form.cleaned_data["new_password1"])
            locked.save(update_fields=["password"])
        return redirect("login")
    return form_page(request, "Choose a new password", form)


@login_required
@require_POST
def sign_out(request):
    logout(request)
    return redirect("home")


@require_GET
def home(request):
    return render(request, "home.html")


@login_required
@require_GET
def dashboard(request):
    domains = Domain.objects.filter(owner=request.user).order_by("host")
    jobs = AuditJob.objects.filter(owner=request.user).defer("json_report", "html_report")[:30]
    return render(request, "dashboard.html", {"domains": domains, "jobs": jobs, "form": DomainForm()})


@login_required
@require_POST
def add_domain(request):
    form = DomainForm(request.POST)
    if not rate_ok(f"domain-add:{request.user.pk}", 10) or Domain.objects.filter(owner=request.user).count() >= 5:
        return form_page(
            request, "Domain limit reached", None, notice="You can register up to five domains.", status=429
        )
    if not form.is_valid():
        return form_page(request, "Add a website", form, status=400)
    Domain.objects.get_or_create(owner=request.user, host=form.cleaned_data["host"])
    return redirect("dashboard")


@login_required
@require_POST
def verify(request, domain_id):
    domain = get_object_or_404(Domain, pk=domain_id, owner=request.user)
    if not rate_ok(f"domain-verify:{request.user.pk}", 10):
        return form_page(request, "Verification limit reached", None, status=429)
    if verify_domain(domain.host, domain.token):
        domain.verified_at = timezone.now()
        domain.save(update_fields=["verified_at"])
        return redirect("dashboard")
    Domain.objects.filter(pk=domain.pk).update(verified_at=None)
    return form_page(
        request,
        "Domain not verified",
        None,
        notice="We could not find the matching DNS TXT record. Check the exact name and value, then try again.",
        status=400,
    )


@login_required
@require_POST
def request_audit(request, domain_id):
    domain = get_object_or_404(Domain, pk=domain_id, owner=request.user)
    if not rate_ok(f"audit-request:{request.user.pk}", 6):
        return form_page(request, "Request limit reached", None, status=429)
    if (
        not domain.verified_at
        or domain.verified_at < timezone.now() - timedelta(days=1)
        or request.POST.get("authorized") != "yes"
    ):
        return form_page(
            request,
            "Authorization required",
            None,
            notice="Verify your domain again and confirm that you authorize the audit.",
            status=400,
        )
    if AuditJob.objects.filter(status__in=["queued", "running"]).count() >= 100 or not rate_ok(
        "global-audit-requests", 100, 3600
    ):
        return form_page(request, "Audit queue is full", None, notice="Try again later.", status=503)
    try:
        with transaction.atomic():
            job = AuditJob.objects.create(
                owner=request.user,
                domain=domain,
                host=domain.host,
                day=timezone.localdate(),
                approved=settings.AUDIT_AUTO_APPROVE,
            )
    except IntegrityError:
        return form_page(
            request,
            "Daily limit reached",
            None,
            notice="Free accounts can run one audit per day, and each domain can be scanned once per day.",
            status=429,
        )
    return redirect("job", job_id=job.pk)


@login_required
@require_GET
def job_detail(request, job_id):
    job = get_object_or_404(AuditJob.objects.defer("json_report", "html_report"), pk=job_id, owner=request.user)
    return render(request, "job.html", {"job": job})


@login_required
@require_GET
def report_download(request, job_id, kind):
    job = get_object_or_404(AuditJob, pk=job_id, owner=request.user, status=AuditJob.Status.COMPLETED)
    if kind not in {"html", "json"}:
        return HttpResponse(status=404)
    data = job.html_report if kind == "html" else job.json_report
    if not data:
        return HttpResponse(status=404)
    response = HttpResponse(bytes(data), content_type="application/octet-stream")
    response["Content-Disposition"] = f'attachment; filename="lexbench-audit-{job.pk}.{kind}"'
    return response
