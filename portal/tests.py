import json
import re
from pathlib import Path
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core import mail
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from .models import AuditJob, Domain
from .security import normalize_host
from .worker import claim_job, isolated_environment, run_job

User = get_user_model()


@override_settings(
    EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
    TURNSTILE_SECRET_KEY="",
    PRODUCTION=False,
    AUDIT_AUTO_APPROVE=False,
)
class PortalTests(TestCase):
    def test_email_first_registration_and_login(self):
        response = self.client.post(reverse("register"), {"email": "owner@example.com"})
        self.assertEqual(response.status_code, 200)
        user = User.objects.get(username="owner@example.com")
        self.assertFalse(user.is_active)
        self.assertFalse(user.has_usable_password())
        activation = re.search(r"/activate/\d+/[^\s]+/", mail.outbox[0].body).group()
        password = "Fixture-only-Passphrase-42"
        self.assertEqual(self.client.get(activation).status_code, 200)
        self.assertEqual(
            self.client.post(activation, {"new_password1": password, "new_password2": password}).status_code, 302
        )
        user.refresh_from_db()
        self.assertTrue(user.is_active)
        self.assertEqual(self.client.get(activation).status_code, 400)
        response = self.client.post(reverse("login"), {"username": user.username, "password": password})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.client.get(reverse("dashboard")).status_code, 200)
        self.assertEqual(self.client.get(reverse("logout")).status_code, 405)
        self.assertEqual(self.client.post(reverse("logout")).status_code, 302)
        self.assertEqual(self.client.post(reverse("reset_request"), {"email": user.username}).status_code, 200)
        reset = re.search(r"/password/reset/\d+/[^\s]+/", mail.outbox[-1].body).group()
        new_password = "Fixture-only-New-Passphrase-43"
        self.assertEqual(
            self.client.post(reset, {"new_password1": new_password, "new_password2": new_password}).status_code, 302
        )
        self.assertEqual(self.client.get(reset).status_code, 400)
        self.assertEqual(
            self.client.post(reverse("login"), {"username": user.username, "password": new_password}).status_code, 302
        )

    def test_csrf_and_target_validation(self):
        secure_client = Client(enforce_csrf_checks=True)
        self.assertEqual(secure_client.post(reverse("register"), {"email": "x@example.com"}).status_code, 403)
        for value in [
            "http://example.com",
            "https://example.com:8443",
            "127.0.0.1",
            "https://user@example.com",
            "https://example.com/path",
            "https://example.com?q=x",
            "localhost",
        ]:
            with self.assertRaises(ValueError):
                normalize_host(value)
        self.assertEqual(normalize_host("HTTPS://Example.COM/"), "example.com")

    def test_domain_verification_job_quota_and_private_reports(self):
        owner = User.objects.create_user("owner@example.com")
        outsider = User.objects.create_user("outsider@example.com")
        self.client.force_login(owner)
        self.client.post(reverse("add_domain"), {"host": "https://example.com"})
        domain = Domain.objects.get(owner=owner)
        request = reverse("request_audit", args=[domain.pk])
        self.assertEqual(self.client.post(request, {"authorized": "yes"}).status_code, 400)
        with patch("portal.views.verify_domain", return_value=True):
            self.assertEqual(self.client.post(reverse("verify", args=[domain.pk])).status_code, 302)
        self.assertEqual(self.client.post(request, {}).status_code, 400)
        self.assertEqual(self.client.post(request, {"authorized": "yes"}).status_code, 302)
        job = AuditJob.objects.get(owner=owner)
        self.assertFalse(job.approved)
        self.assertEqual(self.client.post(request, {"authorized": "yes"}).status_code, 429)
        self.assertIsNone(claim_job())
        AuditJob.objects.filter(pk=job.pk).update(approved=True)
        claimed = claim_job()
        self.assertEqual(claimed.pk, job.pk)
        self.assertIsNone(claim_job())

        def fake_scan(command, **kwargs):
            self.assertEqual(command[command.index("--target") + 1], "https://example.com/")
            self.assertNotIn("--scan-mode", command)
            folder = Path(command[command.index("--report-dir") + 1])
            (folder / "audit_report.json").write_text(
                json.dumps(
                    {"target": "https://example.com/", "scan_mode": "passive", "summary": {"pages_completed": 1}}
                )
            )
            (folder / "audit_report.html").write_text("<html>Report</html>")

        with (
            patch("portal.worker.verify_domain", return_value=True),
            patch("portal.worker.execute_scan", side_effect=fake_scan),
        ):
            run_job(claimed)
        job.refresh_from_db()
        self.assertEqual(job.status, AuditJob.Status.COMPLETED)
        detail = reverse("job", args=[job.pk])
        download = reverse("report_download", args=[job.pk, "html"])
        response = self.client.get(download)
        self.assertEqual(response.content, b"<html>Report</html>")
        self.assertIn("attachment", response["Content-Disposition"])
        self.assertEqual(response["Cache-Control"], "no-store")
        self.client.force_login(outsider)
        self.assertEqual(self.client.get(detail).status_code, 404)
        self.assertEqual(self.client.get(download).status_code, 404)
        self.assertEqual(self.client.post(request, {"authorized": "yes"}).status_code, 404)

    def test_worker_rechecks_dns_and_filters_environment(self):
        owner = User.objects.create_user("a@example.com")
        domain = Domain.objects.create(owner=owner, host="example.com", verified_at=timezone.now())
        job = AuditJob.objects.create(
            owner=owner, domain=domain, host=domain.host, day=timezone.localdate(), approved=True
        )
        with patch("portal.worker.verify_domain", return_value=False), patch("portal.worker.execute_scan") as spawn:
            run_job(claim_job())
            spawn.assert_not_called()
        job.refresh_from_db()
        self.assertEqual(job.status, AuditJob.Status.FAILED)
        with patch.dict(
            "os.environ",
            {"PORTAL_SECRET_KEY": "fixture-only", "PORTAL_DB_PASSWORD": "fixture-only", "PATH": "fixture-path"},
        ):
            env = isolated_environment()
            self.assertNotIn("PORTAL_SECRET_KEY", env)
            self.assertNotIn("PORTAL_DB_PASSWORD", env)
            self.assertIn("PATH", env)
