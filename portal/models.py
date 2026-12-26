import secrets
import uuid

from django.conf import settings
from django.db import models


def domain_token():
    return secrets.token_urlsafe(24)


class Domain(models.Model):
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    host = models.CharField(max_length=253)
    token = models.CharField(max_length=64, default=domain_token)
    verified_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["owner", "host"], name="unique_owner_host")]


class AuditJob(models.Model):
    class Status(models.TextChoices):
        QUEUED = "queued", "Queued"
        RUNNING = "running", "Running"
        COMPLETED = "completed", "Completed"
        FAILED = "failed", "Failed"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    domain = models.ForeignKey(Domain, on_delete=models.CASCADE)
    host = models.CharField(max_length=253)
    day = models.DateField()
    status = models.CharField(max_length=12, choices=Status.choices, default=Status.QUEUED)
    approved = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True)
    finished_at = models.DateTimeField(null=True)
    message = models.CharField(max_length=250, blank=True)
    summary = models.JSONField(default=dict)
    json_report = models.BinaryField(null=True)
    html_report = models.BinaryField(null=True)

    class Meta:
        ordering = ["-created_at"]
        constraints = [
            models.UniqueConstraint(fields=["owner", "day"], name="one_user_audit_daily"),
            models.UniqueConstraint(fields=["host", "day"], name="one_host_audit_daily"),
            models.UniqueConstraint(fields=["status"], condition=models.Q(status="running"), name="one_running_job"),
        ]


class RateBucket(models.Model):
    key = models.CharField(max_length=64, primary_key=True)
    window = models.BigIntegerField()
    count = models.PositiveIntegerField(default=0)
