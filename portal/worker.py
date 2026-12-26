import json
import os
import signal
import subprocess
import sys
import tempfile
from datetime import timedelta
from pathlib import Path

from django.conf import settings
from django.db import IntegrityError, transaction
from django.utils import timezone

from .models import AuditJob
from .security import normalize_host, verify_domain

MAX_REPORT_BYTES = 12_000_000
JOB_TIMEOUT = 180


def claim_job() -> AuditJob | None:
    # One worker process per deployment. The conditional update prevents duplicate claims.
    now = timezone.now()
    AuditJob.objects.filter(status=AuditJob.Status.RUNNING, started_at__lt=now - timedelta(minutes=10)).update(
        status=AuditJob.Status.FAILED, finished_at=now, message="The worker stopped before completing the audit."
    )
    if AuditJob.objects.filter(status=AuditJob.Status.RUNNING).exists():
        return None
    candidate = AuditJob.objects.filter(status=AuditJob.Status.QUEUED, approved=True).order_by("created_at").first()
    if not candidate:
        return None
    try:
        with transaction.atomic():
            if AuditJob.objects.filter(pk=candidate.pk, status=AuditJob.Status.QUEUED, approved=True).update(
                status=AuditJob.Status.RUNNING, started_at=now
            ):
                candidate.refresh_from_db()
                return candidate
    except IntegrityError:
        pass
    return None


def fail(job: AuditJob, message: str) -> None:
    AuditJob.objects.filter(pk=job.pk, status=AuditJob.Status.RUNNING).update(
        status=AuditJob.Status.FAILED, finished_at=timezone.now(), message=message, json_report=None, html_report=None
    )


def isolated_environment() -> dict:
    # No application, SMTP, database, or Turnstile credentials in the scanner process.
    keys = {
        "PATH",
        "SYSTEMROOT",
        "WINDIR",
        "TEMP",
        "TMP",
        "TMPDIR",
        "HOME",
        "USERPROFILE",
        "LOCALAPPDATA",
        "PLAYWRIGHT_BROWSERS_PATH",
        "LANG",
        "LC_ALL",
    }
    return {key: val for key, val in os.environ.items() if key.upper() in keys}


def bounded_file(path: Path) -> bytes:
    if not path.is_file() or path.stat().st_size > MAX_REPORT_BYTES:
        raise ValueError("Report unavailable or too large")
    return path.read_bytes()


def execute_scan(command: list[str]) -> None:
    # A timeout on the Python parent alone can leave browser descendants alive.
    if os.name != "posix":
        raise OSError("Hosted workers require a Linux/POSIX process supervisor")
    with subprocess.Popen(
        command,
        cwd=settings.BASE_DIR,
        env=isolated_environment(),
        start_new_session=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ) as process:
        try:
            code = process.wait(timeout=JOB_TIMEOUT)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
            raise
        if code:
            raise subprocess.CalledProcessError(code, command)


def run_job(job: AuditJob) -> None:
    try:
        host = normalize_host(job.host)
        if host != job.domain.host or job.owner_id != job.domain.owner_id or not verify_domain(host, job.domain.token):
            fail(job, "Domain verification expired or DNS record could not be confirmed.")
            return
        with tempfile.TemporaryDirectory(prefix="lexbench-audit-") as directory:
            folder = Path(directory)
            command = [
                sys.executable,
                "-m",
                "scanner.cli",
                "--target",
                f"https://{host}/",
                "--report-dir",
                str(folder),
                "--max-pages",
                "5",
                "--delay-ms",
                "500",
            ]
            previous = (
                AuditJob.objects.filter(owner=job.owner, host=host, status=AuditJob.Status.COMPLETED)
                .exclude(json_report=None)
                .order_by("-finished_at")
                .first()
            )
            if previous and previous.json_report:
                baseline = folder / "previous.json"
                baseline.write_bytes(bytes(previous.json_report))
                command.extend(["--previous-json", str(baseline)])
            execute_scan(command)
            json_bytes = bounded_file(folder / "audit_report.json")
            html_bytes = bounded_file(folder / "audit_report.html")
            data = json.loads(json_bytes)
            if (
                data.get("target") != f"https://{host}/"
                or data.get("scan_mode") != "passive"
                or not isinstance(data.get("summary"), dict)
            ):
                raise ValueError("Unexpected report scope")
            AuditJob.objects.filter(pk=job.pk, status=AuditJob.Status.RUNNING).update(
                status=AuditJob.Status.COMPLETED,
                finished_at=timezone.now(),
                summary=data["summary"],
                json_report=json_bytes,
                html_report=html_bytes,
            )
    except subprocess.TimeoutExpired:
        fail(job, "The audit exceeded its time budget. No automatic retry was made.")
    except (subprocess.CalledProcessError, OSError, ValueError, TypeError):
        fail(job, "The audit could not complete. Contact LexBench if the problem persists.")
