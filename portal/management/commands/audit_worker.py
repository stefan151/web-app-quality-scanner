import time

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from portal.worker import claim_job, run_job


class Command(BaseCommand):
    help = "Process approved passive audit jobs (one worker per isolated deployment)."

    def add_arguments(self, parser):
        parser.add_argument("--once", action="store_true")

    def handle(self, *args, **options):
        if not settings.AUDIT_WORKER_ENABLED or not settings.AUDIT_EGRESS_CONFIRMED:
            raise CommandError("Worker disabled. Configure and test enforced network isolation first.")
        while True:
            job = claim_job()
            if job:
                run_job(job)
            if options["once"]:
                return
            time.sleep(3)
