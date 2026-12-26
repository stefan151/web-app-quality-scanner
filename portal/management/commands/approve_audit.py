from django.core.management.base import BaseCommand, CommandError

from portal.models import AuditJob


class Command(BaseCommand):
    help = "Approve a queued request after reviewing the requested domain and scope."

    def add_arguments(self, parser):
        parser.add_argument("job_id")

    def handle(self, *args, **options):
        if not AuditJob.objects.filter(pk=options["job_id"], status=AuditJob.Status.QUEUED).update(approved=True):
            raise CommandError("No matching queued request.")
        self.stdout.write("Audit approved. The worker will recheck DNS ownership before scanning.")
