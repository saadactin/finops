from django.core.management.base import BaseCommand

from django_api.ai_pipeline import run_ai_pipeline


class Command(BaseCommand):
    help = "Build hourly aggregates, feature store rows, and prediction output for Oracle agents."

    def add_arguments(self, parser):
        parser.add_argument("--agent", dest="agent_name", default=None, help="Optional agent_name filter")
        parser.add_argument(
            "--hours",
            dest="hours",
            type=int,
            default=24 * 14,
            help="Lookback window in hours (default: 336)",
        )

    def handle(self, *args, **options):
        summary = run_ai_pipeline(
            agent_name=options.get("agent_name"),
            lookback_hours=options.get("hours") or (24 * 14),
        )
        self.stdout.write(
            self.style.SUCCESS(
                "AI pipeline completed: "
                f"agents={summary['agents']}, "
                f"metric_hourly={summary['hourly_metric_rows']}, "
                f"sql_hourly={summary['hourly_sql_rows']}, "
                f"features={summary['feature_rows']}, "
                f"predictions={summary['prediction_rows']}"
            )
        )
