from django.core.management.base import BaseCommand
from django.core.management import call_command
from django_api.ml_views import run_prediction
from django.test import RequestFactory

class Command(BaseCommand):
    help = 'Run ML prediction on SQL metrics'

    def handle(self, *args, **options):
        factory = RequestFactory()
        request = factory.post('/monitor/ml/run-prediction/')
        run_prediction(request)
        call_command("run_ai_pipeline")
        self.stdout.write(self.style.SUCCESS('Prediction completed'))
