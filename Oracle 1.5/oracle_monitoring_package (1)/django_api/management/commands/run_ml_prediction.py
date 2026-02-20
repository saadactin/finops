from django.core.management.base import BaseCommand
from django_api.ml_views import run_prediction
from django.test import RequestFactory

class Command(BaseCommand):
    help = 'Run ML prediction on SQL metrics'

    def handle(self, *args, **options):
        factory = RequestFactory()
        request = factory.post('/monitor/ml/run-prediction/')
        response = run_prediction(request)
        self.stdout.write(self.style.SUCCESS('Prediction completed'))
