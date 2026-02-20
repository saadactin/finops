from apscheduler.schedulers.background import BackgroundScheduler
from django.core.management import call_command

def run_ml_prediction():
    call_command('run_ml_prediction')

def run_ai_pipeline():
    call_command('run_ai_pipeline')

def start():
    scheduler = BackgroundScheduler()
    scheduler.add_job(run_ml_prediction, 'interval', minutes=2)
    scheduler.add_job(run_ai_pipeline, 'interval', minutes=15)
    scheduler.start()
