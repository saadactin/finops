from django.apps import AppConfig
import os


class DjangoApiConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'django_api'

    def ready(self):
        from . import signals  # noqa: F401
        if os.getenv("RUN_ACTMON_SCHEDULER", "0") == "1" and os.getenv("RUN_MAIN") == "true":
            from . import scheduler
            scheduler.start()
