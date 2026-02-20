from django.db.models.signals import post_migrate
from django.dispatch import receiver
from django.contrib.auth.models import Group


@receiver(post_migrate)
def ensure_roles(sender, **kwargs):
    if sender.name != "django_api":
        return
    for role in ("Admin", "Operator", "Viewer"):
        Group.objects.get_or_create(name=role)
