from django.db.models.signals import post_migrate
from django.dispatch import receiver
from django.contrib.auth.models import Group, Permission
from django.contrib.auth import get_user_model
from django.db.models.signals import post_save
from django.db.utils import OperationalError, ProgrammingError
from .models import AppUserProfile


@receiver(post_migrate)
def ensure_roles(sender, **kwargs):
    groups = {}
    for role in ("Admin", "Operator", "Viewer"):
        groups[role], _ = Group.objects.get_or_create(name=role)

    # App-level Admin role gets full Django model permissions, so staff users in this
    # group can manage users/roles/instances from /admin without superuser flag.
    admin_group = groups["Admin"]
    all_perms = Permission.objects.all()
    admin_group.permissions.set(all_perms)

    # Ensure every existing user has an app profile identifier.
    try:
        User = get_user_model()
        for u in User.objects.all().only("id", "username"):
            desired = str(getattr(u, "username", "") or "").strip()
            if not desired:
                continue
            AppUserProfile.objects.get_or_create(user=u, defaults={"app_username": desired, "is_active": True})
    except (OperationalError, ProgrammingError):
        # Profile table may not exist in early migration steps.
        pass


@receiver(post_save, sender=get_user_model())
def ensure_app_user_profile(sender, instance, created, **kwargs):
    desired = str(getattr(instance, "username", "") or "").strip()
    if not desired:
        return
    profile = getattr(instance, "app_profile", None)
    if profile is None:
        AppUserProfile.objects.get_or_create(user=instance, defaults={"app_username": desired, "is_active": True})
