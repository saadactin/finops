from functools import wraps
from django.http import HttpResponseForbidden
from .models import Agent, CloudAccount, UserInstanceAccess, UserCloudAccess


ROLE_ADMIN = "Admin"
ROLE_OPERATOR = "Operator"
ROLE_VIEWER = "Viewer"


PERM_READ_DASHBOARD = "dashboard.read"
PERM_EXPORT_REPORTS = "reports.export"
PERM_INFRA_MANAGE = "infra.manage"
PERM_CLOUD_DISCOVERY = "cloud.discovery.run"
PERM_CLOUD_ACCOUNT_MANAGE = "cloud.account.manage"
PERM_ML_VIEW = "ml.view"
PERM_ML_RUN = "ml.run"


ROLE_PERMISSIONS = {
    ROLE_ADMIN: {"*"},
    ROLE_OPERATOR: {
        PERM_READ_DASHBOARD,
        PERM_EXPORT_REPORTS,
        PERM_INFRA_MANAGE,
        PERM_CLOUD_DISCOVERY,
        PERM_ML_VIEW,
        PERM_ML_RUN,
    },
    ROLE_VIEWER: {
        PERM_READ_DASHBOARD,
        PERM_EXPORT_REPORTS,
        PERM_ML_VIEW,
    },
}


def _get_role(user):
    if not user.is_authenticated:
        return None
    if user.is_superuser or user.groups.filter(name=ROLE_ADMIN).exists():
        return ROLE_ADMIN
    if user.groups.filter(name=ROLE_OPERATOR).exists():
        return ROLE_OPERATOR
    if user.groups.filter(name=ROLE_VIEWER).exists():
        return ROLE_VIEWER
    return ROLE_VIEWER


def get_user_role(user):
    return _get_role(user)


def user_has_permission(user, permission):
    role = _get_role(user)
    if not role:
        return False
    allowed = ROLE_PERMISSIONS.get(role, set())
    return "*" in allowed or permission in allowed


def get_accessible_agent_names(user):
    role = _get_role(user)
    if role == ROLE_ADMIN:
        return list(Agent.objects.values_list("agent_name", flat=True))
    return list(
        UserInstanceAccess.objects.filter(user=user, can_view=True).values_list("agent__agent_name", flat=True)
    )


def can_access_agent(user, agent_name):
    role = _get_role(user)
    if role == ROLE_ADMIN:
        return Agent.objects.filter(agent_name=agent_name).exists()
    return UserInstanceAccess.objects.filter(user=user, can_view=True, agent__agent_name=agent_name).exists()


def get_accessible_cloud_account_ids(user, provider=None):
    role = _get_role(user)
    if role == ROLE_ADMIN:
        qs = CloudAccount.objects.all()
        if provider:
            qs = qs.filter(provider=provider)
        return list(qs.values_list("id", flat=True))
    qs = UserCloudAccess.objects.filter(user=user, can_view=True)
    if provider:
        qs = qs.filter(cloud_account__provider=provider)
    return list(qs.values_list("cloud_account_id", flat=True))


def get_accessible_cloud_providers(user):
    role = _get_role(user)
    if role == ROLE_ADMIN:
        return ["Oracle", "Azure", "AWS"]
    return sorted(
        set(
            UserCloudAccess.objects.filter(user=user, can_view=True).values_list("cloud_account__provider", flat=True)
        )
    )


def get_user_display_name(user):
    profile = getattr(user, "app_profile", None)
    if profile and str(profile.app_username or "").strip():
        return str(profile.app_username).strip()
    return str(getattr(user, "username", "") or "")


def role_required(allowed_roles):
    def decorator(view_func):
        @wraps(view_func)
        def _wrapped(request, *args, **kwargs):
            role = _get_role(request.user)
            if role not in allowed_roles:
                return HttpResponseForbidden("Insufficient permissions")
            return view_func(request, *args, **kwargs)
        return _wrapped
    return decorator


def permission_required(permission):
    def decorator(view_func):
        @wraps(view_func)
        def _wrapped(request, *args, **kwargs):
            if not user_has_permission(request.user, permission):
                return HttpResponseForbidden("Insufficient permissions")
            return view_func(request, *args, **kwargs)
        return _wrapped
    return decorator
