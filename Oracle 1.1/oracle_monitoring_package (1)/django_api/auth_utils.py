from functools import wraps
from django.http import HttpResponseForbidden


def _get_role(user):
    if not user.is_authenticated:
        return None
    if user.is_superuser or user.groups.filter(name="Admin").exists():
        return "Admin"
    if user.groups.filter(name="Operator").exists():
        return "Operator"
    if user.groups.filter(name="Viewer").exists():
        return "Viewer"
    return "Viewer"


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
